// Session-key derivation, encrypted media-key decryption, DASH segment
// metadata parsing/decryption and init-segment validation.
#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "check.hh"
#include "kbproto/bytes.hpp"
#include "kbproto/crypto.hpp"
#include "kbproto/error.hpp"
#include "kbproto/streaming.hpp"

using kbproto::Bytes;
using kbproto::view;

static Bytes hex_bytes(const std::string &hex) { return kbproto::from_hex(hex); }
static void put_be16(Bytes &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
static void put_be24(Bytes &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
static void put_be32(Bytes &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
static void put_str(Bytes &out, const std::string &s) {
    out.insert(out.end(), s.begin(), s.end());
}
static bool throws_malformed(const std::function<void()> &fn) {
    try { fn(); } catch (const kbproto::Error &e) {
        return e.kind() == kbproto::ErrorKind::MalformedResponse ||
               e.kind() == kbproto::ErrorKind::Crypto;
    } catch (...) { return false; }
    return false;
}
static std::string base64url(const Bytes &b) {
    return kbproto::base64url_encode(view(b));
}

static Bytes make_segment(const std::string &plain, const Bytes &key,
                          const std::array<uint8_t, 8> &iv, bool encrypted,
                          uint32_t metadata_size = 120) {
    Bytes segment;
    put_be32(segment, 24); // leading atom size
    segment.resize(24, 0);
    // Metadata box starts at offset 24.
    put_be32(segment, metadata_size);
    segment.resize(28, 0);
    put_str(segment, "FTYP");             // offset 28..31
    segment.resize(48, 0);                // uuid 32..47
    segment.push_back(0x01);              // flags 48..50
    segment.push_back(0x02);
    segment.push_back(0x03);
    segment.push_back(0x04);              // version 51
    put_be32(segment, metadata_size);     // raw audio offset (24 + g)
    segment.push_back(8);                 // vector size
    put_be24(segment, 1);                 // frame count
    // Frame table entry at offset 60: length, samples, encrypted, iv.
    put_be32(segment, static_cast<uint32_t>(plain.size()));
    put_be16(segment, 2);
    put_be16(segment, encrypted ? 1 : 0);
    segment.insert(segment.end(), iv.begin(), iv.end());
    const size_t audio_offset = 24 + metadata_size;
    CHECK(segment.size() <= audio_offset);
    segment.resize(audio_offset, 0);
    Bytes frame(plain.begin(), plain.end());
    if (encrypted) {
        std::array<uint8_t, 16> full_iv{};
        for (size_t i = 0; i < 8; ++i) full_iv[i] = iv[i];
        frame = kbproto::aes_ctr_crypt(
            view(key), view(Bytes(full_iv.begin(), full_iv.end())), view(frame));
    }
    segment.insert(segment.end(), frame.begin(), frame.end());
    return segment;
}

static Bytes box(const char *type, const Bytes &payload) {
    Bytes out;
    put_be32(out, static_cast<uint32_t>(8 + payload.size()));
    put_str(out, std::string(type, 4));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

int main() {
    // Synthetic session-key vector from doc_QobuzAndroid.
    const Bytes session_key = kbproto::derive_session_key(
        "e79f8b9be485692b0e5f9dd895826368",
        "AAECAwQFBgcICQoLDA0ODw.cW9idXotdGVzdC1pbmZv");
    CHECK_EQ(kbproto::to_hex(view(session_key)),
             std::string("feddc9279d65fb10c4189395f63bf637"));
    CHECK(throws_malformed([] {
        kbproto::derive_session_key("e79f8b9be485692b0e5f9dd895826368", "nodot");
    }));

    // Media key decryption: ASCII lowercase hex key encrypted with AES-CBC.
    const std::string key_hex = "00112233445566778899aabbccddeeff";
    const Bytes media_key = hex_bytes(key_hex);
    Bytes key_iv = hex_bytes("000102030405060708090a0b"); // 11 bytes: zero pad to 16
    Bytes key_plain = media_key; // decrypted payload is the raw AES key
    Bytes key_cipher = kbproto::aes_cbc_encrypt_pkcs7(
        view(session_key), view(hex_bytes("000102030405060708090a0b00000000")),
        view(key_plain));
    const std::string encrypted_key =
        "keyid." + base64url(key_cipher) + "." + base64url(key_iv);
    CHECK_EQ(kbproto::decrypt_dash_key_hex(encrypted_key, view(session_key)),
             key_hex);
    CHECK(kbproto::decrypt_dash_key(encrypted_key, view(session_key)) == media_key);
    CHECK(throws_malformed([&] {
        kbproto::decrypt_dash_key_hex("bad", view(session_key));
    }));

    // parse_secret_key_hex rejects empty/odd/bad-length hex.
    CHECK(kbproto::parse_secret_key_hex(key_hex) == media_key);
    CHECK(throws_malformed([] { kbproto::parse_secret_key_hex(""); }));
    CHECK(throws_malformed([] { kbproto::parse_secret_key_hex("0011"); }));

    // Synthetic segment: encrypted frame recovers, unencrypted frame stays.
    const std::array<uint8_t, 8> frame_iv = {1, 2, 3, 4, 5, 6, 7, 8};
    Bytes encrypted_segment =
        make_segment("0123456789abcdef", media_key, frame_iv, true);
    CHECK(encrypted_segment.size() == 24 + 120 + 16);
    const auto metadata = kbproto::parse_segment_metadata(view(encrypted_segment));
    CHECK_EQ(metadata.type, std::string("FTYP"));
    CHECK_EQ(metadata.version, std::string("04"));
    CHECK_EQ(metadata.audio_offset, 144u);
    CHECK_EQ(metadata.frames.size(), size_t(1));
    CHECK_EQ(metadata.frames[0].index, 1u);
    CHECK_EQ(metadata.frames[0].offset, 144u);
    CHECK_EQ(metadata.frames[0].length, 16u);
    CHECK_EQ(metadata.frames[0].samples_count, 2);
    CHECK(metadata.frames[0].encrypted);

    Bytes copy = encrypted_segment;
    kbproto::decrypt_segment_inplace(copy, view(media_key));
    CHECK_EQ(std::string(copy.begin() + 144, copy.begin() + 160),
             std::string("0123456789abcdef"));
    // Header/metadata bytes are untouched.
    CHECK(std::equal(copy.begin(), copy.begin() + 144,
                     encrypted_segment.begin()));

    Bytes plain_segment = make_segment("plain", media_key, frame_iv, false);
    Bytes before = plain_segment;
    kbproto::decrypt_segment_inplace(plain_segment, view(media_key));
    CHECK(plain_segment == before);
    CHECK_EQ(kbproto::to_hex(view(plain_segment)).substr((144) * 2, 10),
             std::string("706c61696e"));

    // Malformed segments.
    CHECK(throws_malformed([] {
        Bytes bad = make_segment("x", hex_bytes("00112233445566778899aabbccddeeff"),
                                 {0, 0, 0, 0, 0, 0, 0, 0}, false);
        bad[3] = 0; // leading atom size != 24
        kbproto::parse_segment_metadata(view(bad));
    }));
    CHECK(throws_malformed([] {
        Bytes bad = make_segment("x", hex_bytes("00112233445566778899aabbccddeeff"),
                                 {0, 0, 0, 0, 0, 0, 0, 0}, false);
        bad[56] = 4; // vector size != 8
        kbproto::parse_segment_metadata(view(bad));
    }));
    CHECK(throws_malformed([] {
        Bytes bad = make_segment("x", hex_bytes("00112233445566778899aabbccddeeff"),
                                 {0, 0, 0, 0, 0, 0, 0, 0}, false);
        bad.resize(80); // truncated frame table
        kbproto::parse_segment_metadata(view(bad));
    }));
    CHECK(throws_malformed([] {
        kbproto::parse_segment_metadata(view(Bytes(10, 0)));
    }));

    // Init segment: ftyp + moov accepted; missing moov or truncated rejected.
    Bytes init = box("ftyp", Bytes({'m', 'p', '4', '2', 0, 0, 0, 0}));
    Bytes moov = box("moov", Bytes(8, 0));
    init.insert(init.end(), moov.begin(), moov.end());
    kbproto::validate_init_segment(view(init));
    CHECK(throws_malformed([] { kbproto::validate_init_segment(view(Bytes(4, 0))); }));
    CHECK(throws_malformed([] {
        Bytes bad = box("ftyp", Bytes(8, 0));
        kbproto::validate_init_segment(view(bad));
    }));
    CHECK(throws_malformed([&] {
        Bytes bad = init;
        bad.pop_back();
        kbproto::validate_init_segment(view(bad));
    }));
    return 0;
}
