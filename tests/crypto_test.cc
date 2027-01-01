// Modern protocol crypto primitives (md5, sha256, HMAC, HKDF, base64url, AES).
#include <functional>
#include <string>

#include "check.hh"
#include "kbproto/bytes.hpp"
#include "kbproto/crypto.hpp"
#include "kbproto/error.hpp"

using kbproto::Bytes;
using kbproto::ByteView;
using kbproto::view;

static Bytes hex_bytes(const std::string &hex) { return kbproto::from_hex(hex); }
static bool throws_crypto(const std::function<void()> &fn) {
    try { fn(); } catch (const kbproto::Error &e) {
        return e.kind() == kbproto::ErrorKind::Crypto;
    } catch (...) { return false; }
    return false;
}

int main() {
    CHECK_EQ(kbproto::md5_hex("abc"),
             std::string("900150983cd24fb0d6963f7d28e17f72"));
    CHECK_EQ(kbproto::md5_hex("5f4dcc3b5aa765d61d8327deb882cf99"),
             kbproto::md5_hex("5f4dcc3b5aa765d61d8327deb882cf99"));
    CHECK_EQ(kbproto::to_hex(view(kbproto::sha256(view("abc")))),
             std::string("ba7816bf8f01cfea414140de5dae2223"
                         "b00361a396177a9cb410ff61f20015ad"));

    const std::string hmac_input = "The quick brown fox jumps over the lazy dog";
    CHECK_EQ(kbproto::to_hex(view(kbproto::hmac_sha256(
                 view("key"), view(hmac_input)))),
             std::string("f7bc83f430538424b13298e6aa6fb143"
                         "ef4d59a14946175997479dbc2d1a3cd8"));

    // RFC 5869 test case 1.
    Bytes salt = hex_bytes("000102030405060708090a0b0c");
    Bytes ikm = hex_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    Bytes info = hex_bytes("f0f1f2f3f4f5f6f7f8f9");
    CHECK_EQ(kbproto::to_hex(view(kbproto::hkdf_sha256(
                 view(salt), view(ikm), view(info), 42))),
             std::string("3cb25f25faacd57a90434f64d0362f2a"
                         "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865"));

    // Base64URL and hex.
    CHECK_EQ(kbproto::base64url_encode(view(std::string("hello"))),
             std::string("aGVsbG8"));
    CHECK_EQ(kbproto::base64url_encode(view(std::string("hello")), true),
             std::string("aGVsbG8="));
    CHECK_EQ(kbproto::base64url_decode("aGVsbG8"),
             Bytes({'h', 'e', 'l', 'l', 'o'}));
    CHECK_EQ(kbproto::base64url_decode("aGVsbG8="),
             Bytes({'h', 'e', 'l', 'l', 'o'}));
    CHECK_EQ(kbproto::to_hex(view(kbproto::from_hex("00ffAB"))),
             std::string("00ffab"));
    CHECK(throws_crypto([] { kbproto::from_hex("abc"); }));
    CHECK(throws_crypto([] { kbproto::base64url_decode("a"); }));

    // AES-128-CBC PKCS7 known ciphertext (openssl enc).
    Bytes key = hex_bytes("000102030405060708090a0b0c0d0e0f");
    Bytes iv = hex_bytes("101112131415161718191a1b1c1d1e1f");
    Bytes plain = kbproto::bytes_from_string("hello world");
    Bytes cipher = kbproto::aes_cbc_encrypt_pkcs7(view(key), view(iv), view(plain));
    CHECK_EQ(kbproto::to_hex(view(cipher)),
             std::string("cda122e671f0f91095f426334e422b2b"));
    Bytes decrypted =
        kbproto::aes_cbc_decrypt_pkcs7(view(key), view(iv), view(cipher));
    CHECK(decrypted == plain);
    CHECK(throws_crypto([&] {
        Bytes bad = cipher;
        bad.pop_back();
        kbproto::aes_cbc_decrypt_pkcs7(view(key), view(iv), view(bad));
    }));

    // AES-CTR is an involution for same key/IV.
    Bytes ctr_iv = hex_bytes("000102030405060708090a0b0c0d0e0f");
    Bytes ctr_data = kbproto::bytes_from_string("The quick brown fox");
    Bytes encrypted = kbproto::aes_ctr_crypt(view(key), view(ctr_iv), view(ctr_data));
    Bytes recovered = kbproto::aes_ctr_crypt(view(key), view(ctr_iv), view(encrypted));
    CHECK(recovered == ctr_data);
    CHECK(encrypted != ctr_data);

    // Wrong key sizes and malformed IV lengths reject cleanly.
    CHECK(throws_crypto([&] {
        kbproto::aes_ctr_crypt(view(Bytes(15, 0)), view(ctr_iv), view(ctr_data));
    }));
    CHECK(throws_crypto([&] {
        kbproto::aes_ctr_crypt(view(key), view(Bytes(15, 0)), view(ctr_data));
    }));

    Bytes wipe_data = {1, 2, 3};
    kbproto::secure_wipe(wipe_data);
    CHECK(wipe_data.empty());
    std::string wipe_text = "secret";
    kbproto::secure_wipe(wipe_text);
    CHECK(wipe_text.empty());
    return 0;
}
