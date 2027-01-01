// Native MP4/M4A metadata tagging: atom preservation, ilst values, cover art,
// free-form custom keys and stco adjustment when moov size changes.
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "check.hh"
#include "metadata/config.hh"
#include "metadata/embedder.hh"
#include "metadata/extractor.hh"

using Bytes = std::vector<uint8_t>;

static void be32(Bytes &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
static void str(Bytes &out, const std::string &s) {
    out.insert(out.end(), s.begin(), s.end());
}
static Bytes box(const std::string &type, const Bytes &payload) {
    Bytes out;
    be32(out, static_cast<uint32_t>(8 + payload.size()));
    str(out, type);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}
static void write_file(const std::filesystem::path &p, const Bytes &b) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(b.data()),
              static_cast<std::streamsize>(b.size()));
}
static Bytes read_file(const std::filesystem::path &p) {
    std::ifstream in(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(in)),
                 std::istreambuf_iterator<char>());
}
static bool contains_text(const Bytes &haystack, const std::string &needle) {
    return std::search(haystack.begin(), haystack.end(), needle.begin(),
                       needle.end()) != haystack.end();
}
static uint32_t be32_at(const Bytes &b, size_t off) {
    return (uint32_t(b[off]) << 24) | (uint32_t(b[off + 1]) << 16) |
           (uint32_t(b[off + 2]) << 8) | uint32_t(b[off + 3]);
}
struct Atom { std::string type; size_t offset; size_t size; size_t header; };
static std::vector<Atom> children(const Bytes &b, size_t start, size_t end) {
    std::vector<Atom> out;
    size_t off = start;
    while (off + 8 <= end) {
        uint64_t size = be32_at(b, off);
        size_t header = 8;
        if (size == 1) {
            if (off + 16 > end) break;
            size = (uint64_t(be32_at(b, off + 8)) << 32) | be32_at(b, off + 12);
            header = 16;
        } else if (size == 0) {
            size = end - off;
        }
        if (size < header || off + size > end) break;
        out.push_back({std::string(reinterpret_cast<const char *>(&b[off + 4]), 4),
                       off, static_cast<size_t>(size), header});
        off += static_cast<size_t>(size);
    }
    return out;
}
static const Atom *find_atom(const std::vector<Atom> &v, const std::string &type) {
    for (const auto &a : v) if (a.type == type) return &a;
    return nullptr;
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    const std::filesystem::path dir = argv[1];
    std::filesystem::create_directories(dir);

    // Synthetic fragmented MP4: ftyp + moov(mvhd) + moof + mdat.
    Bytes ftyp = box("ftyp", Bytes({'m', 'p', '4', '2', 0, 0, 0, 0,
                                    'i', 's', 'o', 'm'}));
    Bytes mvhd_payload(100, 0);
    Bytes moov = box("moov", box("mvhd", mvhd_payload));
    Bytes moof = box("moof", Bytes(16, 0xaa));
    Bytes mdat = box("mdat", Bytes({1, 2, 3, 4, 5, 6, 7, 8}));
    Bytes original;
    original.insert(original.end(), ftyp.begin(), ftyp.end());
    original.insert(original.end(), moov.begin(), moov.end());
    original.insert(original.end(), moof.begin(), moof.end());
    original.insert(original.end(), mdat.begin(), mdat.end());

    const auto path = dir / "tagged.m4a";
    write_file(path, original);

    kb::ComprehensiveMetadata meta;
    meta.title = "Song";
    meta.track_version = "Live";
    meta.album = "Album";
    meta.album_version = "Deluxe";
    meta.performers = "Alice, MainArtist, Composer - Bob, Producer";
    meta.performer_name = "Alice";
    meta.album_artist_name = "Alice";
    meta.album_artists.push_back({"Alice", std::vector<std::string>{"main-artist"}});
    meta.track_composer_name = "Alice";
    meta.genre = "Rock";
    meta.album_release_date_download = "2024-05-06";
    meta.copyright = "(P) 2024 Label";
    meta.isrc = "USABC1234567";
    meta.upc = "1234567890123";
    meta.product_url = "/fr-fr/album/album/abc";
    meta.label = "Label";
    meta.release_type = "album";
    meta.track_number = 3;
    meta.track_total = 12;
    meta.disc_number = 1;
    meta.disc_total = 2;
    meta.parental_warning = true;
    meta.cover_art_data = std::vector<uint8_t>{0xff, 0xd8, 0xff, 0xe0, 1, 2, 3};

    kb::MetadataConfig config;
    auto embedded = kb::embed_metadata_in_file(path.u8string(), meta, config);
    CHECK(embedded.ok());

    Bytes tagged = read_file(path);
    CHECK(tagged.size() > original.size());
    // Prefix atoms before moov are preserved; moov grows; tail atoms remain.
    CHECK(std::equal(ftyp.begin(), ftyp.end(), tagged.begin()));
    auto top = children(tagged, 0, tagged.size());
    auto *m = find_atom(top, "moov");
    CHECK(m != nullptr);
    Bytes tail;
    tail.insert(tail.end(), moof.begin(), moof.end());
    tail.insert(tail.end(), mdat.begin(), mdat.end());
    CHECK(std::equal(tail.begin(), tail.end(),
                     tagged.end() - static_cast<std::ptrdiff_t>(tail.size())));
    auto moov_children = children(tagged, m->offset + m->header,
                                  m->offset + m->size);
    auto *udta = find_atom(moov_children, "udta");
    CHECK(udta != nullptr);
    auto udta_children = children(tagged, udta->offset + udta->header,
                                  udta->offset + udta->size);
    auto *mp4_meta = find_atom(udta_children, "meta");
    CHECK(mp4_meta != nullptr);
    auto meta_children = children(tagged, mp4_meta->offset + mp4_meta->header + 4,
                                  mp4_meta->offset + mp4_meta->size);
    CHECK(find_atom(meta_children, "hdlr") != nullptr);
    auto *ilst = find_atom(meta_children, "ilst");
    CHECK(ilst != nullptr);
    auto items = children(tagged, ilst->offset + ilst->header,
                          ilst->offset + ilst->size);
    CHECK(find_atom(items, "\xA9" "nam") != nullptr);
    CHECK(find_atom(items, "\xA9" "ART") != nullptr);
    CHECK(find_atom(items, "aART") != nullptr);
    CHECK(find_atom(items, "\xA9" "alb") != nullptr);
    CHECK(find_atom(items, "\xA9" "wrt") != nullptr);
    CHECK(find_atom(items, "\xA9" "day") != nullptr);
    CHECK(find_atom(items, "\xA9" "gen") != nullptr);
    CHECK(find_atom(items, "cprt") != nullptr);
    CHECK(find_atom(items, "trkn") != nullptr);
    CHECK(find_atom(items, "disk") != nullptr);
    CHECK(find_atom(items, "covr") != nullptr);
    CHECK(find_atom(items, "rtng") != nullptr);
    CHECK(contains_text(tagged, "Song (Live)"));
    CHECK(contains_text(tagged, "Album (Deluxe)"));
    CHECK(contains_text(tagged, "2024-05-06"));
    CHECK(contains_text(tagged, "USABC1234567"));
    CHECK(contains_text(tagged, "1234567890123"));
    CHECK(contains_text(tagged, "https://open.qobuz.com/album/album/abc"));
    CHECK(contains_text(tagged, "INVOLVEDPEOPLE"));
    CHECK(contains_text(tagged, "PRODUCER"));
    CHECK(contains_text(tagged, "com.apple.iTunes"));

    // trkn payload: reserved 0, number 3, total 12, reserved 0.
    const Atom *trkn = find_atom(items, "trkn");
    CHECK(trkn != nullptr);
    CHECK(trkn->size >= 8 + 16);
    // data header 8, type 4, locale 4 -> payload follows.
    const size_t p = trkn->offset + trkn->header + 16;
    CHECK_EQ(be32_at(tagged, p), 3u);
    CHECK_EQ(be32_at(tagged, p + 4) >> 16, 12u);
    CHECK_EQ(be32_at(tagged, p + 4) & 0xffffu, 0u);

    // stco offsets after moov shift by the moov growth delta.
    Bytes stco_payload(4, 0);
    stco_payload.push_back(0);
    stco_payload.push_back(0);
    stco_payload.push_back(0);
    stco_payload.push_back(1); // entry count = 1
    stco_payload.push_back(0);
    stco_payload.push_back(0);
    stco_payload.push_back(0x03);
    stco_payload.push_back(0xe8); // offset 1000
    Bytes stbl = box("stbl", box("stco", stco_payload));
    Bytes minf = box("minf", stbl);
    Bytes mdia = box("mdia", minf);
    Bytes trak = box("trak", mdia);
    Bytes simple_moov = box("moov", trak);
    Bytes simple_ftyp = box("ftyp", Bytes(8, 0));
    Bytes simple_mdat = box("mdat", Bytes(32, 0x55));
    Bytes nonfrag;
    nonfrag.insert(nonfrag.end(), simple_ftyp.begin(), simple_ftyp.end());
    nonfrag.insert(nonfrag.end(), simple_moov.begin(), simple_moov.end());
    nonfrag.insert(nonfrag.end(), simple_mdat.begin(), simple_mdat.end());
    const auto nonfrag_path = dir / "stco.m4a";
    write_file(nonfrag_path, nonfrag);
    kb::MetadataConfig cfg2;
    cfg2.set(kb::MetadataField::CoverArt, false);
    CHECK(kb::embed_metadata_in_file(nonfrag_path.u8string(), meta, cfg2).ok());
    Bytes adjusted = read_file(nonfrag_path);
    auto top2 = children(adjusted, 0, adjusted.size());
    auto *m2 = find_atom(top2, "moov");
    CHECK(m2 != nullptr);
    const int64_t delta = static_cast<int64_t>(m2->size) - static_cast<int64_t>(simple_moov.size());
    CHECK(delta > 0);
    auto c1 = children(adjusted, m2->offset + m2->header, m2->offset + m2->size);
    auto *tr = find_atom(c1, "trak");
    CHECK(tr != nullptr);
    auto c2 = children(adjusted, tr->offset + tr->header, tr->offset + tr->size);
    auto *md = find_atom(c2, "mdia");
    auto c3 = children(adjusted, md->offset + md->header, md->offset + md->size);
    auto *mi = find_atom(c3, "minf");
    auto c4 = children(adjusted, mi->offset + mi->header, mi->offset + mi->size);
    auto *sb = find_atom(c4, "stbl");
    auto c5 = children(adjusted, sb->offset + sb->header, sb->offset + sb->size);
    auto *sc = find_atom(c5, "stco");
    CHECK(sc != nullptr);
    CHECK_EQ(be32_at(adjusted, sc->offset + sc->header + 8),
             static_cast<uint32_t>(1000 + delta));

    // Native FLAC dispatch still uses arc_tag (Vorbis comments + PICTURE).
    Bytes flac = {'f', 'L', 'a', 'C', 0x80, 0, 0, 34};
    flac.resize(4 + 4 + 34, 0);
    const auto flac_path = dir / "native.flac";
    write_file(flac_path, flac);
    kb::MetadataConfig flac_cfg;
    CHECK(kb::embed_metadata_in_file(flac_path.u8string(), meta, flac_cfg).ok());
    Bytes flac_tagged = read_file(flac_path);
    CHECK(flac_tagged.size() > flac.size());
    CHECK(std::equal(flac.begin(), flac.begin() + 4, flac_tagged.begin()));
    CHECK(contains_text(flac_tagged, "TITLE=Song (Live)"));
    CHECK(contains_text(flac_tagged, "ALBUMARTIST=Alice"));
    CHECK(contains_text(flac_tagged, "ISRC=USABC1234567"));
    CHECK(contains_text(flac_tagged, "UPC=1234567890123"));

    // Native MP3 dispatch writes an ID3v2.4 tag.
    Bytes mp3 = {0xff, 0xfb, 0x90, 0x00};
    const auto mp3_path = dir / "native.mp3";
    write_file(mp3_path, mp3);
    kb::MetadataConfig mp3_cfg;
    mp3_cfg.set(kb::MetadataField::CoverArt, false);
    CHECK(kb::embed_metadata_in_file(mp3_path.u8string(), meta, mp3_cfg).ok());
    Bytes mp3_tagged = read_file(mp3_path);
    CHECK(mp3_tagged.size() >= 10 && mp3_tagged[0] == 'I' && mp3_tagged[1] == 'D' &&
          mp3_tagged[2] == '3');
    CHECK(contains_text(mp3_tagged, "TIT2"));
    CHECK(contains_text(mp3_tagged, "Song (Live)"));

    // Metadata extractor: best cover URL upgrades 600 -> org and preserves fields.
    kb::Image img;
    img.medium = "https://static.qobuz.com/x_600.jpg";
    auto cover = kb::best_cover_url(img);
    CHECK(cover && *cover == "https://static.qobuz.com/x_org.jpg");
    kb::Track trk;
    trk.title = "T";
    trk.version = "V";
    trk.performers = "A, MainArtist";
    trk.track_number = 2;
    kb::Album alb;
    alb.title = "Al";
    alb.release_date_original = "2020-01-02";
    alb.tracks_count = 10;
    auto extracted = kb::extract_comprehensive_metadata(trk, &alb, nullptr);
    CHECK_EQ(*extracted.title, std::string("T"));
    CHECK_EQ(*extracted.album, std::string("Al"));
    CHECK_EQ(*extracted.track_total, 10);
    CHECK_EQ(*extracted.album_release_date_original, std::string("2020-01-02"));
    return 0;
}
