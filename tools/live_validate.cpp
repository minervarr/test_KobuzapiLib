// Developer live-validation tool for QobuzApi. Reads an email/password file
// (two lines, mode 0600) given with --credentials; never prints credentials or
// tokens. Requires network and a real Qobuz account.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#include "api/service.hh"
#include "core/credentials.hh"
#include "core/errors.hh"
#include "download/download.hh"
#include "metadata/config.hh"

namespace fs = std::filesystem;

namespace {

std::string trim(std::string s) {
    const char *ws = " \t\r\n";
    size_t a = s.find_first_not_of(ws);
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(ws) - a + 1);
}

std::pair<std::string, std::string> read_credentials(const std::string &path) {
    std::ifstream in(path);
    std::string email, password;
    std::getline(in, email);
    std::getline(in, password);
    return {trim(email), trim(password)};
}

const char *code_name(kb::ErrorCode code) {
    switch (code) {
        case kb::ErrorCode::Authentication: return "Authentication";
        case kb::ErrorCode::Http: return "Http";
        case kb::ErrorCode::Io: return "Io";
        case kb::ErrorCode::ApiErrorResponse: return "ApiErrorResponse";
        case kb::ErrorCode::ApiResponseParse: return "ApiResponseParse";
        case kb::ErrorCode::Initialization: return "Initialization";
        case kb::ErrorCode::Credentials: return "Credentials";
        case kb::ErrorCode::Download: return "Download";
        case kb::ErrorCode::Metadata: return "Metadata";
        case kb::ErrorCode::ResourceNotFound: return "ResourceNotFound";
        case kb::ErrorCode::RateLimit: return "RateLimit";
        case kb::ErrorCode::InvalidParameter: return "InvalidParameter";
        case kb::ErrorCode::UnexpectedApiResponse: return "UnexpectedApiResponse";
        case kb::ErrorCode::Canceled: return "Canceled";
        case kb::ErrorCode::Crypto: return "Crypto";
        case kb::ErrorCode::UnsupportedMedia: return "UnsupportedMedia";
    }
    return "?";
}

bool fail(const char *what, const kb::Error &e) {
    std::cerr << "FAIL " << what << ": " << code_name(e.code)
              << " api=" << e.api_code << " " << e.message << "\n";
    return false;
}

bool write_bytes(const fs::path &path, const void *data, size_t size) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    if (size) out.write(static_cast<const char *>(data),
                        static_cast<std::streamsize>(size));
    return static_cast<bool>(out);
}

} // namespace

int main(int argc, char **argv) {
    std::string credentials_path;
    std::string output_dir = "live_downloads";
    bool no_download = false;
    bool do_album_download = false;
    int album_format = kb::quality::FLAC_16_44;
    std::string download_album_id = "0886443927087";
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--credentials" && i + 1 < argc) credentials_path = argv[++i];
        else if (arg == "--out" && i + 1 < argc) output_dir = argv[++i];
        else if (arg == "--no-download") no_download = true;
        else if (arg == "--album" && i + 1 < argc) {
            do_album_download = true;
            album_format = std::stoi(argv[++i]);
        } else if (arg == "--album-id" && i + 1 < argc) {
            download_album_id = argv[++i];
        }
    }
    if (credentials_path.empty()) {
        const char *env = std::getenv("QOBUZ_CREDENTIALS");
        if (env) credentials_path = env;
    }
    if (credentials_path.empty()) {
        std::cerr << "usage: qobuzapi_live_validate --credentials FILE "
                     "[--out DIR] [--no-download] [--album FORMAT] "
                     "[--album-id ID]\n";
        return 2;
    }
    auto [email, password] = read_credentials(credentials_path);
    if (email.empty() || password.empty()) {
        std::cerr << "credentials file must contain email and password lines\n";
        return 2;
    }

    int failures = 0;
    auto check = [&](bool ok, const char *name, const kb::Error *error = nullptr) {
        if (ok) {
            std::cout << "PASS " << name << "\n";
        } else {
            ++failures;
            if (error) fail(name, *error);
            else std::cerr << "FAIL " << name << "\n";
        }
    };

    kb::QobuzApiService::Config cfg;
    auto built = kb::QobuzApiService::with_credentials(cfg);
    if (!built.ok()) {
        fail("create", built.error());
        return 1;
    }
    auto svc = built.take();
    check(svc.app_id() == kb::kOfficialAppId &&
              svc.app_secret() == kb::kOfficialAppSecret &&
              svc.oauth_secret() == kb::kOfficialOAuthSecret,
          "official constants");

    auto login = svc.login(email, password);
    check(login.ok(), "login", login.ok() ? nullptr : &login.error());
    if (!login.ok()) return 1;
    const int64_t user_id = login.value().second;
    const std::string access = login.value().first;
    std::cout << "  user=" << user_id << " token_len=" << access.size() << "\n";

    auto fresh_built = kb::QobuzApiService::with_credentials(cfg);
    if (fresh_built.ok()) {
        auto fresh = fresh_built.take();
        auto verify = fresh.login_with_token(std::to_string(user_id), access);
        check(verify.ok(), "login_with_token",
              verify.ok() ? nullptr : &verify.error());
        if (verify.ok()) std::cout << "  country=" << verify.value() << "\n";
    }

    auto tokens = svc.tokens();
    check(tokens && !tokens->refresh_token.empty(), "login returns refresh token");
    auto refreshed = svc.refresh_tokens();
    check(refreshed.ok(), "refresh_tokens",
          refreshed.ok() ? nullptr : &refreshed.error());
    if (refreshed.ok()) {
        std::cout << "  new_access_len=" << refreshed.value().access_token.size()
                  << " new_refresh_len=" << refreshed.value().refresh_token.size() << "\n";
    }

    auto catalog = svc.search_catalog("qobuz", 2, 0);
    check(catalog.ok() && catalog.value().albums && catalog.value().tracks &&
              catalog.value().artists && catalog.value().playlists,
          "catalog/search", catalog.ok() ? nullptr : &catalog.error());

    auto albums_search = svc.search_albums("Random Access Memories", 3, 0);
    check(albums_search.ok() && albums_search.value().items &&
              !albums_search.value().items->empty(),
          "album/search", albums_search.ok() ? nullptr : &albums_search.error());
    auto tracks_search = svc.search_tracks("jazz", 3, 0);
    check(tracks_search.ok() && tracks_search.value().items &&
              !tracks_search.value().items->empty(),
          "track/search", tracks_search.ok() ? nullptr : &tracks_search.error());
    auto artists_search = svc.search_artists("Daft Punk", 3, 0);
    check(artists_search.ok() && artists_search.value().items &&
              !artists_search.value().items->empty(),
          "artist/search", artists_search.ok() ? nullptr : &artists_search.error());
    auto playlists_search = svc.search_playlists("qobuz", 3, 0);
    check(playlists_search.ok() && playlists_search.value().items &&
              !playlists_search.value().items->empty(),
          "playlist/search", playlists_search.ok() ? nullptr : &playlists_search.error());

    const std::string album_id = "0886443927087";
    auto album = svc.get_album(album_id, std::string("track_ids"));
    check(album.ok() && album.value().track_ids &&
              !album.value().track_ids->empty(),
          "album/get", album.ok() ? nullptr : &album.error());
    if (album.ok()) {
        std::cout << "  album=" << album.value().title.value_or("")
                  << " tracks=" << album.value().track_ids.value_or(std::vector<int>{}).size()
                  << " desc_len=" << album.value().description.value_or("").size()
                  << " goodies=" << (album.value().goodies ? album.value().goodies->size() : 0)
                  << " label=" << (album.value().label && album.value().label->name ? *album.value().label->name : "")
                  << "\n";
    }

    auto raw_album = svc.get_json("album/get", {{"album_id", album_id},
                                                {"extra", "track_ids"}});
    const auto *raw_description = raw_album.ok() ? raw_album.value().find("description") : nullptr;
    check(raw_album.ok() && raw_description && raw_description->is_string(),
          "raw get_json album/get",
          raw_album.ok() ? nullptr : &raw_album.error());

    auto artist = svc.get_artist(48095, std::nullopt);
    check(artist.ok() && artist.value().name && !artist.value().name->empty(),
          "artist/get", artist.ok() ? nullptr : &artist.error());
    auto artist_page = svc.get_artist_page(48095);
    check(artist_page.ok(), "artist/page",
          artist_page.ok() ? nullptr : &artist_page.error());

    auto playlist = svc.get_playlist("9743495", std::string("tracks"));
    check(playlist.ok() && playlist.value().tracks &&
              playlist.value().tracks->items &&
              !playlist.value().tracks->items->empty(),
          "playlist/get", playlist.ok() ? nullptr : &playlist.error());
    if (playlist.ok() && playlist.value().tracks &&
        playlist.value().tracks->items) {
        std::cout << "  playlist_tracks=" << playlist.value().tracks->items->size()
                  << " total=" << playlist.value().tracks->total.value_or(-1) << "\n";
    }

    auto favorite_ids = svc.get_user_favorite_ids();
    check(favorite_ids.ok(), "favorite/getUserFavoriteIds",
          favorite_ids.ok() ? nullptr : &favorite_ids.error());
    if (favorite_ids.ok()) {
        std::cout << "  favorite_tracks="
                  << (favorite_ids.value().track_ids
                          ? favorite_ids.value().track_ids->size() : 0)
                  << " favorite_artists="
                  << (favorite_ids.value().artist_ids
                          ? favorite_ids.value().artist_ids->size() : 0)
                  << " favorite_albums="
                  << (favorite_ids.value().album_id_strings
                          ? favorite_ids.value().album_id_strings->size() : 0)
                  << "\n";
    }
    auto favorite_albums = svc.get_user_favorites("albums", 2, 0);
    check(favorite_albums.ok(), "favorite/getUserFavorites",
          favorite_albums.ok() ? nullptr : &favorite_albums.error());

    auto booklet = svc.download_album_booklet(album_id);
    check(booklet.ok() && booklet.value().pdf.size() > 5,
          "booklet download", booklet.ok() ? nullptr : &booklet.error());
    if (booklet.ok()) {
        const fs::path p = fs::u8path(output_dir) / ("booklet_" + album_id + ".pdf");
        check(write_bytes(p, booklet.value().pdf.data(), booklet.value().pdf.size()),
              "booklet write");
        std::cout << "  booklet_bytes=" << booklet.value().pdf.size() << "\n";
    }

    // Lyrics: try a few well-known tracks until one exposes a lyrics URL.
    bool lyrics_ok = false;
    for (const char *query : {"Get Lucky Daft Punk", "Hello Adele",
                              "Bohemian Rhapsody Queen"}) {
        auto hits = svc.search_tracks(query, 3, 0);
        if (!hits.ok() || !hits.value().items) continue;
        for (const auto &track : *hits.value().items) {
            if (!track || !track->id) continue;
            auto lyrics = svc.fetch_lyrics(*track->id, std::nullopt, "GB", "en");
            if (lyrics.ok()) {
                std::cout << "  lyrics track=" << *track->id
                          << " original=" << (lyrics.value().response.original ? 1 : 0)
                          << " selected=" << (lyrics.value().selected ? 1 : 0)
                          << " lines="
                          << (lyrics.value().selected
                                  ? lyrics.value().selected->document.lines.size() : 0)
                          << "\n";
                lyrics_ok = true;
                break;
            }
        }
        if (lyrics_ok) break;
    }
    check(lyrics_ok, "lyrics");

    if (!no_download) {
        kb::DownloadOptions opts;
        opts.concurrency = 4;
        opts.segment_concurrency = 2;
        opts.metadata = kb::MetadataConfig();

        std::vector<std::pair<int, int>> jobs = {
            {464795011, kb::quality::FLAC_24_192},
            {9140024, kb::quality::FLAC_16_44},
            {9140025, kb::quality::MP3_320},
        };
        // Add a classical/multi-performer track found dynamically.
        auto classical = svc.search_tracks("Beethoven symphony", 5, 0);
        if (classical.ok() && classical.value().items) {
            for (const auto &t : *classical.value().items) {
                if (t && t->id && t->album && t->album->id) {
                    jobs.emplace_back(*t->id, kb::quality::FLAC_24_96);
                    break;
                }
            }
        }
        // Add another track from the RAM album (disc metadata check).
        if (album.ok() && album.value().track_ids) {
            for (int id : *album.value().track_ids) {
                if (id != 9140024 && id != 9140025) {
                    jobs.emplace_back(id, kb::quality::FLAC_16_44);
                    break;
                }
            }
        }

        fs::create_directories(output_dir);
        for (auto [track_id, format_id] : jobs) {
            auto dl = kb::download_track(svc, track_id, format_id, output_dir, opts);
            check(dl.ok(), ("download track " + std::to_string(track_id)).c_str(),
                  dl.ok() ? nullptr : &dl.error());
            if (dl.ok()) {
                std::error_code ec;
                auto size = fs::file_size(fs::u8path(dl.value()), ec);
                std::cout << "  saved=" << dl.value() << " bytes=" << size << "\n";
            }
        }

        if (do_album_download) {
            auto dl = kb::download_album(svc, download_album_id, album_format, output_dir, opts);
            check(dl.ok(), "download album",
                  dl.ok() ? nullptr : &dl.error());
            if (dl.ok()) {
                std::cout << "  album_tracks_saved=" << dl.value().size() << "\n";
            }
        }
    }

    std::cout << (failures == 0 ? "ALL PASS" : "FAILURES=" + std::to_string(failures))
              << "\n";
    return failures == 0 ? 0 : 1;
}
