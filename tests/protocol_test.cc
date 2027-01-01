// Protocol client behaviour with a fake transport: signing/headers, login,
// token refresh (including session/start), API session recovery, file/url
// descriptors, lyrics/booklets, model coercion and security checks. Ported
// from the QobuzAndroid reference tests and extended for the token-refresh
// wrapper around session/start observed in the shipped app.
#include <array>
#include <deque>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.hh"
#include "kbproto/bytes.hpp"
#include "kbproto/client.hpp"
#include "kbproto/crypto.hpp"
#include "kbproto/error.hpp"
#include "kbproto/json.hpp"
#include "kbproto/models.hpp"
#include "kbproto/signing.hpp"
#include "kbproto/streaming.hpp"

using namespace kbproto;

#define CHECK_THROWS_KIND(expr, expected_kind)                                   \
    do {                                                                         \
        bool threw_ = false;                                                     \
        try {                                                                    \
            (void)(expr);                                                        \
        } catch (const kbproto::Error &error) {                                  \
            threw_ = true;                                                       \
            if (error.kind() != (expected_kind)) {                               \
                std::fprintf(stderr, "%s:%d: wrong error kind: %s\n", __FILE__,  \
                             __LINE__, error.what());                            \
                std::exit(1);                                                    \
            }                                                                    \
        } catch (const std::exception &error) {                                  \
            threw_ = true;                                                       \
            std::fprintf(stderr, "%s:%d: wrong exception: %s\n", __FILE__,       \
                         __LINE__, error.what());                                \
            std::exit(1);                                                        \
        }                                                                        \
        if (!threw_) {                                                           \
            std::fprintf(stderr, "%s:%d: expected exception: %s\n", __FILE__,    \
                         __LINE__, #expr);                                       \
            std::exit(1);                                                        \
        }                                                                        \
    } while (false)

namespace {

Bytes hex_bytes(std::string_view text) { return from_hex(text); }

struct RecordedRequest {
    HttpRequest request;
};

class MockTransport : public Transport {
public:
    std::vector<HttpRequest> requests;
    std::deque<HttpResponse> responses;

    void push(int status, std::string body) {
        HttpResponse response;
        response.status = status;
        response.body = std::move(body);
        responses.push_back(std::move(response));
    }

    HttpResponse execute(const HttpRequest &request) override {
        requests.push_back(request);
        if (responses.empty()) {
            throw std::runtime_error("mock transport has no response");
        }
        HttpResponse response = responses.front();
        responses.pop_front();
        return response;
    }
};

std::vector<NameValue> parse_url_query(const std::string &url) {
    std::vector<NameValue> out;
    const std::size_t question = url.find('?');
    if (question == std::string::npos) return out;
    std::string_view query(url.data() + question + 1, url.size() - question - 1);
    std::size_t start = 0;
    while (start <= query.size()) {
        const std::size_t amp = query.find('&', start);
        const std::string_view part = amp == std::string_view::npos
                                          ? query.substr(start)
                                          : query.substr(start, amp - start);
        if (!part.empty()) {
            const std::size_t eq = part.find('=');
            NameValue item;
            if (eq == std::string_view::npos) {
                item.name = percent_decode(part, true);
            } else {
                item.name = percent_decode(part.substr(0, eq), true);
                item.value = percent_decode(part.substr(eq + 1), true);
            }
            out.push_back(std::move(item));
        }
        if (amp == std::string_view::npos) break;
        start = amp + 1;
    }
    return out;
}

std::optional<std::string> query_value(const std::vector<NameValue> &query,
                                       std::string_view name) {
    for (const auto &item : query) {
        if (item.name == name) return item.value;
    }
    return std::nullopt;
}

std::string query_string(const std::vector<NameValue> &query,
                         std::string_view name) {
    return query_value(query, name).value_or("");
}

bool has_query(const std::vector<NameValue> &query, std::string_view name) {
    return query_value(query, name).has_value();
}

std::string header_value(const HttpRequest &request, std::string_view name) {
    const std::string *value = find_header(request.headers, name);
    return value == nullptr ? std::string() : *value;
}

ClientConfig test_config() {
    ClientConfig config = ClientConfig::official();
    config.device.model = "Pixel 9";
    config.device.os_version = "15";
    config.device.manufacturer_id = "11111111-2222-3333-4444-555555555555";
    config.device.user_agent_prefix =
        "Dalvik/2.1.0 (Linux; U; Android 15; Pixel 9)";
    return config;
}

const std::string kUsername = "qobuz-re-test@example.invalid";
const std::string kRawPassword = "invalid-password-test-123";
const std::string kPasswordHash = "f9fbad9c4c6ec2d3433bb2efaf7e5084";
const std::string kAppSecret = "e79f8b9be485692b0e5f9dd895826368";
const std::string kLoginSuccessJson = R"({
  "status":"success",
  "user":{"id":"u-1","email":"qobuz-re-test@example.invalid","login":"tester",
          "display_name":"Tester","country_code":"US","language_code":"en",
          "zone":"US","store":"us"},
  "oauth2":{"token_type":"Bearer","access_token":"access-1",
            "refresh_token":"refresh-1","expires_in":3600}
})";
const std::string kSessionInfos = "AAECAwQFBgcICQoLDA0ODw.cW9idXotdGVzdC1pbmZv";
const std::string kSessionJson = R"({
  "session_id":"session-1",
  "profile":"qbz-1",
  "infos":"AAECAwQFBgcICQoLDA0ODw.cW9idXotdGVzdC1pbmZv",
  "expires_at":1798832000
})";
const std::int64_t kFixedTime = 1798830753;

void test_signing_models_and_lyrics() {
    CHECK_EQ(md5_hex(kRawPassword), kPasswordHash);
    const std::vector<NameValue> query = {
        {"username", kUsername},
        {"password", kPasswordHash},
    };
    CHECK_EQ(canonical_signing_string("GET", "oauth2/login", query, {},
                                      kFixedTime, kAppSecret),
             std::string("oauth2loginpassword") + kPasswordHash +
                 "username" + kUsername + "1798830753" + kAppSecret);
    CHECK_EQ(compute_request_signature("GET", "oauth2/login", query, {},
                                       kFixedTime, kAppSecret),
             std::string("624bb7be67e3f4206013607f19b0549f"));

    const Json lyrics_json = Json::parse(R"({
      "album_id":"al-1","track_id":"tr-1","translation_langs":["fr"],
      "original":{"type":"wsync","lang":"en",
        "lines":[{"line":"Hello world","start":100,"end":900,
                  "words":[{"word":"Hello","start":100,"end":400},
                           {"word":"world","start":450,"end":900}]}],
        "words":[{"word":"solo","start":1,"end":2}]},
      "translation":{"type":"plain","lang":"fr",
                     "lines":[{"line":"Bonjour le monde"}]},
      "writers":"A. Writer",
      "publishers":[{"zones":["US"],"copyright":"US copyright"},
                    {"zones":["WW"],"copyright":"WW copyright"}]
    })");
    const LyricsResponse response = parse_lyrics_response(lyrics_json);
    CHECK_EQ(response.album_id, std::string("al-1"));
    CHECK(response.original && response.original->lines.size() == 1);
    CHECK_EQ(response.original->lines[0].words.size(), std::size_t(2));
    const auto us = select_lyrics(response, "US", "en");
    CHECK(us.has_value());
    CHECK_EQ(us->copyright, std::string("US copyright"));
    CHECK(!us->translation_available);
    const auto fr = select_lyrics(response, "FR", "fr");
    CHECK(fr.has_value());
    CHECK_EQ(fr->copyright, std::string("WW copyright"));
    CHECK(fr->translation_available);

    LyricsResponse no_original = response;
    no_original.original = std::nullopt;
    const auto fallback = select_lyrics(no_original, "US", "fr");
    CHECK(fallback && fallback->document.type == "plain");

    LyricsResponse no_publisher = response;
    no_publisher.publishers = {LyricsPublisher{{"US", "WW"}, "both"},
                               LyricsPublisher{{"FR"}, "fr"}};
    CHECK(!select_lyrics(no_publisher, "US", "en").has_value());

    const LoginResponse numeric_id = parse_login_response(Json::parse(R"({
        "status":"success",
        "user":{"id":16388263,"country_code":"GB","language_code":"en"},
        "oauth2":{"access_token":"tok","refresh_token":"ref"}
      })"));
    CHECK(numeric_id.user && numeric_id.user->id == "16388263");

    const DashMediaDescriptor numeric_dash =
        parse_dash_media_descriptor(Json::parse(R"({
          "file_type":"full","track_id":9140031,"format_id":7,
          "audio_file_id":80945,"sampling_rate":88200,"bits_depth":24,
          "n_channels":2,"duration":369.61455782312925,"n_samples":32600004,
          "mime_type":"audio/mp4; codecs=\"flac\"",
          "url_template":"https://example.test/$SEGMENT$","n_segments":37,
          "key_id":"key-id","key":"k","blob":"b"
        })"));
    CHECK_EQ(numeric_dash.track_id, std::string("9140031"));
    CHECK_EQ(numeric_dash.audio_file_id.value_or(""), std::string("80945"));
    CHECK(numeric_dash.duration.rfind("369.614", 0) == 0);

    PreviewMediaFiles files;
    files.track_id = "42";
    files.previews = {{5, 30, "u5", "audio/mpeg"},
                      {6, 30, "u6", "audio/flac"},
                      {7, 30, "u7", "audio/flac"}};
    const auto selected = select_preview_file(files, 6);
    CHECK(selected && selected->format_id == 6 && selected->url == "u6");
    CHECK(!select_preview_file(files, 4).has_value());
}

std::string encrypted_key_for_session() {
    const Bytes session_key = derive_session_key(kAppSecret, kSessionInfos);
    const std::string secret_hex = "00112233445566778899aabbccddeeff";
    const Bytes raw_secret = hex_bytes(secret_hex);
    const Bytes iv = hex_bytes("0102030405060708090a0b0c0d0e0f10");
    const Bytes ciphertext =
        aes_cbc_encrypt_pkcs7(view(session_key), view(iv), view(raw_secret));
    return "kid." + base64url_encode(view(ciphertext)) + "." +
           base64url_encode(view(iv));
}

std::string full_media_json(const std::string &encrypted_key) {
    return R"({
      "file_type":"full","track_id":"12345","format_id":27,
      "audio_file_id":"file-1","sampling_rate":192000,"bits_depth":24,
      "n_channels":2,"duration":"123.45","n_samples":5000000,
      "mime_type":"audio/flac; codecs=\"flac\"",
      "url_template":"https://cdn.example/seg?s=$SEGMENT$",
      "n_segments":3,"key_id":"kid","key":")" +
           encrypted_key + R"(","blob":"tracking-blob"
    })";
}

void test_client_login_refresh_and_headers() {
    MockTransport transport;
    transport.push(200, kLoginSuccessJson);
    QobuzClient client(transport, test_config(), [] { return kFixedTime; });
    const LoginResponse login = client.login(kUsername, kRawPassword);
    CHECK_EQ(login.status, std::string("success"));
    CHECK(login.tokens && login.tokens->access_token == "access-1");
    CHECK(login.tokens->refresh_token == "refresh-1");
    CHECK(client.user() && client.user()->country_code == "US");

    CHECK_EQ(transport.requests.size(), std::size_t(1));
    const HttpRequest &req = transport.requests[0];
    CHECK_EQ(req.method, std::string("GET"));
    CHECK(req.url.rfind("https://www.qobuz.com/api.json/0.2/oauth2/login?", 0) == 0);
    const auto query = parse_url_query(req.url);
    CHECK_EQ(query_string(query, "username"), kUsername);
    CHECK_EQ(query_string(query, "password"), kPasswordHash);
    CHECK_EQ(query_string(query, "app_id"), std::string("312369995"));
    CHECK_EQ(query_string(query, "request_ts"), std::string("1798830753"));
    CHECK_EQ(query_string(query, "request_sig"),
             std::string("624bb7be67e3f4206013607f19b0549f"));
    CHECK(!has_query(query, "strong_auth_needed"));
    CHECK_EQ(header_value(req, "X-Device-Platform"), std::string("android"));
    CHECK_EQ(header_value(req, "X-Device-Model"), std::string("Pixel 9"));
    CHECK_EQ(header_value(req, "X-Device-Os-Version"), std::string("15"));
    CHECK_EQ(header_value(req, "X-Device-Manufacturer-Id"),
             std::string("11111111-2222-3333-4444-555555555555"));
    CHECK_EQ(header_value(req, "X-App-Version"), std::string("10.4.0.0"));
    CHECK_EQ(header_value(req, "User-Agent"),
             std::string("Dalvik/2.1.0 (Linux; U; Android 15; Pixel 9) "
                         "QobuzMobileAndroid/10.4.0.0-b26122209"));
    CHECK(header_value(req, "Authorization").empty());

    transport.push(200, R"({"token_type":"Bearer","access_token":"access-2",
                           "refresh_token":"refresh-2","expires_in":7200})");
    const OAuthTokens refreshed = client.refresh_tokens();
    CHECK_EQ(refreshed.access_token, std::string("access-2"));
    CHECK(client.tokens() && client.tokens()->refresh_token == "refresh-2");
    const HttpRequest &refresh_req = transport.requests[1];
    CHECK_EQ(refresh_req.method, std::string("POST"));
    const auto refresh_query = parse_url_query(refresh_req.url);
    CHECK_EQ(query_string(refresh_query, "app_id"), std::string("312369995"));
    CHECK(!has_query(refresh_query, "request_ts"));
    CHECK(!has_query(refresh_query, "request_sig"));
    CHECK_EQ(refresh_req.body,
             std::string("client_id=312369995&client_secret="
                         "828193befd12dc579e9cc1d402d3be1e&refresh_token=refresh-1"
                         "&grant_type=refresh_token"));
    CHECK_EQ(header_value(refresh_req, "Content-Type"),
             std::string("application/x-www-form-urlencoded"));
    CHECK_EQ(header_value(refresh_req, "Authorization"),
             std::string("Bearer access-1"));
}

void test_session_and_token_refresh() {
    MockTransport transport;
    transport.push(200, kSessionJson);
    QobuzClient client(transport, test_config(), [] { return kFixedTime; });
    client.set_tokens(OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const SessionInfo session = client.start_session();
    CHECK_EQ(session.session_id, std::string("session-1"));
    CHECK_EQ(session.info, kSessionInfos);
    CHECK(client.session().has_value());
    CHECK_EQ(transport.requests.size(), std::size_t(1));
    const HttpRequest &req = transport.requests[0];
    CHECK_EQ(req.method, std::string("POST"));
    const auto query = parse_url_query(req.url);
    CHECK_EQ(query_string(query, "request_sig"),
             compute_request_signature("POST", "session/start", {},
                                       {{"profile", "qbz-1"}}, kFixedTime,
                                       kAppSecret));
    CHECK_EQ(req.body, std::string("profile=qbz-1"));
    CHECK_EQ(header_value(req, "Authorization"), std::string("Bearer access-1"));

    // The shipped app wraps session/start in its token manager: an expired
    // access token must refresh and retry, not fail immediately.
    MockTransport refresh_transport;
    refresh_transport.push(401, R"({"message":"expired access token"})");
    refresh_transport.push(200, R"({
      "token_type":"Bearer","access_token":"access-new",
      "refresh_token":"refresh-new","expires_in":3600})");
    refresh_transport.push(200, kSessionJson);
    QobuzClient refresh_client(refresh_transport, test_config(),
                               [] { return kFixedTime; });
    refresh_client.set_tokens(
        OAuthTokens{"Bearer", "access-old", "refresh-old", 3600});
    const SessionInfo renewed = refresh_client.start_session();
    CHECK_EQ(renewed.session_id, std::string("session-1"));
    CHECK_EQ(refresh_client.tokens()->access_token, std::string("access-new"));
    CHECK_EQ(refresh_client.tokens()->refresh_token, std::string("refresh-new"));
    CHECK_EQ(refresh_transport.requests.size(), std::size_t(3));
    CHECK_EQ(refresh_transport.requests[0].method, std::string("POST"));
    CHECK_EQ(refresh_transport.requests[1].method, std::string("POST"));
    CHECK(refresh_transport.requests[1].url.find("oauth2/token?") !=
          std::string::npos);
    CHECK_EQ(header_value(refresh_transport.requests[2], "Authorization"),
             std::string("Bearer access-new"));
    CHECK_EQ(refresh_transport.requests[2].body, std::string("profile=qbz-1"));

    MockTransport unauth_transport;
    unauth_transport.push(
        401, R"({"message":"user authentication is required"})");
    QobuzClient unauth_client(unauth_transport, test_config(),
                              [] { return kFixedTime; });
    CHECK_THROWS_KIND(unauth_client.start_session(), ErrorKind::UserAuthRequired);
}

void test_client_file_url_and_retry() {
    MockTransport transport;
    transport.push(200, kSessionJson);
    transport.push(200, full_media_json(encrypted_key_for_session()));
    QobuzClient client(transport, test_config(), [] { return kFixedTime; });
    client.set_tokens(OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const MediaFileResult result = client.file_url("12345", 27, "stream");
    CHECK(std::holds_alternative<FullMediaFile>(result));
    const FullMediaFile &full = std::get<FullMediaFile>(result);
    CHECK_EQ(full.track_id, std::string("12345"));
    CHECK_EQ(full.format_id, 27);
    CHECK_EQ(full.bits_depth, 24);
    CHECK_EQ(full.sampling_rate, 192000);
    CHECK_EQ(full.segments_count, 3);
    CHECK_EQ(full.codec, std::string("flac"));
    CHECK_EQ(full.secret_key_hex,
             std::string("00112233445566778899aabbccddeeff"));
    CHECK_EQ(full.segment_url(1), std::string("https://cdn.example/seg?s=1"));
    CHECK_EQ(transport.requests.size(), std::size_t(2));
    const HttpRequest &file_req = transport.requests[1];
    const auto query = parse_url_query(file_req.url);
    CHECK_EQ(query_string(query, "track_id"), std::string("12345"));
    CHECK_EQ(query_string(query, "format_id"), std::string("27"));
    CHECK_EQ(query_string(query, "intent"), std::string("stream"));
    CHECK_EQ(query_string(query, "request_sig"),
             compute_request_signature(
                 "GET", "file/url",
                 {{"track_id", "12345"}, {"format_id", "27"}, {"intent", "stream"}},
                 {}, kFixedTime, kAppSecret));
    CHECK_EQ(header_value(file_req, "X-Session-Id"), std::string("session-1"));
    CHECK_EQ(header_value(file_req, "Authorization"),
             std::string("Bearer access-1"));

    MockTransport preview_transport;
    preview_transport.push(200, kSessionJson);
    preview_transport.push(200, R"({
      "file_type":"preview","track_id":"999",
      "preview":[
        {"format_id":5,"duration":30,"url":"https://cdn/p5","mime_type":"audio/mpeg"},
        {"format_id":6,"duration":30,"url":"https://cdn/p6","mime_type":"audio/flac"},
        {"format_id":7,"duration":30,"url":"https://cdn/p7","mime_type":"audio/flac"}
      ],"restrictions":[{"code":"subscription_required"}],"blob":"preview-blob"
    })");
    QobuzClient preview_client(preview_transport, test_config(),
                               [] { return kFixedTime; });
    preview_client.set_tokens(
        OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const MediaFileResult preview_result =
        preview_client.file_url("999", 6, "stream");
    CHECK(std::holds_alternative<PreviewMediaResult>(preview_result));
    const PreviewMediaResult &preview =
        std::get<PreviewMediaResult>(preview_result);
    CHECK_EQ(preview.format_id, 6);
    CHECK_EQ(preview.url, std::string("https://cdn/p6"));
    CHECK_EQ(preview.blob, std::string("preview-blob"));

    MockTransport unknown_transport;
    unknown_transport.push(200, kSessionJson);
    unknown_transport.push(200, R"({"file_type":"offline"})");
    QobuzClient unknown_client(unknown_transport, test_config(),
                               [] { return kFixedTime; });
    unknown_client.set_tokens(
        OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const MediaFileResult unknown = unknown_client.file_url("999", 5);
    CHECK(std::holds_alternative<UnknownMediaFile>(unknown));
    CHECK_EQ(std::get<UnknownMediaFile>(unknown).file_type,
             std::string("offline"));

    MockTransport retry_transport;
    retry_transport.push(200, kSessionJson);
    retry_transport.push(401,
                         R"({"message":"session authentication is required"})");
    retry_transport.push(200, kSessionJson);
    retry_transport.push(200, R"({"file_type":"preview","track_id":"1",
      "preview":[{"format_id":5,"duration":10,"url":"https://cdn/p5",
      "mime_type":"audio/mpeg"}],"blob":"b"})");
    QobuzClient retry_client(retry_transport, test_config(),
                             [] { return kFixedTime; });
    retry_client.set_tokens(OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const MediaFileResult retried = retry_client.file_url("1", 5);
    CHECK(std::holds_alternative<PreviewMediaResult>(retried));
    CHECK_EQ(retry_transport.requests.size(), std::size_t(4));
}

void test_catalog_refresh_lyrics_and_generic_requests() {
    MockTransport public_transport;
    public_transport.push(
        200, R"({"query":"test","albums":{"items":[{"id":"a1"}]}})");
    QobuzClient public_client(public_transport, test_config(),
                              [] { return kFixedTime; });
    const Json search = public_client.catalog_search("test", 1, 0);
    CHECK_EQ(search.at("query").as_string(), std::string("test"));
    const auto public_query = parse_url_query(public_transport.requests[0].url);
    CHECK_EQ(query_string(public_query, "app_id"), std::string("312369995"));
    CHECK(!has_query(public_query, "request_ts"));
    CHECK(header_value(public_transport.requests[0], "Authorization").empty());

    MockTransport refresh_transport;
    refresh_transport.push(401, R"({"message":"expired access token"})");
    refresh_transport.push(200, R"({
      "token_type":"Bearer","access_token":"access-new",
      "refresh_token":"refresh-new","expires_in":3600})");
    refresh_transport.push(200, R"({"query":"retry"})");
    QobuzClient refresh_client(refresh_transport, test_config(),
                               [] { return kFixedTime; });
    refresh_client.set_tokens(
        OAuthTokens{"Bearer", "access-old", "refresh-old", 3600});
    const Json retried = refresh_client.catalog_search("retry");
    CHECK_EQ(retried.at("query").as_string(), std::string("retry"));
    CHECK_EQ(refresh_transport.requests.size(), std::size_t(3));
    CHECK_EQ(header_value(refresh_transport.requests[2], "Authorization"),
             std::string("Bearer access-new"));

    const std::string lyrics_json = R"({
      "album_id":"al-9","track_id":"777","translation_langs":["fr"],
      "original":{"type":"lsync","lang":"en",
        "lines":[{"line":"Hello","start":0,"end":500},
                 {"line":"World","start":500,"end":1000}]},
      "translation":{"type":"plain","lang":"fr",
                     "lines":[{"line":"Bonjour"}]},
      "writers":"Writer",
      "publishers":[{"zones":["US"],"copyright":"US copyright"},
                    {"zones":["WW"],"copyright":"WW copyright"}]
    })";
    MockTransport lyrics_transport;
    lyrics_transport.push(200, R"({
      "track_id":"777","album_id":"al-9",
      "lyrics_url":"https://lyrics.example/track/777",
      "translation_requested":{"lyrics_url":"https://lyrics.example/track/777/fr","lang":"fr"}
    })");
    lyrics_transport.push(200, lyrics_json);
    QobuzClient lyrics_client(lyrics_transport, test_config(),
                              [] { return kFixedTime; });
    lyrics_client.set_tokens(
        OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const auto lyrics = lyrics_client.fetch_lyrics("777", std::string("fr"),
                                                   "US", "fr");
    CHECK(lyrics.selected.has_value());
    CHECK_EQ(lyrics.selected->copyright, std::string("US copyright"));
    CHECK(lyrics.selected->translation_available);
    CHECK_EQ(lyrics.selected->document.lines.size(), std::size_t(2));
    CHECK_EQ(lyrics_transport.requests.size(), std::size_t(2));
    CHECK_EQ(header_value(lyrics_transport.requests[1], "Authorization"), "");
    CHECK_EQ(header_value(lyrics_transport.requests[1], "X-App-Version"), "");

    MockTransport generic_transport;
    generic_transport.push(200, R"({"ok":true})");
    generic_transport.push(200, R"({})");
    QobuzClient generic_client(generic_transport, test_config(),
                               [] { return kFixedTime; });
    generic_client.set_tokens(
        OAuthTokens{"Bearer", "access-1", "refresh-1", 3600});
    const Json post = generic_client.post_json("track/getList",
                                               R"({"tracks_id":[1,2]})");
    CHECK(post.at("ok").as_bool());
    const HttpRequest &post_req = generic_transport.requests[0];
    CHECK_EQ(post_req.method, std::string("POST"));
    CHECK_EQ(post_req.body, std::string(R"({"tracks_id":[1,2]})"));
    CHECK_EQ(header_value(post_req, "Content-Type"),
             std::string("application/json"));
    generic_client.request("POST", "dynamic/suggest", {}, {},
                           R"({"limit":1})", true, true);
    const auto signed_json_query =
        parse_url_query(generic_transport.requests[1].url);
    CHECK(has_query(signed_json_query, "request_ts"));
    CHECK_EQ(query_string(signed_json_query, "request_sig"),
             compute_request_signature("POST", "dynamic/suggest", {}, {},
                                       kFixedTime, kAppSecret));

    MockTransport booklet_transport;
    booklet_transport.push(200, std::string("%PDF-1.7 booklet bytes"));
    QobuzClient booklet_client(booklet_transport, test_config(),
                               [] { return kFixedTime; });
    const AlbumDetails album = parse_album_details(Json::parse(R"({
      "id":"a1","goodies":[{"id":1,"url":"https://cdn.example.test/b.pdf",
        "original_url":"https://cdn.example.test/orig.pdf",
        "description":"d","name":"n","file_format_id":21}]})"));
    const auto booklet = booklet_client.download_booklet(album);
    CHECK_EQ(booklet.goody_id, std::string("1"));
    CHECK_EQ(booklet.source_field, std::string("url"));
    CHECK_EQ(string_from_bytes(view(booklet.pdf)),
             std::string("%PDF-1.7 booklet bytes"));
}

void test_security_and_validation_seams() {
    MockTransport transport;
    ClientConfig config = test_config();
    config.base_url = "http://www.qobuz.com/api.json/0.2/";
    CHECK_THROWS_KIND(QobuzClient(transport, config), ErrorKind::Configuration);
    config = test_config();
    config.device.model = "Model\r\nX-Injected: 1";
    CHECK_THROWS_KIND(QobuzClient(transport, config), ErrorKind::Configuration);
    config = test_config();
    config.device.manufacturer_id = "id\nbad";
    CHECK_THROWS_KIND(QobuzClient(transport, config), ErrorKind::Configuration);

    CHECK_THROWS_KIND(
        parse_oauth_tokens(Json::parse(R"({
          "token_type":"Bearer","access_token":"bad\r\ntoken","refresh_token":"r"
        })")),
        ErrorKind::MalformedResponse);
    CHECK_THROWS_KIND(
        parse_session_info(Json::parse(R"({
          "session_id":"bad\r\nid","profile":"qbz-1","infos":"a.b","expires_at":1
        })")),
        ErrorKind::MalformedResponse);
    CHECK_THROWS_KIND(
        parse_lyrics_urls(Json::parse(R"({
          "track_id":"1","album_id":"a","lyrics_url":"http://lyrics.example/x"
        })")),
        ErrorKind::MalformedResponse);
    CHECK(!is_https_url("http://example.com/"));
    CHECK(!is_https_url("https://example.com/\r\n"));
    CHECK_THROWS_KIND(
        parse_preview_media_files(Json::parse(R"({
          "file_type":"preview","track_id":"1",
          "preview":[{"format_id":5,"duration":1,"url":"http://cdn.example/x",
                      "mime_type":"audio/mpeg"}],"blob":"b"
        })")),
        ErrorKind::MalformedResponse);

    MockTransport url_transport;
    url_transport.push(200, std::string("raw bytes"));
    QobuzClient url_client(url_transport, test_config(),
                           [] { return kFixedTime; });
    CHECK_THROWS_KIND(url_client.fetch_url("http://example.test/x"),
                      ErrorKind::MalformedResponse);
    const HttpResponse raw =
        url_client.fetch_url("https://cdn.example.test/file",
                             {{"Range", "bytes=0-1"}});
    CHECK_EQ(raw.status, 200);
    CHECK_EQ(header_value(url_transport.requests[0], "Range"),
             std::string("bytes=0-1"));
    CHECK(header_value(url_transport.requests[0], "Authorization").empty());
}

} // namespace

int main() {
    test_signing_models_and_lyrics();
    test_client_login_refresh_and_headers();
    test_session_and_token_refresh();
    test_client_file_url_and_retry();
    test_catalog_refresh_lyrics_and_generic_requests();
    test_security_and_validation_seams();
    return 0;
}
