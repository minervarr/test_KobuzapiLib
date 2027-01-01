// Service construction, official credential defaults, token/auth state,
// credential refresh/listener/env persistence and download cancellation.
#include <atomic>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "check.hh"
#include "api/curl_http.hh"
#include "api/service.hh"
#include "core/credentials.hh"
#include "download/download.hh"

static std::string slurp(const std::filesystem::path &p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    const std::filesystem::path work = argv[1];
    std::filesystem::create_directories(work);

    // Empty credentials fall back to the official application constants.
    auto built = kb::QobuzApiService::with_credentials({});
    CHECK(built.ok());
    auto svc = built.take();
    CHECK_EQ(svc.app_id(), std::string(kb::kOfficialAppId));
    CHECK_EQ(svc.app_secret(), std::string(kb::kOfficialAppSecret));
    CHECK_EQ(svc.oauth_secret(), std::string(kb::kOfficialOAuthSecret));
    CHECK_EQ(svc.base_url(), std::string(kb::kOfficialBaseUrl));
    CHECK(!svc.is_authenticated());
    CHECK(!svc.require_auth_token().ok());
    CHECK(svc.require_auth_token().error().code == kb::ErrorCode::Authentication);
    CHECK(!svc.tokens().has_value());

    // HTTP clients exist and direct request auth snapshots credentials.
    (void)svc.http_client();
    auto auth = svc.request_auth("token123");
    CHECK_EQ(auth.app_id, std::string(kb::kOfficialAppId));
    CHECK_EQ(auth.user_auth_token, std::string("token123"));
    (void)svc.cdn_client();

    // set_auth_token marks the service authenticated.
    svc.set_auth_token("access-token");
    CHECK(svc.is_authenticated());
    auto token = svc.require_auth_token();
    CHECK(token.ok());
    CHECK_EQ(token.value(), std::string("access-token"));
    auto toks = svc.tokens();
    CHECK(toks && toks->access_token == "access-token");

    kb::OAuthTokens modern;
    modern.access_token = "access2";
    modern.refresh_token = "refresh2";
    modern.expires_in = 3600;
    svc.set_tokens(modern);
    auto roundtrip = svc.tokens();
    CHECK(roundtrip && roundtrip->access_token == "access2" &&
          roundtrip->refresh_token == "refresh2" &&
          roundtrip->expires_in == 3600);
    svc.clear_session(); // does not wipe tokens

    // Invalid base URL is rejected during construction.
    kb::QobuzApiService::Config bad_url;
    bad_url.base_url = "http://insecure.example";
    auto bad = kb::QobuzApiService::with_credentials(bad_url);
    CHECK(!bad.ok());
    CHECK(bad.error().code == kb::ErrorCode::Initialization);

    // create() loads explicit credentials from .env.
    const auto env = work / "service.env";
    {
        std::ofstream out(env);
        out << "QOBUZ_APP_ID=custom_id\nQOBUZ_APP_SECRET=custom_secret\n";
    }
    kb::QobuzApiService::Config env_cfg;
    env_cfg.env_path = env.u8string();
    auto created = kb::QobuzApiService::create(env_cfg);
    CHECK(created.ok());
    CHECK_EQ(created.value().app_id(), std::string("custom_id"));
    CHECK_EQ(created.value().app_secret(), std::string("custom_secret"));
    CHECK_EQ(created.value().oauth_secret(), std::string(kb::kOfficialOAuthSecret));

    // refresh_app_credentials adopts official values, persists them and
    // notifies the listener.
    const auto env2 = work / "refresh.env";
    {
        std::ofstream out(env2);
        out << "QOBUZ_APP_ID=old\nQOBUZ_APP_SECRET=oldsecret\n";
    }
    kb::QobuzApiService::Config cfg;
    cfg.app_id = "old";
    cfg.app_secret = "oldsecret";
    cfg.env_path = env2.u8string();
    auto custom = kb::QobuzApiService::with_credentials(cfg);
    CHECK(custom.ok());
    std::string heard_id, heard_secret;
    int calls = 0;
    custom.value().set_credentials_listener([&](const std::string &id,
                                                 const std::string &secret) {
        heard_id = id;
        heard_secret = secret;
        ++calls;
    });
    CHECK(custom.value().refresh_app_credentials().ok());
    CHECK_EQ(calls, 1);
    CHECK_EQ(heard_id, std::string(kb::kOfficialAppId));
    CHECK_EQ(heard_secret, std::string(kb::kOfficialAppSecret));
    CHECK_EQ(custom.value().app_id(), std::string(kb::kOfficialAppId));
    CHECK_EQ(custom.value().app_secret(), std::string(kb::kOfficialAppSecret));
    const std::string env_text = slurp(env2);
    CHECK(env_text.find("QOBUZ_APP_ID=" + std::string(kb::kOfficialAppId)) !=
          std::string::npos);
    CHECK(env_text.find("QOBUZ_APP_SECRET=" +
                        std::string(kb::kOfficialAppSecret)) != std::string::npos);

    // authenticate_with_getter reports missing credentials without network.
    auto missing = svc.authenticate_with_getter(
        [](const char *) -> std::optional<std::string> { return std::nullopt; });
    CHECK(!missing.ok());
    CHECK(missing.error().code == kb::ErrorCode::Authentication);

    // refresh_tokens without a refresh token fails cleanly without network.
    auto fresh = kb::QobuzApiService::with_credentials({});
    CHECK(fresh.ok());
    auto no_refresh = fresh.value().refresh_tokens();
    CHECK(!no_refresh.ok());
    CHECK(no_refresh.error().code == kb::ErrorCode::Authentication);

    // Bounded HTTP client rejects non-HTTPS URLs and malformed headers/body
    // without invoking the network, and honors pre-existing cancellation.
    {
        kb::CurlHttpClient http({});
        auto insecure = http.request("GET", "http://example.com/", {}, "");
        CHECK(!insecure.ok() && insecure.error().code == kb::ErrorCode::InvalidParameter);
        auto bad_method = http.request("PUT", "https://example.com/", {}, "");
        CHECK(!bad_method.ok());
        auto get_body = http.request("GET", "https://example.com/", {}, "x");
        CHECK(!get_body.ok());
        auto bad_header = http.request("GET", "https://example.com/", {"X: a\r\nb"}, "");
        CHECK(!bad_header.ok());
        auto bad_service_url = svc.cdn_get("http://example.com/");
        CHECK(!bad_service_url.ok());

        std::atomic<bool> already_canceled{true};
        auto canceled_http = http.request("GET", "https://example.com/", {}, "",
                                          &already_canceled);
        CHECK(!canceled_http.ok() &&
              canceled_http.error().code == kb::ErrorCode::Canceled);
        auto canceled_cdn = svc.cdn_get("https://example.com/", {},
                                        &already_canceled);
        CHECK(!canceled_cdn.ok() &&
              canceled_cdn.error().code == kb::ErrorCode::Canceled);
    }

    // Device header/User-Agent configuration is validated on construction.
    {
        kb::QobuzApiService::Config bad_device;
        bad_device.device_model = "Model\r\nX-Injected: 1";
        auto bad_device_result = kb::QobuzApiService::with_credentials(bad_device);
        CHECK(!bad_device_result.ok());
        CHECK(bad_device_result.error().code == kb::ErrorCode::Initialization);

        kb::QobuzApiService::Config with_device;
        with_device.device_model = "Pixel 9";
        with_device.device_os_version = "15";
        with_device.device_manufacturer_id =
            "11111111-2222-3333-4444-555555555555";
        with_device.user_agent_prefix =
            "Dalvik/2.1.0 (Linux; U; Android 15; Pixel 9)";
        auto configured = kb::QobuzApiService::with_credentials(with_device);
        CHECK(configured.ok());
    }

    // String-ID favorites validate without network; alphanumeric album IDs
    // are supported like the official favorite/create and favorite/delete.
    {
        auto invalid_type = svc.add_user_favorites(
            std::vector<std::string>{"ktgyd5p65lhrn"}, "bogus");
        CHECK(!invalid_type.ok() &&
              invalid_type.error().code == kb::ErrorCode::InvalidParameter);
        auto empty_ids = svc.delete_user_favorites(
            std::vector<std::string>{}, "albums");
        CHECK(!empty_ids.ok() &&
              empty_ids.error().code == kb::ErrorCode::InvalidParameter);
    }

    // Download cancellation before any network access and partial detection.
    std::atomic<bool> cancel{true};
    kb::DownloadOptions opts;
    opts.cancel = &cancel;
    auto cancelled = kb::download_track(svc, 1, 27, work.u8string(), opts);
    CHECK(!cancelled.ok());
    CHECK(cancelled.error().code == kb::ErrorCode::Canceled);
    const auto partial = work / "partial.bin";
    std::filesystem::remove(partial);
    CHECK(!kb::detect_partial_file(partial.u8string()).has_value());
    { std::ofstream out(partial, std::ios::binary); out << "abc"; }
    auto size = kb::detect_partial_file(partial.u8string());
    CHECK(size && *size == 3);
    return 0;
}
