// core/credentials: .env parse/load/save and official constants (no network).
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include "check.hh"
#include "core/credentials.hh"

static void write(const std::string &p, const std::string &c) {
    std::ofstream(p, std::ios::binary | std::ios::trunc) << c;
}
static std::string read(const std::string &p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    std::filesystem::create_directories(argv[1]);
    const std::string dir = argv[1];
    const std::string env = dir + "/test.env";

    // Missing file: parse_env_file errors, load_app_credentials yields "none".
    std::filesystem::remove(env);
    CHECK(!kb::parse_env_file(env).ok());
    auto none = kb::load_app_credentials(env);
    CHECK(none.ok());
    CHECK(!none.value().has_value());

    // Parsing: comments/blank lines skipped, quotes stripped, other keys kept.
    write(env,
          "# comment\n\nOTHER=keep\nQOBUZ_APP_ID=\"id123\"\n"
          "QOBUZ_APP_SECRET='sec456'\n");
    auto pairs = kb::parse_env_file(env);
    CHECK(pairs.ok());
    CHECK_EQ(pairs.value().size(), size_t(3));
    auto creds = kb::load_app_credentials(env);
    CHECK(creds.ok() && creds.value().has_value());
    CHECK_EQ(creds.value()->first, std::string("id123"));
    CHECK_EQ(creds.value()->second, std::string("sec456"));

    // Only one of the two keys, or empty values, yields "none".
    write(env, "QOBUZ_APP_ID=only\n");
    CHECK(!kb::load_app_credentials(env).value().has_value());
    write(env, "QOBUZ_APP_ID=\nQOBUZ_APP_SECRET=secret\n");
    CHECK(!kb::load_app_credentials(env).value().has_value());

    // Save preserves unrelated lines, replaces commented placeholder, appends
    // the missing key and makes the file owner-only.
    write(env, "OTHER=keep\n# QOBUZ_APP_ID=\n");
    CHECK(kb::save_app_credentials(env, "newid", "newsecret").ok());
    std::string out = read(env);
    CHECK(out.find("OTHER=keep") != std::string::npos);
    CHECK(out.find("QOBUZ_APP_ID=newid") != std::string::npos);
    CHECK(out.find("QOBUZ_APP_SECRET=newsecret") != std::string::npos);
    CHECK(out.find("# QOBUZ_APP_ID=") == std::string::npos);
    auto again = kb::load_app_credentials(env);
    CHECK(again.value().has_value() && again.value()->first == "newid");
    auto perms = std::filesystem::status(env).permissions();
    CHECK((perms & std::filesystem::perms::owner_read) !=
          std::filesystem::perms::none);
    CHECK((perms & std::filesystem::perms::owner_write) !=
          std::filesystem::perms::none);

    // Official Qobuz application constants (current 10.4.0.0 generation).
    CHECK_EQ(std::string(kb::kOfficialAppId), std::string("312369995"));
    CHECK_EQ(std::string(kb::kOfficialAppSecret),
             std::string("e79f8b9be485692b0e5f9dd895826368"));
    CHECK_EQ(std::string(kb::kOfficialOAuthSecret),
             std::string("828193befd12dc579e9cc1d402d3be1e"));
    CHECK_EQ(std::string(kb::kOfficialBaseUrl),
             std::string("https://www.qobuz.com/api.json/0.2"));
    return 0;
}
