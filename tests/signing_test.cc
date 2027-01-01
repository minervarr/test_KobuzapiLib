// signing.hh: current Qobuz canonical string and MD5 signature.
#include <string>
#include <utility>
#include <vector>

#include "check.hh"
#include "core/signing.hh"

int main() {
    // Observed-style login example, computed independently with Python hashlib.
    kb::Params login_query{{"username", "user@example.com"},
                           {"password", "5f4dcc3b5aa765d61d8327deb882cf99"}};
    const std::string login_canon = kb::canonical_signing_string(
        "GET", "/oauth2/login", login_query, {}, 1700000000, "SECRET");
    CHECK_EQ(login_canon,
             std::string("oauth2loginpassword5f4dcc3b5aa765d61d8327deb882cf99"
                         "usernameuser@example.com1700000000SECRET"));
    CHECK_EQ(kb::compute_request_signature("GET", "/oauth2/login", login_query,
                                           {}, 1700000000, "SECRET"),
             std::string("6f6230b73b3f07b0f556b48475141220"));

    // Query parameters sort alphabetically; method/endpoint path has no slash.
    kb::Params search_query{{"query", "miles davis"}, {"limit", "20"}};
    CHECK_EQ(kb::compute_request_signature("GET", "/album/search", search_query,
                                           {}, 1700000000, "SECRET"),
             std::string("32882a1520f421a3385ead9002e586fa"));

    // POST form entries join the sorted list with query entries.
    kb::Params session_form{{"profile", "qbz-1"}};
    CHECK_EQ(kb::canonical_signing_string("POST", "session/start", {},
                                          session_form, 1700000000, "SECRET"),
             std::string("sessionstartprofileqbz-11700000000SECRET"));
    CHECK_EQ(kb::compute_request_signature("POST", "session/start", {},
                                           session_form, 1700000000, "SECRET"),
             std::string("6b5134507584c4327f17e6ae77c177ad"));

    // Duplicate query names keep the first value in the signature.
    kb::Params duplicate{{"track_id", "1"}, {"track_id", "2"}};
    CHECK_EQ(kb::canonical_signing_string("GET", "track/lyricsUrl", duplicate,
                                          {}, 1700000000, "SECRET"),
             std::string("tracklyricsUrltrack_id11700000000SECRET"));
    CHECK_EQ(kb::compute_request_signature("GET", "track/lyricsUrl", duplicate,
                                           {}, 1700000000, "SECRET"),
             std::string("141129daeaeb1bd96aff48da82638360"));

    // Path segments are percent-decoded before concatenation (not + as space);
    // query values are logical decoded strings.
    kb::Params empty;
    CHECK_EQ(kb::canonical_signing_string("GET", "foo/bar%20baz/qux", empty,
                                          empty, 1700000000, "SECRET"),
             std::string("foobar bazqux1700000000SECRET"));
    CHECK_EQ(kb::compute_request_signature("GET", "foo/bar%20baz/qux", empty,
                                           empty, 1700000000, "SECRET"),
             std::string("0903935f1385d6172fdeea91c12ca630"));

    // Percent encoding / decoding and HTTPS URL validation.
    CHECK_EQ(kb::percent_encode("a b+c/é", false),
             std::string("a%20b%2Bc%2F%C3%A9"));
    CHECK_EQ(kb::percent_encode("a b", true), std::string("a+b"));
    CHECK_EQ(kb::percent_decode("a%20b+c", true), std::string("a b c"));
    CHECK_EQ(kb::percent_decode("a+b", false), std::string("a+b"));
    CHECK(kb::is_https_url("https://www.qobuz.com/api.json/0.2"));
    CHECK(!kb::is_https_url("http://www.qobuz.com/"));
    CHECK(!kb::is_https_url("https:///bad"));
    CHECK(!kb::is_https_url("https://example.com/\n"));

    // Legacy flat helper uses the same canonical algorithm with timestamp 0.
    kb::Params flat{{"query", "miles davis"}, {"limit", "20"}};
    CHECK_EQ(kb::sign_request("GET", "/album/search", flat, "SECRET"),
             kb::compute_request_signature("GET", "/album/search", flat, {}, 0,
                                           "SECRET"));
    CHECK_EQ(flat.front().first, std::string("query")); // not reordered
    return 0;
}
