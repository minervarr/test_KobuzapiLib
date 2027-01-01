// core/json: flexible deserialization helpers and parse_json error boundary (no network).
#include <string>

#include "check.hh"
#include "core/json.hh"

int main() {
    using json = arc::json::Value;
    // flexible_name: string, {"display"} object, or other scalar.
    CHECK_EQ(*kb::jsonu::flexible_name(json::parse(R"({"name":"Miles"})"), "name"), std::string("Miles"));
    CHECK_EQ(*kb::jsonu::flexible_name(json::parse(R"({"name":{"display":"Davis"}})"), "name"),
             std::string("Davis"));
    CHECK(!kb::jsonu::flexible_name(json::parse(R"({"name":null})"), "name").has_value());
    CHECK(!kb::jsonu::flexible_name(json::parse(R"({})"), "name").has_value());
    // flexible_string_id: number is stringified.
    CHECK_EQ(*kb::jsonu::flexible_string_id(json::parse(R"({"id":42})"), "id"), std::string("42"));
    CHECK_EQ(*kb::jsonu::flexible_string_id(json::parse(R"({"id":"x9"})"), "id"), std::string("x9"));

    // Models: Artist with object name and a URL-string picture (dropped).
    auto a = kb::parse_json<kb::Artist>(R"({"id":3,"name":{"display":"Bill Evans"},"picture":"http://x/y.jpg"})");
    CHECK(a.ok());
    CHECK_EQ(*a.value().id, 3);
    CHECK_EQ(*a.value().name, std::string("Bill Evans"));
    CHECK(!a.value().picture.has_value());

    // FileUrl: code can be a number.
    auto f = kb::parse_json<kb::FileUrl>(R"({"track_id":1,"url":"https://h/f","format_id":27,"code":404})");
    CHECK(f.ok());
    CHECK_EQ(*f.value().url, std::string("https://h/f"));
    CHECK_EQ(*f.value().code, std::string("404"));

    // Search response with pagination.
    auto s = kb::parse_json<kb::ArtistSearchResponse>(
        R"({"artists":{"items":[{"id":1,"name":"A"},{"id":2,"name":"B"}],"total":2,"limit":10,"offset":0}})");
    CHECK(s.ok());
    CHECK_EQ(s.value().artists.items->size(), size_t(2));
    CHECK_EQ(*s.value().artists.total, 2);

    // Modern Album fields: description, goodies and double sampling rates.
    auto album = kb::parse_json<kb::Album>(
        R"({"id":"abc","title":"T","maximum_sampling_rate":44.1,"description":"d","goodies":[{"id":25909,"url":"https://x/b.pdf","original_url":"https://x/o.pdf","name":"Booklet","file_format_id":21}]})");
    CHECK(album.ok());
    CHECK_EQ(*album.value().description, std::string("d"));
    CHECK(album.value().goodies && album.value().goodies->size() == 1);
    CHECK_EQ(*album.value().goodies->front().original_url, std::string("https://x/o.pdf"));
    CHECK_EQ(*album.value().goodies->front().file_format_id, 21);

    // Track modern fields and User country/login fields.
    auto track = kb::parse_json<kb::Track>(
        R"({"id":1,"title":"x","release_date_download":"2024-01-02","previewable":true,"purchasable":false})");
    CHECK(track.ok());
    CHECK_EQ(*track.value().release_date_download, std::string("2024-01-02"));
    CHECK(*track.value().previewable && !*track.value().purchasable);
    auto user = kb::parse_json<kb::User>(
        R"({"id":7,"country_code":"GB","language_code":"en","login":"me"})");
    CHECK(user.ok());
    CHECK_EQ(*user.value().country_code, std::string("GB"));
    CHECK_EQ(*user.value().login, std::string("me"));

    // UserFavorites: id endpoint uses arrays under plural keys; object
    // endpoint (albums.items) must not be misread as an id array.
    auto ids = kb::parse_json<kb::UserFavorites>(
        R"({"albums":["abc","def"],"artists":[1,2],"tracks":[3],"labels":[],"awards":[]})");
    CHECK(ids.ok());
    CHECK_EQ(ids.value().album_id_strings->size(), size_t(2));
    CHECK_EQ(ids.value().album_id_strings->front(), std::string("abc"));
    CHECK_EQ(ids.value().artist_ids->size(), size_t(2));
    CHECK_EQ(ids.value().track_ids->size(), size_t(1));
    auto fav_albums = kb::parse_json<kb::UserFavorites>(
        R"({"albums":{"items":[{"id":"abc","title":"A","artists":[]}],"total":1,"limit":10,"offset":0}})");
    CHECK(fav_albums.ok());
    CHECK(fav_albums.value().albums && fav_albums.value().albums->items &&
          fav_albums.value().albums->items->size() == 1);
    CHECK(!fav_albums.value().album_ids.has_value());

    // Modern FileUrl descriptor passthrough fields.
    auto descriptor = kb::parse_json<kb::FileUrl>(
        R"({"file_type":"full","track_id":9,"url_template":"https://x/$SEGMENT$","n_segments":26,"n_channels":2,"secret_key_hex":"00","blob":"b","format_id":7,"mime_type":"audio/mp4","sampling_rate":44100,"bit_depth":24})");
    CHECK(descriptor.ok());
    CHECK_EQ(*descriptor.value().file_type, std::string("full"));
    CHECK_EQ(*descriptor.value().segments_count, 26);
    CHECK_EQ(*descriptor.value().channels_count, 2);
    CHECK_EQ(*descriptor.value().blob, std::string("b"));

    // FullMediaFile::segment_url replaces every $SEGMENT$ occurrence.
    kb::FullMediaFile media;
    media.url_template = "https://cdn/$SEGMENT$/x?seg=$SEGMENT$";
    CHECK_EQ(media.segment_url(0), std::string("https://cdn/0/x?seg=0"));
    CHECK_EQ(media.segment_url(12), std::string("https://cdn/12/x?seg=12"));

    // Invalid JSON becomes an ApiResponseParse error; long bodies are truncated to 500 chars + "...".
    auto bad = kb::parse_json<kb::Artist>("not json");
    CHECK(!bad.ok());
    CHECK(bad.error().code == kb::ErrorCode::ApiResponseParse);
    auto longbad = kb::parse_json<kb::Artist>(std::string(600, 'x'));
    CHECK(!longbad.ok());
    CHECK(longbad.error().message.find(std::string(500, 'x') + "...") != std::string::npos);
    CHECK(longbad.error().message.find(std::string(501, 'x')) == std::string::npos);
    return 0;
}
