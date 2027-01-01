// JNI bridge for io.nava.kobuzapi.Kobuzapi.
//
// Conventions: no exceptions cross the boundary; failures return null/false/0
// and store a message retrievable via getLastError() (thread-local). Search
// and browse calls return raw Qobuz API JSON for the Java side to parse.
// Download progress is exposed by polling getProgress().

#include <jni.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include <arc/json.hh>
#include "api/service.hh"
#include "core/errors.hh"
#include "download/download.hh"

namespace {

thread_local std::string g_last_error;

struct ServiceHandle {
    kb::QobuzApiService service;
    std::atomic<bool> cancel{false};

    std::mutex progress_mutex;
    int progress_track = 0;
    uint64_t progress_downloaded = 0;
    uint64_t progress_total = 0;

    explicit ServiceHandle(kb::QobuzApiService svc) : service(std::move(svc)) {}
};

ServiceHandle *handle_of(jlong h) { return reinterpret_cast<ServiceHandle *>(h); }

std::string jstr(JNIEnv *env, jstring js) {
    if (!js) return {};
    const char *cs = env->GetStringUTFChars(js, nullptr);
    std::string s(cs ? cs : "");
    if (cs) env->ReleaseStringUTFChars(js, cs);
    return s;
}

jstring jnew(JNIEnv *env, const std::string &s) { return env->NewStringUTF(s.c_str()); }

void set_error(const kb::Error &e) { g_last_error = e.message; }
void set_exception_error(const std::exception &e) { g_last_error = e.what(); }
void set_unknown_error() { g_last_error = "unknown native error"; }

kb::DownloadOptions make_options(ServiceHandle *h, jboolean embed_metadata,
                                 jint concurrency) {
    kb::DownloadOptions options;
    if (embed_metadata) options.metadata = kb::MetadataConfig();
    if (concurrency > 0) options.concurrency = concurrency;
    options.cancel = &h->cancel;
    options.progress = [h](int track_id, uint64_t downloaded, uint64_t total) {
        std::lock_guard<std::mutex> lock(h->progress_mutex);
        h->progress_track = track_id;
        h->progress_downloaded = downloaded;
        h->progress_total = total;
    };
    return options;
}

jobjectArray to_string_array(JNIEnv *env, const std::vector<std::string> &v) {
    jclass string_class = env->FindClass("java/lang/String");
    if (!string_class) return nullptr;
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(v.size()),
                                           string_class, nullptr);
    if (!arr) return nullptr;
    for (jsize i = 0; i < static_cast<jsize>(v.size()); ++i) {
        jstring s = jnew(env, v[i]);
        if (!s) break;
        env->SetObjectArrayElement(arr, i, s);
        env->DeleteLocalRef(s);
    }
    env->DeleteLocalRef(string_class);
    return arr;
}

std::string file_url_to_json(const kb::FileUrl &f) {
    arc::json::Value j = arc::json::Value::object();
    if (f.track_id) j["track_id"] = *f.track_id;
    if (f.url) j["url"] = *f.url;
    if (f.format_id) j["format_id"] = *f.format_id;
    if (f.mime_type) j["mime_type"] = *f.mime_type;
    if (f.duration) j["duration"] = *f.duration;
    if (f.sampling_rate) j["sampling_rate"] = *f.sampling_rate;
    if (f.bit_depth) j["bit_depth"] = *f.bit_depth;
    if (f.file_type) j["file_type"] = *f.file_type;
    if (f.url_template) j["url_template"] = *f.url_template;
    if (f.segments_count) j["segments_count"] = *f.segments_count;
    if (f.channels_count) j["channels_count"] = *f.channels_count;
    if (f.codec) j["codec"] = *f.codec;
    if (f.secret_key_hex) j["secret_key_hex"] = *f.secret_key_hex;
    if (f.audio_file_id) j["audio_file_id"] = *f.audio_file_id;
    if (f.blob) j["blob"] = *f.blob;
    return j.dump();
}

jlong create_handle(JNIEnv *env, jstring jAppId, jstring jAppSecret,
                    jstring jCaBundlePath, jstring jEnvPath,
                    jstring jDeviceModel, jstring jDeviceOsVersion,
                    jstring jDeviceManufacturerId, jstring jUserAgentPrefix) {
    try {
        kb::QobuzApiService::Config config;
        config.app_id = jstr(env, jAppId);
        config.app_secret = jstr(env, jAppSecret);
        config.ca_bundle_path = jstr(env, jCaBundlePath);
        config.env_path = jstr(env, jEnvPath);
        config.device_model = jstr(env, jDeviceModel);
        config.device_os_version = jstr(env, jDeviceOsVersion);
        config.device_manufacturer_id = jstr(env, jDeviceManufacturerId);
        config.user_agent_prefix = jstr(env, jUserAgentPrefix);

        auto service = kb::QobuzApiService::create(std::move(config));
        if (!service.ok()) {
            set_error(service.error());
            return 0;
        }
        return reinterpret_cast<jlong>(new ServiceHandle(service.take()));
    } catch (const std::exception &e) {
        set_exception_error(e);
        return 0;
    } catch (...) {
        set_unknown_error();
        return 0;
    }
}

} // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_getLastError(JNIEnv *env, jclass) {
    return jnew(env, g_last_error);
}

JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_version(JNIEnv *env, jclass) {
    return jnew(env, "qobuzapi-android 2.1.0 (current Qobuz protocol 10.4.0.0)");
}

// app_id/app_secret may be empty: then credentials come from envPath's .env,
// else the official Qobuz Android 10.4.0.0 constants.
JNIEXPORT jlong JNICALL
Java_io_nava_kobuzapi_Kobuzapi_create(JNIEnv *env, jclass, jstring jAppId,
                                      jstring jAppSecret, jstring jCaBundlePath,
                                      jstring jEnvPath) {
    return create_handle(env, jAppId, jAppSecret, jCaBundlePath, jEnvPath,
                         nullptr, nullptr, nullptr, nullptr);
}

// Same as create(), plus the official device headers/User-Agent prefix.
JNIEXPORT jlong JNICALL
Java_io_nava_kobuzapi_Kobuzapi_createWithDevice(
    JNIEnv *env, jclass, jstring jAppId, jstring jAppSecret,
    jstring jCaBundlePath, jstring jEnvPath, jstring jDeviceModel,
    jstring jDeviceOsVersion, jstring jDeviceManufacturerId,
    jstring jUserAgentPrefix) {
    return create_handle(env, jAppId, jAppSecret, jCaBundlePath, jEnvPath,
                         jDeviceModel, jDeviceOsVersion,
                         jDeviceManufacturerId, jUserAgentPrefix);
}

JNIEXPORT void JNICALL
Java_io_nava_kobuzapi_Kobuzapi_destroy(JNIEnv *, jclass, jlong handle) {
    delete handle_of(handle);
}

// Returns the OAuth access token, or null on failure.
JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_login(JNIEnv *env, jclass, jlong handle, jstring jEmail,
                                     jstring jPassword) {
    try {
        auto *h = handle_of(handle);
        auto result = h->service.login(jstr(env, jEmail), jstr(env, jPassword));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return jnew(env, result.value().first);
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

// Returns the account country code (may be empty), or null on failure.
JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_loginWithToken(JNIEnv *env, jclass, jlong handle,
                                              jstring jUserId, jstring jToken) {
    try {
        auto *h = handle_of(handle);
        auto result = h->service.login_with_token(jstr(env, jUserId), jstr(env, jToken));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return jnew(env, result.value());
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

// Refreshes the OAuth token pair and returns the new access token, or null.
JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_refreshTokens(JNIEnv *env, jclass, jlong handle) {
    try {
        auto *h = handle_of(handle);
        auto result = h->service.refresh_tokens();
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return jnew(env, result.value().access_token);
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

// Persistable OAuth token state: {tokenType, accessToken, refreshToken,
// expiresInSeconds-or-empty}. Returns null when no token is stored.
JNIEXPORT jobjectArray JNICALL
Java_io_nava_kobuzapi_Kobuzapi_getTokens(JNIEnv *env, jclass, jlong handle) {
    try {
        auto *h = handle_of(handle);
        auto tokens = h->service.tokens();
        if (!tokens) return nullptr;
        std::vector<std::string> out = {
            tokens->token_type,
            tokens->access_token,
            tokens->refresh_token,
            tokens->expires_in ? std::to_string(*tokens->expires_in) : std::string(),
        };
        return to_string_array(env, out);
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

// Restores an OAuth token pair without a network round-trip. Pass
// expiresInSeconds < 0 when the stored value is unknown.
JNIEXPORT void JNICALL
Java_io_nava_kobuzapi_Kobuzapi_setTokens(JNIEnv *env, jclass, jlong handle,
                                         jstring jTokenType, jstring jAccessToken,
                                         jstring jRefreshToken,
                                         jlong jExpiresInSeconds) {
    try {
        auto *h = handle_of(handle);
        kb::OAuthTokens tokens;
        tokens.token_type = jstr(env, jTokenType);
        if (tokens.token_type.empty()) tokens.token_type = "Bearer";
        tokens.access_token = jstr(env, jAccessToken);
        tokens.refresh_token = jstr(env, jRefreshToken);
        if (jExpiresInSeconds >= 0) {
            tokens.expires_in = static_cast<int64_t>(jExpiresInSeconds);
        }
        h->service.set_tokens(std::move(tokens));
    } catch (const std::exception &e) {
        set_exception_error(e);
    } catch (...) {
        set_unknown_error();
    }
}

JNIEXPORT void JNICALL
Java_io_nava_kobuzapi_Kobuzapi_setAuthToken(JNIEnv *env, jclass, jlong handle,
                                            jstring jToken) {
    try {
        handle_of(handle)->service.set_auth_token(jstr(env, jToken));
    } catch (...) {
    }
}

JNIEXPORT jboolean JNICALL
Java_io_nava_kobuzapi_Kobuzapi_isAuthenticated(JNIEnv *, jclass, jlong handle) {
    try {
        return handle_of(handle)->service.is_authenticated() ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

// Generic signed GET; returns the raw response JSON. Endpoint e.g.
// "/album/search", params as parallel key/value arrays.
JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_apiGet(JNIEnv *env, jclass, jlong handle, jstring jEndpoint,
                                      jobjectArray jKeys, jobjectArray jValues) {
    try {
        auto *h = handle_of(handle);

        kb::api::Params params;
        jsize n_keys = jKeys ? env->GetArrayLength(jKeys) : 0;
        jsize n_values = jValues ? env->GetArrayLength(jValues) : 0;
        for (jsize i = 0; i < n_keys && i < n_values; ++i) {
            auto jk = (jstring)env->GetObjectArrayElement(jKeys, i);
            auto jv = (jstring)env->GetObjectArrayElement(jValues, i);
            params.emplace_back(jstr(env, jk), jstr(env, jv));
            env->DeleteLocalRef(jk);
            env->DeleteLocalRef(jv);
        }

        auto token = h->service.require_auth_token();
        if (!token.ok()) {
            set_error(token.error());
            return nullptr;
        }
        auto result = kb::api::signed_get_raw(h->service.http_client(),
                                              h->service.base_url(),
                                              jstr(env, jEndpoint),
                                              std::move(params),
                                              h->service.request_auth(token.value()));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return jnew(env, result.value());
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

// Returns the current media descriptor as JSON (format, segments, template,
// media key, etc.) or null on failure.
JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_getTrackFileUrl(JNIEnv *env, jclass, jlong handle,
                                               jlong trackId, jint formatId) {
    try {
        auto *h = handle_of(handle);
        auto result = h->service.get_media_file(trackId, formatId, "stream");
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        kb::FileUrl f;
        if (const auto *full = std::get_if<kb::FullMediaFile>(&result.value())) {
            f.track_id = static_cast<int>(trackId);
            f.format_id = full->format_id;
            f.mime_type = full->mime_type;
            f.sampling_rate = static_cast<double>(full->sampling_rate);
            f.bit_depth = full->bits_depth;
            f.file_type = "full";
            f.url_template = full->url_template;
            f.segments_count = full->segments_count;
            f.channels_count = full->channels_count;
            f.codec = full->codec;
            f.secret_key_hex = full->secret_key_hex;
            f.audio_file_id = full->audio_file_id;
            f.blob = full->tracking_blob;
            if (!full->duration.empty()) {
                try { f.duration = std::stod(full->duration); } catch (...) {}
            }
        } else if (const auto *preview = std::get_if<kb::PreviewMediaResult>(&result.value())) {
            f.track_id = static_cast<int>(trackId);
            f.format_id = preview->format_id;
            f.mime_type = preview->mime_type;
            f.duration = static_cast<double>(preview->duration);
            f.url = preview->url;
            f.file_type = "preview";
            f.blob = preview->blob;
        } else {
            g_last_error = "unknown media descriptor";
            return nullptr;
        }
        return jnew(env, file_url_to_json(f));
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

JNIEXPORT jstring JNICALL
Java_io_nava_kobuzapi_Kobuzapi_downloadTrack(JNIEnv *env, jclass, jlong handle, jint trackId,
                                             jint formatId, jstring jOutputDir,
                                             jboolean embedMetadata) {
    try {
        auto *h = handle_of(handle);
        auto result = kb::download_track(h->service, trackId, formatId,
                                         jstr(env, jOutputDir),
                                         make_options(h, embedMetadata, 0));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return jnew(env, result.value());
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

JNIEXPORT jobjectArray JNICALL
Java_io_nava_kobuzapi_Kobuzapi_downloadAlbum(JNIEnv *env, jclass, jlong handle,
                                             jstring jAlbumId, jint formatId,
                                             jstring jOutputDir, jboolean embedMetadata,
                                             jint concurrency) {
    try {
        auto *h = handle_of(handle);
        auto result = kb::download_album(
            h->service, jstr(env, jAlbumId), formatId, jstr(env, jOutputDir),
            make_options(h, embedMetadata, concurrency));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return to_string_array(env, result.value());
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

JNIEXPORT jobjectArray JNICALL
Java_io_nava_kobuzapi_Kobuzapi_downloadPlaylist(JNIEnv *env, jclass, jlong handle,
                                                jstring jPlaylistId, jint formatId,
                                                jstring jOutputDir, jboolean embedMetadata,
                                                jint concurrency) {
    try {
        auto *h = handle_of(handle);
        auto result = kb::download_playlist(
            h->service, jstr(env, jPlaylistId), formatId, jstr(env, jOutputDir),
            make_options(h, embedMetadata, concurrency));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return to_string_array(env, result.value());
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

JNIEXPORT jobjectArray JNICALL
Java_io_nava_kobuzapi_Kobuzapi_downloadArtist(JNIEnv *env, jclass, jlong handle,
                                              jint artistId, jint formatId,
                                              jstring jOutputDir, jboolean embedMetadata,
                                              jint concurrency) {
    try {
        auto *h = handle_of(handle);
        auto result = kb::download_artist(
            h->service, artistId, formatId, jstr(env, jOutputDir),
            make_options(h, embedMetadata, concurrency));
        if (!result.ok()) {
            set_error(result.error());
            return nullptr;
        }
        return to_string_array(env, result.value());
    } catch (const std::exception &e) {
        set_exception_error(e);
        return nullptr;
    } catch (...) {
        set_unknown_error();
        return nullptr;
    }
}

JNIEXPORT void JNICALL
Java_io_nava_kobuzapi_Kobuzapi_cancelDownloads(JNIEnv *, jclass, jlong handle) {
    handle_of(handle)->cancel.store(true, std::memory_order_relaxed);
}

JNIEXPORT void JNICALL
Java_io_nava_kobuzapi_Kobuzapi_resetCancel(JNIEnv *, jclass, jlong handle) {
    handle_of(handle)->cancel.store(false, std::memory_order_relaxed);
}

// [trackId, downloadedBytes, totalBytes] of the most recent progress event.
JNIEXPORT jlongArray JNICALL
Java_io_nava_kobuzapi_Kobuzapi_getProgress(JNIEnv *env, jclass, jlong handle) {
    auto *h = handle_of(handle);
    jlong values[3];
    {
        std::lock_guard<std::mutex> lock(h->progress_mutex);
        values[0] = h->progress_track;
        values[1] = static_cast<jlong>(h->progress_downloaded);
        values[2] = static_cast<jlong>(h->progress_total);
    }
    jlongArray arr = env->NewLongArray(3);
    if (arr) env->SetLongArrayRegion(arr, 0, 3, values);
    return arr;
}

// Global API throttle; 0 disables (relies on 429 backoff).
JNIEXPORT void JNICALL
Java_io_nava_kobuzapi_Kobuzapi_setRequestsPerMinute(JNIEnv *, jclass, jint rpm) {
    kb::api::set_requests_per_minute(rpm > 0 ? static_cast<uint32_t>(rpm) : 0);
}

} // extern "C"
