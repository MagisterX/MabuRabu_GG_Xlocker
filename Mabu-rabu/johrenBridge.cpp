// johrenBridge.cpp — сетевой мост Johren поверх нативного Windows/EroLabs-клиента.
//
// Что делаем (минимум из BepInEx-плагина JohrenBridge):
//   1. ApiClient.get_BaseUrl        -> домен мира Johren из johren_session.txt (без хвостового '/').
//   2. ErolabsPlatform.TrySignInAsync -> синхронный UniTask<AuthResult> с izanami-токеном из файла.
//   3. BannerService.PlatformToDeviceFlag -> false (иначе софтлок шапки Main Quest).
//
// Чего НЕ делаем: не меняем платформу, не трогаем bc.neko, не подменяем ассетные URL,
// не минтим токен по HTTP. Клиент идёт по своему обычному Windows-пути, включая бои.
//
// Все оффсеты/типы резолвятся из IL2CPP-метаданных при установке. Не сошлось — лог и откат.

#include "pch.h"
#include <Windows.h>
#include <string>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <vector>
#include <thread>

#include "../MinHook/MinHook.h"
#include "Config.h"
#include "johrenBridge.h"
#include "Utils.h"

#include <wincrypt.h>
#pragma comment(lib, "crypt32.lib")
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

namespace JohrenBridge {

    // ------------------------------------------------------------------ IL2CPP API
    static HMODULE g_hGA = nullptr;

    static bool ResolveApi() {
        BIND(domain_get, void* (*)());
        BIND(domain_get_assemblies, void** (*)(void*, size_t*));
        BIND(assembly_get_image, void* (*)(void*));
        BIND(class_from_name, void* (*)(void*, const char*, const char*));
        BIND(class_get_name, const char* (*)(void*));
        BIND(class_get_method_from_name, void* (*)(void*, const char*, int));
        BIND(class_get_field_from_name, void* (*)(void*, const char*));
        BIND(class_is_valuetype, bool (*)(void*));
        BIND(class_value_size, int32_t(*)(void*, uint32_t*));
        BIND(class_from_il2cpp_type, void* (*)(void*));
        BIND(type_get_class_or_element_class, void* (*)(void*));
        BIND(type_get_type, int (*)(void*));
        BIND(field_get_type, void* (*)(void*));
        BIND(field_get_offset, int32_t(*)(void*));
        BIND(field_set_value, void (*)(void*, void*, void*));
        BIND(field_get_value_object, void* (*)(void*, void*));
        BIND(field_static_get_value, void (*)(void*, void*));
        BIND(method_get_return_type, void* (*)(void*));
        BIND(method_get_param_count, uint32_t(*)(void*));
        BIND(method_get_flags, uint32_t(*)(void*, uint32_t*));
        BIND(object_new, void* (*)(void*));
        BIND(object_unbox, void* (*)(void*));
        BIND(object_get_class, void* (*)(void*));
        BIND(runtime_invoke, void* (*)(void*, void*, void**, void**));
        BIND(string_new, void* (*)(const char*));
        BIND(string_chars, const wchar_t* (*)(void*));

        bool ok = il.domain_get && il.domain_get_assemblies && il.assembly_get_image &&
            il.class_from_name && il.class_get_method_from_name && il.class_get_field_from_name &&
            il.class_is_valuetype && il.class_value_size && il.field_get_type &&
            il.field_get_offset && il.field_set_value && il.method_get_return_type &&
            il.method_get_param_count && il.object_new && il.object_unbox &&
            il.object_get_class && il.string_new && il.string_chars &&
            (il.class_from_il2cpp_type || il.type_get_class_or_element_class);
        if (!ok) LogToFile(L"[Johren] CRITICAL: not all il2cpp_* exports found — bridge disabled.");
        return ok;
    }

#include <atomic>

    static std::atomic<bool> g_JohrenPhase{ false };
    static std::wstring g_AssetsW, g_StaticW, g_RegionW;

    bool IsJohrenPhase() { return g_JohrenPhase.load(std::memory_order_acquire); }

    static std::wstring FromIl2Cpp(void* s) {
        if (!s || !il.string_chars) return L"";
        const wchar_t* p = il.string_chars(s);
        return p ? std::wstring(p) : L"";
    }

    // "api-game-eastasia" -> "eastasia"
    static std::wstring ExtractRegion(const std::wstring& url) {
        size_t h = url.find(L"://"); h = (h == std::wstring::npos) ? 0 : h + 3;
        size_t e = url.find(L'.', h);  if (e == std::wstring::npos) return L"";
        size_t d = url.rfind(L'-', e); if (d == std::wstring::npos || d < h) return L"";
        return url.substr(d + 1, e - d - 1);
    }

    // TODO: регион выводим из домена сессии. Если CDN-раскладка разойдётся — брать URL из env Johren.
    static std::wstring SwapRegion(std::wstring url, const std::wstring& region) {
        if (region.empty()) return url;
        size_t h = url.find(L"://"); h = (h == std::wstring::npos) ? 0 : h + 3;
        size_t e = url.find(L'.', h);  if (e == std::wstring::npos) return url;
        size_t d = url.rfind(L'-', e); if (d == std::wstring::npos || d < h) return url;
        return url.substr(0, d + 1) + region + url.substr(e);
    }

    void CaptureAssetUrls(void* a, void* s) {
        g_AssetsW = FromIl2Cpp(a);
        g_StaticW = FromIl2Cpp(s);
        LogToFile(L"[Johren] Capture assets: bundle=%s direct=%s", g_AssetsW.c_str(), g_StaticW.c_str());
    }

    void EnterJohrenPhase() {
        g_JohrenPhase.store(true, std::memory_order_release);
        LogToFile(L"[Johren] Johren phase ON: app-платформа -> Johren, assets remains native.");
    }

    typedef void* (__fastcall* tGetStr)(void* __this, const void* method);
    static tGetStr oGetMasterDataUrl = nullptr, oGetAssetsUrl = nullptr, oGetStaticUrl = nullptr;

    void* __fastcall hkGetMasterDataUrl(void* __this, const void* method) {
        void* orig = oGetMasterDataUrl(__this, method);
        if (!IsJohrenPhase()) return orig;
        std::wstring cur = FromIl2Cpp(orig);
        if (cur.empty()) return orig;
        std::wstring fixed = SwapRegion(cur, g_RegionW);
        static int n = 0;
        if (n < 3) { ++n; LogToFile(L"[Johren] MasterDataUrl: '%s' -> '%s'", cur.c_str(), fixed.c_str()); }
        if (fixed == cur) return orig;
        return il.string_new(std::string(fixed.begin(), fixed.end()).c_str());
    }

    static void* FreezeUrl(void* orig, const std::wstring& want, const char* tag) {
        if (!IsJohrenPhase() || want.empty()) return orig;
        std::wstring cur = FromIl2Cpp(orig);
        if (cur == want) return orig;
        static int n = 0;
        if (n < 6) { ++n; LogToFile(L"[Johren] Freeze %hs: '%s' -> '%s'", tag, cur.c_str(), want.c_str()); }
        return il.string_new(std::string(want.begin(), want.end()).c_str());
    }
    void* __fastcall hkGetAssetsUrl(void* t, const void* m) { return FreezeUrl(oGetAssetsUrl(t, m), g_AssetsW, "AssetsUrl"); }
    void* __fastcall hkGetStaticUrl(void* t, const void* m) { return FreezeUrl(oGetStaticUrl(t, m), g_StaticW, "StaticContentUrl"); }

    // ------------------------------------------------------- Поиск классов/полей
    static void* FindClass(const char* className, const char* const* namespaces, size_t nsCount) {
        void* domain = il.domain_get();
        if (!domain) return nullptr;
        size_t count = 0;
        void** asms = il.domain_get_assemblies(domain, &count);
        for (size_t i = 0; i < count; ++i) {
            if (!asms || !asms[i]) continue;
            void* image = il.assembly_get_image(asms[i]);
            if (!image) continue;
            for (size_t n = 0; n < nsCount; ++n) {
                if (void* k = il.class_from_name(image, namespaces[n], className)) return k;
            }
        }
        return nullptr;
    }

    // MethodInfo.methodPointer — первое поле структуры. Хукать нужно его, а не сам MethodInfo.
    static void* MethodPointer(void* methodInfo) {
        return methodInfo ? *reinterpret_cast<void**>(methodInfo) : nullptr;
    }

    static bool IsExecutable(void* p) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!p || !VirtualQuery(p, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) return false;
        return (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                               PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
    }

    static void* FindMethod(void* klass, const char* name, int args) {
        if (!klass) return nullptr;
        void* m = il.class_get_method_from_name(klass, name, args);
        if (!m) m = il.class_get_method_from_name(klass, name, -1); // -1 = любое число аргументов
        return m;
    }

    // Публичное поле или backing-фield автосвойства — проверяем оба варианта.
    static void* FindField(void* klass, const char* name) {
        if (!klass) return nullptr;
        if (void* f = il.class_get_field_from_name(klass, name)) return f;
        char buf[256];
        sprintf_s(buf, "<%s>k__BackingField", name);
        return il.class_get_field_from_name(klass, buf);
    }

    static void* ClassOfType(void* type) {
        if (!type) return nullptr;
        if (il.class_from_il2cpp_type) { if (void* k = il.class_from_il2cpp_type(type)) return k; }
        if (il.type_get_class_or_element_class) return il.type_get_class_or_element_class(type);
        return nullptr;
    }
    static void* ClassOfField(void* field) { return field ? ClassOfType(il.field_get_type(field)) : nullptr; }

    // Значение literal-поля enum. Читаем через reflection-путь, он корректно отдаёт константы.
    static bool ReadLiteralRaw(void* field, int32_t size, int32_t* out) {
        __try {
            if (il.field_get_value_object) {
                void* boxed = il.field_get_value_object(field, nullptr);
                if (boxed) {
                    void* d = il.object_unbox(boxed);
                    if (d) {
                        *out = (size == 1) ? *(uint8_t*)d : (size == 2) ? *(int16_t*)d : *(int32_t*)d;
                        return true;
                    }
                }
            }
            if (il.field_static_get_value) { il.field_static_get_value(field, out); return true; }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        return false;
    }

    static int32_t ResolveEnumLiteral(void* enumClass, const char* name, int32_t fallback) {
        if (!enumClass) return fallback;
        void* f = il.class_get_field_from_name(enumClass, name);
        if (!f) { LogToFile(L"[Johren] WARN: enum literal '%hs' not found, using %d.", name, fallback); return fallback; }
        uint32_t align = 0;
        int32_t size = il.class_value_size(enumClass, &align);
        int32_t v = 0;
        if ((size == 1 || size == 2 || size == 4) && ReadLiteralRaw(f, size, &v) && v >= 0 && v <= 64) {
            LogToFile(L"[Johren] %hs = %d (from metadata)", name, v);
            return v;
        }
        LogToFile(L"[Johren] WARN: failed to read value '%hs', using %d.", name, fallback);
        return fallback;
    }

    // ------------------------------------------------------------- johren_session
    static std::string  g_Jwt;        // izanamiAccessToken
    static int64_t      g_WorldId;
    static std::string  g_BaseUrl;    // без хвостового '/'
    static std::wstring g_BaseUrlW;
    static std::string  g_AppId, g_Env = "release", g_ConsumerKey, g_ConsumerSecret;
    static std::string  g_UserId, g_OAuthToken, g_OAuthSecret, g_MobileAccess, g_MobileRefresh;
    static bool g_AuthIsSuccess;
    static bool g_AuthIsMaintenance;

    static std::string Trim(const std::string& s) {
        size_t b = s.find_first_not_of(" \t\r\n");
        if (b == std::string::npos) return "";
        size_t e = s.find_last_not_of(" \t\r\n");
        return s.substr(b, e - b + 1);
    }

    static std::wstring DllDirectory() {
        HMODULE self = nullptr;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&Install), &self);
        wchar_t path[MAX_PATH] = { 0 };
        GetModuleFileNameW(self, path, MAX_PATH);
        std::wstring p(path);
        return p.substr(0, p.find_last_of(L"\\/") + 1);
    }

    // ------------------------------------------------------- Обновление JWT (OAuthUtils + Best.HTTP + LZ4Codec)

    struct Il2CppOAuthParams {
        void* consumerKey;       // 0x00
        void* consumerSecret;    // 0x08
        void* accessToken;       // 0x10
        void* accessTokenSecret; // 0x18
    };

    // ------------------------------------------------------- Обновление JWT через нативный Best.HTTP + LZ4Codec
    using tLz4Uncompress64 = int32_t(__fastcall*)(const uint8_t* src, uint8_t* dst, int32_t dstLen, const void* methodInfo);
    using tCreatePost = void* (__fastcall*)(void* url, const void* methodInfo);
    using tSetHeader = void(__fastcall*)(void* __this, void* name, void* value, const void* methodInfo);
    using tSendRequest = void* (__fastcall*)(void* __this, const void* methodInfo);
    using tMemStreamCtor = void(__fastcall*)(void* __this, void* byteArr, const void* methodInfo);

    static tLz4Uncompress64 fnLz4Uncompress64 = nullptr;
    static tCreatePost      fnCreatePost = nullptr;
    static tSetHeader       fnSetHeader = nullptr;
    static tSendRequest     fnSendRequest = nullptr;
    static tMemStreamCtor   fnMemStreamCtor = nullptr;
    static void* clsMemStream = nullptr;

    static void* miLz4Uncompress64 = nullptr;
    static void* miCreatePost = nullptr;
    static void* miSetHeader = nullptr;
    static void* miSendRequest = nullptr;
    static void* miMemStreamCtor0 = nullptr;
    static void* miMemStreamWrite = nullptr;
    static void* miMemStreamSetPos = nullptr;

    static void* g_UserStReq = nullptr;
    static void* g_MakeRequestReq = nullptr;

    static std::string ExtractJsonField(const std::string& json, const char* key) {
        std::string pat = std::string("\"") + key + "\"";
        size_t pos = json.find(pat);
        if (pos == std::string::npos) return "";
        pos = json.find(':', pos + pat.size());
        if (pos == std::string::npos) return "";
        pos = json.find_first_not_of(" \t\r\n", pos + 1);
        if (pos == std::string::npos || json[pos] != '"') return "";
        size_t start = pos + 1;
        size_t end = start;
        while (end < json.size()) {
            if (json[end] == '\\') { end += 2; continue; }
            if (json[end] == '"') break;
            end++;
        }
        return (end < json.size()) ? json.substr(start, end - start) : "";
    }

    static std::string UrlEncode(const std::string& value) {
        static const char hex[] = "0123456789ABCDEF";
        std::string out;
        out.reserve(value.size() * 3);
        for (unsigned char c : value) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
                out.push_back((char)c);
            }
            else {
                out.push_back('%');
                out.push_back(hex[c >> 4]);
                out.push_back(hex[c & 15]);
            }
        }
        return out;
    }

    static std::string HmacSha1Base64(const std::string& key, const std::string& data) {
        HCRYPTPROV hProv = 0;
        HCRYPTHASH hHash = 0;
        HCRYPTKEY  hKey = 0;
        std::string result;

        if (!CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
            return "";

        struct KeyBlob {
            BLOBHEADER hdr;
            DWORD keySize;
            BYTE keyData[256];
        } blob{};
        blob.hdr.bType = PLAINTEXTKEYBLOB;
        blob.hdr.bVersion = CUR_BLOB_VERSION;
        blob.hdr.aiKeyAlg = CALG_RC2;
        blob.keySize = (DWORD)(key.size() < sizeof(blob.keyData) ? key.size() : sizeof(blob.keyData));
        memcpy(blob.keyData, key.data(), blob.keySize);

        if (CryptImportKey(hProv, reinterpret_cast<BYTE*>(&blob), sizeof(BLOBHEADER) + sizeof(DWORD) + blob.keySize, 0, CRYPT_IPSEC_HMAC_KEY, &hKey)) {
            if (CryptCreateHash(hProv, CALG_HMAC, hKey, 0, &hHash)) {
                HMAC_INFO hmacInfo{};
                hmacInfo.HashAlgid = CALG_SHA1;
                if (CryptSetHashParam(hHash, HP_HMAC_INFO, reinterpret_cast<BYTE*>(&hmacInfo), 0) &&
                    CryptHashData(hHash, reinterpret_cast<const BYTE*>(data.data()), (DWORD)data.size(), 0)) {
                    BYTE digest[20] = { 0 };
                    DWORD digestLen = sizeof(digest);
                    if (CryptGetHashParam(hHash, HP_HASHVAL, digest, &digestLen, 0)) {
                        DWORD b64Len = 0;
                        if (CryptBinaryToStringA(digest, digestLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &b64Len) && b64Len > 0) {
                            result.resize(b64Len - 1);
                            CryptBinaryToStringA(digest, digestLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &result[0], &b64Len);
                        }
                    }
                }
                CryptDestroyHash(hHash);
            }
            CryptDestroyKey(hKey);
        }
        CryptReleaseContext(hProv, 0);
        return result;
    }

    static std::string SignOAuth2Legged(const char* url) {
        if (!url || !url[0] || g_ConsumerKey.empty() || g_ConsumerSecret.empty()) return "";

        std::string ts = std::to_string((long long)time(nullptr));
        static const char alnum[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        std::string nonce;
        nonce.reserve(16);
        uint64_t seed = GetTickCount64() ^ (uint64_t)GetCurrentProcessId();
        for (int i = 0; i < 16; ++i) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            nonce.push_back(alnum[(seed >> 32) % (sizeof(alnum) - 1)]);
        }

        std::string normParams =
            "oauth_consumer_key=" + UrlEncode(g_ConsumerKey) +
            "&oauth_nonce=" + UrlEncode(nonce) +
            "&oauth_signature_method=HMAC-SHA1" +
            "&oauth_timestamp=" + ts +
            "&oauth_version=1.0";

        std::string baseString = "POST&" + UrlEncode(url) + "&" + UrlEncode(normParams);
        std::string signingKey = UrlEncode(g_ConsumerSecret) + "&";
        std::string sig = HmacSha1Base64(signingKey, baseString);
        if (sig.empty()) return "";

        return
            "OAuth oauth_consumer_key=\"" + UrlEncode(g_ConsumerKey) + "\","
            "oauth_nonce=\"" + UrlEncode(nonce) + "\","
            "oauth_signature=\"" + UrlEncode(sig) + "\","
            "oauth_signature_method=\"HMAC-SHA1\","
            "oauth_timestamp=\"" + ts + "\","
            "oauth_version=\"1.0\"";
    }

    static void* CreateByteArray(HMODULE hGA, const std::string& data) {
        using tArrayNew = void* (*)(void* elementTypeInfo, uintptr_t length);
        static auto fnArrayNew = reinterpret_cast<tArrayNew>(GetProcAddress(hGA, "il2cpp_array_new"));
        static const char* nsSys[] = { "System" };
        static void* byteClass = FindClass("Byte", nsSys, 1);
        if (!fnArrayNew || !byteClass) return nullptr;

        void* arr = fnArrayNew(byteClass, data.size());
        if (arr && !data.empty()) {
            memcpy(reinterpret_cast<uint8_t*>(arr) + 0x20, data.data(), data.size());
        }
        return arr;
    }
    using tMemStreamCtor0 = void(__fastcall*)(void* __this, const void* methodInfo);
    using tMemStreamWrite = void(__fastcall*)(void* __this, void* buffer, int32_t offset, int32_t count, const void* methodInfo);
    static tMemStreamCtor0 fnMemStreamCtor0 = nullptr;
    static tMemStreamWrite fnMemStreamWrite = nullptr;

        static bool EnsureMintApis() {
        static const char* nsHttp[] = { "Best.HTTP" };
        static const char* nsLz4[] = { "MessagePack.LZ4" };
        static const char* nsIo[] = { "System.IO" };

        if (!fnLz4Uncompress64) {
            void* k = FindClass("LZ4Codec", nsLz4, 1);
            miLz4Uncompress64 = FindMethod(k, "LZ4_uncompress_64", 3);
            fnLz4Uncompress64 = reinterpret_cast<tLz4Uncompress64>(MethodPointer(miLz4Uncompress64));
        }
        if (!fnCreatePost || !fnSetHeader || !fnSendRequest) {
            void* k = FindClass("HTTPRequest", nsHttp, 1);
            if (!fnCreatePost)  { miCreatePost = FindMethod(k, "CreatePost", 1); fnCreatePost = reinterpret_cast<tCreatePost>(MethodPointer(miCreatePost)); }
            if (!fnSetHeader)   { miSetHeader = FindMethod(k, "SetHeader", 2);   fnSetHeader = reinterpret_cast<tSetHeader>(MethodPointer(miSetHeader)); }
            if (!fnSendRequest) { miSendRequest = FindMethod(k, "Send", 0);      fnSendRequest = reinterpret_cast<tSendRequest>(MethodPointer(miSendRequest)); }
        }
        if (!clsMemStream || !fnMemStreamCtor0 || !fnMemStreamWrite) {
            clsMemStream = FindClass("MemoryStream", nsIo, 1);
            if (clsMemStream) {
                miMemStreamCtor0 = FindMethod(clsMemStream, ".ctor", 0);
                miMemStreamWrite = FindMethod(clsMemStream, "Write", 3);
                fnMemStreamCtor0 = reinterpret_cast<tMemStreamCtor0>(MethodPointer(miMemStreamCtor0));
                fnMemStreamWrite = reinterpret_cast<tMemStreamWrite>(MethodPointer(miMemStreamWrite));
            }
        }
        return fnLz4Uncompress64 && fnCreatePost && fnSetHeader && fnSendRequest && fnMemStreamCtor0 && fnMemStreamWrite;
    }

    static bool AttachPostBody(HMODULE hGA, void* req, const std::string& body) {
        if (!req || !fnMemStreamCtor0 || !fnMemStreamWrite || !clsMemStream) return false;
        void* rawBytes = CreateByteArray(hGA, body);
        if (!rawBytes) return false;

        void* memStream = il.object_new(clsMemStream);
        if (!memStream) return false;
        fnMemStreamCtor0(memStream, miMemStreamCtor0);
        fnMemStreamWrite(memStream, rawBytes, 0, (int32_t)body.size(), miMemStreamWrite);

        using tSetPos = void(__fastcall*)(void* __this, int64_t pos, const void* methodInfo);
        if (!miMemStreamSetPos) miMemStreamSetPos = FindMethod(clsMemStream, "set_Position", 1);
        static tSetPos fnSetPos = reinterpret_cast<tSetPos>(MethodPointer(miMemStreamSetPos));
        if (fnSetPos) fnSetPos(memStream, 0, miMemStreamSetPos);

        static const char* nsHttp[] = { "Best.HTTP", "Best.HTTP.Request.Upload", "BestHTTP" };
        static int32_t offUploadSettings = -1;
        static int32_t offRawDataStream = -1;
        static int32_t offDisposeStream = -1;

        if (offUploadSettings < 0) {
            void* kReq = FindClass("HTTPRequest", nsHttp, 3);
            void* fUp = FindField(kReq, "UploadSettings");
            offUploadSettings = fUp ? il.field_get_offset(fUp) : 0x30;

            void* kUp = fUp ? ClassOfField(fUp) : FindClass("UploadSettings", nsHttp, 3);
            void* fRaw = FindField(kUp, "RawDataStream");
            void* fDisp = FindField(kUp, "DisposeStream");

            offRawDataStream = fRaw ? il.field_get_offset(fRaw) : 0x18;
            offDisposeStream = fDisp ? il.field_get_offset(fDisp) : 0x20;

            LogToFile(L"[Johren][Offsets] UploadSettings=0x%X (f=%p), RawDataStream=0x%X (f=%p), DisposeStream=0x%X (f=%p)",
                offUploadSettings, fUp, offRawDataStream, fRaw, offDisposeStream, fDisp);
        }

        void* uploadSettings = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(req) + offUploadSettings);
        if (!uploadSettings) return false;

        uintptr_t upAddr = reinterpret_cast<uintptr_t>(uploadSettings);
        *reinterpret_cast<void**>(upAddr + offRawDataStream) = memStream;
        *reinterpret_cast<bool*>(upAddr + offDisposeStream) = true;
        return true;
    }

    struct MintAuthData {
        std::string jwt;
        bool isMaintenance = false;
        bool isPrologueClear = false;
        int64_t worldId = 0;
        std::string userCode;
        bool isSuccess = false;
    };

    // Вспомогательная функция чтения числа любого размера в MessagePack (Big-Endian)
    static bool ReadMsgPackInt64(const uint8_t*& ptr, const uint8_t* end, int64_t& outVal) {
        if (ptr >= end) return false;
        uint8_t prefix = *ptr++;
        if (prefix <= 0x7f) { outVal = prefix; return true; }
        if (prefix >= 0xe0) { outVal = static_cast<int8_t>(prefix); return true; }

        switch (prefix) {
        case 0xcc: if (ptr + 1 > end) return false; outVal = *ptr++; return true;
        case 0xcd: if (ptr + 2 > end) return false; outVal = (uint16_t(ptr[0]) << 8) | ptr[1]; ptr += 2; return true;
        case 0xce: if (ptr + 4 > end) return false; outVal = (uint32_t(ptr[0]) << 24) | (uint32_t(ptr[1]) << 16) | (uint32_t(ptr[2]) << 8) | ptr[3]; ptr += 4; return true;
        case 0xcf:
        case 0xd3: if (ptr + 8 > end) return false; outVal = 0; for (int i = 0; i < 8; ++i) outVal = (outVal << 8) | ptr[i]; ptr += 8; return true;
        case 0xd0: if (ptr + 1 > end) return false; outVal = static_cast<int8_t>(*ptr++); return true;
        case 0xd1: if (ptr + 2 > end) return false; outVal = static_cast<int16_t>((ptr[0] << 8) | ptr[1]); ptr += 2; return true;
        case 0xd2: if (ptr + 4 > end) return false; outVal = static_cast<int32_t>((ptr[0] << 24) | (ptr[1] << 16) | (ptr[2] << 8) | ptr[3]); ptr += 4; return true;
        default: return false;
        }
    }

    // Парсер полей AuthResult из конца raw-буфера
    static void ParseAuthFieldsFromRaw(const std::vector<uint8_t>& raw, MintAuthData& outData) {
        if (raw.size() < 20) return;

        // Идём с конца: после JWT и AccountToken.IsMaintenance идут:
        // [IsMaintenance (C2/C3)] [IsPrologueClear (C2/C3)] [WorldId (int)] [UserCode (0xA0..0xBF)] [IsSuccess (C2/C3)]
        for (size_t i = raw.size() - 12; i > 10; --i) {
            bool bMaint = (raw[i] == 0xC2 || raw[i] == 0xC3);
            bool bPrologue = (raw[i + 1] == 0xC2 || raw[i + 1] == 0xC3);
            if (!bMaint || !bPrologue) continue;

            const uint8_t* ptr = &raw[i + 2];
            const uint8_t* end = raw.data() + raw.size();
            int64_t wId = 0;

            if (ReadMsgPackInt64(ptr, end, wId)) {
                // Сразу за WorldId идёт строка UserCode (fixstr: 0xA0..0xBF, например 0xAB для 11 символов)
                if (ptr < end && (*ptr >= 0xA0 && *ptr <= 0xBF)) {
                    uint8_t strLen = *ptr & 0x1F;
                    ptr++;
                    if (ptr + strLen < end) {
                        uint8_t succByte = ptr[strLen];
                        if (succByte == 0xC2 || succByte == 0xC3) {
                            outData.isMaintenance = (raw[i] == 0xC3);
                            outData.isPrologueClear = (raw[i + 1] == 0xC3);
                            outData.worldId = wId;
                            outData.userCode.assign(reinterpret_cast<const char*>(ptr), strLen);
                            outData.isSuccess = (succByte == 0xC3);
                            return;
                        }
                    }
                }
            }
        }
    }

    static MintAuthData ExtractFreshJwtNativeLz4(const std::string& rawField) {
        MintAuthData result;

        // Оставляем только валидные символы Base64
        std::string b64;
        b64.reserve(rawField.size());
        for (unsigned char c : rawField) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
                b64.push_back((char)c);
            }
        }
        if (b64.empty()) return result;

        DWORD rawLen = 0;
        if (!CryptStringToBinaryA(b64.c_str(), (DWORD)b64.size(), CRYPT_STRING_BASE64, nullptr, &rawLen, nullptr, nullptr) || rawLen == 0) {
            LogToFile(L"[Johren][Mint] Base64 decode failed (b64Len=%zu)", b64.size());
            return result;
        }
        std::vector<uint8_t> raw(rawLen);
        if (!CryptStringToBinaryA(b64.c_str(), (DWORD)b64.size(), CRYPT_STRING_BASE64, raw.data(), &rawLen, nullptr, nullptr))
            return result;

        // Парсим WorldId, UserCode и флаги из хвоста raw (работает и для сжатого, и для открытого ответа)
        ParseAuthFieldsFromRaw(raw, result);

        auto findJwt = [](const uint8_t* buf, size_t sz) -> std::string {
            std::string s(reinterpret_cast<const char*>(buf), sz);
            size_t pos = s.find("eyJ");
            if (pos == std::string::npos) return "";
            size_t end = pos;
            while (end < s.size() && (isalnum((uint8_t)s[end]) || s[end] == '_' || s[end] == '-' || s[end] == '.')) end++;
            std::string jwt = s.substr(pos, end - pos);
            return (jwt.find('.') != std::string::npos && jwt.find('.') != jwt.rfind('.')) ? jwt : "";
            };

        // 1. Пробуем найти JWT напрямую (в ответе eastasia он лежит в открытом MessagePack)
        std::string direct = findJwt(raw.data(), raw.size());
        if (!direct.empty()) {
            result.jwt = direct;
            return result;
        }

        // 2. Fallback: если ответ сжат LZ4 (ext 0xC7 ... 0x62)
        if (!fnLz4Uncompress64) return result;
        int extIdx = -1;
        for (size_t k = 0; k + 2 < raw.size(); ++k) {
            if (raw[k] == 0xC7 && raw[k + 2] == 0x62) { extIdx = (int)k; break; }
        }
        if (extIdx < 0) return result;

        uint8_t dataLen = raw[extIdx + 1];
        const uint8_t* uPtr = raw.data() + extIdx + 3;
        const uint8_t* uEnd = raw.data() + raw.size();
        int64_t uncompLen = 0;
        if (!ReadMsgPackInt64(uPtr, uEnd, uncompLen)) return result;

        size_t j = extIdx + 3 + dataLen;
        if (j >= raw.size() || uncompLen <= 0 || uncompLen > 65536) return result;
        size_t compStart = (raw[j] == 0xC4) ? (j + 2) : (raw[j] == 0xC5 ? (j + 3) : (raw[j] == 0xC6 ? (j + 5) : (j + 1)));
        if (compStart >= raw.size()) return result;

        std::vector<uint8_t> outBuf(static_cast<size_t>(uncompLen) + 16, 0);
        if (fnLz4Uncompress64(raw.data() + compStart, outBuf.data(), static_cast<int>(uncompLen), nullptr) < 0) return result;

        result.jwt = findJwt(outBuf.data(), static_cast<size_t>(uncompLen));
        return result;
    }

    static void SaveFreshJwtToSessionFile(const std::string& freshJwt) {
        if (freshJwt.empty()) return;
        std::wstring path = DllDirectory() + L"johren_session.txt";
        std::ifstream in(path, std::ios::binary);
        if (!in) return;

        std::vector<std::string> lines;
        std::string line;
        bool updated = false;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.rfind("izanamiAccessToken=", 0) == 0) {
                lines.push_back("izanamiAccessToken=" + freshJwt);
                updated = true;
            }
            else {
                lines.push_back(line);
            }
        }
        in.close();
        if (!updated) lines.push_back("izanamiAccessToken=" + freshJwt);
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) return;
        for (const auto& l : lines) out << l << "\r\n";
    }

    void StartJohrenTokenMint(HMODULE hGA) {
        static bool started = false;
        static bool loggedSkip = false;
        if (started) return;
        if (g_UserId.empty() || g_ConsumerKey.empty() || g_ConsumerSecret.empty() || g_BaseUrl.empty()) {
            if (!loggedSkip) {
                loggedSkip = true;
                LogToFile(L"[Johren][Mint] SKIP: userId=%zu, ck=%zu, cs=%zu, baseUrl=%zu",
                    g_UserId.size(), g_ConsumerKey.size(), g_ConsumerSecret.size(), g_BaseUrl.size());
            }
            return;
        }
        started = true;
        if (!EnsureMintApis()) {
            LogToFile(L"[Johren][Mint] WARN EnsureMintApis: lz4=%p post=%p hdr=%p send=%p ms=%p",
                fnLz4Uncompress64, fnCreatePost, fnSetHeader, fnSendRequest, fnMemStreamCtor);
            return;
        }
        const char* urlSt = "https://" "mobileapi.johren.net/";
        std::string authHeader = SignOAuth2Legged(urlSt);
        if (authHeader.empty()) return; 
        std::string jsonBody = "{\"command\":\"User.St\",\"params\":{\"user_id\":\"" + g_UserId + "\"}}";
        void* req1 = fnCreatePost(il.string_new(urlSt), miCreatePost);
        if (!req1 || !AttachPostBody(hGA, req1, jsonBody)) return;
        // Заголовки ставим СТРОГО ПОСЛЕ AttachPostBody!
        fnSetHeader(req1, il.string_new("User-Agent"), il.string_new("Johren Unity SDK"), miSetHeader);
        fnSetHeader(req1, il.string_new("Content-Type"), il.string_new("application/json"), miSetHeader);
        fnSetHeader(req1, il.string_new("Authorization"), il.string_new(authHeader.c_str()), miSetHeader);
        g_UserStReq = req1;
        // Дамп точного состояния HTTPRequest перед Send()
        {
            using tGetLen = int64_t(__fastcall*)(void*, const void*);
            using tToStr = void* (__fastcall*)(void*, const void*);
            static const char* nsHttp[] = { "Best.HTTP" };
            void* kReq = FindClass("HTTPRequest", nsHttp, 1);
            auto fnGetLen = reinterpret_cast<tGetLen>(MethodPointer(FindMethod(clsMemStream, "get_Length", 0)));
            auto fnGetPos = reinterpret_cast<tGetLen>(MethodPointer(FindMethod(clsMemStream, "get_Position", 0)));
            auto fnToStr = reinterpret_cast<tToStr>(MethodPointer(FindMethod(kReq, "ToString", 0)));

            uintptr_t up = *reinterpret_cast<uintptr_t*>(reinterpret_cast<uintptr_t>(req1) + 0x30);
            void* strm = up ? *reinterpret_cast<void**>(up + 0x18) : nullptr;
            int64_t sLen = (strm && fnGetLen) ? fnGetLen(strm, nullptr) : -1;
            int64_t sPos = (strm && fnGetPos) ? fnGetPos(strm, nullptr) : -1;
            int32_t mType = *reinterpret_cast<int32_t*>(reinterpret_cast<uintptr_t>(req1) + 0x10);

            void* ilDump = fnToStr ? fnToStr(req1, nullptr) : nullptr;
            const wchar_t* wDump = (ilDump && il.string_chars) ? il.string_chars(ilDump) : L"<null>";

            LogToFile(L"[Johren][Dump] req1: method=%d, stream=%p (len=%lld, pos=%lld)", mType, strm, sLen, sPos);
            LogToFile(L"[Johren][Dump] req1.ToString():\n%s", wDump ? wDump : L"<null>");
        }
        fnSendRequest(req1, miSendRequest);
        LogToFile(L"[Johren][Mint] Send User.St through Best.HTTP (userId=%hs)", g_UserId.c_str());
    }

    static void* g_PendingSignInSource = nullptr;
    static int16_t g_PendingSignInToken = 0;

    static void ResumeTitleSignIn() {
        LogToFile(L"[Johren][TCS] JWT ready — starting SignInIfEnable...");

        if (g_TitleController && oSignInIfEnable) {
            uint8_t retBuf[32] = { 0 };
            oSignInIfEnable(retBuf, g_TitleController, miSignInIfEnable);

            void* src = *reinterpret_cast<void**>(retBuf);
            int16_t tok = *reinterpret_cast<int16_t*>(retBuf + 8);

            if (src) {
                g_PendingSignInSource = src;
                g_PendingSignInToken = tok;
                LogToFile(L"[Johren][TCS] Waiting for SignInIfEnable to complete (src=%p, tok=%d)...", src, tok);
                return;
            }
        }

        if (g_TitleTcs && miTitleTcsTrySetResult) {
            using tTrySetResult = bool(__fastcall*)(void* __this, const void* method);
            auto fnSet = reinterpret_cast<tTrySetResult>(MethodPointer(miTitleTcsTrySetResult));
            if (fnSet) fnSet(g_TitleTcs, miTitleTcsTrySetResult);
            g_TitleTcs = nullptr;
        }
    }

    bool HandleJohrenMintResponse(HMODULE hGA, void* ownerReq, const std::string& responseText) {
        if (!ownerReq) return false;

        if (ownerReq == g_UserStReq) {
            g_UserStReq = nullptr;
            std::string st = ExtractJsonField(responseText, "st");
            if (st.empty()) {
                LogToFile(L"[Johren][Mint] ERROR User.St: %.200hs", responseText.c_str());
                g_LoginErrorPrompt = "<color=#D32F2F>Session error (User.St). Try again.</color>\nEnter your Johren account credentials";
                g_ShowSignInError.store(true, std::memory_order_release);
                return true;
            }

            const char* urlMk = "https://" "osapi.johren.net/gadgets/makeRequest";
            std::string authHeader = SignOAuth2Legged(urlMk);
            if (authHeader.empty()) return true;

            while (!g_BaseUrl.empty() && g_BaseUrl.back() == '/') g_BaseUrl.pop_back();
            std::string callbackUrl = g_BaseUrl + "/api/Account/Johren/auth";

            std::string form =
                "name=&url=" + UrlEncode(callbackUrl) +
                "&httpMethod=POST" +
                "&headers=" + UrlEncode("application/x-www-form-urlencoded") +
                "&postData=" + UrlEncode("Neko=Kawaii") +
                "&authz=signed" +
                "&st=" + st +
                "&contentType=JSON&numEntries=3&getSummaries=false&signOwner=true&signViewer=true" +
                "&container=johren&bypassSpecCache=&getFullHeaders=false&oauthState=";

            void* req2 = fnCreatePost(il.string_new(urlMk), miCreatePost);
            if (req2 && AttachPostBody(hGA, req2, form)) {
                fnSetHeader(req2, il.string_new("Content-Type"), il.string_new("application/x-www-form-urlencoded"), miSetHeader);
                fnSetHeader(req2, il.string_new("Authorization"), il.string_new(authHeader.c_str()), miSetHeader);
                g_MakeRequestReq = req2;
                fnSendRequest(req2, miSendRequest);
                LogToFile(L"[Johren][Mint] Received st (len=%zu) -> sent gadgets/makeRequest", st.size());
            }
            return true;
        }

        if (ownerReq == g_MakeRequestReq) {
            g_MakeRequestReq = nullptr;
            size_t bracePos = responseText.find('{');
            std::string json = (bracePos != std::string::npos) ? responseText.substr(bracePos) : responseText;
            std::string innerBody = ExtractJsonField(json, "body");

            MintAuthData authData = ExtractFreshJwtNativeLz4(innerBody);
            if (!authData.jwt.empty()) {
                g_Jwt = authData.jwt;
                g_WorldId = authData.worldId;
                g_AuthIsSuccess = authData.isSuccess;
                g_AuthIsMaintenance = authData.isMaintenance;
                SaveFreshJwtToSessionFile(authData.jwt);

                g_CloseSignInWindow.store(true, std::memory_order_release);
                ResumeTitleSignIn();

                LogToFile(L"[Johren][Mint] SUCCESS: JWT (len=%zu), WorldId=%lld, UserCode=%hs, IsSuccess=%d, IsMaintenance=%d",
                    g_Jwt.size(), authData.worldId, authData.userCode.c_str(), authData.isSuccess, authData.isMaintenance);
            }
            else {
                LogToFile(L"[Johren][Mint] ERROR makeRequest (bodyLen=%zu): %.200hs", innerBody.size(), responseText.c_str());
                g_LoginErrorPrompt = "<color=#D32F2F>Server auth failed. Try again.</color>\nEnter your Johren account credentials";
                g_ShowSignInError.store(true, std::memory_order_release);
            }
            return true;
        }

        return false;
    }


    static bool LoadSession() {
        std::wstring path = DllDirectory() + L"johren_session.txt";
        std::ifstream f(path, std::ios::binary);
        if (!f) { LogToFile(L"[Johren] johren_session.txt not found next to DLL — bridge disabled."); return true; }
        std::stringstream ss; ss << f.rdbuf();
        std::string text = ss.str();
        if (text.size() >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF)
            text.erase(0, 3);

        std::istringstream lines(text);
        std::string line;
        while (std::getline(lines, line)) {
            size_t eq = line.find('=');
            if (eq == std::string::npos || eq == 0) continue;
            std::string k = Trim(line.substr(0, eq));
            std::string v = Trim(line.substr(eq + 1));
            if      (k == "izanamiAccessToken")    g_Jwt = v;
            else if (k == "BaseUrl")               g_BaseUrl = v;
            else if (k == "appId")                 g_AppId = v;
            else if (k == "environment")           g_Env = v;
            else if (k == "consumerKey")           g_ConsumerKey = v;
            else if (k == "consumerSecret")        g_ConsumerSecret = v;
            else if (k == "userId")                g_UserId = v;
            else if (k == "oauthToken")            g_OAuthToken = v;
            else if (k == "oauthTokenSecret")      g_OAuthSecret = v;
            else if (k == "mobileapiAccessToken")  g_MobileAccess = v;
            else if (k == "mobileapiRefreshToken") g_MobileRefresh = v;
        }
        while (!g_BaseUrl.empty() && g_BaseUrl.back() == '/') g_BaseUrl.pop_back();

        bool hasJwt = !g_Jwt.empty();
        bool hasSdkCreds = !g_UserId.empty() && !g_ConsumerKey.empty() && !g_ConsumerSecret.empty();

        if (g_BaseUrl.empty() || (!hasJwt && !hasSdkCreds)) {
            LogToFile(L"[Johren] No ready JWT in session (BaseUrl='%hs') - waiting for manual input via UI.", g_BaseUrl.c_str());
            return true; // пропускаем дальше до UI-хуков
        }

        if (hasJwt && (g_Jwt.compare(0, 3, "eyJ") != 0 || g_Jwt.find('.') == std::string::npos ||
            g_Jwt.find('.') == g_Jwt.rfind('.'))) {
            LogToFile(L"[Johren] izanamiAccessToken does not look like a JWT (len=%zu) - ignoring it.", g_Jwt.size());
            g_Jwt.clear();
            if (!hasSdkCreds) return false;
        }

        int wlen = MultiByteToWideChar(CP_UTF8, 0, g_BaseUrl.c_str(), -1, nullptr, 0);
        g_BaseUrlW.resize(wlen ? wlen - 1 : 0);
        if (wlen) MultiByteToWideChar(CP_UTF8, 0, g_BaseUrl.c_str(), -1, &g_BaseUrlW[0], wlen);

        // Токен — живой ключ аккаунта, в лог не пишем никогда.
        LogToFile(L"[Johren] Session loaded: BaseUrl=%hs, jwtLen=%zu", g_BaseUrl.c_str(), g_Jwt.size());
        g_RegionW = ExtractRegion(g_BaseUrlW);
        return true;
    }

    // ------------------------------------------------------- Резолв типов AuthResult
    static void* g_ApiClientClass = nullptr;
    static void* g_AuthResultClass = nullptr;
    static void* g_AccountTokenClass = nullptr;
    static void* g_fArToken = nullptr; static void* g_fArIsSuccess = nullptr;
    static void* g_fArWorldId = nullptr; static void* g_fArIsMaintenance = nullptr;
    static void* g_fArPrologue = nullptr;
    static void* g_fTokType = nullptr; static void* g_fTokValue = nullptr; static void* g_fTokMaint = nullptr;
    static int32_t g_AccessTokenType = 0;
    static bool    g_ArIsValue = false;  static int32_t g_ArSize = 0;
    static bool    g_TokIsValue = false;
    static int32_t g_UniTaskSize = 0;    static int32_t g_OffResult = 0;
    static bool    g_Ready = false;

    // Вызов .ctor() после object_new: объект должен быть инициализирован так же, как в C#.
    static void RunDefaultCtor(void* klass, void* obj) {
        if (!il.runtime_invoke) return;
        void* ctor = il.class_get_method_from_name(klass, ".ctor", 0);
        if (!ctor) return;
        void* exc = nullptr;
        il.runtime_invoke(ctor, obj, nullptr, &exc);
        if (exc) LogToFile(L"[Johren] WARN: .ctor threw an exception, fields will be set manually.");
    }

    static void* BuildAuthResult() {
        void* tok = il.object_new(g_AccountTokenClass);
        if (!tok) return nullptr;
        RunDefaultCtor(g_AccountTokenClass, tok);
        void* jwt = il.string_new(g_Jwt.c_str());
        if (!jwt) return nullptr;

        // g_fTokValue — это string (ссылочный тип!), передаём jwt БЕЗ '&'
        il.field_set_value(tok, g_fTokValue, jwt);
        if (g_fTokType)  il.field_set_value(tok, g_fTokType, &g_AccessTokenType);
        if (g_fTokMaint) { bool b = false; il.field_set_value(tok, g_fTokMaint, &b); }

        void* ar = il.object_new(g_AuthResultClass);
        if (!ar) return nullptr;
        RunDefaultCtor(g_AuthResultClass, ar);

        if (g_TokIsValue) {
            // Если AccountToken — struct, передаём unboxed-указатель на данные
            il.field_set_value(ar, g_fArToken, il.object_unbox(tok));
        }
        else {
            // Если AccountToken — class (ссылочный тип!), передаём tok БЕЗ '&'
            il.field_set_value(ar, g_fArToken, tok);
        }

        bool t = true, f = false; 
        il.field_set_value(ar, g_fArIsSuccess, &t);
        il.field_set_value(ar, g_fArWorldId, &g_WorldId); // мир Johren,  (/api/worlds/{id}/login)
        if (g_fArIsMaintenance) il.field_set_value(ar, g_fArIsMaintenance, &f);
        // Load-bearing: иначе титульник играет интро нового аккаунта и его BGM.
        if (g_fArPrologue) il.field_set_value(ar, g_fArPrologue, &t);
        return ar;
    }


    static bool PrepareAuthTypes(void* mSignIn) {
        if (il.method_get_param_count(mSignIn) != 0) {
            LogToFile(L"[Johren] TrySignInAsync has arguments - hook signature will not match, rolling back.");
            return false;
        }
        void* uniTask = ClassOfType(il.method_get_return_type(mSignIn));
        if (!uniTask || !il.class_is_valuetype(uniTask)) {
            LogToFile(L"[Johren] TrySignInAsync return type is not a struct - rolling back.");
            return false;
        }
        uint32_t align = 0;
        g_UniTaskSize = il.class_value_size(uniTask, &align);
        LogToFile(L"[Johren] Return type: %hs, size=%d", il.class_get_name ? il.class_get_name(uniTask) : "?", g_UniTaskSize);
        if (g_UniTaskSize <= 8) {
            // <=8 байт MSVC x64 возвращает в RAX, а не через скрытый sret-указатель.
            LogToFile(L"[Johren] struct <=8 bytes: ABI is not sret, our signature is invalid - rolling back.");
            return false;
        }
        void* fResult = FindField(uniTask, "result");
        if (!fResult) {
            LogToFile(L"[Johren] UniTask<T> has no 'result' field - synchronous injection impossible, rolling back.");
            return false;
        }
        g_AuthResultClass = ClassOfField(fResult);
        if (!g_AuthResultClass) { LogToFile(L"[Johren] Failed to resolve AuthResult type - rolling back."); return false; }

        g_ArIsValue = il.class_is_valuetype(g_AuthResultClass);
        g_ArSize = g_ArIsValue ? il.class_value_size(g_AuthResultClass, &align) : (int32_t)sizeof(void*);

        // Оффсеты полей valuetype в IL2CPP считаются от разбоксированных данных (без заголовка 0x10).
        // Если сборка отдаёт их с заголовком — компенсируем и пишем об этом в лог.
        int32_t off = il.field_get_offset(fResult);
        if (off + g_ArSize > g_UniTaskSize && off >= 0x10 && (off - 0x10) + g_ArSize <= g_UniTaskSize) {
            LogToFile(L"[Johren] Valuetype offsets include object header — compensating -0x10.");
            off -= 0x10;
        }
        if (off < 0 || off + g_ArSize > g_UniTaskSize) {
            LogToFile(L"[Johren] Offset result (%d) does not fit in UniTask (%d) — rolling back.", off, g_UniTaskSize);
            return false;
        }
        g_OffResult = off;

        g_fArToken = FindField(g_AuthResultClass, "Token");
        g_fArIsSuccess = FindField(g_AuthResultClass, "IsSuccess");
        g_fArWorldId = FindField(g_AuthResultClass, "WorldId");
        g_fArIsMaintenance = FindField(g_AuthResultClass, "IsMaintenance");
        g_fArPrologue = FindField(g_AuthResultClass, "IsPrologueClear");
        if (!g_fArToken || !g_fArIsSuccess || !g_fArWorldId) {
            LogToFile(L"[Johren] AuthResult is missing Token/IsSuccess/WorldId — rolling back.");
            return false;
        }
        if (!g_fArPrologue) LogToFile(L"[Johren] WARN: IsPrologueClear not found, title screen may play the newcomer intro.");

        g_AccountTokenClass = ClassOfField(g_fArToken);
        if (!g_AccountTokenClass) { LogToFile(L"[Johren] Failed to resolve AccountToken type — rolling back."); return false; }
        g_TokIsValue = il.class_is_valuetype(g_AccountTokenClass);
        g_fTokValue = FindField(g_AccountTokenClass, "Value");
        g_fTokType = FindField(g_AccountTokenClass, "Type");
        g_fTokMaint = FindField(g_AccountTokenClass, "IsMaintenance");
        if (!g_fTokValue) { LogToFile(L"[Johren] AccountToken is missing Value — rolling back."); return false; }
        if (g_fTokType) g_AccessTokenType = ResolveEnumLiteral(ClassOfField(g_fTokType), "AccessToken", 0);

        LogToFile(L"[Johren] Types OK: AuthResult=%hs(%d), AccountToken=%hs, result@0x%X",
            il.class_get_name ? il.class_get_name(g_AuthResultClass) : "?", g_ArSize,
            il.class_get_name ? il.class_get_name(g_AccountTokenClass) : "?", g_OffResult);;
        return true;
    }

    // ------------------------------------------------------------------------ Хуки
    typedef void* (__fastcall* tTrySignInAsync)(void* __ret, void* __this, const void* method);
    static tTrySignInAsync oTrySignInAsync = nullptr;

    static int g_BaseUrlCalls = 0;

    // ------------------------------------------------------- UI-логин (SignInComponent)
    static void* g_EntryProcess = nullptr;
    static void* g_GameNavigator = nullptr;
    static void* fnOpenSignInWindow3 = nullptr;
    static void* miOpenSignInWindow3 = nullptr;
    static void* fnTmpGetText = nullptr;
    static void* miTmpGetText = nullptr;
    static int32_t offEmailField = -1;
    static int32_t offPassField = -1;
    static int32_t offBodyField = -1;
    static void* fnTmpSetText = nullptr;
    static void* miTmpSetText = nullptr;

    using tEntryCtor = void(__fastcall*)(void* __this, void* a1, void* a2, void* a3, void* a4, void* a5,
        void* a6, void* a7, void* a8, void* a9, void* a10, void* a11, void* a12,
        void* a13, void* a14, void* a15, void* a16, void* a17, void* a18, const void* method);
    static tEntryCtor oEntryCtor = nullptr;

    using tOpenSignIn3 = void* (__fastcall*)(void* __ret, void* navigator, void* title, void* body, const void* method);
    using tTmpGetText = void* (__fastcall*)(void* __this, const void* method);

    using tSignInBtnClick = void(__fastcall*)(void* __this, int32_t btnType, const void* method);
    static tSignInBtnClick oSignInBtnClick = nullptr;

    static bool g_WaitingManualLogin = false;


    static void PinObjectForever(void* obj) {
        if (!obj || !il.runtime_invoke) return;
        const char* nsInterop[] = { "System.Runtime.InteropServices" };
        void* kGcHandle = FindClass("GCHandle", nsInterop, 1);
        void* mAlloc = FindMethod(kGcHandle, "Alloc", 1);
        if (mAlloc) {
            void* args[1] = { obj };
            void* exc = nullptr;
            il.runtime_invoke(mAlloc, nullptr, args, &exc);
        }
    }

    // Создаём обычный не-generic UniTaskCompletionSource и пишем его Task в outUniTaskBuf
    static bool CreatePendingPlainUniTask(void* outUniTaskBuf) {
        static void* clsPlainTcs = nullptr;
        static void* miGetTask = nullptr;

        if (!clsPlainTcs) {
            const char* nsTask[] = { "Cysharp.Threading.Tasks" };
            clsPlainTcs = FindClass("UniTaskCompletionSource", nsTask, 1);
            if (!clsPlainTcs) {
                LogToFile(L"[Johren][TCS] ERROR: UniTaskCompletionSource class not found");
                return false;
            }
            miGetTask = FindMethod(clsPlainTcs, "get_Task", 0);
            miTitleTcsTrySetResult = FindMethod(clsPlainTcs, "TrySetResult", 0);
            LogToFile(L"[Johren][TCS] Plain UniTaskCompletionSource=%p (get_Task=%p, set=%p)",
                clsPlainTcs, miGetTask, miTitleTcsTrySetResult);
        }

        if (!clsPlainTcs || !miGetTask) return false;

        g_TitleTcs = il.object_new(clsPlainTcs);
        if (!g_TitleTcs) return false;
        RunDefaultCtor(clsPlainTcs, g_TitleTcs);
        PinObjectForever(g_TitleTcs);

        using tGetTask = void* (__fastcall*)(void* __ret, void* __this, const void* method);
        auto fnGetTask = reinterpret_cast<tGetTask>(MethodPointer(miGetTask));
        if (!fnGetTask) return false;

        fnGetTask(outUniTaskBuf, g_TitleTcs, miGetTask);
        return true;
    }

    // Хук на TitleController.SignInIfEnable()
    void* __fastcall hkSignInIfEnable(void* __ret, void* __this, const void* method) {
        g_TitleController = __this;

        if (g_Jwt.empty()) {
            if (g_GameNavigator && fnOpenSignInWindow3 && !g_WaitingManualLogin) {
                g_WaitingManualLogin = true;
                LogToFile(L"[Johren][UI] SignInIfEnable: token is empty, opening login window...");

                uint8_t dummyTask[64] = { 0 };
                reinterpret_cast<tOpenSignIn3>(fnOpenSignInWindow3)(
                    dummyTask,
                    g_GameNavigator,
                    il.string_new("Johren Login"),
                    il.string_new("Enter your Johren account credentials"),
                    miOpenSignInWindow3
                    );
            }

            if (__ret && CreatePendingPlainUniTask(__ret)) {
                LogToFile(L"[Johren][TCS] SignInIfEnable paused (tcs=%p)", g_TitleTcs);
                return __ret;
            }
        }

        return oSignInIfEnable(__ret, __this, method);
    }


    void* __fastcall hkTrySignInAsync(void* __ret, void* __this, const void* method) {
        JohrenBridge::EnterJohrenPhase();
        if (!__ret || !g_Ready) return oTrySignInAsync(__ret, __this, method);

        if (g_BaseUrlCalls == 0)
            LogToFile(L"[Johren] WARN: get_BaseUrl was never called — base URL is not retrieved from this getter.");

        void* ar = BuildAuthResult();
        if (!ar) return oTrySignInAsync(__ret, __this, method);

        void* data = g_ArIsValue ? il.object_unbox(ar) : ar;
        memset(__ret, 0, (size_t)g_UniTaskSize);
        uint8_t* dst = reinterpret_cast<uint8_t*>(__ret) + g_OffResult;
        if (g_ArIsValue) memcpy(dst, data, (size_t)g_ArSize);
        else *reinterpret_cast<void**>(dst) = data;

        LogToFile(L"[Johren] Injected AuthResult со свежим JWT (len=%zu, WorldId=%lld)", g_Jwt.size(), g_WorldId);
        return __ret;
    }

    typedef void* (__fastcall* tGetBaseUrl)(void* __this, const void* method);
    static tGetBaseUrl oGetBaseUrl = nullptr;

    void* __fastcall hkGetBaseUrl(void* __this, const void* method) {
        void* orig = oGetBaseUrl(__this, method);
        bool mine = __this && il.object_get_class(__this) == g_ApiClientClass;
        if (g_BaseUrlCalls < 12) {
            ++g_BaseUrlCalls;
            void* k = __this ? il.object_get_class(__this) : nullptr;
            LogToFile(L"[Johren] get_BaseUrl class=%hs match=%d orig='%s'",
                k && il.class_get_name ? il.class_get_name(k) : "<null>", (int)mine,
                (mine && orig) ? il.string_chars(orig) : L"?");
        }
        if (!mine) return orig;
        return il.string_new(g_BaseUrl.c_str());
    }

    // ------------------------------------------------------- Диспетчер в главный поток Unity

    static void* fnTimeDeltaTime = nullptr;
    static void* fnAppQuit = nullptr;
    static void* miAppQuit = nullptr;

    // Минимальный HTTP-клиент с сохранением кук в рамках hSession
    static std::string WinHttpSimple(HINTERNET hSession, const wchar_t* verb, const wchar_t* path, const std::string& body = "") {
        HINTERNET hConn = WinHttpConnect(hSession, L"www.johren.games", INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!hConn) return "";
        HINTERNET hReq = WinHttpOpenRequest(hConn, verb, path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        std::string resp;
        if (hReq) {
            const wchar_t* hdr = body.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : L"Content-Type: application/x-www-form-urlencoded\r\n";
            if (WinHttpSendRequest(hReq, hdr, -1L, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                DWORD sz = 0;
                while (WinHttpQueryDataAvailable(hReq, &sz) && sz > 0) {
                    size_t off = resp.size();
                    resp.resize(off + sz);
                    DWORD read = 0;
                    WinHttpReadData(hReq, &resp[off], sz, &read);
                    resp.resize(off + read);
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConn);
        return resp;
    }

    // Расшифровка result-блоба (URL-decode -> Base64 -> AES-128-CBC без паддинга)
    static std::string DecryptJohrenBlob(const std::string& rawBlob, const std::string& secret) {
        std::string b64;
        for (size_t i = 0; i < rawBlob.size(); ++i) {
            if (rawBlob[i] == '%' && i + 2 < rawBlob.size()) {
                b64.push_back((char)strtol(rawBlob.substr(i + 1, 2).c_str(), nullptr, 16));
                i += 2;
            }
            else if (rawBlob[i] == '-') b64.push_back('+');
            else if (rawBlob[i] == '_') b64.push_back('/');
            else b64.push_back(rawBlob[i]);
        }
        while (b64.size() % 4) b64.push_back('=');

        DWORD binLen = 0;
        if (!CryptStringToBinaryA(b64.c_str(), 0, CRYPT_STRING_BASE64, nullptr, &binLen, nullptr, nullptr) || binLen <= 16) return "";
        std::vector<uint8_t> bin(binLen);
        CryptStringToBinaryA(b64.c_str(), 0, CRYPT_STRING_BASE64, bin.data(), &binLen, nullptr, nullptr);

        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;
        std::string plain;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0) == 0) {
            BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)secret.data(), 16, 0) == 0) {
                ULONG outLen = 0, ctLen = binLen - 16;
                plain.resize(ctLen);
                // bin[0..15] — IV (BCrypt перезапишет его в процессе, нам не жалко)
                if (BCryptDecrypt(hKey, bin.data() + 16, ctLen, nullptr, bin.data(), 16, (PUCHAR)plain.data(), ctLen, &outLen, 0) != 0)
                    plain.clear();
                BCryptDestroyKey(hKey);
            }
            BCryptCloseAlgorithmProvider(hAlg, 0);
        }
        return plain;
    }

    // Простая проверка: есть '@', и после неё есть '.' с символами по краям
    static bool IsValidEmailFormat(const std::wstring& email) {
        size_t atPos = email.find(L'@');
        if (atPos == std::wstring::npos || atPos == 0) return false;
        size_t dotPos = email.find(L'.', atPos + 1);
        return (dotPos != std::wstring::npos && dotPos > atPos + 1 && dotPos + 1 < email.size());
    }

    static std::atomic<bool> g_NeedMintInMainThread{ false };

    static void PerformLoginWithCredentials(const std::string& email, const std::string& password) {
        std::thread([email, password]() {
            HINTERNET hSess = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0",
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
            if (!hSess) return;

            // 1. Куки + токен формы page
            WinHttpSimple(hSess, L"GET", L"/index/verify/?backUrl=%2Fhome%2F");
            std::string lp = WinHttpSimple(hSess, L"GET", L"/login/");
            size_t pPos = lp.find("name=\"page\" value=\"");
            if (pPos == std::string::npos) {
                LogToFile(L"[Johren][UI] ERROR: field 'page' not found");     
                WinHttpCloseHandle(hSess);
                g_LoginErrorPrompt = "<color=#D32F2F>Connection error (page). Try again.</color>\nEnter your Johren account credentials";
                g_ShowSignInError.store(true, std::memory_order_release);
                return;
            }
            pPos += 19;
            std::string pageToken = lp.substr(pPos, lp.find('"', pPos) - pPos);

            // 2. Логин
            std::string form = "mailAddress=" + UrlEncode(email) + "&password=" + UrlEncode(password) +
                "&autoLogin=1&page=" + pageToken + "&url=&scheme=&appId=";
            WinHttpSimple(hSess, L"POST", L"/login/failed/", form);

            // 3. Получение и расшифровка result
            std::string cbPage = WinHttpSimple(hSess, L"GET", L"/login/?scheme=com.johren.games.muvluvgg&appId=jrn-97029");
            WinHttpCloseHandle(hSess);

            size_t rPos = cbPage.find("result=");
            if (rPos == std::string::npos) {
                LogToFile(L"[Johren][UI] ERROR: Wrong email/password");
                g_LoginErrorPrompt = "<color=#D32F2F>Wrong email/password.</color>\nEnter your Johren account credentials";
                g_ShowSignInError.store(true, std::memory_order_release);
                return;
            }
            rPos += 7;
            size_t rEnd = cbPage.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789%._-", rPos);
            std::string decrypted = DecryptJohrenBlob(cbPage.substr(rPos, rEnd - rPos), "NzyG4_yC]sB2Cu0IKB17[$czlTZbeCSR");

            std::string uid = ExtractJsonField(decrypted, "user_id");
            if (uid.empty()) {
                LogToFile(L"[Johren][UI] ERROR: Failed to read user_id");
                g_LoginErrorPrompt = "<color=#D32F2F>Failed to read account ID. Try again.</color>\nEnter your Johren account credentials";
                g_ShowSignInError.store(true, std::memory_order_release);
                return;
            }

            // 4. Заполняем глобалы и пишем johren_session.txt
            g_BaseUrl = "https://api-game-eastasia.muvluv-girls-garden.com";
            g_BaseUrlW = L"https://api-game-eastasia.muvluv-girls-garden.com";
            g_RegionW = L"eastasia";
            g_AppId = "jrn-97029";
            g_ConsumerKey = "fnOquKilyqLx1AQL";
            g_ConsumerSecret = "NzyG4_yC]sB2Cu0IKB17[$czlTZbeCSR";
            g_UserId = uid;
            g_OAuthToken = ExtractJsonField(decrypted, "oauth_token");
            g_OAuthSecret = ExtractJsonField(decrypted, "oauth_token_secret");
            g_MobileAccess = ExtractJsonField(decrypted, "mobileapi_access_token");
            g_MobileRefresh = ExtractJsonField(decrypted, "mobileapi_refresh_token");

            std::ofstream out(DllDirectory() + L"johren_session.txt", std::ios::binary | std::ios::trunc);
            if (out) {
                out << "BaseUrl=" << g_BaseUrl << "/\n"
                    << "appId=" << g_AppId << "\n"
                    << "consumerKey=" << g_ConsumerKey << "\n"
                    << "consumerSecret=" << g_ConsumerSecret << "\n"
                    << "userId=" << g_UserId << "\n"
                    << "oauthToken=" << g_OAuthToken << "\n"
                    << "oauthTokenSecret=" << g_OAuthSecret << "\n"
                    << "mobileapiAccessToken=" << g_MobileAccess << "\n"
                    << "mobileapiRefreshToken=" << g_MobileRefresh << "\n";
            }

            LogToFile(L"[Johren][UI] Session acquired (userId=%hs), launch mint JWT...", g_UserId.c_str());
            g_NeedMintInMainThread.store(true, std::memory_order_release);
            }).detach();
    }

    static void SetSignInErrorText(void* signInComp, const char* msg) {
        if (!signInComp || offBodyField < 0 || !fnTmpSetText) return;
        void* bodyComp = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(signInComp) + offBodyField);
        if (bodyComp) {
            using tTmpSetText = void(__fastcall*)(void* __this, void* textStr, const void* method);
            reinterpret_cast<tTmpSetText>(fnTmpSetText)(bodyComp, il.string_new(msg), miTmpSetText);
        }
    }

    // Хук на нажатие кнопки в SignInComponent (<ProcessOnCreate>b__4_0)
    void __fastcall hkSignInBtnClick(void* __this, int32_t btnType, const void* method) {
        if (g_WaitingManualLogin) {
            // Нажали Cancel или крестик — закрываем окно и игру
            if (btnType != 1) {
                g_WaitingManualLogin = false;
                oSignInBtnClick(__this, btnType, method);
                if (fnAppQuit) reinterpret_cast<void(__fastcall*)(const void*)>(fnAppQuit)(miAppQuit);
                ExitProcess(0);
                return;
            }

            if (__this && offEmailField >= 0 && offPassField >= 0 && fnTmpGetText) {
                void* emailComp = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(__this) + offEmailField);
                void* passComp = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(__this) + offPassField);

                std::wstring wEmail = emailComp ? FromIl2Cpp(reinterpret_cast<tTmpGetText>(fnTmpGetText)(emailComp, miTmpGetText)) : L"";
                std::wstring wPass = passComp ? FromIl2Cpp(reinterpret_cast<tTmpGetText>(fnTmpGetText)(passComp, miTmpGetText)) : L"";

                if (wEmail.empty() || wPass.empty()) {
                    SetSignInErrorText(__this, "<color=#D32F2F>Email and password cannot be empty.</color>");
                    return;
                }
                if (!IsValidEmailFormat(wEmail)) {
                    SetSignInErrorText(__this, "<color=#D32F2F>Invalid email format.</color>");
                    return;
                }

                // Запоминаем живое окно, пишем статус и НЕ вызываем oSignInBtnClick (окно остаётся открытым!)
                g_ActiveSignInComp = __this;
                g_WaitingManualLogin = false;
                SetSignInErrorText(__this, "<color=#1976D2>Signing in, please wait...</color>");

                std::string email(wEmail.begin(), wEmail.end());
                std::string pass(wPass.begin(), wPass.end());
                PerformLoginWithCredentials(email, pass);
                return;
            }
        }

        oSignInBtnClick(__this, btnType, method);
    }

    // Хук на конструктор EntryProcess: забираем инстанс и IGameNavigator
    void __fastcall hkEntryCtor(void* __this, void* a1, void* a2, void* a3, void* a4, void* a5,
        void* a6, void* a7, void* a8, void* a9, void* a10, void* a11, void* a12,
        void* a13, void* a14, void* a15, void* a16, void* a17, void* a18, const void* method)
    {
        oEntryCtor(__this, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, method);
        g_EntryProcess = __this;
        g_GameNavigator = a11; // 11-й аргумент конструктора — IGameNavigator (см. твой дамп)
        LogToFile(L"[Johren][UI] Captured EntryProcess=%p, IGameNavigator=%p", g_EntryProcess, g_GameNavigator);
    }
   
    using tGetDeltaTime = float(__fastcall*)(const void* method);
    static tGetDeltaTime oGetDeltaTime = nullptr;

    float __fastcall hkGetDeltaTime(const void* method) {
        if (g_ShowSignInError.exchange(false, std::memory_order_acq_rel)) {
            if (g_ActiveSignInComp) {
                SetSignInErrorText(g_ActiveSignInComp, g_LoginErrorPrompt.c_str());
                g_WaitingManualLogin = true; // Разрешаем повторное нажатие Submit
            }
        }
        if (g_CloseSignInWindow.exchange(false, std::memory_order_acq_rel)) {
            if (g_ActiveSignInComp && oSignInBtnClick) {
                oSignInBtnClick(g_ActiveSignInComp, 1, miSignInBtnClick); // Штатно закрываем окно один раз
                g_ActiveSignInComp = nullptr;
            }
        }
        if (g_NeedMintInMainThread.exchange(false, std::memory_order_acq_rel)) {
            StartJohrenTokenMint(g_hGA);
        }

        if (g_PendingSignInSource) {
            void* klass = il.object_get_class(g_PendingSignInSource);
            void* mGetStatus = FindMethod(klass, "GetStatus", 1);
            if (mGetStatus && il.runtime_invoke) {
                void* args[1] = { &g_PendingSignInToken };
                void* exc = nullptr;
                void* res = il.runtime_invoke(mGetStatus, g_PendingSignInSource, args, &exc);
                int status = res ? *reinterpret_cast<int*>(il.object_unbox(res)) : 1;

                if (status != 0) {
                    LogToFile(L"[Johren][TCS] SignInIfEnable complete (status=%d) — resume!", status);
                    g_PendingSignInSource = nullptr;

                    // 1. Проверяем, кто на самом деле лежит в g_TitleTcs
                    void* tcsClass = g_TitleTcs ? il.object_get_class(g_TitleTcs) : nullptr;
                    const char* tcsName = (tcsClass && il.class_get_name) ? il.class_get_name(tcsClass) : "<null>";
                    LogToFile(L"[Johren][DEBUG] Before TrySetResult: g_TitleTcs=%p, class='%hs'", g_TitleTcs, tcsName);

                    // 2. Вызываем TrySetResult и логируем его возврат (true/false)
                    if (g_TitleTcs && miTitleTcsTrySetResult) {
                        using tTrySetResult = bool(__fastcall*)(void* __this, const void* method);
                        auto fnSet = reinterpret_cast<tTrySetResult>(MethodPointer(miTitleTcsTrySetResult));
                        bool ok = fnSet ? fnSet(g_TitleTcs, miTitleTcsTrySetResult) : false;
                        LogToFile(L"[Johren][DEBUG] TrySetResult returned: %d", (int)ok);
                        g_TitleTcs = nullptr;
                    }

                    if (fnTimeDeltaTime) MH_DisableHook(fnTimeDeltaTime);
                }
            }
        }

        return oGetDeltaTime(method);
    }

    // -------------------------------------------------------------------- Установка
    static bool Hook(void* target, void* detour, void** original, const char* tag) {
        if (!target) return false;
        if (!IsExecutable(target)) {
            LogToFile(L"[Johren] ERROR: %hs - address 0x%p is not executable (MethodInfo instead of methodPointer?)", tag, target);
            return false;
        }
        MH_STATUS c = MH_CreateHook(target, detour, original);
        MH_STATUS e = (c == MH_OK) ? MH_EnableHook(target) : c;
        if (c == MH_OK && e == MH_OK) { LogToFile(L"[Johren] SUCCESS: hooked %hs at 0x%p", tag, target); return true; }
        LogToFile(L"[Johren] ERROR: hook %hs failed | Create=%d Enable=%d", tag, c, e);
        return false;
    }

    void Install(HMODULE hGameAssembly) {
        g_hGA = hGameAssembly;
        LogToFile(L"[Johren] TargetPlatform=Johren: enabling network bridge (client platform remains unchanged).");
        if (!ResolveApi()) return;
        if (!LoadSession()) return;

        const char* nsPlatform[] = { "Assets.Platform.Implementation", "Assets.Platform", "" };
        const char* nsApi[] = { "Assets.Api.Client", "Assets.Platform", "" };
        const char* nsBanner[] = { "Assets.GameUi.Services", "" };

        void* kErolabs = FindClass("ErolabsPlatform", nsPlatform, 3);
        void* kSteam = FindClass("SteamworksPlatform", nsPlatform, 3);
        void* kApi = FindClass("ApiClient", nsApi, 2);
        void* mSignIn = FindMethod(kErolabs, "TrySignInAsync", 0);
        void* mSteamSignIn = FindMethod(kSteam, "TrySignInAsync", 0);
        void* mBaseUrl = FindMethod(kApi, "get_BaseUrl", 0);
        if ((!mSignIn && !mSteamSignIn) || !mBaseUrl) {
            LogToFile(L"[Johren] TrySignInAsync/get_BaseUrl not found — bridge disabled.");
            return;
        }
        g_ApiClientClass = kApi;
        void* refSignIn = mSignIn ? mSignIn : mSteamSignIn;
        if (!PrepareAuthTypes(refSignIn)) return;

        if (!Hook(MethodPointer(mBaseUrl), &hkGetBaseUrl,
            reinterpret_cast<void**>(&oGetBaseUrl), "ApiClient.get_BaseUrl")) {
            LogToFile(L"[Johren] Failed to hook TrySignInAsync/get_BaseUrl — bridge disabled.");
            return;
        }

        bool hookedSignIn = false;
        if (mSignIn) {
            hookedSignIn |= Hook(MethodPointer(mSignIn), &hkTrySignInAsync,
                reinterpret_cast<void**>(&oTrySignInAsync), "ErolabsPlatform.TrySignInAsync");
        }
        if (mSteamSignIn && MethodPointer(mSteamSignIn) != MethodPointer(mSignIn)) {
            hookedSignIn |= Hook(MethodPointer(mSteamSignIn), &hkTrySignInAsync,
                reinterpret_cast<void**>(&oTrySignInAsync), "SteamworksPlatform.TrySignInAsync");
        }

        if (!hookedSignIn) {
            LogToFile(L"[Johren] Failed to hook TrySignIn — bridge disabled.");
            return;
        }
        g_Ready = true;
        LogToFile(L"[Johren] g_Ready = true.");
        struct { const char* name; void* detour; void** orig; } getters[] = {
            { "get_MasterDataUrl",    reinterpret_cast<void*>(&hkGetMasterDataUrl), reinterpret_cast<void**>(&oGetMasterDataUrl) },
            { "get_AssetsUrl",        reinterpret_cast<void*>(&hkGetAssetsUrl),     reinterpret_cast<void**>(&oGetAssetsUrl) },
            { "get_StaticContentUrl", reinterpret_cast<void*>(&hkGetStaticUrl),     reinterpret_cast<void**>(&oGetStaticUrl) },
        };
        for (auto& g : getters)
            if (void* m = FindMethod(kApi, g.name, 0))
                Hook(MethodPointer(m), g.detour, g.orig, g.name);

        // --- Резолв и хуки для нативного окна логина ---
        const char* nsAssets[] = { "Assets", "" };
        const char* nsSignIn[] = { "Assets.GameUi.ModalWindow.SignIn", "" };
        const char* nsTmp[] = { "TMPro", "" };

        void* kEntry = FindClass("EntryProcess", nsAssets, 2);
        void* mEntryCtor = FindMethod(kEntry, ".ctor", 18);

        void* kNav = FindClass("SignInComponentNavigation", nsSignIn, 2);
        miOpenSignInWindow3 = FindMethod(kNav, "OpenSignInWindow", 3);
        fnOpenSignInWindow3 = MethodPointer(miOpenSignInWindow3);

        void* kSignInComp = FindClass("SignInComponent", nsSignIn, 2);
        void* mBtnClick = FindMethod(kSignInComp, "<ProcessOnCreate>b__4_0", 1);
        void* fEmail = FindField(kSignInComp, "emailInputField");
        void* fPass = FindField(kSignInComp, "passwordInputField");
        if (fEmail) offEmailField = il.field_get_offset(fEmail);
        if (fPass)  offPassField = il.field_get_offset(fPass);
        LogToFile(L"[Johren][UI] Resolving SignIn: kEntry=%p, kNav=%p, kSignInComp=%p, offEmail=0x%X, offPass=0x%X",
            kEntry, kNav, kSignInComp, offEmailField, offPassField);

        void* kTmpInput = FindClass("TMP_InputField", nsTmp, 2);
        miTmpGetText = FindMethod(kTmpInput, "get_text", 0);
        fnTmpGetText = MethodPointer(miTmpGetText);

        if (mEntryCtor && fnOpenSignInWindow3 && mBtnClick && fnTmpGetText) {
            Hook(MethodPointer(mEntryCtor), &hkEntryCtor, reinterpret_cast<void**>(&oEntryCtor), "EntryProcess..ctor");
            Hook(MethodPointer(mBtnClick), &hkSignInBtnClick, reinterpret_cast<void**>(&oSignInBtnClick), "SignInComponent.OnBtnClick");
            miSignInBtnClick = mBtnClick;
            const char* nsUnity[] = { "UnityEngine", "" };
            void* kTime = FindClass("Time", nsUnity, 2);
            void* mDeltaTime = FindMethod(kTime, "get_deltaTime", 0);
            fnTimeDeltaTime = MethodPointer(mDeltaTime);
            if (fnTimeDeltaTime) {
                Hook(fnTimeDeltaTime, &hkGetDeltaTime, reinterpret_cast<void**>(&oGetDeltaTime), "Time.get_deltaTime");
            }
            void* kApp = FindClass("Application", nsUnity, 2);
            miAppQuit = FindMethod(kApp, "Quit", 0);
            fnAppQuit = MethodPointer(miAppQuit);

            const char* nsTitle[] = { "Assets.GameUi.Title", "" };
            void* kTitle = FindClass("TitleController", nsTitle, 2);
            miSignInIfEnable = FindMethod(kTitle, "SignInIfEnable", 0);
            if (miSignInIfEnable) {
                Hook(MethodPointer(miSignInIfEnable), &hkSignInIfEnable,
                    reinterpret_cast<void**>(&oSignInIfEnable), "TitleController.SignInIfEnable");
            }
            void* fBody = FindField(kSignInComp, "body");
            if (fBody) offBodyField = il.field_get_offset(fBody);

            void* kTmpText = FindClass("TMP_Text", nsTmp, 2); // Базовый класс для TextMeshProUGUI
            miTmpSetText = FindMethod(kTmpText, "set_text", 1);
            fnTmpSetText = MethodPointer(miTmpSetText);
        }
        else {
            LogToFile(L"[Johren][UI] WARN: not all UI login methods found (ctor=%p open=%p btn=%p txt=%p)",
                mEntryCtor, fnOpenSignInWindow3, mBtnClick, fnTmpGetText);
        }
    }

} // namespace JohrenBridge