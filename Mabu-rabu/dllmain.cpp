// dllmain.cpp : Определяет точку входа для приложения DLL.
#include "pch.h"
// Проброс всех 17 экспортов оригинальной version.dll (x64)
#pragma comment(linker, "/export:GetFileVersionInfoA=C:\\Windows\\System32\\version.GetFileVersionInfoA")
#pragma comment(linker, "/export:GetFileVersionInfoByHandle=C:\\Windows\\System32\\version.GetFileVersionInfoByHandle")
#pragma comment(linker, "/export:GetFileVersionInfoExA=C:\\Windows\\System32\\version.GetFileVersionInfoExA")
#pragma comment(linker, "/export:GetFileVersionInfoExW=C:\\Windows\\System32\\version.GetFileVersionInfoExW")
#pragma comment(linker, "/export:GetFileVersionInfoSizeA=C:\\Windows\\System32\\version.GetFileVersionInfoSizeA")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExA=C:\\Windows\\System32\\version.GetFileVersionInfoSizeExA")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExW=C:\\Windows\\System32\\version.GetFileVersionInfoSizeExW")
#pragma comment(linker, "/export:GetFileVersionInfoSizeW=C:\\Windows\\System32\\version.GetFileVersionInfoSizeW")
#pragma comment(linker, "/export:GetFileVersionInfoW=C:\\Windows\\System32\\version.GetFileVersionInfoW")
#pragma comment(linker, "/export:VerFindFileA=C:\\Windows\\System32\\version.VerFindFileA")
#pragma comment(linker, "/export:VerFindFileW=C:\\Windows\\System32\\version.VerFindFileW")
#pragma comment(linker, "/export:VerInstallFileA=C:\\Windows\\System32\\version.VerInstallFileA")
#pragma comment(linker, "/export:VerInstallFileW=C:\\Windows\\System32\\version.VerInstallFileW")
#pragma comment(linker, "/export:VerLanguageNameA=C:\\Windows\\System32\\version.VerLanguageNameA")
#pragma comment(linker, "/export:VerLanguageNameW=C:\\Windows\\System32\\version.VerLanguageNameW")
#pragma comment(linker, "/export:VerQueryValueA=C:\\Windows\\System32\\version.VerQueryValueA")
#pragma comment(linker, "/export:VerQueryValueW=C:\\Windows\\System32\\version.VerQueryValueW")

#include <Windows.h>
#include "../MinHook/MinHook.h"

#include <strsafe.h>
#include <string>
#include <vector>
#include <sstream>

#include "Config.h"
#include "johrenBridge.h"
#include "Utils.h"


// Конвертация GamePlatform в BundleConfiguration.BundleTypes
int ToBundleType(GamePlatform platform) {
    switch (platform) {
    case GamePlatform::Steamworks: return 6; // В BundleTypes Steamworks = 6
    case GamePlatform::Nutaku:     return 7; // В BundleTypes Nutaku = 7
    default:                       return static_cast<int>(platform); // 1..5 совпадают
    }
}

//хук на лого эролбаа
typedef void(__fastcall* tFloatingBtnShowEdge)(void* __this, int fromState, const void* method);
tFloatingBtnShowEdge oFloatingBtnShowEdge = nullptr;

void __fastcall hkFloatingBtnShowEdge(void* __this, int fromState, const void* method) {
    if (g_Config.DisableLabsLogo) {
        LogToFile(L"[Mabu-rabu] Blocking Erolabs floating button (ShowAtEdge)");
        return;
    }
    oFloatingBtnShowEdge(__this, fromState, method);
}

// Johren: подменяем ТОЛЬКО ApplicationConfiguration.GamePlatform (аналог ForceJohren).
// BundleConfiguration / bc.neko остаются EroLabs — иначе Android-путь и крэш каждого боя.
static inline bool IsJohren() { return g_Config.TargetPlatform == GamePlatform::Johren; }
static inline bool SpoofBundle() { return g_Config.ForcePlatform && !IsJohren(); }

// Флаг активен только внутри текущего потока на время выполнения CreateAssetEnvironmentSettings
thread_local bool g_SpoofPlatformForAssets = false;

// --- Хук на BundleConfiguration.get_GamePlatform ---
typedef int(__fastcall* tBundleGetGamePlatform)(void* __this, const void* method);
tBundleGetGamePlatform oBundleGetGamePlatform = nullptr;

int __fastcall hkBundleGetGamePlatform(void* __this, const void* method) {
    int orig = oBundleGetGamePlatform(__this, method);
    if (SpoofBundle()) {
        int target = static_cast<int>(g_Config.TargetPlatform);
        if (orig != target) {
            static int logCount = 0;
            if (logCount < 10) {
                LogToFile(L"[Mabu-rabu] Spoofing BundleGamePlatform: %d -> %d", orig, target);
                logCount++;
            }
        }
        return target;
    }
    return orig;
}

// Локальный флаг потока: активен только внутри трех целевых методов
thread_local bool g_SpoofPlatform = false;

// Вспомогательная лямбда или функция для удобного логирования каждого хука
bool CreateAndEnableHook(const wchar_t* name, uintptr_t base, uintptr_t rva, void* detour, void** original) {
    void* target = reinterpret_cast<void*>(base + rva);
    MH_STATUS createStatus = MH_CreateHook(target, detour, original);
    if (createStatus != MH_OK) {
        LogToFile(L"[Mabu-rabu] ERROR: MH_CreateHook failed for %s (RVA: 0x%llX, Addr: 0x%p) | Status: %d",
            name, rva, target, createStatus);
        return false;
    }

    MH_STATUS enableStatus = MH_EnableHook(target);
    if (enableStatus != MH_OK) {
        LogToFile(L"[Mabu-rabu] ERROR: MH_EnableHook failed for %s (Addr: 0x%p) | Status: %d",
            name, target, enableStatus);
        return false;
    }

    LogToFile(L"[Mabu-rabu] SUCCESS: Hooked %s (RVA: 0x%llX, Addr: 0x%p)", name, rva, target);
    return true;
}

// Глобальные буферы для захваченных динамических ссылок EroLabs
static std::string g_CapturedAssetsUrl;
static std::string g_CapturedStaticUrl;
static std::string g_CapturedAssetsVersion;
static void* g_OurErolabsEnvReq = nullptr;

// Указатели на методы Best.HTTP
using tCreateGet = void* (__fastcall*)(void* url, const void* method);
using tSetHeader = void(__fastcall*)(void* __this, void* name, void* value, const void* method);
using tSendRequest = void* (__fastcall*)(void* __this, const void* method);
using tGetDataAsText = void* (__fastcall*)(void* __this, const void* method);
using tGetFirstHeaderVal = void* (__fastcall*)(void* __this, void* name, const void* method);
using tFinishedReceiving = void(__fastcall*)(void* __this, const void* method);

static tCreateGet         fnCreateGet = nullptr;
static tSetHeader         fnSetHeader = nullptr;
static tSendRequest       fnSendRequest = nullptr;
static tGetDataAsText     fnGetDataAsText = nullptr;
static tGetFirstHeaderVal fnGetFirstHeader = nullptr;
static tFinishedReceiving oFinishedReceiving = nullptr;

// 1. Хук на HTTPResponse.FinishedContentReceiving — ловим ответы зонда EroLabs и цепочки минта Johren
void __fastcall hkFinishedContentReceiving(void* __this, const void* method) {
    oFinishedReceiving(__this, method);
    if (!__this) return;

    void* ownerReq = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(__this) + 0x68);
    if (!ownerReq) return;

    static HMODULE hGA = GetModuleHandleA("GameAssembly.dll");

    // Вспомогательная лямбда для чтения DataAsText в UTF-8
    auto readText = [&]() -> std::string {
        void* ilText = fnGetDataAsText ? fnGetDataAsText(__this, nullptr) : nullptr;
        const wchar_t* wText = GetIl2CppStringPtr(ilText);
        if (!wText || !wText[0]) return "";
        int len = WideCharToMultiByte(CP_UTF8, 0, wText, -1, nullptr, 0, nullptr, nullptr);
        std::string res(len ? len - 1 : 0, '\0');
        if (len > 1) WideCharToMultiByte(CP_UTF8, 0, wText, -1, &res[0], len, nullptr, nullptr);
        return res;
        };

    // 1. Проверяем, не ответ ли это на User.St или gadgets/makeRequest
    if (hGA && JohrenBridge::HandleJohrenMintResponse(hGA, ownerReq, readText())) {
        return;
    }

    // 2. Проверяем ответ зонда EroLabs EnvConfiguration
    if (!g_OurErolabsEnvReq || ownerReq != g_OurErolabsEnvReq) return;
    g_OurErolabsEnvReq = nullptr;

    using tStrNew = void* (*)(const char*);
    static auto fnStrNew = reinterpret_cast<tStrNew>(GetProcAddress(hGA, "il2cpp_string_new"));

    std::string json = readText();
    if (!json.empty()) {
        g_CapturedAssetsUrl = ExtractJsonString(json, "assetsUrl");
        g_CapturedStaticUrl = ExtractJsonString(json, "staticContentUrl");
    }

    if (fnGetFirstHeader && fnStrNew) {
        void* ilVer = fnGetFirstHeader(__this, fnStrNew("x-assets-version"), nullptr);
        const wchar_t* wVer = GetIl2CppStringPtr(ilVer);
        if (wVer && wVer[0]) {
            int len = WideCharToMultiByte(CP_UTF8, 0, wVer, -1, nullptr, 0, nullptr, nullptr);
            std::string ver(len ? len - 1 : 0, '\0');
            if (len > 1) WideCharToMultiByte(CP_UTF8, 0, wVer, -1, &ver[0], len, nullptr, nullptr);
            g_CapturedAssetsVersion = ver;
        }
    }

    LogToFile(L"[Johren] Native Best.HTTP captured EroLabs URLs: ver=%hs, assets=%hs",
        g_CapturedAssetsVersion.c_str(), g_CapturedAssetsUrl.c_str());
}

static void SendErolabsEnvProbe() {
    static bool sent = false;
    if (sent) return;

    static HMODULE hGA = GetModuleHandleA("GameAssembly.dll");
    if (!hGA) {
        LogToFile(L"[Johren][Probe] SKIP: GameAssembly.dll handle is null.");
        return;
    }

    using tStrNew = void* (*)(const char*);
    static auto fnStrNew = reinterpret_cast<tStrNew>(GetProcAddress(hGA, "il2cpp_string_new"));
    if (!fnStrNew) {
        LogToFile(L"[Johren][Probe] SKIP: il2cpp_string_new export not found.");
        return;
    }

    static void* miCreateGet = nullptr;
    static void* miSetHeader = nullptr;
    static void* miSendRequest = nullptr;
    static bool apisResolved = false;

    if (!apisResolved) {
        fnCreateGet = reinterpret_cast<tCreateGet>(FindMethodViaIL2CPP(hGA, "Best.HTTP", "HTTPRequest", "CreateGet", 1, &miCreateGet));
        fnSetHeader = reinterpret_cast<tSetHeader>(FindMethodViaIL2CPP(hGA, "Best.HTTP", "HTTPRequest", "SetHeader", 2, &miSetHeader));
        fnSendRequest = reinterpret_cast<tSendRequest>(FindMethodViaIL2CPP(hGA, "Best.HTTP", "HTTPRequest", "Send", 0, &miSendRequest));
        fnGetDataAsText = reinterpret_cast<tGetDataAsText>(FindMethodViaIL2CPP(hGA, "Best.HTTP", "HTTPResponse", "get_DataAsText", 0));
        fnGetFirstHeader = reinterpret_cast<tGetFirstHeaderVal>(FindMethodViaIL2CPP(hGA, "Best.HTTP", "HTTPResponse", "GetFirstHeaderValue", 1));
        apisResolved = true;
    }

    if (!fnCreateGet || !fnSetHeader || !fnSendRequest) {
        LogToFile(L"[Johren][Probe] SKIP: Best.HTTP request APIs missing (CreateGet=%p, SetHeader=%p, Send=%p).",
            fnCreateGet, fnSetHeader, fnSendRequest);
        return;
    }

    if (!fnGetDataAsText || !fnGetFirstHeader) {
        LogToFile(L"[Johren][Probe] WARN: Best.HTTP response APIs missing (get_DataAsText=%p, GetFirstHeaderValue=%p) — ответ может не распарситься.",
            fnGetDataAsText, fnGetFirstHeader);
    }

    void* urlStr = fnStrNew("https://api-game-eastus2.muvluv-girls-garden.com/api/Environment/EnvConfiguration");
    if (!urlStr) {
        LogToFile(L"[Johren][Probe] SKIP: il2cpp_string_new returned null for URL.");
        return;
    }

    void* req = fnCreateGet(urlStr, miCreateGet);
    if (!req) {
        LogToFile(L"[Johren][Probe] SKIP: HTTPRequest.CreateGet returned null.");
        return;
    }

    fnSetHeader(req, fnStrNew("Accept"), fnStrNew("application/json"), miSetHeader);
    fnSetHeader(req, fnStrNew("X-Platform"), fnStrNew("erolabs"), miSetHeader);
    fnSetHeader(req, fnStrNew("X-Device"), fnStrNew("client"), miSetHeader);
    fnSetHeader(req, fnStrNew("X-Rating"), fnStrNew("adult"), miSetHeader);

    g_OurErolabsEnvReq = req;
    sent = true;
    fnSendRequest(req, miSendRequest);
    LogToFile(L"[Johren][Probe] Sent isolated Best.HTTP probe to eastus2 EnvConfiguration (req=0x%p).", req);
}


typedef void(__fastcall* tUpdateDataModel)(void* __this, void* arguments, const void* method);
tUpdateDataModel oUpdateDataModel = nullptr;

thread_local GamePlatform g_OverridePlatform = GamePlatform::Unknown;

// --- 1. Хук на ApplicationConfiguration.get_GamePlatform ---
typedef uintptr_t(__fastcall* tGetGamePlatform)(void* __this, const void* method, uintptr_t a3, uintptr_t a4);
static tGetGamePlatform oGetGamePlatform = nullptr;
uintptr_t __fastcall hkGetGamePlatform(void* __this, const void* method, uintptr_t a3, uintptr_t a4) {
    uintptr_t rawRet = oGetGamePlatform(__this, method, a3, a4);

    // Если это чужой сфёлденный геттер (вернул указатель > 100 или __this пустой) — не трогаем
    if (!__this || rawRet > 100) {
        return rawRet;
    }

    int platform = static_cast<int>(rawRet);
    int origPlatform = platform;

    if (IsJohren()) {
        SendErolabsEnvProbe();

        static HMODULE hGA = GetModuleHandleA("GameAssembly.dll");
        if (hGA) JohrenBridge::StartJohrenTokenMint(hGA);
    }

    if (IsJohren() && JohrenBridge::IsJohrenPhase()) platform = (int)GamePlatform::Erolabs;
    else if (g_Config.ForcePlatform)                 platform = (int)g_Config.TargetPlatform;

    static int n0 = 0;
    if (n0 < 3) { ++n0; LogToFile(L"[Mabu-rabu] AppGamePlatform -> %d", platform); }
    if (platform == 58) return static_cast<uintptr_t>(platform);

    if (g_SpoofPlatformForAssets && g_Config.FullPatch == ForceMode::ForceEnable
        && platform == (int)GamePlatform::Nutaku) {
        int target = (int)GamePlatform::Steamworks;
        LogToFile(L"[Mabu-rabu] Forcing Nutaku to eat ffs.neko patch: %d -> %d", platform, target);
        return static_cast<uintptr_t>(target);
    }

    if (g_SpoofPlatform && platform != GetCockpitPlatform()) {
        static int spoofLogCount = 0;
        if (spoofLogCount < 20) {
            LogToFile(L"[Mabu-rabu] Spoofing GamePlatform: %d -> %d", platform, GetCockpitPlatform());
            spoofLogCount++;
        }
        return static_cast<uintptr_t>(GetCockpitPlatform());
    }

    // Если платформу подменили — возвращаем новое значение `platform`, иначе нетронутый `rawRet`
    return (platform != origPlatform) ? static_cast<uintptr_t>(platform) : rawRet;
}

void __fastcall hkUpdateDataModel(void* __this, void* arguments, const void* method) {
    static bool logged = false;
    if (!logged) {
        LogToFile(L"[Mabu-rabu] Triggered: BattleController.UpdateDataModel");
        logged = true;
    }
    if (g_Config.Cockpit != ForceMode::Default)
        g_SpoofPlatform = true;
    oUpdateDataModel(__this, arguments, method);
    g_SpoofPlatform = false;
}

typedef void* (__fastcall* tRuntimeDeserialize)(void* __this, void* reader, void* options, const void* method);
tRuntimeDeserialize oRuntimeDeserialize = nullptr;

void* __fastcall hkRuntimeDeserialize(void* __this, void* reader, void* options, const void* method) {
    void* runtimeObj = oRuntimeDeserialize(__this, reader, options, method);

    if (runtimeObj != nullptr) {
        static int callIndex = 0;
        callIndex++;

        bool* pIsRated = reinterpret_cast<bool*>(reinterpret_cast<uintptr_t>(runtimeObj) + 0x10);
        bool orig = *pIsRated;

        // 1-й вызов = rc.neko (управляется X_patch)
        if (callIndex == 1 && g_Config.X_patch != ForceMode::Default) {
            bool target = (g_Config.X_patch == ForceMode::ForceEnable);
            *pIsRated = target;
            LogToFile(L"[Mabu-rabu] [X-patch / rc.neko] Patching IsRated: %d -> %d", (int)orig, (int)target);
        }
    }

    return runtimeObj;
}

size_t GetFieldOffset(HMODULE hMod, void* klass, const char* fieldName) {
    if (!klass) return 0;
    auto il2cpp_class_get_field_from_name = reinterpret_cast<void* (*)(void*, const char*)>(GetProcAddress(hMod, "il2cpp_class_get_field_from_name"));
    auto il2cpp_field_get_offset = reinterpret_cast<size_t(*)(void*)>(GetProcAddress(hMod, "il2cpp_field_get_offset"));

    if (!il2cpp_class_get_field_from_name || !il2cpp_field_get_offset) return 0;

    void* field = il2cpp_class_get_field_from_name(klass, fieldName);
    return field ? il2cpp_field_get_offset(field) : 0;
}

typedef void(__fastcall* Create_t)(void* __this, void* method);
Create_t oCreate = nullptr;

void __fastcall hkCreate(void* __this, void* method) {

    oCreate(__this, method);
    if (!g_Config.MosaLina) return;
    if (!__this) return;

    static size_t offSettings = 0;
    static size_t offKeyword = 0;
    static bool resolvedOffsets = false;

    static HMODULE hGameAssembly = GetModuleHandleA("GameAssembly.dll");

    static auto il2cpp_object_get_class = reinterpret_cast<void* (*)(void*)>(GetProcAddress(hGameAssembly, "il2cpp_object_get_class"));
    static auto il2cpp_string_new = reinterpret_cast<void* (*)(const char*)>(GetProcAddress(hGameAssembly, "il2cpp_string_new"));
    static auto il2cpp_string_chars = reinterpret_cast<const wchar_t* (*)(void*)>(GetProcAddress(hGameAssembly, "il2cpp_string_chars"));

    if (!il2cpp_object_get_class || !il2cpp_string_new || !il2cpp_string_chars) {

        LogToFile(L"[Demosaic] CRITICAL: Failed to resolve IL2CPP string/object exports! Update required.");

        return;
    }

    // 1. Ищем оффсет поля settings один раз
    if (!resolvedOffsets) {
        void* mosaicClass = il2cpp_object_get_class(__this);
        offSettings = GetFieldOffset(hGameAssembly, mosaicClass, "passSettings"); // Уточни имя поля в дампе!
        if (!offSettings) {
            LogToFile(L"[Demosaic] ERROR: Field 'passSettings' not found in MosaicRendererFeature! Game update broke offset lookup.");

            return;
        }
    }

    // 2. Достаем объект settings
    void* settings = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(__this) + offSettings);
    if (!settings) {
        LogToFile(L"[Demosaic-Debug] this: 0x%p | passSettings is NULL", __this);

        return;
    }

    // 3. Ищем оффсет <Keyword>k__BackingField один раз
    if (!resolvedOffsets) {
        void* settingsClass = il2cpp_object_get_class(settings);
        offKeyword = GetFieldOffset(hGameAssembly, settingsClass, "<Keyword>k__BackingField");
        if (!offKeyword) {
            LogToFile(L"[Demosaic] ERROR: Field '<Keyword>k__BackingField' not found in Settings! Game update changed property name.");

            return;
        }
        resolvedOffsets = true;
    }

    // 4. Читаем текущий Keyword до подмены
    void* oldKeywordObj = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(settings) + offKeyword);
    const wchar_t* oldKeywordStr = oldKeywordObj ? il2cpp_string_chars(oldKeywordObj) : L"<null>";

    // 5. Подменяем на пустышку
    const char* newKeyword = "GG_MOSALINA";
    void* newKeywordObj = il2cpp_string_new(newKeyword);
    if (!newKeywordObj) {
        LogToFile(L"[Demosaic] ERROR: il2cpp_string_new returned nullptr!");

        return;
    }

    LogToFile(L"[Demosaic-Debug] this: 0x%p | Current Keyword: '%s' (offSettings: 0x%zX, offKeyword: 0x%zX)",
        __this, oldKeywordStr, offSettings, offKeyword);
    //замена тут, как же неочевидно
    *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(settings) + offKeyword) = newKeywordObj;

    // 6. Логируем успешную подмену и старый кейворд
    LogToFile(L"[Demosaic] SUCCESS: Replaced Keyword '%s' -> '%hs' (offSettings: 0x%zX, offKeyword: 0x%zX)",
        oldKeywordStr, newKeyword, offSettings, offKeyword);
}

// --- 3. Обертка для CharacterIllustViewerController.Refresh ---
typedef void(__fastcall* tRefreshIllustViewer)(void* __this, void* args, const void* method);
tRefreshIllustViewer oRefreshIllustViewer = nullptr;

void __fastcall hkRefreshIllustViewer(void* __this, void* args, const void* method) {
    static bool logged = false;
    if (!logged) {
        LogToFile(L"[Mabu-rabu] Triggered: CharacterIllustViewerController.Refresh");
        logged = true;
    }
    if(g_Config.Cockpit !=ForceMode::Default)
        g_SpoofPlatform = true;
    oRefreshIllustViewer(__this, args, method);
    g_SpoofPlatform = false;
}

typedef void* (__fastcall* tCreateAssetEnv)(void* __this, void* assetsUrl, void* staticContentUrl, const void* method);
tCreateAssetEnv oCreateAssetEnv = nullptr;

typedef bool(__fastcall* tFileExists)(void* path, const void* method);
tFileExists oFileExists = nullptr;

bool __fastcall hkFileExists(void* path, const void* method) {
    if (path != nullptr) {
        const wchar_t* pathStr = GetIl2CppStringPtr(path);
        if (wcsstr(pathStr, L"ffs.neko") != nullptr) {
            LogToFile(L"[Mabu-rabu] [AssetEnv] Spoofing File.Exists -> true for: %s", pathStr);
            return true;
        }
    }
    return oFileExists(path, method);
}

// 2. Хук на System.IO.File.ReadAllBytes(string path)
typedef void* (__fastcall* tFileReadAllBytes)(void* path, const void* method);
tFileReadAllBytes oFileReadAllBytes = nullptr;

void* __fastcall hkFileReadAllBytes(void* path, const void* method) {
    if (path != nullptr && wcsstr(GetIl2CppStringPtr(path), L"ffs.neko") != nullptr) {
        static HMODULE hMod = GetModuleHandleA("GameAssembly.dll");
        static auto il2cpp_get_corlib = reinterpret_cast<void* (*)()>(GetProcAddress(hMod, "il2cpp_get_corlib"));
        static auto il2cpp_class_from_name = reinterpret_cast<void* (*)(void*, const char*, const char*)>(GetProcAddress(hMod, "il2cpp_class_from_name"));
        static auto il2cpp_array_new = reinterpret_cast<void* (*)(void*, uintptr_t)>(GetProcAddress(hMod, "il2cpp_array_new"));

        void* byteClass = il2cpp_class_from_name(il2cpp_get_corlib(), "System", "Byte");
        void* arr = il2cpp_array_new(byteClass, 2);

        uint8_t* data = reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(arr) + 0x20);
        data[0] = 0x91;
        data[1] = (g_Config.FullPatch == ForceMode::ForceEnable) ? 0xC3 : 0xC2;

        LogToFile(L"[Mabu-rabu] [AssetEnv] Spoofed ReadAllBytes ffs.neko -> 91 %02X", data[1]);
        return arr;
    }
    return oFileReadAllBytes(path, method);
}

void* __fastcall hkCreateAssetEnv(void* __this, void* assetsUrl, void* staticContentUrl, const void* method) {
    if (IsJohren()) JohrenBridge::CaptureAssetUrls(assetsUrl, staticContentUrl);
    LogToFile(L"[Mabu-rabu] Triggered: EnvironmentService.CreateAssetEnvironmentSettings");

    static HMODULE hGameAssembly = GetModuleHandleA("GameAssembly.dll");

    // 1. Вставляем закэшированные ссылки ДО вызова oCreateAssetEnv
    if (IsJohren() && !g_CapturedAssetsUrl.empty() && !g_CapturedStaticUrl.empty()) {
        using tStrNew = void* (*)(const char*);
        static auto fnStrNew = reinterpret_cast<tStrNew>(GetProcAddress(hGameAssembly, "il2cpp_string_new"));

        if (fnStrNew) {
            void* newAssets = fnStrNew(g_CapturedAssetsUrl.c_str());
            void* newStatic = fnStrNew(g_CapturedStaticUrl.c_str());

            if (newAssets && newStatic) {
                // Подменяем входные аргументы для oCreateAssetEnv
                assetsUrl = newAssets;
                staticContentUrl = newStatic;

                // Записываем в цепочку: EnvironmentService (__this) -> apiClient (+0x18) -> env (+0x50) -> Configuration (+0x10)
                __try {
                    uintptr_t envSvc = reinterpret_cast<uintptr_t>(__this);
                    uintptr_t apiClient = envSvc ? *reinterpret_cast<uintptr_t*>(envSvc + 0x18) : 0;
                    uintptr_t envModel = apiClient ? *reinterpret_cast<uintptr_t*>(apiClient + 0x50) : 0;

                    if (envModel) {
                        if (!g_CapturedAssetsVersion.empty()) {
                            *reinterpret_cast<void**>(envModel + 0x18) = fnStrNew(g_CapturedAssetsVersion.c_str()); // <AssetsVersion>
                        }
                        uintptr_t envCfg = *reinterpret_cast<uintptr_t*>(envModel + 0x10);
                        if (envCfg) {
                            *reinterpret_cast<void**>(envCfg + 0x20) = newAssets; // <AssetsUrl>
                            *reinterpret_cast<void**>(envCfg + 0x30) = newStatic; // <StaticContentUrl>
                        }
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER) {
                    LogToFile(L"[Johren] WARN: не удалось записать в ApiClient.env, но аргументы подменены.");
                }
            }
        }
    }
    void* pFileExists = nullptr;
    void* pReadAllBytes = nullptr;
    bool hookedExists = false;
    bool hookedRead = false;
    if (g_Config.TargetPlatform == GamePlatform::Steamworks || g_Config.TargetPlatform == GamePlatform::Nutaku) {
        pFileExists = FindMethodViaIL2CPP(hGameAssembly, "System.IO", "File", "Exists", 1);
        pReadAllBytes = FindMethodViaIL2CPP(hGameAssembly, "System.IO", "File", "ReadAllBytes", 1);

        hookedExists = false;
        hookedRead = false;

        if (pFileExists && MH_CreateHook(pFileExists, &hkFileExists, reinterpret_cast<void**>(&oFileExists)) == MH_OK) {
            hookedExists = (MH_EnableHook(pFileExists) == MH_OK);
        }
        if (pReadAllBytes && MH_CreateHook(pReadAllBytes, &hkFileReadAllBytes, reinterpret_cast<void**>(&oFileReadAllBytes)) == MH_OK) {
            hookedRead = (MH_EnableHook(pReadAllBytes) == MH_OK);
        }
        g_SpoofPlatformForAssets = true;
    }

    // Вызываем оригинал (игра сама увидит ffs.neko, прочитает наши байты и пойдет по нужной ветке)
    void* result = oCreateAssetEnv(__this, assetsUrl, staticContentUrl, method);
    if (g_Config.TargetPlatform == GamePlatform::Steamworks || g_Config.TargetPlatform == GamePlatform::Nutaku) {
        g_SpoofPlatformForAssets = false;

        // Сразу сносим оба системных хука
        if (hookedExists) {
            MH_DisableHook(pFileExists);
            MH_RemoveHook(pFileExists);
        }
        if (hookedRead) {
            MH_DisableHook(pReadAllBytes);
            MH_RemoveHook(pReadAllBytes);
        }
    }
    // Логируем итоговые URL ассетов из AssetEnvironmentSettings (+0x10 и +0x18), чтобы убедиться в смене ветки
    if (result != nullptr) {
        void* bundleUrlObj = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(result) + 0x10);
        void* directUrlObj = *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(result) + 0x18);
        LogToFile(L"[Mabu-rabu] [AssetEnv] BundleAssetUrl: %s", GetIl2CppStringPtr(bundleUrlObj));
        LogToFile(L"[Mabu-rabu] [AssetEnv] DirectAssetUrl: %s", GetIl2CppStringPtr(directUrlObj));
        LogToFile(L"[Mabu-rabu] [AssetEnv] AssetsVersion (derived from URL): %hs",
            g_CapturedAssetsVersion.c_str());
    }

    return result;
}

typedef void* (__fastcall* tBundleDeserialize)(void* __this, void* reader, void* options, const void* method);
tBundleDeserialize oBundleDeserialize = nullptr;

void* __fastcall hkBundleDeserialize(void* __this, void* reader, void* options, const void* method) {
    // Вызываем оригинальную десериализацию bc.neko
    void* bundleObj = oBundleDeserialize(__this, reader, options, method);

    if (SpoofBundle() && bundleObj != nullptr) {
        // Поле <BundleType>k__BackingField лежит строго по смещению +0x10
        int* pBundleType = reinterpret_cast<int*>(reinterpret_cast<uintptr_t>(bundleObj) + 0x10);
        int origType = *pBundleType;
        int targetType = ToBundleType(g_Config.TargetPlatform);
        *pBundleType = targetType;
        LogToFile(L"[Mabu-rabu] [ForcePlatform / bc.neko] Patching BundleType: %d -> %d", origType, targetType);
    }

    return bundleObj;
}

// Сюда переносим установку всех IL2CPP-хуков — она выполнится в главном потоке Unity!
void OnIL2CPPInitialized(HMODULE hGameAssembly) {
    LogToFile(L"[Mabu-rabu] Inside hk_il2cpp_init (Main Thread). Setting up hooks...");

    auto HookIL2CPP = [&](const char* ns, const char* cls, const char* method, void* detour, void** original, int argsCount = 0, bool useFilter = false) {
        void* methodInfo = nullptr;
        void* target = FindMethodViaIL2CPP(hGameAssembly, ns, cls, method, argsCount, &methodInfo);
        if (!target || !methodInfo) {
            LogToFile(L"[Mabu-rabu] ERROR: Method not found: %hs.%hs::%hs\n", ns, cls, method);
            return;
        }

        void* hookTarget = detour;
        if (useFilter) {
            void* filteredDetour = CreateMethodInfoFilter(methodInfo, detour, original, method);
            if (filteredDetour) hookTarget = filteredDetour;
        }

        MH_STATUS stCreate = MH_CreateHook(target, hookTarget, original);
        MH_STATUS stEnable = (stCreate == MH_OK) ? MH_EnableHook(target) : stCreate;
        if (stCreate == MH_OK && stEnable == MH_OK) {
            LogToFile(L"[Mabu-rabu] SUCCESS: Hooked %hs.%hs at 0x%p (MethodInfo=0x%p)", cls, method, target, methodInfo);
        }
        else {
            LogToFile(L"[Mabu-rabu] ERROR: Failed to hook %hs.%hs | Create: %d, Enable: %d", cls, method, stCreate, stEnable);
        }
        };

    // Теперь можно безопасно искать сколь угодно много классов и методов по именам!
    HookIL2CPP("Assets.Platform", "BundleConfiguration", "get_GamePlatform", &hkBundleGetGamePlatform, reinterpret_cast<void**>(&oBundleGetGamePlatform));

    HookIL2CPP("Assets.GameUi.Services", "EnvironmentService", "CreateAssetEnvironmentSettings", &hkCreateAssetEnv, reinterpret_cast<void**>(&oCreateAssetEnv), 2);

    // Сюда же можно перенести и остальные хуки (или оставить их здесь)
    uintptr_t base = reinterpret_cast<uintptr_t>(hGameAssembly);
  
    // 1. Хук на десериализатор bc.neko (заменяет правку файла на диске)
    HookIL2CPP(
        "nested:MessagePack",
        "GeneratedMessagePackResolver.Assets.Platform.BundleConfigurationFormatter",
        "Deserialize",
        &hkBundleDeserialize,
        reinterpret_cast<void**>(&oBundleDeserialize),
        2
    );
    // 2. Хук на ApplicationConfiguration.get_GamePlatform
    HookIL2CPP("Assets.Configuration", "ApplicationConfiguration", "get_GamePlatform", &hkGetGamePlatform, reinterpret_cast<void**>(&oGetGamePlatform));

    //3. кокпит
    HookIL2CPP(
        "Assets.Battle",
        "BattleController",
        "UpdateDataModel",
        &hkUpdateDataModel,
        reinterpret_cast<void**>(&oUpdateDataModel),
        1
    );
    HookIL2CPP(
        "Assets.GameUi.CharacterDetail.CharacterIllustViewer",
        "CharacterIllustViewerController",
        "Refresh",
        &hkRefreshIllustViewer,
        reinterpret_cast<void**>(&oRefreshIllustViewer),
        1
    );

    //4. цензура    
    HookIL2CPP(
        "nested:MessagePack",
        "GeneratedMessagePackResolver.Assets.Configuration.RuntimeConfigurationFormatter",
        "Deserialize",
        &hkRuntimeDeserialize,
        reinterpret_cast<void**>(&oRuntimeDeserialize),
        2
    );    

    //5 Lab circle annihilation cannon
    //In the name of clean screenshots
    if (g_Config.DisableLabsLogo && g_Config.TargetPlatform == GamePlatform::Erolabs)
        HookIL2CPP("Erolabs.Sdk", "FloatingButtonPresenter", "ShowAtEdge", &hkFloatingBtnShowEdge, reinterpret_cast<void**>(&oFloatingBtnShowEdge), 1);

    // 6 Johren bridge
    if (g_Config.TargetPlatform == GamePlatform::Johren) {
        HookIL2CPP("Best.HTTP", "HTTPResponse", "FinishedContentReceiving", &hkFinishedContentReceiving, reinterpret_cast<void**>(&oFinishedReceiving), 0);
        JohrenBridge::Install(hGameAssembly);
    }

    //MosaLina
    if (g_Config.MosaLina)
        HookIL2CPP("Assets.CustomRendererFeatures", "MosaicRendererFeature", "Create", &hkCreate, reinterpret_cast<void**>(&oCreate), 0);

     //...
}

typedef int(__fastcall* t_il2cpp_init)(const char* domain_name);
t_il2cpp_init o_il2cpp_init = nullptr;

typedef int(__fastcall* t_il2cpp_init_utf16)(const wchar_t* domain_name);
t_il2cpp_init_utf16 o_il2cpp_init_utf16 = nullptr;

static bool s_HooksInstalled = false;

void RunOnceOnIL2CPPInit() {
    if (s_HooksInstalled) return;
    s_HooksInstalled = true;

    if (HMODULE hGameAssembly = GetModuleHandleA("GameAssembly.dll")) {
        OnIL2CPPInitialized(hGameAssembly);
    }
}

int __fastcall hk_il2cpp_init(const char* domain_name) {
    int res = o_il2cpp_init ? o_il2cpp_init(domain_name) : 0;
    RunOnceOnIL2CPPInit();
    return res;
}

int __fastcall hk_il2cpp_init_utf16(const wchar_t* domain_name) {
    int res = o_il2cpp_init_utf16 ? o_il2cpp_init_utf16(domain_name) : 0;
    RunOnceOnIL2CPPInit();
    return res;
}

// --- Хук на LoadLibraryExW для мгновенного перехвата GameAssembly.dll ---
// Целевой адрес LoadLibraryExW из kernelbase.dll и указатель на оригинал
static void* g_LoadLibraryExWTarget = nullptr;

typedef HMODULE(WINAPI* tLoadLibraryExW)(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
static tLoadLibraryExW oLoadLibraryExW = nullptr;

static void HookIl2CppInitFunction(HMODULE hGameAssembly, const char* procName, void* detour, void** original) {
    void* target = reinterpret_cast<void*>(GetProcAddress(hGameAssembly, procName));
    if (!target) {
        LogToFile(L"[Mabu-rabu] Export not found: %hs", procName);
        return;
    }

    MH_STATUS stCreate = MH_CreateHook(target, detour, original);
    if (stCreate != MH_OK) {
        LogToFile(L"[Mabu-rabu] ERROR: MH_CreateHook failed for %hs (Status: %d)", procName, stCreate);
        return;
    }

    MH_STATUS stEnable = MH_EnableHook(target);
    if (stEnable != MH_OK) {
        LogToFile(L"[Mabu-rabu] ERROR: MH_EnableHook failed for %hs (Status: %d)", procName, stEnable);
        return;
    }

    LogToFile(L"[Mabu-rabu] Hooked %hs at 0x%p", procName, target);
}

static bool ContainsGameAssemblyName(LPCWSTR fileName) {
    if (!fileName) {
        return false;
    }

    // Проверяем имя файла без учёта регистра (на случай GameAssembly.dll / gameassembly.dll)
    const wchar_t* targetName = L"GameAssembly.dll";
    const size_t targetLen = wcslen(targetName);
    const size_t pathLen = wcslen(fileName);

    if (pathLen < targetLen) {
        return false;
    }

    return _wcsicmp(fileName + pathLen - targetLen, targetName) == 0;
}

HMODULE WINAPI hkLoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE hMod = oLoadLibraryExW ? oLoadLibraryExW(lpLibFileName, hFile, dwFlags) : nullptr;

    static std::atomic<bool> s_Il2CppHooked{ false };
    if (hMod != nullptr && ContainsGameAssemblyName(lpLibFileName)) {
        bool expected = false;
        if (s_Il2CppHooked.compare_exchange_strong(expected, true)) {
            LogToFile(L"[Mabu-rabu] GameAssembly.dll loaded at 0x%p. Hooking il2cpp_init...", hMod);

            HookIl2CppInitFunction(
                hMod,
                "il2cpp_init",
                reinterpret_cast<void*>(&hk_il2cpp_init),
                reinterpret_cast<void**>(&o_il2cpp_init)
            );

            HookIl2CppInitFunction(
                hMod,
                "il2cpp_init_utf16",
                reinterpret_cast<void*>(&hk_il2cpp_init_utf16),
                reinterpret_cast<void**>(&o_il2cpp_init_utf16)
            );

            // Отключаем только сам хук LoadLibraryExW по реальному целевому адресу
            if (g_LoadLibraryExWTarget != nullptr) {
                MH_STATUS stDisable = MH_DisableHook(g_LoadLibraryExWTarget);
                if (stDisable == MH_OK) {
                    LogToFile(L"[Mabu-rabu] Disabled LoadLibraryExW hook");
                }
                else {
                    LogToFile(L"[Mabu-rabu] WARNING: Failed to disable LoadLibraryExW hook (Status: %d)", stDisable);
                }
            }
        }
    }

    return hMod;
}


BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        wchar_t exePath[MAX_PATH] = { 0 };
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (wcsstr(exePath, L"muv_luv_girlsgarden_cl.exe") == nullptr &&
            wcsstr(exePath, L"muv_luv_girlsgardenx_cl.exe") == nullptr) {
            return TRUE;
        }

        RotateLogFile();

        LoadConfig();
        LogToFile(L"[Mabu-rabu] DLL_PROCESS_ATTACH in game process. Hooking LoadLibraryExW...");

        MH_Initialize();
        // В DllMain вместо MH_CreateHook(&LoadLibraryExW, ...):
        if (HMODULE hKernelBase = GetModuleHandleW(L"kernelbase.dll")) {
            g_LoadLibraryExWTarget = reinterpret_cast<void*>(GetProcAddress(hKernelBase, "LoadLibraryExW"));
        }

        if (g_LoadLibraryExWTarget != nullptr) {
            MH_STATUS stCreate = MH_CreateHook(
                g_LoadLibraryExWTarget,
                reinterpret_cast<void*>(&hkLoadLibraryExW),
                reinterpret_cast<void**>(&oLoadLibraryExW)
            );
            if (stCreate == MH_OK) {
                MH_EnableHook(g_LoadLibraryExWTarget);
            }
        }
        MH_EnableHook(MH_ALL_HOOKS);
    }
    else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
    }
    return TRUE;
}
