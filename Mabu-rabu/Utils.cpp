#include "pch.h"
#include <Windows.h>
#include <vector>
#include <sstream>

#include "Config.h"
#include "Utils.h"
#include "../MinHook/MinHook.h"

std::string ToUtf8(void* ilStr) {
    if (!ilStr || !il.string_chars) return "";
    const wchar_t* w = il.string_chars(ilStr);
    if (!w || !w[0]) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    std::string res(len ? len - 1 : 0, '\0');
    if (len > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, &res[0], len, nullptr, nullptr);
    return res;
}

    std::string ExtractJsonString(const std::string& json, const char* key) {
        std::string pattern = std::string("\"") + key + "\"";
        size_t pos = json.find(pattern);
        if (pos == std::string::npos) return "";
        pos = json.find(':', pos + pattern.size());
        if (pos == std::string::npos) return "";
        pos = json.find_first_not_of(" \t\r\n", pos + 1);
        if (pos == std::string::npos || json[pos] != '"') return "";
        size_t start = pos + 1;
        size_t end = json.find('"', start);
        if (end == std::string::npos) return "";
        return json.substr(start, end - start);
    }

    std::string ExtractJsonField(const std::string& json, const char* key) {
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

    std::string UrlEncode(const std::string& value) {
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

    // --- 1. Поиск начала функции по сигнатуре внутри нее (Pattern Scan + RtlLookupFunctionEntry) ---
    uintptr_t FindFunctionRVA(HMODULE hMod, const char* pattern, const wchar_t* funcName) {
        if (!hMod || !pattern || *pattern == '\0') {
            LogToFile(L"[Mabu-rabu] [AutoScan] Invalid arguments for %s", funcName);
            return 0;
        }

        auto dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(hMod);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            return 0;
        }

        auto ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<uint8_t*>(hMod) + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            return 0;
        }
        size_t imageSize = ntHeaders->OptionalHeader.SizeOfImage;
        uint8_t* baseBytes = reinterpret_cast<uint8_t*>(hMod);

        // Парсим строку паттерна вида "48 8B 15 ? ? ? ? B9 04"
        std::vector<int> bytes;
        std::istringstream iss(pattern);
        std::string token;
        while (iss >> token) {
            if (token == "?" || token == "??") {
                bytes.push_back(-1);
            }
            else {
                bytes.push_back(std::stoi(token, nullptr, 16));
            }
        }

        size_t patSize = bytes.size();
        if (patSize == 0 || imageSize < patSize) {
            LogToFile(L"[Mabu-rabu] [AutoScan] Pattern size mismatch for %s", funcName);
            return 0;
        }
        for (size_t i = 0; i <= imageSize - patSize; ++i) {
            bool found = true;
            for (size_t j = 0; j < patSize; ++j) {
                if (bytes[j] != -1 && baseBytes[i + j] != bytes[j]) {
                    found = false;
                    break;
                }
            }
            if (found) {
                DWORD64 matchAddr = reinterpret_cast<DWORD64>(baseBytes + i);
                DWORD64 imgBase = 0;
                PRUNTIME_FUNCTION pRuntimeFunc = RtlLookupFunctionEntry(matchAddr, &imgBase, nullptr);
                if (pRuntimeFunc != nullptr) {
                    // Идем вверх по цепочке чанков (UNW_FLAG_CHAININFO), если функция разбита компилятором
                    while (true) {
                        BYTE* unwindInfo = reinterpret_cast<BYTE*>(imgBase + pRuntimeFunc->UnwindInfoAddress);
                        BYTE flags = unwindInfo[0] >> 3;
                        if ((flags & UNW_FLAG_CHAININFO) == 0) {
                            break; // Нашли корневой пролог функции!
                        }
                        BYTE countOfCodes = unwindInfo[2];
                        // Выравниваем размер массива кодов раскрутки на 2 элемента (4 байта)
                        size_t offset = 4 + ((countOfCodes + 1) & ~1) * 2;
                        pRuntimeFunc = reinterpret_cast<PRUNTIME_FUNCTION>(unwindInfo + offset);
                    }

                    uintptr_t foundRVA = static_cast<uintptr_t>(pRuntimeFunc->BeginAddress);
                    LogToFile(L"[Mabu-rabu] [AutoScan] Found %s at RVA: 0x%llX", funcName, foundRVA);
                    return foundRVA;
                }
            }
        }

        LogToFile(L"[Mabu-rabu] [AutoScan] Pattern failed for %s", funcName);
        return 0;
    }

    // Вспомогательный поиск без прямых C++-объектов внутри __try
    static void* TryFindIL2CPPMethodInternal(HMODULE hMod, const char* namespaze, const char* className, const char* methodName, 
                                             int argsCount, void** outMethodInfo = nullptr, void** outClass = nullptr) {
        auto il2cpp_domain_get = reinterpret_cast<void* (*)()>(GetProcAddress(hMod, "il2cpp_domain_get"));
        auto il2cpp_domain_get_assemblies = reinterpret_cast<void** (*)(void*, size_t*)>(GetProcAddress(hMod, "il2cpp_domain_get_assemblies"));
        auto il2cpp_assembly_get_image = reinterpret_cast<void* (*)(void*)>(GetProcAddress(hMod, "il2cpp_assembly_get_image"));
        auto il2cpp_class_from_name = reinterpret_cast<void* (*)(void*, const char*, const char*)>(GetProcAddress(hMod, "il2cpp_class_from_name"));
        auto il2cpp_class_get_method_from_name = reinterpret_cast<void** (*)(void*, const char*, int)>(GetProcAddress(hMod, "il2cpp_class_get_method_from_name"));
        auto il2cpp_class_get_nested_types = reinterpret_cast<void* (*)(void*, void**)>(GetProcAddress(hMod, "il2cpp_class_get_nested_types"));
        auto il2cpp_class_get_name = reinterpret_cast<const char* (*)(void*)>(GetProcAddress(hMod, "il2cpp_class_get_name"));

        if (!il2cpp_domain_get || !il2cpp_domain_get_assemblies || !il2cpp_assembly_get_image ||
            !il2cpp_class_from_name || !il2cpp_class_get_method_from_name) {
            return nullptr;
        }

        bool isNested = (namespaze && strncmp(namespaze, "nested", 6) == 0 && (namespaze[6] == '\0' || namespaze[6] == ':'));
        const char* realNamespace = "";
        if (isNested) {
            realNamespace = (namespaze[6] == ':') ? (namespaze + 7) : "";
        }
        else if (namespaze) {
            realNamespace = namespaze;
        }

        void* result = nullptr;
        __try {
            void* domain = il2cpp_domain_get();
            if (!domain) return nullptr;

            size_t count = 0;
            void** assemblies = il2cpp_domain_get_assemblies(domain, &count);
            if (assemblies && count > 0) {
                for (size_t i = 0; i < count; ++i) {
                    if (!assemblies[i]) continue;
                    void* image = il2cpp_assembly_get_image(assemblies[i]);
                    if (!image) continue;

                    void* klass = nullptr;
                    if (!isNested) {
                        klass = il2cpp_class_from_name(image, realNamespace, className);
                    }
                    else if (il2cpp_class_get_nested_types && il2cpp_class_get_name) {
                        const char* dot = strchr(className, '.');
                        if (!dot) {
                            klass = il2cpp_class_from_name(image, realNamespace, className);
                        }
                        else {
                            char rootName[256] = { 0 };
                            size_t rootLen = dot - className;
                            if (rootLen < sizeof(rootName)) {
                                memcpy(rootName, className, rootLen);
                                klass = il2cpp_class_from_name(image, realNamespace, rootName);

                                const char* p = dot + 1;
                                while (*p && klass) {
                                    const char* nextDot = strchr(p, '.');
                                    size_t len = nextDot ? (nextDot - p) : strlen(p);
                                    void* iter = nullptr;
                                    void* found = nullptr;

                                    while (void* nested = il2cpp_class_get_nested_types(klass, &iter)) {
                                        const char* nName = il2cpp_class_get_name(nested);
                                        if (nName && strncmp(nName, p, len) == 0 && nName[len] == '\0') {
                                            found = nested;
                                            break;
                                        }
                                    }
                                    klass = found;
                                    if (!nextDot) break;
                                    p = nextDot + 1;
                                }
                            }
                        }
                    }

                    if (!klass) continue;

                    void** methodInfo = il2cpp_class_get_method_from_name(klass, methodName, argsCount);
                    if (methodInfo && *methodInfo) {
                        if (outMethodInfo) *outMethodInfo = methodInfo;
                        if (outClass) *outClass = klass; // <--- Возвращаем найденный Il2CppClass*
                        result = *methodInfo;
                        break;
                    }
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            result = nullptr;
        }

        return result;
    }

    void* FindMethodViaIL2CPP(HMODULE hMod, const char* namespaze, const char* className, const char* methodName,
                              int argsCount, void** outMethodInfo, void** outClass) {
        for (int attempt = 0; attempt < 16; ++attempt) {
            if (void* fnPtr = TryFindIL2CPPMethodInternal(hMod, namespaze, className, methodName, argsCount, outMethodInfo, outClass)) {
                uintptr_t rva = reinterpret_cast<uintptr_t>(fnPtr) - reinterpret_cast<uintptr_t>(hMod);
                LogToFile(L"[Mabu-rabu] [IL2CPP] Found %hs.%hs at RVA: 0x%llX (attempt %d)", className, methodName, rva, attempt + 1);
                return fnPtr;
            }
            Sleep(16);
        }

        LogToFile(L"[Mabu-rabu] [IL2CPP] Lookup failed for %hs.%hs", className, methodName);
        return nullptr;
    }

    static void __fastcall LogFilterEvent(const char* tag, uintptr_t rcx, uintptr_t rdx, uintptr_t targetMi, int isMatch) {
        // Логируем только первые 3 срабатывания для каждого хука, чтобы не спамить
        static std::vector<std::pair<const char*, int>> counts;
        for (auto& p : counts) {
            if (p.first == tag) {
                if (p.second >= 3) return;
                ++p.second;
                LogToFile(L"[Filter][%hs] %hs | RCX=0x%llX RDX=0x%llX (targetMI=0x%llX)",
                    tag, isMatch ? "PASS (OURS)" : "BLOCKED (FOLDED)", rcx, rdx, targetMi);
                return;
            }
        }
        counts.push_back({ tag, 1 });
        LogToFile(L"[Filter][%hs] %hs | RCX=0x%llX RDX=0x%llX (targetMI=0x%llX)",
            tag, isMatch ? "PASS (OURS)" : "BLOCKED (FOLDED)", rcx, rdx, targetMi);
    }


