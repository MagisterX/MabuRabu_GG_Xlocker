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
    static void* TryFindIL2CPPMethodInternal(HMODULE hMod, const char* namespaze, const char* className, const char* methodName, int argsCount, void** outMethodInfo = nullptr) {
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


    void* FindMethodViaIL2CPP(HMODULE hMod, const char* namespaze, const char* className, const char* methodName, int argsCount, void** outMethodInfo) {
        for (int attempt = 0; attempt < 16; ++attempt) {
            if (void* fnPtr = TryFindIL2CPPMethodInternal(hMod, namespaze, className, methodName, argsCount, outMethodInfo)) {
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

    void* CreateMethodInfoFilter(void* targetMethodInfo, void* detourFn, void** ppOriginal, const char* tag) {
        uint8_t* stub = reinterpret_cast<uint8_t*>(
            VirtualAlloc(nullptr, 256, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!stub) return nullptr;

        // Таблица данных вынесена на 0xC0 (код занимает ~0x7E байт — наложения гарантированно нет)
        *reinterpret_cast<void**>(stub + 0xC0) = targetMethodInfo;
        *reinterpret_cast<void**>(stub + 0xC8) = detourFn;
        *reinterpret_cast<void***>(stub + 0xD0) = ppOriginal;
        *reinterpret_cast<const char**>(stub + 0xD8) = tag;
        *reinterpret_cast<void**>(stub + 0xE0) = reinterpret_cast<void*>(&LogFilterEvent);

        uint8_t* p = stub;

        // Сохраняем volatile GPR (48 байт)
        *p++ = 0x51;                                // push rcx
        *p++ = 0x52;                                // push rdx
        *p++ = 0x41; *p++ = 0x50;                   // push r8
        *p++ = 0x41; *p++ = 0x51;                   // push r9
        *p++ = 0x41; *p++ = 0x52;                   // push r10
        *p++ = 0x41; *p++ = 0x53;                   // push r11

        // Выделяем 0x78 байт на стеке
        *p++ = 0x48; *p++ = 0x83; *p++ = 0xEC; *p++ = 0x78; // sub rsp, 0x78

        // Сохраняем XMM0..XMM3 в [rsp+0x30..0x60]
        *p++ = 0x0F; *p++ = 0x11; *p++ = 0x44; *p++ = 0x24; *p++ = 0x30;
        *p++ = 0x0F; *p++ = 0x11; *p++ = 0x4C; *p++ = 0x24; *p++ = 0x40;
        *p++ = 0x0F; *p++ = 0x11; *p++ = 0x54; *p++ = 0x24; *p++ = 0x50;
        *p++ = 0x0F; *p++ = 0x11; *p++ = 0x5C; *p++ = 0x24; *p++ = 0x60;

        // r9 = targetMethodInfo (0xC0)
        *p++ = 0x4C; *p++ = 0x8B; *p++ = 0x0D;
        int32_t dMi1 = static_cast<int32_t>((stub + 0xC0) - (p + 4));
        memcpy(p, &dMi1, 4); p += 4;

        // isMatch = (rdx == r9) || (rcx == r9)
        *p++ = 0x31; *p++ = 0xC0;                   // xor eax, eax
        *p++ = 0x4C; *p++ = 0x39; *p++ = 0xCA;      // cmp rdx, r9
        *p++ = 0x0F; *p++ = 0x94; *p++ = 0xC0;      // sete al
        *p++ = 0x4C; *p++ = 0x39; *p++ = 0xC9;      // cmp rcx, r9
        *p++ = 0x41; *p++ = 0x0F; *p++ = 0x94; *p++ = 0xC2; // sete r10b
        *p++ = 0x44; *p++ = 0x08; *p++ = 0xD0;      // or al, r10b

        // Аргументы для LogFilterEvent(tag, rcx, rdx, targetMi, isMatch)
        *p++ = 0x48; *p++ = 0x89; *p++ = 0x44; *p++ = 0x24; *p++ = 0x20; // [rsp+0x20] = isMatch
        *p++ = 0x49; *p++ = 0x89; *p++ = 0xD0;      // mov r8, rdx
        *p++ = 0x48; *p++ = 0x89; *p++ = 0xCA;      // mov rdx, rcx
        *p++ = 0x48; *p++ = 0x8B; *p++ = 0x0D;      // mov rcx, tag (0xD8)
        int32_t dTag = static_cast<int32_t>((stub + 0xD8) - (p + 4));
        memcpy(p, &dTag, 4); p += 4;

        // call LogFilterEvent (0xE0)
        *p++ = 0xFF; *p++ = 0x15;
        int32_t dLog = static_cast<int32_t>((stub + 0xE0) - (p + 4));
        memcpy(p, &dLog, 4); p += 4;

        // Восстанавливаем XMM0..XMM3 и GPR
        *p++ = 0x0F; *p++ = 0x10; *p++ = 0x44; *p++ = 0x24; *p++ = 0x30;
        *p++ = 0x0F; *p++ = 0x10; *p++ = 0x4C; *p++ = 0x24; *p++ = 0x40;
        *p++ = 0x0F; *p++ = 0x10; *p++ = 0x54; *p++ = 0x24; *p++ = 0x50;
        *p++ = 0x0F; *p++ = 0x10; *p++ = 0x5C; *p++ = 0x24; *p++ = 0x60;
        *p++ = 0x48; *p++ = 0x83; *p++ = 0xC4; *p++ = 0x78; // add rsp, 0x78
        *p++ = 0x41; *p++ = 0x5B;                   // pop r11
        *p++ = 0x41; *p++ = 0x5A;                   // pop r10
        *p++ = 0x41; *p++ = 0x59;                   // pop r9
        *p++ = 0x41; *p++ = 0x58;                   // pop r8
        *p++ = 0x5A;                                // pop rdx
        *p++ = 0x59;                                // pop rcx

        // Финальная проверка: if (rdx == targetMethodInfo || rcx == targetMethodInfo) -> detourFn
        *p++ = 0x48; *p++ = 0x8B; *p++ = 0x05;      // mov rax, targetMethodInfo (0xC0)
        int32_t dMi2 = static_cast<int32_t>((stub + 0xC0) - (p + 4));
        memcpy(p, &dMi2, 4); p += 4;

        *p++ = 0x48; *p++ = 0x39; *p++ = 0xC2;      // cmp rdx, rax
        *p++ = 0x74; *p++ = 0x05;                   // je is_ours (+5)
        *p++ = 0x48; *p++ = 0x39; *p++ = 0xC1;      // cmp rcx, rax
        *p++ = 0x75; *p++ = 0x06;                   // jne not_ours (+6)

        // is_ours: jmp [detourFn] (0xC8)
        *p++ = 0xFF; *p++ = 0x25;
        int32_t dDet = static_cast<int32_t>((stub + 0xC8) - (p + 4));
        memcpy(p, &dDet, 4); p += 4;

        // not_ours: mov rax, ppOriginal (0xD0); jmp [rax]
        *p++ = 0x48; *p++ = 0x8B; *p++ = 0x05;
        int32_t dOrig = static_cast<int32_t>((stub + 0xD0) - (p + 4));
        memcpy(p, &dOrig, 4); p += 4;
        *p++ = 0xFF; *p++ = 0x20;

        FlushInstructionCache(GetCurrentProcess(), stub, 256);
        return stub;
    }

