#pragma once


static struct Il2Cpp {
    void* (*domain_get)();
    void** (*domain_get_assemblies)(void*, size_t*);
    void* (*assembly_get_image)(void*);
    void* (*class_from_name)(void*, const char*, const char*);
    const char* (*class_get_name)(void*);
    void* (*class_get_method_from_name)(void*, const char*, int);
    void* (*class_get_field_from_name)(void*, const char*);
    bool           (*class_is_valuetype)(void*);
    int32_t(*class_value_size)(void*, uint32_t*);
    void* (*class_from_il2cpp_type)(void*);
    void* (*type_get_class_or_element_class)(void*);
    int            (*type_get_type)(void*);
    void* (*field_get_type)(void*);
    int32_t(*field_get_offset)(void*);
    void           (*field_set_value)(void*, void*, void*);
    void* (*field_get_value_object)(void*, void*);
    void           (*field_static_get_value)(void*, void*);
    void* (*method_get_return_type)(void*);
    uint32_t(*method_get_param_count)(void*);
    uint32_t(*method_get_flags)(void*, uint32_t*);
    void* (*object_new)(void*);
    void* (*object_unbox)(void*);
    void* (*object_get_class)(void*);
    void* (*runtime_invoke)(void*, void*, void**, void**);
    void* (*string_new)(const char*);
    const wchar_t* (*string_chars)(void*);
} il{};

#define BIND(name, sig) il.name = reinterpret_cast<sig>(GetProcAddress(g_hGA, "il2cpp_" #name))

// Вспомогательная функция чтения Il2CppString* как const wchar_t*
static inline const wchar_t* GetIl2CppStringPtr(void* il2cppStr) {
    if (!il2cppStr) return L"<null>";
    // В 64-битном IL2CPP: +0x10 = int length, +0x14 = wchar_t chars
    return reinterpret_cast<const wchar_t*>(reinterpret_cast<uintptr_t>(il2cppStr) + 0x14);
}

std::string ToUtf8(void* ilStr);
std::string ExtractJsonString(const std::string& json, const char* key);
std::string ExtractJsonField (const std::string& json, const char* key);
std::string UrlEncode        (const std::string& value);
void* FindMethodViaIL2CPP(HMODULE hMod, const char* namespaze, const char* className, const char* methodName, int argsCount, void** outMethodInfo = nullptr);
void* CreateMethodInfoFilter(void* targetMethodInfo, void* detourFn, void** ppOriginal, const char* tag = "unknown");

