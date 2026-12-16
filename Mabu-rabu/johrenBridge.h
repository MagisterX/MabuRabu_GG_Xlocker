#pragma once
#include <Windows.h>


namespace JohrenBridge {

    // ------------------------------------------------------- Пауза на уровне TitleController.SignInIfEnable
    static std::atomic<bool> g_ResumeEntry{ false };
    static void* miSignInIfEnable = nullptr;
    static void* miTitleTcsTrySetResult = nullptr;
    static void* g_TcsInstance = nullptr;
    static void* g_TitleController = nullptr;
    static void* g_TitleTcs = nullptr;

    static std::string g_LoginErrorPrompt;

    static void* g_ActiveSignInComp = nullptr;
    static void* miSignInBtnClick = nullptr; 
    static std::atomic<bool> g_CloseSignInWindow{ false };
    static std::atomic<bool> g_ShowSignInError{ false };

    using tSignInIfEnable = void* (__fastcall*)(void* __ret, void* __this, const void* method);
    static tSignInIfEnable oSignInIfEnable = nullptr;

    void Install(HMODULE hGameAssembly);
    void CaptureAssetUrls(void* assetsUrl, void* staticContentUrl); // до оригинала CreateAssetEnv
    void EnterJohrenPhase();                                        // после оригинала CreateAssetEnv
    bool IsJohrenPhase();
    void StartJohrenTokenMint(HMODULE hGA);
    bool HandleJohrenMintResponse(HMODULE hGA, void* ownerReq, const std::string& responseText);

}
