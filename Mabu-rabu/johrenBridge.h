#pragma once
#include <Windows.h>


namespace JohrenBridge {
    void Install(HMODULE hGameAssembly);
    void CaptureAssetUrls(void* assetsUrl, void* staticContentUrl); // до оригинала CreateAssetEnv
    void EnterJohrenPhase();                                        // после оригинала CreateAssetEnv
    bool IsJohrenPhase();
    void StartJohrenTokenMint(HMODULE hGA);
    bool HandleJohrenMintResponse(HMODULE hGA, void* ownerReq, const std::string& responseText);

}
