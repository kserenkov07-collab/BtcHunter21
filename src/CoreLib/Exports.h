#pragma once

#ifdef CoreLib_EXPORTS
#define CORELIB_API __declspec(dllexport)
#else
#define CORELIB_API __declspec(dllimport)
#endif

typedef void (*FoundCallback)(const char* mnemonic, const char* address, const char* privateKey);

extern "C" {
    CORELIB_API void GenerateMnemonic(char* buffer, int bufferSize);
    CORELIB_API bool OpenDatabase(const char* dbPath);
    CORELIB_API void CloseDatabase();
    CORELIB_API bool IsAddressTarget(const char* address);
    CORELIB_API void AddTarget(const char* address, const char* chain, double balance);
    CORELIB_API int GetTargetCount();

    CORELIB_API bool StartHunter(const char* dbPath, int threadCount, int addressTypesMask);
    CORELIB_API void StopHunter();
    CORELIB_API void SetFoundCallback(FoundCallback cb);
    CORELIB_API uint64_t GetHunterCheckedCount();
}