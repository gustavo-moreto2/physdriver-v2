#include <Windows.h>
#include <cstdio>
#include <string>

static DWORD WINAPI WorkerThread(LPVOID)
{
    std::string msg = "MMAP_OK_STOMP_CPP_THREAD";

    FILE* f = nullptr;
    if (fopen_s(&f, "C:\\Temp\\mmap_verified.txt", "w") == 0 && f)
    {
        fprintf(f, "%s\n", msg.c_str());
        fclose(f);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        HANDLE h = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
    }
    return TRUE;
}
