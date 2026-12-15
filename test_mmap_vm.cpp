#include <Windows.h>
#include <cstdio>
#include <string>
#include "../../GTA/GTAEnhanced-Cheat/src/injector/kernel_mmap.hpp"

int wmain(int argc, wchar_t** argv)
{
    if (argc > 1 && wcscmp(argv[1], L"--child") == 0)
    {
        LoadLibraryA("Wldap32.dll");
        for (int i = 0; i < 150; ++i)
            SleepEx(100, TRUE);
        return 0;
    }

    DeleteFileA("C:\\Temp\\mmap_verified.txt");

    wchar_t selfPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    std::wstring cmd = std::wstring(L"\"") + selfPath + L"\" --child";

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi))
    {
        printf("CreateProcessW failed (%lu)\n", GetLastError());
        return 1;
    }

    Sleep(300);
    printf("Child PID=%lu\n", pi.dwProcessId);

    wchar_t dllPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, dllPath, MAX_PATH);
    wchar_t* slash = wcsrchr(dllPath, L'\\');
    if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - dllPath), L"test_mmap_dll.dll");

    bool ok = KernelManualMap::Inject(pi.dwProcessId, dllPath, "auto");
    printf("KernelManualMap::Inject(stomp=auto) => %s\n", ok ? "TRUE" : "FALSE");

    HMODULE hRas = LoadLibraryA("Wldap32.dll");
    if (hRas)
    {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(pi.hProcess, hRas, &mbi, sizeof(mbi)))
            printf("Target Wldap32 region Type=0x%lX (MEM_IMAGE=0x%X)\n", mbi.Type, MEM_IMAGE);
    }

    bool verified = false;
    for (int i = 0; i < 40; ++i)
    {
        Sleep(100);
        FILE* f = nullptr;
        if (fopen_s(&f, "C:\\Temp\\mmap_verified.txt", "r") == 0 && f)
        {
            char buf[128]{};
            if (fgets(buf, sizeof(buf), f))
            {
                printf("MARKER=%s", buf);
                if (strstr(buf, "MMAP_OK_STOMP_CPP_THREAD"))
                    verified = true;
            }
            fclose(f);
            if (verified) break;
        }
    }

    DWORD childEc = STILL_ACTIVE;
    GetExitCodeProcess(pi.hProcess, &childEc);
    printf("Child exitCode before terminate=0x%lX\n", childEc);
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (ok && verified)
    {
        printf("VM_MMAP_STOMP_TEST_PASSED\n");
        return 0;
    }
    printf("VM_MMAP_STOMP_TEST_FAILED\n");
    return 1;
}
