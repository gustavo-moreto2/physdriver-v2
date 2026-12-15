#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>

#define IOCTL_PING           0x221C00
#define IOCTL_GET_CTX        0x221C10
#define IOCTL_READ_MEM       0x221C14
#define IOCTL_WRITE_MEM      0x221A5C
#define IOCTL_ALLOC_MEM      0x221C50
#define IOCTL_FREE_MEM       0x221C54
#define IOCTL_ENUM_THREADS   0x221C6C
#define IOCTL_QUEUE_USER_APC 0x221C70

#define GG_CAP_ENUM_THREADS (1ULL << 12)
#define GG_CAP_USER_APC     (1ULL << 13)

#pragma pack(push, 1)
struct GG_Buf {
    uint64_t f[7];
};
#pragma pack(pop)
static_assert(sizeof(GG_Buf) == 0x38, "must be 0x38");

static bool Io(HANDLE h, DWORD code, GG_Buf& b)
{
    DWORD ret = 0;
    return DeviceIoControl(h, code, &b, sizeof(b), &b, sizeof(b), &ret, nullptr) != FALSE;
}

int main(int argc, char** argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
    {
        // Enter alertable wait so kernel user-APC fires cleanly
        for (int i = 0; i < 40; ++i)
            SleepEx(100, TRUE);
        return 0;
    }

    HANDLE hDrv = CreateFileW(L"\\\\.\\GGDriver", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hDrv == INVALID_HANDLE_VALUE)
        hDrv = CreateFileW(L"\\\\.\\GLOBALROOT\\Device\\GGDriverV2", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hDrv == INVALID_HANDLE_VALUE)
    {
        printf("FAIL: CreateFileW(\\\\.\\GGDriver) err=%lu\n", GetLastError());
        return 1;
    }

    GG_Buf ping{};
    if (!Io(hDrv, IOCTL_PING, ping))
    {
        printf("FAIL: IOCTL_PING err=%lu\n", GetLastError());
        return 2;
    }
    printf("PING ver=0x%llX caps=0x%llX\n", ping.f[1], ping.f[3]);
    if ((ping.f[3] & GG_CAP_ENUM_THREADS) == 0 || (ping.f[3] & GG_CAP_USER_APC) == 0)
    {
        printf("FAIL: missing new caps (caps=0x%llX)\n", ping.f[3]);
        return 3;
    }

    wchar_t selfPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    std::wstring cmdLine = L"\"";
    cmdLine += selfPath;
    cmdLine += L"\" --child";

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmdLine[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi))
    {
        printf("FAIL: CreateProcessW child err=%lu\n", GetLastError());
        return 4;
    }
    Sleep(200);

    GG_Buf ctxReq{};
    ctxReq.f[0] = pi.dwProcessId;
    if (!Io(hDrv, IOCTL_GET_CTX, ctxReq))
    {
        printf("FAIL: IOCTL_GET_CTX err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 5;
    }
    uint64_t ctx = ctxReq.f[3];

    // Allocate 1 page RWX in child
    GG_Buf allocReq{};
    allocReq.f[1] = ctx;
    allocReq.f[3] = 0x1000;
    allocReq.f[4] = PAGE_EXECUTE_READWRITE;
    if (!Io(hDrv, IOCTL_ALLOC_MEM, allocReq))
    {
        printf("FAIL: IOCTL_ALLOC_MEM err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 6;
    }
    uint64_t remotePage = allocReq.f[2];
    uint64_t flagAddr   = remotePage + 0x100;

    // Shellcode: mov dword ptr [rcx], 0x1337BEEF; ret  (C7 01 EF BE 37 13 C3)
    uint8_t code[7] = { 0xC7, 0x01, 0xEF, 0xBE, 0x37, 0x13, 0xC3 };
    GG_Buf wrReq{};
    wrReq.f[1] = ctx;
    wrReq.f[2] = remotePage;
    wrReq.f[3] = reinterpret_cast<uint64_t>(code);
    wrReq.f[4] = sizeof(code);
    if (!Io(hDrv, IOCTL_WRITE_MEM, wrReq))
    {
        printf("FAIL: IOCTL_WRITE_MEM err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 7;
    }

    // Enumerate threads of child via IOCTL_ENUM_THREADS
    GG_Buf thrReq{};
    thrReq.f[1] = ctx;
    thrReq.f[2] = 0; // Index 0
    if (!Io(hDrv, IOCTL_ENUM_THREADS, thrReq) || thrReq.f[3] == 0)
    {
        printf("FAIL: IOCTL_ENUM_THREADS err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 8;
    }
    printf("ENUM_THREADS count=%llu tid0=%llu (expected=%lu)\n",
           thrReq.f[4], thrReq.f[3], pi.dwThreadId);

    // Queue user-mode APC via kernel driver
    GG_Buf apcReq{};
    apcReq.f[1] = ctx;
    apcReq.f[2] = thrReq.f[3];
    apcReq.f[3] = remotePage;
    apcReq.f[4] = flagAddr;
    if (!Io(hDrv, IOCTL_QUEUE_USER_APC, apcReq))
    {
        printf("FAIL: IOCTL_QUEUE_USER_APC err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 9;
    }

    Sleep(300);

    uint32_t observed = 0;
    GG_Buf rdReq{};
    rdReq.f[1] = ctx;
    rdReq.f[2] = flagAddr;
    rdReq.f[3] = reinterpret_cast<uint64_t>(&observed);
    rdReq.f[4] = sizeof(observed);
    if (!Io(hDrv, IOCTL_READ_MEM, rdReq))
    {
        printf("FAIL: IOCTL_READ_MEM err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 10;
    }

    // Free remote page
    GG_Buf freeReq{};
    freeReq.f[1] = ctx;
    freeReq.f[2] = remotePage;
    Io(hDrv, IOCTL_FREE_MEM, freeReq);

    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hDrv);

    if (observed != 0x1337BEEFu)
    {
        printf("FAIL: APC flag mismatch got=0x%08X expected=0x1337BEEF\n", observed);
        return 11;
    }

    printf("VM_DRIVER_TEST_PASSED (APC executed via kernel, observed=0x%08X)\n", observed);
    return 0;
}
