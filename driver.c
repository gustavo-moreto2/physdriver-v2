#include <ntifs.h>
#include <ntddk.h>
#include <intrin.h>

#define IOCTL_PING           0x221C00
#define IOCTL_FIND_PROCESS   0x221C04
#define IOCTL_ATTACH         0x221A58
#define IOCTL_WRITE_MEM      0x221A5C
#define IOCTL_GET_CTX        0x221C10
#define IOCTL_READ_MEM       0x221C14
#define IOCTL_VIRTUAL_QUERY  0x221C1C
#define IOCTL_GET_CR3        0x221C20
#define IOCTL_VA_TO_PA       0x221C24
#define IOCTL_READ_PHYS      0x221C28
#define IOCTL_READ_VIRT_PHYS 0x221C2C
#define IOCTL_LDR_WALK       0x221C48
#define IOCTL_ENUM_MODULES   0x221C4C
#define IOCTL_ALLOC_MEM      0x221C50
#define IOCTL_FREE_MEM       0x221C54
#define IOCTL_CFG_MARK       0x221C58
#define IOCTL_PROTECT_MEM    0x221C5C
#define IOCTL_PATTERN_SCAN   0x221C60
#define IOCTL_BATCH_READ     0x221C64
#define IOCTL_SUSPEND_RESUME 0x221C68
#define IOCTL_ENUM_THREADS   0x221C6C
#define IOCTL_QUEUE_USER_APC 0x221C70

#define GG_TAG          'DGVG'
#define GG_VERSION      0x00020100ULL  /* v2.1.0 */
#define GG_MIN_ADDR     0x10000ULL
#define GG_MAX_ADDR     0x7FFFFFFFFFFFULL
#define GG_MAX_RW       0x200000ULL    /* 2 MB */
#define GG_MAX_SCAN     0x4000000ULL   /* 64 MB per pattern scan call */
#define GG_SCAN_CHUNK   0x10000ULL     /* 64 KB */
#define GG_MAX_PATTERN  64
#define GG_MAX_BATCH    512

#define GG_CAP_RW_VIRT      (1ULL << 0)
#define GG_CAP_LDR_WALK     (1ULL << 1)
#define GG_CAP_ENUM_MODS    (1ULL << 2)
#define GG_CAP_VIRTUAL_Q    (1ULL << 3)
#define GG_CAP_ALLOC_FREE   (1ULL << 4)
#define GG_CAP_CFG_MARK     (1ULL << 5)
#define GG_CAP_PROTECT      (1ULL << 6)
#define GG_CAP_PHYS_MEM     (1ULL << 7)
#define GG_CAP_PATTERN_SCAN (1ULL << 8)
#define GG_CAP_BATCH_READ   (1ULL << 9)
#define GG_CAP_FIND_PROC    (1ULL << 10)
#define GG_CAP_SUSPEND      (1ULL << 11)
#define GG_CAP_ENUM_THREADS (1ULL << 12)
#define GG_CAP_USER_APC     (1ULL << 13)

NTKERNELAPI NTSTATUS NTAPI MmCopyVirtualMemory(
    PEPROCESS SourceProcess, PVOID SourceAddress,
    PEPROCESS TargetProcess, PVOID TargetAddress,
    SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode, PSIZE_T ReturnSize);

NTKERNELAPI PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS Process);
NTKERNELAPI PPEB  NTAPI PsGetProcessPeb(PEPROCESS Process);
NTKERNELAPI NTSTATUS NTAPI IoCreateDriver(
    PUNICODE_STRING DriverName,
    PDRIVER_INITIALIZE InitializationFunction);
NTKERNELAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);
NTKERNELAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect);
NTKERNELAPI NTSTATUS NTAPI PsSuspendProcess(PEPROCESS Process);
NTKERNELAPI NTSTATUS NTAPI PsResumeProcess(PEPROCESS Process);
NTKERNELAPI HANDLE   NTAPI PsGetThreadProcessId(PETHREAD Thread);
NTKERNELAPI BOOLEAN  NTAPI PsIsThreadTerminating(PETHREAD Thread);

typedef VOID (*PKNORMAL_ROUTINE)(
    PVOID NormalContext, PVOID SystemArgument1, PVOID SystemArgument2);
typedef VOID (*PKKERNEL_ROUTINE)(
    PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine,
    PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2);
typedef VOID (*PKRUNDOWN_ROUTINE)(PKAPC Apc);

NTKERNELAPI VOID NTAPI KeInitializeApc(
    PKAPC Apc, PETHREAD Thread, ULONG Environment,
    PKKERNEL_ROUTINE KernelRoutine, PKRUNDOWN_ROUTINE RundownRoutine,
    PKNORMAL_ROUTINE NormalRoutine, KPROCESSOR_MODE ApcMode,
    PVOID NormalContext);

NTKERNELAPI BOOLEAN NTAPI KeInsertQueueApc(
    PKAPC Apc, PVOID SystemArgument1, PVOID SystemArgument2, KPRIORITY Increment);

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef MM_COPY_MEMORY_PHYSICAL
#define MM_COPY_MEMORY_PHYSICAL 0x1
#endif

typedef struct _GG_SYSTEM_PROCESS_INFO {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER Reserved[3];
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
} GG_SYSTEM_PROCESS_INFO, *PGG_SYSTEM_PROCESS_INFO;

#pragma pack(push, 1)
typedef struct _GG_PID_REQ {
    ULONG64 Pid, F08, F10, F18, F20, F28, F30;
} GG_PID_REQ, *PGG_PID_REQ;

typedef struct _GG_PING_REQ {
    ULONG64 Magic;
    ULONG64 OutVersion;
    ULONG64 OutMaxRw;
    ULONG64 OutCaps;
    ULONG64 OutTick;
    ULONG64 Reserved[2];
} GG_PING_REQ, *PGG_PING_REQ;

typedef struct _GG_FIND_PROC_REQ {
    CHAR    Name[32];
    ULONG64 OutPid;
    ULONG64 OutSessionId;
    ULONG64 OutThreads;
} GG_FIND_PROC_REQ, *PGG_FIND_PROC_REQ;

typedef struct _GG_RW_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx, Src, Dst, Size;
    UCHAR   Tail[16];
} GG_RW_REQ, *PGG_RW_REQ;

typedef struct _GG_LDR_REQ {
    ULONG64 Pid;
    CHAR    Name[24];
    ULONG64 OutBase;
    ULONG64 OutSize;
    ULONG64 Reserved;
} GG_LDR_REQ, *PGG_LDR_REQ;

typedef struct _GG_ENUM_MOD_REQ {
    ULONG64 Pid;
    ULONG64 Index;
    ULONG64 OutBase;
    ULONG64 OutSize;
    CHAR    OutName[24];
} GG_ENUM_MOD_REQ, *PGG_ENUM_MOD_REQ;

typedef struct _GG_VQ_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Addr;
    ULONG64 OutState;
    ULONG64 OutProtect;
    ULONG64 OutSize;
    ULONG64 Reserved;
} GG_VQ_REQ, *PGG_VQ_REQ;

typedef struct _GG_CR3_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Pid;
    ULONG64 OutCr3;
    ULONG64 OutRawCr3;
    ULONG64 Reserved[2];
} GG_CR3_REQ, *PGG_CR3_REQ;

typedef struct _GG_V2P_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Va;
    ULONG64 Cr3;
    ULONG64 OutPa;
    ULONG64 OutPageSize;
    ULONG64 OutFlags;
} GG_V2P_REQ, *PGG_V2P_REQ;

typedef struct _GG_PHYS_REQ {
    UCHAR   Pad[8];
    ULONG64 PhysAddr;
    ULONG64 Dst;
    ULONG64 Size;
    ULONG64 OutBytes;
    ULONG64 Reserved[2];
} GG_PHYS_REQ, *PGG_PHYS_REQ;

typedef struct _GG_ALLOC_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Addr;
    ULONG64 Size;
    ULONG64 Protect;
    ULONG64 AllocType;
    ULONG64 Reserved;
} GG_ALLOC_REQ, *PGG_ALLOC_REQ;

typedef struct _GG_CFG_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 BaseAddr;
    ULONG64 RegionSize;
    ULONG64 Offset;
    ULONG64 Flags;
    ULONG64 Reserved;
} GG_CFG_REQ, *PGG_CFG_REQ;

typedef struct _GG_PROT_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Addr;
    ULONG64 Size;
    ULONG64 NewProtect;
    ULONG64 OutOldProtect;
    ULONG64 Reserved;
} GG_PROT_REQ, *PGG_PROT_REQ;

typedef struct _GG_SCAN_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 StartAddr;
    ULONG64 ScanSize;
    ULONG64 PatternPtr;
    ULONG64 MaskPtr;
    ULONG64 PatternLenAndOut; /* IN: low 32 = PatternLen; OUT: matched VA */
} GG_SCAN_REQ, *PGG_SCAN_REQ;

typedef struct _GG_BATCH_ENTRY {
    ULONG64 Src;
    ULONG64 Dst;
    ULONG64 Size;
} GG_BATCH_ENTRY, *PGG_BATCH_ENTRY;

typedef struct _GG_BATCH_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 EntriesPtr;
    ULONG64 Count;
    ULONG64 OutSucceeded;
    ULONG64 Reserved[2];
} GG_BATCH_REQ, *PGG_BATCH_REQ;

typedef struct _GG_SUSP_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Suspend; /* 1 = suspend, 0 = resume */
    ULONG64 Reserved[4];
} GG_SUSP_REQ, *PGG_SUSP_REQ;

typedef struct _GG_ENUM_THR_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Index;
    ULONG64 OutTid;
    ULONG64 OutCount;
    ULONG64 Reserved[2];
} GG_ENUM_THR_REQ, *PGG_ENUM_THR_REQ;

typedef struct _GG_APC_REQ {
    UCHAR   Pad[8];
    ULONG64 Ctx;
    ULONG64 Tid;
    ULONG64 UserFunc;
    ULONG64 UserArg;
    ULONG64 Reserved[2];
} GG_APC_REQ, *PGG_APC_REQ;
#pragma pack(pop)

C_ASSERT(sizeof(GG_PID_REQ)       == 0x38);
C_ASSERT(sizeof(GG_PING_REQ)      == 0x38);
C_ASSERT(sizeof(GG_FIND_PROC_REQ) == 0x38);
C_ASSERT(sizeof(GG_RW_REQ)        == 0x38);
C_ASSERT(sizeof(GG_LDR_REQ)       == 0x38);
C_ASSERT(sizeof(GG_ENUM_MOD_REQ)  == 0x38);
C_ASSERT(sizeof(GG_VQ_REQ)        == 0x38);
C_ASSERT(sizeof(GG_CR3_REQ)       == 0x38);
C_ASSERT(sizeof(GG_V2P_REQ)       == 0x38);
C_ASSERT(sizeof(GG_PHYS_REQ)      == 0x38);
C_ASSERT(sizeof(GG_ALLOC_REQ)     == 0x38);
C_ASSERT(sizeof(GG_CFG_REQ)       == 0x38);
C_ASSERT(sizeof(GG_PROT_REQ)      == 0x38);
C_ASSERT(sizeof(GG_SCAN_REQ)      == 0x38);
C_ASSERT(sizeof(GG_BATCH_REQ)     == 0x38);
C_ASSERT(sizeof(GG_SUSP_REQ)      == 0x38);

static UNICODE_STRING g_DevName = RTL_CONSTANT_STRING(L"\\Device\\GGDriverV2");
static UNICODE_STRING g_SymLink = RTL_CONSTANT_STRING(L"\\GLOBAL??\\GGDriver");

static volatile LONG s_LastAttachedPid = 0;

static ULONG64 EncodeCtx(ULONG64 pid) { return pid ^ 0x5A5A3C3C11223344ULL; }
static ULONG   DecodeCtx(ULONG64 ctx) { return (ULONG)(ctx ^ 0x5A5A3C3C11223344ULL); }

static CHAR ToLowerAscii(CHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (CHAR)(c | 0x20) : c;
}

static NTSTATUS CopyFromTarget(PEPROCESS target, ULONG64 src, PVOID dst, SIZE_T size)
{
    SIZE_T copied = 0;
    return MmCopyVirtualMemory(
        target, (PVOID)(ULONG_PTR)src,
        PsGetCurrentProcess(), dst,
        size, KernelMode, &copied);
}

static NTSTATUS ReadPhysical(ULONG64 physAddr, PVOID dst, SIZE_T size, PSIZE_T outCopied)
{
    MM_COPY_ADDRESS srcAddr;
    srcAddr.PhysicalAddress.QuadPart = (LONGLONG)physAddr;
    SIZE_T copied = 0;
    NTSTATUS st = MmCopyMemory(dst, srcAddr, size, MM_COPY_MEMORY_PHYSICAL, &copied);
    if (outCopied) *outCopied = copied;
    return st;
}

static ULONG64 GetProcessCr3(PEPROCESS target, PULONG64 outRawCr3)
{
    KAPC_STATE apc;
    KeStackAttachProcess(target, &apc);
    ULONG64 cr3 = __readcr3();
    KeUnstackDetachProcess(&apc);
    if (outRawCr3) *outRawCr3 = cr3;
    return cr3 & 0x000FFFFFFFFFF000ULL;
}

static NTSTATUS TranslateVaToPa(ULONG64 dirBase, ULONG64 va, PULONG64 outPa, PULONG64 outPageSize, PULONG64 outFlags)
{
    if (!dirBase || va >= GG_MAX_ADDR) return STATUS_INVALID_PARAMETER;

    ULONG64 pml4Idx = (va >> 39) & 0x1FFULL;
    ULONG64 pdptIdx = (va >> 30) & 0x1FFULL;
    ULONG64 pdIdx   = (va >> 21) & 0x1FFULL;
    ULONG64 ptIdx   = (va >> 12) & 0x1FFULL;

    ULONG64 pml4e = 0, pdpte = 0, pde = 0, pte = 0;
    SIZE_T copied = 0;

    NTSTATUS st = ReadPhysical((dirBase & 0x000FFFFFFFFFF000ULL) + pml4Idx * 8ULL, &pml4e, 8, &copied);
    if (!NT_SUCCESS(st) || !(pml4e & 1ULL)) return STATUS_UNSUCCESSFUL;

    st = ReadPhysical((pml4e & 0x000FFFFFFFFFF000ULL) + pdptIdx * 8ULL, &pdpte, 8, &copied);
    if (!NT_SUCCESS(st) || !(pdpte & 1ULL)) return STATUS_UNSUCCESSFUL;
    if (pdpte & (1ULL << 7)) {
        *outPa = (pdpte & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFFULL);
        if (outPageSize) *outPageSize = 0x40000000ULL;
        if (outFlags) *outFlags = pdpte & 0xFFFULL;
        return STATUS_SUCCESS;
    }

    st = ReadPhysical((pdpte & 0x000FFFFFFFFFF000ULL) + pdIdx * 8ULL, &pde, 8, &copied);
    if (!NT_SUCCESS(st) || !(pde & 1ULL)) return STATUS_UNSUCCESSFUL;
    if (pde & (1ULL << 7)) {
        *outPa = (pde & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFFULL);
        if (outPageSize) *outPageSize = 0x200000ULL;
        if (outFlags) *outFlags = pde & 0xFFFULL;
        return STATUS_SUCCESS;
    }

    st = ReadPhysical((pde & 0x000FFFFFFFFFF000ULL) + ptIdx * 8ULL, &pte, 8, &copied);
    if (!NT_SUCCESS(st) || !(pte & 1ULL)) return STATUS_UNSUCCESSFUL;

    *outPa = (pte & 0x000FFFFFFFFFF000ULL) + (va & 0xFFFULL);
    if (outPageSize) *outPageSize = 0x1000ULL;
    if (outFlags) *outFlags = pte & 0xFFFULL;
    return STATUS_SUCCESS;
}

static NTSTATUS ValidateAndLookupRw(
    PGG_RW_REQ req,
    BOOLEAN allowFallbackPid,
    PEPROCESS* outTarget)
{
    ULONG pid = req->Ctx
        ? DecodeCtx(req->Ctx)
        : (allowFallbackPid ? (ULONG)s_LastAttachedPid : 0);

    if (pid <= 4)
        return req->Ctx ? STATUS_ACCESS_DENIED : STATUS_INVALID_PARAMETER;

    if (req->Src < GG_MIN_ADDR || req->Src >= GG_MAX_ADDR || !req->Dst ||
        !req->Size || req->Size > GG_MAX_RW || (req->Src + req->Size) > GG_MAX_ADDR)
        return STATUS_INVALID_PARAMETER;

    return PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, outTarget);
}

/* ------------------------------------------------------------------ */

static NTSTATUS HandlePing(PGG_PING_REQ req)
{
    LARGE_INTEGER ticks;
    KeQueryTickCount(&ticks);

    req->OutVersion = GG_VERSION;
    req->OutMaxRw   = GG_MAX_RW;
    req->OutCaps    =
        GG_CAP_RW_VIRT | GG_CAP_LDR_WALK | GG_CAP_ENUM_MODS |
        GG_CAP_VIRTUAL_Q | GG_CAP_ALLOC_FREE | GG_CAP_CFG_MARK |
        GG_CAP_PROTECT | GG_CAP_PHYS_MEM | GG_CAP_PATTERN_SCAN |
        GG_CAP_BATCH_READ | GG_CAP_FIND_PROC | GG_CAP_SUSPEND |
        GG_CAP_ENUM_THREADS | GG_CAP_USER_APC;
    req->OutTick    = (ULONG64)ticks.QuadPart;
    return STATUS_SUCCESS;
}

static NTSTATUS HandleFindProcess(PGG_FIND_PROC_REQ req)
{
    SIZE_T reqLen = 0;
    while (reqLen < sizeof(req->Name) && req->Name[reqLen]) reqLen++;
    if (!reqLen) return STATUS_INVALID_PARAMETER;

    ULONG bufSize = 0x40000;
    PVOID buf = NULL;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    for (int attempt = 0; attempt < 4; attempt++) {
        buf = ExAllocatePool2(POOL_FLAG_PAGED, bufSize, GG_TAG);
        if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

        ULONG retLen = 0;
        status = ZwQuerySystemInformation(5, buf, bufSize, &retLen);
        if (NT_SUCCESS(status)) break;

        ExFreePoolWithTag(buf, GG_TAG);
        buf = NULL;
        if (status != STATUS_INFO_LENGTH_MISMATCH) return status;
        bufSize = retLen + 0x10000;
    }

    if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

    status = STATUS_NOT_FOUND;
    PGG_SYSTEM_PROCESS_INFO cur = (PGG_SYSTEM_PROCESS_INFO)buf;
    for (;;) {
        if (cur->ImageName.Buffer && cur->ImageName.Length > 0) {
            SIZE_T chars = cur->ImageName.Length / sizeof(WCHAR);
            if (chars == reqLen) {
                BOOLEAN match = TRUE;
                for (SIZE_T i = 0; i < reqLen; i++) {
                    WCHAR wc = cur->ImageName.Buffer[i];
                    CHAR a = (wc < 0x80) ? ToLowerAscii((CHAR)wc) : '\0';
                    CHAR b = ToLowerAscii(req->Name[i]);
                    if (a != b) { match = FALSE; break; }
                }
                if (match) {
                    req->OutPid       = (ULONG64)(ULONG_PTR)cur->UniqueProcessId;
                    req->OutSessionId = cur->SessionId;
                    req->OutThreads   = cur->NumberOfThreads;
                    status = STATUS_SUCCESS;
                    break;
                }
            }
        }
        if (!cur->NextEntryOffset) break;
        cur = (PGG_SYSTEM_PROCESS_INFO)((PUCHAR)cur + cur->NextEntryOffset);
    }

    ExFreePoolWithTag(buf, GG_TAG);
    return status;
}

static NTSTATUS HandleReadMem(PGG_RW_REQ req)
{
    PEPROCESS target = NULL;
    NTSTATUS status = ValidateAndLookupRw(req, FALSE, &target);
    if (!NT_SUCCESS(status)) return status;

    __try {
        ProbeForWrite((PVOID)(ULONG_PTR)req->Dst, (SIZE_T)req->Size, 1);
        status = CopyFromTarget(target, req->Src, (PVOID)(ULONG_PTR)req->Dst, (SIZE_T)req->Size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleWriteMem(PGG_RW_REQ req)
{
    PEPROCESS target = NULL;
    NTSTATUS status = ValidateAndLookupRw(req, TRUE, &target);
    if (!NT_SUCCESS(status)) return status;

    __try {
        ProbeForRead((PVOID)(ULONG_PTR)req->Dst, (SIZE_T)req->Size, 1);
        SIZE_T copied = 0;
        status = MmCopyVirtualMemory(
            PsGetCurrentProcess(), (PVOID)(ULONG_PTR)req->Dst,
            target,               (PVOID)(ULONG_PTR)req->Src,
            (SIZE_T)req->Size, KernelMode, &copied);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleReadVirtPhys(PGG_RW_REQ req)
{
    PEPROCESS target = NULL;
    NTSTATUS status = ValidateAndLookupRw(req, FALSE, &target);
    if (!NT_SUCCESS(status)) return status;

    ULONG64 cr3 = GetProcessCr3(target, NULL);
    ObDereferenceObject(target);
    if (!cr3) return STATUS_UNSUCCESSFUL;

    __try {
        ProbeForWrite((PVOID)(ULONG_PTR)req->Dst, (SIZE_T)req->Size, 1);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    SIZE_T remaining = (SIZE_T)req->Size;
    ULONG64 curVa = req->Src;
    PUCHAR curDst = (PUCHAR)(ULONG_PTR)req->Dst;

    while (remaining > 0) {
        ULONG64 pa = 0, pageSize = 0x1000ULL;
        status = TranslateVaToPa(cr3, curVa, &pa, &pageSize, NULL);
        if (!NT_SUCCESS(status)) return status;

        SIZE_T pageOff = (SIZE_T)(curVa & (pageSize - 1));
        SIZE_T chunk = (SIZE_T)min((ULONG64)remaining, pageSize - pageOff);
        SIZE_T copied = 0;
        status = ReadPhysical(pa, curDst, chunk, &copied);
        if (!NT_SUCCESS(status)) return status;

        curVa += chunk;
        curDst += chunk;
        remaining -= chunk;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HandleReadPhys(PGG_PHYS_REQ req)
{
    if (!req->Dst || !req->Size || req->Size > GG_MAX_RW) return STATUS_INVALID_PARAMETER;

    NTSTATUS status = STATUS_SUCCESS;
    SIZE_T copied = 0;
    __try {
        ProbeForWrite((PVOID)(ULONG_PTR)req->Dst, (SIZE_T)req->Size, 1);
        status = ReadPhysical(req->PhysAddr, (PVOID)(ULONG_PTR)req->Dst, (SIZE_T)req->Size, &copied);
        req->OutBytes = (ULONG64)copied;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    return status;
}

static NTSTATUS HandleGetCr3(PGG_CR3_REQ req)
{
    ULONG pid = req->Ctx ? DecodeCtx(req->Ctx) : (ULONG)req->Pid;
    if (pid <= 4) return STATUS_INVALID_PARAMETER;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    ULONG64 raw = 0;
    ULONG64 cr3 = GetProcessCr3(target, &raw);
    ObDereferenceObject(target);

    req->OutCr3 = cr3;
    req->OutRawCr3 = raw;
    return cr3 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS HandleVaToPa(PGG_V2P_REQ req)
{
    if (!req->Va || req->Va >= GG_MAX_ADDR) return STATUS_INVALID_PARAMETER;

    ULONG64 cr3 = req->Cr3;
    if (!cr3) {
        ULONG pid = DecodeCtx(req->Ctx);
        if (pid <= 4) return STATUS_INVALID_PARAMETER;
        PEPROCESS target = NULL;
        NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
        if (!NT_SUCCESS(st)) return st;
        cr3 = GetProcessCr3(target, NULL);
        ObDereferenceObject(target);
    }

    ULONG64 pa = 0, pageSize = 0, flags = 0;
    NTSTATUS status = TranslateVaToPa(cr3, req->Va, &pa, &pageSize, &flags);
    if (NT_SUCCESS(status)) {
        req->OutPa = pa;
        req->OutPageSize = pageSize;
        req->OutFlags = flags;
    }
    return status;
}

static NTSTATUS HandleLdrWalk(PGG_LDR_REQ req)
{
    if (req->Pid <= 4) return STATUS_INVALID_PARAMETER;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->Pid, &target);
    if (!NT_SUCCESS(status)) return status;

    if (req->Name[0] == '\0') {
        req->OutBase = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(target);
        req->OutSize = 0;
        ObDereferenceObject(target);
        return STATUS_SUCCESS;
    }

    PPEB peb = PsGetProcessPeb(target);
    if (!peb) { ObDereferenceObject(target); return STATUS_NOT_FOUND; }

    SIZE_T copied = 0;
    ULONG64 ldrAddr = 0;
    status = MmCopyVirtualMemory(target, (PUCHAR)peb + 0x18,
                                  PsGetCurrentProcess(), &ldrAddr,
                                  sizeof(ldrAddr), KernelMode, &copied);
    if (!NT_SUCCESS(status) || !ldrAddr) {
        ObDereferenceObject(target);
        return STATUS_NOT_FOUND;
    }

    ULONG64 headAddr = ldrAddr + 0x20;
    ULONG64 curEntry = 0;
    if (!NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)headAddr,
                                         PsGetCurrentProcess(), &curEntry,
                                         sizeof(curEntry), KernelMode, &copied))
        || !curEntry) {
        ObDereferenceObject(target);
        return STATUS_NOT_FOUND;
    }

    SIZE_T reqLen = 0;
    while (reqLen < sizeof(req->Name) - 1 && req->Name[reqLen]) reqLen++;

    status = STATUS_NOT_FOUND;
    for (ULONG limit = 512; limit-- && curEntry && curEntry != headAddr; ) {
        ULONG64 entBase  = curEntry - 0x10;
        ULONG64 dllBase  = 0, namePtr = 0;
        ULONG   imgSize  = 0;
        USHORT  wlen     = 0;

        if (NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)(entBase + 0x30), PsGetCurrentProcess(), &dllBase, 8, KernelMode, &copied)) &&
            NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)(entBase + 0x40), PsGetCurrentProcess(), &imgSize, 4, KernelMode, &copied)) &&
            NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)(entBase + 0x58), PsGetCurrentProcess(), &wlen,    2, KernelMode, &copied)) &&
            NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)(entBase + 0x60), PsGetCurrentProcess(), &namePtr, 8, KernelMode, &copied))) {

            if (wlen > 0 && wlen <= 256 && namePtr && dllBase && (SIZE_T)(wlen / 2) == reqLen) {
                WCHAR wbuf[128] = {0};
                ULONG readBytes = min((ULONG)wlen, (ULONG)(sizeof(wbuf) - sizeof(WCHAR)));
                if (NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)namePtr,
                                                    PsGetCurrentProcess(), wbuf,
                                                    (SIZE_T)readBytes, KernelMode, &copied))) {
                    BOOLEAN match = TRUE;
                    for (SIZE_T k = 0; k < reqLen; k++) {
                        CHAR a = (wbuf[k] < 0x80) ? ToLowerAscii((CHAR)wbuf[k]) : '\0';
                        CHAR b = ToLowerAscii(req->Name[k]);
                        if (a != b) { match = FALSE; break; }
                    }
                    if (match) {
                        req->OutBase = dllBase;
                        req->OutSize = imgSize;
                        status = STATUS_SUCCESS;
                        break;
                    }
                }
            }
        }

        ULONG64 next = 0;
        if (!NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)curEntry,
                                             PsGetCurrentProcess(), &next,
                                             sizeof(next), KernelMode, &copied))
            || !next || next == curEntry)
            break;
        curEntry = next;
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleEnumModules(PGG_ENUM_MOD_REQ req)
{
    if (req->Pid <= 4) return STATUS_INVALID_PARAMETER;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->Pid, &target);
    if (!NT_SUCCESS(status)) return status;

    PPEB peb = PsGetProcessPeb(target);
    if (!peb) { ObDereferenceObject(target); return STATUS_NOT_FOUND; }

    SIZE_T copied = 0;
    ULONG64 ldrAddr = 0;
    if (!NT_SUCCESS(MmCopyVirtualMemory(target, (PUCHAR)peb + 0x18,
                                         PsGetCurrentProcess(), &ldrAddr,
                                         sizeof(ldrAddr), KernelMode, &copied)) || !ldrAddr) {
        ObDereferenceObject(target);
        return STATUS_NOT_FOUND;
    }

    ULONG64 headAddr = ldrAddr + 0x20;
    ULONG64 curEntry = 0;
    if (!NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)headAddr,
                                         PsGetCurrentProcess(), &curEntry,
                                         sizeof(curEntry), KernelMode, &copied)) || !curEntry) {
        ObDereferenceObject(target);
        return STATUS_NOT_FOUND;
    }

    status = STATUS_NO_MORE_ENTRIES;
    ULONG64 idx = 0;
    for (ULONG limit = 512; limit-- && curEntry && curEntry != headAddr; ) {
        ULONG64 entBase = curEntry - 0x10;
        ULONG64 dllBase = 0, namePtr = 0;
        ULONG   imgSize = 0;
        USHORT  wlen    = 0;

        if (NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)(entBase + 0x30), PsGetCurrentProcess(), &dllBase, 8, KernelMode, &copied)) &&
            dllBase) {
            if (idx == req->Index) {
                (void)MmCopyVirtualMemory(target, (PVOID)(entBase + 0x40), PsGetCurrentProcess(), &imgSize, 4, KernelMode, &copied);
                (void)MmCopyVirtualMemory(target, (PVOID)(entBase + 0x58), PsGetCurrentProcess(), &wlen,    2, KernelMode, &copied);
                (void)MmCopyVirtualMemory(target, (PVOID)(entBase + 0x60), PsGetCurrentProcess(), &namePtr, 8, KernelMode, &copied);

                req->OutBase = dllBase;
                req->OutSize = imgSize;
                RtlZeroMemory(req->OutName, sizeof(req->OutName));
                if (wlen > 0 && namePtr) {
                    WCHAR wbuf[24] = {0};
                    ULONG readBytes = min((ULONG)wlen, (ULONG)(sizeof(wbuf) - sizeof(WCHAR)));
                    if (NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)namePtr, PsGetCurrentProcess(), wbuf, readBytes, KernelMode, &copied))) {
                        ULONG chars = min((ULONG)(readBytes / sizeof(WCHAR)), (ULONG)(sizeof(req->OutName) - 1));
                        for (ULONG k = 0; k < chars; k++) {
                            req->OutName[k] = (wbuf[k] < 0x80) ? (CHAR)wbuf[k] : '?';
                        }
                    }
                }
                status = STATUS_SUCCESS;
                break;
            }
            idx++;
        }

        ULONG64 next = 0;
        if (!NT_SUCCESS(MmCopyVirtualMemory(target, (PVOID)curEntry,
                                             PsGetCurrentProcess(), &next,
                                             sizeof(next), KernelMode, &copied))
            || !next || next == curEntry)
            break;
        curEntry = next;
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleVirtualQuery(PGG_VQ_REQ req)
{
    if (!req->Ctx || !req->Addr) return STATUS_INVALID_PARAMETER;
    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    HANDLE hProc = NULL;
    status = ObOpenObjectByPointer(target, OBJ_KERNEL_HANDLE, NULL,
                                    PROCESS_QUERY_INFORMATION, *PsProcessType,
                                    KernelMode, &hProc);
    if (NT_SUCCESS(status)) {
        MEMORY_BASIC_INFORMATION mbi = {0};
        status = ZwQueryVirtualMemory(hProc, (PVOID)(ULONG_PTR)req->Addr,
                                       MemoryBasicInformation,
                                       &mbi, sizeof(mbi), NULL);
        if (NT_SUCCESS(status)) {
            req->OutState   = mbi.State;
            req->OutProtect = mbi.Protect;
            req->OutSize    = mbi.RegionSize;
        }
        ZwClose(hProc);
    }

    ObDereferenceObject(target);
    return status;
}

#ifndef CFG_CALL_TARGET_VALID
#define CFG_CALL_TARGET_VALID 0x00000001ULL
#endif

#define GG_VM_CFG_CALL_TARGET_INFO ((VIRTUAL_MEMORY_INFORMATION_CLASS)2)

typedef struct _GG_CFG_CALL_TARGET_INFO {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
} GG_CFG_CALL_TARGET_INFO, *PGG_CFG_CALL_TARGET_INFO;

typedef struct _GG_CFG_CALL_TARGET_LIST_INFORMATION {
    ULONG NumberOfEntries;
    ULONG Reserved;
    PULONG NumberOfEntriesProcessed;
    PGG_CFG_CALL_TARGET_INFO CallTargetInfo;
    PVOID Section;
    ULONGLONG FileOffset;
} GG_CFG_CALL_TARGET_LIST_INFORMATION, *PGG_CFG_CALL_TARGET_LIST_INFORMATION;

static NTSTATUS MarkCfgCallTarget(HANDLE hProc, PVOID baseAddr, SIZE_T regionSize, ULONG_PTR offset, ULONG_PTR flags)
{
    MEMORY_RANGE_ENTRY range;
    range.VirtualAddress = baseAddr;
    range.NumberOfBytes = regionSize;

    GG_CFG_CALL_TARGET_INFO targetInfo;
    targetInfo.Offset = offset;
    targetInfo.Flags = flags ? flags : CFG_CALL_TARGET_VALID;

    ULONG processed = 0;
    GG_CFG_CALL_TARGET_LIST_INFORMATION listInfo;
    RtlZeroMemory(&listInfo, sizeof(listInfo));
    listInfo.NumberOfEntries = 1;
    listInfo.Reserved = 0;
    listInfo.NumberOfEntriesProcessed = &processed;
    listInfo.CallTargetInfo = &targetInfo;

    return ZwSetInformationVirtualMemory(
        hProc,
        GG_VM_CFG_CALL_TARGET_INFO,
        1,
        &range,
        &listInfo,
        sizeof(listInfo));
}

static NTSTATUS HandleCfgMark(PGG_CFG_REQ req)
{
    if (!req->Ctx || !req->BaseAddr || !req->RegionSize) return STATUS_INVALID_PARAMETER;
    if (req->BaseAddr < GG_MIN_ADDR || req->BaseAddr >= GG_MAX_ADDR) return STATUS_INVALID_PARAMETER;
    if (req->Offset >= req->RegionSize) return STATUS_INVALID_PARAMETER;

    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    HANDLE hProc = NULL;
    status = ObOpenObjectByPointer(target, OBJ_KERNEL_HANDLE, NULL,
                                    PROCESS_VM_OPERATION, *PsProcessType,
                                    KernelMode, &hProc);
    if (NT_SUCCESS(status)) {
        status = MarkCfgCallTarget(
            hProc,
            (PVOID)(ULONG_PTR)req->BaseAddr,
            (SIZE_T)req->RegionSize,
            (ULONG_PTR)req->Offset,
            (ULONG_PTR)req->Flags);
        ZwClose(hProc);
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleAllocMem(PGG_ALLOC_REQ req, BOOLEAN isFree)
{
    if (!req->Ctx) return STATUS_INVALID_PARAMETER;
    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;
    if (!isFree && (!req->Size || req->Size > 0x1000000ULL)) return STATUS_INVALID_PARAMETER;
    if (isFree && (!req->Addr || req->Addr < GG_MIN_ADDR || req->Addr >= GG_MAX_ADDR)) return STATUS_INVALID_PARAMETER;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    HANDLE hProc = NULL;
    status = ObOpenObjectByPointer(target, OBJ_KERNEL_HANDLE, NULL,
                                    PROCESS_VM_OPERATION, *PsProcessType,
                                    KernelMode, &hProc);
    if (NT_SUCCESS(status)) {
        PVOID baseAddr = (PVOID)(ULONG_PTR)req->Addr;
        SIZE_T regionSize = (SIZE_T)req->Size;
        if (!isFree) {
            ULONG allocType = req->AllocType ? (ULONG)req->AllocType : (MEM_COMMIT | MEM_RESERVE);
            ULONG protect = req->Protect ? (ULONG)req->Protect : PAGE_EXECUTE_READWRITE;
            status = ZwAllocateVirtualMemory(hProc, &baseAddr, 0, &regionSize, allocType, protect);
            if (NT_SUCCESS(status)) {
                if (protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) {
                    (void)MarkCfgCallTarget(hProc, baseAddr, regionSize, 0, CFG_CALL_TARGET_VALID);
                }
                req->Addr = (ULONG64)(ULONG_PTR)baseAddr;
                req->Size = (ULONG64)regionSize;
            }
        } else {
            regionSize = 0;
            status = ZwFreeVirtualMemory(hProc, &baseAddr, &regionSize, MEM_RELEASE);
        }
        ZwClose(hProc);
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleProtectMem(PGG_PROT_REQ req)
{
    if (!req->Ctx || !req->Addr || !req->Size || !req->NewProtect) return STATUS_INVALID_PARAMETER;
    if (req->Addr < GG_MIN_ADDR || req->Addr >= GG_MAX_ADDR) return STATUS_INVALID_PARAMETER;

    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    HANDLE hProc = NULL;
    status = ObOpenObjectByPointer(target, OBJ_KERNEL_HANDLE, NULL,
                                    PROCESS_VM_OPERATION, *PsProcessType,
                                    KernelMode, &hProc);
    if (NT_SUCCESS(status)) {
        PVOID baseAddr = (PVOID)(ULONG_PTR)req->Addr;
        SIZE_T regionSize = (SIZE_T)req->Size;
        ULONG oldProt = 0;
        status = ZwProtectVirtualMemory(hProc, &baseAddr, &regionSize, (ULONG)req->NewProtect, &oldProt);
        if (NT_SUCCESS(status)) {
            if ((ULONG)req->NewProtect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) {
                (void)MarkCfgCallTarget(hProc, baseAddr, regionSize, 0, CFG_CALL_TARGET_VALID);
            }
            req->OutOldProtect = oldProt;
        }
        ZwClose(hProc);
    }

    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandlePatternScan(PGG_SCAN_REQ req)
{
    SIZE_T patLen = (SIZE_T)(req->PatternLenAndOut & 0xFFFFFFFFULL);
    if (!req->Ctx || !req->StartAddr || !req->ScanSize || !req->PatternPtr || !req->MaskPtr)
        return STATUS_INVALID_PARAMETER;
    if (!patLen || patLen > GG_MAX_PATTERN || req->ScanSize > GG_MAX_SCAN)
        return STATUS_INVALID_PARAMETER;
    if (req->StartAddr < GG_MIN_ADDR || req->StartAddr >= GG_MAX_ADDR ||
        (req->StartAddr + req->ScanSize) > GG_MAX_ADDR)
        return STATUS_INVALID_PARAMETER;

    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    UCHAR pat[GG_MAX_PATTERN] = {0};
    CHAR  mask[GG_MAX_PATTERN + 1] = {0};

    __try {
        ProbeForRead((PVOID)(ULONG_PTR)req->PatternPtr, patLen, 1);
        ProbeForRead((PVOID)(ULONG_PTR)req->MaskPtr, patLen, 1);
        RtlCopyMemory(pat, (PVOID)(ULONG_PTR)req->PatternPtr, patLen);
        RtlCopyMemory(mask, (PVOID)(ULONG_PTR)req->MaskPtr, patLen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    PUCHAR buf = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, GG_SCAN_CHUNK + GG_MAX_PATTERN, GG_TAG);
    if (!buf) {
        ObDereferenceObject(target);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    req->PatternLenAndOut = 0;
    status = STATUS_NOT_FOUND;

    ULONG64 offset = 0;
    while (offset < req->ScanSize) {
        SIZE_T chunk = (SIZE_T)min((ULONG64)GG_SCAN_CHUNK, req->ScanSize - offset);
        SIZE_T readSize = (SIZE_T)min((ULONG64)(chunk + patLen - 1), req->ScanSize - offset);
        SIZE_T copied = 0;

        NTSTATUS rdSt = MmCopyVirtualMemory(
            target, (PVOID)(ULONG_PTR)(req->StartAddr + offset),
            PsGetCurrentProcess(), buf,
            readSize, KernelMode, &copied);

        if (NT_SUCCESS(rdSt) && copied >= patLen) {
            SIZE_T limit = copied - patLen + 1;
            for (SIZE_T i = 0; i < limit; i++) {
                BOOLEAN hit = TRUE;
                for (SIZE_T j = 0; j < patLen; j++) {
                    if (mask[j] != '?' && buf[i + j] != pat[j]) {
                        hit = FALSE;
                        break;
                    }
                }
                if (hit) {
                    req->PatternLenAndOut = req->StartAddr + offset + i;
                    status = STATUS_SUCCESS;
                    break;
                }
            }
            if (NT_SUCCESS(status)) break;
        }
        offset += chunk;
    }

    ExFreePoolWithTag(buf, GG_TAG);
    ObDereferenceObject(target);
    return status;
}

static NTSTATUS HandleBatchRead(PGG_BATCH_REQ req)
{
    if (!req->Ctx || !req->EntriesPtr || !req->Count || req->Count > GG_MAX_BATCH)
        return STATUS_INVALID_PARAMETER;

    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    SIZE_T entriesBytes = (SIZE_T)req->Count * sizeof(GG_BATCH_ENTRY);
    PGG_BATCH_ENTRY entries = (PGG_BATCH_ENTRY)ExAllocatePool2(POOL_FLAG_PAGED, entriesBytes, GG_TAG);
    if (!entries) return STATUS_INSUFFICIENT_RESOURCES;

    NTSTATUS status = STATUS_SUCCESS;
    __try {
        ProbeForRead((PVOID)(ULONG_PTR)req->EntriesPtr, entriesBytes, 1);
        RtlCopyMemory(entries, (PVOID)(ULONG_PTR)req->EntriesPtr, entriesBytes);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(entries, GG_TAG);
        return status;
    }

    PEPROCESS target = NULL;
    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(entries, GG_TAG);
        return status;
    }

    ULONG64 okCount = 0;
    for (ULONG64 i = 0; i < req->Count; i++) {
        GG_BATCH_ENTRY e = entries[i];
        if (e.Src < GG_MIN_ADDR || e.Src >= GG_MAX_ADDR || !e.Dst ||
            !e.Size || e.Size > GG_MAX_RW || (e.Src + e.Size) > GG_MAX_ADDR)
            continue;

        __try {
            ProbeForWrite((PVOID)(ULONG_PTR)e.Dst, (SIZE_T)e.Size, 1);
            if (NT_SUCCESS(CopyFromTarget(target, e.Src, (PVOID)(ULONG_PTR)e.Dst, (SIZE_T)e.Size))) {
                okCount++;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }

    req->OutSucceeded = okCount;
    ObDereferenceObject(target);
    ExFreePoolWithTag(entries, GG_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleSuspendResume(PGG_SUSP_REQ req)
{
    if (!req->Ctx) return STATUS_INVALID_PARAMETER;
    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;

    status = req->Suspend ? PsSuspendProcess(target) : PsResumeProcess(target);
    ObDereferenceObject(target);
    return status;
}

static VOID GgKernelApcCleanup(
    PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine,
    PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    if (Apc) ExFreePoolWithTag(Apc, GG_TAG);
}

static VOID GgApcRundown(PKAPC Apc)
{
    if (Apc) ExFreePoolWithTag(Apc, GG_TAG);
}

static NTSTATUS HandleEnumThreads(PGG_ENUM_THR_REQ req)
{
    if (!req->Ctx) return STATUS_INVALID_PARAMETER;
    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    PEPROCESS target = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(status)) return status;
    ObDereferenceObject(target);

    ULONG64 count = 0;
    ULONG64 foundTid = 0;
    for (ULONG tid = 4; tid < 131072; tid += 4) {
        PETHREAD thr = NULL;
        if (NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)tid, &thr))) {
            if (PsGetThreadProcessId(thr) == (HANDLE)(ULONG_PTR)pid) {
                if (count == req->Index)
                    foundTid = tid;
                count++;
            }
            ObDereferenceObject(thr);
        }
    }

    req->OutTid = foundTid;
    req->OutCount = count;
    return foundTid ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES;
}

static NTSTATUS HandleQueueUserApc(PGG_APC_REQ req)
{
    if (!req->Ctx || !req->Tid || !req->UserFunc) return STATUS_INVALID_PARAMETER;
    if (req->UserFunc < GG_MIN_ADDR || req->UserFunc >= GG_MAX_ADDR) return STATUS_INVALID_PARAMETER;

    ULONG pid = DecodeCtx(req->Ctx);
    if (pid <= 4) return STATUS_ACCESS_DENIED;

    PETHREAD thr = NULL;
    NTSTATUS status = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)req->Tid, &thr);
    if (!NT_SUCCESS(status)) return status;

    if (PsGetThreadProcessId(thr) != (HANDLE)(ULONG_PTR)pid || PsIsThreadTerminating(thr)) {
        ObDereferenceObject(thr);
        return STATUS_ACCESS_DENIED;
    }

    PKAPC apc = (PKAPC)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KAPC), GG_TAG);
    if (!apc) {
        ObDereferenceObject(thr);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeInitializeApc(
        apc,
        thr,
        0, /* OriginalApcEnvironment */
        GgKernelApcCleanup,
        GgApcRundown,
        (PKNORMAL_ROUTINE)(ULONG_PTR)req->UserFunc,
        UserMode,
        (PVOID)(ULONG_PTR)req->UserArg);

    if (!KeInsertQueueApc(apc, NULL, NULL, 0)) {
        ExFreePoolWithTag(apc, GG_TAG);
        ObDereferenceObject(thr);
        return STATUS_UNSUCCESSFUL;
    }

    ObDereferenceObject(thr);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code   = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen  = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID sysBuf = Irp->AssociatedIrp.SystemBuffer;

    NTSTATUS  status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info   = 0;

    if (!sysBuf || inLen < 0x38 || outLen < 0x38) {
        status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }

    switch (code) {
    case IOCTL_PING:
        status = HandlePing((PGG_PING_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_FIND_PROCESS:
        status = HandleFindProcess((PGG_FIND_PROC_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_ATTACH: {
        PGG_PID_REQ req = (PGG_PID_REQ)sysBuf;
        if (req->Pid <= 4) { status = STATUS_INVALID_PARAMETER; break; }
        PEPROCESS proc = NULL;
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->Pid, &proc);
        if (NT_SUCCESS(status)) {
            InterlockedExchange(&s_LastAttachedPid, (LONG)req->Pid);
            ObDereferenceObject(proc);
            info = 0x38;
        }
        break;
    }
    case IOCTL_GET_CTX: {
        PGG_PID_REQ req = (PGG_PID_REQ)sysBuf;
        if (req->Pid <= 4) { status = STATUS_INVALID_PARAMETER; break; }
        PEPROCESS proc = NULL;
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->Pid, &proc);
        if (NT_SUCCESS(status)) {
            req->F18 = EncodeCtx(req->Pid);
            req->F20 = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(proc);
            req->F28 = (ULONG64)(ULONG_PTR)PsGetProcessPeb(proc);
            ObDereferenceObject(proc);
            info = 0x38;
        }
        break;
    }
    case IOCTL_READ_MEM:
        status = HandleReadMem((PGG_RW_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_WRITE_MEM:
        status = HandleWriteMem((PGG_RW_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_READ_VIRT_PHYS:
        status = HandleReadVirtPhys((PGG_RW_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_READ_PHYS:
        status = HandleReadPhys((PGG_PHYS_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_GET_CR3:
        status = HandleGetCr3((PGG_CR3_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_VA_TO_PA:
        status = HandleVaToPa((PGG_V2P_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_LDR_WALK:
        status = HandleLdrWalk((PGG_LDR_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_ENUM_MODULES:
        status = HandleEnumModules((PGG_ENUM_MOD_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_VIRTUAL_QUERY:
        status = HandleVirtualQuery((PGG_VQ_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_ALLOC_MEM:
        status = HandleAllocMem((PGG_ALLOC_REQ)sysBuf, FALSE);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_FREE_MEM:
        status = HandleAllocMem((PGG_ALLOC_REQ)sysBuf, TRUE);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_CFG_MARK:
        status = HandleCfgMark((PGG_CFG_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_PROTECT_MEM:
        status = HandleProtectMem((PGG_PROT_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_PATTERN_SCAN:
        status = HandlePatternScan((PGG_SCAN_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_BATCH_READ:
        status = HandleBatchRead((PGG_BATCH_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_SUSPEND_RESUME:
        status = HandleSuspendResume((PGG_SUSP_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_ENUM_THREADS:
        status = HandleEnumThreads((PGG_ENUM_THR_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    case IOCTL_QUEUE_USER_APC:
        status = HandleQueueUserApc((PGG_APC_REQ)sysBuf);
        if (NT_SUCCESS(status)) info = 0x38;
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

done:
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    IoDeleteSymbolicLink(&g_SymLink);
    if (DriverObject->DeviceObject)
        IoDeleteDevice(DriverObject->DeviceObject);
}

static NTSTATUS DriverInitialize(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    PDEVICE_OBJECT devObj = NULL;
    NTSTATUS status = IoCreateDevice(DriverObject, 0, &g_DevName,
                                      FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                      FALSE, &devObj);
    if (!NT_SUCCESS(status)) return status;

    devObj->Flags |= DO_BUFFERED_IO;
    status = IoCreateSymbolicLink(&g_SymLink, &g_DevName);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(devObj); return status; }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    devObj->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    if (!DriverObject || !RegistryPath || DriverObject->Type != IO_TYPE_DRIVER) {
        return IoCreateDriver(NULL, DriverInitialize);
    }
    return DriverInitialize(DriverObject, RegistryPath);
}
