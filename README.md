# PhysDriverV2 (`\\.\GGDriver`)

Kernel driver (x64) com primitivas de leitura/escrita física e virtual, enumeração de threads, proteção de memória (com marcação CFG) e injeção via User APC.

## Estrutura da Pasta

- `PhysDriverV2/driver.c` — código-fonte completo do driver (`\\.\GGDriver`, symbolic link `\GLOBAL??\GGDriver`).
- `PhysDriverV2/build.bat` — script de compilação x64 (WDK + MSVC).
- `PhysDriverV2/PhysDriverV2.sys` — binário compilado atual (23.040 bytes).
- `PhysDriverV2/LOCAL_DOCS.md` — notas técnicas internas e histórico de validação na VM `Win11DriverTest`.
- `PhysDriver_original.sys` — cópia de backup do driver original (`18.752` bytes).

## IOCTLs Principais (`\\.\GGDriver`)

| IOCTL | Código | Função |
|---|---|---|
| `IOCTL_PING` | `0x221C00` | Versão (`0x20100`) e capabilities (`0x3FFF`) |
| `IOCTL_GET_CTX` | `0x221C10` | Obtém `Ctx` opaco para o PID alvo |
| `IOCTL_READ_MEM` | `0x221C14` | Leitura virtual via `MmCopyVirtualMemory` |
| `IOCTL_WRITE_MEM` | `0x221A5C` | Escrita virtual via `MmCopyVirtualMemory` |
| `IOCTL_LDR_WALK` | `0x221C48` | Resolve base e `SizeOfImage` de módulo no PEB alvo |
| `IOCTL_ALLOC_MEM` | `0x221C50` | `ZwAllocateVirtualMemory` + `MarkCfgCallTarget` |
| `IOCTL_FREE_MEM` | `0x221C54` | `ZwFreeVirtualMemory` (`MEM_RELEASE`) |
| `IOCTL_PROTECT_MEM` | `0x221C5C` | `ZwProtectVirtualMemory` + `MarkCfgCallTarget` em páginas executáveis |
| `IOCTL_ENUM_THREADS` | `0x221C6C` | Enumera TIDs ativos do `EPROCESS` (`PsIsThreadTerminating`) |
| `IOCTL_QUEUE_USER_APC` | `0x221C70` | Enfileira User APC (`KeInitializeApc` / `KeInsertQueueApc` + `GgApcRundown`) |

## Compilação

```bat
cd C:\Users\Moreto\Desktop\Reverse\Driver\PhysDriverV2
build.bat
```

## Uso com `GTAEnhancedInjector`

- **Padrão / Auto:** `GTAEnhancedInjector.exe` detecta `BEClient_x64.dll` (ou snapshot bloqueado) e ativa `--mmap --stomp` automaticamente via `\\.\GGDriver`.
- **Manual Map (`MEM_PRIVATE`):** `GTAEnhancedInjector.exe --mmap`
- **Module Stomping (`MEM_IMAGE`):** `GTAEnhancedInjector.exe --stomp`
- **Repositório GitHub:** `https://github.com/gustavo-moreto2/physdriver-v2`
