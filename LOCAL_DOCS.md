# PhysDriverV2 (`\\.\GGDriver`) — Documentação Local

> Documento mantido **apenas localmente** neste PC (`C:\Users\Moreto\Desktop\Reverse\Driver\PhysDriverV2\LOCAL_DOCS.md`). O repositório GitHub contém exclusivamente os binários (`kdmapper.exe` e `PhysDriverV2.sys`), sem descrição ou README.

## 1. Links Raw no GitHub
- **Repositório:** `https://github.com/gustavo-moreto2/physdriver-v2`
- **Driver:** `https://raw.githubusercontent.com/gustavo-moreto2/physdriver-v2/main/PhysDriverV2.sys`
- **Mapper:** `https://raw.githubusercontent.com/gustavo-moreto2/physdriver-v2/main/kdmapper.exe`

### Carregar via link (PowerShell Admin)
```powershell
$d = "$env:TEMP\ggv2"; New-Item -ItemType Directory -Force $d | Out-Null
Invoke-WebRequest "https://raw.githubusercontent.com/gustavo-moreto2/physdriver-v2/main/kdmapper.exe" -OutFile "$d\kdmapper.exe"
Invoke-WebRequest "https://raw.githubusercontent.com/gustavo-moreto2/physdriver-v2/main/PhysDriverV2.sys" -OutFile "$d\PhysDriverV2.sys"
& "$d\kdmapper.exe" "$d\PhysDriverV2.sys"
```

---

## 2. Arquitetura e Manutenção Rápida (`driver.c`)
- **Fonte:** `C:\Users\Moreto\Desktop\Reverse\Driver\PhysDriverV2\driver.c`
- **Build:** `C:\Users\Moreto\Desktop\Reverse\Driver\PhysDriverV2\build.bat` (MSVC `v18.11.3` + WDK `10.0.26100.0`)
- **Device / Symlink:** `\Device\GGDriverV2` ↔ `\DosDevices\GGDriver` (`\\.\GGDriver`)
- **Constantes:**
  - `GG_MIN_ADDR = 0x10000ULL`
  - `GG_MAX_ADDR = 0x7FFFFFFFFFFFULL` (guarda de teto user-mode)
  - `GG_MAX_RW = 0x200000ULL` (`2 MB`)
  - Context encoding: `EncodeCtx(pid) = pid ^ 0x5A5A3C3C11223344ULL`
- **Helpers organizados para manutenção:**
  - `CopyFromTarget(target, src, dst, size)` — wrapper único de `MmCopyVirtualMemory`
  - `ValidateAndLookupRw(req, allowFallbackPid, &target)` — validação centralizada de `Ctx`/`Pid`, faixa user-mode (`[GG_MIN_ADDR, GG_MAX_ADDR)`), `Size <= 2 MB` e `PsLookupProcessByProcessId`
  - `DriverEntry` / `DriverInitialize` — detecta `DriverObject == NULL` (mapeamento manual via `kdmapper`) e chama `IoCreateDriver(NULL, DriverInitialize)`; em carga normal via SCM executa `DriverInitialize` diretamente.

---

## 3. Tabela de IOCTLs (`0x38` bytes in/out, `METHOD_BUFFERED`)
| IOCTL | Nome | Handler | Entrada | Saída |
|---|---|---|---|---|
| `0x221A58` | `IOCTL_ATTACH` | `DispatchDeviceControl` | `Pid` (`+0x00`) | Salva `s_LastAttachedPid` |
| `0x221C10` | `IOCTL_GET_CTX` | `DispatchDeviceControl` | `Pid` (`+0x00`) | `F18=Ctx`, `F20=ImageBase`, `F28=PEB` |
| `0x221C14` | `IOCTL_READ_MEM` | `HandleReadMem` | `Ctx(+0x08)`, `Src(+0x10)`, `Dst(+0x18)`, `Size(+0x20)` | Copia para `Dst` |
| `0x221A5C` | `IOCTL_WRITE_MEM` | `HandleWriteMem` | `Ctx(+0x08)`, `Src(+0x10)`, `Dst(+0x18)`, `Size(+0x20)` | Escreve `Dst` → `Src` |
| `0x221C48` | `IOCTL_LDR_WALK` | `HandleLdrWalk` | `Pid(+0x00)`, `Name[24](+0x08)` | `OutBase(+0x20)`, `OutSize(+0x28)` |
| `0x221C1C` | `IOCTL_VIRTUAL_QUERY` | `HandleVirtualQuery` | `Ctx(+0x08)`, `Addr(+0x10)` | `OutState(+0x18)`, `OutProtect(+0x20)`, `OutSize(+0x28)` |

---

## 4. Requisitos no Host / VM
- **Secure Boot:** OFF
- **HVCI (Integridade de Memória):** OFF
- **VulnerableDriverBlocklistEnable:** `0` (`HKLM\SYSTEM\CurrentControlSet\Control\CI\Config`)
- **Test Mode (`testsigning`):** **não é necessário** ao carregar via `kdmapper.exe` (validado na VM `Win11DriverTest` com `testsigning off`).

---

## 5. Script de Carga, Verificação e Diagnóstico (`run_driver.ps1`)
- **Caminho:** `C:\Users\Moreto\Desktop\Reverse\Driver\PhysDriverV2\run_driver.ps1`
- **O que faz:**
  1. Testa `\\.\GGDriver` via `IOCTL_GET_CTX` (`0x221C10`). Se já estiver ativo, retorna sucesso imediato.
  2. Caso contrário, executa `kdmapper.exe PhysDriverV2.sys` e valida novamente o device.
  3. Se falhar, coleta diagnóstico automático (Admin, Secure Boot, HVCI, `VulnerableDriverBlocklistEnable`, serviço `iqvw64e`, Defender e logs `CodeIntegrity`/`System`).
- **Uso (PowerShell Admin):**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Users\Moreto\Desktop\Reverse\Driver\PhysDriverV2\run_driver.ps1"
  ```
- **Flags:** `-CheckOnly` (apenas testa e diagnostica), `-Force` (re-mapeia), `-MapperPath`, `-SysPath`.

### Troubleshooting: `kdmapper` bloqueado (`ExitCode=-1` / CodeIntegrity `ID=3023` e `ID=3077`)
Quando o **HVCI (`Enabled=1`)** está ligado, o Windows força a blocklist de drivers revogados no nível do hypervisor (ignorando `VulnerableDriverBlocklistEnable=0`) e bloqueia o `iqvw64e.sys` usado pelo `kdmapper`.

Rode em **PowerShell Admin** (vai reiniciar o PC imediatamente):
```powershell
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f
shutdown /r /t 0
```
Depois do reboot, execute novamente o `run_driver.ps1`.
