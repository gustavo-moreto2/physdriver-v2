@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
set WDK_VER=10.0.26100.0
set WDK_INC=C:\Program Files (x86)\Windows Kits\10\Include\%WDK_VER%
set WDK_LIB=C:\Program Files (x86)\Windows Kits\10\Lib\%WDK_VER%\km\x64

cl.exe /nologo /W4 /O2 /Zi /kernel /GS- /D_AMD64_ /DAMD64 /D_WIN64 ^
  /I"%WDK_INC%\km" /I"%WDK_INC%\shared" /I"%WDK_INC%\km\crt" ^
  /c "%~dp0driver.c" /Fo"%~dp0driver.obj"
if errorlevel 1 exit /b 1

link.exe /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB ^
  /OUT:"%~dp0PhysDriverV2.sys" ^
  "%~dp0driver.obj" "%WDK_LIB%\ntoskrnl.lib" "%WDK_LIB%\hal.lib"
if errorlevel 1 exit /b 1
echo BUILD OK: %~dp0PhysDriverV2.sys
