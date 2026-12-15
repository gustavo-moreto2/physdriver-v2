$apc = 'Z:\Driver\PhysDriverV2\test_apc_vm.exe'
$mmap = 'Z:\Driver\PhysDriverV2\test_mmap_vm.exe'

& $apc
if ($LASTEXITCODE -ne 0) {
    Write-Output 'Driver not loaded yet, mapping via C:\Temp\kdmapper.exe...'
    Copy-Item 'Z:\Vigor\kdmapper.exe' 'C:\Temp\kdmapper.exe' -Force
    Copy-Item 'Z:\Driver\PhysDriverV2\PhysDriverV2.sys' 'C:\Temp\PhysDriverV2.sys' -Force
    & 'C:\Temp\kdmapper.exe' 'C:\Temp\PhysDriverV2.sys'
    Write-Output ('KDMAPPER_EXIT=' + $LASTEXITCODE)
    & $apc
}
Write-Output ('APC_EXIT=' + $LASTEXITCODE)

& $mmap
Write-Output ('MMAP_EXIT=' + $LASTEXITCODE)
