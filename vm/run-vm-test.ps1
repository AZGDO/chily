# Project Chily VM boot test (Windows host, QEMU + edk2 UEFI)
#
# Builds the UEFI app, stages it on a FAT32 ESP VHD together with the live
# BCD and Microsoft's winload.efi, boots it in QEMU, and prints Chily's
# serial log.
#
# Requires: QEMU (winget SoftwareFreedomConservancy.QEMU), sudo enabled,
#           testdata/BCD.hive present.
#
# Usage: powershell -ExecutionPolicy Bypass -File vm\run-vm-test.ps1

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$vm = Join-Path $repo 'vm'
$qemu = 'C:\Program Files\qemu\qemu-system-x86_64.exe'
$firmware = 'C:\Program Files\qemu\share\edk2-x86_64-code.fd'
$vhd = Join-Path $vm 'esp.vhd'
$serial = Join-Path $vm 'serial.log'

Set-Location $repo
cargo build -p chily-boot --release --target x86_64-unknown-uefi
if ($LASTEXITCODE -ne 0) { throw 'build failed' }

# Attach the ESP VHD.
@"
select vdisk file="$vhd"
attach vdisk
select partition 1
assign letter=Q
exit
"@ | Out-File -Encoding ascii (Join-Path $vm 'dp-attach.txt')
sudo run cmd /c "diskpart /s $(Join-Path $vm 'dp-attach.txt') > $(Join-Path $vm 'dp-attach.log') 2>&1"
Start-Sleep -Seconds 8
if (-not (Get-Volume -DriveLetter Q -ErrorAction SilentlyContinue)) { throw 'ESP not mounted at Q:' }

# Stage the boot manager, the live BCD, and winload at the path BCD names.
New-Item -ItemType Directory -Force -Path 'Q:\EFI\BOOT', 'Q:\EFI\Microsoft\Boot', 'Q:\WINDOWS\system32' | Out-Null
Copy-Item (Join-Path $repo 'target\x86_64-unknown-uefi\release\chily-boot.efi') 'Q:\EFI\BOOT\BOOTX64.EFI' -Force
Copy-Item (Join-Path $repo 'testdata\BCD.hive') 'Q:\EFI\Microsoft\Boot\BCD' -Force
Copy-Item 'C:\Windows\System32\winload.efi' 'Q:\WINDOWS\system32\winload.efi' -Force
Write-Host "staged BOOTX64.EFI hash: $((Get-FileHash 'Q:\EFI\BOOT\BOOTX64.EFI').Hash)"

# Detach before QEMU opens the image.
@"
select vdisk file="$vhd"
detach vdisk
exit
"@ | Out-File -Encoding ascii (Join-Path $vm 'dp-detach.txt')
sudo run cmd /c "diskpart /s $(Join-Path $vm 'dp-detach.txt') > $(Join-Path $vm 'dp-detach.log') 2>&1"
Start-Sleep -Seconds 8

# Boot.
Remove-Item $serial -Force -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $qemu -ArgumentList @(
    '-machine', 'q35', '-m', '1024',
    '-drive', "if=pflash,format=raw,readonly=on,file=`"$firmware`"",
    '-drive', "file=$vhd,format=vpc,if=ide",
    '-display', 'none',
    '-serial', "file:$serial",
    '-no-reboot'
) -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 60
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue

Write-Host "`n=== Chily serial output ==="
Get-Content $serial | Select-String -Pattern 'CHILY' | ForEach-Object { $_.Line }
