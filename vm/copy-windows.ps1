$ErrorActionPreference='Continue'
robocopy C:\Windows\WinSxS W:\Windows\WinSxS /E /COPY:DAT /DCOPY:T /R:0 /W:0 /B /XJ /MT:32 /NFL /NDL /NP | Out-Host
Write-Host "winsxs rc=$LASTEXITCODE"
robocopy C:\Windows\System32\config W:\Windows\System32\config /E /COPY:DAT /DCOPY:T /R:0 /W:0 /B /XJ /MT:16 /NFL /NDL /NP | Out-Host
Write-Host "config rc=$LASTEXITCODE"
robocopy C:\Windows W:\Windows /E /COPY:DAT /DCOPY:T /R:0 /W:0 /B /XJ /MT:32 /NFL /NDL /NP /XO | Out-Host
Write-Host "windows rc=$LASTEXITCODE"
