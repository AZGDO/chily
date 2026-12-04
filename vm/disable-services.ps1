$names = @('cloudbase-init','com.docker.service','ssh-agent','sshd','uvnc_service','WSLService')
foreach ($cs in @('ControlSet001','ControlSet002')) {
    foreach ($name in $names) {
        $path = "HKLM:\VMWSYS\$cs\Services\$name"
        if (Test-Path $path) {
            $old = (Get-ItemProperty $path -Name Start -ErrorAction SilentlyContinue).Start
            Set-ItemProperty $path -Name Start -Value 4
            Write-Output "$cs $name $old->4"
        }
    }
}
