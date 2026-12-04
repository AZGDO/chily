$ErrorActionPreference='Continue'
$pairs = @(
 @('C:\Program Files\Common Files','W:\Program Files\Common Files'),
 @('C:\Program Files\WindowsApps','W:\Program Files\WindowsApps'),
 @('C:\Program Files\Windows Defender','W:\Program Files\Windows Defender'),
 @('C:\Program Files\Windows Defender Advanced Threat Protection','W:\Program Files\Windows Defender Advanced Threat Protection'),
 @('C:\Program Files\Windows NT','W:\Program Files\Windows NT'),
 @('C:\Program Files\Windows Photo Viewer','W:\Program Files\Windows Photo Viewer'),
 @('C:\Program Files\WindowsPowerShell','W:\Program Files\WindowsPowerShell'),
 @('C:\Program Files\Windows Media Player','W:\Program Files\Windows Media Player'),
 @('C:\Program Files\Internet Explorer','W:\Program Files\Internet Explorer'),
 @('C:\Program Files\Windows Mail','W:\Program Files\Windows Mail'),
 @('C:\Program Files\Windows Sidebar','W:\Program Files\Windows Sidebar'),
 @('C:\Program Files\PackageManagement','W:\Program Files\PackageManagement'),
 @('C:\Program Files\Cloudbase Solutions','W:\Program Files\Cloudbase Solutions'),
 @('C:\Program Files (x86)\Common Files','W:\Program Files (x86)\Common Files'),
 @('C:\Program Files (x86)\Windows NT','W:\Program Files (x86)\Windows NT'),
 @('C:\Program Files (x86)\Windows Photo Viewer','W:\Program Files (x86)\Windows Photo Viewer'),
 @('C:\Program Files (x86)\WindowsPowerShell','W:\Program Files (x86)\WindowsPowerShell'),
 @('C:\Program Files (x86)\Windows Media Player','W:\Program Files (x86)\Windows Media Player'),
 @('C:\Program Files (x86)\Windows Defender','W:\Program Files (x86)\Windows Defender'),
 @('C:\Program Files (x86)\Internet Explorer','W:\Program Files (x86)\Internet Explorer'),
 @('C:\Program Files (x86)\Windows Mail','W:\Program Files (x86)\Windows Mail'),
 @('C:\Program Files (x86)\Windows Sidebar','W:\Program Files (x86)\Windows Sidebar'),
 @('C:\ProgramData\Microsoft','W:\ProgramData\Microsoft'),
 @('C:\ProgramData\Package Cache','W:\ProgramData\Package Cache'),
 @('C:\ProgramData\Start Menu','W:\ProgramData\Start Menu'),
 @('C:\ProgramData\Templates','W:\ProgramData\Templates'),
 @('C:\ProgramData\Desktop','W:\ProgramData\Desktop'),
 @('C:\ProgramData\Documents','W:\ProgramData\Documents'),
 @('C:\ProgramData\Packages','W:\ProgramData\Packages'),
 @('C:\Users\Default','W:\Users\Default'),
 @('C:\Users\Public','W:\Users\Public')
)
foreach($x in $pairs){
 Write-Output "COPY $($x[0])"
 robocopy $x[0] $x[1] /E /COPY:DAT /DCOPY:T /R:0 /W:0 /B /XJ /MT:16 /NFL /NDL /NP | Out-Host
 Write-Output "RC=$LASTEXITCODE"
}
