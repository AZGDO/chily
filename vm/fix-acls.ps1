$ErrorActionPreference='Continue'
$pairs=@(
 @('C:\Windows','W:\Windows'),
 @('C:\Program Files','W:\Program Files'),
 @('C:\Program Files (x86)','W:\Program Files (x86)'),
 @('C:\ProgramData','W:\ProgramData'),
 @('C:\Users\Default','W:\Users\Default'),
 @('C:\Users\Public','W:\Users\Public')
)
foreach($x in $pairs){
 Write-Output "SECFIX $($x[0])"
 robocopy $x[0] $x[1] /E /COPY:DATSO /SECFIX /DCOPY:T /R:0 /W:0 /B /XJ /XO /MT:16 /NFL /NDL /NP | Out-Host
 Write-Output "RC=$LASTEXITCODE"
}
