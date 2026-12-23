param(
    [string]$UnicornDir = "$env:APPDATA\Python\Python313\site-packages\unicorn",
    [string]$CapstoneInclude = "$env:LOCALAPPDATA\Programs\Python\Python313\Lib\site-packages\capstone\include",
    [string]$Vcvars64 = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
)

New-Item -ItemType Directory -Force -Path build_obj | Out-Null
cmd.exe /c "call ""$Vcvars64"" >nul && cl /nologo /MP /std:c++20 /MD /O2 /W4 /EHsc /I""$UnicornDir\include"" /I""$CapstoneInclude"" /Fobuild_obj\ decrypt_offline.cpp /link ""$UnicornDir\lib\unicorn.lib"" /OUT:decrypt_offline.exe"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Built decrypt_offline.exe"
