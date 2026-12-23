param(
    [string]$UnicornDir = "",
    [string]$CapstoneInclude = "",
    [string]$Vcvars64 = ""
)

if (-not $UnicornDir) {
    $UnicornDir = (py -3 -c "import unicorn, os; print(os.path.dirname(unicorn.__file__))").Trim()
}
if (-not $CapstoneInclude) {
    $CapstoneInclude = (py -3 -c "import capstone, os; print(os.path.join(os.path.dirname(capstone.__file__), 'include'))").Trim()
}
if (-not $Vcvars64) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath).Trim()
        if ($vsPath) {
            $Vcvars64 = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
        }
    }
}
if (-not $Vcvars64 -or -not (Test-Path $Vcvars64)) {
    throw "Could not locate vcvars64.bat; pass -Vcvars64 explicitly."
}

New-Item -ItemType Directory -Force -Path build_obj | Out-Null
cmd.exe /c "call ""$Vcvars64"" >nul && cl /nologo /MP /std:c++20 /MD /O2 /W4 /EHsc /I""$UnicornDir\include"" /I""$CapstoneInclude"" /Fobuild_obj\ decrypt_offline.cpp /link ""$UnicornDir\lib\unicorn.lib"" /OUT:decrypt_offline.exe"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Built decrypt_offline.exe"
