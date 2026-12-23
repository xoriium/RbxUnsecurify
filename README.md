# RbxUnsecurify

Offline Roblox client unpacker, INT3/branch-trap recoverer, and out-only `.text`/PE normalizer (`version-c1f9d027352b4852`, reference SHA-256 `4B11406AF1918F582F95C7567EE537C13C0E19E20703FE9946A001B4CCDA3191`).

## Build

Requires MSVC (`vcvars64.bat`), Unicorn Engine (`unicorn.lib`), and Capstone 5.0.7 (`capstone` headers + `capstone.dll` at runtime).

```powershell
.\build.ps1
```

## Run

```powershell
$env:KESTREL_FALLBACK = "$PWD\residual_fallback.json"
.\decrypt_offline.exe --out "out\RobloxPlayerBeta_decrypted.exe" "C:\Users\Jeremy\AppData\Local\Froststrap\Versions\version-c1f9d027352b4852"
```
