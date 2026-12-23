# RbxUnsecurify

Offline Roblox client unpacker, INT3/branch-trap recoverer, and out-only `.text`/PE normalizer (`version-c1f9d027352b4852`, reference SHA-256 `4B11406AF1918F582F95C7567EE537C13C0E19E20703FE9946A001B4CCDA3191`).

## Build

Requires MSVC (`vswhere.exe` / `vcvars64.bat`), Unicorn Engine (`pip install unicorn`), and Capstone (`pip install capstone`, with `capstone.dll` discoverable at runtime or via `KESTREL_CAPSTONE_DLL`).

```powershell
.\build.ps1
```

## Run

```powershell
$env:KESTREL_FALLBACK = "$PWD\residual_fallback.json"
.\decrypt_offline.exe --out "out\RobloxPlayerBeta_decrypted.exe" "$env:LOCALAPPDATA\Froststrap\Versions\version-c1f9d027352b4852"
```
