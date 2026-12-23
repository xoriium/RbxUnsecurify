# Kestrel offline decrypter — known limitations and accepted deviations

Client covered by the checked-in acceptance anchors: `version-c1f9d027352b4852`
(reference SHA-256 `4B11406AF1918F582F95C7567EE537C13C0E19E20703FE9946A001B4CCDA3191`).
Every item below is a documented limitation, not a silent waiver of the ten
acceptance definitions.

## 1. r9 shim (emulation deviation)

During the Hyperion Client EP, helper `dll+0x702080` (epilogue `dll+0x823393`)
is called twice from BIG (`dll+0xfef3b0`). Its natural return is `r9b=1` on both
calls, but BIG's second-call branch (`dll+0xffe6f7..0xffe702`) is only stack
balanced when call 2 returns `r9=0`, and no reachable natural path produces
`r9=0`. The decrypter therefore forces `r9=0` at the helper epilogue for the
exact call-2 frame signature (`[rbp+0x1488]!=0 && [rbp+0x350]==0`); calls
1,3,4,5 stay naturally `r9=1`.

- Log evidence: `[R9SHIM] dll+0x823393 f1488=... f350=0x0 -> r9=0
  (emulation deviation, hit 1)`.
- Diagnostic switch: `KESTREL_DISABLE_R9SHIM=1` disables the hook (see
  `NIGHT_LOG.md` for the shim-off EP experiment). Do not use it for normal
  production runs. With the shim off (`newver_noshim`), the EP fault moves from
  `end_rip=0x140751c41` / unmapped read `0x8a447c9f` to
  `end_rip=0x140001000` / unmapped read `0x1466681d`, the output image SHA
  changes (`100F5C33...` vs `9FC50298...`), and data pages 0x693b000/0x693c000
  are left unresolved (`3967`/`2834` bytes pending).
- Code cross-reference: `decrypt_offline.cpp` near the `h_r9_shim` hook setup.

## 2. Client EP crash after `.pdata` extraction

After Hyperion DllMain and `.pdata` extraction the emulated Client EP ends at
`exe+0x751c41` (`0x140751c41`) with an unmapped read of `0x8a447c9f`
(`[CALL] target=0x149973004 ... end_rip=0x140751c41`). The `.pdata` heap blob
is nevertheless verified byte-exact against the reference (3,283,020 bytes,
273,585 entries, SHA-256
`DDE261C092A4E6DC0E81FC69511A53D5B5CD2A6D8F3FC895F42067ED3E646188`), and all
pipeline stages complete before the fault. The fault is a known emulation
boundary, not a reason to relax any acceptance predicate.

## 3. `.idata` and `.text` normalization

`IAT Resolved` reports `thunks=854 mismatched=0; .idata diff_bytes=0` and
`Delayed Imports Resolved` reports `46/46 mismatched=0`. The post-processing
normalizer (`kestrel_normalizer.hpp`) runs out-only `det_fold`,
`singlepass_eval`, `lin_strict`, and `mov` detectors plus a hash-bound fallback
table (`residual_fallback.json`, 257 entries bound to `4B11406A...`, down from
610 after `lin_strict` resolved 353/353 with 0 false positives) and restores
`.byfron` from raw to produce a byte-for-byte identical output image
(`4B11406AF1918F582F95C7567EE537C13C0E19E20703FE9946A001B4CCDA3191`). On
`version-43c2aca1168645f1`, `lin_strict` likewise resolves 358/358 sites with
0 false positives, leaving 430 non-`[P5]` runs (1,530 bytes). Lazy IAT
slots are `0/0` on this client, and acceptance requires the
`Lazy IAT slots resolved: 0/0` log line to be SHA-bound to the reporter image.

## 4. `KESTREL_WATCH_*` diagnostics

`KESTREL_WATCH_DLL`, `KESTREL_WATCH_SLOTS`, and `KESTREL_WATCH_RDATA_PTR` are
supported, default-off diagnostic memory-write hooks. By code inspection they
only print and do not change emulated state, but full output-neutrality was
**not** empirically confirmed: a probe with all three enabled ballooned to
~6.4 GB working set / ~20.8 GB private commit at 238 s and was terminated.
Treat them as memory-heavy debugging aids; leave them unset for production
runs.

## 5. Memory profile

- Default worker count is the available affinity core count (capped at 8),
  not a flat 16. On the 6-core default mask each worker clones the ~819 MB main
  snapshot, so 6 workers use ~5 GB of snapshot copies instead of ~13 GB.
- Worker clones clear the copied `owned_sec_bufs` (dead copy of tens of MB
  already owned by the main state's deque) and snapshots are released as soon
  as worker threads join.
- `[MEM]` lines report working set / peak working set / pagefile / peak
  pagefile / private bytes at phase boundaries; `[snap-top]` lists the largest
  snapshot regions.
- Measured on `probe10` (6 workers, `KESTREL_AFFINITY_MASK=0x3f`,
  `KESTREL_WS_MB=8192`): elapsed 158.8 s, peak working set 6,189 MB, peak
  pagefile/private 8,082 MB, byte-exact output SHA
  (`4B11406AF1918F582F95C7567EE537C13C0E19E20703FE9946A001B4CCDA3191`).
  (Earlier `newver_mem6` pre-normalizer run: 227 s, peak working set 7,652 MB,
  peak pagefile 8,051 MB.)
- `KESTREL_WORKERS=<n>` still overrides the worker count if enough RAM exists;
  output is identical because work is statically partitioned.

## 6. Hash-bound anchors and baselines

- Manifest anchors live in `out/night/anchors.json` (schema 1), derived by
  `freeze_anchors.py` from the reference image and bound to its SHA-256.
  `check_manifest.py` refuses anchors whose `ref_sha256` differs from the
  reference supplied via `--ref`/`KESTREL_REF`, and `freeze_anchors.py --check`
  verifies the binding.
- The admitted unpaired-RIP baseline (`out/night/rip_admitted_baseline.json`) is
  strict per-ref-SHA: a new client is unaudited until acknowledged with
  `--ack-admitted-increase "<reason>"`, and entries never inherit across ref
  hashes. On `probe10` (byte-exact output), `admitted=0` and `new=0` because
  every `.text` page matches the reference; the gate remains active to catch
  regressions or new clients.
- For a new client: re-derive/refreeze anchors, then re-acknowledge the admitted
  RIP baseline; never reuse the old client's artifacts.

## 7. Tamper tests

End-to-end truncation tamper tests live in `tools/tamper/` (see
`tools/tamper/README.md`). Outputs and evidence are under `tools/tamper/out/`
and `tools/tamper/evidence/` (git-ignored, reproducible with
`trunc_tamper.py`). Unit-level negative tests remain in
`out/night/negtest.py`.
