# CrackMe PyVMProtect v6 — "The Fortress"

Static lift + emulator scaffolding for `crackme_v6_pyvmp.pyd` (PE64 Python 3.11 .pyd).

Author hint: *"Nothing is what it seems. Debuggers will lie to you. Disassemblers will confuse you. The only way through is understanding."*

Predecessors: v3 (`CTF{pyvm_r0cks}`) and v5 (`CTF{G3tR3ktL4m3r}`) by same author. v6 hardens both.

## Status (in progress)

Phase 1 + Phase 2 emulator working. PyInit @ `0x180018ec0` runs **5,191,613 instructions** to clean exit. Decrypts ~80 anti-debug strings. Real validator wiring located at `func_1800188c0` but SHA-256 target derivation gated behind WMI/VM-integrity probes.

| Item                               | State |
|------------------------------------|-------|
| Binary triaged                     | done — 7 sections, 1 export |
| Hash variant                       | DJB2a (\*33 IMUL, seed `0x1505`) — confirmed |
| Validator (`func_18000df80`)       | proven decoy — runtime targets stay zero |
| `_verify_serial` wrapper           | proven decoy — 1544 insns no-op |
| Const-pool decryptor               | located @ `0x180009ba0` |
| ~80 anti-debug strings             | decrypted to scratch |
| `func_1800188c0` real setup path   | reached + executed |
| SHA-256 target hex                 | NOT YET recovered |

## Layout

```
crackme_v6_pyvmp.pyd      target (PE64 Python 3.11 .pyd)
README.txt                vendor's challenge prompt
run.py                    vendor's loader
scripts/v6_emu_init.py    Phase 1+2 Unicorn emulator (~400 LOC)
artifacts/                snapshots (gitignored — regen via emu run)
```

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install unicorn capstone
.venv/bin/python scripts/v6_emu_init.py
```

Snapshots written to `artifacts/{image,scratch}_post_{init,verify}.bin`.

## Architecture (recovered)

- Module: `crackme_v6_pyvmp` exposes Python class `pyvmp._RuntimeSecret`
- Class methods: `_verify_serial`, `encode`, `_segment_dispatch`
- Internal helpers (obfuscated names): `_z2rpjc9k`, `_q3ngsty7`
- VM (`__vm_locals__`, `VM Stack Underflow: IMPORT_FROM`) — preserved from v5
- Static imports (vs v5's all-DJB2a): python311.dll + kernel32

## Validator algorithm (decoy `func_18000df80`)

Triple-stream FNV-1a-64 + SplitMix64 finalizer + MBA-bombed memcmp.
Constants inline at rva `0x00dfb3..0x00e365`:

```
FNV_basis        0xcbf29ce484222325 + ROL(8/16) variants
FNV_prime        0x100000001b3
SplitMix mixer A 0x9e3779b97f4a7c15
SplitMix mixer B 0xbf58476d1ce4e5b9
```

Compares against 4 target qwords at `.fhshd[0x4ecf8..0x4ed18]` + 4 mask qwords at `.fhshd[0x4c628..0x4c648]` — all proven zero on disk and at runtime. Pure window-dressing.

## Real path (in progress)

```
PyInit_crackme_v6_pyvmp  @ 0x180018ec0
  → PyType_Ready × 3
  → 0x18000a9a0 (init helper)
  → hashlib import block @ 0x180019b59
    → PyImport_ImportModule("hashlib")
    → PyObject_GetAttrString(hashlib, "sha256")
    → type-equality vs PyCFunction_Type
  → CALL func_1800188c0  (real setup)
    → antidbg_check_1 (c0c0)
    → antidbg_check_2 (c900)
    → anti-Frida (d180)
    → init_helper (bfa0)
    → const-pool decryptor (0x180009ba0) × N indices
    → WMI VM probes (Win32_Fan, Win32_VoltageProbe) ← BLOCKED HERE
    → SHA-256 target derivation (TBD)
    → register _verify_serial (decoy)
```

## License

MIT (scripts). Target binary © original author.
