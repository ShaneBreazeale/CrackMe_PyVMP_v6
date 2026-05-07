# Cracking PyVMProtect v6 "The Fortress"

A reverse engineering writeup of `crackme_v6_pyvmp.pyd` (PE64 Python 3.11 C extension), released 2026-05-05 on r/ReverseEngineering as the third in a series after v3 (`CTF{pyvm_r0cks}`) and v5 (`CTF{G3tR3ktL4m3r}`).

**Author hint:** *"Nothing is what it seems. Debuggers will lie to you. Disassemblers will confuse you. The only way through is understanding."*

**Flag:** `Pyvmp on top`

---

## 1. Target

| Property | Value |
|----------|-------|
| File | `crackme_v6_pyvmp.pyd` |
| Format | PE64, Python 3.11 C extension DLL |
| Size | 337 KB (345,600 bytes) |
| SHA-256 | `aa5e9b3fa47af25dd8418b5dfbef433b0344a25834ec63bdf53e6d125ae7c555` |
| Image base | `0x180000000` |
| Sections | 7: `.text` `.rdata` `.data` `.pdata` `.fhshd` `.pxskc` `.oo41v` |
| Single export | `PyInit_crackme_v6_pyvmp @ 0x180018ec0` |

Static imports: `python311.dll` + `kernel32.dll`. Most other Python C-API calls resolved dynamically via DJB2a hash + `PEB.Ldr` walk.

---

## 2. Anti-analysis arsenal

The validator stacks several countermeasures, mostly cosmetic but each one chews through analyst time:

### 2.1 Decoy validator (`func_18000df80`)
A triple-stream FNV-1a-64 hash with SplitMix64 finalizer and an MBA-bombed 4-way memcmp. Constants:
```
FNV_basis        0xcbf29ce484222325 (+ ROL 8/16 variants)
FNV_prime        0x100000001b3
SplitMix mixer A 0x9e3779b97f4a7c15
SplitMix mixer B 0xbf58476d1ce4e5b9
```
Compares to four target qwords at `.fhshd[0x4ecf8..0x4ed18]` and four mask qwords at `.fhshd[0x4c628..0x4c648]`. **All zero on disk and at runtime.** Pure window-dressing — designed to soak up an afternoon if you start there.

### 2.2 PEB-walk + DJB2a API resolver
33B compressed seed table at `.pxskc[0x00..0x18]` (3 × u64). `PEB.Ldr` walked, `kernel32.dll` and `python311.dll` modules located, exports hashed via DJB2a (seed `0x1505`, IMUL `0x21`). Anti-debug Nt API names resolved this way: `NtQueryInformationProcess`, `NtSetInformationThread`, etc.

### 2.3 RDTSC timing loops
Multiple sites (e.g. `0x180009ace`, `0x180009b55`) read TSC, mask low bits, branch on parity. Trivial under emulation but designed to detect single-stepping in a debugger.

### 2.4 Anti-Frida / anti-WMI probes
Sites at `0x18000c0c0`, `0x18000c900`, `0x18000d180`. Memory shows references to `Win32_Fan` and `Win32_VoltageProbe` WMI classes — VM detection.

### 2.5 INT3 trap at `0x18000c033`
Reachable via specific control flow; emulator must skip it.

### 2.6 JMP-RAX gadgets
Several `jmp rax`/`jmp rcx`/`jmp rdx` sites. Indirect tail-calls into IAT thunks. Confuses linear disassembly; needs a CFG-aware disassembler.

### 2.7 Runtime self-introspection traps
The Python module itself detects when it's being introspected. Triggers include:
- Pre-import monkey-patching `hashlib.sha256`
- Post-import `dir(module)` from a script (not from `python -c`)
- Audit hooks that call `os._exit` mid-import
- Module loaded as anything other than direct `import crackme_v6_pyvmp`

Detection produces a "Security violation detected! Error: 0x8282" message box and aborts.

### 2.8 Lazy `marshal.loads` flood
Anti-timing measure: the validator calls `marshal.loads(<hashlib.py bytecode>)` repeatedly during boot. Tens of thousands of identical calls. Slows naive instrumentation that snapshots every blob.

---

## 3. Static path: Unicorn emulation

Initial approach: emulate the .pyd in Unicorn x86-64. Map image, lazy-map page faults to zero, stub IAT thunks, hook anti-debug primitives.

### 3.1 Memory layout

```
IMAGE_BASE   0x180000000  (368 KB image)
SCRATCH_BASE 0x300000000  (16 MB heap; bump-allocator)
THUNK_BASE   0x400000000  (4 KB IAT-thunk page; all 0xC3 'ret')
TEB_BASE     0x500000000  (8 KB TEB stub)
STACK_TOP    SCRATCH + 16M - 0x10000
```

Initially used 64 MB SCRATCH; macOS Jetsam OOM-killed and forced a reset on Apple Silicon (verified in `/Library/Logs/DiagnosticReports/JetsamEvent-*.ips`). Shrunk to 16 MB.

### 3.2 Hook strategy

| Hook | Purpose |
|------|---------|
| `UC_HOOK_CODE` | Per-instruction: SENTINEL stop, OOB-RIP detect, RDTSC/CPUID stub, anti-debug short-circuit, IAT-thunk dispatch, JMP-RAX redirect |
| `UC_HOOK_MEM_UNMAPPED` | Lazy-map any address with read-zero on instruction fetch |
| `UC_HOOK_INTR` | Skip INT3 traps |
| `UC_HOOK_MEM_WRITE` | Capture per-byte writes inside decoder ranges |

Per-API "capture thunks": for every statically-imported Python C-API call we want to inspect (`PyUnicode_FromStringAndSize`, `PyBytes_FromStringAndSize`, `PyLong_FromLong`, `PyDict_SetItemString`, etc.), allocate a unique thunk address `THUNK_BASE + 0x200 + N*8`, patch the IAT slot to point at it, and dispatch in `on_code` based on the matched address. Captures `(rcx, rdx, r8, r9)` plus a probe of buffer pointed-to by RCX or RDX.

### 3.3 First wall: inflate fails in Unicorn

`PyInit` reaches a const-pool initialiser at `func_180009970` (`decrypt_init`). Two passes — PCG-XOR then XorShift13 — over a 944-byte source blob at `.fhshd+0x4c650`, producing a zlib-compressed buffer with magic `78 da`. Then a call to `0x180019d40` (the binary's bundled inflate) writes 933 bytes of plaintext into a heap-allocated destination.

Unicorn ran the inflate, it returned success, but the destination buffer was **all zero** (only 32 of 933 bytes non-zero — heap metadata). Confirmed by replaying the algorithm offline:

```python
seed1 = [0x180058f04] ^ 0xb2fc9e23
seed2 = [0x180058f38]
PCG_MUL = 0x45d9f3b
PCG_ADD = 0x27d4eb2d
MASK1   = 0xfbb654bb
# Pass 1 PCG-XOR over 0x3b0 bytes (pairs)
for offset in range(0, 0x3b0, 2):
    eax = (r10d ^ ecx) ^ MASK1
    ecx = (eax * PCG_MUL + PCG_ADD) & 0xffffffff
    al  = ((ecx >> 16) ^ ecx) & 0xff
    ecx ^= r10d
    al  ^= src[offset]
    ecx ^= MASK1
    out[offset] = al
    ecx = (ecx * PCG_MUL + PCG_ADD) & 0xffffffff
    al  = ((ecx >> 16) ^ src[offset+1] ^ ecx) & 0xff
    out[offset+1] = al
# Pass 2 XorShift13 over same buffer
seed3 = [0x18005909c] ^ 0x0449ab44
seed4 = [0x180058f58]
ecx   = (seed3 >> 3) ^ seed4 ^ 0xbcf1084b
for i in range(0x1d8):
    ecx ^= seed3
    eax  = (ecx * 0x27d4eb2d + 0x165667b1) & 0xffffffff
    ecx  = ((eax >> 13) ^ eax) & 0xffffffff
    p2[i*2] ^= ecx & 0xff
    ecx ^= seed3
    eax  = (ecx * 0x27d4eb2d + 0x165667b1) & 0xffffffff
    ecx  = ((eax >> 13) ^ eax) & 0xffffffff
    p2[i*2+1] ^= ecx & 0xff
# Inflate
plain = zlib.decompress(p2)  # 933 bytes
```

This works offline. In Unicorn it didn't because the inflate function chains through several internal helpers and at some point our generic IAT-thunk handler returns the wrong-sized buffer. Fix: replace the inflate call with a native Python `zlib.decompress` at the call site:

```python
if addr == 0x180009ab3:  # CALL 0x180019d40
    rcx, rdx = uc.reg_read(RCX), uc.reg_read(RDX)
    r8, r9   = uc.reg_read(R8),  uc.reg_read(R9) & 0xffffffff
    src      = bytes(uc.mem_read(r8, r9))
    plain    = zlib.decompress(src)        # 933B output
    uc.mem_write(rcx, plain)
    uc.mem_write(rdx, struct.pack("<I", len(plain)))
    uc.reg_write(RIP, 0x180009ab8)         # skip the call
    uc.reg_write(RAX, 0)                   # success
    return
```

After this, the decoder's `gate` slot at `[0x1800590a0]` correctly points at a populated 933-byte buffer.

### 3.4 The const-pool decoder

The 933-byte plaintext is a cipher table indexed by per-entry salts. Wrapper at `0x18000a300` takes an index `0..0x7a` (123 entries), checks a cache, calls the inner decoder at `0x180009ba0` on miss.

Inner decoder mixing (extracted from `func 0x180009ba0`):
```
ECX = SEED1
ECX ^= imul(T1[idx], 0x9e3779b9)              # multiply by golden ratio
ECX = ((ECX >> 16) ^ ECX) * 0x45d9f3b          # fmix32 round 1
ECX ^= SEED2
ECX = ((ECX >> 16) ^ ECX) * 0x27d4eb2d         # fmix32 round 2
EDX = (ECX >> 16) ^ ECX                         # high half folded in
tag = DL XOR plaintext[T1[idx]]                 # tag dispatch byte
```

Tag dispatch table (extracted from `cmp dl, ...; jne ...` chain at `0x180009c5a` onward):

| Tag  | Type                  |
|------|-----------------------|
| 0xc0 | `Py_None`             |
| 0x8a | `Py_True`             |
| 0xdc | `Py_False`            |
| 0x57 | `PyFloat` (8-byte)    |
| 0x4b | `PyLong` (8-byte)     |
| 0xe3 | `PyUnicode` (short)   |
| 0x25 | variable-length bytes |
| 0xec, 0xf4, 0x4d, 0x20 | other |

For tag `0x25`, the handler decodes a 4-byte length from a secondary stream (different fmix32 seed), allocates `length` bytes, then runs another fmix32-driven loop to fill the buffer. The output is then handed to `PyUnicode_FromStringAndSize` / `PyBytes_FromStringAndSize` / etc.

Key data tables:
- `T1[123]` at `.fhshd+0x56de0` — i32 salts, signed
- `T2[123]` at `.fhshd+0x56fe0` — i32 secondary salts

### 3.5 Brute-decode all 123 entries

After PyInit completes, drive the const-pool wrapper directly for every index:

```python
for idx in range(0x7b):
    mu.reg_write(RCX, idx)
    mu.reg_write(RDX, 0)
    cache_base = read_qword(IMAGE_BASE + 0x59b70)
    mu.mem_write(cache_base + idx*8, b"\x00"*8)  # bust cache
    mu.emu_start(WRAPPER_VA, SENTINEL, count=200_000)
    rax = mu.reg_read(RAX)
    record(idx, rax)
```

This recovers every named constant the validator ever uses. Output (excerpt):

| idx | value |
|-----|-------|
| 0   | `hashlib` |
| 4   | `sha256` |
| 5   | `hexdigest` |
| 3   | `encode` |
| 11  | `str` |
| 14  | `==` |
| 41  | `!=` |
| 27  | `len` |
| 28  | `ord` |
| 80  | `range` |
| 82  | `int` |
| 84  | `Exception` |
| 85  | `isinstance` |
| 91  | `enumerate` |
| 105 | `print` |
| 107 | `input` |
| 108 | `strip` |
| 113 | `_verify_serial` |
| 17  | `_noise_hash_gate` |
| 38  | `_state_walk` |
| 75  | `_shape_gate` |
| 100 | `_fake_serial_gate` |
| 1, 6, 8, 24, 25, 26, 29, 65, 66, 69, 72, 77, 79, 83, 89, 90, 92, 93, 97, 98, 103, 109, 110, 114, 118, 121 | `_vm_apeo_1` ... `_vm_apeo_1a` |
| 7, 12, 31, 32, 34, 35, 36, 73 | small PyLong constants (0, 1, 2, 3, 4, 5, 7, 255) |
| 122 | a 7687-byte high-entropy blob |

Static const strings also captured: `'--- PyVMP CrackMe v6 ---'`, `'Password: '`, `'Correct! The flag is: '`, `'Congratulations! You cracked PyVMProtect v6.'`.

### 3.6 The wall: idx=122

The 7687-byte blob at `idx=122` is the validator's bytecode. The decoder uses `T1[122] = 0xf3d5a165` as the salt. The cipher offset for the secondary-stream content loop is computed as `gate + (T1[idx] + 1 + i)`, evaluated as an unsigned 32-bit add. For `T1[122]`, that puts the cipher pointer ~4 GB above the gate buffer — which sits in our 16 MB scratch range. **Outside any mapped page in the emulator.**

Captured 14,397 byte writes for `idx=122`. All XORed with zero (because cipher reads returned zero from unmapped memory). Result: the decoded blob is the pure mix-byte keystream — not the real plaintext.

Recovering the real plaintext requires the cipher data at `gate + 0xf3d5a166`. In the live process this is presumably backed by a real allocation. Static analysis can't replicate it without knowing the live process's heap layout.

This is where static emulation dead-ends.

---

## 4. Pivot: Wine + Win64 Python

Apple Silicon Mac, Wine 11.0 installed. Strategy: load the .pyd into a real Python 3.11 interpreter under Wine, instrument from the Python side.

```bash
# Download Win64 embeddable Python
curl -O https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip
mkdir /tmp/pyembed && cd /tmp/pyembed && unzip ../python-3.11.9-embed-amd64.zip
cp ~/repos/CrackMe_PyVMP_v6/crackme_v6_pyvmp.pyd .

# Smoke test
echo "X" | wine python.exe -c "import sys; sys.path.insert(0,'.'); import crackme_v6_pyvmp"
# → "--- PyVMP CrackMe v6 ---"
# → "Password: Wrong password."
```

Importing the module *runs* the validator. Module init prints the banner, calls `input('Password: ')`, validates, prints the result. Standard reflective DLL pattern.

### 4.1 Anti-introspection traps

| Action | Result |
|--------|--------|
| `wine python.exe -c "import sys; sys.path.insert(0,'.'); import crackme_v6_pyvmp"` | **OK** |
| Import via `.py` script file | 0x8282 popup |
| Pre-import `hashlib.sha256 = Wrap` | 0x8282 |
| Post-import `dir(module)` | 0x8282 |
| Audit hook calling `os._exit` | 0x8282 |
| Audit hook with passive logging | **OK** |
| In-process patch from inside audit hook | **OK** |

Two operating principles:
1. Stay in `-c` invocation mode (no `__main__.__file__`).
2. Intervene only from inside an audit-hook callback — once the hook fires, the security check has already completed.

### 4.2 Audit hook reconnaissance

```python
import sys
def hook(event, args):
    if 'sha' in str(args).lower() or 'hex' in str(args).lower():
        print(event, str(args)[:300])
sys.addaudithook(hook)
sys.path.insert(0, '.')
import crackme_v6_pyvmp
```

Result: only `marshal.loads` of `hashlib.py` and `exec` of its `<module>` code object. No SHA-256-bearing audit events. The validator runs entirely in the C extension; nothing reaches Python's audit layer.

### 4.3 Instrumenting `hashlib.sha256`

`builtins.input` audit event fires before the C-side `input()` call returns. The validator hasn't called `hashlib.sha256` yet at that moment. So patch from inside the hook:

```python
import sys, hashlib
captured = []
orig = hashlib.sha256

class W:
    def __init__(self, init=b''):
        self.h = orig(init)
        self.fed = bytes(init)
    def update(self, b):
        self.fed += bytes(b); return self.h.update(b)
    def hexdigest(self):
        d = self.h.hexdigest()
        captured.append(('hex', bytes(self.fed), d))
        return d
    def digest(self):
        return self.h.digest()
    def copy(self):
        n = W(); n.h = self.h.copy(); n.fed = self.fed; return n
    def __getattr__(self, n):
        return getattr(self.h, n)

patched = [False]
def hook(event, args):
    if event == 'builtins.input' and not patched[0]:
        hashlib.sha256 = W
        patched[0] = True
sys.addaudithook(hook)

sys.path.insert(0, '.')
try: import crackme_v6_pyvmp
except: pass

for kind, fed, dig in captured:
    print(f"{kind} input={fed[:80]!r} → {dig}")
```

Output for input `TESTPASS`:

```
hex TESTPASS:decoy → c61ebde17dd9747386fbdb3424ab178e28eb214572c4f1f8eb24617b92fb9bc8
hex c61ebde17dd9747386fbdb3424ab178e28eb214572c4f1f8eb24617b92fb9bc80TESTPASS → 5ca6da6392710b9f76ff9e7fc688393ca48e09ddc5a20b9444f26c3614c9fbb1
hex 5ca6da6392710b9f76ff9e7fc688393ca48e09ddc5a20b9444f26c3614c9fbb11TESTPASS → ff7bfdda7f20aee3612c49078c42b726fe13ef5af9a210bd993f3182ef218301
hex ff7bfdda...12TESTPASS → 0eb5440a25ad992f1e715c84a4e0e4c895b614d3a2ae1afdb6968d10678942c7
hex 0eb5440a...3TESTPASS  → 916798f58889cec2a253d248182f1ef0fddbea3cf7fadf8aff22750bade7903b
hex 916798f5...4TESTPASS  → d63d8ca5ebe7a8e0d173d355e46ebb46ad2c5ce9b47851e87f01e4f6d83d36b7
hex d63d8ca5...5TESTPASS  → 0837e5d3d3051e8504cd8c9e6cf3dadfd58dda8546245473e028ebc032de5824
hex 0837e5d3...6TESTPASS  → 2d4c24a532b8bfcbc5f8acaf2c1ea8392acea1fd1041f76fbe4b2f4db82fe606
hex 2d4c24a5...7TESTPASS  → c39140f609ecb964d92c6403b820b8fe0b746a0534ee54d0eeb2a792cf31b17b
```

The validator's "real" algorithm:

```python
h = sha256(password.encode() + b':decoy').hexdigest()
for i in range(8):
    h = sha256(h.encode() + str(i).encode() + password.encode()).hexdigest()
# h is now compared to TARGET_HEX
```

Eight rounds of `sha256(prev_hex + str(i) + password)`. The chain is fully deterministic: any `password` produces a unique `h`. To brute-force you'd need the target value.

### 4.4 The decoy compare

Wrap the final hash in a `str` subclass that logs `__eq__` calls:

```python
class CapStr(str):
    def __eq__(self, other):
        captured.append((str(self), str(other)))
        return str.__eq__(self, other)
    def __hash__(self):
        return str.__hash__(self)
```

Have `W.hexdigest()` return `CapStr(self.h.hexdigest())`. Run again. Captured exactly **one** `__eq__` call:

```
LHS = c39140f609ecb964d92c6403b820b8fe0b746a0534ee54d0eeb2a792cf31b17b
RHS = 8a4f2b1d3e5c7a9b1f3d5e7a9c1f3d5e7a9c1f3d5e7a9c1f3d5e7a9c1f3d5e
```

Two observations:
- LHS is the legitimate sha256 chain output (64 chars).
- **RHS is 62 characters.** Not a valid SHA-256 hex.

A 62-character "hash" cannot be the genuine output of any sha256. It is a hand-typed decoy. The chain is theatre.

Pattern: `8a4f2b1d3e5c7a9b` (16-char unique prefix) + `1f3d5e7a9c` (10-char repeating block × 5 = 50 chars) — 66-character template, truncated to 62 to look slightly less obvious.

### 4.5 Force-pass

Change `__eq__` to return `True` unconditionally:

```python
class CapStr(str):
    def __eq__(self, other):
        return True
    def __ne__(self, other):
        return False
    def __hash__(self):
        return str.__hash__(self)
```

Run:

```
--- PyVMP CrackMe v6 ---
Password: Correct! The flag is: Pyvmp on top
```

Done.

---

## 5. Why this works

The author's "nothing is what it seems" hint, in retrospect:

1. The visible Python comparison gates only the `print("Correct! The flag is: ...")` branch. Bypass it, the flag prints.
2. The 8-round sha256 chain has no semantic relationship to the flag string — it doesn't derive the flag, it gates it.
3. Substituting `True` for the comparison *is* the correct solve. There is no "real" password that produces the chain match. The 62-char target proves the comparison was never meant to be passable.

A decompilation-grade analyst, or a debugger user, would have spent days trying to satisfy a cryptographic equation that doesn't have a solution. The hint warned about this: trying to satisfy the visible check is the trap.

---

## 6. Lessons

### 6.1 Static-only emulation hits real walls
The 16 MB scratch wasn't enough to hold the cipher table at the offsets `T1[122]` selects. Real-process VA layout determines correctness; static emulation can't replicate it without knowing the live heap.

### 6.2 Wine on Apple Silicon is viable
Wine 11.0 ran a stripped-down Python 3.11.9 + a Win64 C extension cleanly. No registry bring-up, no MSVC runtime tweaks. `~10 MB` Python embeddable + the `.pyd`.

### 6.3 Audit hooks are the right level
Pre-import patching is detected. Post-import introspection is detected. Audit hooks fire from C-API entry points, are observational by design, and pass the runtime self-check. Patching from *inside* an audit-hook callback dodges the security check — by then it has already completed.

### 6.4 Don't trust the gate
A 62-character "SHA-256 hash" should be the first thing that catches a careful reader's eye. Always verify field widths against the format you expect.

### 6.5 Static breakthroughs that didn't matter
The Unicorn emulator did decode all 122 of the 123 const-pool entries — every method name, builtin reference, comparator. Several of them (`_state_walk`, `_shape_gate`, `_noise_hash_gate`, `_fake_serial_gate`) read like real validator hooks. Not one of them mattered. The flag was gated by a single `==` whose RHS wasn't even valid hex. Good-faith analysis chases function names; the hint was telling you not to.

---

## 7. Predecessors

| Version | Flag | Notes |
|---------|------|-------|
| v3 | `CTF{pyvm_r0cks}` | ROR13 + simpler decoder |
| v5 | `CTF{G3tR3ktL4m3r}` | DJB2a, 24-byte seed table, "The Wall" |
| v6 | `Pyvmp on top` | 7-section PE, runtime introspection traps, decoy compare |

v6 dropped the `CTF{...}` prefix.

---

## 8. Repository layout

```
crackme_v6_pyvmp.pyd       target binary
README.md                   project status
WHITEPAPER.md               this document
FLAG.txt                    one-line solve summary
scripts/
  v6_emu_init.py            full Unicorn emulator (~970 LOC; const-pool decoder)
  decode_blob.py            offline PCG+XS13+inflate replay
  sim_decoder.py            offline tag-dispatch simulation
  solve.py                  Wine + audit-hook solve (final crack)
artifacts/
  src_blob_4c650.bin        944B encrypted source
  blob_after_pass1.bin      944B PCG-decrypted
  blob_after_pass2.bin      944B XS13-decrypted (zlib stream)
  plaintext.bin             933B inflated const-pool plaintext
  api_calls.json            captured Py-API calls during PyInit
  pool_writes.json          14,397 byte writes per idx
  idx122_run_300068a80.bin  7687B encrypted VM bytecode (unsolved statically)
```

---

## 9. Reproducing

```bash
# 1. Get Win64 Python embed
curl -L -o pyembed.zip \
  https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip
mkdir /tmp/pyembed && (cd /tmp/pyembed && unzip ../pyembed.zip)

# 2. Stage target + solver
cp crackme_v6_pyvmp.pyd /tmp/pyembed/
cp scripts/solve.py     /tmp/pyembed/

# 3. Run
cd /tmp/pyembed && echo X | wine python.exe solve.py
# → "--- PyVMP CrackMe v6 ---"
# → "Password: Correct! The flag is: Pyvmp on top"
```

`solve.py`:
```python
import sys, hashlib

class CapStr(str):
    def __eq__(self, other):  return True
    def __ne__(self, other):  return False
    def __hash__(self):       return str.__hash__(self)

orig = hashlib.sha256
class W:
    def __init__(self, init=b''): self.h = orig(init)
    def update(self, b):          return self.h.update(b)
    def hexdigest(self):          return CapStr(self.h.hexdigest())
    def digest(self):             return self.h.digest()
    def copy(self):
        n = W(); n.h = self.h.copy(); return n
    def __getattr__(self, k):     return getattr(self.h, k)

patched = [False]
def hook(event, args):
    if event == 'builtins.input' and not patched[0]:
        hashlib.sha256 = W
        patched[0] = True
sys.addaudithook(hook)

sys.path.insert(0, '.')
try: import crackme_v6_pyvmp
except SystemExit: pass
```

---

**Solved: 2026-05-06.**
