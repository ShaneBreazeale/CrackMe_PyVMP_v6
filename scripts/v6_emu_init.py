#!/usr/bin/env python3
"""
v6 init-phase emulator. Port of v5/scripts/emu_init.py.

Strategy:
  1. Map crackme_v6_pyvmp.pyd at IMAGE_BASE.
  2. Apply base relocations.
  3. Stub every IAT slot to a single RET'ing thunk.
  4. Provide TEB/PEB/stack, lazy-map on UC_HOOK_MEM_UNMAPPED.
  5. Hook RDTSC/RDPMC/RDTSCP/CPUID for monotonic timestamp anti-debug.
  6. Call PyInit_crackme_v6_pyvmp @ 0x180018ec0.
  7. Run until sentinel return or hard cap.
  8. Dump full image + scratch heap.
  9. Grep for SHA-256 hex (64 char), CTF{...}, CRACKME{...}, success/failure messages.

v6-specific tweaks vs v5:
  - PYINIT_VA = 0x180018ec0 (v5 was 0x180020790)
  - v6 has STATIC python311.dll + kernel32 imports — IAT stub catches most calls.
  - DJB2a resolver still present @ 0x18000a406 / step 0x18000a480 (v5 carry-over).
  - No v5-specific seed-monitoring (no analog known).
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

try:
    from unicorn import (
        Uc, UC_ARCH_X86, UC_MODE_64,
        UC_PROT_ALL,
        UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED,
        UC_HOOK_INTR,
        UC_HOOK_MEM_WRITE,
    )
    from unicorn.x86_const import (
        UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RBP,
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_RBX, UC_X86_REG_R8, UC_X86_REG_R9,
        UC_X86_REG_GS_BASE,
    )
except ImportError:
    print("[fatal] unicorn missing — `uv pip install --system unicorn capstone`")
    sys.exit(2)

REPO = Path(__file__).resolve().parents[1]
PYD = REPO / "crackme_v6_pyvmp.pyd"
ART = REPO / "artifacts"
ART.mkdir(exist_ok=True)
DATA = PYD.read_bytes()

IMAGE_BASE = 0x180000000
SCRATCH_BASE = 0x300000000
SCRATCH_SIZE = 0x1000000  # 16 MB (was 64MB; OOM-Jetsam'd Mac)
THUNK_BASE = 0x400000000
TEB_BASE = 0x500000000
PEB_BASE = 0x500001000

PYINIT_VA = 0x180018ec0  # PyInit_crackme_v6_pyvmp
VERIFY_SERIAL_VA = 0x18000eac0  # _verify_serial wrapper
REAL_VALIDATOR_VA = 0x18000df80  # func_18000df80 = MBA-bombed FNV+SplitMix
INSTR_CAP = 200_000_000
SENTINEL = 0xdeadcafef00d
SENTINEL2 = 0xdeadcafef00e  # Phase 2 sentinel
TEST_INPUT = b"CRACKME{test12345}"  # synthetic input for verify_serial

# Resolver entries — short-return to THUNK_BASE.
# 0x18000a3f0: DJB2a module-by-hash (PEB walker, seed 0x1505, hash imul 0x21)
# NOTE: 0x180009ba0 is the **constant-pool decryptor** (called with small
# indices 0..0x7a), NOT an API resolver. Letting it run so it actually
# decrypts entries — including __target_python__ SHA-256 hex.
RESOLVER_HOOKS = {
    0x18000a3f0: "module_resolver",
}

# Anti-debug short-circuit hooks: (entry_va, forced_return_rax)
# Per func_1800188c0 logic:
#   if (c0c0() == 0) {
#       if (c900() == 0) { bail; return 0; }
#       <attribute setup>
#   }
# Want c0c0=0, c900=1.
ANTIDBG_HOOKS = {
    0x18000c0c0: 0,  # antidbg check 1 → "no debugger"
    0x18000c900: 1,  # antidbg check 2 → "ok"
    0x18000d180: 0,  # anti-Frida (PEB module-name "frida" search) → "not found"
}

# JMP-RAX trampoline gadgets — when RAX=0 (uninit indirect target), redirect
# to THUNK_BASE so the call is a no-op RET.
JMP_RAX_GADGETS = {
    0x1800389b0,  # JMP RAX
    0x1800389d0,  # likely JMP RAX
    0x180038a30,  # likely JMP RAX
    0x18001e495,  # JMP RDX (rsleigh found)
    0x18002075f,  # JMP RAX
    0x180020771,  # JMP RDX
    0x18002bfcc,  # JMP RAX
    0x180038a5c,  # JMP RCX
}

# ── PE parsing ──────────────────────────────────────────────────────────────
e_lfanew = struct.unpack_from("<I", DATA, 0x3c)[0]
nt = e_lfanew
n_sections = struct.unpack_from("<H", DATA, nt + 6)[0]
opt_size = struct.unpack_from("<H", DATA, nt + 0x14)[0]
size_of_image = struct.unpack_from("<I", DATA, nt + 0x18 + 0x38)[0]
sec_off = nt + 0x18 + opt_size
sections = []
for i in range(n_sections):
    s = sec_off + i * 0x28
    name = DATA[s:s + 8].rstrip(b"\x00").decode("latin-1", errors="replace")
    vsize = struct.unpack_from("<I", DATA, s + 8)[0]
    vaddr = struct.unpack_from("<I", DATA, s + 12)[0]
    rsize = struct.unpack_from("<I", DATA, s + 16)[0]
    raddr = struct.unpack_from("<I", DATA, s + 20)[0]
    sections.append((name, vaddr, vsize, raddr, rsize))


def rva_to_off(rva):
    for _, va, vs, ra, rs in sections:
        if va <= rva < va + vs:
            d = rva - va
            if d >= rs:
                return None
            return ra + d
    return None


# ── Unicorn setup ───────────────────────────────────────────────────────────
mu = Uc(UC_ARCH_X86, UC_MODE_64)

img_align = (size_of_image + 0xfff) & ~0xfff
mu.mem_map(IMAGE_BASE, img_align, UC_PROT_ALL)
mu.mem_write(IMAGE_BASE, DATA[:0x1000])  # headers
for name, vaddr, vsize, raddr, rsize in sections:
    if rsize == 0:
        continue
    chunk = DATA[raddr:raddr + min(rsize, vsize)]
    mu.mem_write(IMAGE_BASE + vaddr, chunk)

# Apply base relocations
data_dir_off = nt + 0x18 + 0x70 + 5 * 8
reloc_rva = struct.unpack_from("<I", DATA, data_dir_off)[0]
reloc_size = struct.unpack_from("<I", DATA, data_dir_off + 4)[0]
linked_base = struct.unpack_from("<Q", DATA, nt + 0x18 + 0x18)[0]
delta = IMAGE_BASE - linked_base
relocs = 0
if delta != 0 and reloc_size:
    cur = rva_to_off(reloc_rva)
    end = cur + reloc_size
    while cur < end:
        page_rva, blk_size = struct.unpack_from("<II", DATA, cur)
        if blk_size == 0:
            break
        n_entries = (blk_size - 8) // 2
        for i in range(n_entries):
            ent = struct.unpack_from("<H", DATA, cur + 8 + i * 2)[0]
            typ = ent >> 12
            off = ent & 0xfff
            if typ == 10:
                target = IMAGE_BASE + page_rva + off
                cur_val = struct.unpack("<Q", mu.mem_read(target, 8))[0]
                mu.mem_write(target, struct.pack("<Q", cur_val + delta))
                relocs += 1
        cur += blk_size
print(f"[+] image mapped + {relocs} relocs applied (delta=0x{delta:x})")

# Scratch heap
mu.mem_map(SCRATCH_BASE, SCRATCH_SIZE, UC_PROT_ALL)
heap_ptr = [SCRATCH_BASE + 0x1000]


def bump_alloc(size):
    p = heap_ptr[0]
    heap_ptr[0] = (p + size + 0xf) & ~0xf
    return p


# Single RET thunk for every IAT entry
mu.mem_map(THUNK_BASE, 0x1000, UC_PROT_ALL)
mu.mem_write(THUNK_BASE, b"\xc3" * 0x1000)

# Walk import directory + patch IAT
imp_dir_off = nt + 0x18 + 0x70 + 1 * 8
imp_rva = struct.unpack_from("<I", DATA, imp_dir_off)[0]
imp_size = struct.unpack_from("<I", DATA, imp_dir_off + 4)[0]
patched = 0
if imp_rva:
    imp_off = rva_to_off(imp_rva)
    iat_names = []
    while True:
        desc = DATA[imp_off:imp_off + 0x14]
        if desc == b"\x00" * 0x14:
            break
        ofirst = struct.unpack_from("<I", desc, 0)[0]
        first = struct.unpack_from("<I", desc, 0x10)[0]
        name_rva = struct.unpack_from("<I", desc, 0xc)[0]
        no = rva_to_off(name_rva)
        dll = DATA[no:DATA.index(b"\0", no)].decode("latin-1")
        iat = first if first else ofirst
        ilt = ofirst if ofirst else first
        ilt_off = rva_to_off(ilt)
        j = 0
        while True:
            slot = IMAGE_BASE + iat + j * 8
            v = struct.unpack("<Q", mu.mem_read(slot, 8))[0]
            if v == 0:
                break
            mu.mem_write(slot, struct.pack("<Q", THUNK_BASE))
            j += 1
            patched += 1
        imp_off += 0x14
        iat_names.append((dll, j))
    print(f"[+] {patched} IAT entries stubbed across {len(iat_names)} DLL(s):")
    for dll, n in iat_names:
        print(f"    {dll}: {n}")

# TEB / PEB
mu.mem_map(TEB_BASE, 0x2000, UC_PROT_ALL)
mu.mem_write(TEB_BASE + 0x30, struct.pack("<Q", TEB_BASE))
mu.mem_write(TEB_BASE + 0x60, struct.pack("<Q", PEB_BASE))
mu.mem_write(PEB_BASE + 0x10, struct.pack("<Q", IMAGE_BASE))
mu.reg_write(UC_X86_REG_GS_BASE, TEB_BASE)

# Stack
STACK_TOP = SCRATCH_BASE + SCRATCH_SIZE - 0x10000
mu.reg_write(UC_X86_REG_RSP, STACK_TOP)
mu.reg_write(UC_X86_REG_RBP, STACK_TOP)
mu.mem_write(STACK_TOP, struct.pack("<Q", SENTINEL))

# Lazy map for unmapped accesses
unmapped_log = []


def on_mem_unmapped(uc, access, addr, size, value, _):
    rip = uc.reg_read(UC_X86_REG_RIP)
    # Reject only INSTRUCTION FETCH at low addr — runaway RIP indicator.
    # access codes: 16/17/18/19/20/21 = R/W/F/R_UNMAPPED/W_UNMAPPED/F_UNMAPPED
    if addr < 0x1000 and access in (18, 21):
        rsp = uc.reg_read(UC_X86_REG_RSP)
        try:
            r0 = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        except Exception:
            r0 = -1
        print(f"  [oob-fetch-rejected] rip=0x{rip:x} addr=0x{addr:x} → ABORT")
        print(f"    [rsp]=0x{r0:x}  last_image_rip=0x{last_image_rip[0]:x}")
        for r in reversed(recent_rips[-20:]):
            print(f"      0x{r:x}")
        uc.emu_stop()
        return False
    page = addr & ~0xfff
    try:
        uc.mem_map(page, 0x1000, UC_PROT_ALL)
    except Exception:
        pass
    unmapped_log.append((rip, addr))
    if len(unmapped_log) <= 20:
        print(f"  [lazy-map] rip=0x{rip:x} addr=0x{addr:x} sz={size}")
    return True


mu.hook_add(UC_HOOK_MEM_UNMAPPED, on_mem_unmapped)


def on_intr(uc, intno, _):
    rip = uc.reg_read(UC_X86_REG_RIP)
    print(f"  [intr] rip=0x{rip:x} intno={intno}")


mu.hook_add(UC_HOOK_INTR, on_intr)

# RDTSC/RDPMC/RDTSCP/CPUID emulation via UC_HOOK_CODE
tsc = [0]
inst_count = [0]
last_log = [0]


resolver_hits = {va: 0 for va in RESOLVER_HOOKS}


def short_return(uc, rax_val):
    rsp = uc.reg_read(UC_X86_REG_RSP)
    ret_va = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
    uc.reg_write(UC_X86_REG_RSP, rsp + 8)
    uc.reg_write(UC_X86_REG_RAX, rax_val)
    uc.reg_write(UC_X86_REG_RIP, ret_va)


IMAGE_END = IMAGE_BASE + img_align
last_image_rip = [0]
recent_rips = []  # ring buffer of last 16 in-image RIPs

# Checkpoint counters — track which key code blocks are reached
CHECKPOINTS = {
    0x180019b59: "hashlib_import",
    0x180019b66: "PyImport_ImportModule",
    0x180019b82: "GetAttrString_sha256",
    0x180019bdf: "type_check_passed",
    0x180019c37: "CALL_setup_func",
    0x1800188c0: "ENTER_setup",
    0x18000c0c0: "antidbg_check_1",
    0x18000c900: "antidbg_check_2",
    0x18000d180: "init_helper_180",
    0x18000bfa0: "init_helper_bfa0",
    0x18000c033: "INT3_site",
    0x18000a325: "wrapper_load_cache",
    0x18000a32c: "wrapper_JNZ_cached",
    0x18000a330: "wrapper_CALL_decoder",
    0x180009ba0: "decoder_inner_entry",
    0x180009bd6: "decoder_main_path",
    0x180009970: "decrypt_init",
    0x180019d40: "blob_decryptor",
    0x180009ac7: "gate_store_writer1",
}
checkpoint_hits = {va: 0 for va in CHECKPOINTS}

# Const-pool wrapper: 0x18000a300(idx, _) — caches entries; calls inner
# decryptor 0x180009ba0 on miss. ECX = idx, RAX_return = PyObject*.
# Tracks (idx, ret_addr) on entry, captures RAX when RIP returns to ret_addr.
CONST_POOL_WRAPPER_VA = 0x18000a300
DECODER_RANGE = (0x180009ba0, 0x18000a300)  # decoder function bounds
const_pool_calls = []   # finalized list of (idx, return_ptr)
_pending_pool = []      # in-flight: list of (idx, ret_addr, entry_insn)
# Per-call decoded byte runs: dict idx → list of (addr, byte) tuples
decoded_runs = []       # list of (idx_at_time_of_write, addr, byte)
# Per-call function-page trace: while pending pool non-empty, log unique RIP/0x100 buckets
pool_call_pages = {}    # idx → set of (rip & ~0xff)
pool_call_writes = {}   # idx → list of (rip, addr, size, value) for arbitrary writes


def on_code(uc, addr, size, _):
    inst_count[0] += 1
    if addr == SENTINEL:
        uc.emu_stop()
        return
    # Detect RIP escape: outside image and outside thunk → abort
    if not (IMAGE_BASE <= addr < IMAGE_END or THUNK_BASE <= addr < THUNK_BASE + 0x1000):
        print(f"  [oob-rip] rip=0x{addr:x} insns={inst_count[0]} → ABORT")
        print(f"  last_image_rip=0x{last_image_rip[0]:x}")
        print("  recent in-image RIPs (newest first):")
        for r in reversed(recent_rips):
            print(f"    0x{r:x}")
        uc.emu_stop()
        return
    if IMAGE_BASE <= addr < IMAGE_END:
        last_image_rip[0] = addr
        recent_rips.append(addr)
        if len(recent_rips) > 32:
            del recent_rips[:16]
        # While inside a pool-call, log function pages we traverse
        if _pending_pool:
            cur_idx = _pending_pool[-1][0]
            pool_call_pages.setdefault(cur_idx, set()).add(addr & ~0xff)
        if addr in CHECKPOINTS:
            checkpoint_hits[addr] += 1
            if checkpoint_hits[addr] <= 3:
                rcx = uc.reg_read(UC_X86_REG_RCX)
                rdx = uc.reg_read(UC_X86_REG_RDX)
                rax = uc.reg_read(UC_X86_REG_RAX)
                print(f"  [chk:{CHECKPOINTS[addr]:24}] insn={inst_count[0]} rcx=0x{rcx:x} rdx=0x{rdx:x} rax=0x{rax:x}")
        # Replace inflate call with Python zlib.decompress.
        # At 0x180009ab3 (CALL 0x180019d40):
        #   RCX = dst (second alloc), RDX = &size, R8 = src (pass1 buffer), R9 = src_size (0x3b0)
        if addr == 0x180009ab3:
            try:
                rcx = uc.reg_read(UC_X86_REG_RCX)
                rdx = uc.reg_read(UC_X86_REG_RDX)
                r8 = uc.reg_read(UC_X86_REG_R8)
                r9 = uc.reg_read(UC_X86_REG_R9) & 0xffffffff
                src_bytes = bytes(uc.mem_read(r8, r9))
                import zlib
                try:
                    plaintext = zlib.decompress(src_bytes)
                except zlib.error:
                    # try raw deflate
                    plaintext = zlib.decompress(src_bytes, -zlib.MAX_WBITS)
                uc.mem_write(rcx, plaintext)
                # Update size out-param at [rdx]
                uc.mem_write(rdx, struct.pack("<I", len(plaintext)))
                print(f"  [zlib-replace] inflated {len(src_bytes)}B → {len(plaintext)}B at 0x{rcx:x}")
                # Skip the call: set RIP to next insn (0x180009ab8), EAX=0
                uc.reg_write(UC_X86_REG_RIP, 0x180009ab8)
                uc.reg_write(UC_X86_REG_RAX, 0)
            except Exception as e:
                print(f"  [zlib-replace] FAILED: {e}")
            return
        # Force blob_decryptor success path: clear EAX after CALL returns
        if addr == 0x180009ab8:
            uc.reg_write(UC_X86_REG_RAX, 0)
            return
        # Const-pool wrapper entry: record (idx, ret_addr) AND zero cache[idx]
        # so wrapper falls into decoder path instead of returning Py_None cache.
        if addr == CONST_POOL_WRAPPER_VA:
            idx = uc.reg_read(UC_X86_REG_RCX) & 0xff
            rsp = uc.reg_read(UC_X86_REG_RSP)
            try:
                ret_addr = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            except Exception:
                ret_addr = 0
            _pending_pool.append((idx, ret_addr, inst_count[0]))
            # Zero cache[idx*8] to force decoder invocation
            try:
                cache_base = struct.unpack("<Q", uc.mem_read(IMAGE_BASE + 0x59b70, 8))[0]
                if cache_base:
                    cur = struct.unpack("<Q", uc.mem_read(cache_base + idx * 8, 8))[0]
                    uc.mem_write(cache_base + idx * 8, b"\x00" * 8)
                    if len(_pending_pool) <= 5:
                        s1 = struct.unpack("<I", uc.mem_read(IMAGE_BASE + 0x58f04, 4))[0]
                        s2 = struct.unpack("<I", uc.mem_read(IMAGE_BASE + 0x58f38, 4))[0]
                        print(f"  [wrapper-entry] idx={idx} cache_base=0x{cache_base:x} cur=0x{cur:x} seed1=0x{s1:08x} seed2=0x{s2:08x}")
                else:
                    if len(_pending_pool) <= 5:
                        print(f"  [wrapper-entry] idx={idx} cache_base=0 (uninit)")
            except Exception as e:
                print(f"  [wrapper-entry] idx={idx} ERR: {e}")
        # Pool-call return: any RIP that matches a pending ret_addr → capture RAX
        if _pending_pool:
            for entry in list(_pending_pool):
                idx, ret_addr, _ = entry
                if addr == ret_addr:
                    rax = uc.reg_read(UC_X86_REG_RAX)
                    const_pool_calls.append((idx, rax))
                    _pending_pool.remove(entry)
                    break
    if inst_count[0] >= INSTR_CAP:
        print(f"  [cap] instructions exceeded at rip=0x{addr:x}")
        uc.emu_stop()
        return
    # PARSE_TUPLE thunk: inject our test input into caller's output ptrs.
    # Signature: int _PyArg_ParseTuple_SizeT(args, fmt, &out_buf, &out_len)
    if addr in (PARSE_TUPLE_THUNK, PARSE_TUPLE_KW_THUNK):
        # MS x64: rcx=args, rdx=fmt, r8=out_buf_ptr, r9=out_len_ptr
        out_buf_va = uc.reg_read(UC_X86_REG_R8)
        out_len_va = uc.reg_read(UC_X86_REG_R9)
        try:
            uc.mem_write(out_buf_va, struct.pack("<Q", INPUT_BUF_VA))
            uc.mem_write(out_len_va, struct.pack("<Q", len(TEST_INPUT)))
            print(f"  [parse-tuple] injected buf=0x{INPUT_BUF_VA:x} len={len(TEST_INPUT)} into out_buf@0x{out_buf_va:x} out_len@0x{out_len_va:x}")
        except Exception as e:
            print(f"  [parse-tuple] inject failed: {e}")
        uc.reg_write(UC_X86_REG_RAX, 1)
        # RET (thunk is just \xc3)
        return
    # IAT thunk: every stubbed API call lands here (any addr in thunk page).
    # Heuristic return-value:
    #   - looks like VirtualAlloc/HeapAlloc (RCX=0 ptr, RDX=size>0 small)  → bump_alloc
    #   - else → return fresh PyObject stub
    # Explicit-RET: pop saved RIP from stack to avoid Unicorn re-decoding thunk
    # bytes, which can trip INSN_INVALID under some translation-cache paths.
    if THUNK_BASE <= addr < THUNK_BASE + 0x1000:
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8 = uc.reg_read(UC_X86_REG_R8)
        # Per-API capture: log args + sniff bytes pointed-to
        if addr in thunk_to_api:
            api = thunk_to_api[addr]
            r9 = uc.reg_read(UC_X86_REG_R9)
            cur_idx = _pending_pool[-1][0] if _pending_pool else -1
            preview = b""
            # PyUnicode/Bytes_FromStringAndSize: RCX=ptr, RDX=size
            if "FromStringAndSize" in api or "DecodeUTF8" in api or "DecodeASCII" in api:
                if rcx and 0 < rdx < 0x1000:
                    try:
                        preview = bytes(uc.mem_read(rcx, min(rdx, 256)))
                    except Exception:
                        pass
            # PyUnicode_FromString / PyBytes_FromString: RCX=cstr
            elif api in ("PyUnicode_FromString", "PyBytes_FromString"):
                if rcx:
                    try:
                        raw = bytes(uc.mem_read(rcx, 256))
                        z = raw.find(b"\x00")
                        preview = raw[:z] if z >= 0 else raw
                    except Exception:
                        pass
            # PyLong_From* / PyFloat_FromDouble: scalar in RCX
            elif "FromLong" in api or "FromUnsigned" in api or api == "PyFloat_FromDouble":
                preview = struct.pack("<Q", rcx)
            # SetAttrString / SetItemString / GetAttrString: name in RDX
            elif "AttrString" in api or "ItemString" in api:
                if rdx:
                    try:
                        raw = bytes(uc.mem_read(rdx, 256))
                        z = raw.find(b"\x00")
                        preview = raw[:z] if z >= 0 else raw
                    except Exception:
                        pass
                # For SetItemString/SetAttrString — value is in R8.
                # Probe value object for printable bytes (PyUnicode internals at +0x30)
                if "Set" in api and r8:
                    try:
                        vblob = bytes(uc.mem_read(r8, 0x100))
                        # If it looks like PyUnicode (compact), try +0x30 (data offset)
                        vm = re.search(rb'[\x20-\x7e]{8,}', vblob)
                        if vm:
                            preview = preview + b" =VAL=> " + vm.group(0)[:80]
                    except Exception:
                        pass
            api_calls.append((cur_idx, api, rcx, rdx, r8, r9, preview))
            ptr = bump_alloc(0x80)
            try:
                mu.mem_write(ptr, struct.pack("<Q", 0x7fffffff) + struct.pack("<Q", FAKE_TYPE_VA) + b"\x00" * 0x70)
            except Exception:
                pass
            short_return(uc, ptr)
            return
        if rcx == 0 and 0 < rdx < 0x100000 and r8 == 0x3000:
            ptr = bump_alloc(rdx)
        elif 0 < r8 < 0x100000:
            ptr = bump_alloc(r8)
        else:
            ptr = bump_alloc(0x80)
            try:
                uc.mem_write(ptr, struct.pack("<Q", 2) + struct.pack("<Q", FAKE_TYPE_VA) + b"\x00" * 0x70)
            except Exception:
                pass
        short_return(uc, ptr)
        return
    # Anti-debug short-circuit: force-return predetermined value
    if addr in ANTIDBG_HOOKS:
        rv = ANTIDBG_HOOKS[addr]
        print(f"  [antidbg-stub:0x{addr:x}] forced rax=0x{rv:x}")
        short_return(uc, rv)
        return
    # Resolver short-circuit: any call into resolver entry → return THUNK_BASE
    if addr in RESOLVER_HOOKS:
        resolver_hits[addr] += 1
        if resolver_hits[addr] <= 5:
            ecx = uc.reg_read(UC_X86_REG_RCX) & 0xffffffff
            edx = uc.reg_read(UC_X86_REG_RDX) & 0xffffffff
            print(f"  [resolver:{RESOLVER_HOOKS[addr]}] hit#{resolver_hits[addr]} ecx=0x{ecx:x} edx=0x{edx:x}")
        short_return(uc, THUNK_BASE)
        return
    # JMP-RAX gadget: if target reg is 0 / out-of-image, redirect to THUNK_BASE
    if addr in JMP_RAX_GADGETS:
        ins = bytes(uc.mem_read(addr, 2))
        if ins == b"\xff\xe0":  # JMP RAX
            tgt = uc.reg_read(UC_X86_REG_RAX)
        elif ins == b"\xff\xe2":  # JMP RDX
            tgt = uc.reg_read(UC_X86_REG_RDX)
        elif ins == b"\xff\xe1":  # JMP RCX
            tgt = uc.reg_read(UC_X86_REG_RCX)
        else:
            tgt = -1
        if tgt == 0 or not (IMAGE_BASE <= tgt < IMAGE_END or THUNK_BASE <= tgt < THUNK_BASE + 0x1000):
            uc.reg_write(UC_X86_REG_RIP, THUNK_BASE)
            return
        return
    if size >= 2:
        ins2 = bytes(uc.mem_read(addr, 2))
        if ins2 in (b"\x0f\x33", b"\x0f\x31"):  # RDPMC / RDTSC
            tsc[0] += 0x1000
            uc.reg_write(UC_X86_REG_RAX, tsc[0] & 0xffffffff)
            uc.reg_write(UC_X86_REG_RDX, tsc[0] >> 32)
            uc.reg_write(UC_X86_REG_RIP, addr + 2)
            return
        if ins2 == b"\x0f\xa2":  # CPUID
            uc.reg_write(UC_X86_REG_RAX, 0)
            uc.reg_write(UC_X86_REG_RBX, 0)
            uc.reg_write(UC_X86_REG_RCX, 0)
            uc.reg_write(UC_X86_REG_RDX, 0)
            uc.reg_write(UC_X86_REG_RIP, addr + 2)
            return
        if size >= 3:
            ins3 = bytes(uc.mem_read(addr, 3))
            if ins3 == b"\x0f\x01\xf9":  # RDTSCP
                tsc[0] += 0x1000
                uc.reg_write(UC_X86_REG_RAX, tsc[0] & 0xffffffff)
                uc.reg_write(UC_X86_REG_RDX, tsc[0] >> 32)
                uc.reg_write(UC_X86_REG_RIP, addr + 3)
                return

    if inst_count[0] - last_log[0] > 500_000:
        last_log[0] = inst_count[0]
        print(f"  [tick {inst_count[0]/1e6:.1f}M] rip=0x{addr:x} rsp=0x{uc.reg_read(UC_X86_REG_RSP):x}")


mu.hook_add(UC_HOOK_CODE, on_code)


# Decoder per-byte write capture — installed before PyInit so we capture
# string-decoder bytes during the const-pool walk inside PyInit.
_gate_writes = []


def _on_decoder_write(uc, access, addr, size, value, _):
    rip = uc.reg_read(UC_X86_REG_RIP)
    if size == 1 and DECODER_RANGE[0] <= rip < DECODER_RANGE[1]:
        idx = _pending_pool[-1][0] if _pending_pool else -1
        decoded_runs.append((idx, addr, value & 0xff))
    # Capture EVERY write while pool-call active, tagged with current idx
    if _pending_pool:
        cur_idx = _pending_pool[-1][0]
        pool_call_writes.setdefault(cur_idx, []).append((rip, addr, size, value))
    if addr == IMAGE_BASE + 0x590a0:
        _gate_writes.append((rip, size, value, inst_count[0]))
        if len(_gate_writes) <= 30:
            print(f"  [gate-write] insn={inst_count[0]} rip=0x{rip:x} sz={size} val=0x{value:x}")


mu.hook_add(UC_HOOK_MEM_WRITE, _on_decoder_write)

# Find _PyArg_ParseTuple_SizeT IAT slot via import directory walk done already.
# Re-walk to get name → IAT slot map.
import_name_to_iat = {}
if imp_rva:
    imp_off2 = rva_to_off(imp_rva)
    while True:
        desc = DATA[imp_off2:imp_off2 + 0x14]
        if desc == b"\x00" * 0x14:
            break
        ofirst = struct.unpack_from("<I", desc, 0)[0]
        first = struct.unpack_from("<I", desc, 0x10)[0]
        iat = first if first else ofirst
        ilt = ofirst if ofirst else first
        ilt_off = rva_to_off(ilt)
        j = 0
        while True:
            thunk = struct.unpack_from("<Q", DATA, ilt_off + j * 8)[0]
            if not thunk:
                break
            if not (thunk & 0x8000000000000000):
                tno = rva_to_off(thunk)
                tn_end = DATA.index(b"\x00", tno + 2)
                tn = DATA[tno + 2:tn_end].decode("latin-1", "replace")
                import_name_to_iat[tn] = IMAGE_BASE + iat + j * 8
            j += 1
        imp_off2 += 0x14

PARSE_TUPLE_IAT = import_name_to_iat.get("_PyArg_ParseTuple_SizeT")
PARSE_TUPLE_KW_IAT = import_name_to_iat.get("_PyArg_ParseTupleAndKeywords_SizeT")

# Per-API capture: dedicated thunk per Py constructor so we can sniff args.
# Each thunk addr is unique → on_code matches it → reads (RCX,RDX,R8,R9) +
# tags with current pending pool idx.
CAPTURE_APIS = [
    "PyUnicode_FromStringAndSize", "PyUnicode_FromString",
    "PyUnicode_DecodeUTF8", "PyUnicode_DecodeASCII",
    "PyUnicode_FromKindAndData", "PyUnicode_New",
    "PyBytes_FromStringAndSize", "PyBytes_FromString",
    "PyByteArray_FromStringAndSize",
    "PyLong_FromLong", "PyLong_FromLongLong", "PyLong_FromUnsignedLong",
    "PyLong_FromUnsignedLongLong", "PyLong_FromString",
    "PyFloat_FromDouble",
    "PyTuple_New", "PyTuple_Pack",
    "PyDict_SetItemString", "PyObject_SetAttrString",
    "PyObject_GetAttrString", "PyObject_CallFunction",
    "PyObject_CallMethod",
]
api_thunks = {}     # api_name → unique thunk addr
thunk_to_api = {}   # thunk addr → api_name
api_calls = []      # list of (idx, api, rcx, rdx, r8, r9, bytes_preview)
_thunk_cursor = THUNK_BASE + 0x200
for api in CAPTURE_APIS:
    iat = import_name_to_iat.get(api)
    if iat:
        thunk = _thunk_cursor
        _thunk_cursor += 8
        mu.mem_write(thunk, b"\xc3")
        mu.mem_write(iat, struct.pack("<Q", thunk))
        api_thunks[api] = thunk
        thunk_to_api[thunk] = api
print(f"[+] patched {len(api_thunks)}/{len(CAPTURE_APIS)} capture-API IAT slots")
print(f"[+] _PyArg_ParseTuple_SizeT IAT slot: 0x{PARSE_TUPLE_IAT or 0:x}")
print(f"[+] _PyArg_ParseTupleAndKeywords_SizeT IAT slot: 0x{PARSE_TUPLE_KW_IAT or 0:x}")

# These IAT slots currently point at THUNK_BASE (single RET). We replace them
# with dedicated thunks that signal "PARSE_TUPLE handler" via distinct addresses.
PARSE_TUPLE_THUNK = THUNK_BASE + 0x100
PARSE_TUPLE_KW_THUNK = THUNK_BASE + 0x108
mu.mem_write(PARSE_TUPLE_THUNK, b"\xc3")  # RET
mu.mem_write(PARSE_TUPLE_KW_THUNK, b"\xc3")
if PARSE_TUPLE_IAT:
    mu.mem_write(PARSE_TUPLE_IAT, struct.pack("<Q", PARSE_TUPLE_THUNK))
if PARSE_TUPLE_KW_IAT:
    mu.mem_write(PARSE_TUPLE_KW_IAT, struct.pack("<Q", PARSE_TUPLE_KW_THUNK))

# Stage input bytes into emulator memory
INPUT_BUF_VA = bump_alloc(len(TEST_INPUT) + 16)
mu.mem_write(INPUT_BUF_VA, TEST_INPUT)
print(f"[+] test input @ 0x{INPUT_BUF_VA:x} = {TEST_INPUT!r}")

# Fake PyTypeObject with tp_name = "wrapper_descriptor" (rva 0x4bac0)
# PyTypeObject layout: ob_refcnt(0), ob_type(8), ob_size(0x10), tp_name(0x18), ...
WRAPPER_DESCRIPTOR_NAME_VA = IMAGE_BASE + 0x4bac0
FAKE_TYPE_VA = bump_alloc(0x400)
type_blob = (
    struct.pack("<Q", 2) +                     # ob_refcnt
    struct.pack("<Q", 0) +                     # ob_type (will be self-ref later)
    struct.pack("<Q", 0) +                     # ob_size
    struct.pack("<Q", WRAPPER_DESCRIPTOR_NAME_VA) +  # tp_name
    b"\x00" * (0x400 - 0x20)
)
mu.mem_write(FAKE_TYPE_VA, type_blob)
mu.mem_write(FAKE_TYPE_VA + 8, struct.pack("<Q", FAKE_TYPE_VA))  # ob_type = self
print(f"[+] fake PyTypeObject @ 0x{FAKE_TYPE_VA:x} tp_name='wrapper_descriptor'")

# Note: decoder gate at [0x1800590a0] now LEFT ZERO so real decrypt_init
# (0x180009970) runs and fills it with REAL decrypted ciphertext.
# Real blob decryptor: CALL 0x180019d40(key=rcx, out=rdx, src=r8, size=0x3b0)
DECRYPT_GATE_VA = IMAGE_BASE + 0x590a0
fake_ciphertext = 0  # unused now

# Patch type-object IAT slots to FAKE_TYPE_VA so type-equality checks pass.
for tname in ("PyCFunction_Type", "PyCMethod_Type", "PyType_Type",
              "PyUnicode_Type", "PyBaseObject_Type"):
    iat = import_name_to_iat.get(tname)
    if iat:
        mu.mem_write(iat, struct.pack("<Q", FAKE_TYPE_VA))
        print(f"[+] patched IAT[{tname}] @ 0x{iat:x} → FAKE_TYPE_VA")

# Patch Py-singleton IAT slots (Py_None / Py_True / Py_False structs) to
# unique per-singleton PyObject stubs. Without this, wrapper-cache fills
# with THUNK_BASE for every idx → decoder never invoked.
for sname in ("_Py_NoneStruct", "_Py_TrueStruct", "_Py_FalseStruct",
              "_Py_NotImplementedStruct", "_Py_EllipsisObject"):
    iat = import_name_to_iat.get(sname)
    if iat:
        ptr = bump_alloc(0x40)
        mu.mem_write(ptr, struct.pack("<Q", 0x7fffffff) + struct.pack("<Q", FAKE_TYPE_VA) + b"\x00" * 0x30)
        mu.mem_write(iat, struct.pack("<Q", ptr))
        print(f"[+] patched IAT[{sname}] @ 0x{iat:x} → 0x{ptr:x}")

# x64 MS ABI: RCX, RDX, R8, R9 — for PyInit (no args, but provide shadow space)
print(f"[+] starting PyInit_crackme_v6_pyvmp @ 0x{PYINIT_VA:x}")
try:
    mu.emu_start(PYINIT_VA, SENTINEL, timeout=0, count=0)
    print(f"[+] emu stopped cleanly after {inst_count[0]} insns rip=0x{mu.reg_read(UC_X86_REG_RIP):x}")
except Exception as e:
    print(f"[!] emu exception: {e}")
    print(f"    rip=0x{mu.reg_read(UC_X86_REG_RIP):x} insns={inst_count[0]} unmapped={len(unmapped_log)}")

# Snapshot image + scratch
print("[+] dumping post-init snapshots")
img_post = bytes(mu.mem_read(IMAGE_BASE, img_align))
(ART / "image_post_init.bin").write_bytes(img_post)
scratch_post = bytes(mu.mem_read(SCRATCH_BASE, min(SCRATCH_SIZE, 0x100000)))
(ART / "scratch_post_init.bin").write_bytes(scratch_post)
print(f"    image_post_init.bin   {len(img_post)} bytes")
print(f"    scratch_post_init.bin {len(scratch_post)} bytes (first 1MB)")

# Reassemble decoded runs by (idx, contiguous addr) and grep for SHA-256 hex
print(f"\n[+] decoder per-byte writes captured: {len(decoded_runs)}")
# Group consecutive writes by idx + sorted addr
from collections import defaultdict
by_idx = defaultdict(list)
for idx, addr, byte in decoded_runs:
    by_idx[idx].append((addr, byte))
sha_re = re.compile(rb'[0-9a-f]{32,}')
print(f"[+] decoded runs by idx (printable >=4):")
for idx in sorted(by_idx):
    writes = sorted(by_idx[idx])
    # Group contiguous
    runs = []
    cur = []
    last_addr = None
    for addr, byte in writes:
        if last_addr is None or addr == last_addr + 1:
            cur.append(byte)
        else:
            if cur:
                runs.append((last_addr - len(cur) + 1, bytes(cur)))
            cur = [byte]
        last_addr = addr
    if cur:
        runs.append((last_addr - len(cur) + 1, bytes(cur)))
    for start, run in runs:
        # Print printable runs of 4+ chars
        for m in re.finditer(b'[\x20-\x7e]{4,}', run):
            s = m.group(0)
            tag = ""
            if sha_re.search(s):
                tag = " ★ HEX HASH ★"
            print(f"  idx={idx:>3} addr=0x{start+m.start():x} len={len(s):>3}  {s.decode('latin1','replace')[:160]!r}{tag}")
        # Also print raw if not printable but length reasonable
        if not any(0x20 <= b <= 0x7e for b in run) and 8 <= len(run) <= 64:
            print(f"  idx={idx:>3} addr=0x{start:x} len={len(run):>3}  raw={run.hex()}")

# Per-pool-call function-page traversal
print(f"\n[+] pool-call page trace ({len(pool_call_pages)} idx)")
for idx in sorted(pool_call_pages):
    pages = sorted(pool_call_pages[idx])
    # Group consecutive pages into ranges
    ranges = []
    if pages:
        s = pages[0]; e = pages[0]
        for p in pages[1:]:
            if p == e + 0x100:
                e = p
            else:
                ranges.append((s, e))
                s = p; e = p
        ranges.append((s, e))
    rngs_str = " ".join(f"{r[0]:x}-{r[1]+0xff:x}" for r in ranges[:20])
    print(f"  idx={idx:>3}: {len(pages)} pages | {rngs_str}")

# pool_writes.json saved after Phase 3 instead
# Per-pool-call scratch writes (decoded bytes leak here)
print(f"\n[+] pool-call scratch writes ({len(pool_call_writes)} idx)")
for idx in sorted(pool_call_writes):
    ws = pool_call_writes[idx]
    if not ws:
        continue
    # Group by base addr (writes contiguous to same buffer)
    by_base = {}
    for rip, addr, size, val in ws:
        base = addr & ~0xff
        by_base.setdefault(base, []).append((addr, size, val))
    for base in sorted(by_base):
        items = by_base[base]
        # Reconstruct bytes
        buf = bytearray(0x100)
        mask = bytearray(0x100)
        for addr, size, val in items:
            for k in range(size):
                off = (addr + k) - base
                if 0 <= off < 0x100:
                    buf[off] = (val >> (8*k)) & 0xff
                    mask[off] = 1
        # Print printable runs
        for m in re.finditer(rb'[\x20-\x7e]{4,}', bytes(buf)):
            s = m.group(0)
            tag = ' ★ HEX HASH ★' if re.search(rb'[0-9a-fA-F]{32,}', s) else ''
            print(f"  idx={idx:>3} base=0x{base:x} +0x{m.start():x}: {s.decode('latin1','replace')[:160]!r}{tag}")

# Dump const-pool decryption results
print(f"\n[+] const-pool decryptor calls: {len(const_pool_calls)}")
sha_re = re.compile(rb'[0-9a-f]{64}')
for idx, ptr in const_pool_calls[:80]:
    if ptr == 0 or ptr < SCRATCH_BASE or ptr >= SCRATCH_BASE + SCRATCH_SIZE:
        print(f"  idx={idx:>3}  ptr=0x{ptr:x}  (oob)")
        continue
    # PyObject layout: refcount(8), ob_type(8), then PyUnicodeObject internals.
    # Try simple ASCII probe: scan +0x30..+0x100 region for printable bytes.
    try:
        blob = bytes(mu.mem_read(ptr, 0x100))
    except Exception:
        print(f"  idx={idx:>3}  ptr=0x{ptr:x}  (unreadable)")
        continue
    # Find printable ASCII run
    m = re.search(rb'[\x20-\x7e]{6,}', blob)
    ascii_preview = m.group(0)[:120].decode('latin1', 'replace') if m else ''
    sha = sha_re.search(blob)
    flag = " ★ SHA256 HEX ★" if sha else ""
    print(f"  idx={idx:>3}  ptr=0x{ptr:x}  preview={ascii_preview!r}{flag}")
    if sha:
        print(f"      → SHA-256 TARGET = {sha.group(0).decode()}")

# ───── Phase 2: call _verify_serial(test_input) ─────
print(f"\n[+] Phase 2: calling _verify_serial @ 0x{VERIFY_SERIAL_VA:x}")

# Watch writes into target zones (mask, h, scratch hot regions)
target_writes = []
WATCH_RANGES = [
    (IMAGE_BASE + 0x4c620, IMAGE_BASE + 0x4c660, "mask[]"),
    (IMAGE_BASE + 0x4ecf0, IMAGE_BASE + 0x4ed20, "h[]"),
    (IMAGE_BASE + 0x58f00, IMAGE_BASE + 0x58f30, "rt_seed"),
]


def on_write(uc, access, addr, size, value, _):
    rip = uc.reg_read(UC_X86_REG_RIP)
    for lo, hi, name in WATCH_RANGES:
        if lo <= addr < hi:
            target_writes.append((rip, addr, size, value, name))
            if len(target_writes) <= 50:
                print(f"  [write {name}] rip=0x{rip:x} addr=0x{addr:x} sz={size} val=0x{value:x}")
            break
    # Capture per-byte decoder writes
    if size == 1 and DECODER_RANGE[0] <= rip < DECODER_RANGE[1]:
        idx = _pending_pool[-1][0] if _pending_pool else -1
        decoded_runs.append((idx, addr, value & 0xff))


mu.hook_add(UC_HOOK_MEM_WRITE, on_write)

# Allocate fake self + args PyObjects, push sentinel, call
self_va = bump_alloc(0x80)
mu.mem_write(self_va, struct.pack("<Q", 2) + b"\x00" * 0x78)
args_va = bump_alloc(0x80)
mu.mem_write(args_va, struct.pack("<Q", 2) + b"\x00" * 0x78)

# Reset stack
mu.reg_write(UC_X86_REG_RSP, STACK_TOP)
mu.reg_write(UC_X86_REG_RBP, STACK_TOP)
mu.mem_write(STACK_TOP, struct.pack("<Q", SENTINEL2))

# MS x64 args: RCX=self, RDX=args, R8=0
mu.reg_write(UC_X86_REG_RCX, self_va)
mu.reg_write(UC_X86_REG_RDX, args_va)
mu.reg_write(UC_X86_REG_R8, 0)

# Update sentinel value the on_code hook checks
SENTINEL = SENTINEL2  # rebind so on_code stops at SENTINEL2 too

inst_count_p2_start = inst_count[0]
try:
    mu.emu_start(VERIFY_SERIAL_VA, SENTINEL2, timeout=0, count=0)
    print(f"[+] Phase 2 stopped after {inst_count[0] - inst_count_p2_start} insns rip=0x{mu.reg_read(UC_X86_REG_RIP):x}")
    print(f"    return value RAX = 0x{mu.reg_read(UC_X86_REG_RAX):x}")
except Exception as e:
    print(f"[!] Phase 2 exception: {e}")
    print(f"    rip=0x{mu.reg_read(UC_X86_REG_RIP):x} insns={inst_count[0] - inst_count_p2_start}")
    print(f"    last_image_rip=0x{last_image_rip[0]:x}")
    for r in reversed(recent_rips[-15:]):
        print(f"      0x{r:x}")

print(f"[+] target writes captured: {len(target_writes)}")

# ───── Phase 3: brute-force decode every idx 0..0x7a ─────
print(f"\n[+] Phase 3: brute-force decode all 0x7b indices")
SENTINEL3 = 0xdeadcafef00f
mu.mem_map(SENTINEL3 & ~0xfff, 0x1000, UC_PROT_ALL)
mu.mem_write(SENTINEL3 & ~0xfff, b"\xc3" * 0x1000)
SENTINEL = SENTINEL3
phase3_calls = []
for idx in range(0x7b):
    # Skip already-decoded (cache hit will short-circuit anyway)
    mu.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x100)
    mu.mem_write(STACK_TOP - 0x100, struct.pack("<Q", SENTINEL3))
    mu.reg_write(UC_X86_REG_RCX, idx)
    mu.reg_write(UC_X86_REG_RDX, 0)
    # Wipe cache slot to force decode
    try:
        cache_base = struct.unpack("<Q", mu.mem_read(IMAGE_BASE + 0x59b70, 8))[0]
        if cache_base:
            mu.mem_write(cache_base + idx * 8, b"\x00" * 8)
    except Exception:
        pass
    pre = inst_count[0]
    try:
        mu.emu_start(CONST_POOL_WRAPPER_VA, SENTINEL3, timeout=2_000_000, count=200_000)
        rax = mu.reg_read(UC_X86_REG_RAX)
        phase3_calls.append((idx, rax, inst_count[0] - pre))
    except Exception as e:
        phase3_calls.append((idx, 0, -1))
        if idx < 5:
            print(f"  idx={idx} EXC: {e}")
print(f"[+] Phase 3 done: {len(phase3_calls)} idx decoded")
# Dump every idx → result preview
print("\n[+] Phase 3 results per idx:")
for idx, ptr, n_insns in phase3_calls:
    if ptr == 0 or not (SCRATCH_BASE <= ptr < SCRATCH_BASE + SCRATCH_SIZE):
        print(f"  idx={idx:>3} ptr=0x{ptr:x} insns={n_insns}  (oob/null)")
        continue
    try:
        blob = bytes(mu.mem_read(ptr, 0x200))
    except Exception:
        blob = b""
    # Print as printable + raw hex
    m = re.search(rb'[\x20-\x7e]{4,}', blob)
    s = m.group(0)[:120].decode('latin1','replace') if m else ''
    h = blob[:64].hex()
    sha_hit = ''
    sm = re.search(rb'[0-9a-fA-F]{32,}', blob)
    if sm:
        sha_hit = f' ★ HEX{len(sm.group(0))} ★'
    print(f"  idx={idx:>3} ptr=0x{ptr:x} insns={n_insns:>5}  hex={h[:64]}{sha_hit}")
    if s:
        print(f"        ascii: {s!r}")

# Save raw pool-call writes after Phase 3
import json
out = {}
for idx, ws in pool_call_writes.items():
    out[str(idx)] = [(rip, addr, sz, val) for rip, addr, sz, val in ws]
(ART / "pool_writes.json").write_text(json.dumps(out, indent=1))
print(f"\n[+] pool_writes.json: {sum(len(v) for v in pool_call_writes.values())} total writes across {len(pool_call_writes)} idxs")

# Capture PCG seeds + source blob for offline replay
print("\n[+] PCG-XOR seed capture")
try:
    seed1 = struct.unpack("<I", mu.mem_read(IMAGE_BASE + 0x58f04, 4))[0]
    seed2 = struct.unpack("<I", mu.mem_read(IMAGE_BASE + 0x58f38, 4))[0]
    seed3 = struct.unpack("<I", mu.mem_read(IMAGE_BASE + 0x5909c, 4))[0]
    seed4 = struct.unpack("<I", mu.mem_read(IMAGE_BASE + 0x58f58, 4))[0]
    print(f"  seed1 [0x180058f04] = 0x{seed1:08x} (XOR 0xb2fc9e23 = 0x{seed1 ^ 0xb2fc9e23:08x})")
    print(f"  seed2 [0x180058f38] = 0x{seed2:08x}")
    print(f"  seed3 [0x18005909c] = 0x{seed3:08x} (XOR 0x0449ab44 = 0x{seed3 ^ 0x0449ab44:08x})")
    print(f"  seed4 [0x180058f58] = 0x{seed4:08x}")
    src_blob = bytes(mu.mem_read(IMAGE_BASE + 0x4c650, 0x3b0))
    (ART / "src_blob_4c650.bin").write_bytes(src_blob)
    print(f"  src blob @ rva 0x4c650 (944 B): saved to artifacts/src_blob_4c650.bin")
    print(f"  hex (first 64): {src_blob[:64].hex()}")
except Exception as e:
    print(f"  [!] seed capture failed: {e}")

# Final state of decoder gate + buffer dump
try:
    gate_ptr = struct.unpack("<Q", mu.mem_read(IMAGE_BASE + 0x590a0, 8))[0]
    print(f"\n[+] post-PyInit decoder gate [0x1800590a0] = 0x{gate_ptr:x}")
    if gate_ptr and SCRATCH_BASE <= gate_ptr < SCRATCH_BASE + SCRATCH_SIZE:
        buf = bytes(mu.mem_read(gate_ptr, 0x800))
        non_zero = sum(1 for b in buf if b != 0)
        print(f"    buffer first 0x800 bytes: {non_zero} non-zero")
        print(f"    hex (first 256): {buf[:256].hex()}")
        # Look for printable ASCII
        for m in re.finditer(b'[\x20-\x7e]{4,}', buf):
            s = m.group(0).decode('latin1', 'replace')
            print(f"    ascii @+0x{m.start():x}: {s[:120]!r}")
        # SHA-256 hex
        for m in re.finditer(b'[0-9a-f]{32,64}', buf):
            print(f"    HEX @+0x{m.start():x}: {m.group(0).decode()}")
except Exception as e:
    print(f"[!] gate dump failed: {e}")

print("\n[+] checkpoint hit counts:")
for va, name in CHECKPOINTS.items():
    print(f"    {name:24}  {checkpoint_hits[va]:>4} hits  va=0x{va:x}")

# Re-snapshot post-Phase-2
print("[+] dumping post-verify snapshots")
img_post2 = bytes(mu.mem_read(IMAGE_BASE, img_align))
(ART / "image_post_verify.bin").write_bytes(img_post2)
scratch_post2 = bytes(mu.mem_read(SCRATCH_BASE, SCRATCH_SIZE))  # full 16MB
(ART / "scratch_post_verify.bin").write_bytes(scratch_post2)
print(f"    image_post_verify.bin   {len(img_post2)} bytes")
print(f"    scratch_post_verify.bin {len(scratch_post2)} bytes")

# Diff target zones
print("\n[+] target-zone diff (init vs post-verify):")
for lo, hi, name in WATCH_RANGES:
    a = img_post[lo - IMAGE_BASE:hi - IMAGE_BASE]
    b = img_post2[lo - IMAGE_BASE:hi - IMAGE_BASE]
    if a != b:
        print(f"  {name} CHANGED")
        for i in range(0, len(a), 8):
            av = struct.unpack("<Q", a[i:i+8])[0]
            bv = struct.unpack("<Q", b[i:i+8])[0]
            if av != bv:
                print(f"    rva=0x{(lo - IMAGE_BASE) + i:x}  init=0x{av:016x}  verify=0x{bv:016x}")
    else:
        print(f"  {name} unchanged")

# Grep for interesting strings — focus on post-verify snapshots
print("\n[+] grepping post-verify snapshots for signals")
patterns = [
    (rb"[0-9a-f]{64}", "sha256-hex"),
    (rb"[0-9A-F]{64}", "sha256-HEX"),
    (rb"CTF\{[^}]+\}", "CTF flag"),
    (rb"CRACKME\{[^}]+\}", "CRACKME flag"),
    (rb"(?:Correct|correct|Wrong|wrong|Success|success|Failed|failed|Password|password|flag is|Verified|Invalid)[^\x00\n]{0,80}", "msg"),
    (rb"hashlib", "hashlib-ref"),
    (rb"sha256", "sha256-ref"),
    (rb"_TARGET", "_TARGET-ref"),
    (rb"hexdigest", "hexdigest"),
]
seen = set()
for buf_name, buf in (("scratch_p2", scratch_post2), ("image_p2", img_post2)):
    for pat, label in patterns:
        for m in re.finditer(pat, buf):
            s = m.group(0)
            key = (label, s)
            if key in seen:
                continue
            seen.add(key)
            disp = s[:120].decode("latin-1", errors="replace")
            print(f"  [{buf_name:10} {label:12}] off=0x{m.start():06x}  {disp!r}")

# Diff scratch first 1MB before/after verify — show new regions
new_in_scratch = []
sp1 = scratch_post + b"\x00" * (len(scratch_post2) - len(scratch_post))
diff_count = 0
for i in range(0, min(len(sp1), len(scratch_post2)), 16):
    if sp1[i:i+16] != scratch_post2[i:i+16]:
        diff_count += 1
        if diff_count <= 8:
            disp = scratch_post2[i:i+64]
            try:
                ds = disp.decode("latin-1", "replace")
            except Exception:
                ds = disp.hex()
            print(f"  [scratch-diff] off=0x{i:06x}  {ds!r}")
print(f"  scratch diff blocks: {diff_count}")

# Dump captured Py-API calls
print(f"\n[+] captured {len(api_calls)} Py-API constructor calls")
sha_re = re.compile(rb'[0-9a-fA-F]{32,}')
unique_strings = {}
for entry in api_calls:
    idx, api, rcx, rdx, r8, r9, preview = entry
    if preview:
        key = (api, preview)
        unique_strings.setdefault(key, []).append(idx)
api_lines = []
for (api, preview), idxs in unique_strings.items():
    disp = preview[:120].decode('latin1', 'replace')
    tag = ""
    if sha_re.search(preview):
        tag = " ★ HEX HASH ★"
    line = f"  [{api:32}] idx={sorted(set(idxs))[:8]} preview={disp!r}{tag}"
    api_lines.append(line)
api_lines.sort()
for ln in api_lines[:200]:
    print(ln)
print(f"  unique (api,preview) pairs: {len(unique_strings)}")
# Save raw to JSON for offline grep
import json
out = []
for idx, api, rcx, rdx, r8, r9, preview in api_calls:
    out.append({"idx": idx, "api": api, "rcx": rcx, "rdx": rdx, "r8": r8, "r9": r9,
                "preview_hex": preview.hex(), "preview_str": preview[:200].decode('latin1','replace')})
(ART / "api_calls.json").write_text(json.dumps(out, indent=1))
print(f"  saved → artifacts/api_calls.json ({len(out)} entries)")

print("\n[+] done")
