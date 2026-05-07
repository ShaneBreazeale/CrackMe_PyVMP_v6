#!/usr/bin/env python3
"""Simulate the const-pool decoder for every idx (0..0x7a)
to enumerate which Python objects each idx returns. Looking for
STRING-tag entries that contain the SHA-256 target hex.

Decoder mixing (asm @ 0x180009bd6):
    ecx = seed1
    eax = (T1[idx] * -0x61c88647) & 0xffffffff
    ecx ^= eax
    ecx = ((ecx >> 16) ^ ecx) * 0x45d9f3b
    ecx ^= seed2
    if ebp != 0:
        ecx ^= ebp
        ecx = ((ecx * -0x3d4d51cb) >> 13) ^ (ecx * -0x3d4d51cb)
    ecx = (((ecx >> 16) ^ ecx) * 0x27d4eb2d) & 0xffffffff
    edx = ((ecx >> 16) ^ ecx) & 0xff
    tag_byte = edx XOR cipher[T1[idx] (mod ?)]

For the cipher access: RBX = MOVSXD T1[idx] (signed 64-bit).
[gate + RBX] with huge unsigned wraps high → unmapped → 0 in our emu.
So treat cipher as 0 → tag = mix_byte directly.
"""
import struct
from pathlib import Path

ART = Path(__file__).resolve().parents[1] / "artifacts"
PYD = Path(__file__).resolve().parents[1] / "crackme_v6_pyvmp.pyd"
data = PYD.read_bytes()

# Parse PE to find tables
pe = struct.unpack_from("<I", data, 0x3c)[0]
opt = pe + 4 + 20
opt_sz = struct.unpack_from("<H", data, pe + 4 + 16)[0]
nsec = struct.unpack_from("<H", data, pe + 4 + 2)[0]
secs = []
for i in range(nsec):
    o = opt + opt_sz + i * 40
    name = data[o:o+8].rstrip(b'\0').decode("latin1", "replace")
    vsz, vrva, rsz, rraw = struct.unpack_from("<IIII", data, o+8)
    secs.append((name, vrva, vsz, rraw, rsz))


def rva2off(rva):
    for n, vrva, vsz, rraw, rsz in secs:
        if vrva <= rva < vrva + max(vsz, rsz):
            d = rva - vrva
            if d >= rsz:
                return None
            return rraw + d
    return None


# Tables (read RAW from disk — these are encrypted static values)
T1 = [struct.unpack_from("<i", data, rva2off(0x56de0) + i*4)[0] for i in range(0x7b)]
T2 = [struct.unpack_from("<i", data, rva2off(0x56fe0) + i*4)[0] for i in range(0x7b)]

# Seeds captured from emu run
SEED1 = 0x9e7332ba
SEED2 = 0x4c97346e


def mix_byte(salt, ebp=0):
    """Reproduce decoder mixing → low byte."""
    ecx = SEED1 & 0xffffffff
    eax = (salt * (-0x61c88647 & 0xffffffff)) & 0xffffffff
    ecx ^= eax
    eax = ((ecx >> 16) ^ ecx) & 0xffffffff
    ecx = (eax * 0x45d9f3b) & 0xffffffff
    ecx ^= SEED2
    if ebp != 0:
        ecx ^= ebp
        eax = (ecx * (-0x3d4d51cb & 0xffffffff)) & 0xffffffff
        ecx = ((eax >> 13) ^ eax) & 0xffffffff
    eax = ((ecx >> 16) ^ ecx) & 0xffffffff
    ecx = (eax * 0x27d4eb2d) & 0xffffffff
    edx = ((ecx >> 16) ^ ecx) & 0xff
    return edx


# Cipher data — try post-pass2-inflated plaintext as candidate
plaintext = (ART / "plaintext.bin").read_bytes()
print(f"plaintext: {len(plaintext)} bytes")

# Tag dispatch (per asm):
#   0xc0 → Py_None
#   0x8a → Py_True
#   0xdc → Py_False
#   0x57 → 8-byte float
#   0x4b → 8-byte int
#   0xe3 → ? (more complex tag — likely STRING)
#   else → fallthrough cases @ 0x180009f5b...
TAG_NAMES = {
    0xc0: "Py_None",
    0x8a: "Py_True",
    0xdc: "Py_False",
    0x57: "PyFloat (8B)",
    0x4b: "PyLong (8B)",
    0xe3: "TBD-tag-e3",
}


def cipher_at(rbx):
    """Best-effort cipher byte read using RBX as offset."""
    # Try interpreting RBX modulo plaintext length
    if 0 <= rbx < len(plaintext):
        return plaintext[rbx]
    # Negative or huge: emulator returns 0 (unmapped lazy-zero)
    return 0


print("\n=== per-idx decoder simulation ===")
print("idx |   T1[idx]   T2[idx] |  mix  cipher  tag |  type")
print("----+----------------------+-------------------+----------")
tag_hist = {}
for idx in range(0x7b):
    salt = T1[idx]
    salt_u32 = salt & 0xffffffff
    m = mix_byte(salt_u32, ebp=0)
    rbx = salt_u32 if salt_u32 < 0x80000000 else salt_u32 - 0x100000000
    cipher = cipher_at(rbx)
    cipher_mod = plaintext[rbx % len(plaintext)] if plaintext else 0
    tag = m ^ cipher
    tag_mod = m ^ cipher_mod
    name = TAG_NAMES.get(tag, "?")
    name_mod = TAG_NAMES.get(tag_mod, "?")
    tag_hist[tag] = tag_hist.get(tag, 0) + 1
    flag = ""
    if name != "?":
        flag = f"  [{name}]"
    print(f" {idx:3} | 0x{salt_u32:08x} 0x{T2[idx]&0xffffffff:08x} | 0x{m:02x}  0x{cipher:02x}   0x{tag:02x}  | mod=0x{tag_mod:02x} {name_mod or '?'}{flag}")

print("\n=== tag distribution (cipher=0) ===")
for t in sorted(tag_hist):
    print(f"  tag 0x{t:02x}: {tag_hist[t]:>3} idx(s)  → {TAG_NAMES.get(t, 'unknown')}")
