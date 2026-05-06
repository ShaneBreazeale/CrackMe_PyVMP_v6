#!/usr/bin/env python3
"""Replay PCG-XOR + zlib inflate on src_blob_4c650.bin to recover plaintext.

Algorithm (from func_180009970 PCG loop @ 0x1800099d0..0x180009a26):
    seed1 = [0x180058f04] XOR 0xb2fc9e23
    seed2 = [0x180058f38]
    PCG_MUL = 0x45d9f3b
    PCG_ADD = 0x27d4eb2d
    MASK1 = 0xfbb654bb
    for offset in range(0, 0x3b0, 2):
        EAX = (seed2 XOR seed1) XOR MASK1
        seed1 = (EAX * PCG_MUL + PCG_ADD) & 0xffffffff
        AL = ((seed1 >> 16) ^ seed1) & 0xff
        seed1 ^= seed2
        AL ^= src[offset]
        seed1 ^= MASK1
        out[offset] = AL
        seed1 = (seed1 * PCG_MUL + PCG_ADD) & 0xffffffff
        AL = ((seed1 >> 16) ^ src[offset+1] ^ seed1) & 0xff
        out[offset+1] = AL
"""
from pathlib import Path
import re, struct, zlib

ART = Path(__file__).resolve().parents[1] / "artifacts"
src = (ART / "src_blob_4c650.bin").read_bytes()
print(f"src blob: {len(src)} bytes")
print(f"  first 32: {src[:32].hex()}")

# Captured at runtime
SEED1_RAW = 0x9e7332ba
SEED2     = 0x4c97346e
seed1 = (SEED1_RAW ^ 0xb2fc9e23) & 0xffffffff   # 0x2c8fac99
seed2 = SEED2
PCG_MUL = 0x45d9f3b
PCG_ADD = 0x27d4eb2d
MASK1   = 0xfbb654bb

print(f"seed1 init: 0x{seed1:08x}")
print(f"seed2:      0x{seed2:08x}")

out = bytearray(len(src))
ecx = seed1
r10d = seed2

for offset in range(0, 0x3b0, 2):
    eax = ((r10d ^ ecx) ^ MASK1) & 0xffffffff
    ecx = (eax * PCG_MUL + PCG_ADD) & 0xffffffff
    al = ((ecx >> 16) ^ ecx) & 0xff
    ecx ^= r10d
    al ^= src[offset]
    ecx ^= MASK1
    out[offset] = al & 0xff
    ecx = (ecx * PCG_MUL + PCG_ADD) & 0xffffffff
    al = ((ecx >> 16) ^ src[offset + 1] ^ ecx) & 0xff
    out[offset + 1] = al & 0xff
    ecx &= 0xffffffff

print(f"\npass1 (PCG) first 32: {out[:32].hex()}")
(ART / "blob_after_pass1.bin").write_bytes(bytes(out))

# Pass 2: XorShift13 (asm @ 0x180009a28..0x180009a8d)
SEED3_RAW = 0x210d90ad
SEED4     = 0xbc6537b7
PCG2_MUL  = 0x27d4eb2d
PCG2_ADD  = 0x165667b1
seed3 = (SEED3_RAW ^ 0x0449ab44) & 0xffffffff   # 0x25443be9
print(f"\npass2 seeds: seed3=0x{seed3:08x} seed4=0x{SEED4:08x}")

# Initial state per asm (preamble before loop @ 0x180009a48..0x180009a4d):
# ECX = seed3 >> 3
# ECX ^= seed4
# ECX ^= 0xbcf1084b
# Then loop starts at 0x180009a53 with: XOR ECX, R8D (=seed3)
ecx = (seed3 >> 3) & 0xffffffff
ecx ^= SEED4
ecx ^= 0xbcf1084b
r8d = seed3   # constant for re-mix
print(f"  pre-loop ecx=0x{ecx:08x}")

p2 = bytearray(out)  # work in-place on pass-1 output
for i in range(0x1d8):
    # Iteration begins with: ECX ^= seed3 (loop top)
    ecx ^= r8d
    eax = (ecx * PCG2_MUL + PCG2_ADD) & 0xffffffff
    ecx = ((eax >> 13) ^ eax) & 0xffffffff
    p2[i*2] ^= ecx & 0xff
    # Between bytes: ECX ^= seed3
    ecx ^= r8d
    eax = (ecx * PCG2_MUL + PCG2_ADD) & 0xffffffff
    ecx = ((eax >> 13) ^ eax) & 0xffffffff
    p2[i*2 + 1] ^= ecx & 0xff

print(f"\npass2 output first 32: {p2[:32].hex()}")
(ART / "blob_after_pass2.bin").write_bytes(bytes(p2))

# Try inflate on pass2 output
print("\n[+] zlib inflate attempts on pass2")
for ofs in [0, 2, 4, 8]:
    for kind, wbits in [("zlib", zlib.MAX_WBITS), ("raw", -zlib.MAX_WBITS), ("gzip", zlib.MAX_WBITS | 16)]:
        try:
            result = zlib.decompress(bytes(p2)[ofs:], wbits)
            if len(result) > 8:
                print(f"  ofs={ofs} {kind}: SUCCESS — {len(result)} bytes")
                (ART / f"plaintext.bin").write_bytes(result)
                print(f"    first 200: {result[:200]}")
                for m in re.finditer(b"[\x20-\x7e]{6,200}", result):
                    print(f"    ascii @+0x{m.start():x}: {m.group(0).decode('latin1','replace')[:140]!r}")
                for m in re.finditer(b"[0-9a-fA-F]{32,64}", result):
                    print(f"    HEX @+0x{m.start():x}: {m.group(0).decode()}")
                raise SystemExit(0)
        except SystemExit:
            raise
        except Exception as e:
            print(f"  ofs={ofs} {kind}: {str(e)[:60]}")
