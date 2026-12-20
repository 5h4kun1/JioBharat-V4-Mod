import struct
import os
import re
from collections import Counter

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
BOOT1 = os.path.join(BACKUP_DIR, "01_boot1_2ndbl.bin")

print("=== Partition files in JioBharat_Backup (Read-Only Listing) ===")
for fn in sorted(os.listdir(BACKUP_DIR)):
    sz = os.path.getsize(os.path.join(BACKUP_DIR, fn))
    print(f"  {fn:<36} {sz:>10} bytes (0x{sz:X})")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

# Statistical verification of RAM base address across many unique ASCII strings >= 16 chars
print("\n=== Statistical RAM Base Verification ===")
base_counter = Counter()
matches_sample = []
# Build index of all 32-bit aligned words in payload in range 0x80000000..0x90000000
ptr_locs = {}
for off in range(0x200, 0xA8D0A0, 4):
    v = struct.unpack_from("<I", uimg, off)[0]
    if 0x80000000 <= v < 0x90000000:
        ptr_locs.setdefault(v, []).append(off)

str_count = 0
for m in re.finditer(rb"(?<=\x00)[ -~]{16,80}\x00", uimg[:0xA8D0A0]):
    foff = m.start()
    # Check candidate bases: 0x80000000..0x8F000000 in 0x100000 steps, plus +0/-0x200
    for hi in range(0x80000000, 0x90000000, 0x00100000):
        for delta in (0, -0x200, 0x200):
            va = hi + delta + foff
            if va in ptr_locs:
                base_file = va - foff
                base_counter[base_file] += len(ptr_locs[va])
                if len(matches_sample) < 15:
                    s = m.group(0)[:-1].decode("ascii", "ignore")
                    matches_sample.append((foff, va, base_file, ptr_locs[va][0], s))
    str_count += 1
    if str_count >= 3000:
        break

print(f"Checked {str_count} strings. Top candidate file-offset bases (VA - file_offset):")
for base, cnt in base_counter.most_common(10):
    print(f"  file_base = 0x{base:08X} (payload_base = 0x{base+0x200:08X}): {cnt} exact string pointer hits")

for foff, va, base_file, ref_off, s in matches_sample[:10]:
    print(f"  ref@file+0x{ref_off:06X} -> VA 0x{va:08X} == file+0x{foff:06X} (file_base=0x{base_file:08X}): {s!r}")

# Inspect segment layout of USER_IMG in 64 KiB blocks:
# Count Thumb push/pop patterns, ASCII string density, pointer (0x88xxxxxx) density, zero bytes, entropy
import math
def ent(b):
    c = [0]*256
    for x in b: c[x] += 1
    n = len(b)
    return -sum((x/n)*math.log2(x/n) for x in c if x)

print("\n=== USER_IMG Fine Segment Map (256 KiB blocks up to 0xA90000) ===")
for off in range(0, 0xA90000, 0x40000):
    blk = uimg[off:min(off+0x40000, 0xA8D0A0)]
    if not blk:
        break
    e = ent(blk)
    ascii_cnt = sum(1 for b in blk if 32 <= b < 127 or b in (9, 10, 13))
    zero_cnt = blk.count(0)
    # Count Thumb prologues (B5xx = push {.., lr}, E92D = push.w)
    thumb_push = 0
    ptr88 = 0
    ptr80 = 0
    for i in range(0, len(blk)-3, 2):
        hw = blk[i] | (blk[i+1] << 8)
        if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
            thumb_push += 1
    for i in range(0, len(blk)-3, 4):
        w = struct.unpack_from("<I", blk, i)[0]
        if 0x88000000 <= w < 0x89000000:
            ptr88 += 1
        elif 0x80000000 <= w < 0x88000000:
            ptr80 += 1
    va_start = 0x88000000 + off
    print(f"  file 0x{off:06X}..0x{off+len(blk):06X} (VA 0x{va_start:08X}): ent={e:.2f} ascii={ascii_cnt*100/len(blk):4.1f}% zero={zero_cnt*100/len(blk):4.1f}% push={thumb_push:4d} ptr88={ptr88:5d} ptr80={ptr80:4d}")
