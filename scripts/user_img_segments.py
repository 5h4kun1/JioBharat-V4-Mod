import struct
import os
import re
from collections import Counter

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

print("=== Inspecting boundaries in USER_IMG ===")
for off in [0x0, 0x200, 0x1FFE00, 0x200000, 0x200200, 0x3FFE00, 0x400000, 0x400200,
            0x5FFE00, 0x600000, 0x600200, 0x87FE00, 0x880000, 0x880200, 0xA7FE00, 0xA80000, 0xA80200]:
    chunk = uimg[off:off+64]
    hexs = chunk[:32].hex()
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    print(f"  0x{off:06X}: {hexs} | {asc}")

# Check exact VA -> file_offset mapping per region!
# Build map of ALL unique ASCII strings >= 14 chars across the whole payload
str_map = {}
for m in re.finditer(rb"(?<=\x00)[ -~]{14,100}\x00", uimg[0x200:0xA8D0A0]):
    s = m.group(0)
    foff = 0x200 + m.start()
    str_map.setdefault(s, []).append(foff)

unique_strs = {s: offs[0] for s, offs in str_map.items() if len(offs) == 1}
print(f"\nTotal unique strings (>=14 chars): {len(unique_strs)}")

# Scan all 32-bit words in 0x80000000..0x90000000 and see if (word - foff) is constant in each region!
# Wait: Instead of brute-forcing bases, if we check lower 12 bits (page offset) or lower 20 bits!
# Wait: if regions are 4KB page-aligned in RAM and 0x200-shifted (because of 0x200 DHTB header!) or 0-shifted:
by_region = {}
# Map lower 16 bits of unique string foff -> list of (foff, s)
low16_index = {}
for s, foff in unique_strs.items():
    low16_index.setdefault(foff & 0xFFFF, []).append((foff, s))
    # Also check (foff - 0x200) & 0xFFFF in case payload+0 is page-aligned!
    low16_index.setdefault((foff - 0x200) & 0xFFFF, []).append((foff, s))

region_bases = Counter()
region_details = []
for ptr_off in range(0x200, 0xA8D0A0, 4):
    w = struct.unpack_from("<I", uimg, ptr_off)[0]
    if 0x80000000 <= w < 0x90000000:
        cands = low16_index.get(w & 0xFFFF, [])
        for str_foff, s in cands:
            base = w - str_foff
            # True base should be aligned to at least 0x200 (either 0x...000 or 0x...E00 or 0x...200)
            if (base & 0x1FF) == 0:
                reg = str_foff // 0x80000  # 512KB bucket of target string
                region_bases[(reg, base)] += 1
                if len(region_details) < 40 or (reg, base) not in [(x[0], x[1]) for x in region_details]:
                    region_details.append((reg, base, ptr_off, w, str_foff, s[:40]))

print("\n=== Top (512KB_Bucket, VA_minus_FileOffset) pairs ===")
for (reg, base), cnt in sorted(region_bases.items(), key=lambda x: (-x[1], x[0]))[:25]:
    print(f"  str_bucket 0x{reg*0x80000:06X}..0x{(reg+1)*0x80000:06X}: VA - file_off = 0x{base:08X} (VA - payload_off = 0x{base+0x200:08X}) -> {cnt} hits")
