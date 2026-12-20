import struct
import os
import math
import re

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
BOOT1 = os.path.join(BACKUP_DIR, "01_boot1_2ndbl.bin")
DELTANV = os.path.join(BACKUP_DIR, "09_deltanv.bin")

def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent

def inspect_dhtb(path, name):
    with open(path, "rb") as f:
        data = f.read()
    print(f"=== {name} ({len(data)} bytes / 0x{len(data):X}) ===")
    print("First 64 bytes hex:", data[:64].hex())
    print("First 64 bytes ascii:", "".join(chr(b) if 32 <= b < 127 else "." for b in data[:64]))
    if data[:4] == b"DHTB":
        # UNISOC DHTB header is typically 0x200 bytes
        vals = struct.unpack("<16I", data[:64])
        for i, v in enumerate(vals):
            print(f"  +0x{i*4:02X}: 0x{v:08X} ({v})")
        # Also dump non-zero dwords in 0x40..0x200
        for off in range(0x40, min(0x400, len(data)), 4):
            v = struct.unpack_from("<I", data, off)[0]
            if v != 0:
                print(f"  +0x{off:03X}: 0x{v:08X}")
    return data

boot1 = inspect_dhtb(BOOT1, "01_boot1_2ndbl.bin")
uimg = inspect_dhtb(USER_IMG, "13_user_img_ap_threadx.bin")

# Check first 0x1000 bytes of USER_IMG around 0x200
print("\n=== USER_IMG 0x200..0x280 ===")
for off in range(0x200, 0x280, 4):
    v = struct.unpack_from("<I", uimg, off)[0]
    print(f"  file+0x{off:04X} (payload+0x{off-0x200:04X}): 0x{v:08X}")

# Search boot1 for strings mentioning user_img or 0x80000000 addresses
print("\n=== Strings in BOOT1 mentioning user/kernel/load/img ===")
for m in re.finditer(rb"[ -~]{4,}", boot1):
    s = m.group(0).decode("ascii", errors="ignore")
    if any(k in s.lower() for k in ["user", "kernel", "ps", "dhtb", "boot", "load", "8000", "img", "ap"]):
        print(f"  0x{m.start():06X}: {s}")

# Entropy profile across USER_IMG in 512KB chunks
print("\n=== USER_IMG Entropy Profile (512 KiB chunks) ===")
chunk_sz = 512 * 1024
for off in range(0, len(uimg), chunk_sz):
    chunk = uimg[off:off+chunk_sz]
    all_ff = all(b == 0xFF for b in chunk)
    all_00 = all(b == 0x00 for b in chunk)
    ent = shannon_entropy(chunk)
    print(f"  0x{off:06X}..0x{off+len(chunk):06X}: entropy={ent:.3f} ff={all_ff} 00={all_00}")

# Find where non-FF data ends in USER_IMG
last_non_ff = len(uimg) - 1
while last_non_ff >= 0 and uimg[last_non_ff] == 0xFF:
    last_non_ff -= 1
print(f"\nLast non-0xFF byte in USER_IMG: 0x{last_non_ff:06X} ({last_non_ff+1} bytes)")

# Check DELTANV
with open(DELTANV, "rb") as f:
    dnv = f.read()
print(f"\n=== 09_deltanv.bin ({len(dnv)} bytes) ===")
print("First 128 bytes hex:", dnv[:128].hex())
for m in re.finditer(rb"[ -~]{4,}", dnv[:65536]):
    print(f"  0x{m.start():04X}: {m.group(0).decode('ascii', 'ignore')}")
