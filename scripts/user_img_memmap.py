import struct
import os
import re
import subprocess

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
BOOT1 = os.path.join(BACKUP_DIR, "01_boot1_2ndbl.bin")

with open(BOOT1, "rb") as f:
    boot1 = f.read()
with open(USER_IMG, "rb") as f:
    uimg = f.read()

print("=== BOOT1 load base deduction ===")
# At 0x200 in boot1: E59FF07C -> ldr pc, [pc, #0x7c] -> reads from 0x200 + 8 + 0x7c = 0x284!
# At 0x284 in boot1: 0x80100220! Notice 0x220 in file corresponds to 0x80100220 -> payload+0x00 (file+0x200) = 0x80100200 (or file+0x00 = 0x80100000)!
print(f"boot1 file+0x284 = 0x{struct.unpack_from('<I', boot1, 0x284)[0]:08X} -> boot1 payload+0x00 = 0x80100200 (file+0x00 = 0x80100000)!")

# Find references to "userimg" (file offset 0x028FB8 -> VA 0x80128FB8 or 0x801291B8? Let's check!)
for cand_base in [0x80100000, 0x80100200, 0x80000000]:
    va = cand_base + (0x028FB8 if cand_base == 0x80100000 else 0x028FB8 - 0x200)
    packed = struct.pack("<I", va)
    idx = boot1.find(packed)
    while idx != -1:
        print(f"Found pointer to 'userimg' (VA 0x{va:08X} with base 0x{cand_base:08X}) at boot1 file+0x{idx:06X}")
        # Dump 16 dwords around idx
        start = max(0, idx - 32)
        for off in range(start, min(len(boot1), idx + 64), 4):
            val = struct.unpack_from("<I", boot1, off)[0]
            s = ""
            if cand_base <= val < cand_base + len(boot1):
                foff = val - cand_base + (0 if cand_base == 0x80100000 else 0x200)
                end = boot1.find(b"\x00", foff, foff + 64)
                if end != -1:
                    sub = boot1[foff:end]
                    if sub and all(32 <= b < 127 for b in sub):
                        s = f' -> "{sub.decode()}"'
            print(f"  boot1+0x{off:06X}: 0x{val:08X}{s}")
        idx = boot1.find(packed, idx + 4)

print("\n=== BOOT1 all strings mentioning load/addr/userimg/kernelimg/jump ===")
for m in re.finditer(rb"[ -~]{5,}", boot1):
    s = m.group(0).decode("ascii", "ignore")
    if any(w in s.lower() for w in ["userimg", "kernelimg", "jump", "entry", "addr", "secure", "verify", "boot"]):
        print(f"  0x{m.start():06X}: {s}")

print("\n=== USER_IMG Trailer (0xA8D080..0xA8D5B0) ===")
trailer = uimg[0xA8D080:0xA8D5B0]
for off in range(0, len(trailer), 16):
    chunk = trailer[off:off+16]
    hexs = " ".join(f"{b:02X}" for b in chunk)
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    print(f"  0x{0xA8D080+off:06X}: {hexs:<47}  {asc}")

print("\n=== Searching USER_IMG for ARM Vector Table (E59FF0.. / EA00....) ===")
for off in range(0, 0xA8D0A0 - 32, 4):
    w0, w1, w2, w3, w4, w5, w6, w7 = struct.unpack_from("<8I", uimg, off)
    # Typical ARM vector table has 6-8 consecutive LDR PC, [PC, #...] (0xE59FFxxx) or B (0xEAxxxxxx)
    cnt = sum(1 for w in (w0, w1, w2, w3, w4, w6, w7) if (w & 0xFFFFF000) == 0xE59FF000 or (w & 0xFF000000) == 0xEA000000)
    if cnt >= 6:
        print(f"  Candidate vector table at file+0x{off:06X} (payload+0x{off-0x200:06X}):")
        for i, w in enumerate((w0, w1, w2, w3, w4, w5, w6, w7)):
            print(f"    +{i*4:02X}: 0x{w:08X}")
        # Also print next 8 dwords (literal pool targets)
        lits = struct.unpack_from("<8I", uimg, off + 32)
        for i, w in enumerate(lits):
            print(f"    +{32+i*4:02X}: 0x{w:08X}")

print("\n=== Deduce USER_IMG RAM Load Base from String Pointers ===")
# Pick distinctive unique strings in USER_IMG and search for 0x8xxxxxxx pointers to them!
payload = uimg[0x200:0x200+0xA8CEA0]
test_strings = [
    b"http://server4.operamini.com:80\x00",
    b"JioAdsCore",
    b"Express Logic",
    b"SCI_ASSERT",
]
for ts in test_strings:
    pos = uimg.find(ts)
    if pos == -1:
        print(f"String {ts} not found directly")
        continue
    print(f"String {ts!r} at file+0x{pos:06X} (payload+0x{pos-0x200:06X})")
    # Search all 4-byte aligned dwords in uimg whose lower 20 bits or offset match
    # Specifically check values V in 0x80000000..0x8FFFFFFF where V - (pos - 0x200) is round (multiple of 0x1000 or 0x100)
    p_off = pos - 0x200
    for scan in range(0x200, 0xA8D0A0, 4):
        val = struct.unpack_from("<I", uimg, scan)[0]
        if 0x80000000 <= val <= 0x90000000:
            base = val - p_off
            if (base & 0xFFF) == 0 or (val - pos) & 0xFFF == 0:
                print(f"  Found pointer 0x{val:08X} at file+0x{scan:06X} -> base_if_payload=0x{val-p_off:08X}, base_if_file=0x{val-pos:08X}")
