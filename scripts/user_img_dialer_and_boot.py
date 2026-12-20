import struct
import os
import re
import subprocess

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
BOOT1 = os.path.join(BACKUP_DIR, "01_boot1_2ndbl.bin")
KERNEL_IMG = os.path.join(BACKUP_DIR, "12_kernel_img_cp_modem.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(BOOT1, "rb") as f:
    boot1 = f.read()

# Quick check of KERNEL_IMG header (first 0x280 bytes only, read-only) to confirm AP/CP architecture!
with open(KERNEL_IMG, "rb") as f:
    khead = f.read(0x300)
print("=== 12_kernel_img_cp_modem.bin first 0x260 bytes check ===")
if khead[:4] == b"DHTB":
    ksize = struct.unpack_from("<I", khead, 0x30)[0]
    print(f"  DHTB payload size: 0x{ksize:08X} ({ksize} bytes)")
    for off in range(0x200, 0x260, 4):
        print(f"  file+0x{off:03X}: 0x{struct.unpack_from('<I', khead, off)[0]:08X}")

# Disassemble boot1 around "userimg" / "kernelimg" references
print("\n=== Searching boot1 for 'userimg' (0x028FB8) and '0x88000000' / '0x88000200' ===")
for target_val, label in [(0x88000000, "0x88000000"), (0x88000200, "0x88000200"), (0x80000000, "0x80000000"), (0x80000200, "0x80000200"), (0x80128FB8, "&'userimg'"), (0x80128FAC, "&'kernelimg'")]:
    pk = struct.pack("<I", target_val)
    pos = 0
    while True:
        idx = boot1.find(pk, pos)
        if idx == -1:
            break
        print(f"  boot1 file+0x{idx:06X} (VA 0x{0x80100000+idx:08X}): {label} (0x{target_val:08X})")
        pos = idx + 4

# Disassemble first 0x100 bytes of USER_IMG payload (file+0x200 = VA 0x88000200) and check pointers AT end of payload (0xA80000..0xA8D0A0)
def disasm_uimg(file_off, length, thumb=True):
    va = 0x88000000 + file_off
    tmp_bin = r"<REPO_ROOT>\user_img_analysis\_tmp_slice.bin"
    with open(tmp_bin, "wb") as f:
        f.write(uimg[file_off:file_off+length])
    cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}"]
    if thumb:
        cmd.append("-Mforce-thumb")
    res = subprocess.run(cmd + [tmp_bin], capture_output=True, text=True)
    return res.stdout

print("\n=== Disassembly of USER_IMG payload start (file+0x200, VA 0x88000200) ===")
print(disasm_uimg(0x200, 0xC0, thumb=True))

# Check if there is an export/header table or ARM scatter table (`Region$$Table`) in USER_IMG!
print("=== What is in 0x600000..0x880000 and 0xA80000..0xA8D0A0? ===")
for region_name, start, end in [("High-Entropy Mid Region", 0x600000, 0x880000), ("Tail Region", 0xA80000, 0xA8D0A0)]:
    # Find strings or magic signatures (PNG, GIF, JPEG,BM, RIFF, OggS, ID3, 78 9C, 1F 8B, 5D 00 00 80, SQLite, MThd, etc.)
    sub = uimg[start:end]
    magics = {
        "PNG": b"\x89PNG\r\n\x1a\n",
        "JPG": b"\xff\xd8\xff\xe0",
        "JPG_EXIF": b"\xff\xd8\xff\xe1",
        "GIF89": b"GIF89a",
        "RIFF": b"RIFF",
        "MThd_MIDI": b"MThd",
        "MP3_ID3": b"ID3\x03",
        "GZIP": b"\x1f\x8b\x08",
        "PK_ZIP": b"PK\x03\x04",
        "TTF_OTTO": b"OTTO",
        "DEX": b"dex\n",
    }
    print(f"  Region {region_name} (0x{start:06X}..0x{end:06X}, {end-start} bytes):")
    for mname, mbytes in magics.items():
        cnt = sub.count(mbytes)
        if cnt:
            first = start + sub.find(mbytes)
            print(f"    Magic {mname}: {cnt} occurrences (first at file+0x{first:06X})")
    # Print 20 representative ASCII strings in this region
    strs = [ (start+m.start(), m.group(0).decode('ascii','ignore')) for m in re.finditer(rb"(?<=\x00)[ -~]{12,80}(?=\x00)", sub) ]
    print(f"    ASCII strings (>=12 chars): {len(strs)}")
    step = max(1, len(strs)//15)
    for fo, st in strs[::step][:15]:
        print(f"      0x{fo:06X}: {st}")

# Now find EVERY dialer/engineering/special code string in USER_IMG!
# Include ANY null-terminated string of length 3..32 composed ONLY of digits, '*', '#', '+' (with at least one '*' or '#')
print("\n=== ALL Special Dialer Strings (* / # / digits, len 3..32) in USER_IMG ===")
special_codes = []
for m in re.finditer(rb"(?<=\x00)[0-9\*\#\+]{3,32}(?=\x00)", uimg[:0xA8D0A0]):
    s = m.group(0).decode("ascii")
    if ("*" in s or "#" in s) and not set(s).issubset({"*", "#"}) and not re.match(r"^\+\d+$", s):
        foff = m.start()
        va = 0x88000000 + foff
        # Find ALL 32-bit pointer references to this VA in USER_IMG!
        pk = struct.pack("<I", va)
        refs = []
        pos = 0
        while True:
            idx = uimg.find(pk, pos, 0xA8D0A0)
            if idx == -1:
                break
            refs.append(idx)
            pos = idx + 2
        special_codes.append((foff, va, s, refs))

print(f"Found {len(special_codes)} candidate dialer code strings:")
for foff, va, s, refs in special_codes:
    ref_str = ", ".join(f"0x{r:06X}(VA 0x{0x88000000+r:08X})" for r in refs[:6])
    print(f"  file+0x{foff:06X} (VA 0x{va:08X}): {s:<24} -> {len(refs)} refs: [{ref_str}]")
