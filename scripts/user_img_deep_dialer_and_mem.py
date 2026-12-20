import struct
import os
import re
import subprocess
import zlib

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
BOOT1 = os.path.join(BACKUP_DIR, "01_boot1_2ndbl.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(BOOT1, "rb") as f:
    boot1 = f.read()

def disasm_buf(buf, va, thumb=True):
    tmp_bin = r"<REPO_ROOT>\user_img_analysis\_tmp_slice.bin"
    with open(tmp_bin, "wb") as f:
        f.write(buf)
    cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}"]
    if thumb:
        cmd.append("-Mforce-thumb")
    res = subprocess.run(cmd + [tmp_bin], capture_output=True, text=True)
    return res.stdout

def read_cstr(foff, maxlen=80):
    if not (0 <= foff < len(uimg)):
        return None
    end = uimg.find(b"\x00", foff, foff + maxlen)
    if end == -1:
        return None
    raw = uimg[foff:end]
    if raw and all(32 <= b < 127 for b in raw):
        return raw.decode("ascii")
    return None

print("=== 1. BOOT1 Loader Disassembly around 0x0260E0..0x026180 ===")
print(disasm_buf(boot1[0x0260E0:0x026180], 0x801260E0, thumb=True))

print("=== 2. Inspecting High-Entropy / Tail Regions & GZIP magic hits ===")
for m in re.finditer(b"\x1f\x8b\x08", uimg[:0xA8D0A0]):
    off = m.start()
    try:
        dec = zlib.decompress(uimg[off:off+65536], 16 + zlib.MAX_WBITS)
        preview = "".join(chr(b) if 32 <= b < 127 else "." for b in dec[:80])
        print(f"  VALID GZIP at file+0x{off:06X} -> decompressed {len(dec)} bytes: {preview}")
    except Exception as e:
        pass

# Check what actually occupies 0x604B00..0x880000 and 0xA80000..0xA8D0A0 by finding pointers INTO those ranges!
print("\n=== Pointers targeting 0x88600000..0x88880000 and 0x88A80000..0x88A8D0A0 ===")
mid_targets = []
tail_targets = []
high_ram_targets = []
for off in range(0x200, 0xA8D0A0, 4):
    v = struct.unpack_from("<I", uimg, off)[0]
    if 0x88604B00 <= v < 0x88880000:
        mid_targets.append((off, v))
    elif 0x88A80000 <= v < 0x88A8D0A0:
        tail_targets.append((off, v))
    elif 0x88A8D0A0 <= v < 0x90000000:
        high_ram_targets.append((off, v))

print(f"  Pointers into 0x88604B00..0x88880000: {len(mid_targets)} (sample: {[(hex(a), hex(b)) for a,b in mid_targets[:10]]})")
print(f"  Pointers into 0x88A80000..0x88A8D0A0: {len(tail_targets)} (sample: {[(hex(a), hex(b)) for a,b in tail_targets[:10]]})")
if high_ram_targets:
    vals = [b for _, b in high_ram_targets]
    print(f"  Pointers into BSS/RW RAM >= 0x88A8D0A0: {len(high_ram_targets)} (min=0x{min(vals):08X}, max=0x{max(vals):08X})")
    # Histogram by 1MB bucket
    from collections import Counter
    mb = Counter(v >> 20 for v in vals)
    for k in sorted(mb):
        print(f"    0x{k<<20:08X}..0x{((k+1)<<20)-1:08X}: {mb[k]} pointers")

# Check last 128 bytes before 0xA8D0A0 (around 0xA8CE00..0xA8D0A0) for scatterload / Region$$Table!
print("\n=== Dump of 0xA8CE00..0xA8D0A0 (end of DHTB payload) ===")
for off in range(0xA8D000, 0xA8D0A0, 16):
    chunk = uimg[off:off+16]
    print(f"  0x{off:06X}: {chunk.hex()} | {''.join(chr(b) if 32<=b<127 else '.' for b in chunk)}")

print("\n=== 3. FULL DIALER DISPATCH TABLE AT file+0xA16780..0xA16A60 (VA 0x88A16780..0x88A16A60) ===")
for off in range(0xA16780, 0xA16A60, 4):
    v = struct.unpack_from("<I", uimg, off)[0]
    note = ""
    if 0x88000200 <= v < 0x88A8D0A0:
        s = read_cstr(v - 0x88000000)
        if s:
            note = f' -> STR "{s}"'
        elif v & 1:
            note = f" -> THUMB_FN 0x{v & ~1:08X} (file+0x{(v & ~1)-0x88000000:06X})"
        else:
            note = f" -> PTR file+0x{v-0x88000000:06X}"
    print(f"  file+0x{off:06X} (VA 0x{0x88000000+off:08X}): 0x{v:08X}{note}")

print("\n=== 4. Who references the Dialer Dispatch Table (0x88A16780..0x88A16A40)? ===")
for target_va in range(0x88A16780, 0x88A16940, 4):
    pk = struct.pack("<I", target_va)
    idx = uimg.find(pk, 0, 0xA8D0A0)
    while idx != -1:
        print(f"  Ref to VA 0x{target_va:08X} found at file+0x{idx:06X} (VA 0x{0x88000000+idx:08X})")
        idx = uimg.find(pk, idx + 4, 0xA8D0A0)

print("\n=== 5. Unanchored search for ANY '*#' or '#*' or '####' followed by digits anywhere in USER_IMG ===")
for m in re.finditer(rb"(?:\*#|\#\*|\#\#\#\#)[0-9\*\#]{2,24}", uimg[:0xA8D0A0]):
    # Check if null-terminated right after match
    end = m.end()
    if end < len(uimg) and uimg[end] == 0:
        print(f"  file+0x{m.start():06X} (VA 0x{0x88000000+m.start():08X}): {m.group(0).decode('ascii')}")
