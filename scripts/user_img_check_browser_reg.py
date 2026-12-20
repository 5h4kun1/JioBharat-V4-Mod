import os
import re
import struct
import subprocess

BASE_VA = 0x88000000
BIN_PATH = r"<BACKUP_DIR>\partitions\13_user_img_ap_threadx.bin"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
OUT_DIR = r"<REPO_ROOT>\user_img_analysis"

with open(BIN_PATH, "rb") as f:
    data = f.read(0xA8D600)

def disasm_at(file_off, size=0x120):
    tmp = os.path.join(OUT_DIR, "_tmp_chk5.bin")
    with open(tmp, "wb") as f:
        f.write(data[file_off:file_off + size])
    va = BASE_VA + file_off
    cmd = [
        OBJDUMP, "-D", "-b", "binary", "-m", "arm",
        f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp
    ]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    return "\n".join(ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln))

# 1. Check all literal references to 0x8170E8EC (s_browser_proc_tab)
packed_bss = struct.pack("<I", 0x8170E8EC)
pos = 0
refs = []
while True:
    idx = data.find(packed_bss, pos)
    if idx == -1:
        break
    refs.append(idx)
    pos = idx + 1
print("Refs to 0x8170E8EC:", [hex(BASE_VA + r) for r in refs])
for r in refs:
    print(f"\n--- Near 0x{BASE_VA+r:08X} ---")
    print(disasm_at(max(0x200, r - 0x100), 0x120))

# Also check RW init image or where 0x881C1420 (OperaMini vtable) is stored!
for cand in range(0x881C1418, 0x881C1428, 4):
    p = struct.pack("<I", cand)
    idx = data.find(p)
    while idx != -1:
        print(f"Found 0x{cand:08X} at file+0x{idx:06X} (VA 0x{BASE_VA+idx:08X})")
        for k in range(-4, 8):
            w = struct.unpack_from("<I", data, idx + k*4)[0]
            print(f"  +{k*4:+d}: 0x{w:08X}")
        idx = data.find(p, idx + 1)

print("\n=== Disasm 0x883191A4 (Browser Picker / Launcher) ===")
print(disasm_at(0x3191A4, 0xE0))

# Check compressed RW data init table (`Region$$Table` from armlink!) if 0x8170E8EC is RW-initialized!
# Wait: in armlink, RW data initializers are copied/decompressed from USER_IMG or KERNEL_IMG at startup!
# Let's check if 0x88054E8D or 0x881C1420 appears anywhere else or in Region$$Table
print("\n=== Check 0x88970474 (File Manager file->URL builder) ===")
print(disasm_at(0x970474, 0xC0))
