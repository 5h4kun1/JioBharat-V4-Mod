import os
import re
import struct
import subprocess

BASE_VA = 0x88000000
BIN_PATH = r"<BACKUP_DIR>\partitions\13_user_img_ap_threadx.bin"
KRN_PATH = r"<BACKUP_DIR>\partitions\12_kernel_img_cp_modem.bin"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
OUT_DIR = r"<REPO_ROOT>\user_img_analysis"

with open(BIN_PATH, "rb") as f:
    data = f.read(0xA8D600)

def read_cstr(off, max_len=160):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("latin1", errors="replace")

def disasm_at(file_off, size=0x200):
    tmp = os.path.join(OUT_DIR, "_tmp_chk2.bin")
    with open(tmp, "wb") as f:
        f.write(data[file_off:file_off + size])
    va = BASE_VA + file_off
    cmd = [
        OBJDUMP, "-D", "-b", "binary", "-m", "arm",
        f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp
    ]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    lines = [ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln)]
    return "\n".join(lines)

def scan_thumb_bl_callers(target_va):
    """Scan entire USER_IMG for 32-bit Thumb-2 BL instructions targeting target_va (even addr)."""
    target_off = (target_va & ~1) - BASE_VA
    callers = []
    # Thumb-2 BL encoding:
    # hw1: 11110 S imm10   (0xF000..0xF7FF)
    # hw2: 11 J1 1 J2 imm11 (0xD000..0xFFFF with bits 15:14=11, bit 12=1 -> (hw2 & 0xD000) == 0xD000)
    limit = 0xA8D000 - 4
    for off in range(0x200, limit, 2):
        hw1 = data[off] | (data[off+1] << 8)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = data[off+2] | (data[off+3] << 8)
        if (hw2 & 0xD000) != 0xD000:
            continue
        S = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        J1 = (hw2 >> 13) & 1
        J2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        I1 = (~(J1 ^ S)) & 1
        I2 = (~(J2 ^ S)) & 1
        imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
        if S:
            imm25 -= (1 << 25)
        dest = off + 4 + imm25
        if dest == target_off:
            callers.append(BASE_VA + off)
    return callers

print("=== 1. ####8888# SOURCE FILE & STRINGS AROUND 0x884FD480 ===")
for off in range(0x4FD470, 0x4FD520, 4):
    val = struct.unpack_from("<I", data, off)[0]
    print(f"  0x{BASE_VA+off:08X}: 0x{val:08X} | str_here={read_cstr(off, 60)!r}")
# Also scan nearby strings in 0x4FD480..0x4FE600
for m in re.finditer(b"[ -~]{4,100}", data[0x4FD400:0x4FF000]):
    print(f"  str @0x{BASE_VA+0x4FD400+m.start():08X}: {m.group(0).decode('ascii')!r}")

print("\n=== 2. JIOADS PLAY WINDOW & BROWSER LAUNCH (0x883304C0..0x883307A0) ===")
print(disasm_at(0x3304C0, 0x2E0))
print("Literals at 0x330580..0x3307A0:")
for off in range(0x330580, 0x3307A0, 4):
    val = struct.unpack_from("<I", data, off)[0]
    if 0x88000200 <= val <= 0x88A8D000:
        print(f"  lit 0x{BASE_VA+off:08X} -> 0x{val:08X}: {read_cstr(val-BASE_VA, 80)!r}")

print("\n=== 3. OPERAMINI_ENTRY (0x88054F80..0x88055280) ===")
print(disasm_at(0x054F80, 0x220))
for off in range(0x055100, 0x0552A0, 4):
    val = struct.unpack_from("<I", data, off)[0]
    if 0x88000200 <= val <= 0x88A8D000:
        print(f"  lit 0x{BASE_VA+off:08X} -> 0x{val:08X}: {read_cstr(val-BASE_VA, 80)!r}")

print("\n=== 4. MMIBROWSER API / PERMIT ENTRY AROUND 0x889A1000..0x889A1500 ===")
print(disasm_at(0x9A1080, 0x380))
for m in re.finditer(b"[ -~]{4,100}", data[0x9A0F00:0x9A1800]):
    print(f"  str @0x{BASE_VA+0x9A0F00+m.start():08X}: {m.group(0).decode('ascii')!r}")
for off in range(0x9A11C0, 0x9A1480, 4):
    val = struct.unpack_from("<I", data, off)[0]
    if 0x88000200 <= val <= 0x88A8D000:
        print(f"  lit 0x{BASE_VA+off:08X} -> 0x{val:08X}: {read_cstr(val-BASE_VA, 80)!r}")

print("\n=== 5. CAF MMK_MODINFO.C (0x8801E160..0x8801E280) ===")
print(disasm_at(0x01E160, 0x100))

print("\n=== 6. JIOADS FILES IN D:/jioads (AROUND 0x17B190..0x17B260 & 0x9C6E20..0x9C6F80) ===")
for m in re.finditer(b"[ -~]{4,120}", data[0x17B150:0x17B900]):
    print(f"  0x{BASE_VA+0x17B150+m.start():08X}: {m.group(0).decode('ascii')!r}")
for m in re.finditer(b"[ -~]{4,120}", data[0x9C6E00:0x9C7000]):
    print(f"  0x{BASE_VA+0x9C6E00+m.start():08X}: {m.group(0).decode('ascii')!r}")

print("\n=== 7. KERNEL_IMG AT+ COMMAND COUNT CHECK ===")
if os.path.exists(KRN_PATH):
    with open(KRN_PATH, "rb") as f:
        kdata = f.read()
    kat = sorted(set(m.group(0).decode("ascii") for m in re.finditer(b"AT\\+[A-Z0-9_\\^]{2,20}", kdata)))
    print(f"KERNEL_IMG AT+ distinct commands: {len(kat)}, sample: {kat[:45]}")
