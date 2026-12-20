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

def read_cstr(off, max_len=140):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("latin1", errors="replace")

def disasm_at(file_off, size=0x200):
    tmp = os.path.join(OUT_DIR, "_tmp_chk3.bin")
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
    target_off = (target_va & ~1) - BASE_VA
    callers = []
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
        if off + 4 + imm25 == target_off:
            callers.append(BASE_VA + off)
    return callers

def find_nearest_cfile(va):
    off = va - BASE_VA
    window = data[max(0, off-0x2000):min(len(data), off+0x2000)]
    cfiles = re.findall(b"[A-Za-z0-9_/\\\\.-]{3,60}\\.(?:c|cxx|cpp)\\x00", window)
    return [c[:-1].decode("ascii", "ignore") for c in dict.fromkeys(cfiles)][:4]

print("=== 1. DISASM 0x88116F20..0x88117080 (MMIAPIBROWSER_Entry!) ===")
print(disasm_at(0x116F20, 0x160))
for off in range(0x116F20, 0x117100, 4):
    val = struct.unpack_from("<I", data, off)[0]
    if 0x88000200 <= val <= 0x88A8D000:
        print(f"  lit 0x{BASE_VA+off:08X} -> 0x{val:08X}: {read_cstr(val-BASE_VA, 80)!r}")

print("\n=== 2. DISASM 0x88054D80..0x88054F80 (OperaMini_Entry!) ===")
print(disasm_at(0x054D80, 0x200))

print("\n=== 3. ALL CALLERS OF 0x88116F38 (MMIAPIBROWSER_Entry) ===")
callers_116f38 = scan_thumb_bl_callers(0x88116F38)
print(f"Callers of 0x88116F38 ({len(callers_116f38)}):")
for c in callers_116f38:
    print(f"  0x{c:08X} near {find_nearest_cfile(c)}")

# Find exact entry of OperaMini_Entry (look for adr referencing 0x88055140)
print("\n=== 4. FIND FUNCTION REFERENCING 0x88055140 ('OperaMini_Entry...') ===")
# Check function table pointers near 0x054D00..0x055100
for off in range(0x054C00, 0x055100, 2):
    # look for push / stmdb prologue
    hw = struct.unpack_from("<H", data, off)[0]
    if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
        va = BASE_VA + off + 1
        ptr_hits = [BASE_VA + p for p in range(0, len(data)-4, 4) if struct.unpack_from("<I", data, p)[0] == va]
        bl_hits = []
        if ptr_hits:
            print(f"  Func ptr ref to 0x{va:08X}: {[hex(x) for x in ptr_hits[:8]]} near {[find_nearest_cfile(x) for x in ptr_hits[:3]]}")

print("\n=== 5. MMIAPI_PlayJioAds ENTRY (0x883301A0..0x883304C0) ===")
print(disasm_at(0x3301A0, 0x160))
# Check callers of MMIAPI_PlayJioAds once we spot prologue, let's check all prologues in 0x3301A0..0x330340
for off in range(0x330180, 0x330340, 2):
    hw = struct.unpack_from("<H", data, off)[0]
    if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
        cs = scan_thumb_bl_callers(BASE_VA + off)
        if cs:
            print(f"  Prologue 0x{BASE_VA+off:08X} has BL callers: {[hex(x) for x in cs]} near {[find_nearest_cfile(x) for x in cs]}")

print("\n=== 6. ENGINEERING MENU (*#*#0574#*#*) ITEMS AROUND mmieng_menutable.c ===")
for m in re.finditer(b"[ -~]{4,80}", data):
    s = m.group(0)
    if b"mmieng_" in s:
        print(f"  0x{BASE_VA+m.start():08X}: {s.decode('ascii')!r}")

# Check ASCII menu strings near mmieng_menutable or 0xA16A00..0xA18000
print("Strings in 0xA16700..0xA18200:")
for m in re.finditer(b"[ -~]{4,80}", data[0xA16700:0xA18200]):
    s = m.group(0).decode("ascii")
    print(f"  0x{BASE_VA+0xA16700+m.start():08X}: {s!r}")

print("\n=== 7. KERNEL_IMG SPREADTRUM ATC (+CMD) TABLE ===")
if os.path.exists(KRN_PATH):
    with open(KRN_PATH, "rb") as f:
        kdata = f.read()
    plus_cmds = sorted(set(m.group(0)[:-1].decode("ascii") for m in re.finditer(b"(?<=\\x00)[\\+\\^][A-Z][A-Z0-9_]{2,18}\\x00", kdata)))
    print(f"KERNEL_IMG +CMD / ^CMD count: {len(plus_cmds)}")
    print("Sample 120:", plus_cmds[:120])
    sp_cmds = [c for c in plus_cmds if c.startswith("+SP") or "LOG" in c or "ENG" in c or "DIAG" in c or "NV" in c or "USB" in c]
    print("Spreadtrum/Eng/Log/NV AT cmds:", sp_cmds[:80])
