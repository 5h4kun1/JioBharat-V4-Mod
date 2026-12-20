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

def read_cstr(off, max_len=140):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("latin1", errors="replace")

def disasm_at(file_off, size=0x120):
    tmp = os.path.join(OUT_DIR, "_tmp_chk4.bin")
    with open(tmp, "wb") as f:
        f.write(data[file_off:file_off + size])
    va = BASE_VA + file_off
    cmd = [
        OBJDUMP, "-D", "-b", "binary", "-m", "arm",
        f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp
    ]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    return "\n".join(ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln))

print("=== 1. LITERALS AT 0x88117220..0x88117260 & BROWSER VTABLES ===")
for off in range(0x117220, 0x117260, 4):
    val = struct.unpack_from("<I", data, off)[0]
    print(f"  0x{BASE_VA+off:08X}: 0x{val:08X} str={read_cstr(val-BASE_VA, 80) if 0x88000200<=val<=0x88A8D000 else ''!r}")

# Check around 0x881C1400..0x881C1480 (where 0x88054E8D OperaMini_Entry was found!)
print("\n=== 2. OPERAMINI & DORADO VTABLE AT 0x881C1400..0x881C1490 ===")
for off in range(0x1C13E0, 0x1C14A0, 4):
    val = struct.unpack_from("<I", data, off)[0]
    print(f"  0x{BASE_VA+off:08X}: 0x{val:08X}")
# Search pointers to 0x881C1420 (OperaMini vtable) across USER_IMG!
for target in [0x881C1420, 0x881C141C, 0x881C1424]:
    hits = [BASE_VA + p for p in range(0, len(data)-4, 4) if struct.unpack_from("<I", data, p)[0] == target]
    if hits:
        print(f"  Refs to 0x{target:08X}: {[hex(h) for h in hits]}")
        for h in hits:
            print("  Disasm near ref:", disasm_at(max(0x200, (h - BASE_VA) - 0x60), 0xA0))

print("\n=== 3. DEFAULT BROWSER SELECTOR 0x8896FC50..0x8896FD60 ===")
print(disasm_at(0x96FC50, 0x110))

print("\n=== 4. FILE MANAGER CALLER 0x8805A840..0x8805A8B0 (mmifmm_app.c) ===")
print(disasm_at(0x05A840, 0x80))

print("\n=== 5. SMS URL CALLER 0x885077F0..0x88507910 (mmisms_showsmswin.c) ===")
print(disasm_at(0x5077F0, 0x120))

print("\n=== 6. MAINMENU DATA CALLER 0x8813FED0..0x8813FF60 (mmi_mainmenu_data.c) ===")
print(disasm_at(0x13FED0, 0x90))
# Check references to 0x8813FF01..0x8813FF0B (wrapper function in mmi_mainmenu_data.c!)
for off in range(0x13FED0, 0x13FF20, 2):
    va = BASE_VA + off + 1
    hits = [BASE_VA + p for p in range(0, len(data)-4, 4) if struct.unpack_from("<I", data, p)[0] == va]
    if hits:
        print(f"  Mainmenu wrapper 0x{va:08X} referenced in table at: {[hex(h) for h in hits]}")
        for h in hits:
            # dump surrounding mainmenu table entries!
            base_tbl = max(0x200, (h - BASE_VA) - 0x80)
            print(f"  Table around 0x{h:08X}:")
            for t in range(base_tbl, base_tbl + 0x140, 4):
                w = struct.unpack_from("<I", data, t)[0]
                print(f"    0x{BASE_VA+t:08X}: 0x{w:08X}")

print("\n=== 7. MMIAPI_PlayJioAds PROLOGUE & CALLERS (0x88330490..0x88330530 & 0x88330100..0x88330220) ===")
# Find where 0x883304E0 ('JIOADSLOG: MMIAPI_PlayJioAds()...') is referenced!
for off in range(0x330000, 0x330900, 2):
    # check adr or ldr referencing 0x883304E0
    val32 = struct.unpack_from("<I", data, off)[0] if off % 4 == 0 else 0
    if val32 == 0x883304E0:
        print(f"  Literal ptr to 0x883304E0 at 0x{BASE_VA+off:08X}")
print(disasm_at(0x3300E0, 0x140))
