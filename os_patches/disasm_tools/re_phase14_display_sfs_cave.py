import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp14.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()

def disasm(start_va, size):
    off = start_va - 0x88000000
    with open(TMP_BIN, "wb") as f:
        f.write(uimg[off:off + size])
    cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{start_va:08X}", "-Mforce-thumb", TMP_BIN]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    lines = []
    for ln in out.splitlines():
        if not re.match(r"^\s*[0-9a-fA-F]{8}:", ln):
            continue
        note = ""
        m = re.search(r"(?:;|\@)\s*\(0x([0-9a-fA-F]+)\)", ln)
        if m:
            lit_va = int(m.group(1), 16)
            l_off = lit_va - 0x88000000
            if 0 <= l_off <= len(uimg) - 4:
                val = struct.unpack_from("<I", uimg, l_off)[0]
                note = f"  ==> [0x{val:08X}]"
                s_off = val - 0x88000000
                if 0x200 <= s_off < len(uimg) - 4:
                    end = uimg.find(b"\x00", s_off, s_off + 96)
                    if end != -1 and end > s_off:
                        raw = uimg[s_off:end]
                        if all(32 <= b < 127 for b in raw):
                            note += f' "{raw.decode()}"'
        lines.append(ln + note)
    return "\n".join(lines)

def find_u32_refs(val):
    pk = struct.pack("<I", val)
    return [0x88000000 + m.start() for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]

print("=== 1. DISASM DISPLAY SETTINGS HANDLERS (0x8845FBCC = Brightness, 0x8845F9EC = Backlight) ===")
print("--- Brightness @ 0x8845FBCC..0x8845FC60 ---")
print(disasm(0x8845FBCC, 0x94))
print("--- Backlight @ 0x8845F9EC..0x8845FA80 ---")
print(disasm(0x8845F9EC, 0x94))

print("\n=== 2. FIND BRIGHTNESS MENU / DISPLAY SETTINGS LIST (0x88A23F60 & 0x88A2436C) ===")
for va in [0x88A24360, 0x88A24378, 0x88A24390]:
    off = va - 0x88000000
    print(f"--- 0x{va:08X} ---")
    for k in range(0, 0x40, 16):
        ws = struct.unpack_from("<4I", uimg, off + k)
        print(f"  0x{va+k:08X}: {ws[0]:08X} {ws[1]:08X} {ws[2]:08X} {ws[3]:08X}")
print("--- Refs to 0x88A24360..0x88A243A0 ---")
for v in range(0x88A24340, 0x88A243B0, 4):
    rs = find_u32_refs(v)
    if rs:
        print(f"  0x{v:08X}: {[hex(x) for x in rs]}")

print("\n=== 3. FIND BACKLIGHT LEVEL SETTER & SFS_CreateFile / ReadFile / WriteFile / CloseFile ===")
# Check 0x880DA..0x880DB veneers called by JioAdsPlay or MMIFMM!
# Remember 0x889C58F8 is "JIOADSLOG: JioAdsJplHttpClient::writeImage2File(): Error %d"
# And MMIAPIFMM_CreateFile is called around "D:/jioads"!
pos_ja = uimg.find(b"writeImage2File", 0, 0xA8D0A0)
print(f"writeImage2File at 0x{0x88000000+pos_ja:08X}")
# Also look at 0x884AE7D0 / 0x8817B86C / 0x88330524 (D:/jioads/endcall.jpg)
for pat in [b"MMIAPIFMM_CreateFile", b"SFS_WriteFile", b"SFS_ReadFile", b"MMIFILE_CreateFile"]:
    p = uimg.find(pat, 0, 0xA8D0A0)
    if p != -1:
        end = uimg.find(b"\x00", p, p + 80)
        print(f"  {pat.decode()} @ 0x{0x88000000+p:08X}: {uimg[p:end]!r}")

# Check MMIAPIFMM_CreateFile callers near 0x885A60D5 (SFS_CreateFile)!
print("--- Strings near 0x885A60C0..0x885A6110 ---")
for m in re.finditer(rb"[ -~]{4,80}\x00", uimg[0x5A60B0:0x5A6120]):
    print(f"  0x{0x885A60B0+m.start():08X}: {m.group(0)[:-1]!r}")

print("\n=== 4. CHECK 0x889C6D00..0x889C7F00 DEAD JIOADS CODE SIZE & CALLERS ===")
# Disassemble 0x889C7040..0x889C70A0 (caller of getConfigReqUri)
print("--- 0x889C7040..0x889C70A0 ---")
print(disasm(0x889C7040, 0x60))
# Check 0x889C7000..0x889C7E00 for any refs from outside 0x889C6000..0x889C8000
print("Check 0x883BFEA8..0x883C067C: exact size =", 0x883C067C - 0x883BFEA8, "bytes")
# Verify 0x883BFEA8..0x883C067C is in ER_RO (between code and constdata of Group 1)
# Check surrounding 0x883BFE70..0x883BFEA8 and 0x883C067C..0x883C06A0!
# Better: check 0x889C6D00..0x889C7900 for executable JioAds code!
print("Check 0x889C5000..0x889C6C80 size =", 0x889C6C80 - 0x889C5000)
# Check callers of 0x88105A62 (JioCinema_Entry), 0x8811D770 (JioTV_Entry) - what's at 0x88105A62..0x88106A00?
print("--- JioCinema dead area 0x88105A62..0x88105AA0 ---")
print(disasm(0x88105A62, 0x3E))
# Find ALL functions inside JioCinema (0x88105A62..0x88106A00) - actually check 0x8833015C..0x883303E8 (652B!)
# Wait: remember kimg had 0x8833038B at 0x17967C — is that just a random instruction/data word in kimg? Let's inspect kimg+0x17966C..0x179690!
print("kimg+0x17966C..0x179690 hex:", kimg[0x17966C:0x179690].hex())
