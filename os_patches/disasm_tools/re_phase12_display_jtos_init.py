import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp12.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()

def disasm(buf, start_va, size, base_va=0x88000000):
    off = start_va - base_va
    with open(TMP_BIN, "wb") as f:
        f.write(buf[off:off + size])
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
            l_off = lit_va - base_va
            if 0 <= l_off <= len(buf) - 4:
                val = struct.unpack_from("<I", buf, l_off)[0]
                note = f"  ==> [0x{val:08X}]"
                s_off = val - base_va
                if 0x200 <= s_off < len(buf) - 4:
                    end = buf.find(b"\x00", s_off, s_off + 96)
                    if end != -1 and end > s_off:
                        raw = buf[s_off:end]
                        if all(32 <= b < 127 for b in raw):
                            note += f' "{raw.decode()}"'
        lines.append(ln + note)
    return "\n".join(lines)

print("=== 1. VERIFY MENU ITEMS 0x01, 0x02, 0x03, 0x05, 0x83, 0xA5 BY THEIR WIN_TAB / STRINGS ===")
for name, va in [("id=0x01", 0x883AC334), ("id=0x02", 0x883AC334 - 0x3C), ("id=0x03", 0x883AC334 - 0x74)]:
    off = va - 0x88000000
    print(f"  {name} WIN_TAB @ 0x{va:08X}: {[hex(x) for x in struct.unpack_from('<8I', uimg, off)]}")

# Find all menu tables referencing 0x40000B62 (Display settings) or 0x000B00E1 (Brightness)
print("\n=== 2. FIND EXACT SETTINGS / BACKLIGHT FUNCTIONS & NV ITEMS ===")
# Check 0x881B8410 (CTRL_ID 0x000B00E1 = Screen brightness) and 0x000B00E2 (Backlight)
for ctrl_id in [0x000B00E1, 0x000B00E2, 0x000B00AB, 0x000B00AC]:
    pk = struct.pack("<I", ctrl_id)
    hits = [hex(0x88000000 + m.start()) for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]
    print(f"  CTRL_ID 0x{ctrl_id:08X} refs: {hits[:8]}")

# Search for MMIAPIDEFAULT_SetBackLight / MMIAPISET_SetCurrentContrast / MMISET_SetBacklightTime / MMIAPIBT_TurnOffBT
for pat in [b"MMISET_SET_BACKLIGHT", b"MMISET_SetBacklight", b"MMIAPISET_Set", b"LCD_SetBackLight", b"MMIDEFAULT_TurnOnBackLight", b"MMIAPIBT_", b"s_backlight_level", b"backlight_time"]:
    hits = []
    for m in re.finditer(re.escape(pat), uimg[:0xA8D0A0]):
        end = uimg.find(b"\x00", m.start(), m.start() + 60)
        hits.append((hex(0x88000000 + m.start()), uimg[m.start():end].decode("ascii", "ignore")[:50]))
        if len(hits) >= 5:
            break
    if hits:
        print(f"  {pat.decode()}: {hits}")

# Disassemble Display Settings Window around 0x884DBE54 ("mmiset_display.c")
print("\n--- Check MMISET Display / Backlight functions near 0x884DB900..0x884DBE54 ---")
# Find "brightness" or "contrast" strings in 0x884D0000..0x884E0000
for m in re.finditer(rb"[ -~]*(?:backlight|bright|contrast|power.?sav|sleep)[ -~]*\x00", uimg[0x4D0000:0x4E5000], re.I):
    s = m.group(0)[:-1].decode("ascii", "ignore")
    if len(s) < 90:
        print(f"  0x{0x884D0000+m.start():08X}: {s!r}")

print("\n=== 3. CHECK ALL REFERENCES TO 0x884C4xxx / 0x88924xxx / 0x882F890C (JTOS / LwM2M / FindMyDevice) ===")
for lbl, sub in [
    ("jlwm2m_entry", b"jlwm2m.c"),
    ("jio_kidsmode_fmd", b"jio_kidsmode_findmydevice.c"),
    ("jtos_loc", b"jtos_telemetry_location"),
    ("jtos_http_init", b"[KIDSMODE_APP] jtos_telemetry_http_init"),
    ("jioads_init", b"JIOADSLOG: JioAdsMngr::getInstance"),
]:
    pos = uimg.find(sub, 0, 0xA8D0A0)
    if pos != -1:
        va = 0x88000000 + pos
        print(f"  {lbl}: 0x{va:08X} -> nearby strings:")
        # search backwards/forwards for ADR
        for off in range(max(0x200, pos - 0x800), min(0xA8D0A0, pos + 0x800), 2):
            hw = struct.unpack_from("<H", uimg, off)[0]
            if 0xA000 <= hw <= 0xA7FF:
                t = ((0x88000000 + off + 4) & ~3) + ((hw & 0xFF) << 2)
                if t == va:
                    print(f"    ADR at 0x{0x88000000+off:08X}")
            elif (hw & 0xFBEF) in (0xF20F, 0xF2AF):
                hw2 = struct.unpack_from("<H", uimg, off + 2)[0]
                imm12 = (((hw >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
                pc = (0x88000000 + off + 4) & ~3
                t = pc + imm12 if (hw & 0xFBEF) == 0xF20F else pc - imm12
                if t == va:
                    print(f"    SUBW/ADDW at 0x{0x88000000+off:08X}")

print("\n=== 4. INSPECT MMISWITCH / POWER-ON INIT (MMIAPP_InitModule / JioApps init) & 0x8833015C..0x88330460 ===")
# Check 0x8833015C..0x88330460 for byte size & exact boundaries
print("Size of dead JioAdsPlay body (0x8833015C..0x88330460):", 0x88330460 - 0x8833015C, "bytes")
# Also check 0x889C6D00..0x889C6F70 (dead JioAds HTTP client!) and 0x883305B0..0x88330750
# WAIT! Check ALL callers of 0x889C6C90 (getConfigReqUri)!
def find_bl_callers(target_va):
    t_off = (target_va & ~1) - 0x88000000
    callers = []
    for off in range(0x200, 0xA8D0A0 - 4, 2):
        hw1 = uimg[off] | (uimg[off+1] << 8)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = uimg[off+2] | (uimg[off+3] << 8)
        if (hw2 & 0xD000) not in (0xD000, 0xC000):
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
        if off + 4 + imm25 == t_off:
            callers.append(0x88000000 + off)
    return callers

print("BL callers of 0x889C6C90 (getConfigReqUri):", [hex(x) for x in find_bl_callers(0x889C6C90)])
print("BL callers of 0x88333416 (JioAds get count/ready):", [hex(x) for x in find_bl_callers(0x88333416)])
print("BL callers of 0x883333D0 (JioAds get count/ready call end):", [hex(x) for x in find_bl_callers(0x883333D0)])
# Check how big the ER_RO region around 0x8833015C..0x88330600 is, and check if 0x883BFEA8..0x883C067C is in ER_RO RW/RO data!
print("Check 0x883BFEA8 neighbors: 0x883BFE70..0x883BFEB0 hex:", uimg[0x3BFE70:0x3BFEB0].hex())
print("Check 0x883C0670..0x883C06A0 hex:", uimg[0x3C0670:0x3C06A0].hex())
print("Check 0x883C1E1C (JioAds WIN_TAB):", [hex(x) for x in struct.unpack_from("<4I", uimg, 0x3C1E1C)])

print("\n=== 5. CHECK BOOT INIT CALLERS (e.g. MMIAPP_Init / mainapp.c) & MMIAPIUSBSHARE ===")
# Check `0x884B5DE4` (MMIAPIPDP_Deactive)
print("--- MMIAPIPDP_Deactive @ 0x884B5DE4..0x884B5E30 ---")
print(disasm(uimg, 0x884B5DE4, 0x4C))
# Check 0x88447D34 (MMIUDISK plug-in) - print first 0x80 bytes
print("--- MMIUDISK plug-in @ 0x88447D34..0x88447DB4 ---")
print(disasm(uimg, 0x88447D34, 0x80))
