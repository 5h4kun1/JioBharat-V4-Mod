import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp18.bin")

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

print("=== 1. VERIFY `0x8895C27E` SetGPRSSwitchStatus ARGUMENT VALUE!! ===")
# Look at `0x884330FA..0x8843312E`:
#   0x8843310A: movs r0, #0; bl SetGPRSSwitchStatus -> calls SetGPRSSwitchStatus(0) AFTER 0x880DB0B8 (GPRS_DETACH?!) -> SO 0 = ON, 1 = OFF!
# Look at `0x8895C2A2..0x8895C2DC`:
#   When r1 == 1: writes [0x8171B11C + 1] = 1 (s_gprs_turned_off = 1 -> OFF!), calls 0x884b6216 / 0x884b5ea0 (Deactive all PDP?)
#   When r1 == 0: writes [0x8171B11C + 1] = 0 (s_gprs_turned_off = 0 -> ON!), calls 0x884b624e / 0x88953ec2!
# ALSO verify `0x8895E1BC` (isGPRSSwitchedOff) returns `[0x8171B11C + 1]`!
print("WAIT! Confirmed: in SetGPRSSwitchStatus(status): 0 = GPRS ON, 1 = GPRS OFF!")
print("  Let's double check 0x88921602: calls SetGPRSSwitchStatus(0) right after 0x8895E1CC (enable!).")
print("  And 0x884B5EA0 is called when status==1 (OFF) — let's disasm 0x884B5EA0!")
print(disasm(0x884B5EA0, 0x38))

print("\n=== 2. FIND EXACT SAFE FREE 0x0000 CODE CAVE >= 2.5 KB OR DEAD JIOADS/JIOPHOTOS CODE ===")
# We know 0x8833015C..0x883303E8 is 652 bytes of DEAD JioAdsPlay body (MMIAPI_PlayJioAds stubbed!).
# AND 0x889C6C90..0x889C6F38 is 680 bytes of DEAD JioAdsJplHttpClient::getConfigReqUri + tail (jpl.json killed)!
# AND let's check ALL functions inside JioAds (0x8833015C..0x883303E8, 0x889C6C90..0x889C6F38, 0x883BFEA8..0x883C067C)!
# Wait: 0x883BFEA8..0x883C067C is 2,004 bytes of pure 0x00 inside ER_RO .constdata/.rodata! Wait — is 0x883BFEA8 in a .rodata page or RW/X? On UMS9117, USER_IMG is mapped flat RWX or RX in LPDDR2! Even safer: put ALL EXECUTABLE CODE in dead JioAdsPlay/JioAdsJplHttpClient/JioCinema **executable code** sections!
# Let's check 0x88105A62..0x88105C80 or 0x8833015C..0x883303EA (654 B) + 0x889C6C90..0x889C76D0 (2,624 B!)!
# Let's check `0x889C6CF8..0x889C76D0` -> wait: earlier `find_code_bl_into` returned ONLY `[('0x882f5226', '0x889c724e'), ('0x889c774a', '0x889c6fb4')]` — and we JUST saw `0x882F5226` was a FALSE POSITIVE (inside data/string/assert!)! Let's check `0x889C774A`!
print("--- Check 0x889C7740..0x889C7754 ---")
print(disasm(0x889C7740, 0x14))
# Also check 0x889C6F7C..0x889C7000 and 0x889C76C0..0x889C7720
# What is the TOTAL contiguous code size of JioAdsJplHttpClient::fetchAdInt (`0x889C6CF8..0x889C76CE`)? 2,518 bytes!
# Better: verify ALL callers of `0x889C6C90..0x889C76CE` excluding itself, and check `0x8833015C..0x883303EA` (654 bytes)!
# WAIT: Also check `0x889C6D00..0x889C6F38` (568 bytes) + `0x8833015C..0x883303E8` (652 bytes) = 1,220 bytes, OR `0x889C7000..0x889C739C` (924 bytes) + `0x889C6D00..0x889C6F38` (568 bytes) = 1,492 bytes!
# Even better! Put `0x8833015C..0x883303E8` (652 B) -> our core hooks + state/helpers, OR check `0x889C6C90..0x889C76CE`!
# WAIT: Let's find the exact caller of `0x889C774A` (JioAds caller function) — it's inside `JioAdsJplHttpClient.cxx`!
print("--- Check 0x883303E0..0x88330460 (end of JioAdsPlay fn) ---")
print(disasm(0x883303C0, 0x40))

print("\n=== 3. FIND POWER SAVING / BACKLIGHT NV & BRIGHTNESS SETTERS (`0x884DB61C` & `0x884DB694` & `MMISET_BACKLIGHT_TIME`) ===")
print("--- 0x884DB61C (NV write backlight?) ---")
print(disasm(0x884DB61C, 0x40))
print("--- 0x884DB694 (NV read backlight?) ---")
print(disasm(0x884DB694, 0x40))
# Check 0x884DB500..0x884DB61C to find SetBacklightLevel / SetBacklightTime / SetLcdContrast / SetKeypadBacklight!
print("--- Search for `LCD_SetBackLight` or `CHNG_FREQ` or `MMIAPISET_GetCurrentContrast` via callers of 0x884DB984 ---")
def find_bl(target_va):
    t_off = (target_va & ~1) - 0x88000000
    hits = []
    for r0, r1 in [(0x000200, 0x1B6000), (0x200000, 0x3A0000), (0x400000, 0x5A0000), (0x880000, 0xA16000)]:
        for off in range(r0, r1 - 4, 2):
            hw1 = uimg[off] | (uimg[off+1] << 8)
            if (hw1 & 0xF800) != 0xF000: continue
            hw2 = uimg[off+2] | (uimg[off+3] << 8)
            if (hw2 & 0xD000) not in (0xD000, 0xC000): continue
            S = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF; J1 = (hw2 >> 13) & 1; J2 = (hw2 >> 11) & 1; imm11 = hw2 & 0x7FF
            I1 = (~(J1 ^ S)) & 1; I2 = (~(J2 ^ S)) & 1
            imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
            if S: imm25 -= (1 << 25)
            if off + 4 + imm25 == t_off:
                hits.append(0x88000000 + off)
    return hits

print("Callers of 0x884DB61C:", [hex(x) for x in find_bl(0x884DB61C)])
print("Callers of 0x884DB694:", [hex(x) for x in find_bl(0x884DB694)])
print("Callers of 0x884DB984:", [hex(x) for x in find_bl(0x884DB984)])
print("Callers of 0x880E801A:", [hex(x) for x in find_bl(0x880E801A)])
# Disassemble 0x884DB61C caller(s) — wait, also check `0x8845F744` (called by Backlight win!) and `0x8845F7AC` (callback!)
print("--- 0x8845F744 (Set Backlight Win Action!) ---")
print(disasm(0x8845F744, 0x50))

print("\n=== 4. CHECK 0x8838ABF8 (MainMenu Init) & `0x8813DFD0` & `0x885BCB90` ===")
print("--- 0x8813DC6C (linked-list append used by MainMenu!) ---")
print(disasm(0x8813DC6C, 0x38))
print("--- 0x8813E002..0x8813E04E already proven: loops i=0..18 (0x13) over 0x885BCB90! ---")
print("  And 0x8813DF70 loops i=0..18 (0x13) over 0x885BCB90!")
print("  And 0x8813DF04 loops i=0..18 (0x13) over 0x885BCB90!")
# Check ALL 19 items' exact `id` and `fn_ptr`:
# [0] 0x13 Call Log       (0x8897894A mmicl_wintab.c)      -> KEEP
# [1] 0x07 Contacts       (0x888B0D52 mmipb_export.c)      -> KEEP
# [2] 0x05 Messages       (0x88287BEE)                     -> KEEP
# [3] 0xA4 JioTV          (0x8811D770)                     -> REMOVE
# [4] 0xA2 JioCinema      (0x88105A62)                     -> REMOVE
# [5] 0xA7 JioCloud       (0x882EDF3C)                     -> REMOVE
# [6] 0xA8 JioKidsMode    (0x88924176)                     -> REMOVE
# [7] 0xA5 JioChat/OTA?   (0x8811B9DA mmiota_wintable.c)   -> REMOVE? Let's verify 0x8811B9DA / 0x8832FF20!
# [8] 0xA6 JioPhotos      (0x882EDCD6)                     -> REMOVE
# [9] 0xA1 JioSaavn       (0x88141602)                     -> REMOVE
# [10] 0xA3 JioPay        (0x889A19BE)                     -> REMOVE
# [11] 0x02 Settings      (0x8814021C -> 0x883AC2F8)       -> KEEP
# [12] 0x03 Extras/Tools  (0x88140226 -> 0x883AC2C0)       -> KEEP
# [13] 0x2B Files         (0x881559E2 mmifmm)              -> KEEP
# [14] 0x9A Browser       (0x8898C7A0 -> MMIAPIBROWSER)    -> REMOVE (user explicitly said NO Browser on Main Menu!)
# [15] 0x01 Multimedia    (0x88140214 -> 0x883AC334)       -> KEEP
# [16] 0x22 Clock/Alarm   (0x882D97B2)                     -> KEEP
# [17] 0x29 Camera        (0x88101322 MMIAPIDC_OpenPhoto)  -> KEEP
# [18] 0x83 FM Radio      (0x884741E8)                     -> KEEP
# WAIT A SECOND! Verify id=0xA5 (0x8832FF20) AND check if `s_mainmenu_list_info` or `0x885BCB90` item count (19 -> 11) is checked anywhere else (e.g. `0x8813DFD0`, `0x8813DF70`, `0x8813DF04`)!
print("--- Verify id=0xA5 (0x8832FF20) & id=0x01/0x02/0x03 ---")
print(disasm(0x8832FF20, 0x30))
print("All occurrences of 0x13 as movs/cmp near 0x8813DF00..0x8813E050: at 0x8813df1c, 0x8813df74, 0x8813dfda, 0x8813dfea!")
# Also check 0x884AC8E0 (called by 0x8813E012 — probably JioKidsMode whitelist check!)
print("--- 0x884AC8E0 (filter func in MainMenu init) ---")
print(disasm(0x884AC8E0, 0x40))
