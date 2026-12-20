import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp17.bin")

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

print("=== 1. VERIFY DEAD JIOADS / JIOCINEMA / JIOTV CODE CAVES (0x0000..0xFFFF) ===")
# Check 0x889C6D00..0x889C6F38 (568B), 0x8833015C..0x883303EA (654B), AND 0x88105A98..0x88105CA0 (520B)
# Also check 0x889C4AC8..0x889C4CE0 (JioAdsJplHttpClient) and 0x889C6CF8..0x889C6F38!
# Check exact callers of 0x88330246 (why did 0x8899123E hit 0x88330246? Maybe a 2-byte false positive inside data? Let's disasm 0x88991238!)
print("--- 0x88991230..0x8899124C ---")
print(disasm(0x88991230, 0x1C))
print("--- 0x882F5218..0x882F5234 ---")
print(disasm(0x882F5218, 0x1C))
print("--- 0x8850CF44..0x8850CF60 ---")
print(disasm(0x8850CF44, 0x1C))

# ALSO check if 0x889C6CF8..0x889C6F38 (576 B) + 0x889C6F3C..0x889C76D0 + 0x889C76D0..0x889C8000 is ALL JioAdsJplHttpClient!
# WAIT: Remember `0x889C6C90` is called by `0x889C7060`, and `0x889C6CF8` is called by `0x889C7054` — both inside JioAdsJplHttpClient!
# Let's check 0x889C6000..0x889C7800: is there a single contiguous >= 2500 B JioAds block?
# Even better: check 0x889C6800..0x889C7000 and 0x8833015C..0x88330500!
# AND check if `0x880DB5E0` (memset), `0x880DB5C0` (memcpy), etc. are reachable from BOTH 0x88330xxx and 0x889C6xxx!
# Note: Thumb-2 BL range is +/- 16 MiB! USER_IMG is only 10.55 MiB (0x88000200..0x88A8D09F), so ANY Thumb-2 BL inside USER_IMG can reach ANY function inside USER_IMG!
print("USER_IMG span = 0x88A8D09F - 0x88000200 = 0x00A8CE9F (< 16 MiB BL range!)")

print("\n=== 2. FIND EXACT CALLERS OF MMIPUB_OpenAlertWinByTextPtr (0x882DF8F6) TO CONFIRM ARG ABI ===")
for cva in [0x8824C1DA, 0x8824EF8C]:
    print(f"--- Caller @ 0x{cva:08X} ---")
    print(disasm(cva - 0x38, 0x44))

print("\n=== 3. FIND EXACT BACKLIGHT LEVEL / TIMEOUT / BRIGHTNESS FUNCTIONS (0x884DB984 & 0x880E801A) ===")
print("--- 0x884DB984 (get backlight timeout!) ---")
print(disasm(0x884DB984, 0x50))
print("--- 0x880E801A (get keypad backlight timeout!) ---")
print(disasm(0x880E801A, 0x30))

# Search for `MMISET_SetLCDBacklight` / `GPIO_SetLCDBacklight` / `MMIAPIBT_Close` / `MMIAPIDEFAULT_SetBackLightBrightness`!
# Look at all functions in 0x884DB900..0x884DBE50 (mmiset_display.c) — find brightness setter!
print("--- 0x884DB780..0x884DB900 (mmiset_display.c) ---")
print(disasm(0x884DB780, 0xA0))

print("\n=== 4. CHECK 0x884DA820..0x884DA888 (MMIDEFAULT_HandleBackLightOver) ===")
# Check 0x880E801A's neighbors & NV items read in `0x884DB984`!
# Also check `0x88921604` (caller of SetGPRSSwitchStatus) to see how Mobile Data UI toggles GPRS!
print("--- 0x889215D0..0x88921620 ---")
print(disasm(0x889215D0, 0x50))
print("--- 0x884330F0..0x88433140 (caller of SetGPRSSwitchStatus!) ---")
print(disasm(0x884330F0, 0x50))

print("\n=== 5. CHECK BOOT INIT: WHERE TO ENFORCE PERSISTED AFS0 / DATA_OFF / POWER_SAVE AT BOOT! ===")
# Check callers of `MMIAPISET_SetFlyMode` or `MMIAPICONNECTION_GetGPRSSwitchStatus` (0x8895B700)!
# Or even better: check `MMI_Main` / `MMIAPP_Init` / `MMIAPICONNECTION_Init` / `MMIAPIENVSET_Init`!
# Actually, hooking `MMIAPICONNECTION_GetGPRSSwitchStatus` / `MMIAPIPDP_Active` / `MMIDEFAULT_StartLcdBackLightTimer` / `MMIDC_OpenDC` / `MMIAPIDC_OpenPhotoWin` / `MMIAPIDC_OpenVideoWin` / `ATC_ProcessAgpsMdtInfoInd` means the persisted state is enforced ON FIRST ACCESS as well as on boot init!
# Let's check `0x8895BA00`? Find a guaranteed once-at-boot init function (e.g., `MMI_ReadNV` / `MMIAPP_Init` / `mainapp.c`!).
p_ma = uimg.find(b"MMIAPP_Init", 0, 0xA8D0A0)
print("MMIAPP_Init hit:", hex(0x88000000+p_ma) if p_ma != -1 else None)
p_jioinit = uimg.find(b"JioCinemas]: MMIAPIJIOCINEMAS_InitModule", 0, 0xA8D0A0)
print("MMIAPIJIOCINEMAS_InitModule str:", hex(0x88000000+p_jioinit) if p_jioinit != -1 else None)
# Check ALL callers of 0x8895B700 (GetGPRSSwitchStatus) or 0x8813DFD0 (Main Menu init)!
def find_bl_callers(target_va):
    t_off = (target_va & ~1) - 0x88000000
    callers = []
    for r0, r1 in [(0x000200, 0x1B6000), (0x200000, 0x3A0000), (0x400000, 0x5A0000), (0x880000, 0xA16000)]:
        for off in range(r0, r1 - 4, 2):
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

print("Callers of GetGPRSSwitchStatus (0x8895B700):", [hex(x) for x in find_bl_callers(0x8895B700)])
print("Callers of isGPRSSwitchedOff (0x8895E1BC):", [hex(x) for x in find_bl_callers(0x8895E1BC)])
print("Callers of MainMenu init 0x8813DFD0:", [hex(x) for x in find_bl_callers(0x8813DFD0)])
