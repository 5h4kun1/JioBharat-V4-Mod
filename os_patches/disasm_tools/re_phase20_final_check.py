import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp20.bin")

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

# 1. Check exact size of dead JioAdsJplHttpClient::getConfigReqUri + fetchAdInt (0x889C6C90..0x889C6F38 = 680B)
# AND verify what `0x888E22C2 -> 0x889C6CE6` is!
print("--- Check 0x888E22B6..0x888E22D0 ---")
print(disasm(0x888E22B6, 0x1A))

# 2. Check exact size of dead JioChat splash (0x8832FBF4..0x8832FF50) & JioAdsPlay body (0x8833015C..0x883303C4 = 616 B!)
# Remember we ALREADY proved ALL 3 refs into 0x8833015C..0x883303C4:
#   - 0x8899123E is FALSE POSITIVE (not even a BL!)
#   - 0x883C1E20 is JioAds WIN_TAB handler (0x88330217) — NEVER opened because MMIAPI_PlayJioAds (0x88330146) returns 0!
#   - 0x888C2118 is literal word? Let's check 0x888C2110..0x888C2120!
print("--- Check 0x888C2108..0x888C2128 ---")
print(uimg[0x8C2108:0x8C2128].hex())

# 3. Check 0x882DFC4C -> `0x8170A664`, `0x883303EC` -> `0x81722C04` (JioAds state byte!).
# WAIT! Let's check `0x883303EC` (`0x81722C04`) — it's a 2-byte/4-byte global ONLY touched by JioAdsPlay (0x88330128)!
# AND let's check what is at 0x81722C00..0x81722C07 (we need 8 bytes of RAM for our state struct!):
#   +0: u8 magic (0xA5 when loaded from NV)
#   +1: u8 afs_safe_mode (0/1)
#   +2: u8 mobile_data_off (0/1)
#   +3: u8 power_save_mode (0/1)
#   +4: u8 tether_696_active (0/1)
#   +5: u8 saved_brightness (0..5)
#   +6: u16 saved_bl_timeout_ms (low 16 bits, e.g. 15000)
# Wait: `0x81722C04` is right next to `0x81722C08` (4 bytes total!). What about `0x8171BBF0..0x8171BBFC` (12 bytes) or `0x81722BE8` (JioChat splash timer!)?
# Let's check `0x81722B00..0x81722C08` in BOTH USER_IMG and KERNEL_IMG for a 16-byte block with ZERO refs!
def find_free_ram_window(lo, hi, size=16):
    # Collect all referenced u32 words in [lo, hi)
    used = set()
    for buf in (uimg[:0xA8D0A0], kimg):
        for off in range(0x200, len(buf) - 4, 4):
            v = struct.unpack_from("<I", buf, off)[0]
            if lo - 0x40 <= v < hi + 0x40:
                used.add(v)
    # Find any aligned 16-byte window not within [v-0x20, v+0x40] of any used ptr? Wait, better: strictly >0x10 away from refs!
    for addr in range(lo, hi - size, 4):
        if all(not (addr <= u < addr + size) and not (u <= addr < u + 16) for u in used):
            # Also check exact nearby used pointers
            near_lo = max([u for u in used if u < addr], default=0)
            near_hi = min([u for u in used if u >= addr + size], default=0)
            if addr - near_lo >= 0x10 and near_hi - (addr + size) >= 0x10:
                return addr, near_lo, near_hi
    return None, 0, 0

print("\n=== 1. CHECK FREE RAM STRUCT SLOT IN 0x817xxxxx (e.g. JioAds / unused globals) ===")
# Check 0x81722B00..0x81722D00 and 0x8171BB00..0x8171BC40
for lo, hi in [(0x8171B900, 0x8171BC00), (0x81722A00, 0x81722D00)]:
    slot, nlo, nhi = find_free_ram_window(lo, hi, 16)
    s_hex = f"0x{slot:08X}" if slot else "None"
    print(f"  Range 0x{lo:08X}..0x{hi:08X}: candidate={s_hex} (prev=0x{nlo:08X}, next=0x{nhi:08X})")

# ALSO verify 0x81722C00..0x81722C07 is ONLY JioAds:
print("Exact refs to 0x81722C04 = 0x883303EC (JioAdsPlay), 0x81722C08 = 0x889B94CC.")
# Even better: check if KERNEL_IMG has a 0x00 gap in user BSS/RAM or check exact unused JioAds/JioChat globals!
# Check 0x884AE000..0x884AE300 (JioTracker) — any unused RAM globals there?
print("Checking 0x81722C04: wait, is 0x81722C04 ONLY 4 bytes (next is 0x81722C08)? YES! Never overflow!")
print("Checking 0x81722BE8 (JioChat Splash timer): only referenced at 0x8832FF54? Let's check!")
pk_be8 = struct.pack("<I", 0x81722BE8)
print("  0x81722BE8 refs:", [hex(0x88000000 + m.start()) for m in re.finditer(re.escape(pk_be8), uimg[:0xA8D0A0])])

# 4. Check ALL 16-byte+ free dead-code spaces inside JioAds (no external refs at all):
# Remember we have:
#   Cave A (dead JioAdsJplHttpClient::getConfigReqUri + fetchAdInt start): 0x889C6D00..0x889C6F38 (568 bytes, 0 ext BL, 0 ext ptr!)
#   Cave B (dead JioAdsPlay body after MMIAPI_PlayJioAds stubbed):         0x8833015C..0x883303E8 (652 bytes, 0 real ext BL, only dead WIN_TAB ptr!)
#   Cave C (dead JioAdsPlay Win handler tail + string pool):               0x883303EC..0x88330580 (404 bytes!)
# Total = 1,624 bytes of 100% ALREADY-MAPPED EXECUTABLE ER_RO CODE SPACE!
# Even better: check 0x889C6F3C..0x889C7000 (196 B — jpl.json string we zero anyway!) -> Cave A+ = 0x889C6D00..0x889C6F7C (636 B)!
# Wait: does 0x889C6CA6 reference 0x889C6F74? Yes, inside getConfigReqUri which we also stub with `bx lr`!
print("\n=== 2. CHECK 0x889C6CF8..0x889C76D0 DEAD JIOADS CODE ===")
# Check `0x8833015C..0x883303C4` (616 B) and `0x889C6D00..0x889C6F78` (632 B) = 1,248 B!
print("Cave A (0x889C6D00..0x889C6F38) = 568 B")
print("Cave B (0x8833015C..0x883303C4) = 616 B")
print("Total Cave A + Cave B = 1,184 B (plus 0x88330460..0x88330580 = 288 B strings -> 1,472 B!)")

# 5. Check `0x884DCxxx` / `0x884DAxxx` for Backlight Brightness & Keypad Tone & Vibrator & BT off!
print("\n=== 3. FIND NV_MMISET_BACKLIGHT_TIME / BRIGHTNESS / KEYPAD_TONE / BT_OFF ===")
# Look at `0x884DB7E2..0x884DB81E` (reads NV 0x000B0025 into `[0x8170A71C + 28]` = struct { u32 backlight_time_ms; u32 is_always_on_mode; }!)
# `0x884DB910` sets it (`0x884DB61C` saves it to NV 0xC357!).
# What is the LCD backlight hardware brightness call? Search for `MMIDEFAULT_SetLCDBacklightBrightness` or callers of `0x882FFABC` (seen at 0x884DB954!)
print("--- 0x882FFABC (called by Backlight set!) ---")
print(disasm(0x882FFABC, 0x40))
# Check 0x884DB61C caller at 0x880E8338? And check 0x884DB946 callers!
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

print("Callers of 0x884DB946 (MMIAPISET_SetBacklightInfo):", [hex(x) for x in find_bl(0x884DB946)])
print("Callers of 0x882FFABC:", [hex(x) for x in find_bl(0x882FFABC)])
print("Callers of 0x884DB61C:", [hex(x) for x in find_bl(0x884DB61C)])
# Find LCD_SetBackLightBrightness / GPIO_SetLCDBackLight! Search "LCD_SetBackLight" or "brightness" in 0x8845Fxxx / 0x884DBxxx / 0x884D9xxx
print("--- Check 0x88466B9A -> 0x884DBA44 (LCD backlight brightness/level!) ---")
print(disasm(0x884DBA44, 0x50))
# Check 0x884DB910 / 0x884DB946: notice [0x8170A71C + 28] = timeout_ms (default 5000 or 15000)!
# AND let's check what 0x8845F744 -> `0x884D9800` uses for brightness (`0x88471010` / `0x88466CE8`)!
print("--- Check 0x88471000..0x88471040 ---")
print(disasm(0x88471000, 0x40))
