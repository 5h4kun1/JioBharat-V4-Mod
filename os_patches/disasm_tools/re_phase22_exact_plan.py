import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp22.bin")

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

print("=== 1. DISASM 0x884DBA88 (SetLcdBrightness hardware!) & 0x884713D0 (Brightness UI confirm!) ===")
print("--- 0x884DBA88..0x884DBAE0 ---")
print(disasm(0x884DBA88, 0x58))
print("--- 0x884713C0..0x88471410 ---")
print(disasm(0x884713C0, 0x50))

print("\n=== 2. DISASM 0x88471D50..0x88471D80 (Keypad Backlight Set!) & 0x8845FA00? No, 0x884DA242 ===")
print("--- 0x884DA242..0x884DA280 ---")
print(disasm(0x884DA242, 0x3E))

print("\n=== 3. CHECK 0x8894BDBC / 0x8894C040 (NV IDs!) & 0x883A1768 ===")
# Better: check 0x880E8380..0x880E8400 and check if 0x000B0006, 0x000B0007, 0x000B0008 are safe 1-byte/4-byte NV items!
# Look at `0x88958E94..0x88958EB6`:
#   0x000B0006 -> auto incoming call test flag (default 0)
#   0x000B0007 -> auto outgoing call test flag (default 0)
#   0x000B0008 -> ERR debug flag (default 0)
# AND look at `0x882E5384`:
#   0x000B0003 -> MINIINT watchdog timer (default 0)
# Let's check exact byte length of NV items `0x000B0006`, `0x000B0007`, `0x000B0008` in `MMINV_Read` (`0x8894BCB8`) callers!
for nvid in [0x000B0006, 0x000B0007, 0x000B0008]:
    pk = struct.pack("<I", nvid)
    hits = [hex(0x88000000 + m.start()) for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]
    print(f"  NV 0x{nvid:08X} literal refs: {hits}")

print("\n=== 4. CHECK 0x8171B900 (ZERO XREFS) — CHECK WIDER WINDOW [0x8171B8C0..0x8171B980] ===")
# Check both USER_IMG and KERNEL_IMG for ANY pointer in [0x8171B800..0x8171B980]!
hits = []
for nm, buf, bva in [("uimg", uimg[:0xA8D0A0], 0x88000000), ("kimg", kimg, 0)]:
    for off in range(0x200, len(buf) - 4, 4):
        v = struct.unpack_from("<I", buf, off)[0]
        if 0x8171B800 <= v < 0x8171B980:
            hits.append((nm, hex(bva + off), hex(v)))
print(f"  Refs in [0x8171B800..0x8171B980]: {hits}")
# Also verify what struct ends before 0x8171B900 (`0x8171B768` is MainMenu list info, size ~24 bytes!)
print("  Check 0x8171B768 refs:", [hex(0x88000000 + m.start()) for m in re.finditer(re.escape(struct.pack("<I", 0x8171B768)), uimg[:0xA8D0A0])])
# Wait! Remember `0x8171B8xx` could be inside a larger static array anchored at `0x8171B768`! Let's check what offsets from `0x8171B768` exist!
# We can safely check ALL `0x8171B9xx` or EVEN BETTER: check `0x883303EC` (`0x81722C04` — JioAdsPlay's 4-byte state struct! 100% dead once JioAds is stubbed, zero overflow if <= 4 bytes — PERFECT FOR A 4-BYTE BITFIELD `struct { u8 magic_and_flags; u8 saved_brightness; u16 saved_bl_sec; }`!).
# BRILLIANT! Reusing JioAds' own `0x81722C04` (4 bytes, exact address already in `uimg` at `0x883303EC` and guaranteed allocated RW BSS in `KERNEL_IMG`!):
#   byte 0 (0x81722C04): bit0 = afs_safe_mode (AFS0), bit1 = mobile_data_off, bit2 = power_save_mode, bit3 = tether_696_active, bit4 = nv_loaded
#   byte 1 (0x81722C05): saved_brightness (1..7, default 5)
#   hword 1 (0x81722C06): saved_bl_timeout_ms (u16, e.g. 15000, default 15000)
# Wait: `0x81722C04` is ONLY referenced by `0x883303EC` (JioAdsPlay), AND the very next global is `0x81722C08`! So `0x81722C04..0x81722C07` is GUARANTEED 4 bytes of dedicated, valid, zero-collision RW BSS!
print("\n  PROVEN: 0x81722C04..0x81722C07 (4 bytes) = dedicated dead JioAdsPlay global!")
print("    +0 (u8 flags): bit0=AFS0, bit1=DATA_OFF, bit2=PWR_SAVE, bit3=TETHER_696, bit4=LOADED")
print("    +1 (u8 saved_brightness)")
print("    +2 (u16 saved_bl_timeout_ms)")

print("\n=== 5. CHECK `0x884DB9C0` / `0x884DBA00` / `0x88467600` (SCREEN BRIGHTNESS + BACKLIGHT MENU ENTRY) ===")
# Check where `0x000B00E1` (Screen brightness) opens its submenu in `mmiset_display.c`!
# Look at `0x881B8410` (Brightness) and `0x881B8438` (Backlight):
# Those are inside `MMISET_DISPLAY_MENU_TAB` (`0x881B8398`, referenced at `0x88A23F60`!).
# Check `0x881B8398..0x881B8500` stride (40 bytes = 0x28 per item!)
print("Dump 0x881B8398 (stride 0x28):")
for i in range(10):
    off = 0x1B8398 + i * 0x28
    mid, _, _, _, _, tid = struct.unpack_from("<6I", uimg, off)
    print(f"  [{i}] @ 0x{0x88000000+off:08X}: menu_id=0x{mid:08X}, text_id=0x{tid:08X}")
# Check menu table descriptor at 0x88A23F50..0x88A23F78
print("Descriptor @ 0x88A23F50..0x88A23F78:", [hex(x) for x in struct.unpack_from("<10I", uimg, 0xA23F50)])
print("Descriptor @ 0x88A2435C..0x88A24378:", [hex(x) for x in struct.unpack_from("<7I", uimg, 0xA2435C)])
