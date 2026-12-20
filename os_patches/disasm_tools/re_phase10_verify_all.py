import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp10.bin")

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

print("=== 1. VERIFY @tether-architect USBSHARE BUG 1 & BUG 2 ===")
print("--- HandleUsbSharePdpMsg @ 0x8851BF76..0x8851C014 ---")
print(disasm(uimg, 0x8851BF76, 0xA0))
print("--- MMIUSBSHARE_ConnectPDP @ 0x8851C014..0x8851C0DA ---")
print(disasm(uimg, 0x8851C014, 0xC6))
print("--- MMIUDISK usb plug-in @ 0x88447D34..0x88447DF0 ---")
print(disasm(uimg, 0x88447D34, 0xBC))

print("\n=== 2. INSPECT MMIAPIPDP_Deactive (0x884B5DE4) & MMIAPIPDP_ActiveInternal (0x884B5D0E..0x884B5DE4) ===")
print("--- 0x884B5D0E..0x884B5E20 ---")
print(disasm(uimg, 0x884B5D0E, 0x112))

print("\n=== 3. INSPECT MAIN MENU TABLE 0x885BCB90 & 0x8813DF04 / 0x8813DFD0 / 0x8813DF70 & 0x88140214..0x88140238 ===")
print("--- 0x88140210..0x88140240 ---")
print(disasm(uimg, 0x88140210, 0x30))
print("--- 0x8813E050..0x8813E0C0 ---")
print(disasm(uimg, 0x8813E050, 0x70))

# Search for ALL references to 19 (0x13) menu count near 0x8813DC00..0x8813E200 and 0x88389xxx (mmi_mainmenu_matrix.c)
print("\n=== 4. INSPECT DISPLAY SETTINGS MENU TABLE AROUND 0x881B8424 & 0x881B1EC4 ===")
for va in [0x881B8400, 0x881B8424, 0x881B844C, 0x881B1EC0, 0x885AD700]:
    off = va - 0x88000000
    print(f"--- Hex/u32 dump @ 0x{va:08X} ---")
    for k in range(0, 0x60, 16):
        ws = struct.unpack_from("<4I", uimg, off + k)
        print(f"  0x{va+k:08X}: {ws[0]:08X} {ws[1]:08X} {ws[2]:08X} {ws[3]:08X}")

print("\n=== 5. INSPECT JIOADS / JTOS / FINDMYDEVICE STARTUP FUNCTIONS ===")
# Check callers of 0x889C6C90 (jpl_json_caller), 0x884AE2B0 (JioTracker), 0x88330146 (MMIAPI_PlayJioAds)
for name, pat in [
    ("JioAdsJplHttpClient::init", b"JioAdsJplHttpClient"),
    ("MMIAPIJIOADS_Init", b"MMIAPIJIOADS"),
    ("jtos_telemetry_init", b"jtos_telemetry"),
    ("jlwm2m_init", b"jlwm2m"),
    ("FindMyDevice", b"findmydevice"),
    ("MMISET_SetBackLight", b"SetBackLight"),
    ("MMISET_GetBackLight", b"GetBackLight"),
]:
    hits = []
    for m in re.finditer(rb"[A-Za-z0-9_:]*" + re.escape(pat) + rb"[A-Za-z0-9_:]*", uimg[:0xA8D0A0], re.I):
        hits.append(m.group(0).decode("ascii", "ignore"))
        if len(hits) >= 20:
            break
    print(f"  {name}: {list(dict.fromkeys(hits))[:10]}")

# Check the 2KB 0x00 gap at 0x883BFEA5..0x883C067C and dead JioAdsPlay/JioAdsJplHttpClient code range!
print("\n=== 6. CHECK CODE CAVES: 0x883BED80..0x883C1200 (ARE THEY ALL ZERO IN RO?) ===")
for a, b in [(0x883BED84, 0x883BF17C), (0x883BF684, 0x883BFA7C), (0x883BFA90, 0x883BFE7C), (0x883BFEA8, 0x883C067C), (0x883C0878, 0x883C0C70), (0x883C0D28, 0x883C1120)]:
    off_a = a - 0x88000000
    off_b = b - 0x88000000
    nz = sum(1 for x in uimg[off_a:off_b] if x != 0)
    # Check if any pointer in USER_IMG or KERNEL_IMG targets inside [a, b)
    u_ptrs = []
    for p in range(0x200, 0xA8D0A0, 4):
        v = struct.unpack_from("<I", uimg, p)[0]
        if a - 0x10 <= v < b + 0x10:
            u_ptrs.append((hex(0x88000000 + p), hex(v)))
    k_ptrs = []
    for p in range(0x200, len(kimg) - 4, 4):
        v = struct.unpack_from("<I", kimg, p)[0]
        if a - 0x10 <= v < b + 0x10:
            k_ptrs.append((hex(p), hex(v)))
    print(f"  Gap 0x{a:08X}..0x{b:08X} ({b-a:4d} B): non_zero={nz}, u_ptrs={u_ptrs[:4]}, k_ptrs={k_ptrs[:4]}")
