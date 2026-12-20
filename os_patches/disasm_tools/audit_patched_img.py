import json
import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
MOD_BIN = os.path.join(ROOT, "build", "os", "13_user_img_ap_threadx_mod.bin")
MANIFEST = os.path.join(ROOT, "build", "os", "os_patch_manifest.json")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP = os.path.join(ROOT, "os_patches", "disasm_tools", "_audit_tmp.bin")

with open(MOD_BIN, "rb") as f:
    mod = f.read()
with open(MANIFEST, "r", encoding="utf-8") as f:
    man = json.load(f)

def disasm_range(va, size):
    off = va - 0x88000000
    with open(TMP, "wb") as f:
        f.write(mod[off:off + size])
    out = subprocess.check_output(
        [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", TMP],
        text=True, errors="replace"
    )
    return "\n".join(ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln))

# Check key hook sites & trampolines!
for name in [
    "kill_MMIAPI_PlayJioAds",
    "kill_JioAds_getConfigReqUri",
    "hook_MMIAPIDIAL_ParseIdle",
    "tramp_parse_idle",
    "hook_MMIAPIPDP_Active",
    "tramp_pdp_active",
    "hook_MMIAPIDC_OpenPhotoWin",
    "tramp_cam_photo",
    "hook_MMIAPIDC_OpenVideoWin",
    "tramp_cam_video",
    "hook_MMIDC_OpenDC",
    "tramp_cam_dc_hw",
    "hook_MMIDC_OpenDV",
    "tramp_cam_dv_hw",
    "hook_ATC_ProcessAgpsMdtInfoInd",
    "tramp_agps_mdt",
    "usbshare_bug1_ip_type",
    "usbshare_bug2_ipv6_dualstack",
    "settings_power_save_action",
    "mainmenu_cnt_df1c",
    "mainmenu_cnt_df74",
    "mainmenu_cnt_dfda",
    "mainmenu_cnt_dfea",
]:
    p = next(x for x in man["patches"] if x["name"] == name)
    va = int(p["va"], 16)
    sz = p["size"]
    print(f"\n=== {name} @ 0x{va:08X} ({sz} B) ===")
    print(disasm_range(va, sz))

# Check for any overlapping patches in the manifest!
print("\n=== OVERLAP CHECK ===")
ranges = []
for p in man["patches"]:
    va = int(p["va"], 16)
    ranges.append((va, va + p["size"], p["name"]))
ranges.sort()
overlaps = 0
for i in range(len(ranges) - 1):
    a0, a1, an = ranges[i]
    b0, b1, bn = ranges[i + 1]
    if a1 > b0:
        print(f"  OVERLAP! {an} [0x{a0:08X}..0x{a1:08X}) vs {bn} [0x{b0:08X}..0x{b1:08X})")
        overlaps += 1
print(f"Total overlaps: {overlaps}")
