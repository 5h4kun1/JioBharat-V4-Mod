import struct
import os
import re
import json
import subprocess
from collections import defaultdict

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
HARVEST = r"<REPO_ROOT>\user_img_analysis\_raw_harvest.json"

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(HARVEST, "r", encoding="utf-8") as f:
    harvest = json.load(f)

print("=== 1. Source File Inventory Categorization (566 unique *.c/*.cpp files) ===")
src_files = harvest["source_files"]
by_dir = defaultdict(list)
for path in sorted(src_files.keys()):
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    if len(parts) >= 3:
        grp = "/".join(parts[:3])
    elif len(parts) == 2:
        grp = parts[0]
    else:
        # group standalone filename by prefix before '_'
        grp = "standalone:" + parts[0].split("_")[0].lower()
    by_dir[grp].append(norm)

for grp in sorted(by_dir.keys()):
    print(f"  [{grp}] ({len(by_dir[grp])} files): {', '.join(os.path.basename(x) for x in by_dir[grp][:10])}{' ...' if len(by_dir[grp])>10 else ''}")

print("\n=== 2. Deep Dive: Opera Mini 4.4 / Browser Strings & Source Files ===")
for path in sorted(src_files.keys()):
    if any(k in path.lower() for k in ["opera", "od_", "browser", "brw", "dorado", "www", "wap", "java", "caf", "mod", "jio", "ad"]):
        print(f"  SRC: {path} @ {src_files[path][:3]}")

# Print all browser_opera and dynamic_java_apps hits from harvest (filtered for high signal)
print("\n=== All Opera / Browser / OMA Strings in USER_IMG ===")
for off_s, s in harvest["keyword_hits"]["browser_opera"]:
    print(f"  {off_s}: {s[:115]}")

print("\n=== All Dynamic / Java / .jar / .jad / CAF / Mod / Emulator Strings in USER_IMG ===")
for off_s, s in harvest["keyword_hits"]["dynamic_java_apps"]:
    # Filter false positives like "modern" or "modify" unless .mod / caf_ / mmimod
    sl = s.lower()
    if any(k in sl for k in [".jar", ".jad", "midlet", "j2me", "jbed", "myriad", "ajsc", "caf_", "mmimod", "dynamic_module", ".mrp", ".nes", "java", "applet"]):
        print(f"  {off_s}: {s[:115]}")

# Search specifically for any od_ (Opera Device SDK!), opdev, bream, gogi, operamini, mmibrowser symbols/logs!
print("\n=== Opera Device SDK (od_ / opdev / bream / MMIAPIOPERA / MMIAPIBROWSER) Strings ===")
for m in re.finditer(rb"(?<=\x00)[ -~]{4,140}(?=\x00)", uimg[:0xA8D0A0]):
    s = m.group(0).decode("ascii", "ignore")
    sl = s.lower()
    if any(k in sl for k in ["od_", "opdev", "bream", "operamini", "opera_mini", "opera mini", "oupeng", "mmibrowser", "mmiopera", "mmiapibrowser", "brw_"]):
        print(f"  0x{m.start():06X}: {s}")

# Also check quick disassembly of 0x884FCFF8 (####8888# action), 0x880EDF60 (caller of 0x8828EAC6), and 0x8826CE00 (caller of 0x88434974)
def disasm_uimg(foff, size):
    va = 0x88000000 + foff
    tmp_bin = r"<REPO_ROOT>\user_img_analysis\_tmp_op.bin"
    with open(tmp_bin, "wb") as f:
        f.write(uimg[foff:foff+size])
    res = subprocess.run([OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp_bin], capture_output=True, text=True)
    return res.stdout

print("\n=== ####8888# Target Handler 0x884FCFF8 & Nearby Strings ===")
print(disasm_uimg(0x4FCFF8, 0x80))
for m in re.finditer(rb"[ -~]{5,100}\x00", uimg[0x4FCF80:0x4FD300]):
    print(f"  0x{0x4FCF80+m.start():06X}: {m.group(0)[:-1].decode('ascii','ignore')}")

print("\n=== Dialer Trigger Callers: 0x880EDF50 (Idle Key) & 0x8826CDF8 (Send Key) ===")
print(disasm_uimg(0x0EDF50, 0x50))
print(disasm_uimg(0x26CDF8, 0x60))
