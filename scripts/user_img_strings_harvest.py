import os
import re
import json
from collections import defaultdict

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
OUT_DIR = r"<REPO_ROOT>\user_img_analysis"

with open(USER_IMG, "rb") as f:
    uimg = f.read()

payload_end = 0xA8D0A0
raw = uimg[:payload_end]

# 1. Extract all printable ASCII strings >= 3 chars with exact file offsets
ascii_strings = []
for m in re.finditer(rb"(?<=\x00)[ -~]{3,300}(?=\x00)", raw):
    ascii_strings.append((m.start(), m.group(0).decode("ascii", "ignore")))

# Also UTF-16LE strings >= 4 chars (MMI dialer codes or labels are sometimes wchar / uint16!)
utf16_strings = []
for m in re.finditer(rb"(?:[ -~]\x00){4,100}\x00\x00", raw):
    if m.start() % 2 == 0:
        s = m.group(0)[:-2].decode("utf-16le", "ignore")
        utf16_strings.append((m.start(), s))

print(f"Extracted {len(ascii_strings)} null-bounded ASCII strings and {len(utf16_strings)} UTF-16LE strings.")

# 2. Dialer codes: patterns like *#...#, *#*#..., ####..., **..., ##...#
dialer_re = re.compile(r"^(?:\*#\d[\d\*#]*#?|\*#\*#[\d\*#]+|####\d+#?|\*\*\d[\d\*#]*#?|##\d[\d\*#]*#?|\*\d+#)$")
dialer_hits_ascii = []
for off, s in ascii_strings:
    if dialer_re.match(s) or (s.startswith("*#") and len(s) <= 24 and all(c in "0123456789*#" for c in s)):
        dialer_hits_ascii.append({"offset": f"0x{off:06X}", "off_int": off, "code": s, "encoding": "ascii"})

dialer_hits_utf16 = []
for off, s in utf16_strings:
    if dialer_re.match(s) or (s.startswith("*#") and len(s) <= 24 and all(c in "0123456789*#" for c in s)):
        dialer_hits_utf16.append({"offset": f"0x{off:06X}", "off_int": off, "code": s, "encoding": "utf16le"})

print(f"\n=== Dialer Codes Found (ASCII: {len(dialer_hits_ascii)}, UTF-16LE: {len(dialer_hits_utf16)}) ===")
for h in dialer_hits_ascii:
    print(f"  [ASCII ] {h['offset']}: {h['code']}")
for h in dialer_hits_utf16:
    print(f"  [UTF16 ] {h['offset']}: {h['code']}")

# 3. Source file names (*.c, *.cpp, *.s)
src_re = re.compile(r"(?:[A-Za-z0-9_./\\-]+[/\\])?[A-Za-z0-9_-]{3,60}\.(?:c|cpp|cc|cxx|s|S)$")
src_files = defaultdict(list)
for off, s in ascii_strings:
    # Sometimes assert strings are just "mmidial_main.c" or "MS_MMI_Main/source/mmi_app/.../foo.c"
    tok = s.strip()
    if src_re.match(tok):
        src_files[tok].append(off)

print(f"\n=== Source Files (*.c / *.cpp) Found: {len(src_files)} unique filenames ===")
# Group by prefix / directory / subsystem
for fn in sorted(src_files.keys())[:120]:
    offs = ",".join(f"0x{o:06X}" for o in src_files[fn][:3])
    print(f"  {fn:<55} @ {offs}")

# 4. Search specific keywords: opera, oupeng, browser, jad, jar, java, jbed, myriad, caf, dynamic, mod, nes, mrp, mre
kw_groups = {
    "browser_opera": ["opera", "oupeng", "browser", "dorado", "netfront", "user-agent", "openmobilealliance"],
    "dynamic_java_apps": [".jar", ".jad", "midlet", "j2me", "jbed", "myriad", "ajsc", "caf_", "mmimod", ".mod", ".mrp", ".nes", "dynamic_module", "applet"],
    "jio_apps": ["jiotv", "jiocinema", "jiosaavn", "jiomusic", "jiopay", "soundpay", "jiochat", "jiophotos", "jiocloud", "jiogames", "jioads", "jpl.json", "mercury.akamaized", "jiobharat", "karbonn", "reliance"],
    "eng_usb_at": ["8378", "eng_", "mmieng", "usbservice", "ucom", "at+", "diag", "uart", "logel", "arm_log"],
}

kw_results = {}
for grp, kws in kw_groups.items():
    hits = []
    for off, s in ascii_strings:
        sl = s.lower()
        if any(k in sl for k in kws):
            hits.append((f"0x{off:06X}", s))
    kw_results[grp] = hits
    print(f"\n=== Keyword Group '{grp}': {len(hits)} hits (showing up to 60) ===")
    for off_s, s in hits[:60]:
        print(f"  {off_s}: {s[:110]}")

# Save raw harvest to scratch json in user_img_analysis for detailed follow-up
with open(os.path.join(OUT_DIR, "_raw_harvest.json"), "w", encoding="utf-8") as f:
    json.dump({
        "dialer_ascii": dialer_hits_ascii,
        "dialer_utf16": dialer_hits_utf16,
        "source_files": {k: [f"0x{o:06X}" for o in v] for k, v in sorted(src_files.items())},
        "keyword_hits": {k: v[:500] for k, v in kw_results.items()},
    }, f, indent=2)
print("\nSaved _raw_harvest.json")
