import os
import re
import json
import struct
import subprocess

BASE_VA = 0x88000000
BIN_PATH = r"<BACKUP_DIR>\partitions\13_user_img_ap_threadx.bin"
KRN_PATH = r"<BACKUP_DIR>\partitions\12_kernel_img_cp_modem.bin"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
OUT_DIR = r"<REPO_ROOT>\user_img_analysis"

with open(BIN_PATH, "rb") as f:
    data = f.read(0xA8D600)

def disasm_at(file_off, size=0x90):
    tmp = os.path.join(OUT_DIR, "_tmp_chk6.bin")
    with open(tmp, "wb") as f:
        f.write(data[file_off:file_off + size])
    va = BASE_VA + file_off
    cmd = [
        OBJDUMP, "-D", "-b", "binary", "-m", "arm",
        f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp
    ]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    return "\n".join(ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln))

print("=== Check Dorado vtable at 0x883B5890 ===")
for k in range(0, 16):
    w = struct.unpack_from("<I", data, 0x3B5890 + k*4)[0]
    print(f"  +0x{k*4:02X}: 0x{w:08X}")

print("\n=== Check FMM callers 0x884459BE and 0x888CAB18 ===")
print("--- 0x88445980 ---")
print(disasm_at(0x445980, 0x80))
print("--- 0x888CAAE0 ---")
print(disasm_at(0x8CAAE0, 0x80))
# Strings near 0x8CAB18
for m in re.finditer(b"[ -~]{4,80}", data[0x8CA900:0x8CB000]):
    print(f"  0x{BASE_VA+0x8CA900+m.start():08X}: {m.group(0).decode('ascii')!r}")

print("\n=== Check USB modes / UCOM / Mass Storage / Torch / BT / FM / Camera strings ===")
hw_checks = {
    "usb": [b"UCOM", b"UBOT", b"UPCC", b"USB_SERVICE", b"mmiudisk", b"USB Log", b"Mass Storage"],
    "bt": [b"A2DP", b"AVRCP", b"HFP", b"OPP", b"PBAP", b"SPP", b"BLE", b"mmibt_"],
    "fm": [b"mmifm_", b"FM Radio", b"fm_drv"],
    "camera": [b"mmidc_", b"DCAM", b"ISP"],
    "torch": [b"Torch", b"torch", b"flashlight", b"MMIACC_OpenFlashligh"],
    "media": [b".mp3", b".aac", b".amr", b".wav", b".mid", b".mp4", b".3gp", b".avi", b".mkv", b".m3u8", b"H264", b"HLS"],
    "jio_domains": [b".jio.com", b"jiotv", b"jiocinema", b"jiosaavn", b"jiopay", b"jiochat", b"jiophotos", b"akamaized.net"]
}
for cat, terms in hw_checks.items():
    print(f"\n[{cat.upper()}]")
    for t in terms:
        cnt = len(re.findall(re.escape(t), data, flags=re.IGNORECASE))
        # sample 2 strings
        samples = []
        pos = 0
        while len(samples) < 3:
            idx = data.lower().find(t.lower(), pos)
            if idx == -1:
                break
            st_start = data.rfind(b"\x00", max(0, idx-40), idx) + 1
            st_end = data.find(b"\x00", idx, idx+100)
            if st_end != -1:
                raw = data[st_start:st_end]
                if all(32 <= b < 127 for b in raw) and len(raw) >= 4:
                    samples.append((hex(BASE_VA + st_start), raw.decode("ascii")))
            pos = idx + len(t)
        print(f"  {t.decode('ascii')}: {cnt} hits | samples={samples}")

# Also extract real AT commands from KERNEL_IMG (look near "AT+SPFRQ" or "atc" table!)
with open(KRN_PATH, "rb") as f:
    kdata = f.read()
idx_sp = kdata.find(b"SPFRQ")
print("\n=== KERNEL_IMG ATC STRINGS NEAR SPFRQ ===")
if idx_sp != -1:
    print(f"SPFRQ at kernel+0x{idx_sp:06X}")
    # scan 32KB around idx_sp or find ATC command table strings (+XXXX, ^XXXX)
    atc_hits = re.findall(b"[\\+\\^\\$][A-Z][A-Z0-9_]{1,20}", kdata)
    distinct_atc = sorted(set(x.decode("ascii") for x in atc_hits))
    print(f"Total distinct +CMD/^CMD/$CMD tokens in KERNEL_IMG: {len(distinct_atc)}")
    sp_only = [c for c in distinct_atc if c.startswith("+SP") or "LOG" in c or "NV" in c or "DIAG" in c or "ENG" in c or "IMEI" in c or "RESET" in c or "USB" in c or "AT" in c]
    print("Interesting Spreadtrum/Modem AT commands (80):", sp_only[:80])
    std_only = [c for c in distinct_atc if c.startswith("+C") or c.startswith("^")][:50]
    print("Standard 3GPP +C* / ^* AT commands (50):", std_only)
