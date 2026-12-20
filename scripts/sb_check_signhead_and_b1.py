import hashlib
import struct
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"

for name in [
    "00_boot0_splloader.bin",
    "01_boot1_2ndbl.bin",
    "12_kernel_img_cp_modem.bin",
    "13_user_img_ap_threadx.bin",
]:
    raw = (PARTS / name).read_bytes()
    dsz = struct.unpack_from("<I", raw, 0x30)[0]
    sh_off = 0x200 + dsz
    sh = raw[sh_off:sh_off+0x60]
    p_len, p_off, c_len, c_off = struct.unpack_from("<QQQQ", sh, 16)
    cert = raw[c_off:c_off+c_len]
    emb_hash = cert[0x10c:0x12c].hex()
    print(f"\n=== {name} ===")
    print(f"  DHTB[0x00..0x40]: {raw[:0x40].hex()}")
    print(f"  data_size=0x{dsz:x} ({dsz}), sign_head @ 0x{sh_off:x}:")
    print(f"    raw sign_head: {sh.hex()}")
    print(f"    p_len=0x{p_len:x}, p_off=0x{p_off:x}, c_len=0x{c_len:x}, c_off=0x{c_off:x}")
    print(f"    embedded_data_hash = {emb_hash}")
    print(f"    sha256(raw[0x200:0x200+dsz]) = {hashlib.sha256(raw[0x200:0x200+dsz]).hexdigest()}")
    # Wait: check if there are bad blocks or VBM / spare / ECC or trailing padding differences between *_dhtb_exact.bin and *.bin!
    exact_p = PARTS / name.replace(".bin", "_dhtb_exact.bin")
    if exact_p.exists():
        ex = exact_p.read_bytes()
        print(f"    exact len=0x{len(ex):x}, same prefix: {ex == raw[:len(ex)]}")

# Also unpack 2ndbl's Region$$Table at 0x801002b0..0x80100300 properly!
b1 = (PARTS / "01_boot1_2ndbl_dhtb_exact.bin").read_bytes()
print("\n=== 2NDBL 0x80100200..0x80100310 HEX ===")
for off in range(0x200, 0x310, 16):
    words = struct.unpack_from("<4I", b1, off)
    print(f"  0x{0x80100000+off:08x}: {words[0]:08x} {words[1]:08x} {words[2]:08x} {words[3]:08x}")
