import hashlib
import struct
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"

# 1. Verify USER_IMG secondary cert at 0xa8d370 with big-endian e=65537!
u = (PARTS / "13_user_img_ap_threadx.bin").read_bytes()
cert2 = u[0xa8d370 : 0xa8d370 + 0x234]
stype2 = cert2[0]
nbits2 = struct.unpack_from("<I", cert2, 4)[0]
e2_be = struct.unpack_from(">I", cert2, 8)[0]
mod2 = int.from_bytes(cert2[12:12+256], "big")
dhash2 = cert2[0x10c:0x12c]
ver2 = struct.unpack_from("<Q", cert2, 0x12c)[0]
sig2 = int.from_bytes(cert2[0x134:0x234], "big")
dec2 = pow(sig2, e2_be, mod2).to_bytes(256, "big")
print("=== USER_IMG SECONDARY CERT @ 0xa8d370 ===")
print(f"  sign_type={stype2}, n_bits={nbits2}, e_be={e2_be} (0x{e2_be:x}), anti_rollback={ver2}")
print(f"  pubkey_sha256 = {hashlib.sha256(cert2[4:0x10c]).hexdigest()}")
print(f"  dhash2        = {dhash2.hex()}")
print(f"  pkcs1_pad_ok  = {dec2[0]==0 and dec2[1]==1 and all(b==0xff for b in dec2[2:223]) and dec2[223]==0}")
print(f"  rsa_hash_ok   = {dec2[-32:] == dhash2}")

# Also check what the 16 trailing bytes after KERNEL_IMG exact DHTB (0xb78f34..0xb78f44) are!
k = (PARTS / "12_kernel_img_cp_modem.bin").read_bytes()
print("\n=== KERNEL_IMG TRAILING 16 BYTES @ 0xb78f34 ===")
print(f"  hex: {k[0xb78f34:0xb78f44].hex()}")
print(f"  md5(0..0xb78f34):    {hashlib.md5(k[:0xb78f34]).hexdigest()}")
print(f"  md5(0x200..0xb78c80): {hashlib.md5(k[0x200:0xb78c80]).hexdigest()}")

# 2. Dump all nonzero 32-bit words of DHTB header (0x000..0x1ff) for boot0, boot1, kernel, user, t117_fdl1!
print("\n=== ALL NONZERO WORDS IN 0x200 DHTB HEADERS ===")
files = [
    ("00_boot0_splloader", PARTS / "00_boot0_splloader_dhtb_exact.bin"),
    ("01_boot1_2ndbl", PARTS / "01_boot1_2ndbl_dhtb_exact.bin"),
    ("12_kernel_img_cp_modem", PARTS / "12_kernel_img_cp_modem_dhtb_exact.bin"),
    ("13_user_img_ap_threadx", PARTS / "13_user_img_ap_threadx_dhtb_exact.bin"),
    ("t117_fdl1_dump_v2", BACKUP / "tools" / "custom_build" / "t117_fdl1_dump_v2.bin"),
]
for label, path in files:
    hdr = path.read_bytes()[:0x200]
    nz = []
    for off in range(0, 0x200, 4):
        w = struct.unpack_from("<I", hdr, off)[0]
        if w != 0:
            nz.append(f"+0x{off:03x}=0x{w:08x}")
    print(f"  {label}: {', '.join(nz)}")
