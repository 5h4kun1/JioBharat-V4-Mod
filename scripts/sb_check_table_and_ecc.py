import hashlib
import struct
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"

def sprd_lzdec3(src_buf: bytes, src_off: int, dst_len: int) -> bytes:
    out = bytearray()
    p = src_off
    while len(out) < dst_len:
        r3 = src_buf[p]
        p += 1
        r4 = r3 & 7
        if r4 == 0:
            r4 = src_buf[p]
            p += 1
        r5 = r3 >> 4
        if r5 == 0:
            r5 = src_buf[p]
            p += 1
        r4 -= 1
        while r4 > 0:
            out.append(src_buf[p])
            p += 1
            r4 -= 1
        if r3 & 8:
            off = src_buf[p]
            p += 1
            cnt = r5 + 2
            for _ in range(cnt):
                out.append(out[-off])
        else:
            for _ in range(r5):
                out.append(0)
    return bytes(out[:dst_len])

# 1. Decompress 2ndbl .data (0x80129d00 -> 0x80140200, len 0x2d08)!
b1 = (PARTS / "01_boot1_2ndbl_dhtb_exact.bin").read_bytes()
dec_data = sprd_lzdec3(b1, 0x29d00, 0x2d08)
print(f"Decompressed 2ndbl .data: {len(dec_data)} bytes")

tbl_off = (0x80142114 + 24) - 0x80140200
print("\n=== 2NDBL FDL2 VERIFIED PARTITION TABLE AT 0x8014212c ===")
for i in range(4):
    pid, pname_ptr, vstage, vtype = struct.unpack_from("<4I", dec_data, tbl_off + i*16)
    pname = ""
    if 0x80100000 <= pname_ptr < 0x80100000 + len(b1):
        poff = pname_ptr - 0x80100000
        end = b1.find(b"\x00", poff)
        pname = b1[poff:end].decode("latin1", errors="replace")
    elif 0x80140200 <= pname_ptr < 0x80140200 + len(dec_data):
        poff = pname_ptr - 0x80140200
        end = dec_data.find(b"\x00", poff)
        pname = dec_data[poff:end].decode("latin1", errors="replace")
    print(f"  [{i}] part_id=0x{pid:08x} name='{pname}' (0x{pname_ptr:08x}) key_src_stage={vstage} hash_mode={vtype}")

# 2. Check USER_IMG secondary cert exact offset!
user_data = (PARTS / "13_user_img_ap_threadx.bin").read_bytes()
print("\n=== USER_IMG TRAILING BYTES 0xa8d330..0xa8d390 ===")
for off in range(0xa8d330, 0xa8d390, 16):
    print(f"  0x{off:06x}: {user_data[off:off+16].hex()}")
idx_c2 = user_data.find(b"\x00\x00\x00\x00\x00\x08\x00\x00\x01\x00\x01\x00", 0xa8d330)
print(f"  Exact secondary cert offset: 0x{idx_c2:06x}")
if idx_c2 != -1:
    cert2 = user_data[idx_c2 : idx_c2 + 0x234]
    nbits2, e2 = struct.unpack_from("<II", cert2, 4)
    mod2 = int.from_bytes(cert2[12:12+256], "big")
    dhash2 = cert2[0x10c:0x12c]
    ver2 = struct.unpack_from("<I", cert2, 0x12c)[0]
    sig2 = int.from_bytes(cert2[0x134:0x234], "big")
    dec2 = pow(sig2, e2, mod2).to_bytes(256, "big")
    print(f"  Secondary cert @ 0x{idx_c2:x}: nbits={nbits2}, e=0x{e2:x}, ver={ver2}")
    print(f"    pubkey sha256: {hashlib.sha256(cert2[4:0x10c]).hexdigest()}")
    print(f"    dhash2:        {dhash2.hex()}")
    print(f"    pkcs1v15 ok:   {dec2[:2] == b'\\x00\\x01' and dec2[-33] == 0 and dec2[-32:] == dhash2}")
    print(f"    dec2[-32:]:    {dec2[-32:].hex()}")

# 3. Check OOB[0..3] across blocks 0..5, 205..316, 317..444!
oob = (BACKUP / "firmware" / "jiobharat_v4_full_oob_4m.bin").read_bytes()
print("\n=== OOB[0..3] PER BLOCK FOR BOOT0/BOOT1 (blks 0..5) ===")
for blk in range(6):
    tags = sorted({oob[(blk*64 + p)*64 : (blk*64 + p)*64 + 4].hex() for p in range(64)})
    print(f"  blk {blk:4d}: {tags}")

print("\n=== OOB[0..3] PER BLOCK FOR KERNEL_IMG (blks 205..316) ===")
for blk in range(205, 317):
    tags = sorted({oob[(blk*64 + p)*64 : (blk*64 + p)*64 + 4].hex() for p in range(64)})
    if tags != ["ffd440ff"]:
        print(f"  blk {blk:4d}: {tags}")

print("\n=== OOB[0..3] PER BLOCK FOR USER_IMG (blks 317..444) ===")
for blk in range(317, 445):
    tags = sorted({oob[(blk*64 + p)*64 : (blk*64 + p)*64 + 4].hex() for p in range(64)})
    if tags != ["ffd440ff"]:
        print(f"  blk {blk:4d}: {tags}")

# 4. List custom_src files!
csrc = BACKUP / "tools" / "custom_src" / "spreadtrum_flash"
print("\n=== custom_src files ===")
for p in sorted(csrc.rglob("*")):
    if p.is_file() and p.suffix in (".c", ".h", ".s", ".S", ".md"):
        print(f"  {p}")
