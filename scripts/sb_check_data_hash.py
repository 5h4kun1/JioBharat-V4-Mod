import hashlib
import json
import os
import struct

BACKUP = r"<BACKUP_DIR>"

def check_hashes(fn):
    p = os.path.join(BACKUP, "partitions", fn)
    with open(p, "rb") as f:
        b = f.read()
    data_size = struct.unpack_from("<I", b, 0x30)[0]
    sign_head = b[0x200 + data_size : 0x200 + data_size + 0x60]
    sign_offs = struct.unpack_from("<I", sign_head, 0x28)[0]
    sign_size = struct.unpack_from("<I", sign_head, 0x20)[0]
    sign_data = b[sign_offs : sign_offs + sign_size]
    emb_hash = sign_data[0x10c:0x12c].hex()
    print(f"=== {fn} ===")
    print(f"  file_len={len(b)} (0x{len(b):x}), data_size=0x{data_size:x}, sign_offs=0x{sign_offs:x}, sign_size=0x{sign_size:x}")
    print(f"  sign_head hex: {sign_head.hex()}")
    print(f"  embedded_data_hash: {emb_hash}")

    # Test candidate slices for SHA-256
    candidates = {
        "0x200..0x200+data_size": b[0x200 : 0x200 + data_size],
        "0x000..0x200+data_size": b[0x000 : 0x200 + data_size],
        "0x000..sign_offs": b[0x000 : sign_offs],
        "0x200..sign_offs": b[0x200 : sign_offs],
    }
    for label, sl in candidates.items():
        h = hashlib.sha256(sl).hexdigest()
        if h == emb_hash:
            print(f"  [MATCH!] {label} -> {h}")
        else:
            print(f"  [no]     {label} -> {h[:16]}...")

    # Also check last 64 bytes of payload (maybe trailing 0xFF or something?) and full partition file!
    full_fn = fn.replace("_dhtb_exact", "")
    pf = os.path.join(BACKUP, "partitions", full_fn)
    with open(pf, "rb") as f:
        bf = f.read()
    print(f"  exact==full[:len(exact)]? {b == bf[:len(b)]}")
    # Check what follows sign_offs + sign_size in full partition!
    after = bf[len(b):len(b)+0x300]
    non_ff = [i for i, x in enumerate(after) if x != 0xff]
    print(f"  bytes after exact in full partition: first32={after[:32].hex()}, non_ff_count_in_0x300={len(non_ff)}")
    if non_ff:
        print(f"  NON-FF DATA AFTER EXACT CONTAINER! len_non_ff up to: {max(non_ff)+1}, hex[:128]={after[:128].hex()}")

for fn in [
    "00_boot0_splloader_dhtb_exact.bin",
    "01_boot1_2ndbl_dhtb_exact.bin",
    "12_kernel_img_cp_modem_dhtb_exact.bin",
    "13_user_img_ap_threadx_dhtb_exact.bin",
]:
    check_hashes(fn)
