import hashlib
import json
import struct
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"

# 1. Check nand_raw_structure_report.json keys & summary!
rep = json.loads((BACKUP / "manifest" / "nand_raw_structure_report.json").read_text(encoding="utf-8"))
print("nand_raw_structure_report keys:", list(rep.keys()))
for k, v in rep.items():
    if not isinstance(v, (list, dict)):
        print(f"  {k}: {v}")
    elif isinstance(v, dict):
        print(f"  {k} subkeys: {list(v.keys())[:15]}")
        for sk, sv in v.items():
            if not isinstance(sv, (list, dict)):
                print(f"    {sk}: {sv}")

# 2. Check OOB bytes of 01_boot1_2ndbl (blocks 2..3 = pages 128..255), 12_kernel_img (blocks 205..316), 13_user_img (blocks 317..444)!
oob = (BACKUP / "firmware" / "jiobharat_v4_full_oob_4m.bin").read_bytes()
print("\n=== OOB SAMPLE FOR 01_boot1_2ndbl (pages 128..135) ===")
for pg in range(128, 136):
    print(f"  page {pg:5d} (blk {pg//64}, pg {pg%64:2d}): {oob[pg*64 : pg*64+32].hex()}")

print("\n=== OOB SAMPLE FOR 12_kernel_img (pages 205*64 .. 205*64+8) ===")
for pg in range(205*64, 205*64+8):
    print(f"  page {pg:5d} (blk {pg//64}, pg {pg%64:2d}): {oob[pg*64 : pg*64+32].hex()}")

# 3. Also check 19_vbm_boot_map.bin (_MAP at blocks 1020-1021, VBM_BOOT at 1022-1023)!
vbm = (PARTS / "19_vbm_boot_map.bin").read_bytes()
print("\n=== 19_vbm_boot_map.bin NON-FF RANGES ===")
for blk_i in range(4):
    chunk = vbm[blk_i*0x20000 : (blk_i+1)*0x20000]
    non_ff = sum(1 for b in chunk if b != 0xff)
    print(f"  blk {1020+blk_i} (+0x{blk_i*0x20000:05x}): non_ff={non_ff}, head={chunk[:64].hex()}")
