import os, struct
from sb_analyze_spl import sprd_lzdec3, BACKUP

with open(os.path.join(BACKUP, "partitions", "00_boot0_splloader_dhtb_exact.bin"), "rb") as f:
    b_spl = f.read()

dec = sprd_lzdec3(b_spl, 0xd458 - 0x6200, 0x10a8)
for off in range(0xff0, 0x1040, 4):
    val = struct.unpack_from("<I", dec, off)[0]
    print(f"IRAM 0x{off:04x}: 0x{val:08x}")

tbl_ptr = struct.unpack_from("<I", dec, 0x100c)[0]
print(f"\ntbl_ptr = 0x{tbl_ptr:08x}")
if 0x6200 <= tbl_ptr < 0x6200 + len(b_spl):
    for i in range(12):
        fn = struct.unpack_from("<I", b_spl, tbl_ptr - 0x6200 + i*4)[0]
        print(f"  tbl[+0x{i*4:02x}] (@0x{tbl_ptr+i*4:08x}): 0x{fn:08x}")
elif tbl_ptr < 0x10a8:
    for i in range(12):
        fn = struct.unpack_from("<I", dec, tbl_ptr + i*4)[0]
        print(f"  tbl[+0x{i*4:02x}] (@0x{tbl_ptr+i*4:08x}): 0x{fn:08x}")
