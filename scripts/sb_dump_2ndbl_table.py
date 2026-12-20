import struct
import zlib
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"

# 1. Print full 64-byte OOB for pages 0..3 (boot0) and pages 128..131 (boot1)!
oob = (BACKUP / "firmware" / "jiobharat_v4_full_oob_4m.bin").read_bytes()
print("=== FULL 64B OOB: boot0 (pages 0..2) ===")
for pg in range(3):
    print(f"  pg {pg:3d}: {oob[pg*64:(pg+1)*64].hex()}")
print("=== FULL 64B OOB: boot1 (pages 128..131) ===")
for pg in range(128, 132):
    print(f"  pg {pg:3d}: {oob[pg*64:(pg+1)*64].hex()}")

# 2. Unpack 2ndbl's Region$$Table at 0x801002b8..0x801002c8 properly so we can dump 2ndbl's 4-entry verified-partition table at 0x8014212c!
# Look at 2ndbl ARM scatter init at 0x80100294..0x801002c8:
# 0x80100290: fa000059 -> blx 0x801003fc? Wait: let's disassemble 0x80100220..0x80100350 in ARM and Thumb!
b1 = (PARTS / "01_boot1_2ndbl_dhtb_exact.bin").read_bytes()
# Wait: at 0x801002c0:
#   word0 = 0x000298f4 -> 0x801002c0 + 0x298f4 = 0x80129bb4!
#   word1 = 0x00029914 -> 0x801002c0 + 0x29914 = 0x80129bd4!
print("\n=== 2NDBL REGION TABLE AT 0x80129bb4..0x80129bd4 ===")
for addr in range(0x80129bb4, 0x80129bd4, 16):
    off = addr - 0x80100000
    s_off, d_off, d_len, fn_off = struct.unpack_from("<4I", b1, off)
    src = addr + s_off
    dst = (addr + 4) + d_off  # wait: ARM Region$$Table offsets are relative to table entry or entry field! Let's print both!
    fn = (addr + 12) + fn_off
    print(f"  @0x{addr:08x}: raw=({s_off:08x}, {d_off:08x}, {d_len:08x}, {fn_off:08x})")
    print(f"    rel-to-entry: src=0x{(addr+s_off)&0xffffffff:08x}, dst=0x{(addr+d_off)&0xffffffff:08x}, len=0x{d_len:x}, fn=0x{(addr+fn_off)&0xffffffff:08x}")

# Wait: if src=0x80129bd4 and dst=0x80141ef4 (or similar), let's check uncompressed copy!
# If fn is __scatterload_copy (uncompressed!), then 0x80142114 is right inside b1 at src + (0x80142114 - dst)!!
s_off, d_off, d_len, fn_off = struct.unpack_from("<4I", b1, 0x29bb4)
src_addr = (0x80129bb4 + s_off) & 0xffffffff
dst_addr = (0x80129bb4 + d_off) & 0xffffffff
print(f"  Check copy: src_addr=0x{src_addr:08x}, dst_addr=0x{dst_addr:08x}, end_dst=0x{dst_addr+d_len:08x}")
if dst_addr <= 0x8014212c < dst_addr + d_len:
    tbl_file_off = (src_addr - 0x80100000) + (0x8014212c - dst_addr)
    print(f"  FOUND 0x8014212c at file offset 0x{tbl_file_off:x}!!")
    for i in range(4):
        pid, pname_ptr, vmode, kmode = struct.unpack_from("<4I", b1, tbl_file_off + i*16)
        pname = ""
        if 0x80100000 <= pname_ptr < 0x80100000 + len(b1):
            poff = pname_ptr - 0x80100000
            end = b1.find(b"\x00", poff)
            pname = b1[poff:end].decode("latin1", errors="replace")
        print(f"    [{i}] part_id=0x{pid:08x} name_ptr=0x{pname_ptr:08x} ('{pname}') mode1={vmode} mode2={kmode}")
