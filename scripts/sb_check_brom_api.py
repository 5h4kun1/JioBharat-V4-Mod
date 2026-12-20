import hashlib, os, struct

BACKUP = r"<BACKUP_DIR>"
with open(os.path.join(BACKUP, "bootrom", "brom.bin"), "rb") as f:
    brom = f.read()

print("BootROM crypto table @ 0xffff69f8 (file+0x69f8):")
for i in range(16):
    off = 0x69f8 + i * 4
    val = struct.unpack_from("<I", brom, off)[0]
    print(f"  +0x{i*4:02x} (@0xffff{off:04x}): 0x{val:08x}")

# Wait! Also check if SHA-256 of pubkey_blob (0x108 bytes = 264 bytes) matched standard SHA-256!
# YES! In 01_boot1_2ndbl, 0x79d8 hashed pubkey_blob (0x108 bytes) and got b0cce09b... which IS standard SHA-256!
# WAIT A SECOND! If 0x79d8 IS standard SHA-256 (proven because 0x79d8(pubkey_blob, 0x108) == b0cce09b..., which matches boot0's embedded_next_key_hash!),
# THEN WHY IS embedded_data_hash of 01_boot1_2ndbl == e36a9d8c..., 12_kernel_img == 8c7459d4..., 13_user_img == cc55619b...?!
# WAIT A SECOND! Look at 0x7be4 in 00_boot0_splloader:
#   r4 = 0x80100000 (where boot0 loaded boot1 from SPI-NAND!)
#   Wait: HOW DID boot0 LOAD boot1 FROM SPI-NAND INTO 0x80100000?!
#   Look at 0x7eb6..0x7f20 in boot0!
#   Blocks r7 = 2 .. N! Wait: is 01_boot1_2ndbl.bin stored in SPI-NAND WITH OR WITHOUT SPARE/SCRAMBLER/BAD BLOCK/OFFSET, OR WAIT:
#   Let's check every 512-byte / 2048-byte alignment or search if ANY prefix/slice or modified header of 01_boot1_2ndbl hashes to e36a9d8c...!
with open(os.path.join(BACKUP, "partitions", "01_boot1_2ndbl_dhtb_exact.bin"), "rb") as f:
    b2 = f.read()

target = "e36a9d8c5bd4a6e1206a347eadee435d591c677baa32bfb8a967f911e8aa4e6c"
print("\nChecking 01_boot1_2ndbl slices/variants against", target)
data_size = struct.unpack_from("<I", b2, 0x30)[0]
print("data_size =", hex(data_size))
# Wait: what if sign_head has data_size and data_offs, or what if something in payload was patched or zeroed, or what if SHA-256 had a bug for >64KB, or endianness, or signed length?!
# WAIT A SECOND! Look at 0x79fc..0x7a08 in 00_boot0_splloader:
#   79de: movs r4, #0
#   79e0: mov r6, r0
#   79e2: mov r5, r1
#   ...
#   79f4: ldr r3, [r0, #24]
#   79f6: movs r2, #64
#   79f8: mov r0, sp
#   79fa: blx r3          <-- DOES [r0, #24] CLOBBER r1, r2, r3, ip, lr? r4, r5, r6, r7, r8 are callee-saved!
#   79fc: adds r4, r4, #1
#   79fe: subs r5, #64
#   7a00: ldr r0, [r7, #0]
#   7a02: cmp r5, #64
#   7a04: add.w r1, r6, r4, lsl #6
#   7a08: bge.n 0x79f4
#   7a0a: ldr r3, [r0, #28]
#   7a0c: mov r2, r5
#   7a0e: mov r0, sp
#   7a10: blx r3
# WAIT A SECOND!! WHAT DOES [0xffff69f8 + 24] AND [0xffff69f8 + 28] EXPECT AS ARGUMENTS IN brom.bin?!
