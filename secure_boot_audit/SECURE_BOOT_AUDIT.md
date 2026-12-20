# JioBharat V4 (`JBV191M2` / UNISOC UMS9117) Hardware Secure Boot & Boot Chain Audit

- **Target Device**: JioBharat V4 (`JBV191M2`)
- **Firmware Build**: `JIO_JBV191M2_000_02_25_180826`
- **SoC**: UNISOC UMS9117 (`T107`, ARM Cortex-A7, `CHIP_ID = 0x98180001` at `0x402e00fc`)
- **Flash Storage**: Dosilicon `DS35M1GA` 128 MiB 1.8V SPI-NAND (`2048 B` data + `64 B` OOB/page, `128 KiB` eraseblock, on-die ECC disabled, SoC `NANDC` 12-bit BCH ECC active)
- **Structured Machine-Readable Companion**: `dhtb_and_efuse_analysis.json`

---

## 1. Executive Summary

1. **Hardware Secure Boot IS Enabled in Silicon (`SEC_BOOT_EN = 1`, `RoTPK_VALID = 1`)**:
   - Contrary to the hypothesis that hardware Secure Boot fuses might be unblown, **both** hardware gates checked by BootROM and every subsequent boot stage are permanently blown and active on this unit:
     - `AON_APB_BOND_OPT0` (`0x402e0568`, hardware shadow of eFUSE `dbl[27] = raw[54] | raw[55]`) = **`0xf0000101`** -> **Bit 0 (`SEC_BOOT_EN`) = `1`** (enabled), while **Bit 4 (`DUAL_CERT_EN`) = `0`** (secondary certificate check disabled).
     - eFUSE `raw[0]` = **`0x003fffc0`** (`raw[1] = 0x000000c0`) -> Bits `[21:6]` (`ubfx r0, r0, #6, #16`) = **`0xffff`** (`16/16` RoTPK lock bits blown -> **`RoTPK_VALID = 1`**).
   - eFUSE double-words `dbl[3..10]` (`raw[6..21]`, with every even/odd pair `raw[2*i] == raw[2*i+1]` identically programmed) contain the 256-bit Root-of-Trust Public Key (`RoTPK`) SHA-256 digest:
     `9012b214076481f4f6802549d0633dbe6c923f4f2865f587e7eb4b10ac64566e` (`0x14b21290` .. `0x6e5664ac` in little-endian 32-bit words).

2. **3-Tier Delegated RSA-2048 Key Chain Across `boot0` -> `2ndbl` -> `KERNEL_IMG` & `USER_IMG`**:
   - **Key 1 (`00_boot0_splloader`)**: `SHA-256(cert[0x004:0x10c])` = `9012b214076481f4f6802549d0633dbe6c923f4f2865f587e7eb4b10ac64566e` -> **100% exact match to `efuse.bin` `dbl[3..10]`**. Delegates `embedded_next_key_hash` = **Key 2**.
   - **Key 2 (`01_boot1_2ndbl`)**: `SHA-256(cert[0x004:0x10c])` = `b0cce09bbdb637fdf19ccf1f59b9722ae184be6c6e634ce82e22fe28ec31e785` -> **100% exact match to `boot0`'s `embedded_next_key_hash`**. Delegates `embedded_next_key_hash` = **Key 3**.
   - **Key 3 (`12_kernel_img_cp_modem` AND `13_user_img_ap_threadx`)**: `SHA-256(cert[0x004:0x10c])` = `f2ca815f8d618dfa77571c5e3d7e5e18cbd395e2ec6ffcef1e37098f876003f5` -> **100% exact match to `2ndbl`'s `embedded_next_key_hash`**. `KERNEL_IMG` (`sign_type = 1`) self-delegates **Key 3** (`f2ca815f...`) via DRAM handoff address `0x80a05f00` to verify `USER_IMG` (`sign_type = 0`).
   - All four OEM images carry cryptographically valid RSA-2048 (`e = 65537`) PKCS#1 v1.5 type-`0x01` signatures with `anti_rollback_version = 0` (matching eFUSE `dbl[2] = 0x00000000`).

3. **Why `t117_fdl1_dump_v2.bin` Executed Over USB Despite `SEC_BOOT_EN = 1`**:
   - Both the USB `BSL_CMD_EXEC_DATA` handler (`0xffff449a`) and the SPI-NAND `boot0` cold-boot loader (`0xffff208e`) call the **same** BootROM gate `0xffff1ef0(0x00006200)`, which sees `SEC_BOOT_EN == 1` and `RoTPK_VALID == 1` and invokes `verify_dhtb_primary` (`0xffff2788`) -> `verify_cert` (`0xffff2648`).
   - **BootROM Silicon Verification Bug (`0xffff2648`)**: Inside `verify_cert` (`0xffff2648`), `cert[0]` (`sign_type`) selects between two code paths:
     - `sign_type == 1` (`0xffff2680..0xffff2716`, Key Certificate): Computes `SHA-256(cert_pubkey)` into `sp + 0x104` and **verifies `memcmp(eFUSE_RoTPK_hash, sp + 0x104, 32) == 0`** (`0xffff26de`).
     - `sign_type == 0` (`0xffff2674 -> 0xffff271c`, Content Certificate): Computes `SHA-256(cert_pubkey)` into `sp + 0x104` (`0xffff2736`), compares `expected_payload_sha256` against `cert + 0x10c` (`0xffff2744`), **overwrites `r6` (`eFUSE_RoTPK_hash` pointer) with `cert + 0x10c` (`0xffff2740`), and completely omits `memcmp(eFUSE_RoTPK_hash, sp + 0x104, 32)`**, proceeding directly to RSA-2048 signature verification (`0xffff1618`) against the certificate's own unauthenticated public key. Because `0x402e0568` bit 4 (`0xffff2386`) is `0`, `0xffff1f5e` also skips secondary certificate verification (`0xffff2962`).
   - `t117_fdl1_dump_v2.bin` uses `DHTB.payload_size = 0`, placing `sign_head` at entry point `0x00006400` (with two ARM instructions `sub r2, pc, #0x208; b +0x294` in `sign_head[0x00..0x07]` that jump over the trailer to code at `+0x494`) and a self-signed `sign_type = 0` RSA-2048 certificate over `SHA-256("")` (`e3b0c442...`) with `anti_rollback_version = 0xffffffff`.
   - **Downstream Patch Confirmation**: UNISOC patched this exact bug in software in `00_boot0_splloader` (`0x00007b4c..0x00007b58`), `01_boot1_2ndbl` (`0x8010419a..0x801041a6`), and `12_kernel_img_cp_modem` (`0x80bae878..0x80bae884`), where **both** `sign_type == 1` and `sign_type == 0` strictly compare `SHA-256(cert_pubkey)` against the parent's delegated key hash.

4. **Partition Verification Scope Across Stages 1, 2, and 3**:
   - **Stock `00_boot0_splloader` (`0x00006200`)** strictly enforces RSA-2048 verification of `01_boot1_2ndbl` (`0x80100000`) against **Key 2** (gated on `SEC_BOOT_EN && RoTPK_VALID`, both `1`).
   - **Stock `01_boot1_2ndbl` (`0x80100000`)** loads **only** `12_kernel_img_cp_modem` (`0x80a05e00`) during normal cold boot and strictly enforces RSA-2048 verification against **Key 3** (gated on `SEC_BOOT_EN && RoTPK_VALID`, both `1`). In USB FDL2 flashing mode, its verified-partition table at `0x8014212c` enforces RSA-2048 verification on **only 4 partitions**: `boot0` (`0x1`), `boot1` (`0x2`), `kernelimg` (`0x3`), and `userimg` (`0x4`).
   - **Stock `12_kernel_img_cp_modem` (`0x80a05e00`)** strictly enforces RSA-2048 verification of `13_user_img_ap_threadx` (`VBM ID 0x4`) during RTOS startup (`0x80b32d54 -> 0x80b32810 -> 0x80bae7a8`) against **Key 3** (handed off at `0x80a05f00`), calling `SCI_Assert("init.c", 874)` on mismatch.
   - **All other 16 partitions** — including **`14_mmires_res_240x320` (`MMIRES`)**, **`15_userdata_fs`**, **`17_sys_fs_data`**, **`05_g_dspcode_dm_dsp`**, **`06_lte_dspcode_ltea_dsp`**, **`07_cm4`**, and all NV/VBM partitions — have **no `DHTB` container and zero cryptographic signature verification** in `brom`, `boot0`, `2ndbl`, FDL2, or `KERNEL_IMG`.

---

## 2. Hardware Registers & eFUSE Analysis

### 2.1 Dumped Hardware Registers (`bootrom\*.bin`)

| Dump File | MMIO / IRAM Address | 32-bit LE Value | Decoded Meaning |
| :--- | :--- | :--- | :--- |
| `chip_id_402e00fc.bin` | `0x402e00fc` | `0x98180001` | UNISOC UMS9117 / T107 Silicon ID |
| `aon_sec_402e0568.bin` | `0x402e0568` | **`0xf0000101`** | Hardware shadow of eFUSE `dbl[27]`: **Bit 0 (`SEC_BOOT_EN`) = `1`**, **Bit 4 (`DUAL_CERT_EN`) = `0`**, Bit 8 = `1`, Bits `[31:28]` = `0xf` |
| `aon_strap_402e002c.bin` | `0x402e002c` | `0x0000001e` | AON boot strap pins snapshot (`0b0001_1110`) |
| `boot_flag_6008.bin` | `0x00006008` | `0x00005a00` | IRAM boot/download status word at dump time |
| `systimer_4023000c.bin` | `0x4023000c` | `0x000007bf` | System timer counter (`1983` ticks) at dump time |

### 2.2 eFUSE Controller (`0x40240000`) & `efuse.bin` Layout (64 Raw Words / 32 Double-Words)

Disassembly of BootROM's ARM eFUSE driver (`0xffff1ba8..0xffff1ee4`, exported via BootROM vtable `0xffff69f8` entries `+0x08` = `0xffff1eb8` and `+0x0c` = `0xffff1ed0`) proves how UMS9117 stores eFUSE words:
- Controller base: **`0x40240000`** (`block_index` written to `+0x08`, read trigger at `+0x0c`, status at `+0x14`, readout data at `+0x10`).
- **64 raw 32-bit words (`raw[0..63]`, 256 bytes)** are paired into **32 logical double-words (`dbl[0..31]`)** for bit-defect redundancy:
  - `efuse_raw_read(idx)` (`0xffff1ed0`): reads single raw 32-bit fuse word `raw[idx]`.
  - `efuse_double_read(dbl_idx)` (`0xffff1eb8 -> 0xffff1ba8`): reads `raw[2 * dbl_idx]` and `raw[2 * dbl_idx + 1]` and returns **`raw[2 * dbl_idx] | raw[2 * dbl_idx + 1]`** (achieved by clearing `0x40240004` bit 2 for raw reads vs setting bit 2 hardware double-OR mode for logical reads).

#### Complete Decoded eFUSE Map (`efuse.bin`, SHA-256 `5e2060be...665f25ac`)

| Logical `dbl[i]` | Raw `raw[2i]`, `raw[2i+1]` | Raw Values (`even`, `odd`) | Logical `dbl[i]` Value | Hardware / BootROM Role |
| :--- | :--- | :--- | :--- | :--- |
| `dbl[0]` | `raw[0]`, `raw[1]` | `0x003fffc0`, `0x000000c0` | **`0x003fffc0`** | **RoTPK Lock / Valid Fuse**: `raw[0]` bits `[21:6]` = **`0xffff`** (`16/16` bits blown -> `0xffff2394` returns **`1`**) |
| `dbl[1]` | `raw[2]`, `raw[3]` | `0x00000000`, `0x00000000` | `0x00000000` | Secondary lifecycle / alt-lock control (`bit 1 == 0` selects `raw[0]` `[21:6]` check at `0xffff23a6`) |
| `dbl[2]` | `raw[4]`, `raw[5]` | `0x00000000`, `0x00000000` | **`0x00000000`** | **Hardware Anti-Rollback Bitmask** (`popcount = 0` -> minimum allowed firmware version = `0`) |
| `dbl[3]` | `raw[6]`, `raw[7]` | `0x14b21290`, `0x14b21290` | **`0x14b21290`** | **RoTPK SHA-256 Word 0** (`bytes[0..3] = 90 12 b2 14`) |
| `dbl[4]` | `raw[8]`, `raw[9]` | `0xf4816407`, `0xf4816407` | **`0xf4816407`** | **RoTPK SHA-256 Word 1** (`bytes[4..7] = 07 64 81 f4`) |
| `dbl[5]` | `raw[10]`, `raw[11]` | `0x492580f6`, `0x492580f6` | **`0x492580f6`** | **RoTPK SHA-256 Word 2** (`bytes[8..11] = f6 80 25 49`) |
| `dbl[6]` | `raw[12]`, `raw[13]` | `0xbe3d63d0`, `0xbe3d63d0` | **`0xbe3d63d0`** | **RoTPK SHA-256 Word 3** (`bytes[12..15] = d0 63 3d be`) |
| `dbl[7]` | `raw[14]`, `raw[15]` | `0x4f3f926c`, `0x4f3f926c` | **`0x4f3f926c`** | **RoTPK SHA-256 Word 4** (`bytes[16..19] = 6c 92 3f 4f`) |
| `dbl[8]` | `raw[16]`, `raw[17]` | `0x87f56528`, `0x87f56528` | **`0x87f56528`** | **RoTPK SHA-256 Word 5** (`bytes[20..23] = 28 65 f5 87`) |
| `dbl[9]` | `raw[18]`, `raw[19]` | `0x104bebe7`, `0x104bebe7` | **`0x104bebe7`** | **RoTPK SHA-256 Word 6** (`bytes[24..27] = e7 eb 4b 10`) |
| `dbl[10]` | `raw[20]`, `raw[21]` | `0x6e5664ac`, `0x6e5664ac` | **`0x6e5664ac`** | **RoTPK SHA-256 Word 7** (`bytes[28..31] = ac 64 56 6e`) |
| `dbl[11..18]` | `raw[22..37]` | all `0x00000000` | all `0x00000000` | Unprogrammed secondary key/HUK slot |
| `dbl[19]` | `raw[38]`, `raw[39]` | `0xff951271`, `0xff951271` | `0xff951271` | Factory calibration / wafer trim data |
| `dbl[20..22]` | `raw[40..45]` | all `0x00000000` | all `0x00000000` | Unprogrammed |
| `dbl[23..26]` | `raw[46..53]` | wafer/lot/trim words | `0x04348009`, `0x43004000`, `0x2d17822a`, `0x7c9166c0` | Factory die ID / analog calibration trim |
| `dbl[27]` | `raw[54]`, `raw[55]` | `0xf0000101`, `0xf0000101` | **`0xf0000101`** | **Security Bond Fuse Word** (latched into `0x402e0568`: `SEC_BOOT_EN = 1`, `DUAL_CERT_EN = 0`) |
| `dbl[28..29]` | `raw[56..59]` | trim words | `0x000014d2`, `0x0ed5ff1f` | Analog / PMIC / RF calibration trim |
| `dbl[30..31]` | `raw[60..63]` | all `0x00000000` | all `0x00000000` | Unprogrammed |

> **Bit-31 Masking Note in BootROM (`0xffff26a8..0xffff26c6`)**: When `sign_type == 1`, BootROM's `verify_cert` clears MSB bit 31 (`bic r2, r2, #0x80000000`) of each of the 8 32-bit LE words in both the eFUSE RoTPK buffer and the computed public-key SHA-256 buffer prior to `memcmp` (a legacy UNISOC convention from older eFUSE macros that used bit 31 as a word-protect parity bit). On this UMS9117 device, all 32 bits of each word were burned directly into `raw[6..21]`, so `efuse.bin` `dbl[3..10]` matches `SHA-256(boot0_pubkey_blob)` **both across all 256 bits (`32/32` bytes exact) and after bit-31 masking**.

---

## 3. Question 1: `DHTB` Container Structure, RSA Certificates, & RoTPK Hash Comparison

### 3.1 `DHTB` Binary Layout (`Header + Payload + sign_head + Certificate`)

Every signed UNISOC boot/OS image on this platform consists of three contiguous regions:
1. **`DHTB` Header (`0x000..0x1ff`, `512` bytes)**
2. **Executable / Image Payload (`0x200 .. 0x200 + payload_size`)**
3. **Signature Trailer**:
   - **`sign_head` Descriptor (`0x60` bytes at `0x200 + payload_size`)**
   - **Certificate (`0x254` bytes for `sign_type == 1` Key Cert, or `0x234` bytes for `sign_type == 0` Content Cert, at `0x200 + payload_size + 0x60`)**

#### Table 3.1A — `DHTB` Header (`0x200` Bytes) Field Specification

| Offset | Size | Type | Field Name | Value Across Audited Images |
| :--- | :--- | :--- | :--- | :--- |
| `+0x000` | `4 B` | `char[4]` | `magic` | `"DHTB"` (`0x42544844` LE) in all 5 images |
| `+0x004` | `4 B` | `uint32_t` | `version` | `0x00000001` (`1`) in all 5 images |
| `+0x008` | `40 B` | `uint8_t[40]` | `reserved_0` | All `0x00` in all 5 images |
| `+0x030` | `8 B` | `uint64_t` | `payload_size` | `boot0`: `0x71b0` (`29,104` B)<br>`2ndbl`: `0x2ab50` (`174,928` B)<br>`KERNEL_IMG`: `0xb78a80` (`12,028,544` B)<br>`USER_IMG`: `0xa8cea0` (`11,062,944` B)<br>`t117_fdl1_dump_v2`: `0x0` (`0` B) |
| `+0x038` | `276 B` | `uint8_t[276]` | `reserved_1` | All `0x00` on flash. *(At boot, `2ndbl` `0x8010297c..0x80102986` writes `KERNEL_IMG`'s 32-byte `embedded_next_key_hash` into `+0x100..+0x11f` [`0x80a05f00`] in DRAM before jumping to `0x80a06000`.)* |
| `+0x14c` | `4 B` | `uint32_t` | `nand_sct_size` | `boot0` only: `0x00000400` (`1024` B ECC sector size); `0` in all other images |
| `+0x150` | `4 B` | `uint32_t` | `nand_addr_cycles` | `boot0` only: `0x00000005` (`5` address cycles); `0` in others |
| `+0x154` | `8 B` | `uint32_t[2]` | `nand_adv_iomode` | `boot0` only: `0x00000000`, `0x00000000` |
| `+0x15c` | `4 B` | `uint32_t` | `nand_oob_per_sct` | `boot0` only: `0x00000020` (`32` B OOB spare per `1024` B sector = `64` B/page) |
| `+0x160` | `4 B` | `uint32_t` | `nand_ecc_mode` | `boot0` only: `0x00000004` (**SoC `NANDC` 12-bit BCH ECC**, mapped `12 -> 4` by `2ndbl` `0x8011249e`) |
| `+0x164` | `4 B` | `uint32_t` | `nand_ecc_pos` | `boot0` only: `0x00000004` (`21`-byte BCH-12 parity at sector OOB `+4..+24`, i.e., page OOB `+4..+24` and `+36..+56`) |
| `+0x168` | `4 B` | `uint32_t` | `nand_sct_per_page` | `boot0` only: `0x00000002` (`2 x 1024 B = 2048 B` page) |
| `+0x16c` | `8 B` | `uint32_t[2]` | `nand_reserved` | `0x00000000`, `0x00000000` |
| `+0x174` | `108 B` | `uint8_t[108]` | `header_bch8_ecc` | `boot0` only: `58` B active BCH-8 parity + `50` B `0xff` pad protecting the `0x200`-byte `DHTB` header itself (verified by BootROM `0xffff2b00` before reading `boot0` pages) |
| `+0x1e0` | `4 B` | `uint32_t` | `nand_blk_shift` | `boot0` only: `0x00000011` (`17` -> `1 << 17 = 131,072` B block) |
| `+0x1e4` | `4 B` | `uint32_t` | `nand_page_shift` | `boot0` only: `0x0000000b` (`11` -> `1 << 11 = 2,048` B page) |
| `+0x1e8` | `24 B` | `uint8_t[24]` | `reserved_tail` | All `0x00` in all 5 images |

#### Table 3.1B — `sign_head` Trailer Descriptor (`0x60` Bytes at `0x200 + payload_size`)

| Offset | Size | Type | Field Name | `00_boot0` | `01_2ndbl` | `12_kernel` | `13_user` | `t117_fdl1_dump_v2` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `+0x00` | `16 B` | `uint8_t[16]` | `unchecked_prefix` | `00..00` | `00..00` | `00..00` | `00..00` | `822f4fe2 a20000ea 00..00` *(ARM branch!)* |
| `+0x10` | `8 B` | `uint64_t` | `payload_len` | `0x71b0` | `0x2ab50` | `0xb78a80` | `0xa8cea0` | `0x0` |
| `+0x18` | `8 B` | `uint64_t` | `payload_off` | `0x200` | `0x200` | `0x200` | `0x200` | `0x200` |
| `+0x20` | `8 B` | `uint64_t` | `primary_cert_len` | `0x254` | `0x254` | `0x254` | `0x234` | `0x234` |
| `+0x28` | `8 B` | `uint64_t` | `primary_cert_off` | `0x7410` | `0x2adb0` | `0xb78ce0` | `0xa8d100` | `0x260` |
| `+0x30` | `8 B` | `uint64_t` | `secondary_cert_len` | `0x0` | `0x0` | `0x0` | `0x0` | `0x0` |
| `+0x38` | `8 B` | `uint64_t` | `secondary_cert_off` | `0x0` | `0x0` | `0x0` | `0x0` | `0x0` |
| `+0x40` | `32 B` | `uint8_t[32]` | `reserved_pad` | `00..00` | `00..00` | `00..00` | `00..00` | `00..00` |

#### Table 3.1C — Cryptographic Certificate Structure (`sprd_keycert` = `0x254` B vs `sprd_contentcert` = `0x234` B)

| Offset (`sign_type=1`) | Offset (`sign_type=0`) | Size | Type | Field Name | Description & Verification Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `+0x000` | `+0x000` | `4 B` | `uint32_t` | `sign_type` | `1` = Key Certificate (`0x254` B, delegates to next stage); `0` = Content Certificate (`0x234` B, leaf image) |
| `+0x004` | `+0x004` | `4 B` | `uint32_t` | `pubkey_bitlen` | `0x00000800` (`2048` bits LE) |
| `+0x008` | `+0x008` | `4 B` | `uint8_t[4]` | `pubkey_e` | `00 01 00 01` (`65537` BE) |
| `+0x00c` | `+0x00c` | `256 B` | `uint8_t[256]` | `pubkey_n` | 2048-bit RSA modulus (big-endian). **Public-key hash computed over `cert[0x004 : 0x10c]` (`264` bytes = `8 + (pubkey_bitlen >> 3)`).** |
| `+0x10c` | `+0x10c` | `32 B` | `uint8_t[32]` | `embedded_data_hash` | Expected `SHA-256` of `image[0x200 : 0x200 + payload_size]` |
| `+0x12c` | *(absent)* | `32 B` | `uint8_t[32]` | `embedded_next_key_hash` | *(Only when `sign_type == 1`)* Delegated `SHA-256(next_stage_cert[0x004 : 0x10c])` |
| `+0x14c` | `+0x12c` | `4 B` | `uint32_t` | `type_flags` | `0x00000001` (`1` in all 5 images; BootROM checks `== 1` at `0xffff2684` / `0xffff2720`) |
| `+0x150` | `+0x130` | `4 B` | `uint32_t` | `anti_rollback_ver` | `0x00000000` in all 4 OEM images; `0xffffffff` in `t117_fdl1_dump_v2.bin` (must be `>= popcount(efuse_dbl[2])`) |
| `+0x154` | `+0x134` | `256 B` | `uint8_t[256]` | `rsa_signature` | Raw RSA-2048 PKCS#1 v1.5 block (`00 01 FF..FF 00 || msg`, **no ASN.1 DigestInfo wrapper**), where `msg` is the raw `72`-byte region `cert[0x10c : 0x154]` (`sign_type == 1`) or `40`-byte region `cert[0x10c : 0x134]` (`sign_type == 0`), length `(32 << sign_type) + 8`! |

### 3.2 Extracted RSA-2048 Public Keys, Signatures, & eFUSE RoTPK Comparison

| Image | `sign_type` | Signer Key Tier | `SHA-256(cert[0x004:0x10c])` (Public Key Hash) | Matches `efuse.bin` `dbl[3..10]`? | Parent Delegated Hash Match? | `embedded_next_key_hash` | RSA-2048 Signature Valid? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `00_boot0_splloader` | `1` (`0x254`) | **Key 1 (RoTPK)** | **`9012b214076481f4f6802549d0633dbe6c923f4f2865f587e7eb4b10ac64566e`** | **YES (100% Exact Match)** | Anchored in eFUSE `dbl[3..10]` | `b0cce09b...ec31e785` (**Key 2**) | **VALID** (`ver = 0`) |
| `01_boot1_2ndbl` | `1` (`0x254`) | **Key 2** | **`b0cce09bbdb637fdf19ccf1f59b9722ae184be6c6e634ce82e22fe28ec31e785`** | No (Tier 2 Key) | **YES** (Matches `boot0` `next_key_hash`) | `f2ca815f...876003f5` (**Key 3**) | **VALID** (`ver = 0`) |
| `12_kernel_img_cp_modem` | `1` (`0x254`) | **Key 3** | **`f2ca815f8d618dfa77571c5e3d7e5e18cbd395e2ec6ffcef1e37098f876003f5`** | No (Tier 3 Key) | **YES** (Matches `2ndbl` `next_key_hash`) | `f2ca815f...876003f5` (**Key 3**) | **VALID** (`ver = 0`) |
| `13_user_img_ap_threadx` | `0` (`0x234`) | **Key 3** | **`f2ca815f8d618dfa77571c5e3d7e5e18cbd395e2ec6ffcef1e37098f876003f5`** | No (Tier 3 Key) | **YES** (Matches `KERNEL_IMG` `next_key_hash`) | `null` (leaf cert) | **VALID** (`ver = 0`) |
| `t117_fdl1_dump_v2.bin` | `0` (`0x234`) | Self-Signed FDL1 Key | `dc044df2b233144104cf2f3e6f7c4b88a1dd88013c05d5e6200cf34ef2bde3d0` | **NO** | **NO** (Accepted via BootROM `0xffff2648` `sign_type=0` flaw) | `null` (leaf cert) | **VALID** (self-signed, `ver = 0xffffffff`) |

*(Note on trailing bytes in `13_user_img_ap_threadx.bin`: The active `DHTB` container ends cleanly at `0xa8d334`. In the full partition file `13_user_img_ap_threadx.bin`, bytes `0xa8d370..0xa8d5a3` inside the final flash page contain an unreferenced leftover `sign_type = 0` **Key 3** certificate [`rsa_signature_valid = True`, `ver = 0`, `embedded_data_hash = 159c3822...`] from a slightly larger earlier `USER_IMG` build.)*

### 3.3 Why Raw Partition Payload SHA-256 Matches `boot0` Directly (`0356910d...`) While Larger Raw Dumps Differ

- **`00_boot0_splloader`** (`15` NAND pages, `29,104` B payload): `SHA-256(raw_dump[0x200:0x73b0])` = `0356910da66979b49bb55cf6824a6babe12e054eb574e2bae3d4d6d96ddfea9f` == **`cert.embedded_data_hash`** (exact match; Block 0 and backup Block 1 at `+0x20000` are byte-for-byte identical).
- **`01_boot1_2ndbl`** (`86` pages), **`12_kernel_img_cp_modem`** (`5,874` pages), and **`13_user_img_ap_threadx`** (`5,402` pages):
  - Instruction-level emulation of UNISOC's SHA-256 implementation (`0x80103d08..0x80104084`) confirms it is **100% standard FIPS 180-4 SHA-256**.
  - Disassembly of `boot0` (`0x739c..0x73ba`), `boot0` `DHTB` header (`+0x160 = 4`, `+0x164 = 4`), and inspection of `spreadtrum_flash/t117_fdl/nand_dump.c:156-157` prove the reason: on this device, Dosilicon DS35M1GA on-die ECC is **disabled** (`Feature 0xB0 bit 4 = 0`), and all boot stages configure UNISOC's SoC `NANDC` (`0x21a00000`) for **hardware 12-bit BCH ECC** (`21` parity bytes per `1024 B` sector stored at OOB `+4..+24` and `+36..+56`).
  - The read-only backup dumper (`t117_fdl1_dump_v2.bin`) intentionally disabled `NANDC` BCH (`MEM4(NANDC + 0x210) = ~0u`) to preserve raw `2048 + 64` B pages without modifying flash state. While the `15`-page `boot0` region has zero raw NAND bitflips, multi-megabyte regions naturally contain sparse single-bit raw NAND bitflips that `NANDC` hardware BCH-12 corrects transparently in RAM during normal boot prior to SHA-256 verification.

---

## 4. Question 2: BootROM (`brom.bin`) Disassembly & Why `t117_fdl1_dump_v2.bin` Executed Over USB

### 4.1 BootROM Memory Map & Exported Crypto/eFUSE Vtable (`0xffff0000..0xffff7fff`)

- `brom.bin` (`32,768` B) maps to **`0xffff0000`** with ARM exception vectors at `0xffff0000..0xffff001f`.
- Low routines (`0xffff0020..0xffff1ee4`) execute in **32-bit ARM** mode:
  - `0xffff0144` / `0xffff01bc` / `0xffff0494`: SHA-256 init/update/oneshot
  - `0xffff1618`: RSA-2048 (`e` + `N`) modular exponentiation & PKCS#1 v1.5 type-`0x01` unpadding
  - `0xffff1ba8..0xffff1ee4`: eFUSE MMIO driver (`0x40240000`)
  - **`0xffff69f8`**: BootROM exported function-pointer vtable consumed by `00_boot0_splloader` (via `*(0x0000100c) = 0xffff69f8`):
    `[0xffff0494 (sha256), 0xffff1618 (rsa2048_open), 0xffff1eb8 (efuse_double_read), 0xffff1ed0 (efuse_raw_read)]`.
- High-level boot logic, USB `BSL` protocol, SPI-NAND `boot0` loader, and `DHTB` Secure Boot verifiers (`0xffff1ef0..0xffff5fff`) execute in **Thumb-2** mode.

### 4.2 Both USB FDL1 and SPI-NAND `boot0` Cold-Boot Call the Same Gate `0xffff1ef0(0x00006200)`

1. **USB FDL1 Download Path (`BSL_CMD_EXEC_DATA`)**:
   - Downloads FDL1 into IRAM at **`0x00006200`** (`*(r4 + 0x10) = 0x00006200`, stored at `0xffff442e`), then calls `0xffff4482`, which tail-branches directly to **`0xffff1ef0(0x00006200)`**:
     ```arm
     ffff4492: 4823       ldr     r0, [pc, #140]   @ r0 = 0x00004xxx (download ctx)
     ffff4494: 6900       ldr     r0, [r0, #16]    @ r0 = 0x00006200 (load_addr)
     ffff4496: e8bd 4010  ldmia.w sp!, {r4, lr}
     ffff449a: f7fd bd29  b.w     0xffff1ef0       @ Secure Boot DHTB gate!
     ```
   - Only if `0xffff1ef0(0x00006200)` returns **`1`** does the USB dispatcher jump to `0x00006200 + 0x200 = 0x00006400`.

2. **SPI-NAND Cold-Boot Path (`boot0`)**:
   - `0xffff2b00` reads page 0 of Block 0 (fallback Block 1), checks `"DHTB"` magic, and verifies the `108`-byte BCH-8 ECC parity at `DHTB + 0x174..0x1df` over the `0x200`-byte `DHTB` header.
   - `0xffff2aa6` parses the NAND BCH-12 layout fields at `DHTB + 0x14c..0x1e4` and loads `0x8000` bytes of `boot0` via `NANDC` hardware BCH-12 into IRAM at **`0x00006200`**.
   - At `0xffff208e`, BootROM calls **`bl 0xffff1ef0`** with `r0 = 0x00006200`; if `r0 == 1`, it jumps to **`0x00006400`**.

### 4.3 Hardware Fuse Gate Evaluation Inside `0xffff1ef0` (`SEC_BOOT_EN == 1` AND `RoTPK_VALID == 1`)

```arm
@ 0xffff236a: check_sec_boot_en() -> reads *(0x402e0568) bit 0
ffff236a: 4962       ldr   r1, [pc, #392]    @ *(0xffff24f4) = 0x402e0568
ffff236c: 2000       movs  r0, #0
ffff236e: 6809       ldr   r1, [r1, #0]      @ r1 = 0xf0000101
ffff2370: 07c9       lsls  r1, r1, #31       @ shifts bit 0 into sign/carry (bit 31 = 1, Z = 0)
ffff2372: d000       beq.n 0xffff2376        @ NOT taken (bit 0 == 1)
ffff2374: 2001       movs  r0, #1            @ returns 1 (SEC_BOOT_EN IS ACTIVE!)
ffff2376: 4770       bx    lr

@ 0xffff2386: check_dual_cert_en() -> reads *(0x402e0568) bit 4
ffff2386: 495b       ldr   r1, [pc, #364]    @ *(0xffff24f4) = 0x402e0568
ffff2388: 2000       movs  r0, #0
ffff238a: 6809       ldr   r1, [r1, #0]      @ r1 = 0xf0000101
ffff238c: 06c9       lsls  r1, r1, #27       @ shifts bit 4 into sign bit 31 (bit 4 = 0 -> N = 0)
ffff238e: d500       bpl.n 0xffff2392        @ TAKEN!
ffff2390: 2001       movs  r0, #1
ffff2392: 4770       bx    lr                @ returns 0 (secondary cert NOT required)

@ 0xffff2394: check_rotpk_valid() -> reads eFUSE raw[0] bits [21:6] == 0xffff
ffff2394: 4859       ldr   r0, [pc, #356]    @ IRAM efuse cache ptr
...
ffff23d8: 6800       ldr   r0, [r0, #0]      @ r0 = raw[0] = 0x003fffc0
ffff23da: f3c0 108f  ubfx  r0, r0, #6, #16   @ r0 = (0x003fffc0 >> 6) & 0xffff = 0xffff
ffff23de: f5a0 417f  sub.w r1, r0, #65280    @ r1 = r0 - 0xff00
ffff23e2: 39ff       subs  r1, #255          @ r1 = r1 - 0x00ff -> 0 (Z = 1!)
ffff23e4: d003       beq.n 0xffff23ee        @ TAKEN!
...
ffff23ee: 2401       movs  r4, #1            @ returns 1 (RoTPK FUSE LOCKED & VALID!)
```

Inside `0xffff1ef0(0x00006200)`:
- `0xffff1f24: bl 0xffff236a` returns **`1`** -> branches at `0xffff1f2a` to `0xffff1f3e`.
- `0xffff1f3e: bl 0xffff2394` returns **`1`** -> branches at `0xffff1f44` to `0xffff1f4c`.
- `0xffff1f56: bl 0xffff2788` (**`verify_dhtb_primary(0x00006200)` IS EXECUTED!**).

### 4.4 Root-Cause Proof: The `sign_type == 0` Public-Key Hash Check Omission in BootROM `0xffff2648`

`0xffff2788` checks `"DHTB"` magic (`0x2db8` literal), reads `efuse_dbl[3..10]` (the 32-byte eFUSE RoTPK hash) into stack buffer `r0`, computes `SHA-256(image[0x200 : 0x200 + payload_size])` into stack buffer `r1`, locates the primary certificate via `sign_head + 0x28` in `r2`, and calls **`0xffff2648(r0 = efuse_rotpk_hash, r1 = computed_payload_sha256, r2 = cert_ptr)`**.

Disassembly of `0xffff2648` (`brom.bin`):

```arm
ffff2648: e92d 43f0  stmdb sp!, {r4, r5, r6, r7, r8, r9, lr}
ffff264c: 4606       mov   r6, r0            @ r6 = efuse_rotpk_hash (32B from dbl[3..10])
ffff264e: b0c9       sub   sp, #292
ffff2650: 7817       ldrb  r7, [r2, #0]      @ r7 = cert->sign_type (0 or 1)
ffff2652: 4689       mov   r9, r1            @ r9 = computed_payload_sha256
...
ffff2674: b3cf       cbz   r7, 0xffff26ea    @ IF sign_type == 0 -> branch to 0xffff26ea -> 0xffff271c!
ffff2676: 2f01       cmp   r7, #1            @ ELSE IF sign_type == 1 -> fall through to 0xffff2680

@ === PATH A: sign_type == 1 (Key Certificate, e.g. stock 00_boot0_splloader) ===
ffff2696: 6860       ldr   r0, [r4, #4]      @ key_bits = 2048
ffff2698: aa41       add   r2, sp, #260      @ sp + 0x104 = computed_pubkey_hash
ffff269a: eb01 01d0  add.w r1, r1, r0, lsr #3
ffff269e: 1d20       adds  r0, r4, #4
ffff26a0: f7ff ff94  bl    0xffff25cc        @ sha256(cert + 4, 264, sp + 0x104)
...                                          @ (0xffff26a8..26c6 masks bit 31 of 8 words in sp+0x104 and r6)
ffff26d2: f003 fa3f  bl    0xffff5b54        @ memcmp(computed_payload_sha256, cert + 0x10c, 32)
ffff26d6: b928       cbnz  r0, 0xffff26e4    @ fail if payload hash mismatch
ffff26d8: 2220       movs  r2, #32
ffff26da: a941       add   r1, sp, #260
ffff26dc: 4630       mov   r0, r6            @ r0 = efuse_rotpk_hash!
ffff26de: f003 fa39  bl    0xffff5b54        @ memcmp(efuse_rotpk_hash, sp + 0x104, 32) -- ENFORCED!
ffff26e2: b118       cbz   r0, 0xffff26ec    @ proceed to RSA-2048 verify ONLY if eFUSE RoTPK matches!

@ === PATH B: sign_type == 0 (Content Certificate, e.g. t117_fdl1_dump_v2.bin) ===
ffff271c: f8d4 212c  ldr.w r2, [r4, #300]    @ cert->type_flags at +0x12c (must == 1)
ffff2720: 2a01       cmp   r2, #1
ffff2722: d1b5       bne.n 0xffff2690
ffff2724: f8d4 2130  ldr.w r2, [r4, #304]    @ cert->anti_rollback_ver at +0x130 (0xffffffff >= 0)
ffff2728: 4282       cmp   r2, r0
ffff272a: d3b1       bcc.n 0xffff2690
ffff272c: 6860       ldr   r0, [r4, #4]      @ key_bits = 2048
ffff272e: aa41       add   r2, sp, #260      @ sp + 0x104 = computed_pubkey_hash
ffff2730: eb01 01d0  add.w r1, r1, r0, lsr #3
ffff2734: 1d20       adds  r0, r4, #4
ffff2736: f7ff ff49  bl    0xffff25cc        @ sha256(cert + 4, 264, sp + 0x104) -- COMPUTED...
ffff273a: f504 7186  add.w r1, r4, #268      @ r1 = cert + 0x10c (embedded_data_hash)
ffff273e: 2220       movs  r2, #32
ffff2740: 460e       mov   r6, r1            @ BUG: OVERWRITES r6 (efuse_rotpk_hash!) WITH cert + 0x10c!
ffff2742: 4648       mov   r0, r9
ffff2744: f003 fa06  bl    0xffff5b54        @ memcmp(computed_payload_sha256, cert + 0x10c, 32)
ffff2748: 2800       cmp   r0, #0
ffff274a: d1cb       bne.n 0xffff26e4
ffff274c: 9500       str   r5, [sp, #0]      @ BUG: sp + 0x104 IS NEVER COMPARED TO efuse_rotpk_hash!
ffff274e: 6862       ldr   r2, [r4, #4]
ffff2750: f104 010c  add.w r1, r4, #12       @ cert->pubkey_n
ffff2754: 1f08       subs  r0, r1, #4        @ cert->pubkey_e
ffff2756: f504 739a  add.w r3, r4, #308      @ cert->rsa_signature (+0x134)
ffff275a: f7fe ef5e  blx   0xffff1618        @ rsa2048_verify() against cert's OWN unauthenticated key!
```

How `t117_fdl1_dump_v2.bin` (`spreadtrum_flash/t117_fdl/start.s`) satisfies this path:
1. `DHTB` header (`0x000..0x1ff`) sets `magic = "DHTB"`, `version = 1`, `payload_size = 0`.
2. Because `payload_size == 0`, BootROM hashes `0` bytes at `0x6400` -> `SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, and locates `sign_head` immediately at `0x6200 + 0x200 = 0x6400` (which is also the execution entry point!).
3. `sign_head[0x00..0x07]` (never checked by `0xffff2788`) contains two 32-bit ARM instructions:
   - `0x6400`: `e24f2f82` (`sub r2, pc, #0x208` -> loads `0x6200` into `r2`)
   - `0x6404`: `ea0000a2` (`b 0x6694` -> jumps cleanly over the `0x60`-byte `sign_head` and `0x234`-byte certificate directly into the FDL1 code appended after `+0x494`!).
4. `cert` at `+0x260` has `sign_type = 0`, `type_flags = 1`, `anti_rollback_ver = 0xffffffff`, `embedded_data_hash = SHA-256("")`, and a valid self-signed RSA-2048 signature. `0xffff2648` takes Path B (`0xffff271c`), skips the eFUSE RoTPK comparison, validates the self-signed RSA signature, returns `1`, skips `0xffff2962` because `0x402e0568` bit 4 is `0` (`0xffff1f5e..0xffff1f64`), and jumps to `0x00006400`.
5. **Cold-Boot Implication**: Because SPI-NAND cold boot calls the exact same `0xffff1ef0(0x00006200)` gate (`0xffff208e`), this immutable silicon ROM bug exists on both USB FDL1 download and SPI-NAND `boot0` cold boot (with SPI-NAND additionally requiring the non-cryptographic `108`-byte header BCH-8 ECC at `DHTB + 0x174..0x1df` checked by `0xffff2b00`). Stock `00_boot0_splloader` uses `sign_type = 1`, so during stock cold boot Path A (`0xffff2680..0xffff2714`) executes and verifies Key 1 against eFUSE `dbl[3..10]`.

---

## 5. Question 3: Stage 1 (`00_boot0_splloader`) -> Stage 2 (`01_boot1_2ndbl`) Verification

### 5.1 Load & Execution Address of `00_boot0_splloader`

- **Container Load Address**: **`0x00006200`** (IRAM)
- **ARM Entry Point (`DHTB + 0x200`)**: **`0x00006400`**
  - `0x00006400: ldr pc, [pc, #0x6c]` -> `0x00006474` -> switches via `bx` to Thumb-2 scatter initializer `0x00006480`.
  - `0x00006480..0x0000653f`: Decompresses (`sprd_lzdec3`) initialized `.data` to IRAM `0x00000000..0x000010a8` (setting `*(0x0000100c) = 0xffff69f8`, the BootROM crypto/eFUSE vtable pointer), zeroes `.bss` `0x000010a8..0x00004890`, sets `SP = 0x00004800`, and enters **`boot0_main` at `0x00007d6c`**.

### 5.2 Disassembly of `BOOT1` (`01_boot1_2ndbl`) Loading & RSA-2048 Enforcement

1. `boot0_main` (`0x00007d6c`) initializes clocks, UART, and LPDDR DRAM (`0x00008822`), then reads `01_boot1_2ndbl` from SPI-NAND blocks `2..5` (starting at flash offset `0x40000`, using `NANDC` hardware 12-bit BCH ECC) into DRAM at **`0x80100000`**.
2. At `0x00007f34..0x00007f78`, `boot0` checks the hardware Secure Boot fuses and verifies `2ndbl`:
   - Calls `0x00007984()` (`*(0x402e0568) & 1` -> **`1`**) and `0x00007992()` (eFUSE `raw[0]` bits `[21:6] == 0xffff` -> **`1`**).
   - Because both return `1`, `boot0` invokes **`0x00007ba8(parent = 0x00006200, child = 0x80100000)`**:
     - Extracts `boot0`'s own `embedded_next_key_hash` (**Key 2**: `b0cce09b...ec31e785`) from `0x6200 + 0x7410 + 0x12c`.
     - Computes `SHA-256` over `2ndbl` payload `[0x80100200 .. 0x80100200 + 0x2ab50]` via BootROM's `0xffff0494`.
     - Calls **`0x00007a82` (`verify_cert`)**.
3. **`boot0` `0x00007a82` Fixes BootROM's `sign_type == 0` Flaw**:
   ```arm
   @ Inside boot0 verify_cert (0x00007a82), sign_type == 0 branch (0x00007b30):
   7b3a: f7ff ff4d  bl   0x79d8          @ sha256(cert + 4, 264, sp + 0x104)
   7b3e: 984b       ldr  r0, [sp, #300]  @ expected_payload_sha256
   7b40: 2220       movs r2, #32
   7b42: 4631       mov  r1, r6          @ cert + 0x10c
   7b44: f003 f90c  bl   0xad60          @ memcmp(expected_payload_sha256, cert + 0x10c, 32)
   7b48: 2800       cmp  r0, #0
   7b4a: d1cf       bne.n 0x7aec         @ -> "cert key invalid"
   7b4c: 984a       ldr  r0, [sp, #296]  @ expected_pubkey_hash (Key 2 hash from boot0 cert!)
   7b4e: 2220       movs r2, #32
   7b50: a941       add  r1, sp, #260    @ sp + 0x104 (SHA-256 of 2ndbl cert pubkey)
   7b52: f003 f905  bl   0xad60          @ memcmp(Key2_hash, sp + 0x104, 32) -- PATCHED & ENFORCED!
   7b56: 2800       cmp  r0, #0
   7b58: d1c8       bne.n 0x7aec         @ -> "cert key invalid"
   ```
4. **Definitive Answer for Stage 1 -> Stage 2**:
   - **Stock `00_boot0_splloader` strictly enforces full RSA-2048 signature verification on `01_boot1_2ndbl` against Key 2 (`b0cce09b...`)** whenever `SEC_BOOT_EN == 1` and `RoTPK_VALID == 1` (both of which are `1` in hardware on this phone).
   - Stock `splloader` **will NOT boot an unsigned, self-signed (`sign_type = 0` or `1`), or merely re-hashed `2ndbl`** — on verification failure it prints `"verify boot1 fail: %x\n"` and halts in an infinite loop at `0x00007f78` (`b.n 0x7f78`). On success, it jumps to `2ndbl` entry **`0x80100200`**.

---

## 6. Question 4: Stage 2 (`01_boot1_2ndbl`) & Stage 3 (`12_kernel_img_cp_modem`) -> OS & Data Partitions Verification

### 6.1 Load & Execution Address of `01_boot1_2ndbl`

- **Container Load Address**: **`0x80100000`** (DRAM)
- **ARM Entry Point (`DHTB + 0x200`)**: **`0x80100200`**
  - Sets `SP = 0x800a0000`, runs scatter table `0x801002c0` (`sprd_lzdec3` decompresses `.data` from `0x80129d00` to `0x80140200..0x80142f08`, zeroes `.bss` `0x80142f08..0x802cad00`), and enters Thumb-2 **`boot1_main` at `0x8010285a`**.

### 6.2 What `01_boot1_2ndbl` Loads & Verifies During Cold Boot (`0x8010285a..0x801029aa`)

1. `boot1_main` initializes the VBM/FTL flash translation layer (`SCI_FTL_Load`, parsing `19_vbm_boot_map.bin` blocks `6..9`), checks whether a Redbend FOTA update flag is pending (`0x80117850`), and calls **`load_kernel` (`0x80102bd0`)**.
2. `load_kernel` (`0x80102bd0..0x80102c74`) opens **only VBM partition ID `0x00000003` (`12_kernel_img_cp_modem`)** and reads the entire `DHTB` container (`0xb78f34` B) into DRAM at **`0x80a05e00`** (entry point **`0x80a06000`**).
3. Disassembly of `2ndbl`'s verification gate (`0x80102948..0x801029aa`):
   ```arm
   80102948: f001 fb54  bl   0x80103ff4   @ check_sec_boot_en(): *(0x402e0568) & 1 -> returns 1
   8010294c: b1e8       cbz  r0, 0x8010298a
   8010294e: f001 fb58  bl   0x80104002   @ check_rotpk_valid(): efuse raw[0][21:6]==0xffff -> returns 1
   80102952: b1d0       cbz  r0, 0x8010298a
   ...
   80102960: 4c88       ldr  r4, [pc, #544] @ r4 = 0x80a05e00 (KERNEL_IMG base)
   80102962: 4889       ldr  r0, [pc, #548] @ r0 = 0x80100000 (2ndbl base)
   80102964: 4621       mov  r1, r4
   80102966: f001 fc44  bl   0x801041f2   @ verify_dhtb_child(0x80100000, 0x80a05e00) -> 0x801040da
   8010296a: b1c0       cbz  r0, 0x8010299e @ ON FAIL -> prints "verify kernel fail: %x\n" & spins at 0x801029aa!
   ...
   8010297a: 4620       mov  r0, r4
   8010297c: f001 fb96  bl   0x801040ac   @ extract KERNEL_IMG embedded_next_key_hash (Key 3) to sp
   80102980: 4888       ldr  r0, [pc, #544] @ r0 = 0x80a05f00 (KERNEL_IMG DHTB + 0x100)
   80102982: 2220       movs r2, #32
   80102984: 4669       mov  r1, sp
   80102986: f020 ee4e  blx  0x80123624   @ memcpy(0x80a05f00, Key3_hash, 32)
   ...
   80102998: f7fd ec6c  blx  0x80100274   @ jump to KERNEL_IMG entry 0x80a06000!
   ```
   - Like `boot0`, `2ndbl`'s `verify_cert` (`0x801040da`) enforces `memcmp(Key3_hash, SHA256(cert_pubkey), 32) == 0` in **both** `sign_type == 1` (`0x80104132`) and `sign_type == 0` (`0x8010419e`).
   - Verification is **conditional on `SEC_BOOT_EN` (`0x402e0568` bit 0) AND `RoTPK_VALID` (eFUSE `raw[0]` bits `[21:6] == 0xffff`)** — because **both bits are permanently `1` on this hardware**, RSA-2048 verification of `KERNEL_IMG` is strictly enforced on every boot.

### 6.3 What `2ndbl` Does in USB FDL2 Flash Mode (`0x8014212c` Verified-Partition Table)

`01_boot1_2ndbl` also contains the embedded FDL2 USB flash downloader (`0x80112358..0x80112d7c`). Decompressing `2ndbl`'s `.data` section (`0x80129d00 -> 0x80140200`) reveals the 4-entry Secure Boot partition table at **`0x8014212c`**:

| Index | Table Entry Addr | Partition ID | Name | Parent Key Source | Enforced in FDL2 When `SEC_BOOT_EN && RoTPK_VALID`? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0` | `0x8014212c` | `0x00000001` | `"boot0"` | eFUSE RoTPK (**Key 1**) | **YES** (`0x80112c2c` -> `0x801040da`, no `sign_type=0` flaw) |
| `1` | `0x8014213c` | `0x00000002` | `"boot1"` | `boot0` cert (**Key 2**) | **YES** |
| `2` | `0x8014214c` | `0x00000003` | `"kernelimg"` | `boot1` cert (**Key 3**) | **YES** |
| `3` | `0x8014215c` | `0x00000004` | `"userimg"` | `kernelimg` cert (**Key 3**) | **YES** |

All other 16 partitions are **absent** from `0x8014212c` and undergo **zero** cryptographic verification even when flashed via official FDL2.

### 6.4 Stage 3 (`12_kernel_img_cp_modem`) Verification of `USER_IMG` (`13_user_img_ap_threadx`) & Other Partitions

Because `2ndbl` only loads `KERNEL_IMG` during normal boot, we disassembled `12_kernel_img_cp_modem` (base `0x80a05e00`, entry `0x80a06000`) to determine how `USER_IMG` and the remaining partitions are loaded:

1. **`13_user_img_ap_threadx` (`USER_IMG`) IS Strictly RSA-2048 Verified by `KERNEL_IMG` at Boot**:
   - Inside `KERNEL_IMG`'s RTOS startup routine (`0x80b32b8c`), at **`0x80b32d54..0x80b32d76`**:
     ```arm
     80b32d54: f07b fcd4  bl   0x80bae700      @ check_sec_boot_en(): *(0x402e0568) & 1 -> 1
     80b32d58: b168       cbz  r0, 0x80b32d76
     80b32d5a: f07b fcd8  bl   0x80bae70e      @ check_rotpk_valid(): efuse raw[0][21:6]==0xffff -> 1
     80b32d5e: b150       cbz  r0, 0x80b32d76
     80b32d60: f7ff fd56  bl   0x80b32810      @ verify_user_img()!
     80b32d64: b938       cbnz r0, 0x80b32d76  @ continue boot ONLY if r0 != 0 (valid)
     80b32d66: f240 326a  movw r2, #874        @ line 874
     80b32d6a: f2af 31d8  subw r1, pc, #984    @ "init.c"
     80b32d6e: f2af 30d4  subw r0, pc, #980    @ assertion expression
     80b32d72: f100 f242  bl   0x810331fa      @ SCI_Assert() -> HARD RTOS PANIC!
     ```
   - `verify_user_img` (`0x80b32810..0x80b32b8a`) opens VBM partition `0x00000004` (`USER_IMG`), reads the `DHTB` header (`0x200` B), streams all `payload_size` (`0xa8cea0`) bytes in `64 KiB` chunks through SHA-256 (`0x80b67724` / `0x80b67764` / `0x80b67962`), loads the delegated **Key 3** hash from **`0x80a05f00`** (`0x80b32b0a`), reads the `0x234`-byte certificate, and calls **`0x80bae7a8` (`verify_cert`)**.
   - `0x80bae7a8` enforces `memcmp(Key3_hash, SHA256(cert_pubkey), 32) == 0` for **both** `sign_type == 1` and `sign_type == 0`, validates the RSA-2048 signature, checks anti-rollback against eFUSE `dbl[2]`, and **even auto-burns eFUSE `dbl[2]` anti-rollback bits (`0x810e964a`) if `cert.anti_rollback_ver > efuse_ver`**. Like `2ndbl`, this check is conditional on `SEC_BOOT_EN && RoTPK_VALID` (both `1` in hardware).

2. **`G_DSPCODE`, `LTE_DSPCODE`, `CM4`, `MMIRES`, `userdata_fs`, and `sys_fs_data`**:
   - **`14_mmires_res_240x320.bin` (`MMIRES`)**: Starts with plain `"sres0001"` magic (`7372657330303031`). **Completely unchecked** by `2ndbl` and `KERNEL_IMG` (no `DHTB`, no hash, no RSA signature).
   - **`15_userdata_fs.bin` & `17_sys_fs_data.bin`**: Writable FAT / FTL data filesystems. **Completely unchecked** cryptographically by `2ndbl` and `KERNEL_IMG`.
   - **`05_g_dspcode_dm_dsp.bin` & `06_lte_dspcode_ltea_dsp.bin`**: Unchecked by `2ndbl`; loaded at runtime by `KERNEL_IMG` with only a non-cryptographic checksum check (`"[CHK_IMG] Dsp ChkSum"` at `0x8134f3dd`), **no `DHTB` or RSA signature**.
   - **`07_cm4.bin` & `08_cm4_ab.bin`**: Completely erased (`0xff`-filled, unused on this SKU) and **unchecked**.

---

## 7. Complete 20-Partition Modification & Signing Requirements Matrix

| # | Partition File | VBM / Flash ID | Size | `DHTB`? | Verified at Cold Boot By | Verified in FDL2 USB Flash? | Signing Requirement Under Stock Boot Chain |
| :-: | :--- | :--- | ---: | :-: | :--- | :-: | :--- |
| `00` | `00_boot0_splloader.bin` | `0x00000001` (raw blks `0..1`) | `256 KiB` | **Yes** (`sign_type=1`) | **BootROM** `0xffff1ef0` -> `0xffff2648` + header BCH-8 (`0xffff2b00`) | **Yes** (**Key 1**) | Stock `sign_type=1` checks **Key 1 (eFUSE RoTPK)** *(Note: immutable BootROM `0xffff2648` has `sign_type=0` pubkey-check omission; NAND writes must include `DHTB+0x174` BCH-8 + OOB `NANDC` BCH-12)* |
| `01` | `01_boot1_2ndbl.bin` | `0x00000002` (raw blks `2..5`) | `512 KiB` | **Yes** (`sign_type=1`) | **`00_boot0`** `0x7ba8` -> `0x7a82` | **Yes** (**Key 2**) | **RSA-2048 Key 2 signature REQUIRED** under stock `boot0` (both `sign_type=0` and `1` enforced) |
| `02` | `02_nvitem_fixnv1.bin` | `0x80000001` | `512 KiB` | No | None (Modem NV CRC16 only) | No | **Unsigned** (valid NV CRC16 + `NANDC` BCH-12 OOB only) |
| `03` | `03_prodinfo_phasecheck.bin` | `0x80000002` | `128 KiB` | No | None (`SP09` struct) | No | **Unsigned** |
| `04` | `04_nvitem_fixnv2_bak.bin` | `0x80000003` | `512 KiB` | No | None (Modem NV CRC16 only) | No | **Unsigned** (valid NV CRC16 + `NANDC` BCH-12 OOB only) |
| `05` | `05_g_dspcode_dm_dsp.bin` | `0x80000004` | `3.5 MiB` | No | `KERNEL_IMG` non-crypto checksum only | No | **Unsigned** (must satisfy non-crypto DSP checksum) |
| `06` | `06_lte_dspcode_ltea_dsp.bin` | `0x80000005` | `2.625 MiB` | No | `KERNEL_IMG` non-crypto checksum only | No | **Unsigned** (must satisfy non-crypto DSP checksum) |
| `07` | `07_cm4.bin` | `0x80000006` | `128 KiB` | No | None (all `0xFF` unused) | No | **Unsigned** (unused) |
| `08` | `08_cm4_ab.bin` | `0x80000007` | `256 KiB` | No | None (all `0xFF` unused) | No | **Unsigned** (unused) |
| `09` | `09_deltanv.bin` | `0x80000008` | `128 KiB` | No | None (NV CRC only) | No | **Unsigned** |
| `10` | `10_runningnv_1.bin` | `0x80000009` | `768 KiB` | No | None | No | **Unsigned** (runtime EFS NV) |
| `11` | `11_runningnv_efs.bin` | `0x8000000a` | `768 KiB` | No | None | No | **Unsigned** (runtime EFS NV) |
| `12` | `12_kernel_img_cp_modem.bin` | `0x00000003` | `14.0 MiB` | **Yes** (`sign_type=1`) | **`01_2ndbl`** `0x801041f2` -> `0x801040da` | **Yes** (**Key 3**) | **RSA-2048 Key 3 signature REQUIRED** under stock `2ndbl` (both `sign_type=0` and `1` enforced) |
| `13` | `13_user_img_ap_threadx.bin` | `0x00000004` | `16.0 MiB` | **Yes** (`sign_type=0`) | **`12_kernel_img`** `0x80b32810` -> `0x80bae7a8` | **Yes** (**Key 3**) | **RSA-2048 Key 3 signature REQUIRED** under stock `KERNEL_IMG` (panics at `init.c:874` on mismatch) |
| `14` | `14_mmires_res_240x320.bin` | `0x8000000b` | `10.0 MiB` | No | **Completely Unchecked** | No | **Unsigned — Directly Modifiable** (`sres0001` UI resources; requires valid `NANDC` BCH-12 OOB when written to flash) |
| `15` | `15_userdata_fs.bin` | `0x40000001` | `11.125 MiB` | No | **Completely Unchecked** | No | **Unsigned — Directly Modifiable** (FAT user filesystem) |
| `16` | `16_fota.bin` | `0x8000000c` | `6.5 MiB` | No | Unchecked when idle (`0xFF`) | No | **Unsigned staging area** (target `KERNEL_IMG`/`USER_IMG` still verified at boot) |
| `17` | `17_sys_fs_data.bin` | `0x40000002` | `10.0 MiB` | No | **Completely Unchecked** | No | **Unsigned — Directly Modifiable** (RTOS system data filesystem) |
| `18` | `18_vbm_spare_pool.bin` | Spare Pool | `39.75 MiB` | No | Unchecked | N/A | FTL bad-block / wear-leveling spare pool |
| `19` | `19_vbm_boot_map.bin` | `VBM_BOOT` (blks `6..9`) | `512 KiB` | No | `2ndbl` `SCI_FTL_Load` (`_MAP` struct/CRC) | Managed | **Unsigned** (`_MAP` metadata integrity only) |
