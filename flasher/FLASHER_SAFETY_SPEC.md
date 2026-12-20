# JioBharat V4 (`JBV191M2`) Safe SPI-NAND MMIRES Flasher Specification

## 1. Scope & Hardware Safety Boundary

This specification documents the safety architecture of the custom SRAM FDL1 firmware (`flasher/t117_fdl1_mod_safe.bin`) and host CLI (`flasher/jiobharat_flasher.py`) for the JioBharat V4 (`JBV191M2`, UNISOC UMS9117 / `0x98180001`, Dosilicon `DS35M1GA` 128 MiB 1.8V SPI-NAND `0xE5 0x21`).

- **Read-Only Backup Preservation:** `<BACKUP_DIR>` is treated strictly as an immutable read-only reference (only `libusb-1.0.dll` and stock reference dumps are read; zero files are ever created or modified there).
- **Retail Secure Boot Compatibility:** Hardware eFUSE and AON status registers enforce RSA-2048 Secure Boot (`SEC_BOOT_EN = 1`, `RoTPK_VALID = 1`) on `00_boot0_splloader`, `01_boot1_2ndbl`, `12_kernel_img_cp_modem`, and `13_user_img_ap_threadx`. By contrast, **`14_mmires_res_240x320` (`MMIRES`, physical SPI-NAND Blocks `445..636`, `"sres0001"` UI resource pack)** is completely unsigned and unverified across `2ndbl`, `FDL2`, and `KERNEL_IMG`.
- **Dual-Layer Write Allowlist:**
  - **Host CLI (`jiobharat_flasher.py`) Allowlist:** Permits erase/program **exclusively** on unused spare test block **`981`** (for non-destructive `self-test`) and unsigned `MMIRES` **`Blocks 445..636`** (`192` blocks = `24.00 MiB` main / `25,952,256 B` raw `2112 B`/page).
  - **ARM FDL1 (`nand_dump.c`) Hardware Guard:** Hard-denies all RF/IMEI/calibration (`4..204`), user/system FTL filesystems (`637..700`, `829..980`), FOTA (`701..828`), trailing spare (`985..1019`), and `VBM` boot map (`1020..1023`), requiring JEDEC ID `0xE5 0x21` and explicit command magic tags (`"SARE"` / `"PROG"`).

---

## 2. Dosilicon `DS35M1GA` On-Die ECC (`0xB0`) vs. UNISOC Hardware BCH-12

1. At power-on, Dosilicon `DS35M1GA` defaults to `Feature 0xB0 = 0x10` (`ECC_EN = 1`, internal 4-bit on-die ECC).
2. UNISOC UMS9117 `NANDC` stores its own **12-bit BCH parity (`GF(2^14)`, `prim=0x6111`, `21 B` per `1024 B` subpage)** in `soob[4:25]` (`oob[4:25]` and `oob[36:57]`), colliding with Dosilicon's internal ECC layout and causing deterministic read-cache bit flips on ~0.5% of subpages if read with `0xB0.ECC_EN = 1`.
3. `t117_fdl1_mod_safe.bin` disables volatile on-die ECC (`0x1F 0xB0 (val & ~0x10)`) during `ensure_dump_init()` and verifies `(B0 & 0x10) == 0` before every raw read, erase, program, or CRC32 check.
4. Before flashing `MMIRES`, `refresh-clean-base` dumps `Blocks 445..636` live with `ECC_EN = 0`, verifies **zero** uncorrectable BCH-12 errors across all `24,576` subpages, saves the golden stock backup to `backups/14_mmires_raw2112_ecc0.bin` and `clean_base/14_mmires_res_240x320_ecc0.bin`, and rebuilds `build/mmires/14_mmires_res_240x320_mod.bin` from that exact clean base.

---

## 3. Atomic Block Protection (`0xA0`) & Read-Back Verification Protocol

Every custom FDL1 command runs entirely out of isolated internal SRAM (`0x6200..0xBFF0`, DMA buffers `0xC000..0xE9FF`, stack `0x12000`, zero `sdram_init()`):

| BSL Opcode | Name | Payload | Safety & Verification Guarantees |
| :--- | :--- | :--- | :--- |
| `0x6e73` (`"ns"`) | `nand_safe_info` | `0 B` | Verifies `"NDSF"` ABI `0x00010001`, JEDEC `0xE5 0x21`, `A0 == 0x38`, `(B0 & 0x10) == 0`, `C0` ready. |
| `0x6e65` (`"ne"`) | `nand_safe_erase_block` | `8 B` (`<II` `blk, 0x45524153`) | Unlocks `0xA0 -> 0x00`, executes `2ndbl`-exact `0x06 + 0xD8` erase (`CFG0 = 0x00008102`), **immediately relocks `0xA0 -> 0x38`**, and verifies all `64 × 2112 B == 0xFF` from hardware. |
| `0x6e70` (`"np"`) | `nand_safe_prog_page` | `2120 B` (`<II` `page, 0x50524F47` + `2112 B`) | Unlocks `0xA0 -> 0x00`, executes `2ndbl`-exact `x1` `0x06 + 0x02 + 0x84 + 0x10` (`CFG0 = 0x01008178`), **immediately relocks `0xA0 -> 0x38`**, then performs a fresh `0x13 + 0x03` (`ECC_EN=0`) read-back bit-for-bit compare over all `2112` bytes. |
| `0x6e76` (`"nv"`) | `nand_safe_verify_block` | `4 B` (`<I` `blk`) | Performs a fresh 64-page × `2112 B` (`135,168 B`) hardware read-back IEEE CRC32 and `0xFF`-page count check with `ECC_EN=0` and reports live `A0`/`B0`/`C0`. |

---

## 4. Differential Block Flashing & Instant Stock Recovery

- **Stock OOB Encoding Parity:** Every `2048 B` page in `MMIRES` (`Blocks 445..636`, including `0xFF`-padded trailing blocks `500..636`) is encoded with the exact factory OOB format: two `32 B` half-OOB records of `ff d4 40 ff` + `21 B` `bch12_encode_subpage(subpage_1024)` + `ff ff ff ff ff ff ff`.
- **Differential Writes Only:** `flash-mmires-only` queries `0x6e76` (`"nv"`) across `Blocks 445..636` first and **skips every `128 KiB` block whose hardware `2112 B` CRC32 already matches**, touching only the modified resource blocks (~25–35 blocks out of 192) and leaving the ~137 trailing blocks untouched.
- **Instant Stock Rollback:** `restore-stock --confirm` differentially restores `clean_base/14_mmires_res_240x320_ecc0.bin` (or `backups/14_mmires_raw2112_ecc0.bin`) and verifies every block CRC32 and `0xA0 == 0x38`.
