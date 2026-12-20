# JioBharat V4 (`JBV191M2`) Reverse Engineering, Custom Theme & Modding Suite

A complete offline reverse-engineering toolkit, custom UI theming pipeline, safe USB flasher, and clean stock firmware archive for the **Reliance JioBharat V4 (`JBV191M2`)** 4G feature phone (UNISOC UMS9117 / Mocor 20A ThreadX RTOS).

> **Privacy & Safety First**: This repository and its accompanying `v1.0-stock-firmware` GitHub Release contain **zero** personal data, **zero** NV/EFS/IMEI/calibration partitions, and **zero** userdata/sys_fs dumps. Only clean, device-agnostic stock system partitions and reverse-engineering tools/documentation are published.

---

## Hardware & Firmware Specifications

| Component | Details |
| :--- | :--- |
| **Model / Firmware** | JioBharat V4 (`JBV191M2`), `JIO_JBV191M2_000_02_25_180826` |
| **SoC** | UNISOC UMS9117 (`T107`), ARMv7-A Cortex-A7 (`CHIP_ID 0x98180001`) |
| **RAM** | 64 MiB SiP LPDDR2 (`0x80000000`) |
| **Flash** | Dosilicon `DS35M1GA` 1 Gbit (128 MiB) 1.8V SPI-NAND (`2048 + 64` B/page, 64 pages/block) |
| **NAND ECC** | UMS9117 Hardware `NANDC` 12-bit BCH ECC (`21` B parity per `1024` B subpage; on-die ECC disabled) |
| **Display** | `128x160` QQVGA `RGB565` LCD *(despite partition 14's legacy `res_240x320` name)* |
| **OS** | UNISOC Mocor 20A / ThreadX RTOS (`KERNEL_IMG` + `USER_IMG` Thumb-2 XIP-in-RAM @ `0x88000000`) |

---

## Secure Boot Audit Findings

Full disassembly and eFUSE/DHTB analysis are documented in [`secure_boot_audit/SECURE_BOOT_AUDIT.md`](secure_boot_audit/SECURE_BOOT_AUDIT.md) and [`bootrom/brom_analysis.md`](bootrom/brom_analysis.md).

| Partition | Size | Signature Enforcement | On-Flash Modifiability |
| :--- | :---: | :--- | :--- |
| `00_boot0_splloader` | 256 KiB | BootROM `0xffff2648` (`SEC_BOOT_EN=1`, `RoTPK_VALID=1`, BCH-8 header ECC) | **Locked** — do not flash modified `boot0` |
| `01_boot1_2ndbl` | 256 KiB | Strict RSA-2048 (Key 2) in stock `splloader` | **Locked** under stock `boot0` |
| `12_kernel_img_cp_modem` | 14 MiB | Strict RSA-2048 (Key 3) in stock `2ndbl` | **Locked** under stock `2ndbl` |
| `13_user_img_ap_threadx` | 16 MiB | Strict RSA-2048 (Key 3) in `KERNEL_IMG` (`verify_user_img`) | **Locked** on NAND (RAM-bootable via USB) |
| **`14_mmires_res_240x320`** | **24 MiB** | **NONE** (`sres0001`, zero DHTB, zero SHA/RSA) | **100% Unlocked (`17.18 MiB` free headroom!)** |
| **`15_userdata_fs` (`C:\`) & `17_sys_fs_data` (`D:\`)** | 8 / 19 MiB | **NONE** (Spreadtrum subpage FTL + `FAT12`) | **100% Unlocked** (`D:\` accessible via USB Mass Storage) |

---

## Zero-Flash Mods (Works on Stock Unmodified Firmware)

See [`reports/MODDING_CAPABILITIES_AND_ROADMAP.md`](reports/MODDING_CAPABILITIES_AND_ROADMAP.md) and [`user_img_analysis/USER_IMG_CAPABILITIES.md`](user_img_analysis/USER_IMG_CAPABILITIES.md) for the complete list of verified dialer codes and zero-flash tweaks:

- **Engineering Mode**: Dial `*#*#0574#*#*` (32-submenu UNISOC Engineering Mode: USB/UART config, LTE band select, VoLTE/IMS, NetInfo, Audio/RF, Browser UA).
- **Useful Diagnostics**: `*#2886#` (AutoTest), `####1040#` (Live Cell Monitor), `#*8378#4#` (Battery/Charging telemetry), `#*786646468#` (Secure Boot status), `*#6789#` (FTL bad-block count). *(Never dial `####7777#` — triggers immediate factory reset.)*
- **Native Opera Mini 4.4 Launcher**: Drop an `.html` page (or [`sd_games_pack/`](sd_games_pack/)) onto `D:\` (`JBV191M2` USB Mass Storage) or microSD and open it from **Files** to launch the hidden built-in **Opera Mini 4.4** or **Dorado** browser.
- **Zero-Flash `JioAds` Blocker**: On `D:\` over USB Mass Storage, delete the hidden `jioads` directory and create a `0`-byte read-only file named `jioads` to stop lockscreen and post-call ad banner caching.

---

## `MMIRES` (`sres0001`) Modding & Apple Pro B&W Theme

Partition 14 (`14_mmires_res_240x320`) uses Spreadtrum's `sres0001` resource container format ([`mmires_unpacked/MMIRES_FORMAT_AND_INVENTORY.md`](mmires_unpacked/MMIRES_FORMAT_AND_INVENTORY.md)) containing all UI icons, boot/shutdown animations, fonts, ringtones, wallpapers, and localized strings.

### Apple Pro B&W Monochrome Theme
A complete high-contrast monochrome UI theme designed specifically for the `128x160` RGB565 panel is included:
- **Theme Builders**: [`scripts/build_apple_pro_bw_full.py`](scripts/build_apple_pro_bw_full.py), [`scripts/build_bw_apple_ui.py`](scripts/build_bw_apple_ui.py)
- **Assets**: [`custom_assets/`](custom_assets/) (`animations/`, `fonts/Besans.ttf`, `images/`, `logos/`, `sounds/`, `wallpapers/`, `strings_override.json`)
- **Visual Previews**: [`build/previews/`](build/previews/) (46 rendered PNG/GIF/MP3 previews of boot animation, home screen, 3x3 launcher grid, dialer, and icons)
- **Unpack / Repack Pipeline**:
  ```bash
  # 1. Unpack stock 14_mmires_res_240x320.bin (download from GitHub Release)
  python scripts/unpack_mmires.py

  # 2. Generate custom Apple Pro B&W assets
  python scripts/build_apple_pro_bw_full.py

  # 3. Repack unsigned 24 MiB MMIRES image
  python scripts/repack_mmires.py

  # 4. Run full structural & visual QA verification
  python scripts/verify_all_mods.py
  ```

---

## Safe USB Flasher Usage

The custom flasher ([`flasher/jiobharat_flasher.py`](flasher/jiobharat_flasher.py)) and safe FDL1 payload ([`flasher/t117_fdl1_mod_safe.bin`](flasher/t117_fdl1_mod_safe.bin), source in [`flasher/fdl_src/`](flasher/fdl_src/)) enforce strict anti-brick protections documented in [`flasher/FLASHER_SAFETY_SPEC.md`](flasher/FLASHER_SAFETY_SPEC.md):

- **Hard Partition Allowlist**: Only writes to unlocked/approved block ranges; refuses to touch `boot0`, `boot1`, NV, EFS, or `prodinfo`.
- **Hardware BCH-12 ECC Programming**: Programs SPI-NAND pages with UMS9117 hardware `NANDC` 12-bit BCH ECC enabled, matching stock Dosilicon `DS35M1GA` layout.
- **Read-Back Verification**: Verifies every written block against the source image before reporting success.

```bash
# Enter USB Download Mode: power off phone, hold Up key, connect USB
python flasher/jiobharat_flasher.py --help
```

---

## USB 4G Tethering & SD HTML Games

- **USB 4G Internet Sharing**: [`tethering/`](tethering/) contains the reverse-engineered PPP/AT modem tethering architecture ([`INTERNET_SHARING_ARCHITECTURE.md`](tethering/INTERNET_SHARING_ARCHITECTURE.md)), Python host bridge ([`jiobharat_tether_host.py`](tethering/jiobharat_tether_host.py)), and 1-click Windows launcher ([`JioBharat_4G_Connect.bat`](tethering/JioBharat_4G_Connect.bat)).
- **Offline HTML Games**: [`sd_games_pack/`](sd_games_pack/) provides lightweight HTML games (`city_sim.html`, `life_sim.html`, `space_trader.html`) tailored for the `128x160` screen and Opera Mini / Dorado browser.
- **OS Patch Suite (Research / RAM-Boot)**: [`os_patches/`](os_patches/) contains the Thumb-2 patch suite specification and C source ([`OS_PATCH_SPEC.md`](os_patches/OS_PATCH_SPEC.md), [`patch_suite.c`](os_patches/patch_suite.c)) plus [`scripts/patch_user_img.py`](scripts/patch_user_img.py).

---

## Clean Stock Firmware Release (`v1.0-stock-firmware`)

Clean, BCH-12-corrected stock firmware binaries (78.5 MiB total) are hosted in the **`v1.0-stock-firmware`** GitHub Release to keep the Git repository lightweight:

| File | Size | Description |
| :--- | :---: | :--- |
| `00_boot0_splloader.bin` | 256 KiB | Clean stock Stage-1 SPL bootloader |
| `01_boot1_2ndbl.bin` | 256 KiB | Clean stock Stage-2 bootloader (`2ndbl`) |
| `12_kernel_img_cp_modem.bin` | 14 MiB | Clean stock ThreadX kernel + CP modem image |
| `13_user_img_ap_threadx.bin` | 16 MiB | Clean stock Mocor 20A AP `USER_IMG` |
| `14_mmires_res_240x320.bin` | 24 MiB | Clean stock `sres0001` resource partition |
| `14_mmires_res_240x320_ecc0.bin` | 24 MiB | ECC-off flashable stock `MMIRES` image |
| `brom.bin` | 32 KiB | UMS9117 mask BootROM dump |
| `bch12_clean_report.json` | 4 KiB | BCH-12 error-correction verification log |
| `SHA256SUMS.txt` | 1 KiB | SHA-256 checksums for all release assets |

**Explicitly Excluded (Never Published)**: `nvitem_fixnv1`, `nvitem_fixnv2`, `prodinfo_phasecheck`, `deltanv`, `runningnv_1`, `runningnv_efs`, `userdata_fs`, `sys_fs_data`, `vbm_spare_pool`, `efuse.bin`, and full raw NAND dumps.

---

## Repository Structure

```text
JioBharat-V4-Mod/
├── bootrom/                 # UMS9117 mask BootROM (32 KB) & disassembly reports
├── build/
│   ├── os/                  # OS patch manifest
│   └── previews/            # Apple Pro B&W theme visual & audio previews
├── custom_assets/           # Custom icons, boot animations, Besans font, sounds, wallpapers
├── docs/re_logs/            # Chronological hardware bring-up & RE engineering logs
├── flasher/                 # Safe USB flasher + custom FDL1 C/ASM source & binary
├── ftl_filesystems/         # Spreadtrum NAND FTL & FAT12 architecture report (PII-redacted)
├── mmires_unpacked/         # sres0001 binary format specification & asset inventory
├── os_patches/              # Thumb-2 OS patch suite spec, C source & linker script
├── reports/                 # Modding roadmap & QA verification report
├── scripts/                 # Unpack/repack, BCH-12 cleaner, theme builders, RE scripts
├── sd_games_pack/           # Lightweight HTML games for Opera Mini / Dorado browser
├── secure_boot_audit/       # Complete Secure Boot, DHTB & eFUSE audit
├── tethering/               # USB 4G internet sharing host script & architecture doc
└── user_img_analysis/       # USER_IMG disassembly, dialer codes & module inventory
```

## Disclaimer

Provided for educational, interoperability, and hardware preservation purposes. Flashing NAND carries inherent risk; always back up your own device's NV/EFS/prodinfo partitions privately before making any modifications.
