# JioBharat V4 (`JBV191M2`) Offline Reverse-Engineering Results & Modding Roadmap

- **Device**: JioBharat V4 (`JBV191M2`), Firmware `JIO_JBV191M2_000_02_25_180826`
- **Hardware**: UNISOC UMS9117 (`T107`, ARMv7-A Cortex-A7, `0x98180001`), 64 MiB SiP LPDDR2 (`0x80000000`), Dosilicon `DS35M1GA` 128 MiB 1.8V SPI-NAND (`2048 + 64` B/page, SoC `NANDC` 12-bit BCH ECC), `128x160` RGB565 LCD
- **OS**: UNISOC Mocor 20A / ThreadX RTOS (`KERNEL_IMG` @ `0x80000000` / `0x80A05E00` + `USER_IMG` flat Thumb-2 XIP-in-RAM @ `0x88000000`)
- **Read-Only Backup Preserved**: `<BACKUP_DIR>\` (untouched)

## Deep-Dive Technical Reports Generated
1. **Secure Boot & Boot Chain Disassembly**: [SECURE_BOOT_AUDIT.md](secure_boot_audit/SECURE_BOOT_AUDIT.md) & [dhtb_and_efuse_analysis.json](secure_boot_audit/dhtb_and_efuse_analysis.json)
2. **`MMIRES` Unpacker & `sres0001` Format Guide**: [MMIRES_FORMAT_AND_INVENTORY.md](mmires_unpacked/MMIRES_FORMAT_AND_INVENTORY.md), [unpack_mmires.py](scripts/unpack_mmires.py), and unpacked assets in [mmires_unpacked](mmires_unpacked)
3. **Spreadtrum FTL & Internal `FAT12` Filesystems**: [FTL_FILESYSTEM_REPORT.md](ftl_filesystems/FTL_FILESYSTEM_REPORT.md), [unpack_sprd_ftl.py](scripts/unpack_sprd_ftl.py), and extracted files in [ftl_filesystems](ftl_filesystems)
4. **`USER_IMG` OS, Secret Codes, Browsers & Apps**: [USER_IMG_CAPABILITIES.md](user_img_analysis/USER_IMG_CAPABILITIES.md) & [dialer_codes_and_modules.json](user_img_analysis/dialer_codes_and_modules.json)

---

## 1. Ground-Truth Security & Flash Rules (Preventing Bricks)

| Partition(s) | Hardware / Software Signature Check | On-Flash Modifiability |
| :--- | :--- | :--- |
| **`00_boot0_splloader`** (`256 KiB`) | Checked by BootROM `0xffff2648` (`SEC_BOOT_EN = 1`, `RoTPK_VALID = 1` in eFUSE; Note: BootROM `sign_type == 0` lacks RoTPK comparison when `DUAL_CERT_EN == 0`) | **Do NOT touch on flash** unless a tested USB recovery writer is ready; BootROM also verifies `boot0` header BCH-8 ECC (`+0x174..+0x1df`). |
| **`01_boot1_2ndbl`** (`256 KiB`) | **Strictly enforced RSA-2048 (Key 2)** by stock `splloader` (`0x00007a82` — patches `sign_type == 0` & `1`) | **Locked under stock `boot0`** (halts at `0x7f78` if modified without Key 2). |
| **`12_kernel_img_cp_modem`** (`14 MiB`) | **Strictly enforced RSA-2048 (Key 3)** by stock `2ndbl` (`0x801040da`) | **Locked under stock `2ndbl`**. |
| **`13_user_img_ap_threadx`** (`16 MiB`) | **Strictly enforced RSA-2048 (Key 3)** by stock `KERNEL_IMG` at RTOS init (`0x80b32810` `verify_user_img` -> `SCI_Assert("init.c", 874)`) | **Locked under stock `KERNEL_IMG`** on NAND (can be patched & booted in RAM via tethered USB boot without touching NAND). |
| **`14_mmires_res_240x320`** (`24 MiB`) | **NONE** (`"sres0001"`, zero `DHTB`, zero CRC/SHA/RSA in `2ndbl`, `FDL2`, or `KERNEL_IMG`) | **100% Unlocked (`17.18 MiB` free space!)** — requires SoC `NANDC` 12-bit BCH OOB ECC (`21 B` per `1024 B` subpage) when writing raw NAND. |
| **`15_userdata_fs` (`C:\`) & `17_sys_fs_data` (`D:\`)** | **NONE** (Spreadtrum `BSD`/`NFTL` subpage FTL wrapping `FAT12`) | **100% Unlocked** — and **`D:\` (`JBV191M2`) is directly accessible over standard Windows USB Mass Storage (`UDISK`) without any NAND flashing!** |

> **Critical Display & NAND Hardware Catch**:
> 1. Even though partition 14 is named `res_240x320` in `VBM_BOOT`, the actual `JBV191M2` panel and assets (`logo[0]`, `logo[1]`, `D:\wallpaper.dat`) are **`128x160` QQVGA (`RGB565`)**!
> 2. Every partition on the Dosilicon `DS35M1GA` uses **UMS9117 hardware `NANDC` 12-bit BCH ECC** (`21 B` parity at subpage OOB `+4..+24`, i.e., page OOB `4..24` and `36..56`), with Dosilicon on-die ECC disabled. Any raw flash writer/restorer MUST program with hardware `NANDC` BCH-12 enabled!

---

## 2. Immediate Zero-Flash Mods & Unlocks (Works Right Now on Stock Phone!)

1. **Full 32-Submenu UNISOC Engineering Mode**:
   - Dial **`*#*#0574#*#*`** on the home keypad (opens `MMIENG_MAIN_MENU_WIN_TAB` immediately on the final `*`: USB/SD/ARM/DSP logs, USB port config, LTE Band Select, VoLTE/IMS params, NetInfo, Assert mode, Audio/RF/BT/FM engineering controls, Browser UA switcher).
   - Other safe codes: **`*#2886#`** (Jio Factory AutoTest), **`####1040#`** (Live Cell Monitor), **`#*8378#4#`** (Live Battery/Charging Voltage & Current/Temp), **`#*786646468#`** (Secure Boot Status), **`#*8378#2#`** (Full Firmware Version), **`*#6789#`** (FTL Bad Block count).
   - **NEVER dial `####7777#`** (immediately executes Master Factory Reset!).

2. **1-Click Permanent Launcher File for Native Opera Mini 4.4 (or Dorado Browser)**:
   - Both **Opera Mini 4.4 (`4.4.34892`)** and **Dorado Browser** are compiled in and active; Jio only hid the Browser icon from the 3x3 menu grid.
   - Connect the phone in normal **USB Mass Storage** mode (`JBV191M2` drive = internal `D:\`) or use a microSD card, drop a small `Browser.html` start page into the root folder, and open `Browser.html` from the stock **Files** app -> select **Opera Mini**!
   - You can also directly edit `OperaMiniCustom\mini4\bookmarks.ini`, `speeddials.ini`, `search.ini`, and `reksio.ini` on the `JBV191M2` USB drive.

3. **Zero-Flash Permanent `JioAds` Blocker (via Normal USB Mass Storage)**:
   - `JioAds` caches post-call and lockscreen banners in `D:\jioads\endcall.jpg` and `D:\jioads\screenunlock.jpg` on the internal `JBV191M2` USB Mass Storage drive.
   - Enabling "Show hidden files" in Windows Explorer on the `JBV191M2` USB drive, deleting the hidden `jioads` folder, and replacing it with a **0-byte read-only file named `jioads`** causes `Create JioAds Directory D:/jioads failed` (`0x88A74B80`), stopping lockscreen and end-call ad banners without touching firmware!

---

## 3. Why `.jad`/`.jar` and `.vxp` Didn't Run — and How Custom Apps/Games CAN Run

Forensic recovery on `D:\Others` found deleted traces of `CastleOfMagic_s40v3a-N6280.jad` and `Little Big City Demo.vxp`. Disassembly of `USER_IMG` (`981` compiled `.c`/`.cxx` source files) proved why neither ran:
- **No J2ME VM** (`Myriad`/`Jbed`/`KVM` is not compiled in; `.jad` XML strings belong only to Dorado's OMA download parser).
- **No MediaTek MRE (`.vxp`)** (MediaTek proprietary format; this phone is UNISOC ARM Cortex-A7 ThreadX).
- **Spreadtrum `CAF` Dynamic `.mod`/`.dll` Loader Stripped** (`mmk_modinfo.c` only supports compiled-in `static_module` applets).

### How We CAN Run Custom Native Code, Games/Emulators & Deep Mods:
1. **Track A — Zero-Flash USB Tethered RAM Homebrew / Custom RAM-Booted OS (`0%` Brick Risk)**:
   - Using USB Download Mode (`Up` key + USB), BootROM executes our ARMv7-A code in SRAM (`0x6200`) with full access to **64 MiB LPDDR2 (`0x80000000`)**, the `128x160` LCD controller, keypad matrix, audio, and SD card.
   - We can either run **standalone bare-metal Cortex-A7 apps/emulators (e.g., NES / GameBoy / DOOM)** in RAM, OR build a **tethered RAM bootloader** that loads `KERNEL_IMG` + a **RAM-patched `USER_IMG`** (with `verify_user_img` NOPed in RAM, **Opera Mini** restored directly onto the 3x3 Main Menu icon grid, and `JioAds` + `JTOS` telemetry patched out) — returning 100% to untouched stock firmware on reboot!
2. **Track B — Custom `MMIRES` (`sres0001`) Theme, Boot Logo, Font & Audio Pack (On-Flash, Unsigned)**:
   - Build `repack_mmires.py` (mirroring [unpack_mmires.py](scripts/unpack_mmires.py)) + a hardware-BCH-12-verified SPI-NAND partition writer/restorer to flash custom `128x160` boot/shutdown splashes, dark/custom icon themes, fonts, UI text, and ringtones into `14_mmires_res_240x320` (`17.18 MiB` free headroom, zero RSA check).
