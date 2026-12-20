# JioBharat V4 (`JBV191M2`) `USER_IMG` OS, Hidden Features & Capability Analysis

- **Target Device**: JioBharat V4 (`JBV191M2`)
- **SoC / Platform**: UNISOC UMS9117 (ARMv7-A Cortex-A7, Thumb-2 ISA, integrated SiP LPDDR2)
- **OS / Build**: ThreadX / UNISOC Mocor 20A — `JIO_JBV191M2_000_02_25_180826`
- **Primary Image Analyzed**: [13_user_img_ap_threadx.bin](<BACKUP_DIR>/partitions/13_user_img_ap_threadx.bin) (`16,777,216` bytes / `16 MiB` partition)
- **Cross-Referenced Read-Only Partitions**:
  - [12_kernel_img_cp_modem.bin](<BACKUP_DIR>/partitions/12_kernel_img_cp_modem.bin) (`KERNEL_IMG`, ThreadX kernel + LTE CP modem + shared `.data` initializers)
  - [01_boot1_2ndbl.bin](<BACKUP_DIR>/partitions/01_boot1_2ndbl.bin) (2nd-stage bootloader)
  - [09_deltanv.bin](<BACKUP_DIR>/partitions/09_deltanv.bin) (hardware-revision RF/modem DeltaNV overlay)
- **Companion Structured Dataset**: [dialer_codes_and_modules.json](user_img_analysis/dialer_codes_and_modules.json)

---

## Executive Summary (Top Discoveries)

1. **Flat XIP-in-RAM Thumb-2 Architecture at `VA 0x88000000`**:
   `13_user_img_ap_threadx.bin` has a 512-byte UNISOC `DHTB` v1 header followed by **`11,062,944` bytes (`0x00A8CEA0`, `10.55 MiB`) of 100% uncompressed ARM Thumb-2 code and `.rodata`** mapped at a single unified virtual base **`VA = 0x88000000 + file_offset`** (`0x88000200..0x88A8D09F`), terminated by an RSA-2048 Secure Boot certificate chain (`0xA8D0A0..0xA8D5A3`).
2. **Full UNISOC Engineering Mode Is ACTIVE Under `*#*#0574#*#*`**:
   Although Jio removed standard Spreadtrum `#*8378#1#` and `#*8378#0#` from `s_eng_menutable` (`VA 0x88A16810`), they bound **`*#*#0574#*#*`** directly to `MMIENG_MAIN_MENU_WIN_TAB` (`VA 0x88A16AA4`, `WIN_ID 0x00110001`), unlocking **32 engineering submenus** (USB Logging, SD Card Logging, ARM/DSP Logs, USB Port config, LTE/GSM Band Locking, VoLTE/IMS parameters, Assert Mode switch, NetInfo, RF/Audio/BT/FM engineering tests, and Browser User-Agent switcher). Alongside it, **`*#2886#`** opens Jio's interactive Factory AutoTest diagnostic menu and **`####1040#`** opens a live serving/neighbor cell monitor.
3. **BOTH Native Opera Mini 4.4 AND Spreadtrum Dorado Browser Are Compiled In, Registered Live, and Launchable on Unmodified Stock Firmware**:
   - **Native Opera Mini 4.4** (`Native Opera Mini/4.4.34892/hifi/oem_unisoc`, `OperaMini_Entry` at `VA 0x88054E8D`, 23 source files, 1.5 MiB dedicated heap, ~77 embedded GZIP `.pak`/font/skin blobs) and **Spreadtrum Dorado XHTML/CSS Browser** (`VA 0x8858C337`, 91 source files) are **both** registered live in `s_browser_proc_tab` (`0x8170E8EC[0..1]`).
   - Jio only omitted the Browser `menu_id` from the keypad main-menu icon matrix (its launcher case at `VA 0x8813FEF6` in `mmi_mainmenu_data.c` is still present!).
   - Because `MMIBROWSER_GetDefaultType()` (`VA 0x8896FD16`) defaults NV item `0x00040000` to `2` (*"Ask / Browser Picker"*), **Opera Mini 4.4 can be launched right now on 100% unmodified stock firmware** simply by opening an SMS containing any `http://...` URL (`mmisms_showsmswin.c` -> `VA 0x88507826`) or opening any `.htm`/`.html` file from a microSD card in the stock **Files** app (`mmifmm` -> `VA 0x884459BE`), selecting **Opera Mini** in the Browser Selection popup (`VA 0x883191A4`), and typing any destination into Opera Mini's built-in URL bar!
4. **No J2ME (`.jar`/`.jad`) VM and No Dynamic `.mod`/`.dll` Loading**:
   Zero Java/J2ME VM (`Myriad`/`Jbed`/`AJSC`/`KVM`) exists in firmware; `.jad` / OMA Download Descriptor strings (`http://www.openmobilealliance.org/xmlns/dd`) belong strictly to Dorado's `omadl_serialize.c` download handler. Likewise, UNISOC's `CAF` framework (`mmk_modinfo.c` at `VA 0x8801E160`) is compiled in **static-applet-only** mode (`static_module`); dynamic filesystem `.mod`/`.dll` loaders (`MMK_LoadDynamicMod`), MRE/MRP, and NES emulators are completely absent.
5. **`JioAds` Full Architecture Mapped (`JioAdsPlay.c`, `JioAdsJplHttpClient.cxx`)**:
   Triggered solely on Call End and Screen Unlock, caching JPEGs in `D:\jioads\endcall.jpg` and `D:\jioads\screenunlock.jpg` from `http://mercury.akamaized.net/jioads/jpl/cfg/jpl.json`. Stock code already suppresses ads automatically whenever FM Radio, Music Player, or JioSaavn is playing (`VA 0x883DC240`), and funneling goes through a single UI function `MMIAPI_PlayJioAds` (`VA 0x88330146`, `file+0x330146`).

---

## 1. `USER_IMG` Memory Map, Boot Architecture & Secure Boot Layout

### 1.1 Partition File Map (`13_user_img_ap_threadx.bin`)

| File Offset Range | Virtual Address (VA) | Size | Contents |
| :--- | :--- | :--- | :--- |
| `0x000000..0x0001FF` | `0x88000000..0x880001FF` | `512 B` (`0x200`) | **UNISOC `DHTB` v1 Header**: magic `"DHTB"`, version `1` (`+0x04`), payload byte size `0x00A8CEA0` (`11,062,944` bytes) at `+0x30`, SHA-256 payload digest. |
| `0x000200..0x1FFFFF` | `0x88000200..0x881FFFFF` | `~2.00 MiB` | **`armlink` `ER_RO` Group 0**: Uncompressed ARM Thumb-2 code (`0x000200..0x1B5FFF`) + `.constdata` literal/string pools (`0x1B6000..0x1FFFFF`). |
| `0x200000..0x3FFFFF` | `0x88200000..0x883FFFFF` | `2.00 MiB` | **`armlink` `ER_RO` Group 1**: Uncompressed Thumb-2 code (`0x200000..0x39FFFF`) + `.constdata` & Opera Mini GZIP `.pak`/keymap blobs (`0x3A0000..0x3FFFFF`). |
| `0x400000..0x5FFFFF` | `0x88400000..0x885FFFFF` | `2.00 MiB` | **`armlink` `ER_RO` Group 2**: Uncompressed Thumb-2 code (`0x400000..0x59FFFF`) + `.constdata` & `ATC` AT-command tables (`0x5A0000..0x5FFFFF`). |
| `0x600000..0x87FFFF` | `0x88600000..0x8887FFFF` | `2.50 MiB` | **Read-Only MMI Resource & Asset Region**: UI bitmaps, fonts/glyphs (`spml_*`, `libcss`), WAV/RIFF audio (`0x6103D0`), UTF-16LE localized UI strings, and embedded RFC1952 GZIP resource streams (entropy ~7.84). |
| `0x880000..0xA7FFFF` | `0x88880000..0x88A7FFFF` | `2.00 MiB` | **`armlink` `ER_RO` Group 3**: Uncompressed Thumb-2 code (`0x880000..0xA15FFF`) + `.constdata`, secret dialer tables (`0xA16810`), and `JioAds` HTTP client (`0xA16000..0xA7FFFF`). |
| `0xA80000..0xA8D09F` | `0x88A80000..0x88A8D09F` | `52.16 KiB` | **Trailing `.rodata` / EULA & Resource Tables**. |
| `0xA8D0A0..0xA8D0FF` | *(Signature footer)* | `96 B` (`0x60`) | **Secure Boot Payload Footer Descriptor** (points to payload length `0xA8CEA0` and certificate offsets). |
| `0xA8D100..0xA8D333` | *(Signature footer)* | `564 B` (`0x234`) | **UNISOC Secure Boot Key Certificate** (RSA-2048 public modulus `B6 28 1D 95...`, exponent `0x10001`, signature). |
| `0xA8D370..0xA8D5A3` | *(Signature footer)* | `564 B` (`0x234`) | **UNISOC Secure Boot Content Certificate** (hashes `USER_IMG` payload and signs with Key Cert). |
| `0xA8D5A4..0xFFFFFF` | *(Unmapped flash)* | `5.45 MiB` | Erased NAND flash padding (`0xFF`). |

### 1.2 Kernel (`0x80000000`) vs User (`0x88000000`) Split on UMS9117 Mocor 20A

Unlike older single-monolith Spreadtrum feature phones, UNISOC Mocor 20A on the UMS9117 splits firmware execution across two tightly linked images sharing a single ARMv7-A MMU address space:

1. **`01_boot1_2ndbl.bin` (`2ndbl`)**: Loads into SRAM/LPDDR2 at **`0x80100000`** (entry point `0x80100220`), initializes LPDDR2, verifies the `DHTB` Secure Boot chain, and hands off to `KERNEL_IMG`.
2. **`12_kernel_img_cp_modem.bin` (`KERNEL_IMG`)**: Mapped at physical LPDDR2 base **`0x80000000`** (`DHTB` header at `0x80000000`, ARM exception vector / reset entry at **`0x80000200`**: `E59FF000` -> `ldr pc, [pc, #0]` -> `0x80A06240`).
   - Owns the **ARM hardware exception vector table**, ThreadX RTOS scheduler, LTE/2G CP modem stack, and the MMU demand-paging / virtual mapping loader for `USER_IMG` (`116` aligned references to `0x88000000`, logging `"userimg size:%x\n"` at `kernel+0x12CC68`).
   - Crucially, `KERNEL_IMG` also stores the **`armlink` RW `.data` initialization tables** for shared kernel/user globals at **`0x81700000+`** (containing `7,476` function and struct pointers into `0x88xxxxxx`, such as `s_browser_proc_tab` at `0x8170E8EC`).
3. **`13_user_img_ap_threadx.bin` (`USER_IMG`)**: Mapped flat at **`VA = 0x88000000 + file_offset`** (code begins immediately at `VA 0x88000200`; zero kernel/code compression; >4,300 internal literal-pool string pointers verified exact across all four 2 MiB code groups). User-space RW/BSS/heap spans `0x88A8D0B0..0x8FFFE8BD`, while `USER_IMG` directly invokes ThreadX/POSIX/libc/NV routines exported by `KERNEL_IMG` in `0x80xxxxxx` and reads shared state in `0x8170xxxx`.

---

## 2. Secret Dialer Keycodes & Hidden Engineering Menus

### 2.1 How the Idle Dialer Dispatches Secret Codes

Disassembly of `mmiparse_dial.c` proves that `MMIAPIDIAL_ParseIdle` (`VA 0x8828EAC6`, `file+0x28EAC6`) is invoked **live on every keystroke** in the idle dialer (`VA 0x880EDF6E`), as well as when pressing Send/Call (`VA 0x8826CE12`). Consequently, every `#`-terminated or `*`-terminated code below triggers **immediately upon pressing the final character** on the home keypad!

> [!CAUTION]
> **DO NOT DIAL `####7777#` ON A PHONE WITH DATA YOU WANT TO KEEP!**
> Disassembly at `VA 0x880E8036` -> `VA 0x8828FBC2` proves `####7777#` is **ACTIVE** and immediately invokes `MMISET_CleanUserData` (Master Factory Reset), wiping user settings, contacts, SMS, call logs, and `D:\@rjio_pal`! Also avoid the four `#*8378*...*1#` NV-flag writers unless testing in a lab, as they persistently write test flags to EFS NV items `0x000B0006..0x000B0008`.

### 2.2 Master Table 1: 16 Active Engineering & Factory Codes (`s_eng_menutable` @ `VA 0x88A16810`)

Parsed by `VA 0x88434974` and executed by `VA 0x884349F0` (`mmieng_main.c`). **All 16 entries are active on stock firmware**:

| # | Secret Code | Safe Now? | Handler VA | `WIN_TAB` VA (`WIN_ID`) | Exact Screen / Functionality Proven via Disassembly |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 0 | **`*#85#`** | Yes | `0x8846771B` | `0x88A17B78` (`0x110100`) | **Factory UI Test Result Summary** (`MMIAPIENG_GetUITestResult` — displays saved station pass/fail log). |
| 1 | **`*#2886#`** | Yes | `0x88466E9F` | `0x88A17A58` (`0x1100F8`) | **Jio Factory AutoTest Menu** (`2886` = `AUTO`; `ENGUITestJioMenuWinHandleMsg` — interactive tests for LCD, keypad, speaker, receiver, mic, camera, torch, microSD, SIM, FM, BT, RTC, vibration). |
| 2 | **`####1111#`** | Yes | `0x88462425` | `0x88A17A90` (`0x1100F9`) | **Sequential Full-Phone Factory Self-Test** (steps through every hardware test automatically). |
| 3 | **`##666##`** | Yes | `0x8846243B` | `0x88A16E44` (`0x110004`) | **RTLS / PhaseCheck Station Result Viewer** (`ENGRTLSTestWinHandleMsg`). |
| 4 | **`#*8378#3#`** | Yes | `0x8806291D` | `0x885A738C` (`0x110043`) | **RF Calibration / Test Station Result Viewer**. |
| 5 | **`#*8378#4#`** | Yes | `0x8806293B` | `0x885A726C` (`0x110029`) | **Live Hardware / ADC / Battery Monitor** (Charging Voltage, Charging Current, Battery Temp, Chip Type `UMS9117`, IMEI, `<LAST POWEROFF TIME>`). |
| 6 | **`####2222#`** | Yes | `0x8806292B` | `0x885A73C0` (`0x110043`) | **Production Info & `90PS` PhaseCheck Viewer** (`GetProductionInfoStr` from `miscdata`). |
| 7 | **`####1040#`** | Yes | `0x88062949` | `0x885A7200` (`0x110025`) | **Live Serving & Neighbor Cell Monitor** (`SCELL(arfcn,rxlev)` and `NCELL(arfcn,rxlev)`). |
| 8 | **`*#*#0574#*#*`** | **Yes (Best!)** | `0x88432A2F` | `0x88A16AA4` (`0x110001`) | **FULL UNISOC/Spreadtrum Engineering Mode Main Menu!** Replaces removed `#*8378#1#`. Links **32 submenus**: USB Log ON/OFF, SD Card Log, ARM/DSP Log, USB Port/Mode settings, LTE/GSM Band Select, VoLTE/IMS NV settings, Assert Mode (Debug/Release), NetInfo, Audio/RF/BT/FM engineering controls, Browser UA switcher, CPU/DDR frequency. *(Even exempted from active-call block at `0x88434A3C`!)* |
| 9 | **`#*8378#2#`** | Yes | `0x888F946F` | `0x881B67CC` (`0x110024`) | **Detailed Firmware / SVN / Project Version** (`EngShowALLSVNVersionHandle` — full build `JIO_JBV191M2_000_02_25_180826`, HW/Platform versions). |
| 10 | **`####0000#`** | Yes | `0x888F946F` | `0x881B67CC` (`0x110024`) | **Detailed Firmware / Project Version** (alias to `#*8378#2#`). |
| 11 | **`#*8378#5#`** | Yes | `0x8807240D` | `0x885A99D4` (`0x1100A0`) | **Engineering Auto / Stress Test Window** (gated by `!0x88447E06()`). |
| 12 | **`#*786646468#`** | Yes | `0x88075AA7` | `0x885AA03C` (`0x1100E1`) | **Secure Boot & Hardware Status** (`"secure boot: enable"` / `"secure boot: disenable"`, flash/RAM info). |
| 13 | **`#*8378#8#`** | Caution | `0x88432B5F` | `0x88A16ADC` (`0x1100F3`) | **Engineering Call Barring Toggle** (`MMIAPIENG_SetCallBarring`). |
| 14 | **`#*786837#`** | Yes | `0x888F947D` | `0x881B6808` (`0x110024`) | **Extended SVN / AP+CP+DSP Version Screen** (`786837` = `SVNVER`). |
| 15 | **`*#6789#`** | Yes | `0x88432A3D` | `0x88A16B4C` (`0x1100F5`) | **NAND Flash FTL Bad Block Map / CLIR Viewer** (`"FTL: Bad block num: %d"`, `0x88434C44`). |

### 2.3 Master Table 2: Inline Active Codes in `MMIAPIDIAL_ParseIdle` (`VA 0x8828EAC6`)

| Secret Code | Safe Now? | Parser VA | Handler VA | Functionality |
| :--- | :-: | :--- | :--- | :--- |
| **`*#06#`** | Yes | `0x8828EA96` | `0x8827CC36` | **IMEI Display** window. |
| **`*#07#`** | Yes | `0x8828EA66` | `0x8827CC3E` | **SAR / Regulatory Compliance** screen. |
| **`####8888#`** | Yes | `0x880E990E` | `0x884FCFF8` | **SIM Lock / Network Lock Inspector** (`mmiset_security.c`, `WIN_TAB 0x885AD654`, `GetSIMLockInfoStr`: displays `<Network Locked>`, `<Network Subset Locked>`, `<SP Locked>`, `Corporate`, `<User Locked>`, PLMN/IMSI lock state). |
| **`####7777#`** | **NO! WIPES DATA** | `0x880E8036` | `0x8828FBC2` | **Master Factory Reset** (`MMISET_CleanUserData` — **DESTRUCTIVE**). |
| **`*#8378*733425*1#`** / **`*0#`** | Caution | `0x8828EE88` | `0x882E9A92` | **Auto-Redial Mode ON (`*1#`) / OFF (`*0#`)** (`733425` = `REDIAL`). |
| **`#*8378*377*1#`** / **`*0#`** | Lab only | `0x8828E98A` | `0x8894BD9C` | Writes `1` / `0` to EFS NV item `0x000B0008` (`377` = `ERR` debug flag). |
| **`#*8378*6464468*1#`** / **`*0#`** | Lab only | `0x8828E9BC` | `0x88958E66` | Toggles `6464468` (`MINIINT` timer `50` vs `0`). |
| **`#*8378*2255462255*1#`** / **`*0#`** | Lab only | `0x8828E9EE` | `0x8894BD9C` | Writes `1` / `0` to EFS NV item `0x000B0006` (`CALLINCALL` auto-call test). |
| **`#*8378*674462255*1#`** / **`*0#`** | Lab only | `0x8828EA20` | `0x8894BD9C` | Writes `1` / `0` to EFS NV item `0x000B0007` (`ORGINCALL` originating-call test). |

### 2.4 Master Table 3: 34 Quick Language Shortcut Codes (`VA 0x88A16910`)

Parsed at `VA 0x88434848` (`34` entries `{ const char *code, uint32 lang_id }` from `0x88A16910..0x88A16A1F`), including:
- **`*#0000#`** (Auto / SIM default, ID `0`)
- **`*#0044#`** (English, ID `1`)
- **`*#0091#`** (Hindi, ID `6`)
- **`*#0880#`** (Bengali, ID `22`)
- Plus 30 additional country-code shortcuts (`*#0086#`, `*#0886#`, `*#0966#`, `*#0033#`, `*#0034#`, `*#0049#`, `*#0007#`, `*#0351#`, etc. — switches language whenever that language ID is enabled in `MMISET`; full 34-entry table is in [dialer_codes_and_modules.json](user_img_analysis/dialer_codes_and_modules.json)).

### 2.5 Codes Confirmed Removed on Stock Firmware

- **`#*8378#1#` / `*#8378#1#`**: Removed from `s_eng_menutable` (enum `0x05` skipped) and **replaced by `*#*#0574#*#*`** (enum `0x08`).
- **`#*8378#0#` / `*#8378#0#`**: Removed from `s_eng_menutable` (enum `0x00` skipped) and **replaced by `*#2886#`** (enum `0x01`) and **`####1111#`** (enum `0x02`).

---

## 3. Embedded Web Browsers (Opera Mini 4.4 & Dorado) & Dynamic App / `.jar` Verdict

### 3.1 Proven Multi-Browser Architecture: BOTH Browsers Are Compiled In & Active!

Cross-referencing `USER_IMG` against `KERNEL_IMG`'s `.data` initializer table proves that **two complete web browsers** are compiled into `USER_IMG` and registered into Spreadtrum's dual-browser dispatch table `s_browser_proc_tab` (`VA 0x8170E8EC`, initialized from [12_kernel_img_cp_modem.bin](<BACKUP_DIR>/partitions/12_kernel_img_cp_modem.bin) at `file+0xB4B2FE`):

| Browser Slot | `s_browser_proc_tab` Addr | `MMIBROWSER_PROCESS_T` Vtable | `.Entry` Function VA | Engine & Footprint in `USER_IMG` |
| :-: | :--- | :--- | :--- | :--- |
| **Slot `0`** | `0x8170E8EC` | **`0x883B5890`** | **`0x8858C337`** | **Spreadtrum Dorado Browser** (91 `.c` files: `mmibrowser_wintable.c`, `mmibrowser_func.c`, `brw_core_api.c`, `brw_xhtml_layout.c`, `libcss`, `omadl_serialize.c`, WAP/WSP/HTTP/TLS). |
| **Slot `1`** | `0x8170E8F0` | **`0x881C1420`** | **`0x88054E8D`** (`OperaMini_Entry`) | **Native Opera Mini 4.4** (`Native Opera Mini/4.4.34892/hifi/oem_unisoc`, 23 `.c` files under `MS_MMI_Main/source/mmi_app/app/operamini4/` & `OpDev*.c`, 1.5 MiB heap pool `0x180000` allocated at `0x88054F0A`, windows `OPERAMINI_MAIN_WIN_ID`..`OPERAMINI_APN_SELECTION_WIN_ID`, ~77 embedded GZIP `.pak`/skin/keymap/locale blobs, OBML proxy `http://server4.operamini.com:80` & `socket://server4.operamini.com:1080`). |

### 3.2 Why Isn't Browser Visible on the Stock Keypad Menu?

Disassembly of `mmi_mainmenu_data.c` at **`VA 0x8813FEF6..0x8813FF0E`** (`file+0x13FEF6`) reveals that the main-menu switch handler **still contains the complete Browser launch case** (`memset(&param, 0, 36); param.type = 2; MMIAPIBROWSER_Entry(&param);`), which jumps to `MMIAPIBROWSER_Entry` (`VA 0x88116F38`). Jio simply removed the Browser `menu_id` entry from the visible 3x3 icon grid array in `mmi_mainmenu_matrix.c` / `mmi_mainmenu_data.c` so users only see Jio's walled-garden apps on the home menu.

### 3.3 How to Launch Opera Mini 4.4 RIGHT NOW on 100% Unmodified Stock Firmware!

Disassembling `MMIAPIBROWSER_Entry` (`VA 0x88116F38`) and `MMIBROWSER_GetDefaultType` (`VA 0x8896FD16`) proves there is **no server gate, no NV lock, and no disabled stub**:
1. `MMIBROWSER_GetDefaultType` (`0x8896FD16`) reads EFS NV item `0x00040000`. When uninitialized, it defaults to **`2` ("Ask / Select Browser")**.
2. Whenever `MMIAPIBROWSER_Entry` sees `default_type >= 2` (`0x88116FD8`), it saves the entry parameters (`0x8896FC56`) and opens the **Browser Selection Popup Window (`VA 0x883191A4`)**, listing both **Dorado Browser** and **Opera Mini**!
3. Once **Opera Mini 4.4** opens, its full UI (`OPERAMINI_MAIN_WIN_ID`, `OPERAMINI_EDITOR_WIN_ID` URL address bar, bookmarks, settings, and Opera compression servers) is completely functional!

Any of the **27 active callers** to `MMIAPIBROWSER_Entry` (`0x88116F38`) in stock firmware will trigger it right away:
- **Method 1 — Zero-Hardware SMS URL Trick (Fastest!)**:
  Send an SMS containing `http://google.com` (or save a draft SMS containing `http://example.com`) to the phone, open the message (`mmisms_showsmswin.c` -> `VA 0x88507826` / `0x885078EE`), and open/extract the URL -> select **Opera Mini**!
- **Method 2 — microSD `.html` File Trick (`Files` App)**:
  Put any `.htm` or `.html` file (e.g., `start.html` with bookmarks) onto a microSD card, open the stock **Files** app (`mmifmm` -> `VA 0x884459BE` converts the file path to `file:///...` and calls `MMIAPIBROWSER_Entry`), and select **Opera Mini**!
- **Method 3 — Stock App Privacy/Terms Links or JioAd Banner**:
  Clicking the `https://www.jio.com/jiocompanion-privacy-policy.html` / Terms links inside `JioKidsMode` (`0x889236D8`), `JioTV` (`0x88999BAA`), `JioCinema` (`0x88992996`), `JioSaavn` (`0x889B7774`), or pressing `OK`/`WEB` on a web-CTA `JioAds` banner (`0x88330690`) directly invokes `MMIAPIBROWSER_Entry` (`0x88116F38`)!

### 3.4 Verdict on `.jad` / `.jar` (J2ME) & Dynamic Native App Loading (`CAF` / `.mod` / `.dll` / MRE / MRP)

| Runtime / Format | Compiled Into `USER_IMG`? | Technical Proof from `SCI_ASSERT` & Disassembly |
| :--- | :-: | :--- |
| **J2ME / Java (`.jar` / `.jad`)** | **NO** | Zero Java VM files (`Myriad`, `Jbed`, `AJSC`, `KVM`, `MIDP` are 100% absent across all 981 source files). The strings `http://www.openmobilealliance.org/xmlns/dd` (`0x885BA4AC`) and `text/vnd.sun.j2me.app-descriptor` exist solely inside Dorado's OMA Download Descriptor XML parser (`omadl_serialize.c`) and standard WAP HTTP `Accept:` headers. |
| **Spreadtrum `CAF` Dynamic `.mod` / `.dll` Apps** | **NO (Static Applets Only)** | `cafapplet_gen.c`, `cafmodule_gen.c` (`0x888A21B8`), `mmk_modinfo.c` (`0x8801E240`), and `mmi_modu_main.c` (`0x8894C3B4`) are compiled in, **but** disassembling `mmk_modinfo.c` (`0x8801E160..0x8801E25E`) and checking assert strings (`"PNULL != static_module.entry..."` at `0x883DE2F8`) proves **only static compiled-in `CAF` applets** (like `OperaMini`) are supported. `MMK_LoadDynamicMod`, `.dll`/`.mod` ELF/PE relocation loaders, and SD-card dynamic module scanners were stripped at build time. |
| **MediaTek MRE (`.vxp`), Mythroad MRP (`.mrp`), NES Emulator** | **NO** | Zero `.vxp`, `.mrp`, `mythroad`, `nes`, or `emulator` modules exist in `USER_IMG`. |

---

## 4. Full Module Inventory (981 Source Files), Jio Ecosystem & `JioAds` Architecture

### 4.1 Compiled Subsystem Breakdown (`SCI_ASSERT` / Source Path Inventory)

Harvesting all source file assertions yielded **981 unique `.c`/`.cxx` source files** (enumerated in full in [dialer_codes_and_modules.json](user_img_analysis/dialer_codes_and_modules.json)):

| Subsystem Category | Compiled Source Files | Representative Modules |
| :--- | :-: | :--- |
| **Core MMI, GUI, Settings & Static CAF** | `393` | `mainapp.c`, `mmi_mainmenu_matrix.c`, `mmi_mainmenu_data.c`, `mmiset_security.c`, `mmk_applet.c`, `mmk_modinfo.c`, `guicommon.c` |
| **Camera, FM Radio & Multimedia Codecs** | `126` | `mmidc_flow.c`, `mmifm_app.c`, `mmiap_play.c`, `hls_strm_api.c`, `rtsp_serialize.c`, `h264dec_bitstream.c`, `img_dec_*.c` |
| **IMS / VoLTE, Networking & TLS 1.2** | `100` | `rtp_mgr.c`, `ssl_tls.c` (`mbedTLS 2.6.0`), `netmgr`, `clat`, `http`, `xmlexpatif.c`, `cJSON` |
| **Jio Ecosystem Apps & Native Games** | `97` | `jio_tv_*.c`, `jio_cinemas_*.c`, `jio_saavn_*.c`, `jio_pay_*.c`, `jio_chat_*.c`, `jio_photos_*.c`, `jio_kidsmode_*.c`, `jio_games_*.c` |
| **Spreadtrum Dorado Browser & OMA DL** | `91` | `mmibrowser_func.c`, `mmibrowser_wintable.c`, `brw_core_api.c`, `brw_xhtml_layout.c`, `libcss`, `omadl_serialize.c`, `wsp_*.c` |
| **Telephony, SMS, Contacts, SIM/STK & ATC** | `72` | `mmiparse_dial.c`, `mmisms_showsmswin.c`, `mmipb_*.c`, `mmicc_*.c`, `mmistk_win.c`, `mmiota_wintable.c` |
| **JTOS LwM2M & MQTT Telemetry** | `24` | `jlwm2m.c`, `jtos_telemetry_*.c`, Eclipse Paho MQTT client |
| **Native Opera Mini 4.4 Browser** | `23` | `OperaMini.c`, `operamini_api_adapt_platform.c`, `OpDevMain.c`, `OpDevGDI.c`, `OpDevNetwork.c`, `OpDevSocket.c`, `OpDevFont.c` |
| **Bluetooth Classic + BLE Stack** | `23` | `mmibt_*.c`, `rdabt_a2dp`, `rdabt_avrcp`, `rdabt_hfp`, `rdabt_opp`, `obex_pbap` |
| **USB, File Manager (`My Files`) & Storage** | `23` | `mmifmm_app.c`, `mmifmm_copywin.c`, `mmifmm_srv.c`, `mmiudisk_*.c`, `efs` |
| **Engineering Mode & Factory AutoTest** | `7` | `mmieng_main.c`, `mmieng_win.c`, `mmieng_uitestwin.c`, `mmieng_base.c` |
| **`JioAds` Framework** | `2` (+3 C++ classes) | `JioAdsPlay.c`, `JioAdsJplHttpClient.cxx` (`JioAdsCore`, `JioAdsMngr`, `JioAdsConfigParams`) |

### 4.2 Jio Ecosystem Apps: Native C vs Streaming Clients

Every Jio application in `USER_IMG` is compiled **natively in ARM Thumb-2 C/C++** directly into the OS image (there is no webview or KaiOS Gecko runtime, even though several backend endpoints reuse `?app-name=RJIL_..._KaiOS` APIs):

1. **`JioTV` (`jio_tv_main.c`, `jio_tv_task.c`)**: Native C UI + `DAPS/source/Streaming/src/hls_strm_api.c` HLS (`.m3u8`) live TV streaming player using SIM/LTE ZLA authentication.
2. **`JioCinema` (`jio_cinemas_main.c`, `jiocinema_mbedtls.c`)**: Native C catalog UI + HLS video streaming over `mbedTLS 2.6.0`.
3. **`JioSaavn` / `JioMusic` (`jio_saavn_player.c`, `mmiap_jio_music.c`)**: Native C cloud music streaming client.
4. **`JioPay` & Business `SoundPay` (`jio_pay_payment_alerts.c`, `jio_pay_business_home.c`, `jio_pay_history.c`)**: Native C UPI client + voice-synthesized merchant payment alert (`SoundPay`) push receiver.
5. **`JioChat` (`16` `.c` files: `jio_chat_ChatDetails.c`, `jio_chat_GroupModel.c`, etc.)**: Full native C IP messaging client over REST + persistent TCP/MQTT sockets, with AMR voice-note recording (`D:/Audio/JioChatAudioRecord.amr` at `0x88187138`).
6. **`JioPhotos` / `JioCloud` (`jio_photos_task.c`, `jio_photos_splash.c`)**: Native C cloud photo gallery and camera upload client (`MMIJIOPHOTOS JIO CLOUD HOME Menu SCREEN` at `0x881621E0`).
7. **`JioKidsMode` & `FindMyDevice` (`jio_kidsmode_application.c`, `jio_kidsmode_findmydevice.c`)**: Parental app-lock + remote MQTT `FindMyDevice` ring/locate handler (`api.jioxplor.jio.com`).
8. **3 Built-In 100% Offline Native C Games**:
   - **BrickBreaker** (`jio_games_brickbreaker_main.c`, `jio_games_brickbreaker_play.c`)
   - **Snake** (`jio_games_snake_highscore.c`)
   - **Tetris** (`jio_games_tetris_main.c`, `jio_games_tetris_highscore.c`)
9. **`JTOS` LwM2M & MQTT Telemetry (`jlwm2m.c`, `jtos_telemetry_*.c`)**: Background OMA LwM2M device management + telemetry reporting daemon (including `jtos_telemetry_jiopay_*` metrics).

### 4.3 `JioAds` Deep Dive & Disable / Patch Analysis

#### How `JioAds` Works (`JioAdsPlay.c` & `JioAdsJplHttpClient.cxx`)
1. **Bootstrap & Identity**:
   - Fetches global JSON thresholds (`CallEndThr`, `ScreenUnlockThr`, `AdTimeout`, `EndCallAdSpot`, `UnlockScreenAdSpot`, `ExpiryTime`) from **`http://mercury.akamaized.net/jioads/jpl/cfg/jpl.json`** (`VA 0x889C6F3C`, `file+0x9C6F3C`).
   - Resolves subscriber `BPID` from **`http://api.jio.com/v2/users/me?app-name=RJIL_JioAds_KaiOS`** (`VA 0x889C6EFC`, `file+0x9C6EFC`) alongside hashed IMEI (`getUidIfa`) and IMSI, caching them in **`D:/jioads`** (`VA 0x8817B19C`).
2. **Ad Caching & Display Triggers**:
   - Downloads ad JPEGs into internal flash user-data partition `D:\` (`UFS`/FFS filesystem) at **`D:/jioads/endcall.jpg`** (`VA 0x8817B86C` / UTF-16LE `0x88330524`) and **`D:/jioads/screenunlock.jpg`** (`VA 0x8817B8C0` / UTF-16LE `0x88330550`).
   - Only **two UI hooks** trigger ads:
     1. **End of Call**: `CallApp` calls `JioAdsMngr::sendEndCallEvent()`, and once `EndCallCnt >= CallEndThr`, calls **`MMIAPI_PlayJioAds(0)`** (`VA 0x88330146`).
     2. **Screen Unlock**: `UnlockApp` calls `JioAdsMngr::sendUnlockScreenEvent()`, and once `UnlockScreenCnt >= ScreenUnlockThr`, calls **`MMIAPI_PlayJioAds(1)`** (`VA 0x88330146`).
   - **Built-in Stock Suppressions**: Before calling `MMIAPI_PlayJioAds`, stock code aborts ad display if:
     - Airplane mode is ON or SIM is absent (`0x88112F60`).
     - **FM Radio, Music Player, or JioSaavn is playing in the background** (`"JIOADSLOG: JioSaavn is Playing, Fm is playing OR Music Player is playing"` at `VA 0x883DC240`!).
     - The cached `.jpg` file is missing, expired, or was downloaded on a different calendar day (`0x883F2C24`).

#### Practical Disable Options & Binary Patch Targets

> [!WARNING]
> **Secure Boot Flash Constraint**: `13_user_img_ap_threadx.bin` ends with a valid **UNISOC RSA-2048 Key + Content Certificate chain (`file+0xA8D0A0..0xA8D5A3`)**. Dialing **`#*786646468#`** on the phone confirms whether hardware Secure Boot fuses (`secure boot: enable`) are blown. On fuse-locked retail units, **modifying `13_user_img_ap_threadx.bin` on NAND without UNISOC/Jio's private RSA-2048 signing key will cause `01_boot1_2ndbl.bin` to reject `USER_IMG` at boot!** Always verify `#*786646468#` and prefer non-NAND methods unless running in unlocked/RAM-loaded research environments.

1. **Non-Invasive / Zero-Flash Methods (Safe under Secure Boot)**:
   - **Network / APN / Router DNS Sinkhole**: Blocking `mercury.akamaized.net` (or `jpl.json` path if using an HTTP proxy APN via engineering/APN settings) prevents config & ad image fetches; once `D:/jioads/endcall.jpg` and `D:/jioads/screenunlock.jpg` expire at midnight (`"Download and render dates are different, not showing ad"` at `0x883F2C24`), `JioAds` permanently stops rendering windows.
   - **Filesystem (`D:\` FFS partition) Collision**: `D:\` resides on the unsigned RW user filesystem partition (not covered by `DHTB`). Replacing `D:/jioads` directory with a read-only regular `0`-byte file named `jioads` causes `Create JioAds Directory D:/jioads failed` (`0x88A74B80`) and `writeImage2File()` failure (`httpRespCode = 999` at `0x88A74FC4`), preventing any ad JPEG from ever being cached or rendered.
2. **Binary Patch Reference Targets in `USER_IMG` (For RAM / Emulator / Unlocked Builds Only)**:
   - **Single-Instruction UI Kill-Switch — `MMIAPI_PlayJioAds`**:
     - **Location**: **`VA 0x88330146`** (`file+0x330146` in `13_user_img_ap_threadx.bin`)
     - **Original Bytes**: `10 B5 04 46` (`push {r4, lr}; mov r4, r0`)
     - **Patch Bytes**: `00 20 70 47` (`movs r0, #0; bx lr`) — cleanly suppresses creation of `MMI_JIOADS_PLAY_WIN_ID` (`WIN_TAB 0x883C1E1C`) on both Call End and Screen Unlock without breaking callers.
   - **Background Network Fetch Kill-Switch — `jpl.json` URL**:
     - **Location**: **`VA 0x889C6F3C`** (`file+0x9C6F3C`)
     - Zeroing the leading byte (`0x00`) of `"http://mercury.akamaized.net/jioads/jpl/cfg/jpl.json"` aborts background PDP/HTTP ad polling in `JioAdsJplHttpClient::fetchAdFromServer()`.
   - **Bonus Patch Reference — Bind a Dialer Code Directly to `OperaMini_Entry` (`VA 0x88054E8D`)**:
     - In `s_eng_menutable` (`VA 0x88A16810`, `file+0xA16810`), each 16-byte entry has its Thumb handler pointer at `+0x0C` (e.g., entry #10 `####0000#` at `file+0xA168BC` currently holds `6F 94 8F 88` = `0x888F946F`; pointing a wrapper or `MMIMAINMENU` browser stub `0x8813FEF7` launches Browser directly from keypad). *(Not even required on stock firmware thanks to the SMS URL / microSD `.html` methods in Section 3.3!)*

---

## 5. Hardware, Connectivity, Media Codecs, `09_deltanv.bin` & `AT+` Command Inventory

### 5.1 Hardware & Connectivity Capabilities Compiled Into `USER_IMG`

| Subsystem | Status | Proven Capabilities & Details |
| :--- | :-: | :--- |
| **Bluetooth (Classic + BLE)** | **Full Stack** | `rdabt` + `mmibt_*` (23 `.c` files): **`A2DP`** stereo audio streaming (`0x881E51DC`), **`AVRCP`** media remote control (`0x8821AF40`), **`HFP`** hands-free calling (`0x88022CC4`, `AT+XAPL` battery reporting at `0x880238BC`), **`OPP`** (`rdabt_opp` file transfer), **`PBAP`** phonebook sync (`0x8803DBCC`), and **`BLE`** (` SPP` disabled stub `"BT_SppConnect no SPP"` at `0x88024C88`). |
| **FM Radio** | **Compiled In** | `mmifm_*` (`49` symbol refs, `MMIFM_SetAudioDevice` / `[FM_S_ANT]` short/internal antenna support at `0x880BD034`, FM engineering RF test in `mmieng_win.c`). |
| **Torch / Flashlight** | **Compiled In** | `GPIO_SetTorch(TRUE/FALSE)` & `GPIO_TorchCurrentToggle` (`VA 0x8832B2B0..0x8832B300`, `MMIACC_FLASHLIGHT_MODE_ON`). |
| **Camera (`DCAM`)** | **Compiled In** | `mmidc_flow.c` (`77` `mmidc_` refs, `MMIAPIDC_InitSensor` at `0x8830A2DC`), photo capture + AVI/3GP video recording + QR/UPI scanner support (`JioPay`). |
| **microSD & File Manager** | **Compiled In** | `mmifmm_app.c`, `mmifmm_copywin.c`, `mmifmm_srv.c`: mounts internal `D:\` FFS and external `E:\` (`/Mount/Mmc`) FAT32 microSD card; supports copy/move/delete and dispatches `.htm`/`.html`/`.m3u8` to `MMIAPIBROWSER_Entry`. |
| **USB Modes (`mmiudisk`)** | **Compiled In** | `MMIUDISK_DEVICE_SELECT_WIN_ID` (`0x881B71E8`): **USB Mass Storage (`UDISK`)**, **USB PC Camera / Webcam (`UPCC` at `0x883B087C`)**, and **USB Virtual COM / Diag / Log ports (`UCOM`)** controlled via `*#*#0574#*#*` Engineering Mode or `AT+SPUSB` / `AT+ARMLOG`. |
| **Audio & Video Codecs** | **Compiled In** | **Audio**: `.mp3`, `.aac`, `.amr` (voice recording), `.wav` / PCM, `.mid` / `.midi`. **Video & Streaming**: Software/HW **`H.264`** (`h264dec_bitstream.c` at `0x88193EA8`), `.mp4`, `.3gp`, `.avi`, **HLS (`.m3u8`)** (`hls_strm_api.c`), and **RTSP** (`rtsp_serialize.c`). *(No `.mkv` container.)* |
| **`09_deltanv.bin` Analysis** | **Inspected** | `131,072` bytes (`128 KiB`), of which **`706` bytes (`0x2C2`)** are populated (`0x0000..0x02C1`, remainder `0xFF`). Contains 6 hardware-version RF/modem delta NV profiles: **`hw_ver00` through `hw_ver05`** (no app/UI feature locks live in `deltanv`). |

### 5.2 Compiled `AT+` Command Parser (`ATC` — 630 Commands in `USER_IMG`)

Contrary to many split-modem designs, the full UNISOC `ATC` command table (`630` commands extracted into [dialer_codes_and_modules.json](user_img_analysis/dialer_codes_and_modules.json)) is compiled directly into `USER_IMG` (string tables at `VA 0x881EA000`, `0x883E5900`, `0x885F49F0`). High-value diagnostic, logging, NV, and radio commands include:

- **Bootloader / Download Mode & USB / Logging**:
  - `AT+SPREF` — Reboot directly into UNISOC Download (`FDL`) mode!
  - `AT+SPUSB`, `AT+SPDIAG` — Switch USB enumeration / diagnostic ports
  - `AT+ARMLOG`, `AT+ARMLOGEVT`, `AT+SLOG`, `AT+SPLOGLEVEL`, `AT+SPTRACE`, `AT+SPTRACELEVEL`, `AT+SPCAPLOG`, `AT+SPERRLOG`, `AT+SADMDSP` — Enable/control live ARM, CP, DSP, and packet-capture logging over USB COM
- **Engineering, Version & Hardware Identity**:
  - `AT+SPENGMD`, `AT+SPENGMDVOLTE`, `AT+ENGDISPLAY` — Query/control UNISOC Engineering Mode & VoLTE engineering parameters over AT
  - `AT+SPVER`, `AT+SPDSPVERSION`, `AT+SPCHIPTYPE`, `AT+CHIPID`, `AT^HVER`, `AT+SPCAPABILITY`, `AT+SPPRODUCT`, `AT+CGMI`, `AT+GMM`, `AT+GSN`, `AT+CGSN`
  - `AT+SECUREBOOT`, `AT^SPHUK`, `AT^SPGETSECDATAHASH` — Query Secure Boot status and hardware security state
- **NVRAM & Calibration Read/Write**:
  - `AT+NVOPERATE`, `AT+SNVM`, `AT+SPSNVM`, `AT+SPNVCHECK`, `AT+NVSYNLINK`, `AT+SPCALIBRATE`
- **LTE / Band / Cell Lock & IMS / VoLTE**:
  - `AT+SPLBAND`, `AT+SPLOCKBAND`, `AT+SPBANDCTRL`, `AT+SPCOMMLOCKBAND`, `AT+SPCELLLOCK`, `AT+SPCOMMLOCKFRQ`, `AT+SPSSLTEFRQ`, `AT+SPRAT` — Lock LTE bands or EARFCN/PCI cells
  - `AT+IMSEN`, `AT+VOWIFIEN`, `AT+SIPCONFIG`, `AT+XCAPIP`, `AT+SPMEDIACODEC`, `AT+SPVOICEPREFER`
  - `AT+SPQ4GNCELL`, `AT+SPQ4GNCELLEX`, `AT+ERSRP`, `AT+LTERXLEVELDBM`, `AT+TESTPING`, `AT+DAPSIPERF`
- **SIM / eUICC & SIM-Lock Inspection**:
  - `AT+SPSLENABLED`, `AT+SPSIMSL`, `AT+CRSM`, `AT+CSIM`, `AT+CCHO`, `AT+CCHC`, `AT+CRLA`
