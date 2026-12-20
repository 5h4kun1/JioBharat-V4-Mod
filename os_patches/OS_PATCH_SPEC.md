# JioBharat V4 (`JBV191M2`) `USER_IMG` Custom OS Patch Suite Specification

- **Base Image**: `clean_base\13_user_img_ap_threadx.bin` (`16,777,216` B, flat XIP `VA = 0x88000000 + file_offset`)
- **Output Image**: `build\os\13_user_img_ap_threadx_mod.bin` (`16,777,216` B, `DHTB.payload_size = 0xA8CEA0` **unchanged**)
- **Patch Manifest**: `build\os\os_patch_manifest.json` (`37` patches, `2,144` bytes modified, `0` overlaps)
- **Builder**: `scripts\patch_user_img.py --base <clean_base> --out <mod_out>`
- **Compiler**: `arm-none-eabi-gcc -mcpu=cortex-a7 -mthumb -Os -ffreestanding -fno-builtin -nostdlib -fomit-frame-pointer -fno-pie -Wl,--gc-sections`
- **Source**: `os_patches\patch_suite.c`, `os_patches\patch_suite.ld`
- **Kernel Delta**: **None required** (active Main Menu table `0x885BCB90` and all feature hooks live 100% inside `USER_IMG`!).

---

## 1. Code Cave & RAM State Safety Map

All compiled Thumb-2 code, string literals, and hook trampolines live strictly inside **already-mapped, 100% unreachable dead JioAds / removed-Jio-app executable `ER_RO` code space** so `DHTB.payload_size` stays bit-for-bit `0xA8CEA0`:

| Region | VA Range | Capacity | Used | Contents |
| :--- | :--- | ---: | ---: | :--- |
| `CAVE_PLAY` | `0x8833015C..0x883303C4` | `616 B` | `596 B` | `mod_parse_idle_hook`, `str_eq`, `mod_show_toast`, `mod_save_nv`, `mod_ensure_loaded`, `mod_force_stop_share`, `mod_toggle_data_69` |
| `CAVE_PLAY_STR` | `0x883304E0..0x88330588` | `168 B` | `168 B` | Alert toast ASCII strings (widened to UTF-16LE on stack) |
| `CAVE_JPL` | `0x889C6D00..0x889C6F38` | `568 B` | `568 B` | `mod_toggle_share_696`, `mod_toggle_afs_80085143`, `mod_is_camera_blocked`, `mod_is_pdp_blocked`, `mod_toggle_power_save`, `mod_is_agps_blocked` |
| `CAVE_JPL_STR` | `0x889C6F3C..0x889C6F7C` | `64 B` | `48 B` | Secret codes (`"##69##"`, `"##696**"`, `"##80085143**"`) & `"Power Saving: OFF"` (overwrites `jpl.json`!) |
| `TRAMP_JPL` | `0x889C6C94..0x889C6CF2` | `94 B` | `92 B` | Trampolines for `ParseIdle`, `MMIAPIPDP_Active`, `MMIAPIDC_OpenPhotoWin` |
| `TRAMP_CINEMA` | `0x88105A66..0x88105A84` | `30 B` | `30 B` | Trampoline for `MMIAPIDC_OpenVideoWin` |
| `TRAMP_SAAVN` | `0x88141606..0x88141672` | `108 B` | `102 B` | Trampolines for `MMIDC_OpenDC`, `MMIDC_OpenDV`, `ATC_ProcessAgpsMdtInfoInd` |

### RAM State Struct (Zero Collision, 4 Bytes)
Reuses the **dead `JioAdsPlay` global @ `0x81722C04..0x81722C07`** (next global is `0x81722C08`, verified zero overlap across both `USER_IMG` and `KERNEL_IMG`):
- `+0` (`STATE_FLAGS`): `bit0 = FLAG_AFS0`, `bit1 = FLAG_DATA_OFF`, `bit2 = FLAG_PWR_SAVE`, `bit3 = FLAG_TETHER_696`, `bit4 = FLAG_NV_LOADED`
- `+1` (`STATE_SAVED_BRIGHT`): Saved LCD brightness (`1..7`, default `5`)
- `+2` (`STATE_SAVED_BL_SEC`): Saved LCD backlight timeout in seconds (default `15`)
- `+3`: Reserved

### Persistent Storage Across Reboots
Uses Spreadtrum `MMINV_Read` (`0x8894BCB9`) / `MMINV_Write` (`0x8894BD9D`) on **unused lab-only NV flag `0x000B0008`** (1 byte, persists bits `0..2`: `AFS0`, `DATA_OFF`, `PWR_SAVE`).

---

## 2. Feature-by-Feature Implementation & Disassembly Proofs

### Feature 1 — Full Jio Debloat + Kill `JioAds`, `JTOS` & `FindMyDevice`
- **Main Menu (`0x885BCB90`)**: Compacted from **19 items -> 10 clean keypad tools** (`Call Log 0x13`, `Contacts 0x07`, `Messages 0x05`, `Multimedia 0x01`, `Camera 0x29`, `FM Radio 0x83`, `Files 0x2B`, `Clock/Alarm 0x22`, `Tools/Extras 0x03`, `Settings 0x02`).
  - Removed all 8 Jio apps (`JioTV 0xA4`, `JioCinema 0xA2`, `JioCloud 0xA7`, `JioKidsMode 0xA8`, `JioChat 0xA5`, `JioPhotos 0xA6`, `JioSaavn 0xA1`, `JioPay 0xA3`) **AND Browser (`0x9A`)**.
  - Updated all 4 loop/count constants (`0x8813DF1C`, `0x8813DF74`, `0x8813DFDA`, `0x8813DFEA`) from `19` (`0x13`) -> `10` (`0x0A`).
- **`JioAds` killed**: `MMIAPI_PlayJioAds` (`0x88330146`) -> `movs r0, #0; bx lr`; `JioAdsJplHttpClient::getConfigReqUri` (`0x889C6C90`) -> `bx lr; nop`; `jpl.json` string (`0x889C6F3C`) overwritten.
- **Stubbed app entries**: `JioCinema_Entry`, `JioSaavn_Entry`, `JioPay_Entry`, `JioCloud_Entry`, `JioPhotos_Entry`, `JioKidsMode_Entry` -> `movs r0, #0; bx lr`.
- **Telemetry/FMD killed**: `jtos_telemetry_location_get_longlat` & `FindMyDevice` handler stubbed -> `movs r0, #0; bx lr`.

### Unified Idle Dialer Hook (`MMIAPIDIAL_ParseIdle` @ `0x8828EAE0`)
- Intercepts on exact final character (`#` or `*`):
  - **`##69##`** -> `mod_toggle_data_69()`
  - **`##696**`** -> `mod_toggle_share_696()`
  - **`##80085143**`** -> `mod_toggle_afs_80085143()`
- Closes idle dialer windows (`5`, `6`) and displays UTF-16LE alert via `MMIPUB_OpenAlertWinByTextPtr` (`0x882DF8F7`, 2000ms timeout).

### Feature 3 — `##69##` Mobile Data ON/OFF (VoLTE/SMS-Safe)
- Polarity verified from `0x8843310A` & `0x8895C27E`: **`SetGPRSSwitchStatus(0)` = ON**, **`SetGPRSSwitchStatus(1)` = OFF**.
- When `DATA_OFF == 1`: sets `s_gprs_turned_off = 1`, calls `SetGPRSSwitchStatus(1)` + `DeactiveAllPdp(0)`, persists in NV, and **gates `MMIAPIPDP_Active` (`0x884B5C32`)** for non-IMS app contexts (4G VoLTE/SMS IMS bearer runs independently in CP modem stack).
- When `AFS0 == 1`: dialing `##69##` refuses to enable data and shows `"AFS Mode: Data Locked"`.

### Feature 4 — `##696**` Internet Sharing (with `@tether-architect` `#81`/`#82`)
- **Bug 1 fixed (`0x8851C072`)**: `d0f82415cde91921` swaps `ldr.w r1, [r0, #0x524]` before `strd r2, r1, [sp, #0x64]` so `app_info.ip_type` is populated.
- **Bug 2 fixed (`0x8851BFD6`)**: `bl 0x88422D30` (`USBSHARE_Start_v4v6`) replaces IPv4-only `0x889C2030` for Jio IPv6/464XLAT dual-stack.
- Headless toggle via `USB_GetCurService` (`0x884D9598` ARM), `USB_StopService` (`0x884D9590` ARM), `USB_StartService(2)` (`0x884D95E0` ARM), `MMIUSBSHARE_ConnectPDP` (`0x8851C015`), `MMIUSBSHARE_Disable` (`0x8851C0AB`).
- Respects `AFS0` lock and auto-enables Mobile Data if currently OFF.

### Feature 5 — `##80085143**` Secret AFS Safe Mode (`AFS0`)
- Completely hidden (no UI menu entry). Persists in NV `0x000B0008`.
- When **`AFS0 == 1`**:
  - Forces Internet Sharing (`##696**`) & Mobile Data OFF and hard-locks both.
  - Blocks all 4 camera entry points: `MMIAPIDC_OpenPhotoWin` (`0x88101322`), `MMIAPIDC_OpenVideoWin` (`0x88101394`), `MMIDC_OpenDC` (`0x880BAA84`, fixed `movw r6, #0xe8fc` = `f64e 06fc`), `MMIDC_OpenDV` (`0x880BBC92`), showing `"Camera Disabled"`.
  - Blocks `ATC_ProcessAgpsMdtInfoInd` (`0x8819F7B4`) location responses.

### Feature 6 — Power Saving Mode Toggle (Settings -> Display Settings)
- Reuses existing `MMIRES` string **`0x40000C2D` ("Power saving mode")** at `0x881B8474` and wires `0x8845FC8A` -> `bl mod_toggle_power_save`.
- **ON**: saves current brightness/timeout, sets LCD backlight timeout to `5000ms` (`MMIAPISET_SetBacklightInfo` `0x884DBA45`) and brightness to minimum level `1` (`0x884DBA89`), persists in NV `0x000B0008`.
- **OFF**: restores saved brightness (default `5`) and timeout (default `15s`).

---

## 3. Reproducible Build & Audit Commands
```powershell
python "scripts\patch_user_img.py" --base "clean_base\13_user_img_ap_threadx.bin" --out "build\os\13_user_img_ap_threadx_mod.bin"
python "os_patches\disasm_tools\audit_patched_img.py"
```
- **Patched `DHTB` content cert payload SHA-256 (`cert+0x10C`)**: `84c50667186dded17f6bc03b865d56f824ec8cc11e1c648a9e80396f0652648e`
- **Overlap audit**: `Total overlaps: 0`
