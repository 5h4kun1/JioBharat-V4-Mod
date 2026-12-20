# JioBharat V4 (`JBV191M2`) — 4G Internet Sharing Architecture (`##696**`)

**Target Firmware**: `JIO_JBV191M2_000_02_25_180826` (UNISOC UMS9117, Cortex-A7 Thumb-2, ThreadX / Mocor 20A)  
**Images Audited (Read-Only)**:
- `clean_base/13_user_img_ap_threadx.bin` (`16,777,216` B, `VA = 0x88000000 + file_offset`)
- `clean_base/12_kernel_img_cp_modem.bin` (`14,680,064` B, `VA = 0x80A05E00 + file_offset`)

**Verification Script**: [`scripts/analyze_tethering.py`](../scripts/analyze_tethering.py) (exits `0` with `[PASS]` on all checks)  
**PC Companion Tool**: [`tethering/jiobharat_tether_host.py`](jiobharat_tether_host.py)

---

## 1. Executive Summary

Earlier static analysis confirmed UNISOC stripped Bluetooth `PAN`/`BNEP` and `SPP` (`"BT_SppConnect no SPP"` @ `0x88024C88`) from the Bluetooth stack. **However, auditing the USB gadget, DAPS TCP/IP, and AT stacks proves the phone ships with THREE live, hardware-accelerated USB tethering paths — including full native USB RNDIS Ethernet:**

| Priority | Mechanism | Status in Stock Firmware | Works On |
|---|---|---|---|
| **1 (Primary)** | **Native USB RNDIS Ethernet (`USB_SERVICE_UETH = 2`)** | **Live in `KERNEL_IMG` + `USER_IMG`**, hidden behind 2 Jio IPv6 bugs & modal `WIN_ID 0x72` | Windows 10/11, Linux, OpenWrt, Android USB-OTG |
| **2 (Secondary)** | **Native `UCOM` Dial-Up 4G Modem (`ATD*99#` PPP / `+CGDATA`)** | **Live** (`atc_plus_gprs.c`, `MPPP_SetPPPInterface`, `UCOM` composite ports) | Windows Dial-Up (`rasdial`), Linux `pppd` |
| **3 (Failsafe)** | **`UCOM` AT Socket-Bridge Proxy (`AT+SDATA*` TCP/UDP)** | **Live** (`+SDATACONF`, `+SDATASTART`, `+SDATASEND`, `+SDATAREAD`, `+SDATARXMD`) | Any OS with Python 3 via local HTTP/HTTPS CONNECT & SOCKS5 proxy |

**Crucial Hardware Win**: When `##696**` activates `USB_StartService(2)`, `KERNEL_IMG` enumerates a **Composite USB Device (`VID 0x1782`, `PID 0x000B` or `0x000C`)** that exposes **Native RNDIS Ethernet AND `UCOM` AT/Modem Virtual Serial Ports simultaneously**! That means the PC can use zero-driver RNDIS Ethernet directly, or fall back to `ATD*99#` PPP or the `jiobharat_tether_host.py` AT socket proxy without changing USB cables or menus.

---

## 2. Static Disassembly Evidence

### 2.1 `KERNEL_IMG` USB Gadget & Composite RNDIS Descriptors

Device descriptors scanned for UNISOC VID `0x1782`:
- `kern+0xA6F668`: `VID=0x1782 PID=0x4D01` (`bcdDev=0x0001`, UDISK Mass Storage)
- `kern+0xA8A9B0`: `VID=0x1782 PID=0x4D00`
- `kern+0xA8A9C4`: `VID=0x1782 PID=0x4D03`
- **`kern+0xA8A9D8`: `VID=0x1782 PID=0x000B`** (Composite RNDIS + 4× UCOM)
- `kern+0xA8A9EC`: `VID=0x1782 PID=0x000A`
- **`kern+0xA8AA00`: `VID=0x1782 PID=0x000C`** (Composite RNDIS + 2× UCOM)
- `kern+0xA8AC98`: `VID=0x1782 PID=0x4D00`

Composite RNDIS Configuration Descriptor (`kern+0xA8AAF4`, `wTotalLength=167`, `bNumInterfaces=6`):
```text
IAD:  firstIF=0 count=2 class=0xE0 sub=0x01 proto=0x03  (Microsoft/USB-IF RNDIS)
IF#0: numEP=1 class=0x02 sub=0x02 proto=0xFF            (RNDIS Control)
  EP 0x89 (IN  INTR MPS=512)
IF#1: numEP=2 class=0x0A sub=0x00 proto=0x00            (RNDIS Data)
  EP 0x8B (IN  BULK MPS=512)
  EP 0x0A (OUT BULK MPS=512)
IF#2: numEP=2 class=0xFF sub=0x00 proto=0x00            (UCOM Port 0: EP 0x81 IN / 0x02 OUT)
IF#3: numEP=2 class=0xFF sub=0x00 proto=0x00            (UCOM Port 1: EP 0x83 IN / 0x04 OUT)
IF#4: numEP=2 class=0xFF sub=0x00 proto=0x00            (UCOM Port 2: EP 0x85 IN / 0x06 OUT)
IF#5: numEP=2 class=0xFF sub=0x00 proto=0x00            (UCOM Port 3: EP 0x87 IN / 0x08 OUT)
```

A second compact composite descriptor at `kern+0xA8AB9C` (`wTotalLength=121`, `bNumInterfaces=4`) provides the same RNDIS IAD (`IF#0`–`IF#1`) plus 2× UCOM serial interfaces (`IF#2`–`IF#3`).

`KERNEL_IMG` also compiles `rndis_drv.c`, `rndis.c`, `rndis_rw.c`, `rndis_device.c`, `usbservice_main.c`, and `ucom_main.c`, and directly references three `USER_IMG` RNDIS callback pointers:
- `0x88422EB1` (`kern+0x58EA94`) — returns `s_rndis_netif_ctx.rndis_netid` (`*(uint32*)0x8171EDA4`)
- `0x88422EB7` (`kern+0x58E808`) — returns pointer to RNDIS interface MAC address (`0x88422F14 + 6`)
- `0x88422EBD` (`kern+0x58E810`) — copies IP + 6-byte MAC from `netif` into the RNDIS driver buffer

### 2.2 USB Service Control Plane (`USER_IMG` ARM Veneers -> `KERNEL_IMG`)

| Symbol | `USER_IMG` ARM Veneer | `KERNEL_IMG` Target | Action |
|---|---|---|---|
| `USB_StopService(uint32 srv)` | `0x884D9590` | `0x80DC03A1` | Sends signal `0x0F00 \| srv` to `usbservice` task `[0x81708DCC]` |
| `USB_GetCurService(void)` | `0x884D9598` | `0x80DC0339` | Reads `*(uint32*)0x8171AEFC` |
| `USB_StartService(uint32 srv)` | `0x884D95E0` | `0x80DC033F` | Stores `srv` to `[0x8171AEFC]`, sends signal `0xF000 \| srv` |

> **Important**: Veneers at `0x884D9590`/`98`/`E0` are **32-bit ARM** instructions (`E51FF004 ldr pc, [pc, #-4]`). Call them from Thumb-2 with `blx` to the even address.

`usbservice_main.c` (`0x80B291F2..0x80B292D4`) handles `0xF000 | srv`:
- Calls `0x80B59D8A(srv, r9)` for `srv == 2` or `srv == 4`:
  - `srv == 2` (`UETH`/RNDIS) -> USB mode `5` (Composite RNDIS + UCOM)
  - `srv == 4` (`UCOM`) -> USB mode `2` (AT/Diag/Log Virtual COM ports)
- Calls `s_usb_services[srv]->start()` (`[0x818F6F58 + srv*4]`).

Service enum proven from `mmiudisk.c` (`0x88447E1C..0x88447E3E`): `0=NONE`, `1=UDISK`, `2=UETH (RNDIS)`, `3=UPCC`, `4=UCOM`.

### 2.3 `MMIUSBSHARE` & DAPS Virtual Addresses (`USER_IMG`)

| Symbol / Struct | VA | Notes |
|---|---|---|
| `s_usbshare_ctx` | `0x8171BBFC` | `+0`: `u8 timer_id`, `+1`: `u8 retry_cnt`, `+2`: `u8 is_running`, `+4`: `u32 nsapi` |
| `s_rndis_netif_ctx` | `0x8171EDA4` | `+0`: `TCPIP_NETID_T rndis_netid`, `+4`: `void *remote_netif` |
| `MMIUDISK` state | `0x8170E4A6` | `+0`: `u8 usb_connected`, `+1`: `u8 udisk_started` |
| `MMI_MODULE_USBSHARE` | `0x2C` (44) | PDP module ID passed to `MMIAPIPDP_Active` / `MMIAPIPDP_Deactive` |
| `MMIUSBSHARE_Disconnect` | `0x8851BEBE` | Closes modal `WIN_ID 0x72` if open |
| `HandleUsbSharePdpMsg` | `0x8851BF76` | Callback on `MMIPDP_ACTIVE_CNF` (`msg==2, result==0`) -> starts RNDIS + `USB_StartService(2)` |
| `MMIUSBSHARE_ConnectPDP` | `0x8851C014` | Activates PDP for module `0x2C` |
| `MMIUSBSHARE_Disable` | `0x8851C0AA` | Calls `USBSHARE_Stop` + `MMIAPIPDP_Deactive(0x2C)` (clear `0x8171BBFE` explicitly!) |
| `MMIUSBSHARE_IsRunning` | `0x8851C0CA` | Returns `*(u8*)0x8171BBFE` |
| `MMIAPIUSBSHARE_EnterConnect` | `0x8851C0DA` | Stock UI entry (opens modal `WIN_ID 0x72` — **bypassed by `##696**`**) |
| `USBSHARE_Stop(nsapi)` | `0x889C1FF4` | Tears down RNDIS netif and clears `0x8171EDA8` |
| `USBSHARE_Start_v4(nsapi)` | `0x889C2030` | Stock IPv4-only starter (`net_type == 1` only) |
| **`USBSHARE_Start_v4v6(nsapi)`** | **`0x88422D30`** | **Dual-stack starter (`net_type == 1` `RNDISIPv4` + DHCP/NAT AND `net_type == 4` `RNDISIPv6`!)** |
| `sci_dhcps_set_param` | `0x8814898A` | Gateway `192.168.40.1` (`0x0128A8C0`), pool start `192.168.40.2` (`0x0228A8C0`), lease `864000s` |
| `sci_dhcps_open` | `0x88148C56` | Configures NAT (`nat_config_by_netid` -> `0x8800FE70`) |
| `MMIAPIPDP_Active` | `0x884B5C32` | Activates PDP bearer |
| `MMIAPIPDP_Deactive` | `0x884B5DE4` | Deactivates PDP bearer |
| `MMIAPISYS_GetActiveSim` | `0x880DB1D8` | ARM veneer (`blx`) |
| `MMICONNECTION_GetDefaultLinkSettingPtr` | `0x8895AC86` | Reads default APN profile table |
| `GetLinkSettingItem(sim, idx)` | `0x8895AC54` | Returns APN profile (`+0x524` = `ip_type`) |
| CLAT / 464XLAT hooks | `0x8848AE1E`, `0x88A40BFF` | `clat_config`, `clat_reset_config`, `clat_translate_packet` |

### 2.4 Two Critical Stock Firmware Bugs Found & Fixed (Zero Trampoline!)

Stock `MMIUSBSHARE` fails on Reliance Jio 4G's IPv6/464XLAT (`jionet`) network because of two bugs in `13_user_img_ap_threadx.bin`:

1. **Bug 1 (`MMIUSBSHARE_ConnectPDP` @ `0x8851C072`, 8 bytes) — `ip_type` Dropped**:
   - Stock executes `strd r2, r1, [sp, #0x64]` (storing `r1 = 0`, IPv4-only, into `app_info.ip_type` at `[sp+0x68]`), then executes `ldr.w r1, [r0, #0x524]` *only* to pass it to `SCI_TraceLow`! Compare with Opera Mini `OD_NetActivateBearer` (`0x88052652..0x88052656`), which properly stores `[r4, #0x524]` into `[sp, #0x68]`.
   - **Fix** (`0x8851C072..0x8851C07A`):
     - Original: `cde91921 d0f82415`
     - Patched:  `d0f82415 cde91921` (swaps the two instructions — loads `setting_item_ptr->ip_type` before `strd`, **0 extra bytes**!)

2. **Bug 2 (`HandleUsbSharePdpMsg` @ `0x8851BFD6`, 4 bytes) — IPv4-Only Starter Called**:
   - Stock calls `bl 0x889C2030`, which rejects `net_type == 4` (IPv6) with `"[USB SHARE] net_type is invalid"`.
   - **Fix** (`0x8851BFD6..0x8851BFDA`):
     - Original: `a6f02bf0` (`bl 0x889C2030`)
     - Patched:  `06f7abfe` (`bl 0x88422D30`, calls dual-stack `USBSHARE_Start_v4v6`, handling both `RNDISIPv4`+DHCP/NAT and `RNDISIPv6`!)

> **UX Fix (`##696**` Headless Mode)**: Stock `MMIAPIUSBSHARE_EnterConnect` (`0x8851C0DA`) opens modal `WIN_ID 0x72` (`USB_SHARE_CONNECT_WIN_ID`), whose `MSG_CLOSE_WINDOW` disconnects sharing on Back/End. Dialer code `##696**` bypasses `WIN_ID 0x72` and runs USB sharing persistently in the background.

### 2.5 Native `UCOM` AT Modem (`PPP`) & `AT+SDATA*` Socket Suite

All verified in `clean_base/13_user_img_ap_threadx.bin`:
- **Mode switching**: `AT+SPUSB` (`0x883E5C30`)
- **PPP Dial-Up 4G Modem (`atc_plus_gprs.c`)**: `AT+CGDATA` (`0x88A61D2C`), `AT+SGPRSDATA` (`0x8819B884`), dial string `*99#` (`0x881E4768`), banner `"GPRS PPP"` (`0x8819D685`), `MPPP_SetPPPInterface` (`0x88A63733`).
- **Built-in DAPS TCP/UDP Socket Suite (`atc_daps_api.c` / `atc_gprs_modem.c`)**:
  - `AT+SDATACONF` (`0x88A61D40`, resp `"+SDATACONF:%ld,%d,%d,0x%lx,%d\r\n"` @ `0x88386080`)
  - `AT+SDATASTART` (`0x885F47BC`, resp `"+SDATASTART:%ld,%d\r\n"` @ `0x88386534`)
  - `AT+SDATASEND` (`0x881E9B00`)
  - `AT+SDATAREAD` (`0x883E599C`)
  - `AT+SDATARXMD` (`0x885F47D4`, resp `"+SDATARXMD:%ld, %d,%d\r\n"` @ `0x88386828`)

---

## 3. State Machine & Safety Interactions (`##696**`, `##69##`, `##80085143**`)

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> AFS_Locked: "Dial ##80085143** (AFS0 ON)"
    AFS_Locked --> AFS_Locked: "Dial ##696** -> Refused ('AFS Mode: Data Locked')"
    AFS_Locked --> Idle: "Dial ##80085143** (AFS0 OFF)"
    Idle --> Sharing_ON: "Dial ##696** (auto-enables Mobile Data if ##69## OFF)"
    Sharing_ON --> Idle: "Dial ##696** ('Internet Sharing: OFF')"
    Sharing_ON --> AFS_Locked: "Dial ##80085143** -> ForceStopInternetSharing_696()"
```

Rules enforced by `ToggleInternetSharing_696()` / `ForceStopInternetSharing_696()`:
1. If `g_afs_safe_mode == 1`: `##696**` displays `"AFS Mode: Data Locked"` and keeps Mobile Data + Sharing OFF.
2. If `g_afs_safe_mode == 0`: `##696**` toggles sharing ON (re-enables Mobile Data if `##69##` disabled it, stops `UDISK`/`UPCC`, invokes `MMIUSBSHARE_ConnectPDP()` with Bugs 1+2 fixed, calls `USB_StartService(2)` -> Composite RNDIS + UCOM, and shows `"Internet Sharing: ON"`).
3. Dialing `##696**` again calls `ForceStopInternetSharing_696()`: stops USB service `2`, calls `MMIUSBSHARE_Disable()`, clears `*(u8*)0x8171BBFE = 0` and `g_tether_696_active = 0`, shows `"Internet Sharing: OFF"`.
4. Enabling `AFS0` (`##80085143**`) while sharing is active immediately invokes `ForceStopInternetSharing_696()`.

---

## 4. Step-by-Step Usage Guide

### A. Windows 10 / 11 (Recommended: Native USB RNDIS)
1. Dial **`##696**`** on the JioBharat V4 (`"Internet Sharing: ON"`).
2. Connect the phone to the PC via a USB data cable.
3. Windows auto-detects **Remote NDIS based Internet Sharing Device** (`VID_1782&PID_000B` or `PID_000C`) and receives an IP via DHCP (`192.168.40.2+`, gateway `192.168.40.1`) or IPv6 SLAAC.
   - *If Windows shows "Unknown Device"*: Device Manager -> Update Driver -> Browse my computer -> Let me pick -> Network Adapters -> Microsoft -> **Remote NDIS Compatible Device**.
4. Verify with the companion script:
   ```powershell
   python "tethering\jiobharat_tether_host.py" --check
   ```
5. **Turn PC into a Wi-Fi Hotspot**: Windows Settings -> Network & internet -> Mobile hotspot -> Share my internet connection from **Ethernet (Remote NDIS)** -> Share over **Wi-Fi**.

### B. Linux / OpenWrt (Plug-and-Play `rndis_host`)
1. Dial **`##696**`** and plug in USB.
2. Linux loads `rndis_host` automatically and creates `usb0` / `enx...`:
   ```bash
   ip link show | grep -E "usb|enx|rndis"
   sudo dhclient usb0   # or NetworkManager auto-DHCP -> 192.168.40.x
   ```
3. Verify with: `python3 tethering/jiobharat_tether_host.py --check`.

### C. Android Phone via USB-OTG
1. Dial **`##696**`**.
2. Connect JioBharat V4 to Android using a USB-OTG adapter + data cable.
3. Android's kernel includes `rndis_host` and configures Ethernet tethering (`192.168.40.x`) automatically (turn off Wi-Fi/mobile data or enable Ethernet connection in Settings if prompted).

### D. Fallback 1 — `ATD*99#` PPP Dial-Up Modem (over `UCOM` AT port)
```powershell
python "tethering\jiobharat_tether_host.py" --connect --mode ppp --apn jionet
```
- Linux invokes `pppd` with `AT+CGDCONT=1,"IPV4V6","jionet"` + `ATD*99#`.
- Windows uses `rasdial` / prints exact Modem Dial-Up parameters (`*99#`, APN `jionet`).

### E. Fallback 2 — Zero-Driver `UCOM` AT Socket-Bridge Proxy (`AT+SDATA*`)
If your network/OS blocks RNDIS or PPP, run the built-in local **HTTP/HTTPS `CONNECT` + SOCKS5 proxy** (zero external Python dependencies required — uses stdlib + Win32 `ctypes` / POSIX `termios` serial fallback!):
```powershell
python "tethering\jiobharat_tether_host.py" --connect --mode proxy --http-port 8080 --socks-port 1080
```
Then point any browser or OS proxy settings to `http://127.0.0.1:8080` or `socks5://127.0.0.1:1080`. Stop cleanly with `Ctrl+C` or `--disconnect`.
