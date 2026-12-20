import os
import re
import json
import struct

BASE_VA = 0x88000000
BIN_PATH = r"<BACKUP_DIR>\partitions\13_user_img_ap_threadx.bin"
OUT_JSON = r"<REPO_ROOT>\user_img_analysis\dialer_codes_and_modules.json"

with open(BIN_PATH, "rb") as f:
    data = f.read(0xA8D600)

def read_cstr(off, max_len=120):
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("ascii", errors="replace")

# 1. Extract 16-entry Engineering Dispatch Table at VA 0x88A16810 (file+0xA16810)
ENG_DESCRIPTIONS = {
    "*#85#": {
        "name": "Factory UI Test Result Summary",
        "purpose": "Displays saved factory UI/hardware test pass/fail results (MMIAPIENG_GetUITestResult, WIN_ID 0x00110100).",
        "win_tab_va": "0x88A17B78",
        "safe_to_test": True,
        "destructive": False
    },
    "*#2886#": {
        "name": "Jio Factory AutoTest Menu (2886 = AUTO)",
        "purpose": "Opens interactive hardware diagnostic menu (ENGUITestJioMenuWinHandleMsg, WIN_ID 0x001100F8): LCD, keypad, speaker, receiver, mic, camera, torch, SD, SIM, FM, BT, RTC, vibration.",
        "win_tab_va": "0x88A17A58",
        "safe_to_test": True,
        "destructive": False
    },
    "####1111#": {
        "name": "Full Phone Sequential UI Self-Test",
        "purpose": "Runs step-by-step factory line UI & hardware self-test sequence ('SoftKey to next. Please press left key when passed...').",
        "win_tab_va": "0x88A17A90",
        "safe_to_test": True,
        "destructive": False
    },
    "##666##": {
        "name": "RTLS / PhaseCheck & Station Result Viewer",
        "purpose": "Displays factory calibration/station pass-fail flags and phone RTLS test status (ENGRTLSTestWinHandleMsg, WIN_ID 0x00110004).",
        "win_tab_va": "0x88A16E44",
        "safe_to_test": True,
        "destructive": False
    },
    "#*8378#3#": {
        "name": "Calibration / Test Station Result",
        "purpose": "Shows RF/production station test flags from PhaseCheck partition (WIN_ID 0x00110043).",
        "win_tab_va": "0x885A738C",
        "safe_to_test": True,
        "destructive": False
    },
    "#*8378#4#": {
        "name": "Hardware / ADC / Battery / Chip Info",
        "purpose": "Shows live Charging Voltage, Charging Current, Battery Temperature, Chip Type (UMS9117), IMEI, and Last Power-Off Reason/Time (WIN_ID 0x00110029).",
        "win_tab_va": "0x885A726C",
        "safe_to_test": True,
        "destructive": False
    },
    "####2222#": {
        "name": "Production Serial & 90PS PhaseCheck Info",
        "purpose": "Reads '90PS' miscdata PhaseCheck block (GetProductionInfoStr) showing board SN and factory station results (WIN_ID 0x00110043).",
        "win_tab_va": "0x885A73C0",
        "safe_to_test": True,
        "destructive": False
    },
    "####1040#": {
        "name": "Live Serving & Neighbor Cell Monitor (NetInfo)",
        "purpose": "Displays live radio serving cell SCELL(arfcn, rxlev) and neighbor cells NCELL(arfcn, rxlev) (WIN_ID 0x00110025).",
        "win_tab_va": "0x885A7200",
        "safe_to_test": True,
        "destructive": False
    },
    "*#*#0574#*#*": {
        "name": "Full UNISOC/Spreadtrum Engineering Mode Main Menu",
        "purpose": "Replaces standard *#8378#1# (removed from table). Opens MMIENG_MAIN_MENU_WIN_TAB (WIN_ID 0x00110001, mmieng_main.c) with 32 engineering submenus: USB Log, Card Log (SD), ARM/DSP Log, USB Mode/Port config, LTE/GSM Band Select, VoLTE/IMS settings, Assert Mode (Debug/Release), NetInfo, RF/Audio/BT/FM engineering tests, Browser UA switcher, CPU/DDR frequency. Exempted from active-call block at 0x88434A3C.",
        "win_tab_va": "0x88A16AA4",
        "safe_to_test": True,
        "destructive": False
    },
    "#*8378#2#": {
        "name": "Detailed Firmware / SVN / Project Version",
        "purpose": "Opens EngShowALLSVNVersionHandle (WIN_ID 0x00110024): displays full firmware build JIO_JBV191M2_000_02_25_180826, HW version, Base/Platform version, and build timestamp.",
        "win_tab_va": "0x881B67CC",
        "safe_to_test": True,
        "destructive": False
    },
    "####0000#": {
        "name": "Detailed Firmware / Project Version (Alias)",
        "purpose": "Alias to #*8378#2# (EngShowALLSVNVersionHandle, WIN_ID 0x00110024).",
        "win_tab_va": "0x881B67CC",
        "safe_to_test": True,
        "destructive": False
    },
    "#*8378#5#": {
        "name": "Engineering Auto / Monkey UI Test Window",
        "purpose": "Opens WIN_TAB 0x885A99D4 (WIN_ID 0x001100A0) when test gate !0x88447E06() permits.",
        "win_tab_va": "0x885A99D4",
        "safe_to_test": True,
        "destructive": False
    },
    "#*786646468#": {
        "name": "Secure Boot & Hardware Memory Info",
        "purpose": "Displays 'secure boot: enable' / 'secure boot: disenable' fuse status and flash/RAM configuration (WIN_ID 0x001100E1).",
        "win_tab_va": "0x885AA03C",
        "safe_to_test": True,
        "destructive": False
    },
    "#*8378#8#": {
        "name": "Engineering Call Barring Toggle",
        "purpose": "Opens Engineering Call Barring configuration window (MMIAPIENG_SetCallBarring, WIN_ID 0x001100F3).",
        "win_tab_va": "0x88A16ADC",
        "safe_to_test": True,
        "destructive": False
    },
    "#*786837#": {
        "name": "Extended SVN / Software & Hardware Version (786837 = SVNVER)",
        "purpose": "Displays extended AP/CP/DSP software & hardware version screen (WIN_ID 0x00110024).",
        "win_tab_va": "0x881B6808",
        "safe_to_test": True,
        "destructive": False
    },
    "*#6789#": {
        "name": "NAND Flash FTL Bad Block Map / CLIR Info",
        "purpose": "Reads NAND FTL bad block count & block indices ('FTL: Bad block num: %d', WIN_ID 0x001100F5).",
        "win_tab_va": "0x88A16B4C",
        "safe_to_test": True,
        "destructive": False
    }
}

eng_table = []
for idx in range(16):
    entry_off = 0xA16810 + idx * 16
    str_va, cmd_id, flags, fn_va = struct.unpack_from("<4I", data, entry_off)
    code_str = read_cstr(str_va - BASE_VA, 40)
    meta = ENG_DESCRIPTIONS.get(code_str, {})
    eng_table.append({
        "index": idx,
        "code": code_str,
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "table_entry_va": f"0x{BASE_VA + entry_off:08X}",
        "table_entry_file_offset": f"0x{entry_off:06X}",
        "string_va": f"0x{str_va:08X}",
        "enum_id": f"0x{cmd_id:02X}",
        "flags": f"0x{flags:02X}",
        "handler_va": f"0x{fn_va:08X}",
        "win_tab_va": meta.get("win_tab_va"),
        "name": meta.get("name", ""),
        "purpose": meta.get("purpose", ""),
        "safe_to_test": meta.get("safe_to_test", True),
        "destructive": meta.get("destructive", False)
    })

# 2. Extract 34-entry Language Shortcut Table at VA 0x88A16910 (file+0xA16910)
LANG_NAMES = {
    0: "Auto / SIM Default (*#0000#)",
    1: "English (*#0044#)",
    2: "Simplified Chinese (*#0086#)",
    3: "Traditional Chinese (*#0886#)",
    4: "Arabic (*#0966#)",
    5: "French (*#0033#)",
    6: "Hindi (*#0091#)",
    7: "Hungarian (*#0036#)",
    8: "Indonesian (*#0062#)",
    9: "Malay (*#0060#)",
    10: "Portuguese (*#0351#)",
    11: "Russian (*#0007#)",
    12: "Spanish (*#0034#)",
    13: "Tagalog (*#0063#)",
    14: "Thai (*#0066#)",
    15: "Vietnamese (*#0084#)",
    16: "Urdu (*#0092#)",
    17: "Persian / Farsi (*#0098#)",
    18: "Turkish (*#0090#)",
    19: "German (*#0049#)",
    20: "Greek (*#0030#)",
    21: "Hebrew (*#0972#)",
    22: "Bengali (*#0880#)",
    23: "Czech (*#0420#)",
    24: "Slovenian (*#0386#)",
    25: "Romanian (*#0040#)",
    28: "Swahili (*#0255#)",
    29: "Polish (*#0048#)",
    32: "Myanmar / Burmese (*#0095#)",
    33: "Amharic (*#0251#)",
    34: "Khmer (*#0855#)",
    35: "Lao (*#0856#)",
    38: "Hausa (*#0234#)",
    52: "Pashto / Dari (*#0093#)"
}
lang_table = []
for idx in range(34):
    entry_off = 0xA16910 + idx * 8
    str_va, lang_id = struct.unpack_from("<2I", data, entry_off)
    code_str = read_cstr(str_va - BASE_VA, 24)
    lang_table.append({
        "index": idx,
        "code": code_str,
        "lang_id": lang_id,
        "language": LANG_NAMES.get(lang_id, f"Lang ID {lang_id}"),
        "table_entry_va": f"0x{BASE_VA + entry_off:08X}",
        "parser_va": "0x88434848",
        "active_on_stock": True,
        "note": "Active in idle dialer (switches language if that pack is enabled in MMISET; English *#0044#, Hindi *#0091#, Bengali *#0880#, and Indian regional languages are compiled in)."
    })

# 3. Inline Active Codes in MMIAPIDIAL_ParseIdle (0x8828EAC6)
inline_codes = [
    {
        "code": "*#06#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828EA96",
        "string_va": "0x8828ECD8",
        "handler_va": "0x8827CC36",
        "name": "IMEI Display",
        "purpose": "Displays device IMEI window.",
        "safe_to_test": True,
        "destructive": False
    },
    {
        "code": "*#07#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828EA66",
        "string_va": "0x8828ECD0",
        "handler_va": "0x8827CC3E",
        "name": "SAR / Regulatory Information",
        "purpose": "Displays Specific Absorption Rate (SAR) regulatory compliance values.",
        "safe_to_test": True,
        "destructive": False
    },
    {
        "code": "####8888#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x880E990E",
        "string_va": "0x880E9C38",
        "handler_va": "0x884FCFF8",
        "win_tab_va": "0x885AD654",
        "name": "SIM Lock / Network Lock Status Viewer (mmiset_security.c)",
        "purpose": "Opens SIM Lock inspection & unlock window (GetSIMLockInfoStr: <Network Locked>, <Network Subset Locked>, <SP Locked>, Corporate, <User Locked>, PLMN/IMSI lock list).",
        "safe_to_test": True,
        "destructive": False
    },
    {
        "code": "####7777#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x880E8036",
        "string_va": "0x880E8408",
        "handler_va": "0x8828FBC2",
        "name": "Master Factory Reset / Clean User Data (DESTRUCTIVE!)",
        "purpose": "Invokes MMISET_CleanUserData (0x8828FBC2), wiping user settings, call logs, SMS, contacts, and D:\\@rjio_pal data!",
        "safe_to_test": False,
        "destructive": True
    },
    {
        "code": "*#8378*733425*1#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828EE88",
        "string_va": "0x8828EEDC",
        "handler_va": "0x882E9A92",
        "name": "Enable Auto-Redial Mode (733425 = REDIAL)",
        "purpose": "Enables automatic call redial flag via 0x882E9A92(1).",
        "safe_to_test": True,
        "destructive": False
    },
    {
        "code": "*#8378*733425*0#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828EE88",
        "string_va": "0x8828EEF0",
        "handler_va": "0x882E9A92",
        "name": "Disable Auto-Redial Mode (733425 = REDIAL)",
        "purpose": "Disables automatic call redial flag via 0x882E9A92(0).",
        "safe_to_test": True,
        "destructive": False
    },
    {
        "code": "#*8378*377*1# / #*8378*377*0#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828E98A",
        "string_va": "0x8828EC3C / 0x8828EC2C",
        "handler_va": "0x8894BD9C (EFS_NvitemWrite)",
        "name": "Toggle NV Item 0x000B0008 (ERR / Debug Flag, 377 = ERR)",
        "purpose": "Writes 1 or 0 to NV item 0x000B0008 and pops Done alert.",
        "safe_to_test": False,
        "destructive": False
    },
    {
        "code": "#*8378*6464468*1# / #*8378*6464468*0#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828E9BC",
        "string_va": "0x8828EC64 / 0x8828EC4C",
        "handler_va": "0x88958E66",
        "name": "Toggle Mini-Int / Watchdog Timer (6464468 = MINIINT)",
        "purpose": "Calls 0x88958E66(1, 50) or (0, 0) and shows Done alert.",
        "safe_to_test": False,
        "destructive": False
    },
    {
        "code": "#*8378*2255462255*1# / #*8378*2255462255*0#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828E9EE",
        "string_va": "0x8828EC80 / 0x8828EC9C",
        "handler_va": "0x8894BD9C (EFS_NvitemWrite)",
        "name": "Toggle Auto Incoming Call / Call-In-Call Test NV 0x000B0006 (2255462255 = CALLINCALL)",
        "purpose": "Writes 1 or 0 to NV item 0x000B0006 and shows Done alert.",
        "safe_to_test": False,
        "destructive": False
    },
    {
        "code": "#*8378*674462255*1# / #*8378*674462255*0#",
        "active_on_stock": True,
        "trigger_mode": "immediate_on_last_char_in_idle_dialer",
        "parser_va": "0x8828EA20",
        "string_va": "0x8828ECB8 / 0x8828EC9C",
        "handler_va": "0x8894BD9C (EFS_NvitemWrite)",
        "name": "Toggle Originating/In-Call Test NV 0x000B0007 (674462255 = ORGINCALL)",
        "purpose": "Writes 1 or 0 to NV item 0x000B0007 and shows Done alert.",
        "safe_to_test": False,
        "destructive": False
    }
]

removed_or_absent_codes = [
    {
        "code": "#*8378#1# / *#8378#1#",
        "status": "REMOVED_REPLACED_BY_*#*#0574#*#*",
        "details": "Standard Spreadtrum Engineering Mode enum 0x05 was removed from s_eng_menutable (0x88A16810) and replaced by *#*#0574#*#* (enum 0x08), which opens the exact same MMIENG_MAIN_MENU_WIN_TAB (0x88A16AA4)!"
    },
    {
        "code": "#*8378#0# / *#8378#0#",
        "status": "REMOVED_REPLACED_BY_*#2886#_AND_####1111#",
        "details": "Standard Spreadtrum Factory Test code (enum 0x00) is omitted from s_eng_menutable; replaced by *#2886# (Jio AutoTest menu, enum 0x01) and ####1111# (Full Phone UI Test, enum 0x02)."
    }
]

# 4. Harvest ATC command table ONLY from the 3 ATC string pools in USER_IMG (to avoid random code noise!)
# Let's check offsets of all ATC command string clusters first:
atc_raw = set()
for region_start, region_end in [(0x1E9C00, 0x1EA600), (0x3E5700, 0x3E6400), (0x5F4700, 0x5F5400), (0xA32000, 0xA36000)]:
    chunk = data[region_start:region_end]
    for m in re.finditer(b"(?<=\\x00)(?:\\+[A-Z0-9][A-Z0-9_]{1,22}|xor_[A-Z0-9_]{2,22}|STAR_[A-Z0-9_]{2,22}|and_[A-Z0-9_]{1,10}|mod_[A-Z0-9_]{2,20})\\x00", chunk):
        tok = m.group(0)[:-1].decode("ascii")
        if tok.startswith("+"):
            atc_raw.add("AT" + tok)
        elif tok.startswith("xor_"):
            atc_raw.add("AT^" + tok[4:])
        elif tok.startswith("STAR_"):
            atc_raw.add("AT*" + tok[5:])
        elif tok.startswith("and_"):
            atc_raw.add("AT&" + tok[4:])
        elif tok.startswith("mod_"):
            atc_raw.add("AT%" + tok[4:])
# Also scan entire file strictly for +SP..., xor_..., STAR_..., +C[A-Z]{2,12}, +S[A-Z]{2,12}, +ARM...
for m in re.finditer(b"(?<=\\x00)(?:\\+(?:SP|CG|CM|CP|CS|CC|CF|CL|CN|CR|CT|CU|CE|CI|CA|SLOG|SNVM|SIND|SUSS|STIN|SSEA|SSAM|SCDM|STMF|ARMLOG|NV|LTE|IMS|VOW|ENG|CHIP|TEST|DAPS|SECURE|SYSSLEEP|XCAP|IMEI|IMPI|2G|3G|Q2G)[A-Z0-9_]{0,18}|xor_[A-Z0-9_]{2,22}|STAR_[A-Z0-9_]{2,22}|mod_[A-Z0-9_]{2,20})\\x00", data):
    tok = m.group(0)[:-1].decode("ascii")
    if tok.startswith("+"):
        atc_raw.add("AT" + tok)
    elif tok.startswith("xor_"):
        atc_raw.add("AT^" + tok[4:])
    elif tok.startswith("STAR_"):
        atc_raw.add("AT*" + tok[5:])
    elif tok.startswith("mod_"):
        atc_raw.add("AT%" + tok[4:])
atc_raw.add("AT+XAPL")
atc_sorted = sorted(atc_raw)

# 5. Extract all compiled C/C++ source filenames directly from USER_IMG!
raw_cfiles = set()
for m in re.finditer(b"[A-Za-z0-9_./\\\\-]{4,90}\\.(?:c|cxx|cpp)\\x00", data):
    s = m.group(0)[:-1].decode("ascii", errors="ignore")
    s = s.replace("\\", "/")
    # strip accidental Thumb-instruction ASCII prefixes like 'pGpG' ('bx lr' = 0x4770 = 'pG') or '90PS'
    s = re.sub(r"^(?:pG)+|^90PS|^@", "", s)
    base = s.split("/")[-1]
    # valid C source filenames have lowercase/uppercase identifier characters and at least one underscore or known name
    if len(base) >= 5 and re.match(r"^[A-Za-z][A-Za-z0-9_.-]+\.(?:c|cxx|cpp)$", base):
        # filter false-positive domains like '.jio.com' (not ending in .c anyway) or 2-char random code bytes
        if re.search(r"[aeiouAEIOU_]", base[:-2]) and not re.match(r"^[A-Z0-9]{2,4}\.c$", base):
            raw_cfiles.add(s)

clean_c_files = sorted(raw_cfiles)

categorized_modules = {
    "browser_operamini_4_4": [],
    "browser_dorado_and_omadl": [],
    "jio_apps_and_games": [],
    "jioads": [],
    "jio_telemetry_lwm2m_mqtt": [],
    "engineering_and_autotest": [],
    "bluetooth": [],
    "camera_fm_multimedia": [],
    "usb_fmm_storage": [],
    "ims_volte_networking_tls": [],
    "telephony_sms_stk_contacts": [],
    "caf_mmk_gui_core_settings": []
}

for cf in clean_c_files:
    cl = cf.lower()
    if any(k in cl for k in ["opera", "opdev", "od_"]):
        categorized_modules["browser_operamini_4_4"].append(cf)
    elif any(k in cl for k in ["mmibrowser", "brw_", "libcss", "omadl", "wsp_", "wtp_", "wtls", "wap"]):
        categorized_modules["browser_dorado_and_omadl"].append(cf)
    elif "jioads" in cl:
        categorized_modules["jioads"].append(cf)
    elif any(k in cl for k in ["lwm2m", "jtos_telemetry", "mqtt", "paho"]):
        categorized_modules["jio_telemetry_lwm2m_mqtt"].append(cf)
    elif any(k in cl for k in ["jio_", "jiocinema", "jiotv", "jiosaavn", "jiopay", "jiophotos", "jiochat", "rjio", "jtos_"]):
        categorized_modules["jio_apps_and_games"].append(cf)
    elif any(k in cl for k in ["mmieng", "autotest", "eng_"]):
        categorized_modules["engineering_and_autotest"].append(cf)
    elif any(k in cl for k in ["mmibt", "rdabt", "obex", "a2dp", "avrcp", "hfp", "pbap", "bt_"]):
        categorized_modules["bluetooth"].append(cf)
    elif any(k in cl for k in ["mmiudisk", "mmifmm", "mmisd", "usb", "ffs", "efs"]):
        categorized_modules["usb_fmm_storage"].append(cf)
    elif any(k in cl for k in ["mmidc", "mmifm_", "mmifm.", "mmiap_", "mmivp", "hls_", "rtsp", "h264", "mp3", "aac", "amr", "wav", "record", "isp", "dcam", "audio", "player", "img_dec", "jpeg"]):
        categorized_modules["camera_fm_multimedia"].append(cf)
    elif any(k in cl for k in ["ims", "rtp", "sip", "mbedtls", "ssl_", "tls", "http", "socket", "netmgr", "tcp", "dhcp", "dns", "clat", "xml", "json", "cjson"]):
        categorized_modules["ims_volte_networking_tls"].append(cf)
    elif any(k in cl for k in ["mmisms", "mmipb", "mmicc", "mmicl", "mmistk", "mmiota", "mmiphone", "mmiparse", "atc"]):
        categorized_modules["telephony_sms_stk_contacts"].append(cf)
    else:
        categorized_modules["caf_mmk_gui_core_settings"].append(cf)

output = {
    "target": {
        "device": "JioBharat V4 (JBV191M2)",
        "soc": "UNISOC UMS9117 (ARM Cortex-A7 / Thumb-2, SiP LPDDR2)",
        "rtos": "ThreadX / UNISOC Mocor 20A",
        "firmware_version": "JIO_JBV191M2_000_02_25_180826",
        "partition_file": "13_user_img_ap_threadx.bin",
        "partition_size_bytes": 16777216
    },
    "memory_map": {
        "architecture": "ARMv7-A Thumb-2 flat XIP-in-RAM (zero code compression; ~77 embedded RFC1952 GZIP resource blobs inside .rodata)",
        "virtual_base_address": "0x88000000",
        "va_formula": "VA = 0x88000000 + file_offset",
        "dhtb_header": {
            "file_offset": "0x000000..0x0001FF",
            "va_range": "0x88000000..0x880001FF",
            "magic": "DHTB",
            "version": 1,
            "payload_size_bytes": 11062944,
            "payload_size_hex": "0x00A8CEA0"
        },
        "payload_code_and_rodata": {
            "file_offset": "0x000200..0xA8D09F",
            "va_range": "0x88000200..0x88A8D09F",
            "armlink_2mb_groups": [
                {"file_range": "0x000200..0x1FFFFF", "va_range": "0x88000200..0x881FFFFF", "type": "Thumb-2 code + .constdata literal pools"},
                {"file_range": "0x200000..0x3FFFFF", "va_range": "0x88200000..0x883FFFFF", "type": "Thumb-2 code + .constdata + Opera Mini GZIP .pak assets"},
                {"file_range": "0x400000..0x5FFFFF", "va_range": "0x88400000..0x885FFFFF", "type": "Thumb-2 code + .constdata + ATC command tables"},
                {"file_range": "0x600000..0x87FFFF", "va_range": "0x88600000..0x8887FFFF", "type": "MMI UI assets, fonts, glyphs, WAVs, UTF-16LE strings, GZIP blobs"},
                {"file_range": "0x880000..0xA7FFFF", "va_range": "0x88880000..0x88A7FFFF", "type": "Thumb-2 code + .constdata + dialer tables (0x88A16810) + JioAds HTTP client"},
                {"file_range": "0xA80000..0xA8D09F", "va_range": "0x88A80000..0x88A8D09F", "type": "Trailing read-only UI/resource data"}
            ]
        },
        "secure_boot_footer": {
            "descriptor_file_offset": "0xA8D0A0..0xA8D0FF",
            "key_cert_file_offset": "0xA8D100..0xA8D333",
            "content_cert_file_offset": "0xA8D370..0xA8D5A3",
            "signature_scheme": "UNISOC Secure Boot RSA-2048 Key Cert + Content Cert"
        },
        "kernel_user_split": {
            "kernel_partition": "12_kernel_img_cp_modem.bin",
            "kernel_base_va": "0x80000000 (code entry 0x80000200 -> 0x80A06240, holds ARM exception vectors, ThreadX kernel, LTE CP modem, and armlink RW .data initializers for shared 0x8170xxxx region)",
            "boot1_2ndbl_base_va": "0x80100000 (entry 0x80100220)",
            "shared_rw_data_va": "0x81700000+ (initialized from KERNEL_IMG at boot, e.g., s_browser_proc_tab at 0x8170E8EC)",
            "user_rw_bss_heap_va": "0x88A8D0B0..0x8FFFE8BD"
        }
    },
    "dialer_codes": {
        "master_parser_function": "MMIAPIDIAL_ParseIdle @ VA 0x8828EAC6 (file+0x28EAC6, mmiparse_dial.c)",
        "engineering_table_va": "0x88A16810 (16 active entries, parsed at 0x88434974, executed at 0x884349F0)",
        "language_table_va": "0x88A16910 (34 entries, parsed at 0x88434848)",
        "engineering_and_factory_codes": eng_table,
        "inline_special_codes": inline_codes,
        "language_switch_codes": lang_table,
        "removed_stock_codes": removed_or_absent_codes
    },
    "browsers_and_dynamic_apps": {
        "opera_mini_4_4": {
            "compiled_in": True,
            "registered_live_in_vtable": True,
            "version_string": "Native Opera Mini/4.4.34892/hifi/oem_unisoc",
            "entry_function_va": "0x88054E8D (OperaMini_Entry, file+0x054E8C)",
            "vtable_va": "0x881C1420 (stored at s_browser_proc_tab[1] = 0x8170E8F0 via KERNEL_IMG RW init @ 0xB4B302)",
            "heap_pool_size_bytes": 1572864,
            "proxy_servers": [
                "http://server4.operamini.com:80",
                "socket://server4.operamini.com:1080",
                "http://mini4cn.opera-mini.net:80"
            ],
            "why_hidden_on_main_menu": "Menu launcher case 0x8813FEF6 in mmi_mainmenu_data.c is still compiled in, but Jio omitted the Browser menu_id from the main menu icon matrix.",
            "launchable_on_unmodified_stock_firmware": True,
            "stock_launch_methods": [
                "SMS URL method (zero hardware): Receive or save an SMS containing 'http://google.com' (or any http:// URL), open the SMS (mmisms_showsmswin.c @ 0x88507826 / 0x885078EE), and select Open/Connect URL -> opens Browser Selection Window (0x883191A4) -> choose Opera Mini!",
                "microSD .html file method: Place any .htm/.html file on a microSD card and open it in the stock Files app (mmifmm @ 0x884459BE -> file:/// URL -> MMIAPIBROWSER_Entry @ 0x88116F38) -> choose Opera Mini -> use Opera Mini's built-in URL bar to browse any site!",
                "In-app Terms/Privacy or JioAds CTA: Opening Terms & Conditions / Privacy Policy links in JioCompanion/KidsMode (0x889236D8), JioTV (0x88999BAA), JioCinema (0x88992996), JioSaavn (0x889B7774), or pressing OK on a web-CTA JioAd banner (0x88330690) calls MMIAPIBROWSER_Entry (0x88116F38)."
            ]
        },
        "spreadtrum_dorado_browser": {
            "compiled_in": True,
            "registered_live_in_vtable": True,
            "entry_function_va": "0x8858C337",
            "vtable_va": "0x883B5890 (stored at s_browser_proc_tab[0] = 0x8170E8EC via KERNEL_IMG RW init @ 0xB4B2FE)",
            "engine": "Spreadtrum Dorado XHTML/WAP2.0/CSS renderer (brw_core_api.c, libcss, omadl_serialize.c)"
        },
        "j2me_java_jar_support": {
            "compiled_in": False,
            "verdict": "NO J2ME / Java VM is compiled in (zero Myriad/Jbed/AJSC/KVM/MIDP code). The strings 'http://www.openmobilealliance.org/xmlns/dd' and 'text/vnd.sun.j2me.app-descriptor' belong solely to Dorado's OMA Download Descriptor XML parser (omadl_serialize.c) and HTTP Accept headers."
        },
        "caf_dynamic_modules_dll_mod": {
            "compiled_in": False,
            "verdict": "STATIC APPLETS ONLY. Although CAF framework files (cafmodule_gen.c, mmk_modinfo.c, mmi_modu_main.c) are present to host static compiled-in applets (like OperaMini), dynamic .mod/.dll loader functions (MMK_LoadDynamicMod) are stripped out—mmk_modinfo.c (0x8801E160) only traverses static_module tables. MRE/MRP and NES emulators are also absent."
        }
    },
    "jio_ecosystem_apps": [
        {"app": "JioTV", "architecture": "Native C UI + HLS/m3u8 streaming client (jio_tv_main.c, jio_tv_task.c, hls_strm_api.c) with ZLA SIM/LTE auth"},
        {"app": "JioCinema", "architecture": "Native C UI + HLS/m3u8 streaming client + mbedTLS 2.6.0 (jio_cinemas_main.c, jiocinema_mbedtls.c)"},
        {"app": "JioSaavn / JioMusic", "architecture": "Native C streaming audio player (jio_saavn_player.c, mmiap_jio_music.c)"},
        {"app": "JioPay / SoundPay", "architecture": "Native C UPI & Business SoundPay voice-alert client (jio_pay_payment_alerts.c, jio_pay_business_home.c, jio_pay_history.c)"},
        {"app": "JioChat", "architecture": "Full 16-file native C RCS/MQTT/Socket messaging client with AMR voice notes (jio_chat_*.c)"},
        {"app": "JioPhotos / JioCloud", "architecture": "Native C cloud photo viewer & backup client (jio_photos_task.c, jio_photos_splash.c)"},
        {"app": "JioKidsMode & FindMyDevice", "architecture": "Native C parental lock & MQTT remote device locator/controller (jio_kidsmode_application.c, jio_kidsmode_findmydevice.c)"},
        {"app": "Built-in Games (3 Native C Games)", "architecture": "100% offline native C games: BrickBreaker (jio_games_brickbreaker_play.c), Snake (jio_games_snake_highscore.c), and Tetris (jio_games_tetris_main.c)"},
        {"app": "JTOS LwM2M & Telemetry", "architecture": "Background device management & telemetry daemon over LwM2M + Eclipse Paho MQTT (jlwm2m.c, jtos_telemetry_*.c)"}
    ],
    "jioads_analysis": {
        "source_files": ["JioAdsPlay.c", "JioAdsJplHttpClient.cxx", "JioAdsCore", "JioAdsMngr", "JioAdsConfigParams"],
        "triggers": [
            "End of phone call (CallApp -> JioAdsMngr::sendEndCallEvent -> MMIAPI_PlayJioAds after CallEndThr calls)",
            "Screen / Keypad Unlock (UnlockApp -> JioAdsMngr::sendUnlockScreenEvent -> MMIAPI_PlayJioAds after ScreenUnlockThr unlocks)"
        ],
        "automatic_suppressions_in_stock_code": [
            "SIM card absent ('JIOADSLOG: Sim Not Present')",
            "Flight / Airplane mode ON",
            "JioSaavn, FM Radio, or Music Player actively playing ('JIOADSLOG: JioSaavn is Playing, Fm is playing OR Music Player is playing' @ 0x883DC240)",
            "Cached image expired or download date != current render date"
        ],
        "endpoints": [
            "http://mercury.akamaized.net/jioads/jpl/cfg/jpl.json (VA 0x889C6F3C)",
            "http://api.jio.com/v2/users/me?app-name=RJIL_JioAds_KaiOS (VA 0x889C6EFC)"
        ],
        "filesystem_cache_paths": [
            "D:/jioads (VA 0x8817B19C / 0x889C54C4)",
            "D:/jioads/endcall.jpg (VA 0x8817B86C / UTF-16LE @ 0x88330524)",
            "D:/jioads/screenunlock.jpg (VA 0x8817B8C0 / UTF-16LE @ 0x88330550)"
        ],
        "key_functions_for_analysis": {
            "MMIAPI_PlayJioAds": {"va": "0x88330146", "file_offset": "0x330146", "notes": "Single bottleneck UI entry point creating JioAds Play Window (WIN_TAB 0x883C1E1C)."},
            "HandleJioAdsPlayWindow": {"va": "0x88330216", "file_offset": "0x330216", "notes": "Renders D:\\jioads\\*.jpg and dispatches OK/WEB CTA to dialer or MMIAPIBROWSER_Entry."}
        }
    },
    "at_commands": {
        "total_extracted": len(atc_sorted),
        "parser_location": "Compiled directly into USER_IMG (ATC tables around 0x881EA000, 0x883E5900, 0x885F49F0, 0x88A33000)",
        "commands": atc_sorted
    },
    "module_inventory_by_subsystem": {
        "total_unique_source_files": len(clean_c_files),
        "counts": {k: len(v) for k, v in categorized_modules.items()},
        "files": categorized_modules
    }
}

with open(OUT_JSON, "w", encoding="utf-8") as f:
    json.dump(output, f, indent=2)

print(f"Wrote {OUT_JSON} ({os.path.getsize(OUT_JSON)} bytes)")
print("Clean AT commands count:", len(atc_sorted))
print("Clean source files count:", len(clean_c_files))
print("Module counts:", {k: len(v) for k, v in categorized_modules.items()})
