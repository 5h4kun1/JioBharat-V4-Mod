/*
 * JioBharat V4 (JBV191M2) Custom OS Patch Suite - C / Thumb-2 Implementation
 * Target: UNISOC UMS9117, ARM Cortex-A7 Thumb-2, Mocor 20A (ThreadX)
 * Build:  arm-none-eabi-gcc -mcpu=cortex-a7 -mthumb -Os -ffreestanding -fno-builtin
 *         -nostdlib -fomit-frame-pointer -T patch_suite.ld
 *
 * Implements:
 *   - Feature 1: JioAds & JTOS/FindMyDevice background kill (main menu debloat in patch_user_img.py)
 *   - Feature 3: ##69## Mobile Data ON/OFF (VoLTE/SMS-safe, non-IMS PDP gate, persisted)
 *   - Feature 4: ##696** Internet Sharing ON/OFF (with @tether-architect RNDIS+UCOM fixes)
 *   - Feature 5: ##80085143** Hidden AFS Safe Mode (Camera + Data + Share + AGPS lock, persisted)
 *   - Feature 6: Power Saving Mode toggle & backlight/timeout control (persisted)
 */

#include <stdint.h>

/* ---- Verified RAM State Struct (4 bytes, dead JioAdsPlay global @ 0x81722C04) ---- */
/* Next global is 0x81722C08 (zero overlap; 100% allocated RW BSS in KERNEL_IMG) */
#define MOD_STATE_BASE      ((volatile uint8_t *)0x81722C04u)
#define STATE_FLAGS         (MOD_STATE_BASE[0])
#define STATE_SAVED_BRIGHT  (MOD_STATE_BASE[1])
#define STATE_SAVED_BL_SEC  (MOD_STATE_BASE[2])  /* timeout in seconds (default 15) */
#define STATE_LAST_MSG      (MOD_STATE_BASE[3])  /* reserved / diagnostic status byte */

#define FLAG_AFS0           (1u << 0)  /* ##80085143** AFS Safe Mode ON */
#define FLAG_DATA_OFF       (1u << 1)  /* ##69## Mobile Data OFF */
#define FLAG_PWR_SAVE       (1u << 2)  /* Power Saving Mode ON */
#define FLAG_TETHER_696     (1u << 3)  /* ##696** Internet Sharing ON */
#define FLAG_NV_LOADED      (1u << 4)  /* Persisted flags loaded from NV */

/* ---- Verified Persisted NV Items (Spreadtrum MMINV module 0x0B) ---- */
/* Lab-only unused debug flags from mmiparse_dial.c (0x8828E98A): 1-byte safe NV flags */
#define NV_ID_MOD_STATE     0x000B0008u  /* Wait: repurpose 1-byte NV 0x000B0008 (persists bits 0..2) */
#define NV_ID_DATA_OFF      0x000B0006u  /* Unused CALLINCALL test flag (1 = DATA_OFF) */
#define NV_ID_PWR_SAVE      0x000B0007u  /* Unused ORGINCALL test flag (1 = PWR_SAVE) */

/* ---- Verified Existing Firmware Structs & Globals ---- */
#define S_USBSHARE_RUNNING  (*(volatile uint8_t *)0x8171BBFEu)
#define S_GPRS_TURNED_OFF   (*(volatile uint8_t *)0x8171B11Du) /* 0x8171B11C + 1 */
#define S_BL_INFO_TIME_MS   (*(volatile uint32_t *)(0x8170A71Cu + 28u))
#define S_BL_INFO_ALWAYS_ON (*(volatile uint32_t *)(0x8170A71Cu + 32u))
#define S_BL_CUR_BRIGHT     (*(volatile uint8_t *)0x8170A71Cu)

/* ---- Verified Firmware Constants ---- */
#define MMI_MODULE_USBSHARE 0x2Cu  /* 44 */
#define USB_SERVICE_NONE    0u
#define USB_SERVICE_UDISK   1u
#define USB_SERVICE_UETH    2u     /* RNDIS + Composite UCOM (from @tether-architect #81) */
#define MMIPUB_ALERT_WIN_ID 0x4000000Eu /* 0x400000F3 - 0xE5 */
#define MMIPUB_SOFTKEY_OK   0x400000F4u
#define ALERT_TIMEOUT_MS    2000u

/* ---- Verified Firmware Function Types (Thumb bit-0 set = +1; ARM veneers = even) ---- */
typedef struct {
    uint16_t *wstr_ptr;
    uint16_t  wstr_len;
    uint16_t  pad;
} mmi_string_t;

typedef struct {
    uint32_t is_always_on;
    uint32_t time_ms;
} backlight_cfg_t;

typedef void     (*fn_mmipub_alert_ptr_t)(uint32_t parent_win_id, const uint32_t *time_period_ptr,
                                          const mmi_string_t *str1, const mmi_string_t *str2,
                                          uint32_t image_id, uint32_t *win_id_ptr,
                                          uint32_t *win_priority_ptr, uint32_t handle_func,
                                          uint32_t reserved0, uint32_t reserved1);
typedef uint32_t (*fn_mminv_rw_t)(uint32_t item_id, void *buf);
typedef uint32_t (*fn_set_gprs_switch_t)(uint32_t status); /* 0=ON, 1=OFF */
typedef void     (*fn_deactive_all_pdp_t)(uint32_t mode);
typedef void     (*fn_pdp_deactive_t)(uint32_t module_id);
typedef void     (*fn_usbshare_void_t)(void);
typedef uint32_t (*fn_arm_u32_void_t)(void);
typedef void     (*fn_arm_void_u32_t)(uint32_t arg);
typedef void     (*fn_set_bl_info_t)(const void *cfg);
typedef void     (*fn_set_lcd_bright_t)(uint32_t dev, uint32_t level);
typedef void     (*fn_close_win_t)(uint32_t win_id);
typedef uint32_t (*fn_orig_pdp_active_t)(void *app_info);
typedef uint32_t (*fn_orig_dc_open_t)(void);

#define FW_MMINV_READ          ((fn_mminv_rw_t)0x8894BCB9u)
#define FW_MMINV_WRITE         ((fn_mminv_rw_t)0x8894BD9Du)
#define FW_SET_GPRS_SWITCH     ((fn_set_gprs_switch_t)0x8895C27Fu)
#define FW_DEACTIVE_ALL_PDP    ((fn_deactive_all_pdp_t)0x884B5EA1u)
#define FW_MMIAPIPDP_DEACTIVE  ((fn_pdp_deactive_t)0x884B5DE5u)
#define FW_USBSHARE_CONN_PDP   ((fn_usbshare_void_t)0x8851C015u)
#define FW_USBSHARE_DISABLE    ((fn_usbshare_void_t)0x8851C0ABu)
#define FW_USB_GET_CUR_SRV     ((fn_arm_u32_void_t)0x884D9598u)  /* ARM veneer -> blx */
#define FW_USB_STOP_SRV        ((fn_arm_void_u32_t)0x884D9590u)  /* ARM veneer -> blx */
#define FW_USB_START_SRV       ((fn_arm_void_u32_t)0x884D95E0u)  /* ARM veneer -> blx */
#define FW_SET_BL_INFO         ((fn_set_bl_info_t)0x884DBA45u)
#define FW_SET_LCD_BRIGHT      ((fn_set_lcd_bright_t)0x884DBA89u)
#define FW_SET_NV_CONTRAST     ((fn_arm_void_u32_t)0x884DBA7Fu)
#define FW_WIN_CLOSE           ((fn_close_win_t)0x880FF813u)
#define FW_MMIPUB_ALERT_ID     ((void (*)(uint32_t))0x882DFD9Bu)
#define FW_MMIPUB_ALERT_BY_PTR ((fn_mmipub_alert_ptr_t)0x882DF8F7u)
#define FW_MMIPUB_GET_FOCUS    ((fn_arm_u32_void_t)0x880FF683u)

/* ==========================================================================
 * CAVE_PLAY (0x8833015C..0x883303C4, 616 B)
 * Core state loader/saver, alert helper, and secret code dispatcher
 * ========================================================================== */

/* Short ASCII alert messages & secret codes packed into dead JioAdsPlay/JPL string caves */
static const char s_code_data[] __attribute__((section(".rodata.cave_jpl")))  = "##69##";
static const char s_code_teth[] __attribute__((section(".rodata.cave_jpl")))  = "##696**";
static const char s_code_afs[]  __attribute__((section(".rodata.cave_jpl")))  = "##80085143**";

static const char s_msg_data_on[]   __attribute__((section(".rodata.cave_play"))) = "Mobile Data: ON";
static const char s_msg_data_off[]  __attribute__((section(".rodata.cave_play"))) = "Mobile Data: OFF";
static const char s_msg_afs_on[]    __attribute__((section(".rodata.cave_play"))) = "AFS Safe Mode: ON";
static const char s_msg_afs_off[]   __attribute__((section(".rodata.cave_play"))) = "AFS Safe Mode: OFF";
static const char s_msg_afs_lock[]  __attribute__((section(".rodata.cave_play"))) = "AFS Mode: Data Locked";
static const char s_msg_sh_on[]     __attribute__((section(".rodata.cave_play"))) = "Internet Sharing: ON";
static const char s_msg_sh_off[]    __attribute__((section(".rodata.cave_play"))) = "Internet Sharing: OFF";
static const char s_msg_cam_off[]   __attribute__((section(".rodata.cave_play"))) = "Camera Disabled";
static const char s_msg_ps_on[]     __attribute__((section(".rodata.cave_play"))) = "Power Saving: ON";
static const char s_msg_ps_off[]    __attribute__((section(".rodata.cave_jpl")))  = "Power Saving: OFF";

__attribute__((section(".text.cave_play")))
static int str_eq(const char *a, const char *b)
{
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return (*a == *b);
}

__attribute__((section(".text.cave_play")))
void mod_show_toast(const char *ascii)
{
    uint16_t wbuf[24];
    uint32_t i = 0;
    while (ascii[i] && i < 23u) {
        wbuf[i] = (uint16_t)(uint8_t)ascii[i];
        i++;
    }
    wbuf[i] = 0;

    mmi_string_t msg;
    msg.wstr_ptr = wbuf;
    msg.wstr_len = (uint16_t)i;
    msg.pad = 0;

    uint32_t focus = FW_MMIPUB_GET_FOCUS();
    FW_MMIPUB_ALERT_BY_PTR(focus, (const uint32_t *)0, &msg, (const mmi_string_t *)0,
                           0u, (uint32_t *)0, (uint32_t *)0, 0u, 0u, 0u);
}

__attribute__((section(".text.cave_play")))
void mod_save_nv(void)
{
    uint8_t v;
    v = (uint8_t)(STATE_FLAGS & 0x07u);
    FW_MMINV_WRITE(NV_ID_MOD_STATE, &v);
}

__attribute__((section(".text.cave_play")))
void mod_ensure_loaded(void)
{
    if (STATE_FLAGS & FLAG_NV_LOADED) {
        return;
    }
    uint8_t v = 0;
    if (FW_MMINV_READ(NV_ID_MOD_STATE, &v) != 0) {
        v = 0;
    }
    STATE_FLAGS = (uint8_t)((v & 0x07u) | FLAG_NV_LOADED);
    STATE_SAVED_BRIGHT = 5u;
    STATE_SAVED_BL_SEC = 15u;

    /* Enforce persisted AFS0 or Data OFF on first access after boot */
    if (STATE_FLAGS & (FLAG_AFS0 | FLAG_DATA_OFF)) {
        S_GPRS_TURNED_OFF = 1u;
    }
    /* Enforce persisted Power Saving Mode */
    if (STATE_FLAGS & FLAG_PWR_SAVE) {
        uint32_t cfg[2];
        cfg[0] = 5000u; /* 5s LCD backlight timeout */
        cfg[1] = 0u;
        FW_SET_BL_INFO(cfg);
        FW_SET_LCD_BRIGHT(0u, 1u);
    }
}

__attribute__((section(".text.cave_play")))
void mod_force_stop_share(void)
{
    if (FW_USB_GET_CUR_SRV() == USB_SERVICE_UETH) {
        FW_USB_STOP_SRV(USB_SERVICE_UETH);
    }
    FW_USBSHARE_DISABLE();
    S_USBSHARE_RUNNING = 0u;
    STATE_FLAGS &= (uint8_t)~FLAG_TETHER_696;
}

__attribute__((section(".text.cave_play")))
void mod_toggle_data_69(void)
{
    mod_ensure_loaded();
    if (STATE_FLAGS & FLAG_AFS0) {
        mod_show_toast(s_msg_afs_lock);
        return;
    }
    if (STATE_FLAGS & FLAG_DATA_OFF) {
        /* Turn Mobile Data ON */
        STATE_FLAGS &= (uint8_t)~FLAG_DATA_OFF;
        S_GPRS_TURNED_OFF = 0u;
        FW_SET_GPRS_SWITCH(0u); /* 0 = ON */
        mod_save_nv();
        mod_show_toast(s_msg_data_on);
    } else {
        /* Turn Mobile Data OFF (also stops Internet Sharing) */
        if (STATE_FLAGS & FLAG_TETHER_696) {
            mod_force_stop_share();
        }
        STATE_FLAGS |= FLAG_DATA_OFF;
        S_GPRS_TURNED_OFF = 1u;
        FW_SET_GPRS_SWITCH(1u); /* 1 = OFF */
        FW_DEACTIVE_ALL_PDP(0u);
        mod_save_nv();
        mod_show_toast(s_msg_data_off);
    }
}

/* Forward declarations for functions placed in CAVE_JPL */
void mod_toggle_share_696(void);
void mod_toggle_afs_80085143(void);
uint32_t mod_toggle_power_save(void);

/*
 * Hook entry called from MMIAPIDIAL_ParseIdle (0x8828EAE0)
 * r0 = const char *dial_str (ASCII digits/symbols on stack at [sp] in ParseIdle)
 * Returns: 1 if one of our 3 codes matched & handled, 0 otherwise (fall through to stock).
 */
__attribute__((section(".text.entry_parse")))
uint32_t mod_parse_idle_hook(const char *dial_str)
{
    if (!dial_str) return 0u;
    if (dial_str[0] != '#' || dial_str[1] != '#') return 0u;

    if (str_eq(dial_str, s_code_data)) {
        mod_toggle_data_69();
        FW_WIN_CLOSE(5u);
        FW_WIN_CLOSE(6u);
        return 1u;
    }
    if (str_eq(dial_str, s_code_teth)) {
        mod_toggle_share_696();
        FW_WIN_CLOSE(5u);
        FW_WIN_CLOSE(6u);
        return 1u;
    }
    if (str_eq(dial_str, s_code_afs)) {
        mod_toggle_afs_80085143();
        FW_WIN_CLOSE(5u);
        FW_WIN_CLOSE(6u);
        return 1u;
    }
    return 0u;
}

/* ==========================================================================
 * CAVE_JPL (0x889C6D00..0x889C6F38, 568 B)
 * Tethering ##696**, AFS Safe Mode ##80085143**, Power Save, PDP/Cam/AGPS gates
 * ========================================================================== */

__attribute__((section(".text.cave_jpl")))
void mod_toggle_share_696(void)
{
    mod_ensure_loaded();
    if (STATE_FLAGS & FLAG_AFS0) {
        mod_show_toast(s_msg_afs_lock);
        return;
    }
    if (STATE_FLAGS & FLAG_TETHER_696) {
        mod_force_stop_share();
        mod_show_toast(s_msg_sh_off);
        return;
    }
    /* Turn Internet Sharing ON: auto-enable Mobile Data if currently OFF */
    if (STATE_FLAGS & FLAG_DATA_OFF) {
        STATE_FLAGS &= (uint8_t)~FLAG_DATA_OFF;
        S_GPRS_TURNED_OFF = 0u;
        FW_SET_GPRS_SWITCH(0u);
        mod_save_nv();
    }
    STATE_FLAGS |= FLAG_TETHER_696;
    uint32_t cur = FW_USB_GET_CUR_SRV();
    if (cur != USB_SERVICE_NONE && cur != USB_SERVICE_UETH) {
        FW_USB_STOP_SRV(cur);
    }
    FW_USBSHARE_CONN_PDP();
    /* Ensure RNDIS+Composite UCOM service is armed even if cable plugged in later */
    FW_USB_START_SRV(USB_SERVICE_UETH);
    mod_show_toast(s_msg_sh_on);
}

__attribute__((section(".text.cave_jpl")))
void mod_toggle_afs_80085143(void)
{
    mod_ensure_loaded();
    if (STATE_FLAGS & FLAG_AFS0) {
        /* Turn AFS Safe Mode OFF */
        STATE_FLAGS &= (uint8_t)~FLAG_AFS0;
        mod_save_nv();
        mod_show_toast(s_msg_afs_off);
    } else {
        /* Turn AFS Safe Mode ON: force share OFF, Data OFF, AGPS/Camera locked */
        mod_force_stop_share();
        STATE_FLAGS |= (FLAG_AFS0 | FLAG_DATA_OFF);
        S_GPRS_TURNED_OFF = 1u;
        FW_SET_GPRS_SWITCH(1u);
        FW_DEACTIVE_ALL_PDP(0u);
        mod_save_nv();
        mod_show_toast(s_msg_afs_on);
    }
}

/*
 * Camera gate hook (called at entry of MMIAPIDC_OpenPhotoWin / OpenVideoWin / MMIDC_OpenDC)
 * Returns 1 if blocked by AFS0 (caller immediately returns FALSE/0), 0 if allowed.
 */
__attribute__((section(".text.cave_jpl")))
uint32_t mod_is_camera_blocked(void)
{
    mod_ensure_loaded();
    if (STATE_FLAGS & FLAG_AFS0) {
        mod_show_toast(s_msg_cam_off);
        return 1u;
    }
    return 0u;
}

/*
 * Non-IMS PDP activation gate (called from MMIAPIPDP_Active @ 0x884B5C32)
 * Preserves 4G VoLTE/SMS IMS bearer (runs on CP modem / distinct IMS context)!
 * Returns 1 if blocked (caller returns 0/FALSE), 0 if allowed.
 */
__attribute__((section(".text.cave_jpl")))
uint32_t mod_is_pdp_blocked(const uint32_t *app_info)
{
    mod_ensure_loaded();
    if (!app_info) return 0u;

    uint32_t module_id = app_info[0];
    /* Always block non-IMS packet data when AFS0 is ON */
    if (STATE_FLAGS & FLAG_AFS0) {
        return 1u;
    }
    /* When Data OFF is active, block all apps EXCEPT active 696 share (not active if Data OFF) */
    if (STATE_FLAGS & FLAG_DATA_OFF) {
        if (module_id == MMI_MODULE_USBSHARE && (STATE_FLAGS & FLAG_TETHER_696)) {
            return 0u;
        }
        return 1u;
    }
    return 0u;
}

/*
 * Feature 6: Power Saving Mode toggle
 * Saves/restores LCD brightness (level 1 vs previous/5) and backlight timeout (5s vs 15s).
 */
__attribute__((section(".text.cave_jpl")))
uint32_t mod_toggle_power_save(void)
{
    mod_ensure_loaded();
    uint32_t cfg[2];
    if (STATE_FLAGS & FLAG_PWR_SAVE) {
        /* Turn Power Saving Mode OFF: restore normal brightness & timeout */
        STATE_FLAGS &= (uint8_t)~FLAG_PWR_SAVE;
        uint8_t br = STATE_SAVED_BRIGHT;
        if (br < 1u || br > 7u) br = 5u;
        uint32_t sec = STATE_SAVED_BL_SEC;
        if (sec < 5u || sec > 60u) sec = 15u;
        cfg[0] = sec * 1000u;
        cfg[1] = 0u;
        FW_SET_BL_INFO(cfg);
        FW_SET_LCD_BRIGHT(0u, br);
        mod_save_nv();
        mod_show_toast(s_msg_ps_off);
        return 0u;
    } else {
        /* Save current brightness & timeout, apply low-power profile */
        uint8_t cur_br = S_BL_CUR_BRIGHT;
        if (cur_br >= 1u && cur_br <= 7u) STATE_SAVED_BRIGHT = cur_br;
        else STATE_SAVED_BRIGHT = 5u;
        uint32_t cur_ms = S_BL_INFO_TIME_MS;
        if (cur_ms >= 5000u && cur_ms <= 60000u) STATE_SAVED_BL_SEC = (uint8_t)(cur_ms / 1000u);
        else STATE_SAVED_BL_SEC = 15u;

        STATE_FLAGS |= FLAG_PWR_SAVE;
        cfg[0] = 5000u; /* 5s backlight timeout */
        cfg[1] = 0u;
        FW_SET_BL_INFO(cfg);
        FW_SET_LCD_BRIGHT(0u, 1u); /* minimum visible brightness level 1 */
        mod_save_nv();
        mod_show_toast(s_msg_ps_on);
        return 1u;
    }
}

/*
 * AGPS / MDT location gate (called at ATC_ProcessAgpsMdtInfoInd @ 0x8819F7B4)
 * Returns 1 if blocked by AFS0.
 */
__attribute__((section(".text.cave_jpl")))
uint32_t mod_is_agps_blocked(void)
{
    mod_ensure_loaded();
    return (STATE_FLAGS & FLAG_AFS0) ? 1u : 0u;
}
