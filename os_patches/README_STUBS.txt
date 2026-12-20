/*
 * Thumb-2 Hook Trampolines & Clean Patch Injection for patch_user_img.py
 *
 * Notice we keep ZERO extra cave pressure by checking exact original bytes
 * at each hook site and placing tiny (<= 16 B) Thumb-2 entry trampolines
 * only where needed!
 */

#include <stdint.h>

extern void mod_parse_idle_hook(void);
extern void mod_is_camera_blocked(void);
extern void mod_is_pdp_blocked(void);
extern void mod_is_agps_blocked(void);
extern void mod_toggle_power_save(void);
