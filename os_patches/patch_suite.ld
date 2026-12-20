/*
 * JioBharat V4 (JBV191M2) OS Patch Suite - Linker Script
 * 100% dead JioAds ER_RO executable & string caves (DHTB.payload_size unchanged!):
 *   CAVE_PLAY     (616 B): 0x8833015C .. 0x883303C4 (JioAdsPlay body after MMIAPI_PlayJioAds stubbed)
 *   CAVE_PLAY_STR (168 B): 0x883304E0 .. 0x88330588 (JioAdsPlay string pool: zero ext refs)
 *   CAVE_JPL      (568 B): 0x889C6D00 .. 0x889C6F38 (JioAdsJplHttpClient body: 0 ext BL, 0 ext ptr)
 *   CAVE_JPL_STR   (64 B): 0x889C6F3C .. 0x889C6F7C (jpl.json string: zero ext refs)
 * Total: 1,416 bytes inside already-mapped executable ER_RO!
 */

MEMORY
{
    CAVE_PLAY     (rx) : ORIGIN = 0x8833015C, LENGTH = 0x268  /* 616 B */
    CAVE_PLAY_STR (r)  : ORIGIN = 0x883304E0, LENGTH = 0x0A8  /* 168 B */
    CAVE_JPL      (rx) : ORIGIN = 0x889C6D00, LENGTH = 0x238  /* 568 B */
    CAVE_JPL_STR  (r)  : ORIGIN = 0x889C6F3C, LENGTH = 0x040  /*  64 B */
}

SECTIONS
{
    .text.cave_play : ALIGN(4)
    {
        KEEP(*(.text.entry_parse))
        *(.text.cave_play*)
        . = ALIGN(4);
    } > CAVE_PLAY

    .rodata.cave_play : ALIGN(4)
    {
        *(.rodata.cave_play*)
        . = ALIGN(4);
    } > CAVE_PLAY_STR

    .text.cave_jpl : ALIGN(4)
    {
        *(.text.cave_jpl*)
        . = ALIGN(4);
    } > CAVE_JPL

    .rodata.cave_jpl : ALIGN(4)
    {
        *(.rodata.cave_jpl*)
        . = ALIGN(4);
    } > CAVE_JPL_STR

    /DISCARD/ :
    {
        *(.comment)
        *(.ARM.attributes)
        *(.eh_frame)
    }
}
