# UMS9117 Boot ROM Static Analysis Report

Generated: `2026-12-18T19:13:31.981407+00:00`

## File Summary

| Field | Value |
| --- | --- |
| Path | `<BACKUP_DIR>\bootrom\brom.bin` |
| Size | `32768` bytes (`0x8000`) |
| SHA-256 | `1c633df8793137d49b50c3ebb853ba491a29186ae613af3a4ab33fe992b02e7c` |
| MD5 | `017f589e899d43740d795964e9f6ad04` |
| SHA-1 | `3edc393c8451e8f68dec87de7eb5d59633a15e49` |
| Overall Entropy | `6.0674` bits/byte |
| Unique Byte Values | `256 / 256` |
| `0x00` Bytes | `8500` (`25.940%`) |
| `0xFF` Bytes | `1004` (`3.064%`) |
| Printable ASCII | `7814` (`23.846%`) |

## Header & Magic Tag Check

- First 8 LE words: `0xe59ff098 0xeafffffe 0xeafffffe 0xeafffffe 0xeafffffe 0xeafffffe 0xeafffffe 0xeafffffe`
- Tag `DHTB` found at: `0x2db8, 0x5288`

## Byte Histogram (Top 10)

| Byte | Count | Ratio |
| --- | ---: | ---: |
| `0x00` | 8500 | 0.259399 |
| `0xff` | 1004 | 0.030640 |
| `0x01` | 912 | 0.027832 |
| `0x20` | 822 | 0.025085 |
| `0xa0` | 634 | 0.019348 |
| `0x10` | 555 | 0.016937 |
| `0x40` | 521 | 0.015900 |
| `0xf8` | 507 | 0.015472 |
| `0x04` | 479 | 0.014618 |
| `0xe0` | 456 | 0.013916 |

## Windowed Shannon Entropy (1024-byte windows)

Min: `0.0000` | Max: `6.7355` | Mean: `5.1081`

| Offset | End | Entropy | `0x00` % | `0xFF` % | Class |
| --- | --- | ---: | ---: | ---: | --- |
| `0x0` | `0x400` | 6.0947 | 10.84% | 4.79% | `code_or_data` |
| `0x400` | `0x800` | 5.6730 | 15.33% | 3.52% | `code_or_data` |
| `0x800` | `0xc00` | 5.4953 | 15.62% | 3.32% | `code_or_data` |
| `0xc00` | `0x1000` | 5.7973 | 13.67% | 4.00% | `code_or_data` |
| `0x1000` | `0x1400` | 5.5670 | 15.43% | 4.49% | `code_or_data` |
| `0x1400` | `0x1800` | 5.7290 | 12.89% | 5.37% | `code_or_data` |
| `0x1800` | `0x1c00` | 5.6514 | 13.77% | 6.35% | `code_or_data` |
| `0x1c00` | `0x2000` | 6.0038 | 11.72% | 5.37% | `code_or_data` |
| `0x2000` | `0x2400` | 6.3773 | 7.23% | 3.61% | `code_or_data` |
| `0x2400` | `0x2800` | 6.4262 | 8.11% | 1.37% | `code_or_data` |
| `0x2800` | `0x2c00` | 6.7355 | 6.35% | 2.15% | `high_entropy_or_packed` |
| `0x2c00` | `0x3000` | 6.6374 | 6.05% | 3.03% | `high_entropy_or_packed` |
| `0x3000` | `0x3400` | 6.1044 | 6.93% | 10.25% | `code_or_data` |
| `0x3400` | `0x3800` | 6.3077 | 4.88% | 5.57% | `code_or_data` |
| `0x3800` | `0x3c00` | 6.4923 | 4.49% | 4.10% | `code_or_data` |
| `0x3c00` | `0x4000` | 6.6062 | 5.18% | 0.78% | `high_entropy_or_packed` |
| `0x4000` | `0x4400` | 6.4706 | 6.93% | 4.00% | `code_or_data` |
| `0x4400` | `0x4800` | 6.5318 | 8.11% | 2.64% | `high_entropy_or_packed` |
| `0x4800` | `0x4c00` | 6.5216 | 4.00% | 0.78% | `high_entropy_or_packed` |
| `0x4c00` | `0x5000` | 6.2197 | 2.73% | 0.39% | `code_or_data` |
| `0x5000` | `0x5400` | 6.3362 | 8.40% | 2.73% | `code_or_data` |
| `0x5400` | `0x5800` | 6.2829 | 7.62% | 6.54% | `code_or_data` |
| `0x5800` | `0x5c00` | 6.0850 | 9.96% | 0.49% | `code_or_data` |
| `0x5c00` | `0x6000` | 6.2519 | 8.20% | 2.44% | `code_or_data` |
| `0x6000` | `0x6400` | 4.5526 | 46.58% | 0.20% | `code_or_data` |
| `0x6400` | `0x6800` | 3.9100 | 50.00% | 0.00% | `low_entropy_or_table` |
| `0x6800` | `0x6c00` | 4.4133 | 44.82% | 7.71% | `code_or_data` |
| `0x6c00` | `0x7000` | 2.1862 | 74.22% | 2.05% | `low_entropy_or_table` |
| `0x7000` | `0x7400` | 0.0000 | 100.00% | 0.00% | `all_zero` |
| `0x7400` | `0x7800` | 0.0000 | 100.00% | 0.00% | `all_zero` |
| `0x7800` | `0x7c00` | 0.0000 | 100.00% | 0.00% | `all_zero` |
| `0x7c00` | `0x8000` | 0.0000 | 100.00% | 0.00% | `all_zero` |

## Crypto Constants

| Name | Confidence | Count | Pattern (hex) | Sample Offsets | Note |
| --- | --- | ---: | --- | --- | --- |
| `SHA256_IV_H0_H7_LE` | `high` | 1 | `67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b` | `0x574` | Full contiguous SHA-256 initial hash vector H0..H7 |
| `SHA256_H0_LE` | `medium` | 1 | `67e6096a` | `0x574` | SHA-256 H0 (0x6a09e667) |
| `SHA256_K_HEAD4_LE` | `high` | 1 | `982f8a4291443771cffbc0b5a5dbb5e9` | `0x5fb0` | First 4 words of SHA-256 K round constant table |
| `SHA256_K0_LE` | `medium` | 1 | `982f8a42` | `0x5fb0` | SHA-256 K[0] (0x428a2f98) |
| `CRC16_CCITT_REFLECTED_8408_U16_BE` | `low` | 1 | `8408` | `0x609b` | CRC16/CCITT reflected polynomial 0x8408 as uint16 (high false-positive rate) |

SHA-256 H0..H7 literal clusters (64-byte span):
- Anchor `0x574` (LE): 8/8 words (`0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19`)

SHA-256 K head literal clusters (64-byte span):
- Anchor `0x5fb0` (LE): 4/4 words (`0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5`)

## UMS9117 Peripheral / Memory References (32-bit LE, step=4)

### Exact Target Addresses

| Address | Label | Count | Sample Offsets |
| --- | --- | ---: | --- |
| `0x40240000` | eFUSE controller base | 1 | `0x1ea8` |
| `0x40241000` | eFUSE data/bank base | 1 | `0x1eac` |
| `0x80000000` | DRAM base | 1 | `0x5b50` |
| `0xffff0000` | Boot ROM base | 1 | `0x36f4` |

### Region Clusters

| Region | Range | Hits | Unique Addrs | Addresses (sample offsets) |
| --- | --- | ---: | ---: | --- |
| `periph_20a0xxxx` | `0x20a00000-0x20a0ffff` | 3 | 3 | `0x20a0fbfa` (1x @ 0x3764); `0x20a0fdc0` (1x @ 0x33d8); `0x20a0fdfe` (1x @ 0x335c) |
| `periph_20b0xxxx` | `0x20b00000-0x20b0ffff` | 1 | 1 | `0x20b0fbe2` (1x @ 0x3794) |
| `periph_20c0xxxx` | `0x20c00000-0x20c0ffff` | 4 | 4 | `0x20c030b2` (1x @ 0x5cdc); `0x20c0fc4a` (1x @ 0x36c4); `0x20c0fe82` (1x @ 0x3254); `0x20c0ff5e` (1x @ 0x309c) |
| `periph_20d0xxxx` | `0x20d00000-0x20d0ffff` | 1 | 1 | `0x20d0fde2` (1x @ 0x3394) |
| `periph_20e0xxxx` | `0x20e00000-0x20e0ffff` | 7 | 2 | `0x20e00000` (5x @ 0x250c, 0x2550, 0x31bc, 0x4540); `0x20e03000` (2x @ 0x24f0, 0x4544) |
| `periph_21xxxxxx` | `0x21000000-0x21ffffff` | 74 | 64 | `0x21002008` (1x @ 0x3b50); `0x21002040` (1x @ 0x1f10); `0x21002218` (1x @ 0x42f0); `0x21002238` (1x @ 0x2d58); `0x2100226c` (1x @ 0x2b20); `0x2100240a` (1x @ 0x3ec8); `0x21004010` (2x @ 0x3bcc, 0x4410); `0x21004020` (1x @ 0x29c4); `0x21004080` (1x @ 0x2d30); `0x2100460f` (1x @ 0x5538); `0x21004688` (1x @ 0x2b70); `0x21004aa8` (1x @ 0x2240); ... (+52 more in JSON) |
| `dmc_3000xxxx` | `0x30000000-0x300fffff` | 6 | 5 | `0x3000f8cb` (1x @ 0x3440); `0x3006e9c4` (1x @ 0x4834); `0x300848b0` (1x @ 0x3d8c); `0x3008f001` (2x @ 0x2704, 0x2764); `0x300cf8d8` (1x @ 0x4c28) |
| `efuse_4024xxxx` | `0x40240000-0x4024ffff` | 2 | 2 | `0x40240000` (1x @ 0x1ea8); `0x40241000` (1x @ 0x1eac) |
| `aon_apb_402exxxx` | `0x402e0000-0x402effff` | 8 | 4 | `0x402e0000` (5x @ 0x1ea4, 0x20c8, 0x24c4, 0x29d0); `0x402e0088` (1x @ 0x20d8); `0x402e0568` (1x @ 0x24f4); `0x402e3110` (1x @ 0x20cc) |
| `adi_4060xxxx` | `0x40600000-0x4060ffff` | 1 | 1 | `0x4060f44f` (1x @ 0x3090) |
| `ahb_70xxxxxx` | `0x70000000-0x70ffffff` | 45 | 36 | `0x7000f420` (1x @ 0x2de8); `0x7000f440` (1x @ 0x2dc8); `0x7000f44f` (3x @ 0x5778, 0x579c, 0x57e8); `0x7000f500` (1x @ 0x2790); `0x7000f504` (1x @ 0x1fa8); `0x70012100` (1x @ 0x56ac); `0x70052500` (1x @ 0x4174); `0x70080c28` (1x @ 0x54f8); `0x70080e10` (1x @ 0x54e8); `0x700a2200` (1x @ 0x2474); `0x700ff89a` (1x @ 0x49d8); `0x70100000` (2x @ 0x24d0, 0x3c5c); ... (+24 more in JSON) |
| `ap_71xxxxxx` | `0x71000000-0x71ffffff` | 24 | 19 | `0x71082220` (1x @ 0x3b68); `0x71182001` (1x @ 0x3894); `0x71182003` (1x @ 0x38cc); `0x71202001` (2x @ 0x3bc4, 0x4408); `0x71260020` (1x @ 0x4264); `0x71300000` (2x @ 0x24cc, 0x39f0); `0x71374491` (1x @ 0x5fb4); `0x7160000f` (1x @ 0x3dc0); `0x7160001b` (1x @ 0x3d48); `0x7180f421` (1x @ 0x21fc); `0x7180f44f` (2x @ 0x2658, 0x297c); `0x7180f5a0` (1x @ 0x2fe8); ... (+7 more in JSON) |
| `dram_8xxxxxxx` | `0x80000000-0x8fffffff` | 56 | 52 | `0x80000000` (1x @ 0x5b50); `0x8000f3af` (1x @ 0x5f68); `0x80016800` (1x @ 0x4218); `0x80016880` (1x @ 0x3b04); `0x8004f8c6` (1x @ 0x3ad4); `0x80082000` (1x @ 0x2f54); `0x800868a1` (1x @ 0x3b8c); `0x8020f8dd` (1x @ 0x50c8); `0x802a1c52` (1x @ 0x2f84); `0x80412100` (2x @ 0x3b08, 0x421c); `0x80486839` (1x @ 0x43cc); `0x80826003` (1x @ 0x3d90); ... (+40 more in JSON) |
| `rom_ffffxxxx` | `0xffff0000-0xfffffffe` | 61 | 58 | `0xffff0000` (1x @ 0x36f4); `0xffff0024` (1x @ 0xa0); `0xffff00e4` (3x @ 0x6df4, 0x6e04, 0x6e14); `0xffff0100` (1x @ 0x6e24); `0xffff0144` (1x @ 0x6a0c); `0xffff01bc` (1x @ 0x6a10); `0xffff0494` (1x @ 0x6a14); `0xffff1618` (1x @ 0x6a18); `0xffff1ba8` (1x @ 0x6a00); `0xffff1be4` (1x @ 0x6a04); `0xffff1bf8` (1x @ 0x6a08); `0xffff201f` (1x @ 0x6e30); ... (+46 more in JSON) |

## Strings (ASCII, min length 4)

Total ASCII strings: `253` | Highlighted: `3` | UTF-16LE strings: `0`

### Highlighted ASCII Strings

| Offset | Len | Tokens | Text |
| --- | ---: | --- | --- |
| `0x2db8` | 6 | `DHTB` | `DHTB( ` |
| `0x5288` | 4 | `DHTB` | `DHTB` |
| `0x6b80` | 5 | `SPRD` | `SPRD3` |

### All ASCII Strings

| Offset | Len | Text |
| --- | ---: | --- |
| `0x1528` | 17 | `0123456789ABCDEF<` |
| `0x1eae` | 7 | `$@WpD;!` |
| `0x1eea` | 4 | `fb#:` |
| `0x1efc` | 4 | `qHL!` |
| `0x1f0e` | 4 | `p@@ ` |
| `0x1f2c` | 4 | `)F(F` |
| `0x1f46` | 4 | `)F(F` |
| `0x1fc5` | 5 | `hpGAH` |
| `0x2091` | 4 | `HAhA` |
| `0x20cd` | 5 | `1.@L ` |
| `0x20fd` | 4 | ``2 @` |
| `0x2163` | 4 | ``Hh@` |
| `0x2169` | 6 | `@H`Hh@` |
| `0x2171` | 6 | `PH`2 @` |
| `0x217f` | 6 | `@H`Hh ` |
| `0x2187` | 4 | `PH`O` |
| `0x21cf` | 4 | `!A`O` |
| `0x2261` | 5 | `"Ah F` |
| `0x2375` | 5 | ` pG_I` |
| `0x237b` | 4 | ` IhI` |
| `0x2383` | 5 | ` pG[I` |
| `0x2391` | 5 | ` pGYH` |
| `0x239e` | 4 | `VH@h` |
| `0x23c4` | 8 | `LI "MH,1` |
| `0x23fc` | 4 | `pG;J` |
| `0x2483` | 5 | ` pG I` |
| `0x24b3` | 4 | ``Am!` |
| `0x24be` | 4 | `AepG` |
| `0x2541` | 4 | ` Am!` |
| `0x25e0` | 4 | `@"hF` |
| `0x25ea` | 4 | `@=@-` |
| `0x25f4` | 4 | `*FhF` |
| `0x25fc` | 6 | ` "iF8F` |
| `0x2635` | 5 | `!CFJF` |
| `0x270c` | 4 | `)F8F` |
| `0x2717` | 4 | `  !.` |
| `0x276c` | 4 | `)F0F` |
| `0x279d` | 5 | `% !8`` |
| `0x2827` | 5 | `H"hl0` |
| `0x282f` | 5 | `h,3Q@` |
| `0x2837` | 7 | `h"kQ@JF` |
| `0x292d` | 4 | `C(Lr` |
| `0x298d` | 7 | `#:F)F0F` |
| `0x299d` | 7 | `#:F)F0F` |
| `0x2ab3` | 7 | `i(r`hhr` |
| `0x2ac7` | 11 | `r i(s jhs`j` |
| `0x2ad7` | 7 | `s`i(t h` |
| `0x2b9a` | 4 | `BhRE` |
| `0x2baf` | 4 | `A!`O` |
| `0x2bcd` | 5 | `!ar@x` |
| `0x2be5` | 6 | `%$? FW` |
| `0x2c1c` | 4 | `!hfJ` |
| `0x2ca4` | 6 | `:F)F F` |
| `0x2cba` | 4 | `>DVE` |
| `0x2d11` | 5 | `"!F0F` |
| `0x2d85` | 5 | `"hFd9` |
| `0x2db8` | 6 | `DHTB( ` |
| `0x2dcd` | 4 | ``Hh@` |
| `0x2de4` | 5 | `H`pG ` |
| `0x2e07` | 4 | `HAjA` |
| `0x2f95` | 4 | ` pG-` |
| `0x3009` | 4 | ` pGp` |
| `0x3068` | 10 | `cHdIdJeKh`` |
| `0x31df` | 5 | `!F1I:` |
| `0x3248` | 4 | ``JPF` |
| `0x330f` | 6 | `2`{$\|E` |
| `0x3327` | 5 | ``3`: ` |
| `0x3336` | 4 | `0`2 ` |
| `0x33ae` | 6 | `2FaF F` |
| `0x3407` | 4 | `@#{a` |
| `0x3427` | 4 | `2a{E` |
| `0x3435` | 4 | `#]F&` |
| `0x34bd` | 4 | `F.FO` |
| `0x3541` | 4 | `"bzj` |
| `0x357f` | 7 | `$C"#F%F` |
| `0x359b` | 4 | `CAiI` |
| `0x35ab` | 4 | `z+CD` |
| `0x35b7` | 4 | `P `E` |
| `0x36b8` | 4 | ``E(F` |
| `0x3738` | 5 | `P x`I` |
| `0x3753` | 5 | `!*F F` |
| `0x37bb` | 4 | ` x`"` |
| `0x3826` | 4 | `pL h` |
| `0x3915` | 7 | ` 5L3M `` |
| `0x3959` | 4 | `-HpO` |
| `0x3960` | 4 | `!HaU` |
| `0x399d` | 5 | `  a q` |
| `0x39b4` | 8 | ``i(` i0`` |
| `0x39e6` | 4 | `pG0 ` |
| `0x39f2` | 4 | `0q8 ` |
| `0x3a14` | 4 | `@h~(` |
| `0x3a2b` | 4 | ``pGp` |
| `0x3a57` | 4 | `C,`p` |
| `0x3aa3` | 4 | `HmO`` |
| `0x3ab4` | 4 | `iF@F` |
| `0x3ac2` | 4 | `w`j ` |
| `0x3b19` | 5 | `$QMiF` |
| `0x3b65` | 5 | ` <L "` |
| `0x3b99` | 4 | `"1IX` |
| `0x3bb6` | 4 | `+L y` |
| `0x3c08` | 4 | `*F`i` |
| `0x3c10` | 6 | ``i(D`a` |
| `0x3c6c` | 4 | `` Hp` |
| `0x3c73` | 5 | `rpG@ ` |
| `0x3ced` | 4 | `pAxA` |
| `0x3e54` | 5 | `<\QhU` |
| `0x3e5c` | 8 | `Q`,rQhqE` |
| `0x3e7b` | 5 | ``vItH` |
| `0x3ee4` | 4 | `@!Aw` |
| `0x3f41` | 5 | `ppG@J` |
| `0x3f97` | 5 | `BPPP ` |
| `0x404a` | 4 | `  < ` |
| `0x4105` | 4 | `F*OO` |
| `0x41a3` | 6 | `  p(FL` |
| `0x41ae` | 4 | `  < ` |
| `0x41cf` | 4 | ` pGp` |
| `0x41e5` | 5 | `-Hp~ ` |
| `0x41f7` | 4 | `<cTI` |
| `0x4200` | 4 | `!F p` |
| `0x426f` | 4 | `a i@` |
| `0x4299` | 4 | `a i@` |
| `0x429e` | 4 | ` a y` |
| `0x42b5` | 5 | `  a q` |
| `0x42cc` | 8 | ``i(` i0`` |
| `0x4317` | 4 | ` ~OO` |
| `0x432b` | 5 | `J9`~I` |
| `0x4335` | 5 | ``Qa}I` |
| `0x433b` | 5 | ``H`}H` |
| `0x436c` | 4 | `zP(`` |
| `0x43d5` | 5 | `F8hXI` |
| `0x43fa` | 4 | `IL y` |
| `0x444c` | 4 | `*F`i` |
| `0x4454` | 6 | ``i(D`a` |
| `0x44a1` | 6 | `F'L h@` |
| `0x44aa` | 7 | ` `%IHj@` |
| `0x44bd` | 4 | `b`h@` |
| `0x44d2` | 4 | ```Z ` |
| `0x4553` | 7 | `H40pGX ` |
| `0x45fb` | 4 | `TXT@` |
| `0x4765` | 4 | `#!hW` |
| `0x4797` | 9 | `e%bahi@ab` |
| `0x47b0` | 4 | `%i6x` |
| `0x47d5` | 9 | `e%caii@ac` |
| `0x47df` | 5 | `iM@h@` |
| `0x47f3` | 4 | `!#hW` |
| `0x4825` | 9 | `c#aeh]@ea` |
| `0x482f` | 5 | `hk@X@` |
| `0x4843` | 4 | `!#hW` |
| `0x484c` | 4 | `C@`i` |
| `0x4877` | 5 | `achk@` |
| `0x487f` | 5 | `h]@%b` |
| `0x4885` | 11 | `hk@cb%i]@h@` |
| `0x48d3` | 7 | `h `Hh``` |
| `0x4953` | 7 | `h `Hh``` |
| `0x4a2f` | 4 | `'Z@[` |
| `0x4a3c` | 5 | `'p{@/` |
| `0x4a68` | 5 | `#0Z@3` |
| `0x4a87` | 4 | `'S@[` |
| `0x4a94` | 4 | `'pz@` |
| `0x4ab1` | 4 | `"O@[` |
| `0x4abe` | 5 | `" Q@"` |
| `0x4ae1` | 4 | `"L@[` |
| `0x4aee` | 5 | `" Q@O` |
| `0x4af5` | 4 | `bL@Z` |
| `0x4b0b` | 4 | `"M@X` |
| `0x4b1c` | 4 | `" Q@` |
| `0x4b39` | 4 | `"N@[` |
| `0x4b46` | 5 | `" Q@:` |
| `0x4b70` | 5 | `#0Z@O` |
| `0x4b77` | 4 | `cQ@Z` |
| `0x4b7c` | 4 | `# Q@` |
| `0x4ba5` | 4 | `'Z@[` |
| `0x4bb2` | 5 | `'p{@/` |
| `0x4bda` | 5 | `'p{@7` |
| `0x4c33` | 4 | `EK@[` |
| `0x4c3a` | 7 | `A@wHK@!` |
| `0x4c54` | 6 | `E]$xa@` |
| `0x4c70` | 4 | `$x-x` |
| `0x4ca0` | 4 | `-x6x` |
| `0x4ce7` | 4 | `C^@p` |
| `0x4cf3` | 4 | `'Z@X` |
| `0x4d04` | 4 | `'p{@` |
| `0x4d0a` | 5 | `Z@DKS` |
| `0x4d30` | 5 | `#0Z@#` |
| `0x4d4f` | 4 | `'S@[` |
| `0x4d5c` | 5 | `'pz@/` |
| `0x4d62` | 5 | `S@.JR` |
| `0x4d79` | 4 | `"O@X` |
| `0x4d8e` | 5 | `" Q@2` |
| `0x4d94` | 5 | `O@"IQ` |
| `0x4da9` | 4 | `"L@[` |
| `0x4db6` | 5 | `" Q@:` |
| `0x4dd1` | 4 | `"M@[` |
| `0x4de2` | 5 | `" Q@O` |
| `0x4dfd` | 4 | `"N@[` |
| `0x4e0a` | 4 | `" Q@` |
| `0x4e36` | 5 | `' N@X` |
| `0x4e52` | 6 | `" z@Q@` |
| `0x4e5c` | 4 | `# Q@` |
| `0x4e81` | 4 | `'Z@[` |
| `0x4e92` | 4 | `'p{@` |
| `0x4ead` | 4 | `,_@Z` |
| `0x4ec3` | 4 | `l_@[` |
| `0x4ef0` | 5 | `'p{@/` |
| `0x4f20` | 5 | `A@K@1` |
| `0x4f38` | 6 | `E]$xa@` |
| `0x4f54` | 4 | `$x-x` |
| `0x4f84` | 4 | `-x6x` |
| `0x5049` | 5 | `"1FhF` |
| `0x5052` | 8 | `#F2FAFHF` |
| `0x505f` | 10 | ` !\:\Q@!T@` |
| `0x506f` | 5 | `"iF8F` |
| `0x5087` | 10 | ` 1\:\Q@!T@` |
| `0x5099` | 5 | `FAFHF` |
| `0x50a3` | 5 | `"!F8F` |
| `0x5141` | 4 | ` pGR` |
| `0x514b` | 4 | ` pGp` |
| `0x5204` | 4 | ` I h` |
| `0x5232` | 5 | `!kjFO` |
| `0x523e` | 6 | ` "1FhF` |
| `0x5288` | 4 | `DHTB` |
| `0x5299` | 4 | ``Hh@` |
| `0x52af` | 6 | ``H`pG ` |
| `0x52b9` | 5 | ``pGpG` |
| `0x530d` | 6 | `IQ`pGp` |
| `0x53ed` | 5 | `CQcpG` |
| `0x542b` | 5 | `IH`pG` |
| `0x5439` | 4 | ``pGp` |
| `0x54cc` | 6 | `tM*iki` |
| `0x5543` | 5 | `xMFHF` |
| `0x55a2` | 4 | `zh8F` |
| `0x55ad` | 5 | `"ai`h` |
| `0x55c3` | 5 | `F i0B` |
| `0x55ca` | 4 | ` i(C` |
| `0x55d2` | 4 | ` i0@` |
| `0x55ee` | 4 | ` i(C` |
| `0x55f6` | 4 | ` {QF` |
| `0x5623` | 4 | ` kFO` |
| `0x5663` | 5 | ` )FkF` |
| `0x5d39` | 4 | `+pGO` |
| `0x5d47` | 4 | `F 9"` |
| `0x5d87` | 5 | `+pGBx` |
| `0x5db3` | 4 | `: 2q` |
| `0x5dbb` | 4 | `: 4q` |
| `0x5e3e` | 5 | ``" 2q` |
| `0x5e47` | 4 | `: 4q` |
| `0x5f26` | 5 | `iFSF ` |
| `0x5f75` | 5 | `HpGTY` |
| `0x5f93` | 4 | `: 4q` |
| `0x600f` | 4 | `vRQ>` |
| `0x603e` | 4 | `8STs` |
| `0x6078` | 4 | `LwH'` |
| `0x6b80` | 5 | `SPRD3` |
