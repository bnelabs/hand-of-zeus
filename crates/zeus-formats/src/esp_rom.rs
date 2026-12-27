#![forbid(unsafe_code)]

//! Compact `chip_id`-keyed mask-ROM symbol tables for Espressif ESP32, ESP32-S2,
//! ESP32-S3, ESP32-C3, ESP32-C6, and ESP32-H2 firmware images.
//!
//! Every entry in these sorted tables is taken verbatim from public Espressif
//! ESP-IDF ROM linker scripts (`components/esp_rom/<chip>/ld/*.ld`):
//! - ESP32 (`chip_id = 0x0000`): `esp32.rom.ld`, `esp32.rom.libc-funcs.ld`,
//!   `esp32.rom.libgcc.ld`, `esp32.rom.newlib-nano.ld`
//! - ESP32-S2 (`chip_id = 0x0002`): `esp32s2.rom.ld`, `esp32s2.rom.libc-funcs.ld`,
//!   `esp32s2.rom.libgcc.ld`, `esp32s2.rom.newlib-nano.ld`
//! - ESP32-S3 (`chip_id = 0x0009`): `esp32s3.rom.ld`, `esp32s3.rom.libc.ld`,
//!   `esp32s3.rom.newlib.ld`, `esp32s3.rom.libgcc.ld`, `esp32s3.rom.newlib-nano.ld`
//! - ESP32-C3 (`chip_id = 0x0005`): `esp32c3.rom.ld`, `esp32c3.rom.libc.ld`,
//!   `esp32c3.rom.newlib.ld`, `esp32c3.rom.libgcc.ld`, `esp32c3.rom.api.ld`
//! - ESP32-C6 (`chip_id = 0x000D`): `esp32c6.rom.ld`, `esp32c6.rom.libc.ld`,
//!   `esp32c6.rom.newlib.ld`, `esp32c6.rom.libgcc.ld`, `esp32c6.rom.spiflash.ld`,
//!   `esp32c6.rom.api.ld`
//! - ESP32-H2 (`chip_id = 0x0010`): `esp32h2.rom.ld`, `esp32h2.rom.libc.ld`,
//!   `esp32h2.rom.newlib.ld`, `esp32h2.rom.libgcc.ld`, `esp32h2.rom.spiflash.ld`,
//!   `esp32h2.rom.api.ld`

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RomProtoKind {
    Libc,
    Ets,
    Rtc,
    Cache,
    SpiFlash,
    Uart,
    Crypto,
    Libgcc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EspRomSymbol {
    pub va: u32,
    pub name: &'static str,
    pub kind: RomProtoKind,
}

pub const CHIP_ID_ESP32: u16 = 0x0000;
pub const CHIP_ID_ESP32_S2: u16 = 0x0002;
pub const CHIP_ID_ESP32_C3: u16 = 0x0005;
pub const CHIP_ID_ESP32_S3: u16 = 0x0009;
pub const CHIP_ID_ESP32_C6: u16 = 0x000D;
pub const CHIP_ID_ESP32_H2: u16 = 0x0010;

pub fn is_esp_rom_address(va: u64) -> bool {
    (0x4000_0000..0x4007_0000).contains(&va)
}

const fn sym(va: u32, name: &'static str, kind: RomProtoKind) -> EspRomSymbol {
    EspRomSymbol { va, name, kind }
}

/// Verified ESP32 (`chip_id = 0x0000`) mask-ROM symbols (80 entries).
const ESP32_ROM_SYMBOLS: &[EspRomSymbol] = &[
    sym(0x4000_1274, "strcmp", RomProtoKind::Libc),
    sym(0x4000_13AC, "strcpy", RomProtoKind::Libc),
    sym(0x4000_14C0, "strlen", RomProtoKind::Libc),
    sym(0x4000_15D4, "strncpy", RomProtoKind::Libc),
    sym(0x4000_1708, "strrchr", RomProtoKind::Libc),
    sym(0x4000_20E8, "__addsf3", RomProtoKind::Libgcc),
    sym(0x4000_21D0, "__subsf3", RomProtoKind::Libgcc),
    sym(0x4000_2590, "__adddf3", RomProtoKind::Libgcc),
    sym(0x4000_26E4, "__subdf3", RomProtoKind::Libgcc),
    sym(0x4000_2954, "__divdf3", RomProtoKind::Libgcc),
    sym(0x4000_2A78, "__fixdfsi", RomProtoKind::Libgcc),
    sym(0x4000_2B30, "__fixunsdfsi", RomProtoKind::Libgcc),
    sym(0x4000_2B90, "__truncdfsf2", RomProtoKind::Libgcc),
    sym(0x4000_2C34, "__extendsfdf2", RomProtoKind::Libgcc),
    sym(0x4000_67B0, "ets_intr_lock", RomProtoKind::Ets),
    sym(0x4000_67C4, "ets_intr_unlock", RomProtoKind::Ets),
    sym(0x4000_67EC, "ets_isr_attach", RomProtoKind::Ets),
    sym(0x4000_687C, "ets_set_user_start", RomProtoKind::Ets),
    sym(0x4000_689C, "ets_set_appcpu_boot_addr", RomProtoKind::Ets),
    sym(0x4000_7D18, "ets_install_putc1", RomProtoKind::Ets),
    sym(0x4000_7D28, "ets_install_uart_printf", RomProtoKind::Ets),
    sym(0x4000_7D38, "ets_install_putc2", RomProtoKind::Ets),
    sym(0x4000_7D54, "ets_printf", RomProtoKind::Ets),
    sym(0x4000_81D4, "rtc_get_reset_reason", RomProtoKind::Rtc),
    sym(0x4000_824C, "software_reset", RomProtoKind::Rtc),
    sym(0x4000_8264, "software_reset_cpu", RomProtoKind::Rtc),
    sym(0x4000_8534, "ets_delay_us", RomProtoKind::Ets),
    sym(0x4000_855C, "ets_get_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_8588, "ets_get_detected_xtal_freq", RomProtoKind::Ets),
    sym(0x4000_8658, "ets_efuse_get_spiconfig", RomProtoKind::Ets),
    sym(0x4000_8FD0, "uartAttach", RomProtoKind::Uart),
    sym(0x4000_90CC, "uart_div_modify", RomProtoKind::Uart),
    sym(0x4000_9200, "uart_tx_one_char", RomProtoKind::Uart),
    sym(0x4000_9258, "uart_tx_flush", RomProtoKind::Uart),
    sym(0x4000_92D0, "uart_rx_one_char", RomProtoKind::Uart),
    sym(0x4000_9A14, "Cache_Flush_rom", RomProtoKind::Cache),
    sym(0x4000_9A84, "Cache_Read_Enable_rom", RomProtoKind::Cache),
    sym(0x4000_9AB8, "Cache_Read_Disable_rom", RomProtoKind::Cache),
    sym(0x4000_C1F4, "bzero", RomProtoKind::Libc),
    sym(0x4000_C244, "memchr", RomProtoKind::Libc),
    sym(0x4000_C260, "memcmp", RomProtoKind::Libc),
    sym(0x4000_C2C8, "memcpy", RomProtoKind::Libc),
    sym(0x4000_C3C0, "memmove", RomProtoKind::Libc),
    sym(0x4000_C44C, "memset", RomProtoKind::Libc),
    sym(0x4000_C518, "strcat", RomProtoKind::Libc),
    sym(0x4000_C53C, "strchr", RomProtoKind::Libc),
    sym(0x4000_C5C4, "strncat", RomProtoKind::Libc),
    sym(0x4000_C5F4, "strncmp", RomProtoKind::Libc),
    sym(0x4000_C628, "strnlen", RomProtoKind::Libc),
    sym(0x4000_C674, "strstr", RomProtoKind::Libc),
    sym(0x4000_C7B8, "__divsi3", RomProtoKind::Libgcc),
    sym(0x4000_C7C0, "__modsi3", RomProtoKind::Libgcc),
    sym(0x4000_C7C8, "__udivsi3", RomProtoKind::Libgcc),
    sym(0x4000_C7D0, "__umodsi3", RomProtoKind::Libgcc),
    sym(0x4000_C938, "__floatunsidf", RomProtoKind::Libgcc),
    sym(0x4000_C944, "__floatsidf", RomProtoKind::Libgcc),
    sym(0x4000_CA84, "__divdi3", RomProtoKind::Libgcc),
    sym(0x4000_CD4C, "__moddi3", RomProtoKind::Libgcc),
    sym(0x4000_CFF8, "__udivdi3", RomProtoKind::Libgcc),
    sym(0x4000_D280, "__umoddi3", RomProtoKind::Libgcc),
    sym(0x4005_6978, "printf", RomProtoKind::Libc),
    sym(0x4005_6A68, "vsnprintf", RomProtoKind::Libc),
    sym(0x4005_6B4C, "snprintf", RomProtoKind::Libc),
    sym(0x4005_6C08, "sprintf", RomProtoKind::Libc),
    sym(0x4005_87D0, "sscanf", RomProtoKind::Libc),
    sym(0x4005_C07C, "ets_sha_enable", RomProtoKind::Crypto),
    sym(0x4005_C0A8, "ets_sha_disable", RomProtoKind::Crypto),
    sym(0x4005_C0D4, "ets_sha_init", RomProtoKind::Crypto),
    sym(0x4005_C104, "ets_sha_finish", RomProtoKind::Crypto),
    sym(0x4005_C2A0, "ets_sha_update", RomProtoKind::Crypto),
    sym(0x4005_C8CC, "ets_aes_enable", RomProtoKind::Crypto),
    sym(0x4005_C8F8, "ets_aes_disable", RomProtoKind::Crypto),
    sym(0x4005_CFEC, "crc32_le", RomProtoKind::Crypto),
    sym(0x4005_D024, "crc32_be", RomProtoKind::Crypto),
    sym(0x4005_D05C, "crc16_le", RomProtoKind::Crypto),
    sym(0x4005_D09C, "crc16_be", RomProtoKind::Crypto),
    sym(0x4005_D0E0, "crc8_le", RomProtoKind::Crypto),
    sym(0x4005_D114, "crc8_be", RomProtoKind::Crypto),
    sym(0x4006_32C8, "__mulsf3", RomProtoKind::Libgcc),
    sym(0x4006_358C, "__muldf3", RomProtoKind::Libgcc),
];

/// Verified ESP32-S2 (`chip_id = 0x0002`) mask-ROM symbols (95 entries).
const ESP32_S2_ROM_SYMBOLS: &[EspRomSymbol] = &[
    sym(0x4000_526C, "MD5Init", RomProtoKind::Crypto),
    sym(0x4000_528C, "MD5Update", RomProtoKind::Crypto),
    sym(0x4000_530C, "MD5Final", RomProtoKind::Crypto),
    sym(0x4000_5524, "__mulsf3", RomProtoKind::Libgcc),
    sym(0x4000_57E8, "__muldf3", RomProtoKind::Libgcc),
    sym(0x4000_78C8, "bzero", RomProtoKind::Libc),
    sym(0x4000_7BE4, "strcmp", RomProtoKind::Libc),
    sym(0x4000_7CFC, "strcpy", RomProtoKind::Libc),
    sym(0x4000_7E08, "strlen", RomProtoKind::Libc),
    sym(0x4000_7F20, "strncpy", RomProtoKind::Libc),
    sym(0x4000_8040, "strrchr", RomProtoKind::Libc),
    sym(0x4000_81B8, "__addsf3", RomProtoKind::Libgcc),
    sym(0x4000_82A0, "__subsf3", RomProtoKind::Libgcc),
    sym(0x4000_841C, "__divsf3", RomProtoKind::Libgcc),
    sym(0x4000_8660, "__adddf3", RomProtoKind::Libgcc),
    sym(0x4000_87B4, "__subdf3", RomProtoKind::Libgcc),
    sym(0x4000_8A24, "__divdf3", RomProtoKind::Libgcc),
    sym(0x4000_8B4C, "__fixdfsi", RomProtoKind::Libgcc),
    sym(0x4000_8C04, "__fixunsdfsi", RomProtoKind::Libgcc),
    sym(0x4000_8C64, "__truncdfsf2", RomProtoKind::Libgcc),
    sym(0x4000_8D08, "__extendsfdf2", RomProtoKind::Libgcc),
    sym(0x4000_D4CC, "ets_aes_enable", RomProtoKind::Crypto),
    sym(0x4000_D4F8, "ets_aes_disable", RomProtoKind::Crypto),
    sym(0x4000_D594, "ets_aes_setkey", RomProtoKind::Crypto),
    sym(0x4000_D610, "ets_aes_block", RomProtoKind::Crypto),
    sym(0x4000_D888, "ets_delay_us", RomProtoKind::Ets),
    sym(0x4000_D8A4, "ets_update_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_D8B0, "ets_get_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_E4A0, "ets_efuse_get_spiconfig", RomProtoKind::Ets),
    sym(0x4000_F168, "ets_intr_lock", RomProtoKind::Ets),
    sym(0x4000_F17C, "ets_intr_unlock", RomProtoKind::Ets),
    sym(0x4000_F1A4, "ets_isr_attach", RomProtoKind::Ets),
    sym(0x4000_F1B4, "ets_isr_mask", RomProtoKind::Ets),
    sym(0x4000_F1C0, "ets_isr_unmask", RomProtoKind::Ets),
    sym(0x4000_F25C, "ets_set_user_start", RomProtoKind::Ets),
    sym(0x4000_FEB0, "ets_install_putc1", RomProtoKind::Ets),
    sym(0x4000_FEC0, "ets_install_uart_printf", RomProtoKind::Ets),
    sym(0x4000_FED0, "ets_install_putc2", RomProtoKind::Ets),
    sym(0x4000_FEE0, "ets_printf", RomProtoKind::Ets),
    sym(0x4000_FF58, "rtc_get_reset_reason", RomProtoKind::Rtc),
    sym(0x4001_0068, "software_reset", RomProtoKind::Rtc),
    sym(0x4001_0080, "software_reset_cpu", RomProtoKind::Rtc),
    sym(0x4001_0788, "ets_sha_enable", RomProtoKind::Crypto),
    sym(0x4001_07B4, "ets_sha_disable", RomProtoKind::Crypto),
    sym(0x4001_07E0, "ets_sha_init", RomProtoKind::Crypto),
    sym(0x4001_09F8, "ets_sha_update", RomProtoKind::Crypto),
    sym(0x4001_0AB8, "ets_sha_finish", RomProtoKind::Crypto),
    sym(0x4001_19DC, "crc32_le", RomProtoKind::Crypto),
    sym(0x4001_1A10, "crc16_le", RomProtoKind::Crypto),
    sym(0x4001_1A4C, "crc8_le", RomProtoKind::Crypto),
    sym(0x4001_2890, "uartAttach", RomProtoKind::Uart),
    sym(0x4001_2984, "uart_div_modify", RomProtoKind::Uart),
    sym(0x4001_2B10, "uart_tx_one_char", RomProtoKind::Uart),
    sym(0x4001_2B40, "uart_tx_flush", RomProtoKind::Uart),
    sym(0x4001_2BF0, "uart_rx_one_char", RomProtoKind::Uart),
    sym(0x4001_6E88, "SPIUnlock", RomProtoKind::SpiFlash),
    sym(0x4001_6ED4, "SPILock", RomProtoKind::SpiFlash),
    sym(0x4001_70EC, "SPIEraseChip", RomProtoKind::SpiFlash),
    sym(0x4001_710C, "SPIEraseBlock", RomProtoKind::SpiFlash),
    sym(0x4001_716C, "SPIEraseSector", RomProtoKind::SpiFlash),
    sym(0x4001_71CC, "SPIWrite", RomProtoKind::SpiFlash),
    sym(0x4001_728C, "SPIRead", RomProtoKind::SpiFlash),
    sym(0x4001_7500, "SPIParamCfg", RomProtoKind::SpiFlash),
    sym(0x4001_82E4, "Cache_Invalidate_Addr", RomProtoKind::Cache),
    sym(0x4001_83C8, "Cache_WriteBack_Addr", RomProtoKind::Cache),
    sym(
        0x4001_8420,
        "Cache_Invalidate_ICache_All",
        RomProtoKind::Cache,
    ),
    sym(
        0x4001_842C,
        "Cache_Invalidate_DCache_All",
        RomProtoKind::Cache,
    ),
    sym(0x4001_8444, "Cache_WriteBack_All", RomProtoKind::Cache),
    sym(0x4001_8CA4, "Cache_Suspend_ICache", RomProtoKind::Cache),
    sym(0x4001_8CDC, "Cache_Resume_ICache", RomProtoKind::Cache),
    sym(0x4001_8D04, "Cache_Suspend_DCache", RomProtoKind::Cache),
    sym(0x4001_8D3C, "Cache_Resume_DCache", RomProtoKind::Cache),
    sym(0x4001_8DF4, "Cache_Ibus_MMU_Set", RomProtoKind::Cache),
    sym(0x4001_8EB0, "Cache_Dbus_MMU_Set", RomProtoKind::Cache),
    sym(0x4001_AB24, "memchr", RomProtoKind::Libc),
    sym(0x4001_AB40, "memcmp", RomProtoKind::Libc),
    sym(0x4001_ABA8, "memcpy", RomProtoKind::Libc),
    sym(0x4001_ACB0, "memmove", RomProtoKind::Libc),
    sym(0x4001_AD3C, "memset", RomProtoKind::Libc),
    sym(0x4001_AD90, "strcat", RomProtoKind::Libc),
    sym(0x4001_ADB0, "strchr", RomProtoKind::Libc),
    sym(0x4001_AE34, "strncat", RomProtoKind::Libc),
    sym(0x4001_AE64, "strncmp", RomProtoKind::Libc),
    sym(0x4001_AE9C, "strnlen", RomProtoKind::Libc),
    sym(0x4001_AEE8, "strstr", RomProtoKind::Libc),
    sym(0x4001_AFA0, "__divsi3", RomProtoKind::Libgcc),
    sym(0x4001_AFA8, "__modsi3", RomProtoKind::Libgcc),
    sym(0x4001_AFB0, "__udivsi3", RomProtoKind::Libgcc),
    sym(0x4001_AFB8, "__umodsi3", RomProtoKind::Libgcc),
    sym(0x4001_B120, "__floatunsidf", RomProtoKind::Libgcc),
    sym(0x4001_B12C, "__floatsidf", RomProtoKind::Libgcc),
    sym(0x4001_B26C, "__divdi3", RomProtoKind::Libgcc),
    sym(0x4001_B534, "__moddi3", RomProtoKind::Libgcc),
    sym(0x4001_B7DC, "__udivdi3", RomProtoKind::Libgcc),
    sym(0x4001_BA60, "__umoddi3", RomProtoKind::Libgcc),
];

/// Verified ESP32-S3 (`chip_id = 0x0009`) mask-ROM symbols (105 entries).
const ESP32_S3_ROM_SYMBOLS: &[EspRomSymbol] = &[
    sym(0x4000_057C, "rtc_get_reset_reason", RomProtoKind::Rtc),
    sym(0x4000_05D0, "ets_printf", RomProtoKind::Ets),
    sym(0x4000_05DC, "ets_install_putc1", RomProtoKind::Ets),
    sym(0x4000_05E8, "ets_install_uart_printf", RomProtoKind::Ets),
    sym(0x4000_05F4, "ets_install_putc2", RomProtoKind::Ets),
    sym(0x4000_0600, "ets_delay_us", RomProtoKind::Ets),
    sym(0x4000_0648, "uart_tx_one_char", RomProtoKind::Uart),
    sym(0x4000_0660, "uart_rx_one_char", RomProtoKind::Uart),
    sym(0x4000_0684, "uartAttach", RomProtoKind::Uart),
    sym(0x4000_0690, "uart_tx_flush", RomProtoKind::Uart),
    sym(0x4000_06A8, "uart_div_modify", RomProtoKind::Uart),
    sym(0x4000_06D8, "software_reset", RomProtoKind::Rtc),
    sym(0x4000_06E4, "software_reset_cpu", RomProtoKind::Rtc),
    sym(0x4000_0720, "ets_set_appcpu_boot_addr", RomProtoKind::Ets),
    sym(0x4000_0780, "ets_set_user_start", RomProtoKind::Ets),
    sym(
        0x4000_09FC,
        "esp_rom_spiflash_erase_sector",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_0A08,
        "esp_rom_spiflash_erase_block",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_0A14,
        "esp_rom_spiflash_write",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_0A20, "esp_rom_spiflash_read", RomProtoKind::SpiFlash),
    sym(
        0x4000_0A2C,
        "esp_rom_spiflash_unlock",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_0AEC, "spi_flash_attach", RomProtoKind::SpiFlash),
    sym(0x4000_0C78, "SPILock", RomProtoKind::SpiFlash),
    sym(0x4000_11E8, "memset", RomProtoKind::Libc),
    sym(0x4000_11F4, "memcpy", RomProtoKind::Libc),
    sym(0x4000_1200, "memmove", RomProtoKind::Libc),
    sym(0x4000_120C, "memcmp", RomProtoKind::Libc),
    sym(0x4000_1218, "strcpy", RomProtoKind::Libc),
    sym(0x4000_1224, "strncpy", RomProtoKind::Libc),
    sym(0x4000_1230, "strcmp", RomProtoKind::Libc),
    sym(0x4000_123C, "strncmp", RomProtoKind::Libc),
    sym(0x4000_1248, "strlen", RomProtoKind::Libc),
    sym(0x4000_1254, "strstr", RomProtoKind::Libc),
    sym(0x4000_1260, "bzero", RomProtoKind::Libc),
    sym(0x4000_1344, "memchr", RomProtoKind::Libc),
    sym(0x4000_135C, "strcasecmp", RomProtoKind::Libc),
    sym(0x4000_1374, "strcat", RomProtoKind::Libc),
    sym(0x4000_138C, "strchr", RomProtoKind::Libc),
    sym(0x4000_13D4, "strncasecmp", RomProtoKind::Libc),
    sym(0x4000_13E0, "strncat", RomProtoKind::Libc),
    sym(0x4000_13F8, "strnlen", RomProtoKind::Libc),
    sym(0x4000_1404, "strrchr", RomProtoKind::Libc),
    sym(0x4000_14D0, "atoi", RomProtoKind::Libc),
    sym(0x4000_14E8, "strtol", RomProtoKind::Libc),
    sym(0x4000_14F4, "strtoul", RomProtoKind::Libc),
    sym(0x4000_15D8, "printf", RomProtoKind::Libc),
    sym(0x4000_16B0, "Cache_Invalidate_Addr", RomProtoKind::Cache),
    sym(
        0x4000_16D4,
        "Cache_Invalidate_ICache_All",
        RomProtoKind::Cache,
    ),
    sym(
        0x4000_16E0,
        "Cache_Invalidate_DCache_All",
        RomProtoKind::Cache,
    ),
    sym(0x4000_16F8, "Cache_WriteBack_All", RomProtoKind::Cache),
    sym(0x4000_18A8, "Cache_Resume_ICache", RomProtoKind::Cache),
    sym(0x4000_18C0, "Cache_Resume_DCache", RomProtoKind::Cache),
    sym(0x4000_1914, "Cache_Set_IDROM_MMU_Size", RomProtoKind::Cache),
    sym(0x4000_1950, "Cache_Set_IDROM_MMU_Info", RomProtoKind::Cache),
    sym(0x4000_19A4, "Cache_Ibus_MMU_Set", RomProtoKind::Cache),
    sym(0x4000_19B0, "Cache_Dbus_MMU_Set", RomProtoKind::Cache),
    sym(
        0x4000_1A1C,
        "rom_config_instruction_cache_mode",
        RomProtoKind::Cache,
    ),
    sym(
        0x4000_1A28,
        "rom_config_data_cache_mode",
        RomProtoKind::Cache,
    ),
    sym(0x4000_1A40, "ets_get_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_1A4C, "ets_update_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_1B60, "ets_intr_lock", RomProtoKind::Ets),
    sym(0x4000_1B6C, "ets_intr_unlock", RomProtoKind::Ets),
    sym(0x4000_1B78, "ets_isr_attach", RomProtoKind::Ets),
    sym(0x4000_1B84, "ets_isr_mask", RomProtoKind::Ets),
    sym(0x4000_1B90, "ets_isr_unmask", RomProtoKind::Ets),
    sym(0x4000_1C5C, "MD5Init", RomProtoKind::Crypto),
    sym(0x4000_1C68, "MD5Update", RomProtoKind::Crypto),
    sym(0x4000_1C74, "MD5Final", RomProtoKind::Crypto),
    sym(0x4000_1C98, "crc32_le", RomProtoKind::Crypto),
    sym(0x4000_1CA4, "crc32_be", RomProtoKind::Crypto),
    sym(0x4000_1CB0, "crc16_le", RomProtoKind::Crypto),
    sym(0x4000_1CBC, "crc16_be", RomProtoKind::Crypto),
    sym(0x4000_1CC8, "crc8_le", RomProtoKind::Crypto),
    sym(0x4000_1CD4, "crc8_be", RomProtoKind::Crypto),
    sym(0x4000_1CEC, "ets_sha_enable", RomProtoKind::Crypto),
    sym(0x4000_1CF8, "ets_sha_disable", RomProtoKind::Crypto),
    sym(0x4000_1D10, "ets_sha_init", RomProtoKind::Crypto),
    sym(0x4000_1D34, "ets_sha_update", RomProtoKind::Crypto),
    sym(0x4000_1D40, "ets_sha_finish", RomProtoKind::Crypto),
    sym(0x4000_1DA0, "ets_aes_enable", RomProtoKind::Crypto),
    sym(0x4000_1DAC, "ets_aes_disable", RomProtoKind::Crypto),
    sym(0x4000_1DB8, "ets_aes_setkey", RomProtoKind::Crypto),
    sym(0x4000_1DC4, "ets_aes_block", RomProtoKind::Crypto),
    sym(0x4000_1F74, "ets_efuse_get_spiconfig", RomProtoKind::Ets),
    sym(0x4000_2184, "__adddf3", RomProtoKind::Libgcc),
    sym(0x4000_2190, "__addsf3", RomProtoKind::Libgcc),
    sym(0x4000_2250, "__divdf3", RomProtoKind::Libgcc),
    sym(0x4000_225C, "__divdi3", RomProtoKind::Libgcc),
    sym(0x4000_2274, "__divsf3", RomProtoKind::Libgcc),
    sym(0x4000_2280, "__divsi3", RomProtoKind::Libgcc),
    sym(0x4000_22A4, "__extendsfdf2", RomProtoKind::Libgcc),
    sym(0x4000_22D4, "__fixdfsi", RomProtoKind::Libgcc),
    sym(0x4000_22F8, "__fixunsdfsi", RomProtoKind::Libgcc),
    sym(0x4000_2334, "__floatsidf", RomProtoKind::Libgcc),
    sym(0x4000_2364, "__floatunsidf", RomProtoKind::Libgcc),
    sym(0x4000_23F4, "__moddi3", RomProtoKind::Libgcc),
    sym(0x4000_2400, "__modsi3", RomProtoKind::Libgcc),
    sym(0x4000_2418, "__muldf3", RomProtoKind::Libgcc),
    sym(0x4000_243C, "__mulsf3", RomProtoKind::Libgcc),
    sym(0x4000_24FC, "__subdf3", RomProtoKind::Libgcc),
    sym(0x4000_2508, "__subsf3", RomProtoKind::Libgcc),
    sym(0x4000_252C, "__truncdfsf2", RomProtoKind::Libgcc),
    sym(0x4000_2544, "__udivdi3", RomProtoKind::Libgcc),
    sym(0x4000_255C, "__udivsi3", RomProtoKind::Libgcc),
    sym(0x4000_2574, "__umoddi3", RomProtoKind::Libgcc),
    sym(0x4000_2580, "__umodsi3", RomProtoKind::Libgcc),
];

/// Verified ESP32-C3 (`chip_id = 0x0005`) mask-ROM symbols (98 entries).
const ESP32_C3_ROM_SYMBOLS: &[EspRomSymbol] = &[
    sym(0x4000_0018, "rtc_get_reset_reason", RomProtoKind::Rtc),
    sym(0x4000_0024, "rtc_get_wakeup_cause", RomProtoKind::Rtc),
    sym(0x4000_0040, "ets_printf", RomProtoKind::Ets),
    sym(0x4000_0044, "ets_install_putc1", RomProtoKind::Ets),
    sym(0x4000_0048, "ets_install_uart_printf", RomProtoKind::Ets),
    sym(0x4000_004C, "ets_install_putc2", RomProtoKind::Ets),
    sym(0x4000_0050, "ets_delay_us", RomProtoKind::Ets),
    sym(0x4000_0068, "uart_tx_one_char", RomProtoKind::Uart),
    sym(0x4000_0070, "uart_rx_one_char", RomProtoKind::Uart),
    sym(0x4000_007C, "uartAttach", RomProtoKind::Uart),
    sym(0x4000_0080, "uart_tx_flush", RomProtoKind::Uart),
    sym(0x4000_0088, "uart_div_modify", RomProtoKind::Uart),
    sym(0x4000_0090, "software_reset", RomProtoKind::Rtc),
    sym(0x4000_0094, "software_reset_cpu", RomProtoKind::Rtc),
    sym(0x4000_00BC, "ets_set_user_start", RomProtoKind::Ets),
    sym(
        0x4000_0124,
        "esp_rom_spiflash_erase_block",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_0128,
        "esp_rom_spiflash_erase_sector",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_012C,
        "esp_rom_spiflash_write",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_0130, "esp_rom_spiflash_read", RomProtoKind::SpiFlash),
    sym(
        0x4000_0140,
        "esp_rom_spiflash_unlock",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_01E8, "SPILock", RomProtoKind::SpiFlash),
    sym(0x4000_0354, "memset", RomProtoKind::Libc),
    sym(0x4000_0374, "strlen", RomProtoKind::Libc),
    sym(0x4000_0378, "strstr", RomProtoKind::Libc),
    sym(0x4000_037C, "bzero", RomProtoKind::Libc),
    sym(0x4000_03C8, "memchr", RomProtoKind::Libc),
    sym(0x4000_03D0, "strcasecmp", RomProtoKind::Libc),
    sym(0x4000_03D8, "strcat", RomProtoKind::Libc),
    sym(0x4000_03E0, "strchr", RomProtoKind::Libc),
    sym(0x4000_03F8, "strncasecmp", RomProtoKind::Libc),
    sym(0x4000_03FC, "strncat", RomProtoKind::Libc),
    sym(0x4000_0404, "strnlen", RomProtoKind::Libc),
    sym(0x4000_0408, "strrchr", RomProtoKind::Libc),
    sym(0x4000_044C, "atoi", RomProtoKind::Libc),
    sym(0x4000_0454, "strtol", RomProtoKind::Libc),
    sym(0x4000_0458, "strtoul", RomProtoKind::Libc),
    sym(0x4000_04D4, "Cache_Invalidate_Addr", RomProtoKind::Cache),
    sym(
        0x4000_04D8,
        "Cache_Invalidate_ICache_All",
        RomProtoKind::Cache,
    ),
    sym(0x4000_051C, "Cache_Disable_ICache", RomProtoKind::Cache),
    sym(0x4000_0520, "Cache_Enable_ICache", RomProtoKind::Cache),
    sym(0x4000_0524, "Cache_Suspend_ICache", RomProtoKind::Cache),
    sym(0x4000_0528, "Cache_Resume_ICache", RomProtoKind::Cache),
    sym(0x4000_0548, "Cache_Set_IDROM_MMU_Size", RomProtoKind::Cache),
    sym(0x4000_055C, "Cache_MMU_Init", RomProtoKind::Cache),
    sym(0x4000_0560, "Cache_Ibus_MMU_Set", RomProtoKind::Cache),
    sym(0x4000_0564, "Cache_Dbus_MMU_Set", RomProtoKind::Cache),
    sym(0x4000_0584, "ets_get_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_0588, "ets_update_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_05F8, "ets_intr_lock", RomProtoKind::Ets),
    sym(0x4000_05FC, "ets_intr_unlock", RomProtoKind::Ets),
    sym(0x4000_0604, "ets_isr_attach", RomProtoKind::Ets),
    sym(0x4000_0608, "ets_isr_mask", RomProtoKind::Ets),
    sym(0x4000_060C, "ets_isr_unmask", RomProtoKind::Ets),
    sym(0x4000_0614, "MD5Init", RomProtoKind::Crypto),
    sym(0x4000_0618, "MD5Update", RomProtoKind::Crypto),
    sym(0x4000_061C, "MD5Final", RomProtoKind::Crypto),
    sym(0x4000_0628, "crc32_le", RomProtoKind::Crypto),
    sym(0x4000_062C, "crc32_be", RomProtoKind::Crypto),
    sym(0x4000_0630, "crc16_le", RomProtoKind::Crypto),
    sym(0x4000_0634, "crc16_be", RomProtoKind::Crypto),
    sym(0x4000_0638, "crc8_le", RomProtoKind::Crypto),
    sym(0x4000_063C, "crc8_be", RomProtoKind::Crypto),
    sym(0x4000_0644, "ets_sha_enable", RomProtoKind::Crypto),
    sym(0x4000_0648, "ets_sha_disable", RomProtoKind::Crypto),
    sym(0x4000_0650, "ets_sha_init", RomProtoKind::Crypto),
    sym(0x4000_065C, "ets_sha_update", RomProtoKind::Crypto),
    sym(0x4000_0660, "ets_sha_finish", RomProtoKind::Crypto),
    sym(0x4000_0680, "ets_aes_enable", RomProtoKind::Crypto),
    sym(0x4000_0684, "ets_aes_disable", RomProtoKind::Crypto),
    sym(0x4000_0688, "ets_aes_setkey", RomProtoKind::Crypto),
    sym(0x4000_068C, "ets_aes_block", RomProtoKind::Crypto),
    sym(0x4000_071C, "ets_efuse_get_spiconfig", RomProtoKind::Ets),
    sym(0x4000_076C, "__adddf3", RomProtoKind::Libgcc),
    sym(0x4000_0770, "__addsf3", RomProtoKind::Libgcc),
    sym(0x4000_077C, "__ashldi3", RomProtoKind::Libgcc),
    sym(0x4000_0780, "__ashrdi3", RomProtoKind::Libgcc),
    sym(0x4000_07B0, "__divdf3", RomProtoKind::Libgcc),
    sym(0x4000_07B4, "__divdi3", RomProtoKind::Libgcc),
    sym(0x4000_07BC, "__divsf3", RomProtoKind::Libgcc),
    sym(0x4000_07C0, "__divsi3", RomProtoKind::Libgcc),
    sym(0x4000_07CC, "__extendsfdf2", RomProtoKind::Libgcc),
    sym(0x4000_07DC, "__fixdfsi", RomProtoKind::Libgcc),
    sym(0x4000_07E8, "__fixunsdfsi", RomProtoKind::Libgcc),
    sym(0x4000_07FC, "__floatsidf", RomProtoKind::Libgcc),
    sym(0x4000_080C, "__floatunsidf", RomProtoKind::Libgcc),
    sym(0x4000_0830, "__lshrdi3", RomProtoKind::Libgcc),
    sym(0x4000_083C, "__moddi3", RomProtoKind::Libgcc),
    sym(0x4000_0840, "__modsi3", RomProtoKind::Libgcc),
    sym(0x4000_0848, "__muldf3", RomProtoKind::Libgcc),
    sym(0x4000_084C, "__muldi3", RomProtoKind::Libgcc),
    sym(0x4000_0854, "__mulsf3", RomProtoKind::Libgcc),
    sym(0x4000_0894, "__subdf3", RomProtoKind::Libgcc),
    sym(0x4000_0898, "__subsf3", RomProtoKind::Libgcc),
    sym(0x4000_08A4, "__truncdfsf2", RomProtoKind::Libgcc),
    sym(0x4000_08AC, "__udivdi3", RomProtoKind::Libgcc),
    sym(0x4000_08B4, "__udivsi3", RomProtoKind::Libgcc),
    sym(0x4000_08BC, "__umoddi3", RomProtoKind::Libgcc),
    sym(0x4000_08C0, "__umodsi3", RomProtoKind::Libgcc),
];

/// Verified ESP32-C6 (`chip_id = 0x000D`) mask-ROM symbols (96 entries).
const ESP32_C6_ROM_SYMBOLS: &[EspRomSymbol] = &[
    sym(0x4000_0018, "rtc_get_reset_reason", RomProtoKind::Rtc),
    sym(0x4000_0020, "rtc_get_wakeup_cause", RomProtoKind::Rtc),
    sym(0x4000_0028, "ets_printf", RomProtoKind::Ets),
    sym(0x4000_002C, "ets_install_putc1", RomProtoKind::Ets),
    sym(0x4000_0030, "ets_install_putc2", RomProtoKind::Ets),
    sym(0x4000_0034, "ets_install_uart_printf", RomProtoKind::Ets),
    sym(0x4000_0040, "ets_delay_us", RomProtoKind::Ets),
    sym(0x4000_0044, "ets_get_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_0048, "ets_update_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_0058, "uart_tx_one_char", RomProtoKind::Uart),
    sym(0x4000_0060, "uart_rx_one_char", RomProtoKind::Uart),
    sym(0x4000_0070, "uartAttach", RomProtoKind::Uart),
    sym(0x4000_0074, "uart_tx_flush", RomProtoKind::Uart),
    sym(0x4000_007C, "uart_div_modify", RomProtoKind::Uart),
    sym(0x4000_0090, "software_reset", RomProtoKind::Rtc),
    sym(0x4000_0094, "software_reset_cpu", RomProtoKind::Rtc),
    sym(0x4000_00C4, "ets_set_user_start", RomProtoKind::Ets),
    sym(
        0x4000_0144,
        "esp_rom_spiflash_erase_sector",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_0148,
        "esp_rom_spiflash_erase_block",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_014C,
        "esp_rom_spiflash_write",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_0150, "esp_rom_spiflash_read", RomProtoKind::SpiFlash),
    sym(
        0x4000_0154,
        "esp_rom_spiflash_unlock",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_019C, "SPILock", RomProtoKind::SpiFlash),
    sym(0x4000_01DC, "spi_flash_attach", RomProtoKind::SpiFlash),
    sym(0x4000_04A8, "memset", RomProtoKind::Libc),
    sym(0x4000_04C8, "strlen", RomProtoKind::Libc),
    sym(0x4000_04CC, "strstr", RomProtoKind::Libc),
    sym(0x4000_04D0, "bzero", RomProtoKind::Libc),
    sym(0x4000_051C, "memchr", RomProtoKind::Libc),
    sym(0x4000_0524, "strcasecmp", RomProtoKind::Libc),
    sym(0x4000_052C, "strcat", RomProtoKind::Libc),
    sym(0x4000_0534, "strchr", RomProtoKind::Libc),
    sym(0x4000_054C, "strncasecmp", RomProtoKind::Libc),
    sym(0x4000_0550, "strncat", RomProtoKind::Libc),
    sym(0x4000_0558, "strnlen", RomProtoKind::Libc),
    sym(0x4000_055C, "strrchr", RomProtoKind::Libc),
    sym(0x4000_05A0, "atoi", RomProtoKind::Libc),
    sym(0x4000_05A8, "strtol", RomProtoKind::Libc),
    sym(0x4000_05AC, "strtoul", RomProtoKind::Libc),
    sym(0x4000_0648, "Cache_Invalidate_Addr", RomProtoKind::Cache),
    sym(
        0x4000_064C,
        "Cache_Invalidate_ICache_All",
        RomProtoKind::Cache,
    ),
    sym(0x4000_0690, "Cache_Disable_ICache", RomProtoKind::Cache),
    sym(0x4000_0694, "Cache_Enable_ICache", RomProtoKind::Cache),
    sym(0x4000_0698, "Cache_Suspend_ICache", RomProtoKind::Cache),
    sym(0x4000_069C, "Cache_Resume_ICache", RomProtoKind::Cache),
    sym(0x4000_06A8, "Cache_Set_IDROM_MMU_Size", RomProtoKind::Cache),
    sym(0x4000_06B4, "Cache_MMU_Init", RomProtoKind::Cache),
    sym(0x4000_0734, "ets_intr_lock", RomProtoKind::Ets),
    sym(0x4000_0738, "ets_intr_unlock", RomProtoKind::Ets),
    sym(0x4000_073C, "ets_isr_attach", RomProtoKind::Ets),
    sym(0x4000_0740, "ets_isr_mask", RomProtoKind::Ets),
    sym(0x4000_0744, "ets_isr_unmask", RomProtoKind::Ets),
    sym(0x4000_074C, "MD5Init", RomProtoKind::Crypto),
    sym(0x4000_0750, "MD5Update", RomProtoKind::Crypto),
    sym(0x4000_0754, "MD5Final", RomProtoKind::Crypto),
    sym(0x4000_0758, "crc32_le", RomProtoKind::Crypto),
    sym(0x4000_075C, "crc16_le", RomProtoKind::Crypto),
    sym(0x4000_0760, "crc8_le", RomProtoKind::Crypto),
    sym(0x4000_0764, "crc32_be", RomProtoKind::Crypto),
    sym(0x4000_0768, "crc16_be", RomProtoKind::Crypto),
    sym(0x4000_076C, "crc8_be", RomProtoKind::Crypto),
    sym(0x4000_0774, "ets_sha_enable", RomProtoKind::Crypto),
    sym(0x4000_0778, "ets_sha_disable", RomProtoKind::Crypto),
    sym(0x4000_0780, "ets_sha_init", RomProtoKind::Crypto),
    sym(0x4000_078C, "ets_sha_update", RomProtoKind::Crypto),
    sym(0x4000_0790, "ets_sha_finish", RomProtoKind::Crypto),
    sym(0x4000_07B0, "ets_aes_enable", RomProtoKind::Crypto),
    sym(0x4000_07B4, "ets_aes_disable", RomProtoKind::Crypto),
    sym(0x4000_07B8, "ets_aes_setkey", RomProtoKind::Crypto),
    sym(0x4000_07BC, "ets_aes_block", RomProtoKind::Crypto),
    sym(0x4000_088C, "__adddf3", RomProtoKind::Libgcc),
    sym(0x4000_0890, "__addsf3", RomProtoKind::Libgcc),
    sym(0x4000_089C, "__ashldi3", RomProtoKind::Libgcc),
    sym(0x4000_08A0, "__ashrdi3", RomProtoKind::Libgcc),
    sym(0x4000_08D0, "__divdf3", RomProtoKind::Libgcc),
    sym(0x4000_08D4, "__divdi3", RomProtoKind::Libgcc),
    sym(0x4000_08DC, "__divsf3", RomProtoKind::Libgcc),
    sym(0x4000_08E0, "__divsi3", RomProtoKind::Libgcc),
    sym(0x4000_08EC, "__extendsfdf2", RomProtoKind::Libgcc),
    sym(0x4000_08FC, "__fixdfsi", RomProtoKind::Libgcc),
    sym(0x4000_0908, "__fixunsdfsi", RomProtoKind::Libgcc),
    sym(0x4000_091C, "__floatsidf", RomProtoKind::Libgcc),
    sym(0x4000_092C, "__floatunsidf", RomProtoKind::Libgcc),
    sym(0x4000_0950, "__lshrdi3", RomProtoKind::Libgcc),
    sym(0x4000_095C, "__moddi3", RomProtoKind::Libgcc),
    sym(0x4000_0960, "__modsi3", RomProtoKind::Libgcc),
    sym(0x4000_0968, "__muldf3", RomProtoKind::Libgcc),
    sym(0x4000_096C, "__muldi3", RomProtoKind::Libgcc),
    sym(0x4000_0974, "__mulsf3", RomProtoKind::Libgcc),
    sym(0x4000_09B4, "__subdf3", RomProtoKind::Libgcc),
    sym(0x4000_09B8, "__subsf3", RomProtoKind::Libgcc),
    sym(0x4000_09C4, "__truncdfsf2", RomProtoKind::Libgcc),
    sym(0x4000_09CC, "__udivdi3", RomProtoKind::Libgcc),
    sym(0x4000_09D4, "__udivsi3", RomProtoKind::Libgcc),
    sym(0x4000_09DC, "__umoddi3", RomProtoKind::Libgcc),
    sym(0x4000_09E0, "__umodsi3", RomProtoKind::Libgcc),
];

/// Verified ESP32-H2 (`chip_id = 0x0010`) mask-ROM symbols (96 entries).
const ESP32_H2_ROM_SYMBOLS: &[EspRomSymbol] = &[
    sym(0x4000_0018, "rtc_get_reset_reason", RomProtoKind::Rtc),
    sym(0x4000_0020, "rtc_get_wakeup_cause", RomProtoKind::Rtc),
    sym(0x4000_0028, "ets_printf", RomProtoKind::Ets),
    sym(0x4000_002C, "ets_install_putc1", RomProtoKind::Ets),
    sym(0x4000_0030, "ets_install_putc2", RomProtoKind::Ets),
    sym(0x4000_0034, "ets_install_uart_printf", RomProtoKind::Ets),
    sym(0x4000_0040, "ets_delay_us", RomProtoKind::Ets),
    sym(0x4000_0044, "ets_get_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_0048, "ets_update_cpu_frequency", RomProtoKind::Ets),
    sym(0x4000_0058, "uart_tx_one_char", RomProtoKind::Uart),
    sym(0x4000_0060, "uart_rx_one_char", RomProtoKind::Uart),
    sym(0x4000_0070, "uartAttach", RomProtoKind::Uart),
    sym(0x4000_0074, "uart_tx_flush", RomProtoKind::Uart),
    sym(0x4000_007C, "uart_div_modify", RomProtoKind::Uart),
    sym(0x4000_0090, "software_reset", RomProtoKind::Rtc),
    sym(0x4000_0094, "software_reset_cpu", RomProtoKind::Rtc),
    sym(0x4000_00C4, "ets_set_user_start", RomProtoKind::Ets),
    sym(
        0x4000_013C,
        "esp_rom_spiflash_erase_sector",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_0140,
        "esp_rom_spiflash_erase_block",
        RomProtoKind::SpiFlash,
    ),
    sym(
        0x4000_0144,
        "esp_rom_spiflash_write",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_0148, "esp_rom_spiflash_read", RomProtoKind::SpiFlash),
    sym(
        0x4000_014C,
        "esp_rom_spiflash_unlock",
        RomProtoKind::SpiFlash,
    ),
    sym(0x4000_0194, "SPILock", RomProtoKind::SpiFlash),
    sym(0x4000_01D4, "spi_flash_attach", RomProtoKind::SpiFlash),
    sym(0x4000_04A0, "memset", RomProtoKind::Libc),
    sym(0x4000_04C0, "strlen", RomProtoKind::Libc),
    sym(0x4000_04C4, "strstr", RomProtoKind::Libc),
    sym(0x4000_04C8, "bzero", RomProtoKind::Libc),
    sym(0x4000_0514, "memchr", RomProtoKind::Libc),
    sym(0x4000_051C, "strcasecmp", RomProtoKind::Libc),
    sym(0x4000_0524, "strcat", RomProtoKind::Libc),
    sym(0x4000_052C, "strchr", RomProtoKind::Libc),
    sym(0x4000_0544, "strncasecmp", RomProtoKind::Libc),
    sym(0x4000_0548, "strncat", RomProtoKind::Libc),
    sym(0x4000_0550, "strnlen", RomProtoKind::Libc),
    sym(0x4000_0554, "strrchr", RomProtoKind::Libc),
    sym(0x4000_0598, "atoi", RomProtoKind::Libc),
    sym(0x4000_05A0, "strtol", RomProtoKind::Libc),
    sym(0x4000_05A4, "strtoul", RomProtoKind::Libc),
    sym(0x4000_061C, "Cache_Invalidate_Addr", RomProtoKind::Cache),
    sym(
        0x4000_0620,
        "Cache_Invalidate_ICache_All",
        RomProtoKind::Cache,
    ),
    sym(0x4000_0664, "Cache_Disable_ICache", RomProtoKind::Cache),
    sym(0x4000_0668, "Cache_Enable_ICache", RomProtoKind::Cache),
    sym(0x4000_066C, "Cache_Suspend_ICache", RomProtoKind::Cache),
    sym(0x4000_0670, "Cache_Resume_ICache", RomProtoKind::Cache),
    sym(0x4000_067C, "Cache_Set_IDROM_MMU_Size", RomProtoKind::Cache),
    sym(0x4000_0688, "Cache_MMU_Init", RomProtoKind::Cache),
    sym(0x4000_0700, "ets_intr_lock", RomProtoKind::Ets),
    sym(0x4000_0704, "ets_intr_unlock", RomProtoKind::Ets),
    sym(0x4000_0708, "ets_isr_attach", RomProtoKind::Ets),
    sym(0x4000_070C, "ets_isr_mask", RomProtoKind::Ets),
    sym(0x4000_0710, "ets_isr_unmask", RomProtoKind::Ets),
    sym(0x4000_0718, "MD5Init", RomProtoKind::Crypto),
    sym(0x4000_071C, "MD5Update", RomProtoKind::Crypto),
    sym(0x4000_0720, "MD5Final", RomProtoKind::Crypto),
    sym(0x4000_0724, "crc32_le", RomProtoKind::Crypto),
    sym(0x4000_0728, "crc16_le", RomProtoKind::Crypto),
    sym(0x4000_072C, "crc8_le", RomProtoKind::Crypto),
    sym(0x4000_0730, "crc32_be", RomProtoKind::Crypto),
    sym(0x4000_0734, "crc16_be", RomProtoKind::Crypto),
    sym(0x4000_0738, "crc8_be", RomProtoKind::Crypto),
    sym(0x4000_0740, "ets_sha_enable", RomProtoKind::Crypto),
    sym(0x4000_0744, "ets_sha_disable", RomProtoKind::Crypto),
    sym(0x4000_074C, "ets_sha_init", RomProtoKind::Crypto),
    sym(0x4000_0758, "ets_sha_update", RomProtoKind::Crypto),
    sym(0x4000_075C, "ets_sha_finish", RomProtoKind::Crypto),
    sym(0x4000_077C, "ets_aes_enable", RomProtoKind::Crypto),
    sym(0x4000_0780, "ets_aes_disable", RomProtoKind::Crypto),
    sym(0x4000_0784, "ets_aes_setkey", RomProtoKind::Crypto),
    sym(0x4000_0788, "ets_aes_block", RomProtoKind::Crypto),
    sym(0x4000_0858, "__adddf3", RomProtoKind::Libgcc),
    sym(0x4000_085C, "__addsf3", RomProtoKind::Libgcc),
    sym(0x4000_0868, "__ashldi3", RomProtoKind::Libgcc),
    sym(0x4000_086C, "__ashrdi3", RomProtoKind::Libgcc),
    sym(0x4000_089C, "__divdf3", RomProtoKind::Libgcc),
    sym(0x4000_08A0, "__divdi3", RomProtoKind::Libgcc),
    sym(0x4000_08A8, "__divsf3", RomProtoKind::Libgcc),
    sym(0x4000_08AC, "__divsi3", RomProtoKind::Libgcc),
    sym(0x4000_08B8, "__extendsfdf2", RomProtoKind::Libgcc),
    sym(0x4000_08C8, "__fixdfsi", RomProtoKind::Libgcc),
    sym(0x4000_08D4, "__fixunsdfsi", RomProtoKind::Libgcc),
    sym(0x4000_08E8, "__floatsidf", RomProtoKind::Libgcc),
    sym(0x4000_08F8, "__floatunsidf", RomProtoKind::Libgcc),
    sym(0x4000_091C, "__lshrdi3", RomProtoKind::Libgcc),
    sym(0x4000_0928, "__moddi3", RomProtoKind::Libgcc),
    sym(0x4000_092C, "__modsi3", RomProtoKind::Libgcc),
    sym(0x4000_0934, "__muldf3", RomProtoKind::Libgcc),
    sym(0x4000_0938, "__muldi3", RomProtoKind::Libgcc),
    sym(0x4000_0940, "__mulsf3", RomProtoKind::Libgcc),
    sym(0x4000_0980, "__subdf3", RomProtoKind::Libgcc),
    sym(0x4000_0984, "__subsf3", RomProtoKind::Libgcc),
    sym(0x4000_0990, "__truncdfsf2", RomProtoKind::Libgcc),
    sym(0x4000_0998, "__udivdi3", RomProtoKind::Libgcc),
    sym(0x4000_09A0, "__udivsi3", RomProtoKind::Libgcc),
    sym(0x4000_09A8, "__umoddi3", RomProtoKind::Libgcc),
    sym(0x4000_09AC, "__umodsi3", RomProtoKind::Libgcc),
];

/// Return the sorted mask-ROM symbol table for an exact ESP-IDF `chip_id`.
/// Returns an empty slice for unsupported or unknown chip IDs.
pub fn rom_symbols_for_chip(chip_id: u16) -> &'static [EspRomSymbol] {
    match chip_id {
        CHIP_ID_ESP32 => ESP32_ROM_SYMBOLS,
        CHIP_ID_ESP32_S2 => ESP32_S2_ROM_SYMBOLS,
        CHIP_ID_ESP32_C3 => ESP32_C3_ROM_SYMBOLS,
        CHIP_ID_ESP32_S3 => ESP32_S3_ROM_SYMBOLS,
        CHIP_ID_ESP32_C6 => ESP32_C6_ROM_SYMBOLS,
        CHIP_ID_ESP32_H2 => ESP32_H2_ROM_SYMBOLS,
        _ => &[],
    }
}

/// Look up a mask-ROM symbol by exact `(chip_id, va)`.
pub fn lookup_rom_symbol(chip_id: u16, va: u32) -> Option<&'static EspRomSymbol> {
    let table = rom_symbols_for_chip(chip_id);
    let idx = table.binary_search_by_key(&va, |entry| entry.va).ok()?;
    table.get(idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_strictly_sorted_and_in_rom_range() {
        for chip_id in [
            CHIP_ID_ESP32,
            CHIP_ID_ESP32_S2,
            CHIP_ID_ESP32_C3,
            CHIP_ID_ESP32_S3,
            CHIP_ID_ESP32_C6,
            CHIP_ID_ESP32_H2,
        ] {
            let table = rom_symbols_for_chip(chip_id);
            assert!(
                !table.is_empty(),
                "chip_id {chip_id} table must not be empty"
            );
            for entry in table {
                assert!(
                    is_esp_rom_address(u64::from(entry.va)),
                    "chip_id {chip_id} entry {} @ 0x{:08X} outside ROM range",
                    entry.name,
                    entry.va
                );
            }
            for pair in table.windows(2) {
                assert!(
                    pair[0].va < pair[1].va,
                    "chip_id {chip_id} table unsorted/duplicate at 0x{:08X} >= 0x{:08X}",
                    pair[0].va,
                    pair[1].va
                );
            }
        }
    }

    #[test]
    fn lookup_is_strictly_chip_id_scoped() {
        // ESP32 (chip_id = 0)
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_C44C).map(|s| s.name),
            Some("memset")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_81D4).map(|s| s.name),
            Some("rtc_get_reset_reason")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_8534).map(|s| s.name),
            Some("ets_delay_us")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_9A14).map(|s| s.name),
            Some("Cache_Flush_rom")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_9A84).map(|s| s.name),
            Some("Cache_Read_Enable_rom")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_689C).map(|s| s.name),
            Some("ets_set_appcpu_boot_addr")
        );
        // Must not cross-contaminate ESP32-S3 or ESP32-S2 addresses
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32, 0x4000_11E8), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32, 0x4001_AD3C), None);

        // ESP32-S2 (chip_id = 2)
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S2, 0x4001_AD3C).map(|s| s.name),
            Some("memset")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S2, 0x4000_FF58).map(|s| s.name),
            Some("rtc_get_reset_reason")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S2, 0x4000_D888).map(|s| s.name),
            Some("ets_delay_us")
        );
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_S2, 0x4000_C44C), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_S2, 0x4000_11E8), None);

        // ESP32-S3 (chip_id = 9)
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_11E8).map(|s| s.name),
            Some("memset")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_057C).map(|s| s.name),
            Some("rtc_get_reset_reason")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_18C0).map(|s| s.name),
            Some("Cache_Resume_DCache")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_1914).map(|s| s.name),
            Some("Cache_Set_IDROM_MMU_Size")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_1A1C).map(|s| s.name),
            Some("rom_config_instruction_cache_mode")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_1A28).map(|s| s.name),
            Some("rom_config_data_cache_mode")
        );
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4000_C44C), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_S3, 0x4001_AD3C), None);

        // ESP32-C3 (chip_id = 5)
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_0018).map(|s| s.name),
            Some("rtc_get_reset_reason")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_0050).map(|s| s.name),
            Some("ets_delay_us")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_0354).map(|s| s.name),
            Some("memset")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_0548).map(|s| s.name),
            Some("Cache_Set_IDROM_MMU_Size")
        );
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_04A8), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_04A0), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_C3, 0x4000_11E8), None);

        // ESP32-C6 (chip_id = 13)
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C6, 0x4000_0018).map(|s| s.name),
            Some("rtc_get_reset_reason")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C6, 0x4000_0040).map(|s| s.name),
            Some("ets_delay_us")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_C6, 0x4000_04A8).map(|s| s.name),
            Some("memset")
        );
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_C6, 0x4000_0354), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_C6, 0x4000_04A0), None);

        // ESP32-H2 (chip_id = 16)
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_H2, 0x4000_0018).map(|s| s.name),
            Some("rtc_get_reset_reason")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_H2, 0x4000_0040).map(|s| s.name),
            Some("ets_delay_us")
        );
        assert_eq!(
            lookup_rom_symbol(CHIP_ID_ESP32_H2, 0x4000_04A0).map(|s| s.name),
            Some("memset")
        );
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_H2, 0x4000_0354), None);
        assert_eq!(lookup_rom_symbol(CHIP_ID_ESP32_H2, 0x4000_04A8), None);

        // Unknown / unsupported chip IDs (e.g. ESP32-C2 = 0x000C, 0xFFFF)
        assert!(rom_symbols_for_chip(0x000C).is_empty());
        assert_eq!(lookup_rom_symbol(0x000C, 0x4000_0354), None);
        assert!(rom_symbols_for_chip(0xFFFF).is_empty());
        assert_eq!(lookup_rom_symbol(0xFFFF, 0x4000_C44C), None);
    }
}
