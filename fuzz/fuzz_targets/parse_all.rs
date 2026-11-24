#![no_main]

use libfuzzer_sys::fuzz_target;
use zeus_arch::Decoder;
use zeus_core::arch::{Architecture, Endian};
use zeus_firmware::{
    Report, parse_cpio_newc, parse_ext, parse_fat, parse_partitions, parse_squashfs, parse_tar,
    parse_uefi_ffs,
};
use zeus_formats::{artifact, binary};

fuzz_target!(|data: &[u8]| {
    let _ = binary::parse(data, None, None);
    let _ = artifact::inspect(data);
    let _ = Report::scan(data);
    let _ = parse_squashfs(data, 32, 65_536);
    let _ = parse_cpio_newc(data, 32, 65_536);
    let _ = parse_tar(data, 32, 65_536);
    let _ = parse_fat(data, 32, 65_536);
    let _ = parse_ext(data, 32, 65_536);
    let _ = parse_uefi_ffs(data, 32, 65_536);
    let _ = parse_partitions(data);

    if let Some((&sel, code)) = data.split_first() {
        let arch = Architecture::RAW[usize::from(sel) % Architecture::RAW.len()];
        let endian = if (sel & 0x80) != 0 {
            Endian::Big
        } else {
            Endian::Little
        };
        if let Ok(mut dec) = Decoder::new(arch, endian) {
            let mut out = Vec::new();
            let _ = dec.section(code, 0x1000, 64, &mut out);
        }
    }
});
