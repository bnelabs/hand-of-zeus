use std::collections::BTreeMap;
use zeus_core::arch::{Architecture, Endian};
use zeus_core::patch::PatchLayer;
use zeus_formats::{artifact, binary, debuginfo, demangle, patch_export};

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

const SEEDS: &[&[u8]] = &[
    b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    b"\x7fELF\x01\x02\x01\x00",
    b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01",
    b"\xce\xfa\xed\xfe\x07\x00\x00\x00",
    b"\xca\xfe\xba\xbe\x00\x00\x00\x02",
    b"MZ\x90\x00",
    b"\x00asm\x01\x00\x00\x00",
    b"dex\n035\x00",
    b"!<arch>\n",
    b"PK\x03\x04",
    b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00",
    b"",
];

#[test]
fn format_parsers_never_panic_on_adversarial_mutations() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);

    for case in 0..640usize {
        let seed = SEEDS[case % SEEDS.len()];
        let target_len = (rng.next() as usize) % 2048;
        let mut buf = rng.bytes(target_len);
        if !seed.is_empty() && !buf.is_empty() {
            let copy_len = seed.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&seed[..copy_len]);
        }
        for _ in 0..4 {
            if !buf.is_empty() {
                let idx = (rng.next() as usize) % buf.len();
                let op = rng.next() % 3;
                buf[idx] = match op {
                    0 => 0xFF,
                    1 => 0x00,
                    _ => buf[idx].wrapping_add((rng.next() as u8) | 1),
                };
            }
        }

        let _ = binary::parse(&buf, None, None);
        if case % 5 == 0 {
            let raw_opts = binary::RawOptions {
                architecture: Architecture::RAW[case % Architecture::RAW.len()],
                base: 0x1000,
                endian: None,
            };
            let _ = binary::parse(&buf, None, Some(raw_opts));
        }
        let _ = binary::embedded_extent(&buf, binary::Embedded::Elf);
        let _ = binary::embedded_extent(&buf, binary::Embedded::MachO);
        let _ = binary::embedded_extent(&buf, binary::Embedded::Pe);
        let _ = artifact::inspect(&buf);
        let _ = debuginfo::parse_pdb(&buf);
        let _ = debuginfo::parse_eh_frame_starts(&buf, 0x1000, Endian::Little, 8);
        let _ = patch_export::build_patched_binary(&buf, &PatchLayer::default());

        let mut sections = BTreeMap::new();
        sections.insert(".debug_info".to_owned(), buf.as_slice());
        sections.insert(".debug_abbrev".to_owned(), &buf[..buf.len() / 2]);
        let _ = debuginfo::parse_dwarf(&sections, Endian::Little);

        let text = String::from_utf8_lossy(&buf[..buf.len().min(96)]);
        let _ = demangle::demangle(&text);
    }
}
