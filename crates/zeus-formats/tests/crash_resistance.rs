use zeus_core::arch::{Architecture, Endian, Layout};
use zeus_formats::{binary, debuginfo, dsc};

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

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut buf = seed.to_vec();
        if buf.is_empty() {
            let len = (self.next() as usize) % 256;
            for _ in 0..len {
                buf.push(self.next() as u8);
            }
            return buf;
        }
        let ops = 1 + (self.next() as usize % 6);
        for _ in 0..ops {
            match self.next() % 4 {
                0 if !buf.is_empty() => {
                    let i = self.next() as usize % buf.len();
                    buf[i] ^= 1u8 << (self.next() % 8);
                }
                1 if buf.len() >= 4 => {
                    let i = self.next() as usize % (buf.len() - 3);
                    let extreme: [u8; 4] = match self.next() % 4 {
                        0 => [0xFF, 0xFF, 0xFF, 0xFF],
                        1 => [0xFF, 0xFF, 0xFF, 0x7F],
                        2 => [0x00, 0x00, 0x00, 0x80],
                        _ => [0x00, 0x00, 0x00, 0x00],
                    };
                    buf[i..i + 4].copy_from_slice(&extreme);
                }
                2 if !buf.is_empty() => {
                    let cut = self.next() as usize % buf.len();
                    buf.truncate(cut.max(1));
                }
                _ => {
                    let extra = (self.next() as usize) % 32;
                    for _ in 0..extra {
                        buf.push(self.next() as u8);
                    }
                }
            }
        }
        buf
    }
}

fn minimal_elf64_seed() -> Vec<u8> {
    let mut b = vec![0u8; 128];
    b[0..4].copy_from_slice(b"\x7FELF");
    b[4] = 2; // ELF64
    b[5] = 1; // little endian
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    b[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    b[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
    // PT_LOAD program header at 64
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    b[96..104].copy_from_slice(&128u64.to_le_bytes());
    b[104..112].copy_from_slice(&128u64.to_le_bytes());
    b
}

fn minimal_pe64_seed() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    b[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    b[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
    b[0xB0..0xB8].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
    // Section header at 0x80 + 24 + 0xF0 = 0x188
    let sec = 0x188;
    b[sec..sec + 5].copy_from_slice(b".text");
    b[sec + 8..sec + 12].copy_from_slice(&0x40u32.to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&0x40u32.to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x1B0u32.to_le_bytes());
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b
}

fn minimal_macho64_seed() -> Vec<u8> {
    let mut b = vec![0u8; 256];
    b[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    b[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
    b[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    b[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
    b[20..24].copy_from_slice(&72u32.to_le_bytes()); // sizeofcmds
    // LC_SEGMENT_64 at 32
    b[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    b[36..40].copy_from_slice(&72u32.to_le_bytes());
    b[40..46].copy_from_slice(b"__TEXT");
    b[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    b[64..72].copy_from_slice(&256u64.to_le_bytes());
    b[80..88].copy_from_slice(&256u64.to_le_bytes());
    b
}

fn minimal_pdb_msf_seed() -> Vec<u8> {
    let mut b = vec![0u8; 256];
    let magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
    b[..magic.len()].copy_from_slice(magic);
    b[32..36].copy_from_slice(&512u32.to_le_bytes());
    b[40..44].copy_from_slice(&1u32.to_le_bytes());
    b
}

fn minimal_dsc_seed() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..16].copy_from_slice(b"dyld_v1  arm64e\0");
    b[16..20].copy_from_slice(&0x100u32.to_le_bytes()); // mappingOffset
    b[20..24].copy_from_slice(&1u32.to_le_bytes()); // mappingCount
    b[24..28].copy_from_slice(&0x140u32.to_le_bytes()); // imagesOffset
    b[28..32].copy_from_slice(&1u32.to_le_bytes()); // imagesCount
    b
}

fn exercise_all_parsers(blob: &[u8]) {
    if let Ok(layout) = binary::parse(blob, None, None) {
        let _ = debuginfo::parse_dwarf_from_layout(blob, &layout);
        let _ = debuginfo::parse_dwarf_line_rows(blob, &layout);
        let _ = debuginfo::parse_eh_frame_starts(blob, 0x1000, Endian::Little, 8);
    }
    let synthetic_layout = Layout::new("fuzz", Architecture::X86_64, Endian::Little, 64);
    let _ = debuginfo::parse_dwarf_from_payload(blob, &synthetic_layout);
    let _ = debuginfo::parse_pdb(blob);
    let _ = debuginfo::pdb_identity(blob);
    if let Ok(hdr) = dsc::parse_dsc_header(blob) {
        let _ = dsc::parse_dsc_mappings(blob, &hdr);
        let _ = dsc::parse_dsc_subcaches(blob, &hdr);
        let _ = dsc::parse_dsc_images(blob, &hdr);
        let _ = dsc::parse_branch_pools(blob, &hdr);
    }
    let _ = dsc::parse_macho_exports_trie(blob, 0x1_0000_0000);
    let _ = dsc::parse_local_symbols_with_width(blob, 0, 0x1000, true);
    let _ = dsc::parse_local_symbols_with_width(blob, 0, 0x1000, false);
}

#[test]
fn elf_pe_macho_pdb_dwarf_dsc_survive_truncation_overflow_and_500_mutations() {
    exercise_all_parsers(&[]);
    for len in 1..=64 {
        exercise_all_parsers(&vec![0xFFu8; len]);
        exercise_all_parsers(&vec![0x00u8; len]);
    }

    let seeds = [
        minimal_elf64_seed(),
        minimal_pe64_seed(),
        minimal_macho64_seed(),
        minimal_pdb_msf_seed(),
        minimal_dsc_seed(),
    ];

    for (idx, seed) in seeds.iter().enumerate() {
        for cut in 0..=seed.len() {
            exercise_all_parsers(&seed[..cut]);
        }
        let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15 ^ ((idx as u64 + 1) * 0xBF58_476D));
        for _ in 0..550 {
            let mutated = rng.mutate(seed);
            exercise_all_parsers(&mutated);
        }
    }

    // Explicit cyclic Mach-O exports trie DoS regression check (child_off == 0 cycle).
    let mut cyclic_trie = vec![0u8; 32];
    cyclic_trie[0] = 0x00; // terminal size = 0
    cyclic_trie[1] = 0x08; // 8 children pointing right back to node 0
    let mut pos = 2usize;
    for b in b'a'..b'i' {
        cyclic_trie[pos] = b;
        cyclic_trie[pos + 1] = 0;
        cyclic_trie[pos + 2] = 0;
        pos += 3;
    }
    assert!(dsc::parse_macho_exports_trie(&cyclic_trie, 0x1_0000_0000).is_empty());
}
