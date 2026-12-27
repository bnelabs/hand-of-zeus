use zeus_firmware::{
    Compression, Report, decompile_dtb_to_dts, decompress, hilbert_map, parse_android_bootimg,
    parse_android_sparse, parse_cmsis_svd, parse_cpio_newc, parse_cramfs, parse_ext, parse_fat,
    parse_jffs2, parse_partitions, parse_romfs, parse_squashfs, parse_tar, parse_ubifs_info,
    parse_uefi_ffs, triage_bytes,
};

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
    b"hsqs\x01\x00\x00\x00",
    b"sqsh\x01\x00\x00\x00",
    b"07070100000000",
    b"\xd0\x0d\xfe\xed\x00\x00\x00\x40",
    b"\x1f\x8b\x08\x00",
    b"\xfd\x37\x7a\x58\x5a\x00",
    b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18",
    b"BZh9",
    b"EFI PART",
    b"<device><name>fuzz</name><peripherals/></device>",
    b"",
];

#[test]
fn firmware_parsers_and_decompressors_never_panic_on_fuzz_inputs() {
    let mut rng = XorShift64(0xA5A5_5A5A_F00D_BEEF);

    for case in 0..512usize {
        let seed = SEEDS[case % SEEDS.len()];
        let len = (rng.next() as usize) % 2048;
        let mut buf = rng.bytes(len);
        if !seed.is_empty() && !buf.is_empty() {
            let n = seed.len().min(buf.len());
            buf[..n].copy_from_slice(&seed[..n]);
        }
        // Also craft UEFI _FVH and EXT 0xEF53 headers in rotation
        if case % 7 == 0 && buf.len() >= 80 {
            buf[40..44].copy_from_slice(b"_FVH");
        } else if case % 7 == 1 && buf.len() >= 2048 {
            buf[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        } else if case % 7 == 2 && buf.len() >= 512 {
            buf[510] = 0x55;
            buf[511] = 0xAA;
        }

        let _ = Report::scan(&buf);
        let _ = parse_squashfs(&buf, 32, 65_536);
        let _ = parse_cpio_newc(&buf, 32, 65_536);
        let _ = parse_tar(&buf, 32, 65_536);
        let _ = parse_fat(&buf, 32, 65_536);
        let _ = parse_ext(&buf, 32, 65_536);
        let _ = parse_uefi_ffs(&buf, 32, 65_536);
        let _ = parse_romfs(&buf, 32, 65_536);
        let _ = parse_cramfs(&buf, 32, 65_536);
        let _ = parse_jffs2(&buf, 32, 65_536);
        let _ = parse_android_bootimg(&buf, 65_536);
        let _ = parse_android_sparse(&buf, 65_536);
        let _ = parse_ubifs_info(&buf);
        let _ = parse_partitions(&buf);
        let _ = decompile_dtb_to_dts(&buf);
        let _ = triage_bytes(&buf, 32);
        let _ = hilbert_map(&buf, 4);

        let codec = match case % 7 {
            0 => Compression::Gzip,
            1 => Compression::Zlib,
            2 => Compression::Xz,
            3 => Compression::Lzma,
            4 => Compression::Zstd,
            5 => Compression::Bzip2,
            _ => Compression::Lz4Frame,
        };
        let _ = decompress(codec, &buf, 32_768);

        let xml = String::from_utf8_lossy(&buf[..buf.len().min(256)]);
        let _ = parse_cmsis_svd(&xml);
    }
}
