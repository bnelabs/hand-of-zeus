use zeus_arch::{Decoder, Instruction, assemble_line};
use zeus_core::arch::{Architecture, Endian};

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

#[test]
fn all_isa_decoders_and_assembler_never_panic_on_fuzz_inputs() {
    let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);

    for (idx, arch) in Architecture::RAW.iter().copied().enumerate() {
        for endian in [Endian::Little, Endian::Big] {
            let mut dec = Decoder::new(arch, endian).unwrap();
            for round in 0..64usize {
                let len = if round == 0 {
                    0
                } else {
                    1 + ((rng.next() as usize) % 64)
                };
                let bytes = match round % 4 {
                    1 => vec![0xFFu8; len],
                    2 => vec![0x00u8; len],
                    _ => rng.bytes(len),
                };
                let _ = dec.decode_one(&bytes, 0x1000_0000 + ((idx * 64 + round) as u64) * 4);
                let mut insns: Vec<Instruction> = Vec::new();
                let _ = dec.section(&bytes, 0x1000, 64, &mut insns);
            }
        }
    }

    let adversarial_asm = [
        "",
        "   ",
        "xor",
        "xor eax",
        "xor eax, nonreg",
        "mov x0, #999999999999999999999",
        "add sp, x0, #0x10000",
        "cmp x0, w0",
        "b.unknown 0x1000",
        "cbz x99, not_an_addr",
        "jmp 0xffffffffffffffff",
        "sub rsp, -999999999999999",
        ";;;\0\n\r",
    ];
    for arch in Architecture::RAW {
        for line in adversarial_asm {
            let _ = assemble_line(arch, 0x1000, line);
        }
    }
}
