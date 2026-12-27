use zeus_core::arch::Endian;
use zeus_sleigh::SleighEngine;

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

    fn mutate_bytes(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut buf = seed.to_vec();
        if buf.is_empty() {
            let len = (self.next() as usize) % 128;
            for _ in 0..len {
                buf.push(self.next() as u8);
            }
            return buf;
        }
        let ops = 1 + (self.next() as usize % 5);
        for _ in 0..ops {
            match self.next() % 3 {
                0 if !buf.is_empty() => {
                    let i = self.next() as usize % buf.len();
                    buf[i] ^= (self.next() as u8).max(1);
                }
                1 if !buf.is_empty() => {
                    let cut = self.next() as usize % buf.len();
                    buf.truncate(cut);
                }
                _ => {
                    let b = self.next() as u8;
                    buf.push(b);
                }
            }
        }
        buf
    }
}

const VALID_TINY_SLA_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<sleigh version="4" bigendian="false" align="2" uniqbase="0x10000">
  <spaces defaultspace="ram">
    <space name="ram" index="0" bigendian="false" delay="0" wordsize="1" size="4" physical="true"/>
    <space name="register" index="1" bigendian="false" delay="0" wordsize="1" size="4" physical="true"/>
  </spaces>
  <symbol_table scopesize="1" symbolsize="1"/>
</sleigh>"#;

const VALID_TINY_SLASPEC: &str = r#"
define endian=little;
define alignment=2;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x00 size=4 [ r0 r1 ];
define token op16(16) op=(0,15);
:halt is op=0x0000 { goto [0x0]; }
"#;

fn exercise_sleigh_bytes(blob: &[u8]) {
    if let Ok(engine) = SleighEngine::from_sla_bytes(blob) {
        let _ = engine.decode(&[0x00, 0x00, 0xFF, 0xFF], 0x1000, None, 0);
        let _ = engine.lift(blob, 0x1000, Some(Endian::Little), 0);
        let _ = engine.decode_u128(blob, 0x1000, Some(Endian::Big), 0);
    }
    if let Ok((engine, _)) = SleighEngine::from_zsla(blob, None) {
        let _ = engine.decode(blob, 0x1000, None, 0);
    }
    let text = String::from_utf8_lossy(blob);
    let _ = SleighEngine::from_sla_xml(&text);
    let _ = SleighEngine::from_slaspec(&text);
    let _ = SleighEngine::from_sla_json(&text);
}

#[test]
fn sleigh_parsers_and_decoders_survive_malformed_and_mutated_inputs() {
    exercise_sleigh_bytes(&[]);
    exercise_sleigh_bytes(b"SLA4");
    exercise_sleigh_bytes(b"ZSLA\xFF\xFF\xFF\xFF");

    for seed in [
        VALID_TINY_SLA_XML.as_bytes(),
        VALID_TINY_SLASPEC.as_bytes(),
        b"SLA4\x04\x00\x00\x00\xFF\xFF\xFF\xFF",
    ] {
        for cut in 0..=seed.len() {
            exercise_sleigh_bytes(&seed[..cut]);
        }
        let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
        for _ in 0..500 {
            let mutated = rng.mutate_bytes(seed);
            exercise_sleigh_bytes(&mutated);
        }
    }

    let engine = SleighEngine::from_slaspec(VALID_TINY_SLASPEC).expect("valid tiny slaspec");
    let zsla = engine.to_zsla([0xAA; 32]).expect("encode zsla");
    let (decoded, _) = SleighEngine::from_zsla(&zsla, Some([0xAA; 32])).expect("decode zsla");
    assert!(
        decoded
            .decode(&[0x00, 0x00], 0x1000, Some(Endian::Little), 0)
            .is_some()
    );
}
