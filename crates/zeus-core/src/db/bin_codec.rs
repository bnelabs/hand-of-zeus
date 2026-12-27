#![forbid(unsafe_code)]
//! Compact binary reader/writer primitives (LEB128 varints, UTF-8 strings, magic headers) for redb storage.

use serde_json::{Map, Number, Value};

pub struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_magic(&mut self, magic: [u8; 4], version: u16) {
        self.buf.extend_from_slice(&magic);
        self.write_u16(version);
    }

    pub fn write_raw_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_varu64(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(byte);
                break;
            }
            self.buf.push(byte | 0x80);
        }
    }

    pub fn write_vari64(&mut self, v: i64) {
        let zigzag = ((v << 1) ^ (v >> 63)) as u64;
        self.write_varu64(zigzag);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_varu64(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    pub fn write_opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.write_u8(1);
                self.write_u64(val);
            }
            None => self.write_u8(0),
        }
    }

    pub fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(val) => {
                self.write_u8(1);
                self.write_str(val);
            }
            None => self.write_u8(0),
        }
    }

    pub fn write_json_value(&mut self, value: &Value) {
        match value {
            Value::Null => self.write_u8(0),
            Value::Bool(b) => self.write_u8(if *b { 2 } else { 1 }),
            Value::Number(num) => {
                if let Some(u) = num.as_u64() {
                    self.write_u8(3);
                    self.write_varu64(u);
                } else if let Some(i) = num.as_i64() {
                    self.write_u8(4);
                    self.write_vari64(i);
                } else {
                    self.write_u8(5);
                    self.write_u64(num.as_f64().unwrap_or(0.0).to_bits());
                }
            }
            Value::String(s) => {
                self.write_u8(6);
                self.write_str(s);
            }
            Value::Array(items) => {
                self.write_u8(7);
                self.write_varu64(items.len() as u64);
                for item in items {
                    self.write_json_value(item);
                }
            }
            Value::Object(map) => {
                self.write_u8(8);
                self.write_varu64(map.len() as u64);
                for (k, v) in map {
                    self.write_str(k);
                    self.write_json_value(v);
                }
            }
        }
    }
}

pub struct BinReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| "Truncated binary record.".to_string())?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_magic(&mut self, expected: [u8; 4]) -> Result<u16, String> {
        let magic = self.take(4)?;
        if magic != expected {
            return Err("Invalid binary record magic header.".into());
        }
        self.read_u16()
    }

    pub fn read_raw_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        self.take(n)
    }

    pub fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!(
                "Invalid boolean byte 0x{other:02X} in binary record."
            )),
        }
    }

    pub fn read_u16(&mut self) -> Result<u16, String> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("2 bytes");
        Ok(u16::from_le_bytes(bytes))
    }

    pub fn read_u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("4 bytes");
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64(&mut self) -> Result<u64, String> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("8 bytes");
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_i64(&mut self) -> Result<i64, String> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("8 bytes");
        Ok(i64::from_le_bytes(bytes))
    }

    pub fn read_varu64(&mut self) -> Result<u64, String> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for step in 0..10 {
            let b = self.read_u8()?;
            if step == 9 && b > 1 {
                return Err("Overflow in varint64 decoding.".into());
            }
            out |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err("Malformed varint64 encoding.".into())
    }

    pub fn read_vari64(&mut self) -> Result<i64, String> {
        let zz = self.read_varu64()?;
        Ok(((zz >> 1) as i64) ^ (-((zz & 1) as i64)))
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.read_varu64()?)
            .map_err(|_| "Length overflow in binary record.".to_string())?;
        self.take(len)
    }

    pub fn read_str(&mut self) -> Result<&'a str, String> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in binary record: {e}"))
    }

    pub fn read_opt_u64(&mut self) -> Result<Option<u64>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => self.read_u64().map(Some),
            _ => Err("Invalid optional u64 tag in binary record.".into()),
        }
    }

    pub fn read_opt_str(&mut self) -> Result<Option<&'a str>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => self.read_str().map(Some),
            _ => Err("Invalid optional string tag in binary record.".into()),
        }
    }

    pub fn read_json_value(&mut self) -> Result<Value, String> {
        self.read_json_value_depth(0)
    }

    fn read_json_value_depth(&mut self, depth: usize) -> Result<Value, String> {
        if depth > 64 {
            return Err("Exceeded max nesting depth in binary value.".into());
        }
        match self.read_u8()? {
            0 => Ok(Value::Null),
            1 => Ok(Value::Bool(false)),
            2 => Ok(Value::Bool(true)),
            3 => Ok(Value::Number(Number::from(self.read_varu64()?))),
            4 => Ok(Value::Number(Number::from(self.read_vari64()?))),
            5 => {
                let f = f64::from_bits(self.read_u64()?);
                Ok(Number::from_f64(f).map_or(Value::Null, Value::Number))
            }
            6 => Ok(Value::String(self.read_str()?.to_owned())),
            7 => {
                let len = usize::try_from(self.read_varu64()?)
                    .map_err(|_| "Array length overflow.".to_string())?;
                if len > self.remaining() {
                    return Err("Truncated binary array.".into());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.read_json_value_depth(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            8 => {
                let len = usize::try_from(self.read_varu64()?)
                    .map_err(|_| "Object length overflow.".to_string())?;
                if len > self.remaining() {
                    return Err("Truncated binary object.".into());
                }
                let mut map = Map::with_capacity(len);
                for _ in 0..len {
                    let k = self.read_str()?.to_owned();
                    let v = self.read_json_value_depth(depth + 1)?;
                    map.insert(k, v);
                }
                Ok(Value::Object(map))
            }
            other => Err(format!("Unknown binary Value tag {other}.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bin_codec_roundtrips_primitives_varints_strings_and_values() {
        let mut w = BinWriter::with_capacity(128);
        w.write_magic(*b"ZBIN", 7);
        w.write_u8(0xAB);
        w.write_bool(true);
        w.write_u16(0x1234);
        w.write_u32(0xDEAD_BEEF);
        w.write_u64(0x0102_0304_0506_0708);
        w.write_i64(-99_123_456);
        for v in [0u64, 1, 127, 128, 16384, u64::MAX / 2, u64::MAX] {
            w.write_varu64(v);
        }
        for s in [0i64, -1, 1, 127, -128, i64::MIN, i64::MAX] {
            w.write_vari64(s);
        }
        w.write_str("hello world");
        w.write_bytes(&[1, 2, 3, 255]);
        w.write_opt_u64(None);
        w.write_opt_u64(Some(0x401000));
        w.write_opt_str(None);
        w.write_opt_str(Some("opt_ok"));
        let val = json!({"name": "Node", "size": 24, "signed": -5, "flags": [true, false, null]});
        w.write_json_value(&val);

        let bytes = w.into_vec();
        let mut r = BinReader::new(&bytes);
        assert_eq!(r.read_magic(*b"ZBIN").unwrap(), 7);
        assert_eq!(r.read_u8().unwrap(), 0xAB);
        assert!(r.read_bool().unwrap());
        assert_eq!(r.read_u16().unwrap(), 0x1234);
        assert_eq!(r.read_u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.read_i64().unwrap(), -99_123_456);
        for expected in [0u64, 1, 127, 128, 16384, u64::MAX / 2, u64::MAX] {
            assert_eq!(r.read_varu64().unwrap(), expected);
        }
        for expected in [0i64, -1, 1, 127, -128, i64::MIN, i64::MAX] {
            assert_eq!(r.read_vari64().unwrap(), expected);
        }
        assert_eq!(r.read_str().unwrap(), "hello world");
        assert_eq!(r.read_bytes().unwrap(), &[1, 2, 3, 255]);
        assert_eq!(r.read_opt_u64().unwrap(), None);
        assert_eq!(r.read_opt_u64().unwrap(), Some(0x401000));
        assert_eq!(r.read_opt_str().unwrap(), None);
        assert_eq!(r.read_opt_str().unwrap(), Some("opt_ok"));
        assert_eq!(r.read_json_value().unwrap(), val);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn bin_codec_rejects_bad_magic_and_truncation() {
        let mut w = BinWriter::with_capacity(16);
        w.write_magic(*b"ZBIN", 1);
        w.write_str("abc");
        let bytes = w.into_vec();

        let mut bad_magic = BinReader::new(&bytes);
        assert!(bad_magic.read_magic(*b"NOPE").is_err());

        let mut truncated = BinReader::new(&bytes[..bytes.len() - 1]);
        assert_eq!(truncated.read_magic(*b"ZBIN").unwrap(), 1);
        assert!(truncated.read_str().is_err());
    }
}
