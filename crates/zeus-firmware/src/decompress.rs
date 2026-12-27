//! Pure-Rust bounded decompressors for firmware streams:
//! gzip, zlib, XZ, raw LZMA, Zstd, BZip2, and LZ4 Frame.

use flate2::bufread::{GzDecoder, ZlibDecoder};
use std::io::{BufReader, Cursor, Read};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compression {
    Gzip,
    Zlib,
    Xz,
    Lzma,
    Zstd,
    Bzip2,
    Lz4Frame,
}

impl Compression {
    pub fn label(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zlib => "zlib",
            Self::Xz => "XZ",
            Self::Lzma => "LZMA",
            Self::Zstd => "Zstandard",
            Self::Bzip2 => "BZip2",
            Self::Lz4Frame => "LZ4 frame",
        }
    }

    pub fn detect(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
            Some(Self::Gzip)
        } else if bytes.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
            Some(Self::Xz)
        } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Some(Self::Zstd)
        } else if bytes.starts_with(b"BZh")
            && bytes.get(3).is_some_and(|b| (b'1'..=b'9').contains(b))
        {
            Some(Self::Bzip2)
        } else if bytes.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
            Some(Self::Lz4Frame)
        } else if bytes.len() >= 2
            && bytes[0] == 0x78
            && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda)
            && u16::from_be_bytes([bytes[0], bytes[1]]).is_multiple_of(31)
        {
            Some(Self::Zlib)
        } else if bytes.len() >= 13 && bytes[0] == 0x5d && bytes[1] == 0x00 && bytes[2] == 0x00 {
            Some(Self::Lzma)
        } else {
            None
        }
    }
}

/// Decompress `bytes` using the specified pure-Rust codec with strict zip-bomb `max_bytes` limit.
pub fn decompress(kind: Compression, bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    match kind {
        Compression::Gzip => read_bounded(GzDecoder::new(bytes), max_bytes, "gzip"),
        Compression::Zlib => read_bounded(ZlibDecoder::new(bytes), max_bytes, "zlib"),
        Compression::Xz => {
            let mut reader = BufReader::new(Cursor::new(bytes));
            let mut out = Vec::new();
            if let Err(e) =
                lzma_rs::xz_decompress(&mut reader, &mut BoundedWriter::new(&mut out, max_bytes))
            {
                out.clear();
                crate::iot::xz_bcj::decompress_xz_with_bcj(bytes, &mut out)
                    .map_err(|_| format!("XZ decompression failed: {e}"))?;
                if out.len() > max_bytes {
                    return Err(format!(
                        "XZ payload exceeded {max_bytes}-byte safety limit."
                    ));
                }
            }
            Ok(out)
        }
        Compression::Lzma => {
            let mut reader = BufReader::new(Cursor::new(bytes));
            let mut out = Vec::new();
            lzma_rs::lzma_decompress(&mut reader, &mut BoundedWriter::new(&mut out, max_bytes))
                .map_err(|e| format!("LZMA decompression failed: {e}"))?;
            Ok(out)
        }
        Compression::Zstd => {
            let decoder = ruzstd::decoding::StreamingDecoder::new(Cursor::new(bytes))
                .map_err(|e| format!("Zstd header error: {e}"))?;
            read_bounded(decoder, max_bytes, "Zstd")
        }
        Compression::Bzip2 => {
            let decoder = bzip2_rs::DecoderReader::new(Cursor::new(bytes));
            read_bounded(decoder, max_bytes, "BZip2")
        }
        Compression::Lz4Frame => {
            let decoder = lz4_flex::frame::FrameDecoder::new(Cursor::new(bytes));
            read_bounded(decoder, max_bytes, "LZ4")
        }
    }
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("{label} decompression failed: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(format!(
                "{label} payload exceeded {max_bytes}-byte safety limit."
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

struct BoundedWriter<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl<'a> BoundedWriter<'a> {
    fn new(out: &'a mut Vec<u8>, limit: usize) -> Self {
        Self { out, limit }
    }
}

impl std::io::Write for BoundedWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len().saturating_add(buf.len()) > self.limit {
            return Err(std::io::Error::other(
                "decompressed stream exceeded safety limit",
            ));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{
        Compression as FlateLevel,
        write::{GzEncoder, ZlibEncoder},
    };
    use std::io::Write;

    #[test]
    fn pure_rust_codecs_roundtrip_gzip_zlib_lz4_and_xz() {
        let payload = b"Hand of Zeus pure-Rust firmware decompression payload!".repeat(8);

        let mut gz = GzEncoder::new(Vec::new(), FlateLevel::default());
        gz.write_all(&payload).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(Compression::detect(&gz_bytes), Some(Compression::Gzip));
        assert_eq!(
            decompress(Compression::Gzip, &gz_bytes, 65536).unwrap(),
            payload
        );

        let mut zl = ZlibEncoder::new(Vec::new(), FlateLevel::default());
        zl.write_all(&payload).unwrap();
        let zl_bytes = zl.finish().unwrap();
        assert_eq!(Compression::detect(&zl_bytes), Some(Compression::Zlib));
        assert_eq!(
            decompress(Compression::Zlib, &zl_bytes, 65536).unwrap(),
            payload
        );

        let mut lz4 = lz4_flex::frame::FrameEncoder::new(Vec::new());
        lz4.write_all(&payload).unwrap();
        let lz4_bytes = lz4.finish().unwrap();
        assert_eq!(Compression::detect(&lz4_bytes), Some(Compression::Lz4Frame));
        assert_eq!(
            decompress(Compression::Lz4Frame, &lz4_bytes, 65536).unwrap(),
            payload
        );

        let mut xz_bytes = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(&payload), &mut xz_bytes).unwrap();
        assert_eq!(Compression::detect(&xz_bytes), Some(Compression::Xz));
        assert_eq!(
            decompress(Compression::Xz, &xz_bytes, 65536).unwrap(),
            payload
        );
    }
}
