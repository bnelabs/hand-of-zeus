#![forbid(unsafe_code)]

use super::ZeusDb;
use crate::{ByteSource, ByteSourceBuilder};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableError};
use std::{borrow::Cow, io};

const LEGACY_FLASH: TableDefinition<u32, &[u8]> = TableDefinition::new("ecu_flash_v1");
const FLASH_LENGTHS: TableDefinition<u32, u64> = TableDefinition::new("ecu_flash_lengths_v2");
const FLASH_CHUNKS: TableDefinition<(u32, u64), &[u8]> =
    TableDefinition::new("ecu_flash_chunks_v2");
const CHUNK_BYTES: usize = 1024 * 1024;

impl ZeusDb {
    pub fn write_ecu_flash(&self, image_id: u32, bytes: &[u8]) -> Result<(), String> {
        self.write_ecu_flash_chunks(image_id, bytes.len(), |offset, size| {
            Ok(Cow::Borrowed(&bytes[offset..offset + size]))
        })
    }

    pub fn write_ecu_flash_source(&self, image_id: u32, source: &ByteSource) -> Result<(), String> {
        self.write_ecu_flash_chunks(image_id, source.len(), |offset, size| {
            source.read_window(offset, size)
        })
    }

    fn write_ecu_flash_chunks<'a>(
        &self,
        image_id: u32,
        length: usize,
        read: impl Fn(usize, usize) -> io::Result<Cow<'a, [u8]>>,
    ) -> Result<(), String> {
        let write = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut chunks = write.open_table(FLASH_CHUNKS).map_err(|e| e.to_string())?;
            for (index, offset) in (0..length).step_by(CHUNK_BYTES).enumerate() {
                let window =
                    read(offset, (length - offset).min(CHUNK_BYTES)).map_err(|e| e.to_string())?;
                chunks
                    .insert((image_id, index as u64), window.as_ref())
                    .map_err(|e| e.to_string())?;
            }
            let count = length.div_ceil(CHUNK_BYTES) as u64;
            chunks
                .retain_in((image_id, count)..=(image_id, u64::MAX), |_, _| false)
                .map_err(|e| e.to_string())?;
            write
                .open_table(FLASH_LENGTHS)
                .map_err(|e| e.to_string())?
                .insert(image_id, length as u64)
                .map_err(|e| e.to_string())?;
            write
                .open_table(LEGACY_FLASH)
                .map_err(|e| e.to_string())?
                .remove(image_id)
                .map_err(|e| e.to_string())?;
        }
        write.commit().map_err(|e| e.to_string())
    }

    pub fn read_ecu_flash(&self, image_id: u32) -> Result<ByteSource, String> {
        let read = self.db.begin_read().map_err(|e| e.to_string())?;
        let length = match read.open_table(FLASH_LENGTHS) {
            Ok(lengths) => lengths
                .get(image_id)
                .map_err(|e| e.to_string())?
                .map(|value| value.value()),
            Err(TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.to_string()),
        };
        let mut output = ByteSourceBuilder::default();
        if let Some(length) = length {
            let corrupt = || format!("Invalid ECU flash chunks for image {image_id}.");
            let length = usize::try_from(length)
                .ok()
                .filter(|&length| length <= isize::MAX as usize)
                .ok_or_else(corrupt)?;
            let table = read.open_table(FLASH_CHUNKS).map_err(|e| e.to_string())?;
            for (index, item) in table
                .range((image_id, 0)..=(image_id, u64::MAX))
                .map_err(|e| e.to_string())?
                .enumerate()
            {
                let (key, chunk) = item.map_err(|e| e.to_string())?;
                let chunk = chunk.value();
                let size = (length - output.len()).min(CHUNK_BYTES);
                if size == 0 || key.value().1 != index as u64 || chunk.len() != size {
                    return Err(corrupt());
                }
                output.append(chunk).map_err(|e| e.to_string())?;
            }
            if output.len() != length {
                return Err(corrupt());
            }
        } else {
            let table = read.open_table(LEGACY_FLASH).map_err(|e| e.to_string())?;
            let bytes = table
                .get(image_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Missing ECU flash bytes for image {image_id}."))?;
            for chunk in bytes.value().chunks(CHUNK_BYTES) {
                output.append(chunk).map_err(|e| e.to_string())?;
            }
        }
        output.finish().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reopens_chunked_and_legacy_flash_and_replaces_a_shortened_image() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flash.zeusdb");
        let db = ZeusDb::create(&path).unwrap();
        let write = db.db.begin_write().unwrap();
        write
            .open_table(LEGACY_FLASH)
            .unwrap()
            .insert(1, b"previous".as_slice())
            .unwrap();
        write.commit().unwrap();

        let mut input = ByteSourceBuilder::default();
        for byte in [0x55, 0xff, 0x00] {
            input.append(&vec![byte; CHUNK_BYTES]).unwrap();
        }
        input.append(b"tail").unwrap();
        let input = input.finish().unwrap();
        db.write_ecu_flash_source(2, &input).unwrap();
        drop(db);

        let db = ZeusDb::open(&path).unwrap();
        assert_eq!(&*db.read_ecu_flash(1).unwrap(), b"previous");
        let restored = db.read_ecu_flash(2).unwrap();
        assert!(restored.is_file_backed());
        assert_eq!(restored.sha256().unwrap(), input.sha256().unwrap());
        let short = db.read_ecu_flash(1).unwrap();
        db.write_ecu_flash(2, &short).unwrap();
        assert_eq!(&*db.read_ecu_flash(2).unwrap(), b"previous");
    }

    #[test]
    fn rejects_missing_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let db = ZeusDb::create(&dir.path().join("flash.zeusdb")).unwrap();
        let write = db.db.begin_write().unwrap();
        write.open_table(FLASH_CHUNKS).unwrap();
        write
            .open_table(FLASH_LENGTHS)
            .unwrap()
            .insert(1, 1)
            .unwrap();
        write.commit().unwrap();
        assert!(
            db.read_ecu_flash(1)
                .unwrap_err()
                .contains("Invalid ECU flash chunks")
        );
    }
}
