use serde::Serialize;
use std::path::Path;
use zeus_core::{ByteSource, file_title, sha256_hex};

const MAX_RANGES: usize = 128;

#[derive(Serialize)]
pub struct Comparison {
    pub before: FileIdentity,
    pub after: FileIdentity,
    pub identical: bool,
    pub changed_positions: usize,
    pub ranges: Vec<ChangedRange>,
    pub first_omitted_offset: Option<usize>,
}

#[derive(Serialize)]
pub struct FileIdentity {
    pub name: String,
    pub size: usize,
    pub sha256: String,
}

#[derive(Serialize)]
pub struct ChangedRange {
    pub offset: usize,
    pub before_size: usize,
    pub after_size: usize,
}

impl Comparison {
    pub fn against(
        before_name: String,
        before: &[u8],
        before_sha256: Option<&str>,
        after_path: &Path,
    ) -> Result<Self, String> {
        let after = ByteSource::open(after_path)
            .map_err(|error| format!("Could not open {}. {error}", after_path.display()))?;
        let overlap = before.len().min(after.len());
        let mut result = Self {
            before: FileIdentity {
                name: before_name,
                size: before.len(),
                sha256: before_sha256.map_or_else(|| sha256_hex(before), str::to_owned),
            },
            after: FileIdentity {
                name: file_title(after_path),
                size: after.len(),
                sha256: after
                    .sha256()
                    .map_err(|error| format!("Could not hash the comparison file. {error}"))?,
            },
            identical: false,
            changed_positions: 0,
            ranges: Vec::new(),
            first_omitted_offset: None,
        };
        let mut start = None;
        for (offset, (&left, &right)) in before.iter().zip(after.iter()).enumerate() {
            if left != right {
                start.get_or_insert(offset);
            } else if let Some(start) = start.take() {
                result.add(start, offset);
            }
        }
        if let Some(start) = start.or_else(|| (before.len() != after.len()).then_some(overlap)) {
            result.add(start, before.len().max(after.len()));
        }
        result.identical = result.changed_positions == 0;
        Ok(result)
    }

    fn add(&mut self, start: usize, end: usize) {
        self.changed_positions += end - start;
        if self.ranges.len() == MAX_RANGES {
            self.first_omitted_offset.get_or_insert(start);
            return;
        }
        self.ranges.push(ChangedRange {
            offset: start,
            before_size: end.min(self.before.size).saturating_sub(start),
            after_size: end.min(self.after.size).saturating_sub(start),
        });
    }
}
