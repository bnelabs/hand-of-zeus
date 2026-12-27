#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeus_core::{ByteSource, arch::Endian};

// NXP IPCF ipc_ring has a u64 initialization marker, two u32 indexes,
// and fixed-size elements. The peer's read index controls a writer's ring.
const HEADER_SIZE: usize = 16;
const INIT_DONE: u64 = 0x474e_4952_4643_5049;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IpcfSnapshot {
    pub local: RingSpec,
    pub remote: RingSpec,
    pub usable_slots: u16,
    pub element_size: u8,
    pub endian: Endian,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RingSpec {
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub offset: usize,
}

#[derive(Serialize)]
pub(crate) struct IpcfReport {
    pub local: RingReport,
    pub remote: RingReport,
    pub usable_slots: u16,
    pub element_size: u8,
    pub items: Vec<Element>,
    pub total: usize,
    pub next_offset: Option<usize>,
}

#[derive(Serialize)]
pub(crate) struct RingReport {
    pub name: String,
    pub path: PathBuf,
    pub sha256: String,
    pub offset: usize,
    pub write_index: usize,
    pub peer_read_index: usize,
}

#[derive(Serialize)]
pub(crate) struct Element {
    source: String,
    destination: String,
    ring_index: usize,
    file_offset: usize,
    hex: String,
}

struct Ring {
    bytes: ByteSource,
    write: usize,
    read: usize,
    offset: usize,
}

impl Ring {
    fn open(
        directory: &Path,
        spec: &RingSpec,
        extent: usize,
        endian: Endian,
        slots: usize,
    ) -> Result<Self, String> {
        let bytes = ByteSource::open(&directory.join(&spec.path)).map_err(|e| e.to_string())?;
        if spec
            .offset
            .checked_add(extent)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(format!("IPCF ring extent exceeds {}.", spec.name));
        }
        let header = &bytes[spec.offset..spec.offset + HEADER_SIZE];
        let sentinel: [u8; 8] = header[..8]
            .try_into()
            .map_err(|_| format!("Malformed IPCF header for {}.", spec.name))?;
        let sentinel = match endian {
            Endian::Little => u64::from_le_bytes(sentinel),
            Endian::Big => u64::from_be_bytes(sentinel),
        };
        if sentinel != INIT_DONE {
            return Err(format!("IPCF ring is not initialized for {}.", spec.name));
        }
        let number = |data: [u8; 4]| match endian {
            Endian::Little => u32::from_le_bytes(data) as usize,
            Endian::Big => u32::from_be_bytes(data) as usize,
        };
        let write = number(
            header[8..12]
                .try_into()
                .map_err(|_| format!("Malformed IPCF write cursor for {}.", spec.name))?,
        );
        let read = number(
            header[12..16]
                .try_into()
                .map_err(|_| format!("Malformed IPCF read cursor for {}.", spec.name))?,
        );
        if write >= slots || read >= slots {
            return Err(format!(
                "IPCF ring index exceeds its slots for {}.",
                spec.name
            ));
        }
        Ok(Self {
            bytes,
            write,
            read,
            offset: spec.offset,
        })
    }

    fn report(&self, spec: &RingSpec, peer_read: usize) -> Result<RingReport, String> {
        Ok(RingReport {
            name: spec.name.clone(),
            path: spec.path.clone(),
            sha256: self.bytes.sha256().map_err(|e| e.to_string())?,
            offset: self.offset,
            write_index: self.write,
            peer_read_index: peer_read,
        })
    }
}

pub(crate) fn inspect(
    spec: IpcfSnapshot,
    directory: &Path,
    offset: usize,
    limit: usize,
) -> Result<IpcfReport, String> {
    if spec.local.name.trim().is_empty()
        || spec.remote.name.trim().is_empty()
        || spec.local.name == spec.remote.name
    {
        return Err("Supply two distinct IPCF endpoint names.".into());
    }
    let slots = spec
        .usable_slots
        .checked_add(1)
        .filter(|&n| n > 1)
        .ok_or("Invalid IPCF capacity.")?;
    let slots = usize::from(slots);
    let element_size = usize::from(spec.element_size);
    if element_size == 0 || !element_size.is_multiple_of(8) {
        return Err("IPCF element size must be a positive multiple of eight.".into());
    }
    let extent = slots
        .checked_mul(element_size)
        .and_then(|n| n.checked_add(HEADER_SIZE))
        .ok_or("IPCF ring size overflow.")?;
    let local = Ring::open(directory, &spec.local, extent, spec.endian, slots)?;
    let remote = Ring::open(directory, &spec.remote, extent, spec.endian, slots)?;
    let pending = |write, read| (write + slots - read) % slots;
    let local_count = pending(local.write, remote.read);
    let remote_count = pending(remote.write, local.read);
    let total = local_count + remote_count;
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let mut items = Vec::with_capacity(end - start);
    for n in start..end {
        let (ring, read, position, from, to) = if n < local_count {
            (&local, remote.read, n, &spec.local.name, &spec.remote.name)
        } else {
            (
                &remote,
                local.read,
                n - local_count,
                &spec.remote.name,
                &spec.local.name,
            )
        };
        let index = (read + position) % slots;
        let at = ring.offset + HEADER_SIZE + index * element_size;
        items.push(Element {
            source: from.clone(),
            destination: to.clone(),
            ring_index: index,
            file_offset: at,
            hex: crate::evidence::hex_bytes(&ring.bytes[at..at + element_size]),
        });
    }
    Ok(IpcfReport {
        local: local.report(&spec.local, remote.read)?,
        remote: remote.report(&spec.remote, local.read)?,
        usable_slots: spec.usable_slots,
        element_size: spec.element_size,
        items,
        total,
        next_offset: (end < total).then_some(end),
    })
}
