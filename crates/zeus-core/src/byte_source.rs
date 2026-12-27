use crate::{patch::PatchLayer, sha256_hex, sha256_reader};
use memmap2::{Mmap, MmapMut, MmapOptions};
use std::{
    borrow::Cow,
    fmt,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    ops::Deref,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

const OWNED_FILE_LIMIT: usize = 4 * 1024 * 1024;
const PACKED_IMAGE_LIMIT: usize = 2 * 1024 * 1024;

/// An immutable, cheaply cloned binary image. Large inputs use a private disk snapshot.
#[derive(Clone)]
pub struct ByteSource(Arc<Image>);

/// Construct a packed byte image with bounded heap use while appending extents.
#[derive(Default)]
pub struct ByteSourceBuilder {
    bytes: Vec<u8>,
    snapshot: Option<io::BufWriter<File>>,
    length: usize,
}

impl ByteSourceBuilder {
    pub fn len(&self) -> usize {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let length = self
            .length
            .checked_add(bytes.len())
            .filter(|&len| len <= isize::MAX as usize)
            .ok_or_else(|| io::Error::other("Byte image exceeds the addressable range."))?;
        if length > PACKED_IMAGE_LIMIT && self.snapshot.is_none() {
            let mut snapshot = io::BufWriter::new(tempfile::tempfile()?);
            snapshot.write_all(&self.bytes)?;
            self.bytes = Vec::new();
            self.snapshot = Some(snapshot);
        }
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.write_all(bytes)?;
        } else {
            self.bytes.extend_from_slice(bytes);
        }
        self.length = length;
        Ok(())
    }

    pub fn finish(self) -> io::Result<ByteSource> {
        match self.snapshot {
            Some(snapshot) => {
                ByteSource::map_snapshot(snapshot.into_inner().map_err(|e| e.into_error())?)
            }
            None => Ok(ByteSource::from(Arc::<[u8]>::from(self.bytes))),
        }
    }
}

struct Image {
    storage: Storage,
    sha256: OnceLock<String>,
}

enum Storage {
    Owned(Arc<[u8]>),
    Mapped {
        bytes: Mmap,
        snapshot: Arc<Mutex<File>>,
        overlays: Vec<Arc<PatchLayer>>,
    },
    /// Zero-copy read-only mmap directly over an immutable file (e.g. binaries > 4 MiB or dyld_shared_cache).
    ReadOnlyDirect {
        bytes: Mmap,
        file: Arc<Mutex<File>>,
    },
}

impl ByteSource {
    fn new(storage: Storage) -> Self {
        Self(Arc::new(Image {
            storage,
            sha256: OnceLock::new(),
        }))
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_with_inline_limit(path, OWNED_FILE_LIMIT)
    }

    /// Use a disk snapshot for partitions larger than the assembly buffer.
    pub fn open_partition(path: &Path) -> io::Result<Self> {
        Self::open_with_inline_limit(path, PACKED_IMAGE_LIMIT)
    }

    #[allow(unsafe_code)]
    pub fn open_with_inline_limit(path: &Path, inline_limit: usize) -> io::Result<Self> {
        let (target, file, before, len) = open_validated_regular_file(path)?;

        let source = if len == 0 {
            Self::from(Arc::from(&[][..]))
        } else if len <= inline_limit {
            let mut data = Vec::with_capacity(len);
            (&file).take(before.len() + 1).read_to_end(&mut data)?;
            Self::from(Arc::from(data))
        } else {
            // SAFETY: Read-only mapping of a validated regular file; patching creates a private COW mapping.
            let bytes = unsafe { MmapOptions::new().map(&file)? };
            Self::new(Storage::ReadOnlyDirect {
                bytes,
                file: Arc::new(Mutex::new(file)),
            })
        };
        verify_unchanged(&target, &before, source.len(), len)?;
        Ok(source)
    }

    /// Open using an explicit private disk snapshot when truncation-resilient backing is needed.
    pub fn open_snapshot(path: &Path) -> io::Result<Self> {
        let (target, file, before, len) = open_validated_regular_file(path)?;
        let source = if len <= OWNED_FILE_LIMIT {
            let mut data = Vec::with_capacity(len);
            (&file).take(before.len() + 1).read_to_end(&mut data)?;
            Self::from(Arc::from(data))
        } else {
            let snapshot = snapshot_file(&file, before.len())?;
            if snapshot.metadata()?.len() != before.len() {
                return Err(changed_input());
            }
            Self::map_snapshot(snapshot)?
        };
        verify_unchanged(&target, &before, source.len(), len)?;
        Ok(source)
    }

    /// Read a bounded window from a pristine snapshot without faulting it into the mapping.
    /// Owned images and patched views yield a borrowed slice instead.
    pub fn read_window(&self, offset: usize, length: usize) -> io::Result<Cow<'_, [u8]>> {
        let view = offset
            .checked_add(length)
            .and_then(|end| self.get(offset..end))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Byte window exceeds the image.",
                )
            })?;
        let backing_file = match &self.0.storage {
            Storage::Mapped {
                snapshot, overlays, ..
            } if overlays.is_empty() => Some(snapshot),
            Storage::ReadOnlyDirect { file, .. } => Some(file),
            _ => None,
        };
        if let Some(snapshot) = backing_file {
            let mut file = snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut bytes = vec![0; length];
            file.seek(SeekFrom::Start(offset as u64))?;
            file.read_exact(&mut bytes)?;
            return Ok(Cow::Owned(bytes));
        }
        Ok(Cow::Borrowed(view))
    }

    #[allow(unsafe_code)]
    fn map_snapshot(snapshot: File) -> io::Result<Self> {
        // SAFETY: The snapshot has no external path and we never modify or resize it.
        let bytes = unsafe { MmapOptions::new().map(&snapshot)? };
        Ok(Self::new(Storage::Mapped {
            bytes,
            snapshot: Arc::new(Mutex::new(snapshot)),
            overlays: Vec::new(),
        }))
    }

    pub fn from_chunks<'a>(
        chunks: impl IntoIterator<Item = &'a [u8]>,
        length: usize,
    ) -> io::Result<Self> {
        if length <= OWNED_FILE_LIMIT {
            let mut output = Vec::with_capacity(length);
            for chunk in chunks {
                if chunk.len() > length - output.len() {
                    return Err(changed_input());
                }
                output.extend_from_slice(chunk);
            }
            if output.len() != length {
                return Err(changed_input());
            }
            return Ok(Self::from(Arc::from(output)));
        }
        if length > isize::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Byte view exceeds the addressable range.",
            ));
        }
        let file = tempfile::tempfile()?;
        let mut output = io::BufWriter::new(&file);
        let mut remaining = length;
        for chunk in chunks {
            remaining = remaining
                .checked_sub(chunk.len())
                .ok_or_else(changed_input)?;
            output.write_all(chunk)?;
        }
        if remaining != 0 {
            return Err(changed_input());
        }
        output.flush()?;
        drop(output);
        Self::map_snapshot(file)
    }

    /// Map an immutable file read-only without copying it to a temporary snapshot.
    /// Ideal for multi-gigabyte read-only caches (e.g. Apple dyld_shared_cache).
    #[allow(unsafe_code)]
    pub fn open_read_only_direct(path: &Path) -> io::Result<Self> {
        let meta = path.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Select a regular file.",
            ));
        }
        let file = File::open(path)?;
        let len = meta.len();
        if usize::try_from(len)
            .ok()
            .filter(|&n| n <= isize::MAX as usize)
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "File exceeds the addressable image size.",
            ));
        }
        if len == 0 {
            return Ok(Self::from(Arc::from(&[][..])));
        }
        // SAFETY: Caller uses this for immutable files (such as OS dyld_shared_cache).
        let bytes = unsafe { MmapOptions::new().map(&file)? };
        Ok(Self::new(Storage::ReadOnlyDirect {
            bytes,
            file: Arc::new(Mutex::new(file)),
        }))
    }

    pub fn is_file_backed(&self) -> bool {
        matches!(
            &self.0.storage,
            Storage::Mapped { .. } | Storage::ReadOnlyDirect { .. }
        )
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Hash a pristine disk snapshot through a bounded buffer to keep its pages out of the map's RSS.
    pub fn sha256(&self) -> io::Result<String> {
        if let Some(hash) = self.0.sha256.get() {
            return Ok(hash.clone());
        }
        let backing_file = match &self.0.storage {
            Storage::Mapped {
                snapshot, overlays, ..
            } if overlays.is_empty() => Some(snapshot),
            Storage::ReadOnlyDirect { file, .. } => Some(file),
            _ => None,
        };
        if let Some(snapshot) = backing_file {
            let mut file = snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hash) = self.0.sha256.get() {
                return Ok(hash.clone());
            }
            file.rewind()?;
            let hash = sha256_reader(&mut *file)?;
            let _ = self.0.sha256.set(hash.clone());
            return Ok(hash);
        }
        Ok(self.0.sha256.get_or_init(|| sha256_hex(self)).clone())
    }

    /// Apply patches to a new image while sharing all unmodified file pages.
    pub fn with_patches(&self, patches: &PatchLayer) -> io::Result<Self> {
        if patches.active_count() == 0 {
            return Ok(self.clone());
        }
        match &self.0.storage {
            Storage::Owned(bytes) => Ok(Self::from(Arc::from(patches.apply_to(bytes)))),
            Storage::ReadOnlyDirect { file, .. } => {
                let mut bytes = copy_mapping(file, &[])?;
                patches.apply_in_place(&mut bytes);
                let overlays = vec![Arc::new(patches.clone())];
                Ok(Self::new(Storage::Mapped {
                    bytes: bytes.make_read_only()?,
                    snapshot: Arc::clone(file),
                    overlays,
                }))
            }
            Storage::Mapped {
                snapshot, overlays, ..
            } => {
                let mut bytes = copy_mapping(snapshot, overlays)?;
                patches.apply_in_place(&mut bytes);
                let mut overlays = overlays.clone();
                overlays.push(Arc::new(patches.clone()));
                Ok(Self::new(Storage::Mapped {
                    bytes: bytes.make_read_only()?,
                    snapshot: Arc::clone(snapshot),
                    overlays,
                }))
            }
        }
    }

    /// Work on a private mutable copy without allocating the full file on the heap.
    pub fn with_mutable_copy<T>(&self, edit: impl FnOnce(&mut [u8]) -> T) -> io::Result<T> {
        match &self.0.storage {
            Storage::Owned(bytes) => Ok(edit(&mut bytes.to_vec())),
            Storage::ReadOnlyDirect { file, .. } => Ok(edit(&mut copy_mapping(file, &[])?)),
            Storage::Mapped {
                snapshot, overlays, ..
            } => Ok(edit(&mut copy_mapping(snapshot, overlays)?)),
        }
    }
}

impl From<Arc<[u8]>> for ByteSource {
    fn from(bytes: Arc<[u8]>) -> Self {
        Self::new(Storage::Owned(bytes))
    }
}

impl Deref for ByteSource {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

impl AsRef<[u8]> for ByteSource {
    fn as_ref(&self) -> &[u8] {
        match &self.0.storage {
            Storage::Owned(bytes) => bytes,
            Storage::Mapped { bytes, .. } | Storage::ReadOnlyDirect { bytes, .. } => bytes,
        }
    }
}

impl fmt::Debug for ByteSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteSource")
            .field("len", &self.len())
            .field("file_backed", &self.is_file_backed())
            .finish()
    }
}

fn open_validated_regular_file(
    path: &Path,
) -> io::Result<(std::path::PathBuf, File, std::fs::Metadata, usize)> {
    // Check before opening to avoid blocking on non-regular inputs such as pipes.
    let meta = path.metadata()?;
    let target = if meta.is_file() {
        path.to_path_buf()
    } else if meta.is_dir() {
        crate::bundle::resolve_bundle_executable(path).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Select a regular file or macOS bundle (.app, .framework, .kext, .xpc, .appex, .bundle).",
            )
        })?
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select a regular file or macOS bundle (.app, .framework, .kext, .xpc, .appex, .bundle).",
        ));
    };
    let file = File::open(&target)?;
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select a regular file.",
        ));
    }
    let len = usize::try_from(before.len())
        .ok()
        .filter(|&len| len <= isize::MAX as usize)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "File exceeds the addressable image size.",
            )
        })?;
    Ok((target, file, before, len))
}

fn verify_unchanged(
    path: &Path,
    before: &std::fs::Metadata,
    actual_len: usize,
    expected_len: usize,
) -> io::Result<()> {
    let after = path.metadata()?;
    if actual_len != expected_len
        || after.len() != before.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(changed_input());
    }
    Ok(())
}

fn changed_input() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "The file changed while it was being opened.",
    )
}

#[allow(unsafe_code)]
fn copy_mapping(snapshot: &Mutex<File>, overlays: &[Arc<PatchLayer>]) -> io::Result<MmapMut> {
    let file = snapshot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: The snapshot is private and immutable. Writes to this mapping are copy-on-write.
    let mut bytes = unsafe { MmapOptions::new().map_copy(&*file)? };
    for patches in overlays {
        patches.apply_in_place(&mut bytes);
    }
    Ok(bytes)
}

fn snapshot_file(source: &File, length: u64) -> io::Result<File> {
    #[cfg(target_vendor = "apple")]
    {
        use rustix::fs::{CWD, CloneFlags, fclonefileat};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("snapshot");
        if fclonefileat(source, CWD, &path, CloneFlags::NOOWNERCOPY).is_ok() {
            let snapshot = File::open(&path)?;
            std::fs::remove_file(path)?;
            return Ok(snapshot);
        }
    }

    let mut snapshot = tempfile::tempfile()?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if rustix::fs::ioctl_ficlone(&snapshot, source).is_ok() {
        return Ok(snapshot);
    }
    io::copy(&mut source.take(length), &mut snapshot)?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{SeekFrom, Write};

    #[test]
    fn mapped_snapshot_and_patch_views_survive_truncating_the_input() {
        let mut input = tempfile::NamedTempFile::new().unwrap();
        let offset = OWNED_FILE_LIMIT + 4096;
        input.seek(SeekFrom::Start(offset as u64)).unwrap();
        input.write_all(b"abcd").unwrap();
        let source = ByteSource::open_snapshot(input.path()).unwrap();
        assert!(source.is_file_backed());
        let hash = source.sha256().unwrap();

        let mut patches = PatchLayer::new();
        patches
            .record(&source, offset + 1, None, b"BC".to_vec(), "preview")
            .unwrap();
        let edited = source.with_patches(&patches).unwrap();
        assert!(edited.is_file_backed());
        assert_eq!(&edited[offset..], b"aBCd");
        input.seek(SeekFrom::Start(offset as u64)).unwrap();
        let mut original = [0u8; 4];
        input.read_exact(&mut original).unwrap();
        assert_eq!(&original, b"abcd");

        input.as_file().set_len(0).unwrap();
        assert_eq!(&source[offset..], b"abcd");
        assert_eq!(&edited[offset..], b"aBCd");
        assert_eq!(source.sha256().unwrap(), hash);
        assert_eq!(sha256_hex(&source), hash);
    }

    #[test]
    fn open_large_file_uses_direct_readonly_mmap_and_cow_patches() {
        let mut input = tempfile::NamedTempFile::new().unwrap();
        let offset = OWNED_FILE_LIMIT + 4096;
        input.seek(SeekFrom::Start(offset as u64)).unwrap();
        input.write_all(b"abcd").unwrap();
        let source = ByteSource::open(input.path()).unwrap();
        assert!(source.is_file_backed());
        assert!(matches!(source.0.storage, Storage::ReadOnlyDirect { .. }));
        let hash = source.sha256().unwrap();
        assert_eq!(sha256_hex(&source), hash);

        let mut patches = PatchLayer::new();
        patches
            .record(&source, offset + 1, None, b"BC".to_vec(), "preview")
            .unwrap();
        let edited = source.with_patches(&patches).unwrap();
        assert!(edited.is_file_backed());
        assert_eq!(&edited[offset..], b"aBCd");
        assert_eq!(&source[offset..], b"abcd");

        // Original disk file remains unmodified.
        input.seek(SeekFrom::Start(offset as u64)).unwrap();
        let mut on_disk = [0u8; 4];
        input.read_exact(&mut on_disk).unwrap();
        assert_eq!(&on_disk, b"abcd");
    }
}
