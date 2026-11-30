//! Narrowly audited `unsafe` OS runtime for `zeus-probe`:
//! 1. File-backed `mmap(MAP_SHARED)` lock-free `ZEUSPRB1` shared-memory ring buffer (`AtomicU64`).
//! 2. Executable JIT/RWX trampoline verification on macOS (`MAP_JIT` / `pthread_jit_write_protect_np` / `sys_icache_invalidate`).

#[cfg(unix)]
use crate::probe::{
    PROBE_RING_HEADER_BYTES, PROBE_RING_MAGIC, PROBE_RING_VERSION, ProbeEventRecord,
    ProbeRingSnapshot, decode_probe_ring,
};
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

/// File-backed `mmap(MAP_SHARED)` lock-free `ZEUSPRB1` ring buffer shared between host & target.
#[cfg(unix)]
pub struct LiveShmRing {
    ptr: *mut u8,
    total_bytes: usize,
    capacity: usize,
}

#[cfg(unix)]
impl LiveShmRing {
    /// Create or open a shared-memory ring buffer backed by `path`.
    pub fn create(path: &Path, capacity: usize) -> Result<Self, String> {
        let cap = capacity.max(4096).next_power_of_two();
        let total_bytes = PROBE_RING_HEADER_BYTES + cap;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Failed to create SHM ring {}: {e}", path.display()))?;
        file.set_len(total_bytes as u64)
            .map_err(|e| format!("Failed to size SHM ring: {e}"))?;
        let mut hdr = [0u8; PROBE_RING_HEADER_BYTES];
        hdr[0..8].copy_from_slice(&PROBE_RING_MAGIC.to_le_bytes());
        hdr[8..12].copy_from_slice(&PROBE_RING_VERSION.to_le_bytes());
        hdr[16..24].copy_from_slice(&(cap as u64).to_le_bytes());
        file.write_all(&hdr)
            .map_err(|e| format!("Failed to write SHM ring header: {e}"))?;
        file.flush().map_err(|e| format!("flush failed: {e}"))?;

        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` is open with `total_bytes` length and `MAP_SHARED` maps it cleanly.
        let mapped = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err("mmap(MAP_SHARED) failed for LiveShmRing.".into());
        }
        Ok(Self {
            ptr: mapped.cast::<u8>(),
            total_bytes,
            capacity: cap,
        })
    }

    /// Push one [`ProbeEventRecord`] lock-free using Release store on `write_head`.
    pub fn push_event(&self, ev: &ProbeEventRecord) -> Result<(), String> {
        let payload_len = ev.payload.len().min(4096);
        let aligned_payload = (payload_len + 7) & !7;
        let total_len = 136 + aligned_payload;

        // SAFETY: Header offsets 24 and 32 are 8-byte aligned within `PROBE_RING_HEADER_BYTES`.
        let head_atom = unsafe { &*(self.ptr.add(24).cast::<AtomicU64>()) };
        let tail_atom = unsafe { &*(self.ptr.add(32).cast::<AtomicU64>()) };
        let head = head_atom.load(Ordering::Acquire);
        let tail = tail_atom.load(Ordering::Acquire);
        if (head - tail) as usize + total_len > self.capacity {
            let drop_atom = unsafe { &*(self.ptr.add(40).cast::<AtomicU64>()) };
            drop_atom.fetch_add(1, Ordering::Relaxed);
            return Err("SHM ring buffer full".into());
        }

        let mut rec = Vec::with_capacity(total_len);
        rec.extend_from_slice(&(total_len as u32).to_le_bytes());
        rec.push(ev.event_kind as u8);
        rec.extend_from_slice(&[0u8; 3]);
        rec.extend_from_slice(&ev.seq.to_le_bytes());
        rec.extend_from_slice(&ev.timestamp_ns.to_le_bytes());
        rec.extend_from_slice(&ev.tid.to_le_bytes());
        rec.extend_from_slice(&ev.hook_id.to_le_bytes());
        rec.extend_from_slice(&(payload_len as u32).to_le_bytes());
        rec.extend_from_slice(&ev.pc.to_le_bytes());
        rec.extend_from_slice(&ev.ret_addr.to_le_bytes());
        rec.extend_from_slice(&ev.indirect_target.to_le_bytes());
        rec.extend_from_slice(&ev.ret_val.to_le_bytes());
        for a in ev.args {
            rec.extend_from_slice(&a.to_le_bytes());
        }
        rec.extend_from_slice(&ev.payload[..payload_len]);
        rec.resize(total_len, 0);

        for (i, &b) in rec.iter().enumerate() {
            let idx = ((head + i as u64) % self.capacity as u64) as usize;
            // SAFETY: `idx < self.capacity`, inside mapped region.
            unsafe {
                *self.ptr.add(PROBE_RING_HEADER_BYTES + idx) = b;
            }
        }
        head_atom.store(head + total_len as u64, Ordering::Release);
        Ok(())
    }

    pub fn snapshot(&self) -> Result<ProbeRingSnapshot, String> {
        // SAFETY: `self.ptr` points to a valid mapped buffer of `self.total_bytes`.
        let slice = unsafe { core::slice::from_raw_parts(self.ptr, self.total_bytes) };
        decode_probe_ring(slice)
    }
}

#[cfg(unix)]
impl Drop for LiveShmRing {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: Unmaps the exact slice allocated in `create`.
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.total_bytes);
            }
        }
    }
}

/// Execute relocated trampoline machine code in a live JIT/executable page to verify CPU execution.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn execute_trampoline_u64(machine_code: &[u8], arg0: u64) -> Result<u64, String> {
    if machine_code.is_empty() || machine_code.len() > 4096 {
        return Err("Trampoline machine code length out of bounds (1..=4096).".into());
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let flags = libc::MAP_ANON | libc::MAP_PRIVATE | libc::MAP_JIT;
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    let flags = libc::MAP_ANON | libc::MAP_PRIVATE;

    let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
    // SAFETY: Allocates one private anonymous executable page (4096 bytes).
    let page = unsafe { libc::mmap(core::ptr::null_mut(), 4096, prot, flags, -1, 0) };
    if page == libc::MAP_FAILED {
        return Err("mmap executable page failed for trampoline verification.".into());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    unsafe extern "C" {
        fn pthread_jit_write_protect_np(enabled: libc::c_int);
        fn sys_icache_invalidate(start: *mut core::ffi::c_void, len: libc::size_t);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    // SAFETY: Toggles per-thread MAP_JIT W^X to write code, restores RX, and flushes I-cache.
    unsafe {
        pthread_jit_write_protect_np(0);
        core::ptr::copy_nonoverlapping(
            machine_code.as_ptr(),
            page.cast::<u8>(),
            machine_code.len(),
        );
        pthread_jit_write_protect_np(1);
        sys_icache_invalidate(page, machine_code.len());
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    // SAFETY: Copies code into RWX page on x86_64 / Linux.
    unsafe {
        core::ptr::copy_nonoverlapping(
            machine_code.as_ptr(),
            page.cast::<u8>(),
            machine_code.len(),
        );
    }

    // SAFETY: Caller supplies valid `extern "C" fn(u64) -> u64` machine code; page is unmapped right after.
    let func: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(page) };
    let res = func(arg0);
    // SAFETY: Releases mapped page.
    unsafe { libc::munmap(page, 4096) };
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ProbeEventKind;

    #[test]
    fn live_shm_ring_and_jit_trampoline_execution() {
        let path =
            std::env::temp_dir().join(format!("zeus_probe_shm_test_{}.shm", std::process::id()));
        let shm = LiveShmRing::create(&path, 8192).unwrap();
        shm.push_event(&ProbeEventRecord {
            event_kind: ProbeEventKind::Enter,
            seq: 1,
            timestamp_ns: 100,
            tid: 1,
            hook_id: 9,
            pc: 0x1000,
            ret_addr: 0x1020,
            indirect_target: 0x2000,
            ret_val: 0,
            args: [7, 8, 0, 0, 0, 0, 0, 0],
            payload: b"LIVE_SHM_OK".to_vec(),
        })
        .unwrap();
        let snap = shm.snapshot().unwrap();
        assert_eq!(snap.events.len(), 1);
        assert_eq!(snap.events[0].payload, b"LIVE_SHM_OK");
        drop(shm);
        let _ = std::fs::remove_file(&path);

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            // add x0, x0, #13; ret
            let code = [0x00u8, 0x34, 0x00, 0x91, 0xC0, 0x03, 0x5F, 0xD6];
            assert_eq!(execute_trampoline_u64(&code, 29).unwrap(), 42);
        }
    }
}
