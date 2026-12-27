#![forbid(unsafe_code)]
//! Offline Windows Minidump (`.dmp`) & Kernel Crash Dump (`PAGEDU64`) Debugging Session.

use crate::gdb_rsp::{StackFrame, unwind_backtrace};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Endian;
use zeus_formats::minidump::{CrashDump, DumpModule, DumpPebTebInfo, DumpThread, parse_crash_dump};

/// Pure-Rust, zero-`unsafe` offline crash dump inspection & virtual-memory debugging session.
#[derive(Clone, Debug)]
pub struct DumpDebugSession {
    bytes: Arc<[u8]>,
    dump: CrashDump,
}

impl DumpDebugSession {
    pub fn open(bytes: Arc<[u8]>) -> Result<Self, String> {
        let dump = parse_crash_dump(&bytes)?;
        Ok(Self { bytes, dump })
    }

    pub fn dump(&self) -> &CrashDump {
        &self.dump
    }

    pub fn modules(&self) -> &[DumpModule] {
        &self.dump.modules
    }

    pub fn threads(&self) -> &[DumpThread] {
        &self.dump.threads
    }

    pub fn peb_teb(&self) -> &[DumpPebTebInfo] {
        &self.dump.peb_teb
    }

    pub fn registers(&self, tid: Option<u32>) -> Result<BTreeMap<String, u64>, String> {
        let thread = match tid {
            Some(id) => self
                .dump
                .threads
                .iter()
                .find(|t| t.thread_id == id)
                .ok_or_else(|| format!("Thread {id} not found in crash dump."))?,
            None => self
                .dump
                .threads
                .first()
                .ok_or("No threads recorded in crash dump.")?,
        };
        Ok(thread.registers.clone())
    }

    pub fn read_memory(&self, va: u64, len: usize) -> Result<Vec<u8>, String> {
        self.dump.read_virtual(&self.bytes, va, len)
    }

    pub fn read_memory_with_cr3(&self, cr3: u64, va: u64, len: usize) -> Result<Vec<u8>, String> {
        self.dump.read_virtual_with_cr3(&self.bytes, cr3, va, len)
    }

    pub fn kernel_modules(&self) -> Result<Vec<zeus_formats::minidump::KernelModuleEntry>, String> {
        self.dump.walk_kernel_modules(&self.bytes)
    }

    pub fn kernel_processes(
        &self,
    ) -> Result<Vec<zeus_formats::minidump::KernelProcessEntry>, String> {
        self.dump.walk_kernel_processes(&self.bytes, None)
    }

    pub fn kernel_processes_with_offsets(
        &self,
        offsets: Option<zeus_formats::minidump::KernelProcessOffsets>,
    ) -> Result<Vec<zeus_formats::minidump::KernelProcessEntry>, String> {
        self.dump.walk_kernel_processes(&self.bytes, offsets)
    }

    pub fn kernel_threads(
        &self,
        eprocess_va: u64,
        offsets: Option<zeus_formats::minidump::KernelProcessOffsets>,
    ) -> Result<Vec<zeus_formats::minidump::KernelThreadEntry>, String> {
        self.dump
            .walk_kernel_threads(&self.bytes, eprocess_va, offsets)
    }

    pub fn effective_kernel_offsets(&self) -> zeus_formats::minidump::KernelProcessOffsets {
        self.dump.effective_kernel_offsets(&self.bytes)
    }

    pub fn backtrace(
        &self,
        tid: Option<u32>,
        analysis: Option<&Analysis>,
    ) -> Result<Vec<StackFrame>, String> {
        let thread = match tid {
            Some(id) => self
                .dump
                .threads
                .iter()
                .find(|t| t.thread_id == id)
                .ok_or_else(|| format!("Thread {id} not found in crash dump."))?,
            None => self
                .dump
                .threads
                .first()
                .ok_or("No threads recorded in crash dump.")?,
        };
        Ok(unwind_backtrace(
            |addr, len| self.read_memory(addr, len),
            &thread.registers,
            thread.pc,
            self.dump.architecture,
            Endian::Little,
            analysis,
            24,
        ))
    }

    /// Deobfuscate `KDDEBUGGER_DATA64` (`KDBG`) from a Windows kernel crash dump.
    pub fn deobfuscate_kdbg(
        &mut self,
        ki_wait_never: u64,
        ki_wait_always: u64,
    ) -> Result<zeus_formats::minidump::KdbgInfo, String> {
        self.dump
            .deobfuscate_kdbg(&self.bytes, ki_wait_never, ki_wait_always)
    }

    /// Project the dump's mapped code & data regions into a live [`Analysis`] ready for decompilation & mounting.
    pub fn build_analysis(&self) -> Result<Analysis, String> {
        let (image, layout) = self.dump.to_layout(&self.bytes);
        if image.is_empty() {
            return Err("Crash dump contains no mapped memory regions to analyze.".into());
        }
        Ok(Analysis::with_layout(Arc::from(image), layout, &mut |_| {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;
    use zeus_formats::minidump::build_synthetic_minidump;

    #[test]
    fn dump_session_reads_memory_threads_and_builds_analysis() {
        let code_va = 0x0000_7FF6_2000_1000u64;
        // x86-64: mov eax, 0x1337; ret
        let code = vec![0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3];
        let dmp = build_synthetic_minidump(
            Architecture::X86_64,
            &[("target.exe", 0x0000_7FF6_2000_0000, 0x4000)],
            &[(77, 0, code_va, 0x7F_1000)],
            Some((77, 0x8000_0003, code_va)),
            &[(code_va, code.clone(), 0x20)],
        );
        let session = DumpDebugSession::open(Arc::from(dmp)).unwrap();
        assert_eq!(session.threads().len(), 1);
        assert_eq!(session.read_memory(code_va, 6).unwrap(), code);
        let regs = session.registers(Some(77)).unwrap();
        assert_eq!(regs.get("rip").copied(), Some(code_va));
        let frames = session.backtrace(Some(77), None).unwrap();
        assert_eq!(frames.first().map(|f| f.pc), Some(code_va));
        let analysis = session.build_analysis().unwrap();
        assert!(analysis.function(code_va).is_some());
    }
}
