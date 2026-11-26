//! Single-threaded MSVC exception_ptr ownership and object copies in guest memory.

use super::{
    CallFrame, EmuStopReason, Exception, ExceptionCopy, Import, Registers, Runtime, ZirEmulator,
};
use std::{cell::RefCell, collections::BTreeMap};

#[derive(Clone, Copy)]
pub(in super::super) enum PointerOp {
    Create,
    Current,
    CopyException,
    Copy,
    Assign,
    Swap,
    Compare,
    ToBool,
    Destroy,
}

pub(super) fn import(name: &str) -> Option<Import> {
    let selector = name.strip_prefix("?__ExceptionPtr")?.split_once("@@")?.0;
    Some(Import::ExceptionPtr(match selector {
        "Create" => PointerOp::Create,
        "CurrentException" => PointerOp::Current,
        "CopyException" => PointerOp::CopyException,
        "Copy" => PointerOp::Copy,
        "Assign" => PointerOp::Assign,
        "Swap" => PointerOp::Swap,
        "Compare" => PointerOp::Compare,
        "ToBool" => PointerOp::ToBool,
        "Destroy" => PointerOp::Destroy,
        "Rethrow" => return Some(Import::RethrowExceptionPtr),
        _ => return None,
    }))
}

struct SavedException {
    exception: Exception,
    owners: usize,
}

/// The heap contains the record followed by an opaque control-block identity.
const CONTROL_OFFSET: u64 = 0xa0;

#[derive(Default)]
pub(in super::super) struct ExceptionPtrs {
    saved: RefCell<BTreeMap<u64, SavedException>>,
}

impl ExceptionPtrs {
    pub(in super::super) fn apply(
        &self,
        op: PointerOp,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        callers: &[CallFrame],
        max_call_depth: usize,
    ) -> Result<Option<u64>, EmuStopReason> {
        let destination = handle_address(emu.get_reg("rcx"))?;
        let source = emu.get_reg("rdx");
        match op {
            PointerOp::Create => write_handle(emu, destination, 0),
            PointerOp::Current | PointerOp::CopyException => {
                let record = match op {
                    PointerOp::Current => Exception::current(callers).cloned(),
                    _ => Some(Exception::from_cpp(runtime, 0, source, emu.get_reg("r8"))?),
                };
                if let Some(record) = record {
                    let old = self.read_handle(emu, destination)?;
                    let copied = match record.copied(emu, runtime, max_call_depth)? {
                        ExceptionCopy::Copied(exception)
                        | ExceptionCopy::Replacement(exception) => exception,
                    };
                    let address = emu.alloc_heap(CONTROL_OFFSET + 8);
                    emu.seed_memory(address, &copied.record());
                    self.saved.borrow_mut().insert(
                        address,
                        SavedException {
                            exception: copied,
                            owners: 1,
                        },
                    );
                    write_handle(emu, destination, address);
                    self.release(old, emu, runtime, max_call_depth)?;
                }
            }
            PointerOp::Copy | PointerOp::Assign => {
                let address = self.read_handle(emu, source)?;
                let old = if matches!(op, PointerOp::Assign) {
                    self.read_handle(emu, destination)?
                } else {
                    0
                };
                if address != old {
                    if let Some(entry) = self.saved.borrow_mut().get_mut(&address) {
                        entry.owners = entry.owners.checked_add(1).ok_or_else(invalid_handle)?;
                    }
                    write_handle(emu, destination, address);
                    self.release(old, emu, runtime, max_call_depth)?;
                } else if matches!(op, PointerOp::Copy) {
                    write_handle(emu, destination, address);
                }
            }
            PointerOp::Destroy => {
                let address = self.read_handle(emu, destination)?;
                self.release(address, emu, runtime, max_call_depth)?;
            }
            PointerOp::Swap => {
                let first = self.read_handle(emu, destination)?;
                let second = self.read_handle(emu, source)?;
                write_handle(emu, destination, second);
                write_handle(emu, source, first);
            }
            PointerOp::Compare => {
                return Ok(Some(u64::from(
                    self.read_handle(emu, destination)? == self.read_handle(emu, source)?,
                )));
            }
            PointerOp::ToBool => {
                return Ok(Some(u64::from(self.read_handle(emu, destination)? != 0)));
            }
        }
        Ok(None)
    }

    pub(super) fn rethrow(
        &self,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        max_call_depth: usize,
    ) -> Result<ExceptionCopy<Exception>, EmuStopReason> {
        let address = self.read_handle(emu, emu.get_reg("rcx"))?;
        let saved = self
            .saved
            .borrow()
            .get(&address)
            .map(|entry| entry.exception.clone());
        saved
            .ok_or_else(|| {
                EmuStopReason::Halted(
                    "Rethrowing an empty C++ exception_ptr requires std::bad_exception.".into(),
                )
            })?
            .copied(emu, runtime, max_call_depth)
    }

    fn read_handle(&self, emu: &ZirEmulator, address: u64) -> Result<u64, EmuStopReason> {
        let address = handle_address(address)?;
        let record = emu.read_int(address, 8);
        let control = emu.read_int(address + 8, 8);
        let valid = if record == 0 {
            control == 0
        } else {
            record.checked_add(CONTROL_OFFSET) == Some(control)
                && self.saved.borrow().contains_key(&record)
        };
        valid.then_some(record).ok_or_else(invalid_handle)
    }

    fn release(
        &self,
        address: u64,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        max_call_depth: usize,
    ) -> Result<(), EmuStopReason> {
        if address == 0 {
            return Ok(());
        }
        let last = {
            let mut saved = self.saved.borrow_mut();
            let entry = saved.get_mut(&address).ok_or_else(invalid_handle)?;
            entry.owners -= 1;
            (entry.owners == 0).then(|| saved.remove(&address).expect("live exception_ptr record"))
        };
        if let Some(last) = last {
            let registers = Registers::read(emu);
            last.exception
                .destroy(emu, runtime, max_call_depth, &registers)?;
        }
        Ok(())
    }
}

fn invalid_handle() -> EmuStopReason {
    EmuStopReason::Halted("Invalid or expired C++ exception_ptr.".into())
}

fn handle_address(address: u64) -> Result<u64, EmuStopReason> {
    (address != 0 && address <= u64::MAX - 15)
        .then_some(address)
        .ok_or_else(invalid_handle)
}

fn write_handle(emu: &mut ZirEmulator, address: u64, record: u64) {
    let control = if record == 0 {
        0
    } else {
        record + CONTROL_OFFSET
    };
    emu.write_int(address, record, 8);
    emu.write_int(address + 8, control, 8);
}
