//! C++ type matching, catch object construction and handler continuations.

use super::{EmuStopReason, ExceptionCopy, Runtime, ZirEmulator, image_bytes};
use std::sync::Arc;
use zeus_analysis::analysis::{
    Analysis, WindowsCppCatchableType, WindowsCppHandler, WindowsCppThrowInfo,
};

pub(super) const EXCEPTION_CODE: u32 = 0xe06d_7363;
pub(super) const FRAME_MAGIC: u64 = 0x1993_0520;
const REFERENCE: u32 = 8;
const SIMPLE_TYPE: u32 = 1;
const BY_REFERENCE_ONLY: u32 = 2;
const HAS_VIRTUAL_BASE: u32 = 4;
const WINRT: u32 = 8;

pub(super) struct ThrownObject {
    pub address: u64,
    pub metadata: Arc<WindowsCppThrowInfo>,
}

impl ThrownObject {
    pub(super) fn read(
        analysis: &Analysis,
        address: u64,
        info: u64,
    ) -> Result<Self, EmuStopReason> {
        if address == 0 || info == 0 {
            return Err(EmuStopReason::Halted(
                "C++ rethrow requires an active catch.".into(),
            ));
        }
        let metadata = analysis.windows_cpp_throw_info(info).ok_or_else(|| {
            EmuStopReason::Halted(format!(
                "Invalid or unsupported C++ ThrowInfo at 0x{info:X}."
            ))
        })?;
        Ok(Self {
            address,
            metadata: Arc::new(metadata),
        })
    }

    pub(super) fn copied(
        &self,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        max_call_depth: usize,
    ) -> Result<ExceptionCopy<Self>, EmuStopReason> {
        let unsupported =
            || EmuStopReason::Halted("Unsupported C++ exception_ptr object layout.".into());
        let ty = self.metadata.types.first().ok_or_else(unsupported)?;
        let size = ty.size as usize;
        if ty.attributes & WINRT != 0 || !(1..=1024 * 1024).contains(&size) {
            return Err(unsupported());
        }
        let destination = emu.alloc_heap(u64::from(ty.size));
        if let Some(copy) = ty
            .copy_constructor
            .filter(|_| ty.attributes & SIMPLE_TYPE == 0)
        {
            let source = adjusted_address(emu, self.address, ty).ok_or_else(unsupported)?;
            let parent = super::Registers::read(emu);
            let (_, escaped) = emu.run_windows_child(
                runtime,
                max_call_depth,
                &parent,
                copy,
                [
                    destination,
                    source,
                    u64::from(ty.attributes & HAS_VIRTUAL_BASE != 0),
                    0,
                ],
                true,
            )?;
            if let Some(exception) = escaped {
                return Ok(ExceptionCopy::Replacement(exception));
            }
        } else {
            emu.write_memory(destination, &emu.read_memory(self.address, size));
        }
        Ok(ExceptionCopy::Copied(Self {
            address: destination,
            metadata: self.metadata.clone(),
        }))
    }

    pub(super) fn retain_trivial_escape(
        &self,
        emu: &mut ZirEmulator,
    ) -> Result<Self, EmuStopReason> {
        let trivial = self
            .metadata
            .types
            .first()
            .filter(|ty| {
                self.metadata.destructor.is_none()
                    && ty.copy_constructor.is_none()
                    && ty.attributes & WINRT == 0
                    && (1..=1024 * 1024).contains(&ty.size)
            })
            .ok_or_else(|| {
                EmuStopReason::Halted(
                    "An exception copy threw a replacement with a nontrivial lifetime.".into(),
                )
            })?;
        let bytes = emu.read_memory(self.address, trivial.size as usize);
        let address = emu.alloc_heap(u64::from(trivial.size));
        emu.write_memory(address, &bytes);
        Ok(Self {
            address,
            metadata: self.metadata.clone(),
        })
    }

    pub(super) fn matching_type(
        &self,
        runtime: &Runtime<'_>,
        analysis: &Analysis,
        handler: &WindowsCppHandler,
    ) -> Option<&WindowsCppCatchableType> {
        let expected = handler.descriptor.reference?;
        if self.metadata.qualifiers & !handler.adjectives != 0 {
            return None;
        }
        let reference = handler.adjectives & REFERENCE != 0;
        self.metadata.types.iter().find(|ty| {
            let Some(actual) = ty.descriptor.reference else {
                return false;
            };
            (reference || ty.attributes & BY_REFERENCE_ONLY == 0)
                && (expected == actual
                    || type_name(analysis, expected).is_some_and(|name| {
                        runtime
                            .analysis(actual)
                            .and_then(|image| type_name(image, actual))
                            == Some(name)
                    }))
        })
    }

    pub(super) fn bind(
        &self,
        emu: &mut ZirEmulator,
        frame: u64,
        handler: &WindowsCppHandler,
        ty: &WindowsCppCatchableType,
    ) -> Result<Option<(u64, [u64; 3])>, EmuStopReason> {
        let Some(offset) = handler.object_offset else {
            return Ok(None);
        };
        let unsupported = || EmuStopReason::Halted("Unsupported C++ catch object layout.".into());
        let destination = frame
            .checked_add_signed(i64::from(offset))
            .ok_or_else(unsupported)?;
        let size = ty.size as usize;
        if ty.attributes & WINRT != 0 || !(1..=1024 * 1024).contains(&size) {
            return Err(unsupported());
        }
        if handler.adjectives & REFERENCE != 0 {
            let adjusted = adjusted_address(emu, self.address, ty).ok_or_else(unsupported)?;
            emu.write_memory(destination, &adjusted.to_le_bytes());
        } else if ty.attributes & SIMPLE_TYPE != 0 {
            // MSVC represents fundamental and pointer copies with this flag.
            // An actual adjustment in an eight-byte simple type is a pointer conversion.
            let bytes = if size == 8 && (ty.member_displacement != 0 || ty.vbptr_displacement >= 0)
            {
                let pointer = emu.read_int(self.address, 8);
                let adjusted = adjusted_address(emu, pointer, ty).ok_or_else(unsupported)?;
                adjusted.to_le_bytes().to_vec()
            } else {
                emu.read_memory(self.address, size)
            };
            emu.write_memory(destination, &bytes);
        } else {
            let source = adjusted_address(emu, self.address, ty).ok_or_else(unsupported)?;
            if let Some(function) = ty.copy_constructor {
                let virtual_base = u64::from(ty.attributes & HAS_VIRTUAL_BASE != 0);
                return Ok(Some((function, [destination, source, virtual_base])));
            }
            emu.write_memory(destination, &emu.read_memory(source, size));
        }
        Ok(None)
    }
}

fn type_name(analysis: &Analysis, descriptor: u64) -> Option<&[u8]> {
    let bytes = image_bytes(analysis, descriptor)?.get(16..)?;
    let end = bytes.iter().take(4096).position(|&byte| byte == 0)?;
    Some(&bytes[..end])
}

fn adjusted_address(emu: &ZirEmulator, pointer: u64, ty: &WindowsCppCatchableType) -> Option<u64> {
    if pointer == 0 {
        return Some(0);
    }
    let address = if ty.vbptr_displacement >= 0 {
        let vbptr = pointer.checked_add(ty.vbptr_displacement as u64)?;
        let table = emu.read_int(vbptr, 8);
        if table == 0 {
            return None;
        }
        let entry = table.checked_add_signed(i64::from(ty.vbtable_displacement))?;
        vbptr.checked_add_signed(i64::from(emu.read_int(entry, 4) as i32))?
    } else {
        pointer
    };
    address.checked_add_signed(i64::from(ty.member_displacement))
}

pub(super) fn continuation(
    handler: &WindowsCppHandler,
    returned: u64,
) -> Result<u64, EmuStopReason> {
    match handler.continuations {
        [Some(first), Some(second)] => match returned {
            0 => Ok(first),
            1 => Ok(second),
            _ => Err(EmuStopReason::Halted(format!(
                "C++ catch at 0x{:X} returned an invalid continuation selector.",
                handler.address
            ))),
        },
        [Some(target), None] => Ok(target),
        _ => Ok(returned),
    }
}
