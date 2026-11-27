//! ZIR dynamic recovery for Android `JNI_OnLoad` -> `RegisterNatives` and ELF GNU `IFUNC` resolvers.

use crate::{
    EmuStopReason, ZirEmulator, emulate_workspace_function, emulate_workspace_function_with_setup,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian};

const JAVA_VM_PTR: u64 = 0x7FFF_1000_0000;
const JAVA_VM_VTABLE: u64 = 0x7FFF_1000_0100;
const JAVA_VM_STUB_BASE: u64 = 0x7FFF_1000_F000;

const JNI_ENV_PTR: u64 = 0x7FFF_2000_0000;
const JNI_ENV_VTABLE: u64 = 0x7FFF_2000_0100;
const JNI_ENV_STUB_BASE: u64 = 0x7FFF_2000_F000;

const JCLASS_HANDLE_BASE: u64 = 0x7FFF_3000_0000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveredJniMethod {
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
    pub address: u64,
}

fn abi_arg_regs(arch: Architecture) -> [&'static str; 4] {
    match arch {
        Architecture::Arm64 => ["x0", "x1", "x2", "x3"],
        Architecture::X86_64 => ["rdi", "rsi", "rdx", "rcx"],
        Architecture::Arm => ["r0", "r1", "r2", "r3"],
        Architecture::RiscV64 | Architecture::RiscV32 => ["a0", "a1", "a2", "a3"],
        _ => ["x0", "x1", "x2", "x3"],
    }
}

fn encode_word(val: u64, word_bytes: usize, endian: Endian) -> Vec<u8> {
    if word_bytes == 4 {
        match endian {
            Endian::Little => (val as u32).to_le_bytes().to_vec(),
            Endian::Big => (val as u32).to_be_bytes().to_vec(),
        }
    } else {
        match endian {
            Endian::Little => val.to_le_bytes().to_vec(),
            Endian::Big => val.to_be_bytes().to_vec(),
        }
    }
}

fn read_emu_word(emu: &ZirEmulator, addr: u64, word_bytes: usize, endian: Endian) -> u64 {
    let raw = emu.read_memory(addr, word_bytes);
    if raw.len() < word_bytes {
        return 0;
    }
    if word_bytes == 4 {
        let arr: [u8; 4] = raw[0..4].try_into().unwrap_or([0; 4]);
        u64::from(match endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        })
    } else {
        let arr: [u8; 8] = raw[0..8].try_into().unwrap_or([0; 8]);
        match endian {
            Endian::Little => u64::from_le_bytes(arr),
            Endian::Big => u64::from_be_bytes(arr),
        }
    }
}

/// Emulate `JNI_OnLoad` across a multi-image workspace with synthetic `JavaVM`/`JNIEnv` vtables
/// to automatically recover dynamically registered `RegisterNatives` JNI methods.
pub fn recover_jni_register_natives(
    primary: &Analysis,
    extra: &[&Analysis],
    slot_bindings: &BTreeMap<u64, u64>,
    stub_redirects: &BTreeMap<u64, u64>,
    max_steps: u64,
) -> Vec<RecoveredJniMethod> {
    let onload_va = std::iter::once(primary)
        .chain(extra.iter().copied())
        .find_map(|img| img.by_name("JNI_OnLoad"));
    let Some(entry_va) = onload_va else {
        return Vec::new();
    };

    let arch = primary.layout.architecture;
    let endian = primary.layout.endian;
    let word_bytes = usize::from(primary.layout.bits / 8).clamp(4, 8);
    let regs = abi_arg_regs(arch);

    let mut initial_mem = Vec::new();
    initial_mem.push((JAVA_VM_PTR, encode_word(JAVA_VM_VTABLE, word_bytes, endian)));
    initial_mem.push((JNI_ENV_PTR, encode_word(JNI_ENV_VTABLE, word_bytes, endian)));
    // Populate 16 JavaVM slots and 240 JNIEnv slots pointing at unique sentinel VAs.
    let mut vm_vt = Vec::with_capacity(16 * word_bytes);
    for slot in 0..16u64 {
        vm_vt.extend_from_slice(&encode_word(
            JAVA_VM_STUB_BASE + slot * 8,
            word_bytes,
            endian,
        ));
    }
    initial_mem.push((JAVA_VM_VTABLE, vm_vt));

    let mut env_vt = Vec::with_capacity(240 * word_bytes);
    for slot in 0..240u64 {
        env_vt.extend_from_slice(&encode_word(
            JNI_ENV_STUB_BASE + slot * 8,
            word_bytes,
            endian,
        ));
    }
    initial_mem.push((JNI_ENV_VTABLE, env_vt));

    let mut initial_regs = BTreeMap::new();
    initial_regs.insert(regs[0].to_owned(), JAVA_VM_PTR);
    initial_regs.insert(regs[1].to_owned(), 0);

    #[derive(Default)]
    struct JniState {
        next_class_id: u64,
        classes: BTreeMap<u64, String>,
        methods: Vec<RecoveredJniMethod>,
    }
    let state = Arc::new(Mutex::new(JniState::default()));

    let _ = emulate_workspace_function_with_setup(
        primary,
        extra,
        slot_bindings,
        stub_redirects,
        entry_va,
        &initial_regs,
        &initial_mem,
        max_steps,
        |emu| {
            // Default no-op stub returning 0 for auxiliary JavaVM/JNIEnv slots.
            for slot in 0..16u64 {
                if slot == 6 {
                    continue;
                }
                emu.register_call_stub(JAVA_VM_STUB_BASE + slot * 8, Arc::new(|_| 0));
            }
            for slot in 0..240u64 {
                if slot == 6 || slot == 215 {
                    continue;
                }
                emu.register_call_stub(JNI_ENV_STUB_BASE + slot * 8, Arc::new(|_| 0));
            }

            // JavaVM::GetEnv (slot 6): jint GetEnv(JavaVM*, void **penv, jint version)
            let arg1 = regs[1];
            let env_bytes = encode_word(JNI_ENV_PTR, word_bytes, endian);
            emu.register_call_stub(
                JAVA_VM_STUB_BASE + 6 * 8,
                Arc::new(move |e| {
                    let out_ptr = e.get_reg(arg1);
                    if out_ptr != 0 {
                        e.write_memory(out_ptr, &env_bytes);
                    }
                    0 // JNI_OK
                }),
            );

            // JNIEnv::FindClass (slot 6): jclass FindClass(JNIEnv*, const char *name)
            let state_fc = Arc::clone(&state);
            let arg1_fc = regs[1];
            emu.register_call_stub(
                JNI_ENV_STUB_BASE + 6 * 8,
                Arc::new(move |e| {
                    let name_ptr = e.get_reg(arg1_fc);
                    let cls_name = if name_ptr != 0 {
                        e.read_cstring(name_ptr, 256)
                    } else {
                        String::new()
                    };
                    let mut st = state_fc.lock().expect("jni state poisoned");
                    let next_id = st.next_class_id + 1;
                    st.next_class_id = next_id;
                    let handle = JCLASS_HANDLE_BASE + next_id;
                    let resolved = if cls_name.is_empty() {
                        format!("UnknownClass_{next_id}")
                    } else {
                        cls_name
                    };
                    st.classes.insert(handle, resolved);
                    handle
                }),
            );

            // JNIEnv::RegisterNatives (slot 215): jint RegisterNatives(JNIEnv*, jclass, const JNINativeMethod*, jint)
            let state_rn = Arc::clone(&state);
            let r1 = regs[1];
            let r2 = regs[2];
            let r3 = regs[3];
            emu.register_call_stub(
                JNI_ENV_STUB_BASE + 215 * 8,
                Arc::new(move |e| {
                    let clazz = e.get_reg(r1);
                    let methods_ptr = e.get_reg(r2);
                    let count = (e.get_reg(r3) as u32).min(256) as u64;
                    let stride = (word_bytes * 3) as u64;
                    let class_name = state_rn
                        .lock()
                        .expect("jni state poisoned")
                        .classes
                        .get(&clazz)
                        .cloned()
                        .unwrap_or_else(|| "JNI".into());
                    let mut captured = Vec::new();
                    for idx in 0..count {
                        let base = methods_ptr.wrapping_add(idx * stride);
                        let name_va = read_emu_word(e, base, word_bytes, endian);
                        let sig_va = read_emu_word(e, base + word_bytes as u64, word_bytes, endian);
                        let fn_va =
                            read_emu_word(e, base + (word_bytes as u64) * 2, word_bytes, endian);
                        if fn_va == 0 {
                            continue;
                        }
                        let method_name = if name_va != 0 {
                            e.read_cstring(name_va, 256)
                        } else {
                            String::new()
                        };
                        let signature = if sig_va != 0 {
                            e.read_cstring(sig_va, 256)
                        } else {
                            String::new()
                        };
                        if !method_name.is_empty() {
                            captured.push(RecoveredJniMethod {
                                class_name: class_name.clone(),
                                method_name,
                                signature,
                                address: fn_va,
                            });
                        }
                    }
                    let mut st = state_rn.lock().expect("jni state poisoned");
                    st.methods.extend(captured);
                    0 // JNI_OK
                }),
            );
        },
    );

    state.lock().expect("jni state poisoned").methods.clone()
}

/// Resolve an ELF GNU `IFUNC` (`R_*_IRELATIVE`) resolver function dynamically via ZIR emulation.
pub fn resolve_elf_ifunc_via_emu(
    primary: &Analysis,
    extra: &[&Analysis],
    slot_bindings: &BTreeMap<u64, u64>,
    stub_redirects: &BTreeMap<u64, u64>,
    resolver_va: u64,
) -> Option<u64> {
    let res = emulate_workspace_function(
        primary,
        extra,
        slot_bindings,
        stub_redirects,
        resolver_va,
        &BTreeMap::new(),
        &[],
        10_000,
    )
    .ok()?;
    let EmuStopReason::Returned(target) = res.stop_reason else {
        return None;
    };
    let in_exec = std::iter::once(primary)
        .chain(extra.iter().copied())
        .any(|img| img.layout.section(target).is_some_and(|s| s.executable));
    in_exec.then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Layout, Section, Symbol, SymbolKind};

    #[test]
    fn resolves_arm64_ifunc_resolver_via_emulation() {
        // Code at 0x10000: resolver -> returns 0x10020
        // 0x10000: adrp x0, 0x10000 (0x90000000); add x0, x0, #0x20 (0x91008000); ret (0xD65F03C0)
        // 0x10020: mov x0, #7; ret
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x9000_0000_u32.to_le_bytes());
        bytes.extend_from_slice(&0x9100_8000_u32.to_le_bytes());
        bytes.extend_from_slice(&0xD65F_03C0_u32.to_le_bytes());
        bytes.resize(0x20, 0);
        bytes.extend_from_slice(&0xD280_00E0_u32.to_le_bytes());
        bytes.extend_from_slice(&0xD65F_03C0_u32.to_le_bytes());

        let mut layout = Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: "Program".into(),
            name: ".text".into(),
            address: 0x10000,
            size: bytes.len() as u64,
            offset: 0,
            file_size: bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.function_starts.push(0x10000);
        let src: zeus_core::ByteSource = std::sync::Arc::<[u8]>::from(bytes).into();
        let hash = src.sha256().unwrap();
        let analysis = Analysis::with_source_and_hash(src, layout, hash, false, &mut |_| {});

        let resolved =
            resolve_elf_ifunc_via_emu(&analysis, &[], &BTreeMap::new(), &BTreeMap::new(), 0x10000);
        assert_eq!(resolved, Some(0x10020));
    }

    #[test]
    fn recovers_jni_register_natives_from_arm64_onload() {
        // Construct a minimal synthetic ARM64 image whose JNI_OnLoad (0x10000):
        //   sub sp, sp, #48            ; 0xD100C3FF
        //   stp x29, x30, [sp, #32]    ; 0xA9027BFD
        //   ldr x8, [x0]               ; 0xF9400008 (JavaVM vtable)
        //   ldr x8, [x8, #48]          ; 0xF9401908 (GetEnv slot 6 = 6*8)
        //   add x1, sp, #8             ; 0x910023E1 (&env)
        //   blr x8                     ; 0xD63F0100
        //   ldr x0, [sp, #8]           ; 0xF94007E0 (env)
        //   adrp x1, 0x10000           ; 0x90000001
        //   add x1, x1, #0x100         ; 0x91040021 ("com/zeus/Vault")
        //   ldr x8, [x0]               ; 0xF9400008 (JNIEnv vtable)
        //   ldr x8, [x8, #48]          ; 0xF9401908 (FindClass slot 6)
        //   blr x8                     ; 0xD63F0100
        //   mov x1, x0                 ; 0xAA0003E1 (clazz)
        //   ldr x0, [sp, #8]           ; 0xF94007E0 (env)
        //   adrp x2, 0x10000           ; 0x90000002
        //   add x2, x2, #0x120         ; 0x91048042 (JNINativeMethod table)
        //   mov w3, #1                 ; 0x52800023 (count=1)
        //   ldr x8, [x0]               ; 0xF9400008 (JNIEnv vtable)
        //   mov x9, #1720              ; 0xD280D709 (215*8)
        //   ldr x8, [x8, x9]           ; 0xF8696908 (RegisterNatives slot 215)
        //   blr x8                     ; 0xD63F0100
        //   mov x0, #0x10006           ; 0xD28000C0 (JNI_VERSION_1_6 simplified: 6)
        //   ldp x29, x30, [sp, #32]    ; 0xA9427BFD
        //   add sp, sp, #48            ; 0x9100C3FF
        //   ret                        ; 0xD65F03C0
        let mut blob = vec![0u8; 0x200];
        let words: &[u32] = &[
            0xD100C3FF, 0xA9027BFD, 0xF9400008, 0xF9401908, 0x910023E1, 0xD63F0100, 0xF94007E0,
            0x90000001, 0x91040021, 0xF9400008, 0xF9401908, 0xD63F0100, 0xAA0003E1, 0xF94007E0,
            0x90000002, 0x91048042, 0x52800023, 0xF9400008, 0xD280D709, 0xF8696908, 0xD63F0100,
            0xD28000C0, 0xA9427BFD, 0x9100C3FF, 0xD65F03C0,
        ];
        for (i, &w) in words.iter().enumerate() {
            blob[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        blob[0x100..0x10E].copy_from_slice(b"com/zeus/Vault");
        // JNINativeMethod[0] at 0x10120: name=0x10140, sig=0x10150, fn=0x100E0
        blob[0x120..0x128].copy_from_slice(&0x10140_u64.to_le_bytes());
        blob[0x128..0x130].copy_from_slice(&0x10150_u64.to_le_bytes());
        blob[0x130..0x138].copy_from_slice(&0x100E0_u64.to_le_bytes());
        blob[0x140..0x14A].copy_from_slice(b"secretHash");
        blob[0x150..0x156].copy_from_slice(b"(II)I\0");

        let mut layout = Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections.push(Section {
            group: "Program".into(),
            name: ".text".into(),
            address: 0x10000,
            size: blob.len() as u64,
            offset: 0,
            file_size: blob.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.symbols.push(Symbol {
            name: "JNI_OnLoad".into(),
            kind: SymbolKind::Function,
            size: 100,
            address: Some(0x10000),
        });
        layout.function_starts.push(0x10000);
        let src: zeus_core::ByteSource = std::sync::Arc::<[u8]>::from(blob).into();
        let hash = src.sha256().unwrap();
        let analysis = Analysis::with_source_and_hash(src, layout, hash, false, &mut |_| {});

        let recovered = recover_jni_register_natives(
            &analysis,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            50_000,
        );
        assert_eq!(
            recovered,
            vec![RecoveredJniMethod {
                class_name: "com/zeus/Vault".into(),
                method_name: "secretHash".into(),
                signature: "(II)I".into(),
                address: 0x100E0,
            }]
        );
    }
}
