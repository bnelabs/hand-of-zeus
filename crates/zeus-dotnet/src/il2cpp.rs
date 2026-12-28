//! Pure-Rust Unity IL2CPP reconstructor (`global-metadata.dat` v24–v31+ + ELF/PE registration locator).

use crate::pe_cli::{le16, le32, le64, parse_pe_cli_offsets};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use zeus_core::arch::{Layout, SymbolKind};
use zeus_types::{CallingConvention, FunctionSignature, TypeKind};

const IL2CPP_METADATA_MAGIC: u32 = 0xFAB1_1BAF;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppTypeDef {
    pub index: usize,
    pub name: String,
    pub namespace: String,
    pub full_name: String,
    pub flags: u32,
    pub field_start: u32,
    pub field_count: u16,
    pub method_start: u32,
    pub method_count: u16,
    pub vtable_start: u32,
    pub vtable_count: u16,
    pub property_start: u32,
    pub property_count: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppMethodDef {
    pub index: usize,
    pub name: String,
    pub token: u32,
    pub flags: u32,
    pub param_start: u32,
    pub param_count: u16,
    pub method_index: i32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppFieldDef {
    pub index: usize,
    pub name: String,
    pub type_index: i32,
    pub token: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppParamDef {
    pub name: String,
    pub token: u32,
    pub type_index: i32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppImageDef {
    pub name: String,
    pub type_start: u32,
    pub type_count: u32,
    pub custom_attribute_start: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppGenericParamDef {
    pub name: String,
    pub owner_index: i32,
    pub num: u16,
    pub flags: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppPropertyDef {
    pub name: String,
    pub get_method: i32,
    pub set_method: i32,
    pub token: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Il2CppMetadata {
    pub version: u32,
    pub images: Vec<Il2CppImageDef>,
    pub types: Vec<Il2CppTypeDef>,
    pub methods: Vec<Il2CppMethodDef>,
    pub fields: Vec<Il2CppFieldDef>,
    pub params: Vec<Il2CppParamDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generic_params: Vec<Il2CppGenericParamDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Il2CppPropertyDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted_xor_key: Option<String>,
    #[serde(default)]
    pub header_recovered_heuristically: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decryption_method: Option<String>,
    pub string_literals: Vec<String>,
    pub vtable_methods: Vec<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppReconstructedMethod {
    pub va: u64,
    pub class_name: String,
    pub method_name: String,
    pub full_name: String,
    pub is_static: bool,
    pub param_names: Vec<String>,
    pub token: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppReconstructedField {
    pub name: String,
    pub offset: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Il2CppReconstructedClass {
    pub full_name: String,
    pub namespace: String,
    pub name: String,
    pub fields: Vec<Il2CppReconstructedField>,
    pub methods: Vec<(String, u64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Il2CppReconstruction {
    pub metadata_version: u32,
    pub code_registration_va: Option<u64>,
    pub metadata_registration_va: Option<u64>,
    pub methods: Vec<Il2CppReconstructedMethod>,
    pub classes: Vec<Il2CppReconstructedClass>,
    pub string_literals: Vec<String>,
}

/// Recover plain `global-metadata.dat` bytes, auto-probing 1-byte or 4-byte repeating XOR keys
/// against magic `0xFAB1_1BAF` + version `24..=35`, or applying an explicit `xor_key`.
pub fn decrypt_il2cpp_metadata<'a>(
    bytes: &'a [u8],
    explicit_key: Option<&[u8]>,
) -> Result<(Cow<'a, [u8]>, Option<String>), String> {
    if bytes.len() < 64 {
        return Err("Truncated Unity IL2CPP metadata buffer.".into());
    }
    if let Some(key) = explicit_key.filter(|k| !k.is_empty()) {
        let dec: Vec<u8> = bytes
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        if le32(&dec, 0) == Some(IL2CPP_METADATA_MAGIC)
            && le32(&dec, 4).is_some_and(|v| (24..=35).contains(&v))
        {
            let khex: String = key.iter().map(|b| format!("{b:02X}")).collect();
            return Ok((Cow::Owned(dec), Some(format!("0x{khex}"))));
        }
        return Err("Explicit XOR key did not yield a valid IL2CPP metadata header.".into());
    }
    if le32(bytes, 0) == Some(IL2CPP_METADATA_MAGIC)
        && le32(bytes, 4).is_some_and(|v| (24..=35).contains(&v))
    {
        return Ok((Cow::Borrowed(bytes), None));
    }

    let magic_le = IL2CPP_METADATA_MAGIC.to_le_bytes();
    let cand4: [u8; 4] = [
        bytes[0] ^ magic_le[0],
        bytes[1] ^ magic_le[1],
        bytes[2] ^ magic_le[2],
        bytes[3] ^ magic_le[3],
    ];
    let try_key = |key: &[u8]| -> Option<Vec<u8>> {
        let dec_ver_bytes: [u8; 4] = [
            bytes[4] ^ key[4 % key.len()],
            bytes[5] ^ key[5 % key.len()],
            bytes[6] ^ key[6 % key.len()],
            bytes[7] ^ key[7 % key.len()],
        ];
        let ver = u32::from_le_bytes(dec_ver_bytes);
        if !(24..=35).contains(&ver) {
            return None;
        }
        let dec_sl = u32::from_le_bytes([
            bytes[8] ^ key[8 % key.len()],
            bytes[9] ^ key[9 % key.len()],
            bytes[10] ^ key[10 % key.len()],
            bytes[11] ^ key[11 % key.len()],
        ]) as usize;
        if dec_sl > bytes.len() {
            return None;
        }
        Some(
            bytes
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i % key.len()])
                .collect(),
        )
    };

    // Single-byte XOR key (all 4 header key bytes equal) or 4-byte repeating XOR key.
    if cand4.iter().all(|&b| b == cand4[0])
        && let Some(dec) = try_key(&[cand4[0]])
    {
        return Ok((Cow::Owned(dec), Some(format!("0x{:02X}", cand4[0]))));
    }
    if let Some(dec) = try_key(&cand4) {
        return Ok((
            Cow::Owned(dec),
            Some(format!(
                "0x{:02X}{:02X}{:02X}{:02X}",
                cand4[0], cand4[1], cand4[2], cand4[3]
            )),
        ));
    }
    Err("Not a valid Unity IL2CPP global-metadata.dat file.".into())
}

pub fn is_il2cpp_metadata(bytes: &[u8]) -> bool {
    decrypt_il2cpp_metadata(bytes, None).is_ok() || infer_stripped_metadata_version(bytes).is_some()
}

/// Structural v24–v32+ heuristic recovery when header magic (`0xFAB11BAF`) and version are stripped/zeroed.
pub fn infer_stripped_metadata_version(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 184 {
        return None;
    }
    let pair = |idx: usize| -> Option<(usize, usize)> {
        let off = 8 + idx * 8;
        let o = le32(bytes, off)? as usize;
        let s = le32(bytes, off + 4)? as usize;
        Some((o, s))
    };
    let in_bounds = |o: usize, s: usize| -> bool {
        s > 0 && o >= 176 && o.checked_add(s).is_some_and(|e| e <= bytes.len())
    };
    let (str_off, str_sz) = pair(2)?;
    let (mth_off, mth_sz) = pair(5)?;
    let (typ_off, typ_sz) = pair(19)?;
    if !in_bounds(str_off, str_sz) || !in_bounds(mth_off, mth_sz) || !in_bounds(typ_off, typ_sz) {
        return None;
    }
    if !(mth_sz.is_multiple_of(32) || mth_sz.is_multiple_of(40)) {
        return None;
    }
    let t_stride = [88usize, 92, 100, 104, 112]
        .into_iter()
        .find(|&s| typ_sz.is_multiple_of(s))?;
    let num_types = typ_sz / t_stride;
    let str_table = bytes.get(str_off..str_off + str_sz)?;
    let read_ascii_str = |idx: usize| -> Option<&str> {
        let tail = str_table.get(idx..)?;
        let nul = tail.iter().take(256).position(|&b| b == 0)?;
        if nul == 0 {
            return None;
        }
        let s = std::str::from_utf8(&tail[..nul]).ok()?;
        s.bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ')
            .then_some(s)
    };

    // Validate TypeDef[0] name is printable ASCII
    let t0_name_idx = le32(bytes, typ_off)? as usize;
    read_ascii_str(t0_name_idx)?;

    // Probe pair 20 (v27–v32+ images) vs pair 21 (v24–v26 images)
    let check_images = |pair_idx: usize| -> Option<usize> {
        let (io, isz) = pair(pair_idx)?;
        if !in_bounds(io, isz) {
            return None;
        }
        let i_stride = if isz.is_multiple_of(40) {
            40usize
        } else if isz.is_multiple_of(24) {
            24usize
        } else {
            return None;
        };
        let img0_name_idx = le32(bytes, io)? as usize;
        let img0_name = read_ascii_str(img0_name_idx)?;
        if img0_name.is_empty() {
            return None;
        }
        let type_start = le32(bytes, io + 8)? as usize;
        let type_count = le32(bytes, io + 12)? as usize;
        if type_start.checked_add(type_count)? > num_types {
            return None;
        }
        Some(i_stride)
    };

    if let Some(i_stride) = check_images(20) {
        if mth_sz.is_multiple_of(32) && !mth_sz.is_multiple_of(40) {
            // Compact 32-byte MethodDef -> v29..=v32+
            if str_off >= 264 || i_stride == 40 {
                return Some(31);
            }
            return Some(29);
        }
        return Some(27);
    }
    if check_images(21).is_some() {
        return Some(24);
    }
    None
}

impl Il2CppMetadata {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        Self::parse_with_key(bytes, None)
    }

    pub fn parse_with_key(raw_bytes: &[u8], explicit_key: Option<&[u8]>) -> Result<Self, String> {
        let (dec_cow, decrypted_xor_key, version, header_recovered_heuristically) =
            match decrypt_il2cpp_metadata(raw_bytes, explicit_key) {
                Ok((cow, xk)) => {
                    let ver = le32(&cow, 4).ok_or("Missing metadata version.")?;
                    (cow, xk, ver, false)
                }
                Err(orig_err) => {
                    if explicit_key.is_none()
                        && let Some(inferred_ver) = infer_stripped_metadata_version(raw_bytes)
                    {
                        (Cow::Borrowed(raw_bytes), None, inferred_ver, true)
                    } else {
                        return Err(orig_err);
                    }
                }
            };
        let bytes: &[u8] = &dec_cow;
        if !(24..=35).contains(&version) {
            return Err(format!("Unsupported IL2CPP metadata version {version}."));
        }

        // Parse header (offset, size) pairs starting at byte 8.
        // Layout mapping across Unity v24–v31:
        //  0: stringLiteral (off, size)
        //  1: stringLiteralData (off, size)
        //  2: string (off, size)
        //  3: events
        //  4: properties
        //  5: methods
        //  6: parameterDefaultValues
        //  7: fieldDefaultValues
        //  8: fieldAndParameterDefaultValueData
        //  9: fieldMarshaledSizes
        // 10: parameters
        // 11: fields
        // 12: genericParameters
        // 13: genericParameterConstraints
        // 14: genericContainers
        // 15: nestedTypes
        // 16: interfaces
        // 17: vtableMethods
        // 18: interfaceOffsets
        // 19: typeDefinitions
        // In v24..26: 20=rgctxEntries, 21=images, 22=assemblies
        // In v27+: 20=images, 21=assemblies (rgctxEntries moved into CodeRegistration)
        let pair = |idx: usize| -> (usize, usize) {
            let off = 8 + idx * 8;
            let o = le32(bytes, off).unwrap_or(0) as usize;
            let s = le32(bytes, off + 4).unwrap_or(0) as usize;
            (o, s)
        };
        let (sl_off, sl_sz) = pair(0);
        let (sld_off, sld_sz) = pair(1);
        let (str_off, str_sz) = pair(2);
        let (prop_off, prop_sz) = pair(4);
        let (mth_off, mth_sz) = pair(5);
        let (prm_off, prm_sz) = pair(10);
        let (fld_off, fld_sz) = pair(11);
        let (gp_off, gp_sz) = pair(12);
        let (vtb_off, vtb_sz) = pair(17);
        let (typ_off, typ_sz) = pair(19);
        let img_idx = if version < 27 { 21 } else { 20 };
        let (img_off, img_sz) = pair(img_idx);

        let slice_of = |off: usize, sz: usize| -> &[u8] {
            bytes
                .get(off..off.saturating_add(sz).min(bytes.len()))
                .unwrap_or(&[])
        };

        let string_table = slice_of(str_off, str_sz);
        let read_str = |idx: usize| -> String {
            let Some(tail) = string_table.get(idx..) else {
                return String::new();
            };
            let nul = tail
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(tail.len().min(512));
            String::from_utf8_lossy(&tail[..nul]).into_owned()
        };

        // String literals
        let sl_bytes = slice_of(sl_off, sl_sz);
        let sld_bytes = slice_of(sld_off, sld_sz);
        let mut string_literals = Vec::new();
        for chunk in sl_bytes.as_chunks::<8>().0 {
            let len = le32(chunk, 0).unwrap_or(0) as usize;
            let data_off = le32(chunk, 4).unwrap_or(0) as usize;
            let end = data_off.saturating_add(len).min(sld_bytes.len());
            string_literals.push(
                String::from_utf8_lossy(sld_bytes.get(data_off..end).unwrap_or(&[])).into_owned(),
            );
        }

        // Parameters (12 bytes each: nameIndex, token, typeIndex)
        let prm_bytes = slice_of(prm_off, prm_sz);
        let mut params = Vec::new();
        for chunk in prm_bytes.as_chunks::<12>().0 {
            params.push(Il2CppParamDef {
                name: read_str(le32(chunk, 0).unwrap_or(0) as usize),
                token: le32(chunk, 4).unwrap_or(0),
                type_index: le32(chunk, 8).unwrap_or(0) as i32,
            });
        }

        // Fields (12 bytes each: nameIndex, typeIndex, token)
        let fld_bytes = slice_of(fld_off, fld_sz);
        let mut fields = Vec::new();
        for (idx, chunk) in fld_bytes.as_chunks::<12>().0.iter().enumerate() {
            fields.push(Il2CppFieldDef {
                index: idx,
                name: read_str(le32(chunk, 0).unwrap_or(0) as usize),
                type_index: le32(chunk, 4).unwrap_or(0) as i32,
                token: le32(chunk, 8).unwrap_or(0),
            });
        }

        // Methods (40 bytes in v24..31: nameIndex(0), declaringType(4), returnType(8), parameterStart(12), genericContainerIndex(16), token(20), flags(24), iflags(26), slot(28), paramCount(30), ... OR v24-27 with methodIndex/invokerIndex)
        let mth_bytes = slice_of(mth_off, mth_sz);
        let m_stride = if version >= 29 && mth_sz % 32 == 0 && mth_sz % 40 != 0 {
            32
        } else {
            40
        };
        let mut methods = Vec::new();
        for (idx, chunk) in mth_bytes.chunks_exact(m_stride).enumerate() {
            let name = read_str(le32(chunk, 0).unwrap_or(0) as usize);
            let param_start = le32(chunk, 12).unwrap_or(0);
            let (token, flags, param_count, method_index) = if m_stride == 32 {
                // compact v29+: name(0), decl(4), ret(8), pstart(12), gci(16), token(20), flags(24), iflags(26), slot(28), pcount(30)
                (
                    le32(chunk, 20).unwrap_or(0),
                    u32::from(le16(chunk, 24).unwrap_or(0)),
                    le16(chunk, 30).unwrap_or(0),
                    idx as i32,
                )
            } else {
                // classic 40-byte Il2CppMethodDefinition
                let method_idx = le32(chunk, 20).unwrap_or(0) as i32;
                let token = le32(chunk, 28).unwrap_or(0);
                let flags = u32::from(le16(chunk, 32).unwrap_or(0));
                let pcount = le16(chunk, 38).unwrap_or(0);
                (token, flags, pcount, method_idx)
            };
            methods.push(Il2CppMethodDef {
                index: idx,
                name,
                token,
                flags,
                param_start,
                param_count,
                method_index,
            });
        }

        // Vtable methods
        let vtb_bytes = slice_of(vtb_off, vtb_sz);
        let vtable_methods: Vec<u32> = vtb_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .filter_map(|c| le32(c, 0))
            .collect();

        // Properties (16 bytes: nameIndex, get, set, attrs, token)
        let prop_bytes = slice_of(prop_off, prop_sz);
        let prop_stride = if prop_sz % 20 == 0 && prop_sz % 16 != 0 {
            20
        } else {
            16
        };
        let mut properties = Vec::new();
        for chunk in prop_bytes.chunks_exact(prop_stride) {
            properties.push(Il2CppPropertyDef {
                name: read_str(le32(chunk, 0).unwrap_or(0) as usize),
                get_method: le32(chunk, 4).unwrap_or(0) as i32,
                set_method: le32(chunk, 8).unwrap_or(0) as i32,
                token: le32(chunk, prop_stride - 4).unwrap_or(0),
            });
        }

        // GenericParameters (16 bytes: ownerIndex, nameIndex, constraintsStart, constraintsCount, num, flags)
        let gp_bytes = slice_of(gp_off, gp_sz);
        let mut generic_params = Vec::new();
        for chunk in gp_bytes.as_chunks::<16>().0 {
            generic_params.push(Il2CppGenericParamDef {
                owner_index: le32(chunk, 0).unwrap_or(0) as i32,
                name: read_str(le32(chunk, 4).unwrap_or(0) as usize),
                num: le16(chunk, 12).unwrap_or(0),
                flags: le16(chunk, 14).unwrap_or(0),
            });
        }

        // TypeDefinitions: detect stride across Unity v24–v31+ (88 / 92 / 100 / 104 / 112 bytes).
        let typ_bytes = slice_of(typ_off, typ_sz);
        let t_stride = [88usize, 92, 100, 104, 112]
            .into_iter()
            .find(|&s| typ_sz > 0 && typ_sz.is_multiple_of(s))
            .unwrap_or(if version < 27 { 104 } else { 88 });
        let mut types = Vec::new();
        for (idx, chunk) in typ_bytes.chunks_exact(t_stride).enumerate() {
            let name = read_str(le32(chunk, 0).unwrap_or(0) as usize);
            let namespace = read_str(le32(chunk, 4).unwrap_or(0) as usize);
            let full_name = if namespace.is_empty() {
                name.clone()
            } else {
                format!("{namespace}.{name}")
            };
            // Standard offsets in Il2CppTypeDefinition:
            // 0:nameIndex, 4:namespaceIndex, 8:byvalTypeIndex, 12:declaringTypeIndex(or byrefTypeIndex in v24),
            // 16:parentIndex, 20:elementTypeIndex, 24:genericContainerIndex, 28:flags,
            // 32:fieldStart, 36:methodStart, 40:eventStart, 44:propertyStart,
            // 48:nestedTypesStart, 52:interfacesStart, 56:vtableStart, 60:interfaceOffsetsStart,
            // 64:method_count(u16), 66:property_count(u16), 68:field_count(u16), 70:event_count(u16), 72:nested_type_count(u16), 74:vtable_count(u16)
            let flags_off = if t_stride >= 92 { 32 } else { 28 };
            let f_start_off = flags_off + 4;
            let m_start_off = flags_off + 8;
            let p_start_off = flags_off + 16;
            let v_start_off = flags_off + 28;
            let counts_off = flags_off + 36;
            types.push(Il2CppTypeDef {
                index: idx,
                name,
                namespace,
                full_name,
                flags: le32(chunk, flags_off).unwrap_or(0),
                field_start: le32(chunk, f_start_off).unwrap_or(0),
                method_start: le32(chunk, m_start_off).unwrap_or(0),
                property_start: le32(chunk, p_start_off).unwrap_or(0),
                vtable_start: le32(chunk, v_start_off).unwrap_or(0),
                method_count: le16(chunk, counts_off).unwrap_or(0),
                property_count: le16(chunk, counts_off + 2).unwrap_or(0),
                field_count: le16(chunk, counts_off + 4).unwrap_or(0),
                vtable_count: le16(chunk, counts_off + 10).unwrap_or(0),
            });
        }

        // Images (40 bytes in v27+, 24 in v24)
        let img_bytes = slice_of(img_off, img_sz);
        let i_stride = if img_sz % 40 == 0 {
            40
        } else if img_sz % 24 == 0 {
            24
        } else {
            40
        };
        let mut images = Vec::new();
        for chunk in img_bytes.chunks_exact(i_stride) {
            images.push(Il2CppImageDef {
                name: read_str(le32(chunk, 0).unwrap_or(0) as usize),
                type_start: le32(chunk, 8).unwrap_or(0),
                type_count: le32(chunk, 12).unwrap_or(0),
                custom_attribute_start: if i_stride >= 40 {
                    le32(chunk, 28).unwrap_or(0)
                } else {
                    0
                },
            });
        }

        Ok(Self {
            version,
            images,
            types,
            methods,
            fields,
            params,
            generic_params,
            properties,
            decrypted_xor_key,
            header_recovered_heuristically,
            decryption_method: None,
            string_literals,
            vtable_methods,
        })
    }

    /// Reconstruct native methods, class layouts, and string literals against a mounted ELF/PE/Mach-O binary.
    pub fn reconstruct_against_binary(
        &self,
        bin_bytes: &[u8],
        layout: &Layout,
    ) -> Il2CppReconstruction {
        self.reconstruct_against_binary_with_overrides(
            bin_bytes,
            layout,
            None,
            None,
            &BTreeMap::new(),
        )
    }

    /// Reconstruct against binary with optional runtime-recovered `Il2CppCodeRegistration`,
    /// `Il2CppMetadataRegistration`, and emulated `.data` RAM overlay bytes.
    pub fn reconstruct_against_binary_with_overrides(
        &self,
        bin_bytes: &[u8],
        layout: &Layout,
        code_reg_override: Option<u64>,
        meta_reg_override: Option<u64>,
        mem_overlay: &BTreeMap<u64, u8>,
    ) -> Il2CppReconstruction {
        let ptr_bytes = usize::from(layout.bits / 8).clamp(4, 8);
        let payload = if layout.slice.is_empty() {
            bin_bytes
        } else {
            bin_bytes.get(layout.slice.clone()).unwrap_or(bin_bytes)
        };

        // Materialize ELF `.rela.dyn` R_*_RELATIVE relocations in case the primary ET_DYN hasn't been rebased.
        let mut rela_ptrs: BTreeMap<u64, u64> = BTreeMap::new();
        if layout.format == "ELF" && ptr_bytes == 8 {
            let base = layout.image_base.unwrap_or(0);
            for rel_sec in layout.sections.iter().filter(|s| s.name == ".rela.dyn") {
                for chunk in rel_sec
                    .bytes(payload)
                    .as_chunks::<24>()
                    .0
                    .iter()
                    .take(200_000)
                {
                    let r_off = le64(chunk, 0).unwrap_or(0);
                    let r_info = le64(chunk, 8).unwrap_or(0);
                    let r_type = r_info & 0xFFFF_FFFF;
                    let r_addend = le64(chunk, 16).unwrap_or(0) as i64;
                    if matches!(r_type, 8 | 1027 | 37 | 1032) {
                        let slot_va = base.saturating_add(r_off);
                        let target_va = base.wrapping_add_signed(r_addend);
                        rela_ptrs.insert(slot_va, target_va);
                    }
                }
            }
        }

        let read_va_bytes = |va: u64, len: usize| -> Option<Vec<u8>> {
            if len > 4096 {
                return None;
            }
            let sec = layout.section(va);
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let addr = va.checked_add(i as u64)?;
                if let Some(&b) = mem_overlay.get(&addr) {
                    out.push(b);
                } else if let Some(s) = sec
                    && let Ok(delta) = usize::try_from(addr.saturating_sub(s.address))
                    && let Some(&b) = s.bytes(payload).get(delta)
                {
                    out.push(b);
                } else {
                    return None;
                }
            }
            Some(out)
        };
        let decode_ptr_val = |raw: u64, va: u64| -> Option<u64> {
            if raw == 0 {
                return rela_ptrs.get(&va).copied().or(Some(0));
            }
            if layout.section(raw).is_some() || mem_overlay.contains_key(&raw) {
                return Some(raw);
            }
            if layout.format == "Mach-O" && layout.macho_chained_fixups.is_some() {
                let target = raw & ((1u64 << 36) - 1);
                if let Some(base) = layout.image_base
                    && let Some(cand) = base.checked_add(target)
                    && layout.section(cand).is_some()
                {
                    return Some(cand);
                }
            }
            Some(raw)
        };
        let read_ptr = |va: u64| -> Option<u64> {
            let b = read_va_bytes(va, ptr_bytes)?;
            let raw = if ptr_bytes == 8 {
                le64(&b, 0)
            } else {
                le32(&b, 0).map(u64::from)
            }?;
            decode_ptr_val(raw, va)
        };
        let read_u32_va = |va: u64| -> Option<u32> {
            let b = read_va_bytes(va, 4)?;
            le32(&b, 0)
        };
        let read_cstr = |va: u64| -> Option<String> {
            let mut buf = Vec::new();
            for i in 0..256u64 {
                let addr = va.checked_add(i)?;
                let b = if let Some(&ov) = mem_overlay.get(&addr) {
                    ov
                } else {
                    let sec = layout.section(addr)?;
                    let delta = usize::try_from(addr - sec.address).ok()?;
                    *sec.bytes(payload).get(delta)?
                };
                if b == 0 {
                    return std::str::from_utf8(&buf).ok().map(str::to_owned);
                }
                buf.push(b);
            }
            None
        };
        let is_exec =
            |va: u64| -> bool { va != 0 && layout.section(va).is_some_and(|s| s.executable) };

        let find_sym = |needles: &[&str]| -> Option<u64> {
            layout
                .symbols
                .iter()
                .find(|s| {
                    s.kind != SymbolKind::Import
                        && s.address.is_some_and(|a| a != 0)
                        && needles.iter().any(|n| s.name.contains(n))
                })
                .and_then(|s| s.address)
        };

        let mut code_reg_va = code_reg_override
            .filter(|&a| a != 0)
            .or_else(|| find_sym(&["CodeRegistration"]));
        let mut meta_reg_va = meta_reg_override
            .filter(|&a| a != 0)
            .or_else(|| find_sym(&["MetadataRegistration"]));

        // Fallback structural scan across non-executable data sections for CodeGenModule / methodPointers.
        let mut module_method_ptrs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut global_method_ptrs: Vec<u64> = Vec::new();

        if let Some(cr_va) = code_reg_va {
            // Try modern v24.2+–v31 Il2CppCodeRegistration tail: (..., codeGenModulesCount, codeGenModules)
            // Also try classic Il2CppCodeRegistration head: (methodPointersCount, methodPointers, ...)
            let mut found_modules = false;
            for off in (0..128).step_by(ptr_bytes) {
                let count = read_ptr(cr_va + off as u64).unwrap_or(0) as usize;
                let ptr = read_ptr(cr_va + (off + ptr_bytes) as u64).unwrap_or(0);
                if (1..=256).contains(&count) && ptr != 0 && layout.section(ptr).is_some() {
                    // Check if ptr[0] -> Il2CppCodeGenModule { const char* name; uint32_t methodPointerCount; const void** methodPointers; }
                    if let Some(mod0) = read_ptr(ptr)
                        && let Some(name_ptr) = read_ptr(mod0)
                        && let Some(mod_name) = read_cstr(name_ptr)
                        && self.images.iter().any(|img| img.name == mod_name)
                    {
                        found_modules = true;
                        for mi in 0..count {
                            if let Some(m_va) = read_ptr(ptr + (mi * ptr_bytes) as u64)
                                && let Some(np) = read_ptr(m_va)
                                && let Some(mname) = read_cstr(np)
                            {
                                let mcount =
                                    read_u32_va(m_va + ptr_bytes as u64).unwrap_or(0) as usize;
                                let mptrs_va = read_ptr(m_va + (ptr_bytes * 2) as u64).unwrap_or(0);
                                let mut ptrs = Vec::with_capacity(mcount.min(65_536));
                                for j in 0..mcount.min(65_536) {
                                    ptrs.push(
                                        read_ptr(mptrs_va + (j * ptr_bytes) as u64).unwrap_or(0),
                                    );
                                }
                                module_method_ptrs.insert(mname, ptrs);
                            }
                        }
                        break;
                    }
                }
            }
            if !found_modules {
                let mcount = read_ptr(cr_va).unwrap_or(0) as usize;
                let mptrs_va = read_ptr(cr_va + ptr_bytes as u64).unwrap_or(0);
                if (1..=200_000).contains(&mcount) && mptrs_va != 0 {
                    for j in 0..mcount {
                        global_method_ptrs
                            .push(read_ptr(mptrs_va + (j * ptr_bytes) as u64).unwrap_or(0));
                    }
                }
            }
        } else {
            // Structural scan in non-exec sections for an Il2CppCodeGenModule matching self.images[0].name
            let img_names: Vec<&str> = self.images.iter().map(|i| i.name.as_str()).collect();
            for sec in &layout.sections {
                if sec.executable {
                    continue;
                }
                let max_scan = sec.backed_size().min(16 * 1024 * 1024);
                for off in (0..max_scan.saturating_sub(ptr_bytes * 3)).step_by(ptr_bytes) {
                    let va = sec.address + off as u64;
                    if let Some(name_ptr) = read_ptr(va)
                        && let Some(name) = read_cstr(name_ptr)
                        && img_names.contains(&name.as_str())
                    {
                        let mcount = read_u32_va(va + ptr_bytes as u64).unwrap_or(0) as usize;
                        let mptrs_va = read_ptr(va + (ptr_bytes * 2) as u64).unwrap_or(0);
                        if (1..=65_536).contains(&mcount)
                            && mptrs_va != 0
                            && read_ptr(mptrs_va).is_some_and(is_exec)
                        {
                            let mut ptrs = Vec::with_capacity(mcount);
                            for j in 0..mcount {
                                ptrs.push(read_ptr(mptrs_va + (j * ptr_bytes) as u64).unwrap_or(0));
                            }
                            module_method_ptrs.insert(name, ptrs);
                            if code_reg_va.is_none() {
                                code_reg_va = Some(va);
                            }
                        }
                    }
                }
            }
        }

        // Field offsets from Il2CppMetadataRegistration (or structural fallback)
        let mut field_offsets: BTreeMap<usize, u32> = BTreeMap::new();
        if let Some(mr_va) = meta_reg_va {
            // Il2CppMetadataRegistration:
            // ... fieldOffsetsCount (at +24/+48), const int32_t** fieldOffsets
            for off in (0..128).step_by(ptr_bytes) {
                let count = read_ptr(mr_va + off as u64).unwrap_or(0) as usize;
                let ptr = read_ptr(mr_va + (off + ptr_bytes) as u64).unwrap_or(0);
                if count == self.types.len() && ptr != 0 && layout.section(ptr).is_some() {
                    for (t_idx, td) in self.types.iter().enumerate() {
                        if td.field_count == 0 {
                            continue;
                        }
                        if let Some(arr_va) = read_ptr(ptr + (t_idx * ptr_bytes) as u64)
                            && arr_va != 0
                        {
                            for fi in 0..usize::from(td.field_count) {
                                if let Some(foff) = read_u32_va(arr_va + (fi * 4) as u64) {
                                    field_offsets.insert(td.field_start as usize + fi, foff);
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }

        // Map token -> method VA using per-module codeGenModules or global methodPointers.
        let mut token_to_va: BTreeMap<(usize, u32), u64> = BTreeMap::new();
        for (img_idx, img) in self.images.iter().enumerate() {
            if let Some(ptrs) = module_method_ptrs.get(&img.name) {
                let t_start = img.type_start as usize;
                let t_end = t_start
                    .saturating_add(img.type_count as usize)
                    .min(self.types.len());
                for td in &self.types[t_start..t_end] {
                    let m_start = td.method_start as usize;
                    let m_end = m_start
                        .saturating_add(usize::from(td.method_count))
                        .min(self.methods.len());
                    for md in &self.methods[m_start..m_end] {
                        let rid = (md.token & 0x00FF_FFFF) as usize;
                        if rid > 0 && rid <= ptrs.len() {
                            let va = ptrs[rid - 1];
                            if is_exec(va) {
                                token_to_va.insert((img_idx, md.token), va);
                            }
                        }
                    }
                }
            }
        }

        let mut reconstructed_methods = Vec::new();
        let mut reconstructed_classes = Vec::new();
        for (img_idx, img) in self.images.iter().enumerate() {
            let t_start = img.type_start as usize;
            let t_end = t_start
                .saturating_add(img.type_count as usize)
                .min(self.types.len());
            for td in &self.types[t_start..t_end] {
                let mut cls_fields = Vec::new();
                let f_start = td.field_start as usize;
                let f_end = f_start
                    .saturating_add(usize::from(td.field_count))
                    .min(self.fields.len());
                for (rel_idx, f) in self.fields[f_start..f_end].iter().enumerate() {
                    let f_idx = f_start + rel_idx;
                    let off = field_offsets
                        .get(&f_idx)
                        .copied()
                        .unwrap_or(0x10 + (rel_idx as u32) * 8);
                    cls_fields.push(Il2CppReconstructedField {
                        name: f.name.clone(),
                        offset: off,
                    });
                }

                let mut cls_methods = Vec::new();
                let m_start = td.method_start as usize;
                let m_end = m_start
                    .saturating_add(usize::from(td.method_count))
                    .min(self.methods.len());
                for md in &self.methods[m_start..m_end] {
                    let va = token_to_va.get(&(img_idx, md.token)).copied().or_else(|| {
                        usize::try_from(md.method_index)
                            .ok()
                            .and_then(|i| global_method_ptrs.get(i).copied())
                            .filter(|&a| is_exec(a))
                    });
                    if let Some(va) = va {
                        let p_start = md.param_start as usize;
                        let p_end = p_start
                            .saturating_add(usize::from(md.param_count))
                            .min(self.params.len());
                        let param_names = self.params[p_start..p_end]
                            .iter()
                            .enumerate()
                            .map(|(i, p)| {
                                if p.name.is_empty() {
                                    format!("arg{i}")
                                } else {
                                    p.name.clone()
                                }
                            })
                            .collect();
                        let full_name = format!("{}.{}", td.full_name, md.name);
                        let is_static = (md.flags & 0x0010) != 0;
                        cls_methods.push((md.name.clone(), va));
                        reconstructed_methods.push(Il2CppReconstructedMethod {
                            va,
                            class_name: td.full_name.clone(),
                            method_name: md.name.clone(),
                            full_name,
                            is_static,
                            param_names,
                            token: md.token,
                        });
                    }
                }
                reconstructed_classes.push(Il2CppReconstructedClass {
                    full_name: td.full_name.clone(),
                    namespace: td.namespace.clone(),
                    name: td.name.clone(),
                    fields: cls_fields,
                    methods: cls_methods,
                });
            }
        }

        let _ = parse_pe_cli_offsets;
        if meta_reg_va.is_none() && !field_offsets.is_empty() {
            meta_reg_va = Some(0);
        }

        Il2CppReconstruction {
            metadata_version: self.version,
            code_registration_va: code_reg_va,
            metadata_registration_va: meta_reg_va,
            methods: reconstructed_methods,
            classes: reconstructed_classes,
            string_literals: self.string_literals.clone(),
        }
    }
}

pub type Il2CppTypeEntries = (Vec<(String, TypeKind)>, Vec<(String, FunctionSignature)>);

impl Il2CppReconstruction {
    pub fn to_type_entries(
        &self,
        convention: CallingConvention,
        ptr_bits: u16,
    ) -> Il2CppTypeEntries {
        let mut structs = Vec::new();
        for cls in &self.classes {
            if cls.fields.is_empty() {
                continue;
            }
            let mut fields = vec![zeus_types::Field {
                name: "klass".into(),
                ty: TypeKind::Pointer(Box::new(TypeKind::Void)),
                offset: Some(0),
                bit_width: None,
                align: None,
            }];
            for f in &cls.fields {
                fields.push(zeus_types::Field {
                    name: f.name.clone(),
                    ty: TypeKind::Int {
                        bits: ptr_bits.max(32),
                        signed: false,
                    },
                    offset: Some(u64::from(f.offset)),
                    bit_width: None,
                    align: None,
                });
            }
            structs.push((
                cls.full_name.clone(),
                TypeKind::Struct {
                    fields,
                    packed: true,
                    pack: None,
                    align: None,
                },
            ));
        }

        let mut sigs = Vec::new();
        for m in &self.methods {
            let mut params = Vec::new();
            if !m.is_static {
                params.push((
                    "this".into(),
                    TypeKind::Pointer(Box::new(TypeKind::Named(m.class_name.clone()))),
                ));
            }
            for pname in &m.param_names {
                params.push((
                    pname.clone(),
                    TypeKind::Int {
                        bits: ptr_bits.max(32),
                        signed: true,
                    },
                ));
            }
            params.push((
                "method_info".into(),
                TypeKind::Pointer(Box::new(TypeKind::Void)),
            ));
            sigs.push((
                m.full_name.clone(),
                FunctionSignature {
                    convention,
                    return_type: Box::new(TypeKind::Int {
                        bits: ptr_bits.max(32),
                        signed: true,
                    }),
                    params,
                    variadic: false,
                    noreturn: false,
                    format_arg_index: None,
                },
            ));
        }
        (structs, sigs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_stripped_header_v29_v31_metadata() {
        let strings = b"Assembly-CSharp.dll\0Player\0Game\0TakeDamage\0";
        let tdef = {
            let mut b = vec![0u8; 88];
            b[0..4].copy_from_slice(&20u32.to_le_bytes()); // "Player"
            b[4..8].copy_from_slice(&27u32.to_le_bytes()); // "Game"
            b[64..66].copy_from_slice(&1u16.to_le_bytes()); // 1 method
            b
        };
        let mut method = vec![0u8; 32];
        method[0..4].copy_from_slice(&32u32.to_le_bytes()); // "TakeDamage"
        method[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes());
        let mut img = vec![0u8; 40];
        img[0..4].copy_from_slice(&0u32.to_le_bytes()); // "Assembly-CSharp.dll"
        img[8..12].copy_from_slice(&0u32.to_le_bytes());
        img[12..16].copy_from_slice(&1u32.to_le_bytes());

        let mut buf = vec![0u8; 256];
        // Deliberately zero magic + version!
        let mut append = |idx: usize, data: &[u8]| {
            let off = buf.len() as u32;
            buf.extend_from_slice(data);
            let p = 8 + idx * 8;
            buf[p..p + 4].copy_from_slice(&off.to_le_bytes());
            buf[p + 4..p + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        };
        append(2, strings);
        append(5, &method);
        append(19, &tdef);
        append(20, &img);

        assert!(is_il2cpp_metadata(&buf));
        let meta = Il2CppMetadata::parse(&buf).expect("heuristic stripped parse");
        assert!(meta.header_recovered_heuristically);
        assert!(meta.version >= 29);
        assert_eq!(meta.images[0].name, "Assembly-CSharp.dll");
        assert_eq!(meta.types[0].full_name, "Game.Player");
        assert_eq!(meta.methods[0].name, "TakeDamage");

        // Fuzz garbage must fail closed
        assert!(Il2CppMetadata::parse(&[0u8; 200]).is_err());
    }
}
