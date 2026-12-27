#![forbid(unsafe_code)]
//! Interactive Struct & Enum Layout Editor with live offset ruler, padding visualization,
//! field splitting/resizing, and instant TypeLibrary + CRDT + Pseudocode re-render.

use super::*;
use crate::theme::{mono, palette, primary, small};
use eframe::egui::{self, RichText, ScrollArea, TextEdit};
use zeus_core::collab::MutationKind;
use zeus_core::undo::UndoAction;
use zeus_types::{Field, TypeKind, TypeLayout, TypeLibrary, compute_layout};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EditorKind {
    #[default]
    Struct,
    Union,
    Enum,
    Vtable,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditableField {
    pub name: String,
    pub type_str: String,
    pub array_len: usize,
    pub explicit_offset: Option<u64>,
    pub bit_width: Option<u16>,
}

impl EditableField {
    pub fn simple(name: impl Into<String>, type_str: impl Into<String>, array_len: usize) -> Self {
        Self {
            name: name.into(),
            type_str: type_str.into(),
            array_len: array_len.max(1),
            explicit_offset: None,
            bit_width: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditableVtableSlot {
    pub method_name: String,
    pub target_hex: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditableVariant {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RulerEntry {
    Field {
        index: usize,
        name: String,
        type_str: String,
        offset: u64,
        size: u64,
        align: u64,
        bit_offset: Option<u16>,
        bit_width: Option<u16>,
        nested_summary: Option<String>,
    },
    Padding {
        offset: u64,
        size: u64,
    },
}

#[derive(Clone, Debug)]
pub struct StructEditorState {
    pub show_window: bool,
    pub kind: EditorKind,
    pub type_name: String,
    pub packed: bool,
    pub fields: Vec<EditableField>,
    pub enum_bits: u16,
    pub enum_signed: bool,
    pub variants: Vec<EditableVariant>,
    pub vtable_slots: Vec<EditableVtableSlot>,
    pub c_import_buf: String,
    pub expanded_nested: std::collections::BTreeSet<usize>,
    pub feedback: Option<String>,
}

impl Default for StructEditorState {
    fn default() -> Self {
        Self {
            show_window: false,
            kind: EditorKind::Struct,
            type_name: "Packet".into(),
            packed: false,
            fields: vec![
                EditableField::simple("tag", "uint8_t", 1),
                EditableField::simple("flags", "uint32_t", 1),
                EditableField::simple("payload_len", "uint64_t", 1),
            ],
            enum_bits: 32,
            enum_signed: true,
            variants: vec![
                EditableVariant {
                    name: "CMD_OK".into(),
                    value: "0".into(),
                },
                EditableVariant {
                    name: "CMD_ERR".into(),
                    value: "1".into(),
                },
            ],
            vtable_slots: vec![
                EditableVtableSlot {
                    method_name: "init".into(),
                    target_hex: "0x0".into(),
                    signature: "int (*)(void *)".into(),
                },
                EditableVtableSlot {
                    method_name: "dispatch".into(),
                    target_hex: "0x0".into(),
                    signature: "int (*)(void *, uint32_t)".into(),
                },
            ],
            c_import_buf: String::new(),
            expanded_nested: std::collections::BTreeSet::new(),
            feedback: None,
        }
    }
}

pub fn parse_field_type(type_str: &str, array_len: usize) -> Result<TypeKind, String> {
    let trimmed = type_str.trim();
    if trimmed.is_empty() {
        return Err("Empty field type".into());
    }
    let mut base = zeus_types::parser::parse_type_expr(trimmed)?;
    if array_len > 1 {
        base = TypeKind::Array {
            elem: Box::new(base),
            len: array_len,
        };
    }
    Ok(base)
}

fn summarize_nested_type(ty: &TypeKind, lib: &TypeLibrary) -> Option<String> {
    let resolved = match ty {
        TypeKind::Named(name) => lib.get(name)?,
        other => other,
    };
    match resolved {
        TypeKind::Struct { fields, packed, .. } => {
            let preview: Vec<String> = fields
                .iter()
                .map(|f| {
                    let (t, len) = format_type_kind(&f.ty);
                    if len > 1 {
                        format!("{t} {}[{len}]", f.name)
                    } else {
                        format!("{t} {}", f.name)
                    }
                })
                .collect();
            Some(format!(
                "struct{} {{ {} }}",
                if *packed { " packed" } else { "" },
                preview.join("; ")
            ))
        }
        TypeKind::Union { fields } => {
            let preview: Vec<String> = fields
                .iter()
                .map(|f| format!("{} {}", format_type_kind(&f.ty).0, f.name))
                .collect();
            Some(format!("union {{ {} }}", preview.join("; ")))
        }
        _ => None,
    }
}

pub fn build_offset_ruler(
    fields: &[EditableField],
    packed: bool,
    lib: &TypeLibrary,
    ptr_bytes: u64,
) -> Result<(TypeLayout, Vec<RulerEntry>), String> {
    let mut model_fields = Vec::with_capacity(fields.len());
    let mut parsed_tys = Vec::with_capacity(fields.len());
    for f in fields {
        let ty = parse_field_type(&f.type_str, f.array_len.max(1))?;
        parsed_tys.push(ty.clone());
        model_fields.push(Field {
            name: f.name.clone(),
            ty,
            offset: f.explicit_offset,
            bit_width: f.bit_width,
            align: None,
        });
    }
    let struct_ty = TypeKind::Struct {
        fields: model_fields,
        packed,
        pack: None,
        align: None,
    };
    let layout = compute_layout(&struct_ty, lib, ptr_bytes)?;
    let mut entries = Vec::new();
    let mut cursor = 0u64;
    for (idx, ((src, fl), parsed_ty)) in fields
        .iter()
        .zip(layout.fields.iter())
        .zip(parsed_tys.iter())
        .enumerate()
    {
        if fl.offset > cursor {
            entries.push(RulerEntry::Padding {
                offset: cursor,
                size: fl.offset - cursor,
            });
        }
        let type_display = if src.array_len > 1 {
            format!("{}[{}]", src.type_str.trim(), src.array_len)
        } else {
            src.type_str.trim().to_owned()
        };
        entries.push(RulerEntry::Field {
            index: idx,
            name: fl.name.clone(),
            type_str: type_display,
            offset: fl.offset,
            size: fl.size,
            align: fl.align,
            bit_offset: fl.bit_offset,
            bit_width: fl.bit_width,
            nested_summary: summarize_nested_type(parsed_ty, lib),
        });
        cursor = cursor.max(fl.offset.saturating_add(fl.size));
    }
    if layout.size > cursor {
        entries.push(RulerEntry::Padding {
            offset: cursor,
            size: layout.size - cursor,
        });
    }
    Ok((layout, entries))
}

impl StructEditorState {
    pub fn split_field(&mut self, index: usize) -> Result<(), String> {
        let Some(field) = self.fields.get(index).cloned() else {
            return Err("Field index out of bounds".into());
        };
        if field.array_len >= 2 {
            let first = field.array_len / 2;
            let second = field.array_len - first;
            self.fields[index] = EditableField {
                name: format!("{}_lo", field.name),
                type_str: field.type_str.clone(),
                array_len: first,
                explicit_offset: field.explicit_offset,
                bit_width: None,
            };
            self.fields.insert(
                index + 1,
                EditableField::simple(format!("{}_hi", field.name), field.type_str, second),
            );
            return Ok(());
        }
        let next_ty = match field.type_str.trim() {
            "uint64_t" | "int64_t" | "long" | "unsigned long" | "size_t" | "uintptr_t" => {
                "uint32_t"
            }
            "uint32_t" | "int32_t" | "int" | "unsigned int" | "unsigned" => "uint16_t",
            "uint16_t" | "int16_t" | "short" | "unsigned short" => "uint8_t",
            other => {
                return Err(format!(
                    "Cannot split scalar type `{other}` (use 2/4/8-byte scalar or array)"
                ));
            }
        };
        self.fields[index] = EditableField {
            name: format!("{}_lo", field.name),
            type_str: next_ty.into(),
            array_len: 1,
            explicit_offset: field.explicit_offset,
            bit_width: None,
        };
        self.fields.insert(
            index + 1,
            EditableField::simple(format!("{}_hi", field.name), next_ty, 1),
        );
        Ok(())
    }

    #[cfg(test)]
    pub fn resize_field(&mut self, index: usize, bytes: u8) {
        if let Some(field) = self.fields.get_mut(index) {
            field.type_str = match bytes {
                1 => "uint8_t".into(),
                2 => "uint16_t".into(),
                4 => "uint32_t".into(),
                _ => "uint64_t".into(),
            };
        }
    }

    pub fn load_from_library(&mut self, name: &str, ty: &TypeKind) {
        self.type_name = name.to_owned();
        match ty {
            TypeKind::Struct { fields, packed, .. } => {
                self.kind = EditorKind::Struct;
                self.packed = *packed;
                self.fields = fields
                    .iter()
                    .map(|f| {
                        let (type_str, array_len) = format_type_kind(&f.ty);
                        EditableField {
                            name: f.name.clone(),
                            type_str,
                            array_len,
                            explicit_offset: f.offset,
                            bit_width: f.bit_width,
                        }
                    })
                    .collect();
            }
            TypeKind::Union { fields } => {
                self.kind = EditorKind::Union;
                self.packed = false;
                self.fields = fields
                    .iter()
                    .map(|f| {
                        let (type_str, array_len) = format_type_kind(&f.ty);
                        EditableField {
                            name: f.name.clone(),
                            type_str,
                            array_len,
                            explicit_offset: f.offset,
                            bit_width: f.bit_width,
                        }
                    })
                    .collect();
            }
            TypeKind::Enum {
                bits,
                signed,
                variants,
            } => {
                self.kind = EditorKind::Enum;
                self.enum_bits = *bits;
                self.enum_signed = *signed;
                self.variants = variants
                    .iter()
                    .map(|(n, v)| EditableVariant {
                        name: n.clone(),
                        value: v.to_string(),
                    })
                    .collect();
            }
            _ => {}
        }
    }

    pub fn to_type_kind_and_c_decl(&self) -> Result<(TypeKind, String), String> {
        let name = self.type_name.trim();
        if name.is_empty() {
            return Err("Type name cannot be empty.".into());
        }
        match self.kind {
            EditorKind::Struct | EditorKind::Union => {
                let mut out_fields = Vec::with_capacity(self.fields.len());
                let mut decl_lines = Vec::with_capacity(self.fields.len());
                for f in &self.fields {
                    let fname = f.name.trim();
                    if fname.is_empty() {
                        return Err("Every struct/union field must have a name.".into());
                    }
                    let arr = f.array_len.max(1);
                    let ty = parse_field_type(&f.type_str, arr)?;
                    out_fields.push(Field {
                        name: fname.to_owned(),
                        ty,
                        offset: f.explicit_offset,
                        bit_width: f.bit_width,
                        align: None,
                    });
                    let bit_suffix = f
                        .bit_width
                        .map_or_else(String::new, |bw| format!(" : {bw}"));
                    let off_suffix = f
                        .explicit_offset
                        .map_or_else(String::new, |o| format!(" @0x{o:X}"));
                    if arr > 1 {
                        decl_lines.push(format!(
                            "  {} {fname}[{arr}]{off_suffix};",
                            f.type_str.trim()
                        ));
                    } else {
                        decl_lines.push(format!(
                            "  {} {fname}{bit_suffix}{off_suffix};",
                            f.type_str.trim()
                        ));
                    }
                }
                if self.kind == EditorKind::Union {
                    let ty = TypeKind::Union { fields: out_fields };
                    let c_decl = format!("union {name} {{\n{}\n}};", decl_lines.join("\n"));
                    Ok((ty, c_decl))
                } else {
                    let ty = TypeKind::Struct {
                        fields: out_fields,
                        packed: self.packed,
                        pack: None,
                        align: None,
                    };
                    let c_decl = format!("struct {name} {{\n{}\n}};", decl_lines.join("\n"));
                    Ok((ty, c_decl))
                }
            }
            EditorKind::Vtable => {
                let mut out_fields = Vec::with_capacity(self.vtable_slots.len());
                let mut decl_lines = Vec::with_capacity(self.vtable_slots.len());
                for (idx, slot) in self.vtable_slots.iter().enumerate() {
                    let mname = if slot.method_name.trim().is_empty() {
                        format!("slot_{idx}")
                    } else {
                        slot.method_name.trim().to_owned()
                    };
                    let sig_str = if slot.signature.trim().is_empty() {
                        "void *".to_owned()
                    } else {
                        slot.signature.trim().to_owned()
                    };
                    let ty = parse_field_type(&sig_str, 1)?;
                    out_fields.push(Field {
                        name: mname.clone(),
                        ty,
                        offset: Some((idx as u64) * 8),
                        bit_width: None,
                        align: None,
                    });
                    decl_lines.push(format!("  {sig_str} {mname}; /* @0x{:X} */", idx * 8));
                }
                let ty = TypeKind::Struct {
                    fields: out_fields,
                    packed: true,
                    pack: None,
                    align: None,
                };
                let c_decl = format!("struct {name} {{\n{}\n}};", decl_lines.join("\n"));
                Ok((ty, c_decl))
            }
            EditorKind::Enum => {
                let mut vars = Vec::with_capacity(self.variants.len());
                let mut decl_lines = Vec::with_capacity(self.variants.len());
                for v in &self.variants {
                    let vname = v.name.trim();
                    if vname.is_empty() {
                        return Err("Every enum variant must have a name.".into());
                    }
                    let val = parse_i128(&v.value)?;
                    vars.push((vname.to_owned(), val));
                    decl_lines.push(format!("  {vname} = {val},"));
                }
                let ty = TypeKind::Enum {
                    bits: self.enum_bits,
                    signed: self.enum_signed,
                    variants: vars,
                };
                let c_decl = format!("enum {name} {{\n{}\n}};", decl_lines.join("\n"));
                Ok((ty, c_decl))
            }
        }
    }
}

fn parse_i128(raw: &str) -> Result<i128, String> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex enum value `{t}`"))
    } else {
        t.parse::<i128>()
            .map_err(|_| format!("Invalid enum integer `{t}`"))
    }
}

fn parse_optional_hex_u64(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn format_field_c_decl(field: &zeus_types::Field) -> String {
    let mut decl = match &field.ty {
        TypeKind::Pointer(inner) => match &**inner {
            TypeKind::Function(sig) => {
                let (ret, _) = format_type_kind(&sig.return_type);
                let params: Vec<String> = sig
                    .params
                    .iter()
                    .map(|(_, pt)| format_type_kind(pt).0)
                    .collect();
                let plist = if params.is_empty() {
                    "void".into()
                } else {
                    params.join(", ")
                };
                format!("{ret} (*{})({plist})", field.name)
            }
            _ => {
                let (base, _) = format_type_kind(inner);
                format!("{base} *{}", field.name)
            }
        },
        TypeKind::Array { elem, len } => {
            let (base, _) = format_type_kind(elem);
            format!("{base} {}[{len}]", field.name)
        }
        other => {
            let (base, _) = format_type_kind(other);
            format!("{base} {}", field.name)
        }
    };
    if let Some(bw) = field.bit_width {
        decl.push_str(&format!(" : {bw}"));
    }
    if let Some(off) = field.offset {
        decl.push_str(&format!(" @0x{off:x}"));
    }
    decl
}

pub fn format_type_kind(ty: &TypeKind) -> (String, usize) {
    match ty {
        TypeKind::Void => ("void".into(), 1),
        TypeKind::Bool => ("bool".into(), 1),
        TypeKind::Int { bits, signed } => {
            let prefix = if *signed { "int" } else { "uint" };
            (format!("{prefix}{bits}_t"), 1)
        }
        TypeKind::Float { bits: 32 } => ("float".into(), 1),
        TypeKind::Float { .. } => ("double".into(), 1),
        TypeKind::Pointer(inner) => match &**inner {
            TypeKind::Function(sig) => {
                let (ret, _) = format_type_kind(&sig.return_type);
                let params: Vec<String> = sig
                    .params
                    .iter()
                    .map(|(_, pt)| format_type_kind(pt).0)
                    .collect();
                let plist = if params.is_empty() {
                    "void".into()
                } else {
                    params.join(", ")
                };
                (format!("{ret} (*)({plist})"), 1)
            }
            _ => {
                let (base, _) = format_type_kind(inner);
                (format!("{base} *"), 1)
            }
        },
        TypeKind::Array { elem, len } => {
            let (base, _) = format_type_kind(elem);
            (base, *len)
        }
        TypeKind::Named(name) => (name.clone(), 1),
        TypeKind::Struct { fields, packed, .. } => {
            let body: Vec<String> = fields.iter().map(format_field_c_decl).collect();
            let pack = if *packed {
                " __attribute__((packed))"
            } else {
                ""
            };
            (format!("struct{pack} {{ {} }}", body.join("; ")), 1)
        }
        TypeKind::Union { fields } => {
            let body: Vec<String> = fields.iter().map(format_field_c_decl).collect();
            (format!("union {{ {} }}", body.join("; ")), 1)
        }
        _ => ("uint64_t".into(), 1),
    }
}

impl Zeus {
    pub(super) fn struct_editor_window(&mut self, ctx: &Context) {
        if !self.workstation.struct_editor.show_window {
            return;
        }
        let mut open = self.workstation.struct_editor.show_window;
        egui::Window::new("Inline Struct & Enum Layout Editor")
            .open(&mut open)
            .default_width(660.0)
            .default_height(500.0)
            .show(ctx, |ui| {
                self.draw_struct_editor_ui(ui);
            });
        self.workstation.struct_editor.show_window = open;
    }

    pub(super) fn draw_struct_editor_ui(&mut self, ui: &mut egui::Ui) {
        let ptr_bytes = u64::from(self.document.analysis.layout.bits / 8).max(4);
        let existing_names: Vec<String> = self
            .workstation
            .type_library
            .definitions
            .keys()
            .cloned()
            .collect();

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Name:").strong());
            ui.add(
                TextEdit::singleline(&mut self.workstation.struct_editor.type_name)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(150.0),
            );
            for (kind, label) in [
                (EditorKind::Struct, "Struct"),
                (EditorKind::Union, "Union"),
                (EditorKind::Enum, "Enum"),
                (EditorKind::Vtable, "Vtable"),
            ] {
                ui.selectable_value(&mut self.workstation.struct_editor.kind, kind, label);
            }
            if self.workstation.struct_editor.kind == EditorKind::Struct {
                ui.checkbox(&mut self.workstation.struct_editor.packed, "Packed");
            }
            if !existing_names.is_empty() {
                egui::ComboBox::from_id_salt("load-existing-struct")
                    .selected_text("Load existing…")
                    .show_ui(ui, |ui| {
                        for name in &existing_names {
                            if ui.button(name).clicked()
                                && let Some(ty) =
                                    self.workstation.type_library.definitions.get(name).cloned()
                            {
                                self.workstation.struct_editor.load_from_library(name, &ty);
                                ui.close();
                            }
                        }
                    });
            }
        });

        ui.separator();
        let mut apply_now = false;
        let mut split_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut jump_target: Option<u64> = None;
        let mut import_c_now = false;

        ScrollArea::vertical()
            .id_salt("struct-editor-body")
            .max_height(360.0)
            .show(ui, |ui| match self.workstation.struct_editor.kind {
                EditorKind::Struct | EditorKind::Union => {
                    let is_union = self.workstation.struct_editor.kind == EditorKind::Union;
                    let ruler_res = if is_union {
                        let mut u_fields = Vec::new();
                        let mut parse_err = None;
                        for f in &self.workstation.struct_editor.fields {
                            match parse_field_type(&f.type_str, f.array_len.max(1)) {
                                Ok(ty) => u_fields.push(Field {
                                    name: f.name.clone(),
                                    ty,
                                    offset: Some(0),
                                    bit_width: f.bit_width,
                                    align: None,
                                }),
                                Err(e) => {
                                    parse_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if let Some(e) = parse_err {
                            Err(e)
                        } else {
                            compute_layout(
                                &TypeKind::Union { fields: u_fields },
                                &self.workstation.type_library,
                                ptr_bytes,
                            )
                            .map(|layout| {
                                let entries = layout
                                    .fields
                                    .iter()
                                    .enumerate()
                                    .map(|(idx, fl)| RulerEntry::Field {
                                        index: idx,
                                        name: fl.name.clone(),
                                        type_str: self.workstation.struct_editor.fields[idx]
                                            .type_str
                                            .clone(),
                                        offset: 0,
                                        size: fl.size,
                                        align: fl.align,
                                        bit_offset: fl.bit_offset,
                                        bit_width: fl.bit_width,
                                        nested_summary: None,
                                    })
                                    .collect::<Vec<_>>();
                                (layout, entries)
                            })
                        }
                    } else {
                        build_offset_ruler(
                            &self.workstation.struct_editor.fields,
                            self.workstation.struct_editor.packed,
                            &self.workstation.type_library,
                            ptr_bytes,
                        )
                    };
                    if let Ok((ref layout, ref entries)) = ruler_res {
                        ui.horizontal(|ui| {
                            mono(
                                ui,
                                format!(
                                    "Total size: {} B (0x{:X}) · Align: {} B · Fields: {}",
                                    layout.size,
                                    layout.size,
                                    layout.align,
                                    layout.fields.len()
                                ),
                                palette().teal,
                            );
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Interactive Offset Ruler (supports bitfields, fn ptrs, @0xOff, nested)")
                                .strong(),
                        );
                        for entry in entries {
                            match entry {
                                RulerEntry::Field {
                                    index,
                                    name: _,
                                    type_str: _,
                                    offset,
                                    size,
                                    align,
                                    bit_offset,
                                    bit_width,
                                    nested_summary,
                                } => {
                                    ui.horizontal(|ui| {
                                        let off_label = if let (Some(bo), Some(bw)) =
                                            (bit_offset, bit_width)
                                        {
                                            format!("+0x{offset:02X}[b{bo}..{}]", bo + bw)
                                        } else {
                                            format!("+0x{offset:02X}")
                                        };
                                        mono(ui, off_label, palette().accent);
                                        small(ui, format!("[{size}B a={align}]"));
                                        ui.add(
                                            TextEdit::singleline(
                                                &mut self.workstation.struct_editor.fields[*index]
                                                    .type_str,
                                            )
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(130.0),
                                        );
                                        ui.add(
                                            TextEdit::singleline(
                                                &mut self.workstation.struct_editor.fields[*index]
                                                    .name,
                                            )
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(95.0),
                                        );
                                        let mut off_str = self.workstation.struct_editor.fields
                                            [*index]
                                            .explicit_offset
                                            .map_or_else(String::new, |o| format!("0x{o:X}"));
                                        if ui
                                            .add(
                                                TextEdit::singleline(&mut off_str)
                                                    .hint_text("@off")
                                                    .font(egui::TextStyle::Monospace)
                                                    .desired_width(50.0),
                                            )
                                            .changed()
                                        {
                                            self.workstation.struct_editor.fields[*index]
                                                .explicit_offset = parse_optional_hex_u64(&off_str);
                                        }
                                        let mut bw_val = self.workstation.struct_editor.fields
                                            [*index]
                                            .bit_width
                                            .unwrap_or(0);
                                        if ui
                                            .add(
                                                egui::DragValue::new(&mut bw_val)
                                                    .range(0..=64)
                                                    .prefix(":")
                                                    .suffix("b"),
                                            )
                                            .on_hover_text("Bitfield width (0 = normal field)")
                                            .changed()
                                        {
                                            self.workstation.struct_editor.fields[*index]
                                                .bit_width = (bw_val > 0).then_some(bw_val);
                                        }
                                        let mut arr =
                                            self.workstation.struct_editor.fields[*index].array_len;
                                        if ui
                                            .add(
                                                egui::DragValue::new(&mut arr)
                                                    .range(1..=1024)
                                                    .prefix("[")
                                                    .suffix("]"),
                                            )
                                            .changed()
                                        {
                                            self.workstation.struct_editor.fields[*index]
                                                .array_len = arr;
                                        }
                                        if nested_summary.is_some() {
                                            let exp = self
                                                .workstation
                                                .struct_editor
                                                .expanded_nested
                                                .contains(index);
                                            if ui
                                                .small_button(if exp { "▾" } else { "▸" })
                                                .on_hover_text("Expand nested fields")
                                                .clicked()
                                            {
                                                if exp {
                                                    self.workstation
                                                        .struct_editor
                                                        .expanded_nested
                                                        .remove(index);
                                                } else {
                                                    self.workstation
                                                        .struct_editor
                                                        .expanded_nested
                                                        .insert(*index);
                                                }
                                            }
                                        }
                                        if ui.small_button("Split").clicked() {
                                            split_idx = Some(*index);
                                        }
                                        if ui.small_button("×").clicked() {
                                            remove_idx = Some(*index);
                                        }
                                    });
                                    if let Some(summary) = nested_summary
                                        && self
                                            .workstation
                                            .struct_editor
                                            .expanded_nested
                                            .contains(index)
                                    {
                                        mono(ui, format!("    └─ {summary}"), palette().muted);
                                    }
                                }
                                RulerEntry::Padding { offset, size } => {
                                    mono(
                                        ui,
                                        format!("+0x{offset:02X}  <padding {size} B>"),
                                        palette().warm,
                                    );
                                }
                            }
                        }
                    } else if let Err(err) = ruler_res {
                        ui.colored_label(palette().warm, err);
                        for (idx, f) in self.workstation.struct_editor.fields.iter_mut().enumerate()
                        {
                            ui.horizontal(|ui| {
                                ui.add(TextEdit::singleline(&mut f.type_str).desired_width(130.0));
                                ui.add(TextEdit::singleline(&mut f.name).desired_width(110.0));
                                if ui.small_button("×").clicked() {
                                    remove_idx = Some(idx);
                                }
                            });
                        }
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("+ Add Field").clicked() {
                            let next_idx = self.workstation.struct_editor.fields.len();
                            self.workstation.struct_editor.fields.push(
                                EditableField::simple(format!("field_{next_idx}"), "uint32_t", 1),
                            );
                        }
                        if ui.button("+ Fn Ptr").clicked() {
                            let next_idx = self.workstation.struct_editor.fields.len();
                            self.workstation.struct_editor.fields.push(
                                EditableField::simple(
                                    format!("cb_{next_idx}"),
                                    "int (*)(void *, size_t)",
                                    1,
                                ),
                            );
                        }
                    });
                }
                EditorKind::Vtable => {
                    ui.label(RichText::new("Virtual Method Table (Vtable Slots)").strong());
                    for (idx, slot) in self
                        .workstation
                        .struct_editor
                        .vtable_slots
                        .iter_mut()
                        .enumerate()
                    {
                        ui.horizontal(|ui| {
                            mono(ui, format!("[{idx}] +0x{:02X}", idx * 8), palette().accent);
                            ui.add(
                                TextEdit::singleline(&mut slot.signature)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(160.0),
                            );
                            ui.add(
                                TextEdit::singleline(&mut slot.method_name)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(110.0),
                            );
                            ui.add(
                                TextEdit::singleline(&mut slot.target_hex)
                                    .hint_text("0xaddr")
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(90.0),
                            );
                            if ui.small_button("Go").clicked()
                                && let Some(addr) = parse_optional_hex_u64(&slot.target_hex)
                                && addr != 0
                            {
                                jump_target = Some(addr);
                            }
                            if ui.small_button("×").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    }
                    if ui.button("+ Add Vtable Slot").clicked() {
                        let idx = self.workstation.struct_editor.vtable_slots.len();
                        self.workstation
                            .struct_editor
                            .vtable_slots
                            .push(EditableVtableSlot {
                                method_name: format!("vfunc_{idx}"),
                                target_hex: "0x0".into(),
                                signature: "void (*)(void *)".into(),
                            });
                    }
                }
                EditorKind::Enum => {
                    ui.horizontal(|ui| {
                        ui.label("Bits:");
                        for b in [8u16, 16, 32, 64] {
                            ui.selectable_value(
                                &mut self.workstation.struct_editor.enum_bits,
                                b,
                                format!("{b}"),
                            );
                        }
                        ui.checkbox(&mut self.workstation.struct_editor.enum_signed, "Signed");
                    });
                    for (idx, var) in self
                        .workstation
                        .struct_editor
                        .variants
                        .iter_mut()
                        .enumerate()
                    {
                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut var.name)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(180.0),
                            );
                            ui.label("=");
                            ui.add(
                                TextEdit::singleline(&mut var.value)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(110.0),
                            );
                            if ui.small_button("×").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    }
                    if ui.button("+ Add Variant").clicked() {
                        let idx = self.workstation.struct_editor.variants.len();
                        self.workstation
                            .struct_editor
                            .variants
                            .push(EditableVariant {
                                name: format!("VAL_{idx}"),
                                value: idx.to_string(),
                            });
                    }
                }
            });

        if let Some(addr) = jump_target {
            self.jump(addr, None);
        }
        if let Some(idx) = split_idx
            && let Err(e) = self.workstation.struct_editor.split_field(idx)
        {
            self.workstation.struct_editor.feedback = Some(e);
        }
        if let Some(idx) = remove_idx {
            match self.workstation.struct_editor.kind {
                EditorKind::Struct | EditorKind::Union
                    if idx < self.workstation.struct_editor.fields.len() =>
                {
                    self.workstation.struct_editor.fields.remove(idx);
                }
                EditorKind::Vtable if idx < self.workstation.struct_editor.vtable_slots.len() => {
                    self.workstation.struct_editor.vtable_slots.remove(idx);
                }
                EditorKind::Enum if idx < self.workstation.struct_editor.variants.len() => {
                    self.workstation.struct_editor.variants.remove(idx);
                }
                _ => {}
            }
        }

        ui.separator();
        ui.collapsing(
            "Import C Header (bitfields, nested struct/union, fn ptrs, @0xOff)",
            |ui| {
                ui.add(
                    TextEdit::multiline(&mut self.workstation.struct_editor.c_import_buf)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Parse & Load C Declarations").clicked() {
                    import_c_now = true;
                }
            },
        );
        if import_c_now {
            let src = self.workstation.struct_editor.c_import_buf.clone();
            match self.workstation.type_library.load_c_header(&src) {
                Ok(n) => {
                    if let Some((first_name, first_ty)) = self
                        .workstation
                        .type_library
                        .definitions
                        .iter()
                        .last()
                        .map(|(k, v)| (k.clone(), v.clone()))
                    {
                        self.workstation
                            .struct_editor
                            .load_from_library(&first_name, &first_ty);
                    }
                    self.dirty = true;
                    self.workstation.struct_editor.feedback =
                        Some(format!("Parsed {n} C definition(s) into TypeLibrary."));
                }
                Err(e) => {
                    self.workstation.struct_editor.feedback = Some(format!("Parse error: {e}"));
                }
            }
        }

        ui.separator();
        ui.horizontal(|ui| {
            if primary(ui, "Apply to TypeLibrary & Re-decompile").clicked() {
                apply_now = true;
            }
            if let Some(msg) = &self.workstation.struct_editor.feedback {
                small(ui, msg);
            }
        });

        if apply_now {
            match self.apply_struct_editor() {
                Ok(msg) => {
                    self.workstation.struct_editor.feedback = Some(msg);
                }
                Err(e) => {
                    self.workstation.struct_editor.feedback = Some(e);
                }
            }
        }
    }

    pub(crate) fn apply_struct_editor(&mut self) -> Result<String, String> {
        let name = self.workstation.struct_editor.type_name.trim().to_owned();
        let (ty, c_decl) = self.workstation.struct_editor.to_type_kind_and_c_decl()?;
        let ptr_bytes = u64::from(self.document.analysis.layout.bits / 8).max(4);
        let layout = compute_layout(&ty, &self.workstation.type_library, ptr_bytes)?;

        let before = self
            .workstation
            .type_library
            .definitions
            .get(&name)
            .map(|old| format_type_decl(&name, old));
        self.workstation.type_library.insert(name.clone(), ty);
        self.undo_stack.push(UndoAction::SetType {
            name: name.clone(),
            before,
            after: Some(c_decl.clone()),
        });
        let sample_sha = self.document.analysis.hash.clone();
        let peer = self.workstation.collab_peer_id.trim().to_owned();
        let log = self
            .workstation
            .collab_log
            .get_or_insert_with(|| zeus_core::collab::CrdtLog::new(&sample_sha, &peer));
        log.record_local(
            1,
            MutationKind::DefineType {
                name: name.clone(),
                c_decl,
            },
        );
        if !self.document.analysis.struct_overlays.is_empty() {
            Arc::make_mut(&mut self.document)
                .analysis
                .reapply_struct_overlays(&self.workstation.type_library);
        }
        self.decompile_result.clear();
        self.decompile_job = None;
        self.dirty = true;
        if let Some(func) = self.document.analysis.function(self.address) {
            let fn_addr = func.start;
            self.redecompile_function_now(fn_addr);
        }
        Ok(format!(
            "Applied `{name}` ({} B, align {} B) & re-decompiled.",
            layout.size, layout.align
        ))
    }
}

fn format_type_decl(name: &str, ty: &TypeKind) -> String {
    match ty {
        TypeKind::Struct { fields, .. } => {
            let lines: Vec<String> = fields
                .iter()
                .map(|f| {
                    let (t, len) = format_type_kind(&f.ty);
                    let bw = f.bit_width.map_or_else(String::new, |b| format!(" : {b}"));
                    let off = f.offset.map_or_else(String::new, |o| format!(" @0x{o:X}"));
                    if len > 1 {
                        format!("  {t} {}[{len}]{off};", f.name)
                    } else {
                        format!("  {t} {}{bw}{off};", f.name)
                    }
                })
                .collect();
            format!("struct {name} {{\n{}\n}};", lines.join("\n"))
        }
        TypeKind::Union { fields } => {
            let lines: Vec<String> = fields
                .iter()
                .map(|f| format!("  {} {};", format_type_kind(&f.ty).0, f.name))
                .collect();
            format!("union {name} {{\n{}\n}};", lines.join("\n"))
        }
        TypeKind::Enum { variants, .. } => {
            let lines: Vec<String> = variants
                .iter()
                .map(|(k, v)| format!("  {k} = {v},"))
                .collect();
            format!("enum {name} {{\n{}\n}};", lines.join("\n"))
        }
        _ => format!("typedef int {name};"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_ruler_shows_padding_and_split_field_updates_layout() {
        let mut editor = StructEditorState::default();
        let lib = TypeLibrary::default();
        let (layout, ruler) = build_offset_ruler(&editor.fields, false, &lib, 8).unwrap();
        assert_eq!(layout.size, 16);
        assert_eq!(layout.align, 8);
        assert!(
            ruler
                .iter()
                .any(|e| matches!(e, RulerEntry::Padding { offset: 1, size: 3 }))
        );

        // Split payload_len (uint64_t at +8) into two uint32_t fields
        editor.split_field(2).unwrap();
        assert_eq!(editor.fields.len(), 4);
        assert_eq!(editor.fields[2].name, "payload_len_lo");
        assert_eq!(editor.fields[2].type_str, "uint32_t");
        assert_eq!(editor.fields[3].name, "payload_len_hi");
        assert_eq!(editor.fields[3].type_str, "uint32_t");

        let (layout2, _) = build_offset_ruler(&editor.fields, false, &lib, 8).unwrap();
        assert_eq!(layout2.size, 16);
        assert_eq!(layout2.align, 4);
    }

    #[test]
    fn production_struct_editor_supports_bitfields_fn_ptrs_sparse_offsets_and_vtables() {
        let mut lib = TypeLibrary::default();
        let mut editor = StructEditorState {
            kind: EditorKind::Struct,
            type_name: "DriverObj".into(),
            fields: vec![
                EditableField {
                    name: "flags".into(),
                    type_str: "uint32_t".into(),
                    array_len: 1,
                    explicit_offset: None,
                    bit_width: Some(5),
                },
                EditableField {
                    name: "mode".into(),
                    type_str: "uint32_t".into(),
                    array_len: 1,
                    explicit_offset: None,
                    bit_width: Some(3),
                },
                EditableField::simple("read_cb", "int (*)(void *, size_t)", 1),
                EditableField {
                    name: "magic".into(),
                    type_str: "uint64_t".into(),
                    array_len: 1,
                    explicit_offset: Some(0x48),
                    bit_width: None,
                },
            ],
            ..StructEditorState::default()
        };
        let (layout, ruler) = build_offset_ruler(&editor.fields, false, &lib, 8).unwrap();
        assert_eq!(layout.size, 0x50);
        assert!(ruler.iter().any(|e| matches!(
            e,
            RulerEntry::Padding {
                offset: 16,
                size: 56
            }
        )));
        let (ty, c_decl) = editor.to_type_kind_and_c_decl().unwrap();
        assert!(c_decl.contains(": 5"));
        assert!(c_decl.contains("@0x48"));
        editor.resize_field(2, 8);
        assert_eq!(editor.fields[2].type_str, "uint64_t");
        lib.insert("DriverObj", ty);

        // Vtable export
        editor.kind = EditorKind::Vtable;
        editor.type_name = "CalcVtable".into();
        let (vt_ty, vt_decl) = editor.to_type_kind_and_c_decl().unwrap();
        assert!(vt_decl.contains("init"));
        assert!(vt_decl.contains("dispatch"));
        let vt_layout = compute_layout(&vt_ty, &lib, 8).unwrap();
        assert_eq!(vt_layout.size, 16);
    }
}
