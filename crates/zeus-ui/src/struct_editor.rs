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
    Enum,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditableField {
    pub name: String,
    pub type_str: String,
    pub array_len: usize,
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
                EditableField {
                    name: "tag".into(),
                    type_str: "uint8_t".into(),
                    array_len: 1,
                },
                EditableField {
                    name: "flags".into(),
                    type_str: "uint32_t".into(),
                    array_len: 1,
                },
                EditableField {
                    name: "payload_len".into(),
                    type_str: "uint64_t".into(),
                    array_len: 1,
                },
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
            feedback: None,
        }
    }
}

pub fn parse_field_type(type_str: &str, array_len: usize) -> Result<TypeKind, String> {
    let mut s = type_str.trim().to_owned();
    if s.is_empty() {
        return Err("Empty field type".into());
    }
    let mut ptr_depth = 0usize;
    while let Some(stripped) = s.strip_suffix('*') {
        ptr_depth += 1;
        s = stripped.trim().to_owned();
    }
    if let Some(rest) = s.strip_prefix("const ") {
        s = rest.trim().to_owned();
    }
    if let Some(rest) = s.strip_prefix("struct ") {
        s = rest.trim().to_owned();
    } else if let Some(rest) = s.strip_prefix("union ") {
        s = rest.trim().to_owned();
    } else if let Some(rest) = s.strip_prefix("enum ") {
        s = rest.trim().to_owned();
    }

    let mut base = match s.as_str() {
        "void" => TypeKind::Void,
        "bool" | "_Bool" => TypeKind::Bool,
        "char" | "int8_t" => TypeKind::Int {
            bits: 8,
            signed: true,
        },
        "uint8_t" | "unsigned char" => TypeKind::Int {
            bits: 8,
            signed: false,
        },
        "short" | "int16_t" => TypeKind::Int {
            bits: 16,
            signed: true,
        },
        "uint16_t" | "unsigned short" => TypeKind::Int {
            bits: 16,
            signed: false,
        },
        "int" | "int32_t" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "uint32_t" | "unsigned int" | "unsigned" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "long" | "int64_t" | "ssize_t" | "intptr_t" => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        "uint64_t" | "unsigned long" | "size_t" | "uintptr_t" => TypeKind::Int {
            bits: 64,
            signed: false,
        },
        "float" => TypeKind::Float { bits: 32 },
        "double" => TypeKind::Float { bits: 64 },
        other => TypeKind::Named(other.to_owned()),
    };

    for _ in 0..ptr_depth {
        base = TypeKind::Pointer(Box::new(base));
    }
    if array_len > 1 {
        base = TypeKind::Array {
            elem: Box::new(base),
            len: array_len,
        };
    }
    Ok(base)
}

pub fn build_offset_ruler(
    fields: &[EditableField],
    packed: bool,
    lib: &TypeLibrary,
    ptr_bytes: u64,
) -> Result<(TypeLayout, Vec<RulerEntry>), String> {
    let mut model_fields = Vec::with_capacity(fields.len());
    for f in fields {
        let ty = parse_field_type(&f.type_str, f.array_len.max(1))?;
        model_fields.push(Field {
            name: f.name.clone(),
            ty,
            offset: None,
        });
    }
    let struct_ty = TypeKind::Struct {
        fields: model_fields,
        packed,
    };
    let layout = compute_layout(&struct_ty, lib, ptr_bytes)?;
    let mut entries = Vec::new();
    let mut cursor = 0u64;
    for (idx, (src, fl)) in fields.iter().zip(layout.fields.iter()).enumerate() {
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
        });
        cursor = fl.offset.saturating_add(fl.size);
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
            };
            self.fields.insert(
                index + 1,
                EditableField {
                    name: format!("{}_hi", field.name),
                    type_str: field.type_str,
                    array_len: second,
                },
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
        };
        self.fields.insert(
            index + 1,
            EditableField {
                name: format!("{}_hi", field.name),
                type_str: next_ty.into(),
                array_len: 1,
            },
        );
        Ok(())
    }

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
            TypeKind::Struct { fields, packed } => {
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
            EditorKind::Struct => {
                let mut out_fields = Vec::with_capacity(self.fields.len());
                let mut decl_lines = Vec::with_capacity(self.fields.len());
                for f in &self.fields {
                    let fname = f.name.trim();
                    if fname.is_empty() {
                        return Err("Every struct field must have a name.".into());
                    }
                    let arr = f.array_len.max(1);
                    let ty = parse_field_type(&f.type_str, arr)?;
                    out_fields.push(Field {
                        name: fname.to_owned(),
                        ty,
                        offset: None,
                    });
                    if arr > 1 {
                        decl_lines.push(format!("  {} {fname}[{arr}];", f.type_str.trim()));
                    } else {
                        decl_lines.push(format!("  {} {fname};", f.type_str.trim()));
                    }
                }
                let ty = TypeKind::Struct {
                    fields: out_fields,
                    packed: self.packed,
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
        TypeKind::Pointer(inner) => {
            let (base, _) = format_type_kind(inner);
            (format!("{base} *"), 1)
        }
        TypeKind::Array { elem, len } => {
            let (base, _) = format_type_kind(elem);
            (base, *len)
        }
        TypeKind::Named(name) => (name.clone(), 1),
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
                    .desired_width(170.0),
            );
            ui.selectable_value(
                &mut self.workstation.struct_editor.kind,
                EditorKind::Struct,
                "Struct",
            );
            ui.selectable_value(
                &mut self.workstation.struct_editor.kind,
                EditorKind::Enum,
                "Enum",
            );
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

        ScrollArea::vertical()
            .id_salt("struct-editor-body")
            .max_height(380.0)
            .show(ui, |ui| match self.workstation.struct_editor.kind {
                EditorKind::Struct => {
                    let ruler_res = build_offset_ruler(
                        &self.workstation.struct_editor.fields,
                        self.workstation.struct_editor.packed,
                        &self.workstation.type_library,
                        ptr_bytes,
                    );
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
                        ui.label(RichText::new("Interactive Offset Ruler").strong());
                        for entry in entries {
                            match entry {
                                RulerEntry::Field {
                                    index,
                                    name,
                                    type_str,
                                    offset,
                                    size,
                                    align,
                                } => {
                                    ui.horizontal(|ui| {
                                        mono(ui, format!("+0x{offset:02X}"), palette().accent);
                                        small(ui, format!("[{size}B a={align}]"));
                                        ui.add(
                                            TextEdit::singleline(
                                                &mut self.workstation.struct_editor.fields[*index]
                                                    .type_str,
                                            )
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(110.0),
                                        );
                                        ui.add(
                                            TextEdit::singleline(
                                                &mut self.workstation.struct_editor.fields[*index]
                                                    .name,
                                            )
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(110.0),
                                        );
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
                                        if ui.small_button("1B").clicked() {
                                            self.workstation.struct_editor.resize_field(*index, 1);
                                        }
                                        if ui.small_button("4B").clicked() {
                                            self.workstation.struct_editor.resize_field(*index, 4);
                                        }
                                        if ui.small_button("8B").clicked() {
                                            self.workstation.struct_editor.resize_field(*index, 8);
                                        }
                                        if ui.small_button("Split").clicked() {
                                            split_idx = Some(*index);
                                        }
                                        if ui.small_button("×").clicked() {
                                            remove_idx = Some(*index);
                                        }
                                        let _ = (name, type_str);
                                    });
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
                                ui.add(TextEdit::singleline(&mut f.type_str).desired_width(120.0));
                                ui.add(TextEdit::singleline(&mut f.name).desired_width(120.0));
                                if ui.small_button("×").clicked() {
                                    remove_idx = Some(idx);
                                }
                            });
                        }
                    }
                    ui.add_space(6.0);
                    if ui.button("+ Add Field").clicked() {
                        let next_idx = self.workstation.struct_editor.fields.len();
                        self.workstation.struct_editor.fields.push(EditableField {
                            name: format!("field_{next_idx}"),
                            type_str: "uint32_t".into(),
                            array_len: 1,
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

        if let Some(idx) = split_idx
            && let Err(e) = self.workstation.struct_editor.split_field(idx)
        {
            self.workstation.struct_editor.feedback = Some(e);
        }
        if let Some(idx) = remove_idx {
            match self.workstation.struct_editor.kind {
                EditorKind::Struct if idx < self.workstation.struct_editor.fields.len() => {
                    self.workstation.struct_editor.fields.remove(idx);
                }
                EditorKind::Enum if idx < self.workstation.struct_editor.variants.len() => {
                    self.workstation.struct_editor.variants.remove(idx);
                }
                _ => {}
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
                    if len > 1 {
                        format!("  {t} {}[{len}];", f.name)
                    } else {
                        format!("  {t} {};", f.name)
                    }
                })
                .collect();
            format!("struct {name} {{\n{}\n}};", lines.join("\n"))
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
}
