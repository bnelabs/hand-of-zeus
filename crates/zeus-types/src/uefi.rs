#![forbid(unsafe_code)]

//! Canonical UEFI 2.10 table layouts, service prototypes, and curated public
//! EDK2 / UEFI PI 1.8 GUID database.

use std::sync::OnceLock;

use crate::{CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UefiGlobalKind {
    ImageHandle,
    SystemTable,
    BootServices,
    RuntimeServices,
    ConOut,
    ConIn,
}

impl UefiGlobalKind {
    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::ImageHandle => "gImageHandle",
            Self::SystemTable => "gST",
            Self::BootServices => "gBS",
            Self::RuntimeServices => "gRT",
            Self::ConOut => "gConOut",
            Self::ConIn => "gConIn",
        }
    }

    pub fn c_type_name(self) -> &'static str {
        match self {
            Self::ImageHandle => "EFI_HANDLE",
            Self::SystemTable => "EFI_SYSTEM_TABLE *",
            Self::BootServices => "EFI_BOOT_SERVICES *",
            Self::RuntimeServices => "EFI_RUNTIME_SERVICES *",
            Self::ConOut => "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *",
            Self::ConIn => "EFI_SIMPLE_TEXT_INPUT_PROTOCOL *",
        }
    }

    pub fn table_kind(self) -> Option<UefiTableKind> {
        match self {
            Self::SystemTable => Some(UefiTableKind::SystemTable),
            Self::BootServices => Some(UefiTableKind::BootServices),
            Self::RuntimeServices => Some(UefiTableKind::RuntimeServices),
            Self::ConOut => Some(UefiTableKind::SimpleTextOutput),
            Self::ImageHandle | Self::ConIn => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UefiTableKind {
    SystemTable,
    BootServices,
    RuntimeServices,
    SimpleTextOutput,
}

impl UefiTableKind {
    pub fn c_struct_name(self) -> &'static str {
        match self {
            Self::SystemTable => "EFI_SYSTEM_TABLE",
            Self::BootServices => "EFI_BOOT_SERVICES",
            Self::RuntimeServices => "EFI_RUNTIME_SERVICES",
            Self::SimpleTextOutput => "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UefiParamHint {
    Normal,
    GuidPtr,
    WideStr,
    Handle,
    OutInterface,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UefiServiceMethod {
    pub table: UefiTableKind,
    pub name: &'static str,
    pub offset_64: u64,
    pub offset_32: u64,
    pub ret_c_type: &'static str,
    pub returns_efi_status: bool,
    pub param_count: usize,
    pub param_hints: &'static [UefiParamHint],
}

impl UefiServiceMethod {
    pub fn offset_for_ptr_bytes(&self, ptr_bytes: u64) -> u64 {
        if ptr_bytes >= 8 {
            self.offset_64
        } else {
            self.offset_32
        }
    }
}

const H_NONE: &[UefiParamHint] = &[];
const H_GUID_0: &[UefiParamHint] = &[UefiParamHint::GuidPtr];
const H_GUID_1: &[UefiParamHint] = &[UefiParamHint::Normal, UefiParamHint::GuidPtr];
const H_HANDLE_GUID_1: &[UefiParamHint] = &[UefiParamHint::Handle, UefiParamHint::GuidPtr];
const H_LOCATE_PROTOCOL: &[UefiParamHint] = &[
    UefiParamHint::GuidPtr,
    UefiParamHint::Normal,
    UefiParamHint::OutInterface,
];
const H_LOCATE_HANDLE_BUFFER: &[UefiParamHint] = &[
    UefiParamHint::Normal,
    UefiParamHint::GuidPtr,
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::OutInterface,
];
const H_CREATE_EVENT_EX: &[UefiParamHint] = &[
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::GuidPtr,
    UefiParamHint::Normal,
];
const H_SET_WATCHDOG: &[UefiParamHint] = &[
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::WideStr,
];
const H_VAR_RW: &[UefiParamHint] = &[
    UefiParamHint::WideStr,
    UefiParamHint::GuidPtr,
    UefiParamHint::Normal,
    UefiParamHint::Normal,
    UefiParamHint::Normal,
];
const H_NEXT_VAR: &[UefiParamHint] = &[
    UefiParamHint::Normal,
    UefiParamHint::WideStr,
    UefiParamHint::GuidPtr,
];
const H_TEXT_OUT: &[UefiParamHint] = &[UefiParamHint::Normal, UefiParamHint::WideStr];

const fn bs(
    slot: u64,
    name: &'static str,
    ret_c_type: &'static str,
    returns_efi_status: bool,
    param_count: usize,
    param_hints: &'static [UefiParamHint],
) -> UefiServiceMethod {
    UefiServiceMethod {
        table: UefiTableKind::BootServices,
        name,
        offset_64: 0x18 + slot * 8,
        offset_32: 0x18 + slot * 4,
        ret_c_type,
        returns_efi_status,
        param_count,
        param_hints,
    }
}

const fn rt(
    slot: u64,
    name: &'static str,
    ret_c_type: &'static str,
    returns_efi_status: bool,
    param_count: usize,
    param_hints: &'static [UefiParamHint],
) -> UefiServiceMethod {
    UefiServiceMethod {
        table: UefiTableKind::RuntimeServices,
        name,
        offset_64: 0x18 + slot * 8,
        offset_32: 0x18 + slot * 4,
        ret_c_type,
        returns_efi_status,
        param_count,
        param_hints,
    }
}

const fn sto(
    slot: u64,
    name: &'static str,
    ret_c_type: &'static str,
    returns_efi_status: bool,
    param_count: usize,
    param_hints: &'static [UefiParamHint],
) -> UefiServiceMethod {
    UefiServiceMethod {
        table: UefiTableKind::SimpleTextOutput,
        name,
        offset_64: slot * 8,
        offset_32: slot * 4,
        ret_c_type,
        returns_efi_status,
        param_count,
        param_hints,
    }
}

/// Complete UEFI 2.10 `EFI_BOOT_SERVICES` vtable (all 44 function pointers, `+0x18..=+0x170` on 64-bit).
pub const EFI_BOOT_SERVICES_METHODS: &[UefiServiceMethod] = &[
    bs(0, "RaiseTPL", "EFI_TPL", false, 1, H_NONE),
    bs(1, "RestoreTPL", "void", false, 1, H_NONE),
    bs(2, "AllocatePages", "EFI_STATUS", true, 4, H_NONE),
    bs(3, "FreePages", "EFI_STATUS", true, 2, H_NONE),
    bs(4, "GetMemoryMap", "EFI_STATUS", true, 5, H_NONE),
    bs(5, "AllocatePool", "EFI_STATUS", true, 3, H_NONE),
    bs(6, "FreePool", "EFI_STATUS", true, 1, H_NONE),
    bs(7, "CreateEvent", "EFI_STATUS", true, 5, H_NONE),
    bs(8, "SetTimer", "EFI_STATUS", true, 3, H_NONE),
    bs(9, "WaitForEvent", "EFI_STATUS", true, 3, H_NONE),
    bs(10, "SignalEvent", "EFI_STATUS", true, 1, H_NONE),
    bs(11, "CloseEvent", "EFI_STATUS", true, 1, H_NONE),
    bs(12, "CheckEvent", "EFI_STATUS", true, 1, H_NONE),
    bs(
        13,
        "InstallProtocolInterface",
        "EFI_STATUS",
        true,
        4,
        H_GUID_1,
    ),
    bs(
        14,
        "ReinstallProtocolInterface",
        "EFI_STATUS",
        true,
        4,
        H_HANDLE_GUID_1,
    ),
    bs(
        15,
        "UninstallProtocolInterface",
        "EFI_STATUS",
        true,
        3,
        H_HANDLE_GUID_1,
    ),
    bs(16, "HandleProtocol", "EFI_STATUS", true, 3, H_HANDLE_GUID_1),
    bs(17, "Reserved", "void", false, 0, H_NONE),
    bs(
        18,
        "RegisterProtocolNotify",
        "EFI_STATUS",
        true,
        3,
        H_GUID_0,
    ),
    bs(19, "LocateHandle", "EFI_STATUS", true, 5, H_GUID_1),
    bs(20, "LocateDevicePath", "EFI_STATUS", true, 3, H_GUID_0),
    bs(
        21,
        "InstallConfigurationTable",
        "EFI_STATUS",
        true,
        2,
        H_GUID_0,
    ),
    bs(22, "LoadImage", "EFI_STATUS", true, 6, H_NONE),
    bs(23, "StartImage", "EFI_STATUS", true, 3, H_NONE),
    bs(24, "Exit", "EFI_STATUS", true, 4, H_NONE),
    bs(25, "UnloadImage", "EFI_STATUS", true, 1, H_NONE),
    bs(26, "ExitBootServices", "EFI_STATUS", true, 2, H_NONE),
    bs(27, "GetNextMonotonicCount", "EFI_STATUS", true, 1, H_NONE),
    bs(28, "Stall", "EFI_STATUS", true, 1, H_NONE),
    bs(
        29,
        "SetWatchdogTimer",
        "EFI_STATUS",
        true,
        4,
        H_SET_WATCHDOG,
    ),
    bs(30, "ConnectController", "EFI_STATUS", true, 4, H_NONE),
    bs(31, "DisconnectController", "EFI_STATUS", true, 3, H_NONE),
    bs(32, "OpenProtocol", "EFI_STATUS", true, 6, H_HANDLE_GUID_1),
    bs(33, "CloseProtocol", "EFI_STATUS", true, 4, H_HANDLE_GUID_1),
    bs(
        34,
        "OpenProtocolInformation",
        "EFI_STATUS",
        true,
        4,
        H_HANDLE_GUID_1,
    ),
    bs(35, "ProtocolsPerHandle", "EFI_STATUS", true, 3, H_NONE),
    bs(
        36,
        "LocateHandleBuffer",
        "EFI_STATUS",
        true,
        5,
        H_LOCATE_HANDLE_BUFFER,
    ),
    bs(
        37,
        "LocateProtocol",
        "EFI_STATUS",
        true,
        3,
        H_LOCATE_PROTOCOL,
    ),
    bs(
        38,
        "InstallMultipleProtocolInterfaces",
        "EFI_STATUS",
        true,
        3,
        H_NONE,
    ),
    bs(
        39,
        "UninstallMultipleProtocolInterfaces",
        "EFI_STATUS",
        true,
        3,
        H_NONE,
    ),
    bs(40, "CalculateCrc32", "EFI_STATUS", true, 3, H_NONE),
    bs(41, "CopyMem", "void", false, 3, H_NONE),
    bs(42, "SetMem", "void", false, 3, H_NONE),
    bs(
        43,
        "CreateEventEx",
        "EFI_STATUS",
        true,
        6,
        H_CREATE_EVENT_EX,
    ),
];

/// Complete UEFI 2.10 `EFI_RUNTIME_SERVICES` vtable (all 14 function pointers, `+0x18..=+0x80` on 64-bit).
pub const EFI_RUNTIME_SERVICES_METHODS: &[UefiServiceMethod] = &[
    rt(0, "GetTime", "EFI_STATUS", true, 2, H_NONE),
    rt(1, "SetTime", "EFI_STATUS", true, 1, H_NONE),
    rt(2, "GetWakeupTime", "EFI_STATUS", true, 3, H_NONE),
    rt(3, "SetWakeupTime", "EFI_STATUS", true, 2, H_NONE),
    rt(4, "SetVirtualAddressMap", "EFI_STATUS", true, 4, H_NONE),
    rt(5, "ConvertPointer", "EFI_STATUS", true, 2, H_NONE),
    rt(6, "GetVariable", "EFI_STATUS", true, 5, H_VAR_RW),
    rt(7, "GetNextVariableName", "EFI_STATUS", true, 3, H_NEXT_VAR),
    rt(8, "SetVariable", "EFI_STATUS", true, 5, H_VAR_RW),
    rt(
        9,
        "GetNextHighMonotonicCount",
        "EFI_STATUS",
        true,
        1,
        H_NONE,
    ),
    rt(10, "ResetSystem", "void", false, 4, H_NONE),
    rt(11, "UpdateCapsule", "EFI_STATUS", true, 3, H_NONE),
    rt(
        12,
        "QueryCapsuleCapabilities",
        "EFI_STATUS",
        true,
        4,
        H_NONE,
    ),
    rt(13, "QueryVariableInfo", "EFI_STATUS", true, 4, H_NONE),
];

/// UEFI 2.10 `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` methods (`+0x00..=+0x40` on 64-bit).
pub const EFI_SIMPLE_TEXT_OUTPUT_METHODS: &[UefiServiceMethod] = &[
    sto(0, "Reset", "EFI_STATUS", true, 2, H_NONE),
    sto(1, "OutputString", "EFI_STATUS", true, 2, H_TEXT_OUT),
    sto(2, "TestString", "EFI_STATUS", true, 2, H_TEXT_OUT),
    sto(3, "QueryMode", "EFI_STATUS", true, 4, H_NONE),
    sto(4, "SetMode", "EFI_STATUS", true, 2, H_NONE),
    sto(5, "SetAttribute", "EFI_STATUS", true, 2, H_NONE),
    sto(6, "ClearScreen", "EFI_STATUS", true, 1, H_NONE),
    sto(7, "SetCursorPosition", "EFI_STATUS", true, 3, H_NONE),
    sto(8, "EnableCursor", "EFI_STATUS", true, 2, H_NONE),
];

/// Map an offset inside `EFI_SYSTEM_TABLE` to the sub-table pointer field name and kind.
pub fn lookup_system_table_field(
    offset: u64,
    ptr_bytes: u64,
) -> Option<(&'static str, UefiGlobalKind)> {
    if ptr_bytes >= 8 {
        match offset {
            0x30 => Some(("ConIn", UefiGlobalKind::ConIn)),
            0x40 => Some(("ConOut", UefiGlobalKind::ConOut)),
            0x58 => Some(("RuntimeServices", UefiGlobalKind::RuntimeServices)),
            0x60 => Some(("BootServices", UefiGlobalKind::BootServices)),
            _ => None,
        }
    } else {
        match offset {
            0x24 => Some(("ConIn", UefiGlobalKind::ConIn)),
            0x2C => Some(("ConOut", UefiGlobalKind::ConOut)),
            0x38 => Some(("RuntimeServices", UefiGlobalKind::RuntimeServices)),
            0x3C => Some(("BootServices", UefiGlobalKind::BootServices)),
            _ => None,
        }
    }
}

/// Look up a method in a known UEFI vtable by byte offset.
pub fn lookup_protocol_service(
    table: UefiTableKind,
    offset: u64,
    ptr_bytes: u64,
) -> Option<&'static UefiServiceMethod> {
    let methods = match table {
        UefiTableKind::BootServices => EFI_BOOT_SERVICES_METHODS,
        UefiTableKind::RuntimeServices => EFI_RUNTIME_SERVICES_METHODS,
        UefiTableKind::SimpleTextOutput => EFI_SIMPLE_TEXT_OUTPUT_METHODS,
        UefiTableKind::SystemTable => return None,
    };
    methods
        .iter()
        .find(|m| m.offset_for_ptr_bytes(ptr_bytes) == offset)
}

/// Canonical EDK2 entry signature: `EFI_STATUS _ModuleEntryPoint(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)`.
pub fn uefi_entry_signature(conv: CallingConvention, _bits: u8) -> FunctionSignature {
    FunctionSignature {
        convention: conv,
        return_type: Box::new(TypeKind::Named("EFI_STATUS".into())),
        params: vec![
            ("ImageHandle".into(), TypeKind::Named("EFI_HANDLE".into())),
            (
                "SystemTable".into(),
                TypeKind::Pointer(Box::new(TypeKind::Named("EFI_SYSTEM_TABLE".into()))),
            ),
        ],
        variadic: false,
        noreturn: false,
        format_arg_index: None,
    }
}

/// Populate canonical UEFI 2.10 scalar and table types into `lib` for the given pointer width (`32` or `64`).
pub fn populate_uefi_types(lib: &mut TypeLibrary, bits: u8) {
    let ptr_bits: u16 = if bits <= 32 { 32 } else { 64 };
    let ptr_bytes: u64 = u64::from(ptr_bits / 8);

    lib.insert(
        "EFI_STATUS",
        TypeKind::Int {
            bits: ptr_bits,
            signed: true,
        },
    );
    lib.insert("EFI_HANDLE", TypeKind::Pointer(Box::new(TypeKind::Void)));
    lib.insert("EFI_EVENT", TypeKind::Pointer(Box::new(TypeKind::Void)));
    lib.insert(
        "EFI_TPL",
        TypeKind::Int {
            bits: ptr_bits,
            signed: false,
        },
    );
    lib.insert(
        "EFI_PHYSICAL_ADDRESS",
        TypeKind::Int {
            bits: 64,
            signed: false,
        },
    );
    lib.insert(
        "EFI_VIRTUAL_ADDRESS",
        TypeKind::Int {
            bits: 64,
            signed: false,
        },
    );
    lib.insert(
        "EFI_LBA",
        TypeKind::Int {
            bits: 64,
            signed: false,
        },
    );
    lib.insert(
        "CHAR16",
        TypeKind::Int {
            bits: 16,
            signed: false,
        },
    );
    lib.insert(
        "EFI_GUID",
        TypeKind::Struct {
            fields: vec![
                Field::new(
                    "Data1",
                    TypeKind::Int {
                        bits: 32,
                        signed: false,
                    },
                    Some(0),
                ),
                Field::new(
                    "Data2",
                    TypeKind::Int {
                        bits: 16,
                        signed: false,
                    },
                    Some(4),
                ),
                Field::new(
                    "Data3",
                    TypeKind::Int {
                        bits: 16,
                        signed: false,
                    },
                    Some(6),
                ),
                Field::new(
                    "Data4",
                    TypeKind::Array {
                        elem: Box::new(TypeKind::Int {
                            bits: 8,
                            signed: false,
                        }),
                        len: 8,
                    },
                    Some(8),
                ),
            ],
            packed: false,
            pack: None,
            align: Some(4),
        },
    );
    lib.insert(
        "EFI_TABLE_HEADER",
        TypeKind::Struct {
            fields: vec![
                Field::new(
                    "Signature",
                    TypeKind::Int {
                        bits: 64,
                        signed: false,
                    },
                    Some(0),
                ),
                Field::new(
                    "Revision",
                    TypeKind::Int {
                        bits: 32,
                        signed: false,
                    },
                    Some(8),
                ),
                Field::new(
                    "HeaderSize",
                    TypeKind::Int {
                        bits: 32,
                        signed: false,
                    },
                    Some(12),
                ),
                Field::new(
                    "CRC32",
                    TypeKind::Int {
                        bits: 32,
                        signed: false,
                    },
                    Some(16),
                ),
                Field::new(
                    "Reserved",
                    TypeKind::Int {
                        bits: 32,
                        signed: false,
                    },
                    Some(20),
                ),
            ],
            packed: false,
            pack: None,
            align: Some(8),
        },
    );

    let bs_fields = EFI_BOOT_SERVICES_METHODS
        .iter()
        .map(|m| {
            Field::new(
                m.name,
                TypeKind::Pointer(Box::new(TypeKind::Void)),
                Some(m.offset_for_ptr_bytes(ptr_bytes)),
            )
        })
        .collect();
    lib.insert(
        "EFI_BOOT_SERVICES",
        TypeKind::Struct {
            fields: bs_fields,
            packed: false,
            pack: None,
            align: Some(ptr_bytes),
        },
    );

    let rt_fields = EFI_RUNTIME_SERVICES_METHODS
        .iter()
        .map(|m| {
            Field::new(
                m.name,
                TypeKind::Pointer(Box::new(TypeKind::Void)),
                Some(m.offset_for_ptr_bytes(ptr_bytes)),
            )
        })
        .collect();
    lib.insert(
        "EFI_RUNTIME_SERVICES",
        TypeKind::Struct {
            fields: rt_fields,
            packed: false,
            pack: None,
            align: Some(ptr_bytes),
        },
    );

    let sto_fields = EFI_SIMPLE_TEXT_OUTPUT_METHODS
        .iter()
        .map(|m| {
            Field::new(
                m.name,
                TypeKind::Pointer(Box::new(TypeKind::Void)),
                Some(m.offset_for_ptr_bytes(ptr_bytes)),
            )
        })
        .collect();
    lib.insert(
        "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL",
        TypeKind::Struct {
            fields: sto_fields,
            packed: false,
            pack: None,
            align: Some(ptr_bytes),
        },
    );

    let (
        fw_vendor_off,
        fw_rev_off,
        con_in_h_off,
        con_in_off,
        con_out_h_off,
        con_out_off,
        std_err_h_off,
        std_err_off,
        rt_off,
        bs_off,
        num_tbl_off,
        cfg_tbl_off,
    ) = if ptr_bytes >= 8 {
        (
            0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70,
        )
    } else {
        (
            0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x38, 0x3C, 0x40, 0x44,
        )
    };
    lib.insert(
        "EFI_SYSTEM_TABLE",
        TypeKind::Struct {
            fields: vec![
                Field::new("Hdr", TypeKind::Named("EFI_TABLE_HEADER".into()), Some(0)),
                Field::new(
                    "FirmwareVendor",
                    TypeKind::Pointer(Box::new(TypeKind::Named("CHAR16".into()))),
                    Some(fw_vendor_off),
                ),
                Field::new(
                    "FirmwareRevision",
                    TypeKind::Int {
                        bits: 32,
                        signed: false,
                    },
                    Some(fw_rev_off),
                ),
                Field::new(
                    "ConsoleInHandle",
                    TypeKind::Named("EFI_HANDLE".into()),
                    Some(con_in_h_off),
                ),
                Field::new(
                    "ConIn",
                    TypeKind::Pointer(Box::new(TypeKind::Named(
                        "EFI_SIMPLE_TEXT_INPUT_PROTOCOL".into(),
                    ))),
                    Some(con_in_off),
                ),
                Field::new(
                    "ConsoleOutHandle",
                    TypeKind::Named("EFI_HANDLE".into()),
                    Some(con_out_h_off),
                ),
                Field::new(
                    "ConOut",
                    TypeKind::Pointer(Box::new(TypeKind::Named(
                        "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL".into(),
                    ))),
                    Some(con_out_off),
                ),
                Field::new(
                    "StandardErrorHandle",
                    TypeKind::Named("EFI_HANDLE".into()),
                    Some(std_err_h_off),
                ),
                Field::new(
                    "StdErr",
                    TypeKind::Pointer(Box::new(TypeKind::Named(
                        "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL".into(),
                    ))),
                    Some(std_err_off),
                ),
                Field::new(
                    "RuntimeServices",
                    TypeKind::Pointer(Box::new(TypeKind::Named("EFI_RUNTIME_SERVICES".into()))),
                    Some(rt_off),
                ),
                Field::new(
                    "BootServices",
                    TypeKind::Pointer(Box::new(TypeKind::Named("EFI_BOOT_SERVICES".into()))),
                    Some(bs_off),
                ),
                Field::new(
                    "NumberOfTableEntries",
                    TypeKind::Int {
                        bits: ptr_bits,
                        signed: false,
                    },
                    Some(num_tbl_off),
                ),
                Field::new(
                    "ConfigurationTable",
                    TypeKind::Pointer(Box::new(TypeKind::Void)),
                    Some(cfg_tbl_off),
                ),
            ],
            packed: false,
            pack: None,
            align: Some(ptr_bytes),
        },
    );
}

/// Convert canonical EFI_GUID components into exact little-endian 16-byte wire representation.
pub const fn guid_le(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let b1 = d1.to_le_bytes();
    let b2 = d2.to_le_bytes();
    let b3 = d3.to_le_bytes();
    [
        b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b3[0], b3[1], d4[0], d4[1], d4[2], d4[3], d4[4],
        d4[5], d4[6], d4[7],
    ]
}

/// Curated public UEFI 2.10 / PI 1.8 / EDK2 GUID database.
/// Only verified standard/public GUIDs belong here; proprietary OEM GUIDs fall back to `guid_<hex>`.
const PUBLIC_UEFI_GUIDS: &[([u8; 16], &str)] = &[
    // Variable & configuration table namespaces
    (
        guid_le(
            0x8BE4DF61,
            0x93CA,
            0x11D2,
            [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
        ),
        "gEfiGlobalVariableGuid",
    ),
    (
        guid_le(
            0xEC87D643,
            0xEBA4,
            0x4BB5,
            [0xA1, 0xE5, 0x3F, 0x3E, 0x36, 0xB2, 0x0D, 0xA9],
        ),
        "gSetupVariableGuid",
    ),
    (
        guid_le(
            0xD719B2CB,
            0x3D3A,
            0x4596,
            [0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F],
        ),
        "gEfiImageSecurityDatabaseGuid",
    ),
    (
        guid_le(
            0x8868E871,
            0xE4F1,
            0x11D3,
            [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
        ),
        "gEfiAcpi20TableGuid",
    ),
    (
        guid_le(
            0xEB9D2D30,
            0x2D88,
            0x11D3,
            [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiAcpi10TableGuid",
    ),
    (
        guid_le(
            0xEB9D2D31,
            0x2D88,
            0x11D3,
            [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiSmbiosTableGuid",
    ),
    (
        guid_le(
            0xF2FD1544,
            0x9794,
            0x4A2C,
            [0x99, 0x2E, 0xE5, 0xBB, 0xCF, 0x20, 0xE3, 0x94],
        ),
        "gEfiSmbios3TableGuid",
    ),
    (
        guid_le(
            0x05AD34BA,
            0x6F02,
            0x4214,
            [0x95, 0x2E, 0x4D, 0xA0, 0x39, 0x8E, 0x2B, 0xB9],
        ),
        "gEfiDxeServicesTableGuid",
    ),
    (
        guid_le(
            0x7739F24C,
            0x93D7,
            0x11D4,
            [0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiHobListGuid",
    ),
    (
        guid_le(
            0x4C19049F,
            0x4137,
            0x4DD3,
            [0x9C, 0x10, 0x8B, 0x97, 0xA8, 0x3F, 0xFF, 0xA7],
        ),
        "gEfiMemoryTypeInformationGuid",
    ),
    (
        guid_le(
            0xDCFA911D,
            0x26EB,
            0x469F,
            [0xA2, 0x20, 0x38, 0xB7, 0xDC, 0x46, 0x12, 0x20],
        ),
        "gEfiMemoryAttributesTableGuid",
    ),
    (
        guid_le(
            0x798E722E,
            0x15B2,
            0x4E13,
            [0x8A, 0xE9, 0x6B, 0xA3, 0x0F, 0xF7, 0xF1, 0x67],
        ),
        "gIntelSmbiosDataHobGuid",
    ),
    // Event group GUIDs
    (
        guid_le(
            0x02CE967A,
            0xDD7E,
            0x4FFC,
            [0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80],
        ),
        "gEfiEndOfDxeEventGroupGuid",
    ),
    (
        guid_le(
            0x13FA7698,
            0xC831,
            0x49C7,
            [0x87, 0xEA, 0x8F, 0x43, 0xFC, 0xC2, 0x51, 0x96],
        ),
        "gEfiEventVirtualAddressChangeGuid",
    ),
    (
        guid_le(
            0x27ABF055,
            0xB1B8,
            0x4C26,
            [0x80, 0x48, 0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF],
        ),
        "gEfiEventExitBootServicesGuid",
    ),
    (
        guid_le(
            0x8BE0E274,
            0x3970,
            0x4B44,
            [0x80, 0xC5, 0x1A, 0xAC, 0x6F, 0x97, 0xC1, 0x34],
        ),
        "gEfiEventBeforeExitBootServicesGuid",
    ),
    (
        guid_le(
            0x7CE88FB3,
            0x4BD7,
            0x4679,
            [0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B],
        ),
        "gEfiEventReadyToBootGuid",
    ),
    // Core UEFI 2.10 protocols
    (
        guid_le(
            0x4CF5B200,
            0x68B8,
            0x4CA5,
            [0x9E, 0xEC, 0xB2, 0x3E, 0x3F, 0x50, 0x02, 0x9A],
        ),
        "gEfiPciIoProtocolGuid",
    ),
    (
        guid_le(
            0x2F707EBB,
            0x4A1A,
            0x11D4,
            [0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiPciRootBridgeIoProtocolGuid",
    ),
    (
        guid_le(
            0xCF8034BE,
            0x6768,
            0x4D8B,
            [0xB7, 0x39, 0x7C, 0xCE, 0x68, 0x3A, 0x9F, 0xBE],
        ),
        "gEfiPciHostBridgeResourceAllocationProtocolGuid",
    ),
    (
        guid_le(
            0x30CFE3E7,
            0x3DE1,
            0x4586,
            [0xBE, 0x20, 0xDE, 0xAB, 0xA1, 0xB3, 0xB7, 0x93],
        ),
        "gEfiPciEnumerationCompleteProtocolGuid",
    ),
    (
        guid_le(
            0x09576E91,
            0x6D3F,
            0x11D2,
            [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiDevicePathProtocolGuid",
    ),
    (
        guid_le(
            0x09576E92,
            0x6D3F,
            0x11D2,
            [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiFileInfoGuid",
    ),
    (
        guid_le(
            0x5B1B31A1,
            0x9562,
            0x11D2,
            [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiLoadedImageProtocolGuid",
    ),
    (
        guid_le(
            0xBC62157E,
            0x3E33,
            0x4FEC,
            [0x99, 0x20, 0x2D, 0x3B, 0x36, 0xD7, 0x50, 0xDF],
        ),
        "gEfiLoadedImageDevicePathProtocolGuid",
    ),
    (
        guid_le(
            0x9042A9DE,
            0x23DC,
            0x4A38,
            [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
        ),
        "gEfiGraphicsOutputProtocolGuid",
    ),
    (
        guid_le(
            0x964E5B22,
            0x6459,
            0x11D2,
            [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiSimpleFileSystemProtocolGuid",
    ),
    (
        guid_le(
            0x964E5B21,
            0x6459,
            0x11D2,
            [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiBlockIoProtocolGuid",
    ),
    (
        guid_le(
            0xCE345171,
            0xBA0B,
            0x11D2,
            [0x8E, 0x4F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiDiskIoProtocolGuid",
    ),
    (
        guid_le(
            0x387477C1,
            0x69C7,
            0x11D2,
            [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiSimpleTextInProtocolGuid",
    ),
    (
        guid_le(
            0x387477C2,
            0x69C7,
            0x11D2,
            [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
        ),
        "gEfiSimpleTextOutProtocolGuid",
    ),
    (
        guid_le(
            0x31878C87,
            0x0B75,
            0x11D5,
            [0x9A, 0x4F, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiSimplePointerProtocolGuid",
    ),
    (
        guid_le(
            0xBB25CF6F,
            0xF1D4,
            0x11D2,
            [0x9A, 0x0C, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiSerialIoProtocolGuid",
    ),
    (
        guid_le(
            0x2B2F68D6,
            0x0CD2,
            0x44CF,
            [0x8E, 0x8B, 0xBB, 0xA2, 0x0B, 0x1B, 0x5B, 0x75],
        ),
        "gEfiUsbIoProtocolGuid",
    ),
    (
        guid_le(
            0x3E745226,
            0x9818,
            0x45B6,
            [0xA2, 0xAC, 0xD7, 0xCD, 0x0E, 0x8B, 0xA2, 0xBC],
        ),
        "gEfiUsb2HcProtocolGuid",
    ),
    (
        guid_le(
            0x03C4E603,
            0xAC28,
            0x11D3,
            [0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiPxeBaseCodeProtocolGuid",
    ),
    (
        guid_le(
            0x18A031AB,
            0xB443,
            0x4D1A,
            [0xA5, 0xC0, 0x0C, 0x09, 0x26, 0x1E, 0x9F, 0x71],
        ),
        "gEfiDriverBindingProtocolGuid",
    ),
    (
        guid_le(
            0x6A7A5CFF,
            0xE8D9,
            0x4F70,
            [0xBA, 0xDA, 0x75, 0xAB, 0x30, 0x25, 0xCE, 0x14],
        ),
        "gEfiComponentName2ProtocolGuid",
    ),
    (
        guid_le(
            0x03583FF6,
            0xCB36,
            0x4940,
            [0x94, 0x7E, 0xB9, 0xB3, 0x9F, 0x4A, 0xFA, 0xF7],
        ),
        "gEfiSmbiosProtocolGuid",
    ),
    (
        guid_le(
            0xFFE06BDD,
            0x6107,
            0x46A6,
            [0x7B, 0xB2, 0x5A, 0x9C, 0x7E, 0xC5, 0x27, 0x5C],
        ),
        "gEfiAcpiTableProtocolGuid",
    ),
    (
        guid_le(
            0xEB97088E,
            0xCFDF,
            0x49C6,
            [0xBE, 0x4B, 0xD9, 0x06, 0xA5, 0xB2, 0x0E, 0x86],
        ),
        "gEfiAcpiSdtProtocolGuid",
    ),
    (
        guid_le(
            0xEF9FC172,
            0xA1B2,
            0x4693,
            [0xB3, 0x27, 0x6D, 0x32, 0xFC, 0x41, 0x60, 0x42],
        ),
        "gEfiHiiDatabaseProtocolGuid",
    ),
    (
        guid_le(
            0x587E72D7,
            0xCC50,
            0x4F79,
            [0x82, 0x09, 0xCA, 0x29, 0x1F, 0xC1, 0xA1, 0x0F],
        ),
        "gEfiHiiConfigRoutingProtocolGuid",
    ),
    (
        guid_le(
            0x330D4706,
            0xF2A0,
            0x4E4F,
            [0xA3, 0x69, 0xB6, 0x6F, 0xA8, 0xD5, 0x43, 0x85],
        ),
        "gEfiHiiConfigAccessProtocolGuid",
    ),
    (
        guid_le(
            0xB9D4C360,
            0xBCFB,
            0x4F9B,
            [0x92, 0x98, 0x53, 0xC1, 0x36, 0x98, 0x22, 0x58],
        ),
        "gEfiFormBrowser2ProtocolGuid",
    ),
    (
        guid_le(
            0xA4C751FC,
            0x23AE,
            0x4C3E,
            [0x92, 0xE9, 0x49, 0x64, 0xCF, 0x63, 0xF3, 0x49],
        ),
        "gEfiUnicodeCollation2ProtocolGuid",
    ),
    (
        guid_le(
            0xD8117CFE,
            0x94A6,
            0x11D4,
            [0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiDecompressProtocolGuid",
    ),
    (
        guid_le(
            0x86C77A67,
            0x0B97,
            0x4633,
            [0xA1, 0x87, 0x49, 0x10, 0x4D, 0x06, 0x85, 0xC7],
        ),
        "gEfiFirmwareManagementProtocolGuid",
    ),
    (
        guid_le(
            0x9DA34AE0,
            0xEAF9,
            0x4BBF,
            [0x8E, 0xC3, 0xFD, 0x60, 0x22, 0x6C, 0x44, 0xBE],
        ),
        "gEfiResetNotificationProtocolGuid",
    ),
    (
        guid_le(
            0xF541796D,
            0xA62E,
            0x4954,
            [0xA7, 0x75, 0x95, 0x84, 0xF6, 0x1B, 0x9C, 0xDD],
        ),
        "gEfiTcgProtocolGuid",
    ),
    (
        guid_le(
            0x607F766C,
            0x7455,
            0x42BE,
            [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F],
        ),
        "gEfiTcg2ProtocolGuid",
    ),
    (
        guid_le(
            0x3152BCA5,
            0xEADE,
            0x433D,
            [0x86, 0x2E, 0xC0, 0x1C, 0xB2, 0x27, 0x2F, 0x17],
        ),
        "gEfiRngProtocolGuid",
    ),
    (
        guid_le(
            0x55B1D734,
            0xC5E1,
            0x49DB,
            [0x96, 0x47, 0xB1, 0x6F, 0xCB, 0x66, 0x34, 0x89],
        ),
        "gEfiHash2ProtocolGuid",
    ),
    // PI 1.8 / DXE Architectural / SMM / S3 protocols
    (
        guid_le(
            0xE857CAF6,
            0xC046,
            0x45DC,
            [0xBE, 0x3F, 0xEE, 0x07, 0x65, 0xFB, 0xA8, 0x87],
        ),
        "gEfiS3SaveStateProtocolGuid",
    ),
    (
        guid_le(
            0x470E1529,
            0xB79E,
            0x4E32,
            [0xA0, 0xFE, 0x6A, 0x15, 0x6D, 0x29, 0xF9, 0xB2],
        ),
        "gEfiBootScriptSaveProtocolGuid",
    ),
    (
        guid_le(
            0x86212936,
            0x0E76,
            0x41C8,
            [0xA0, 0x3A, 0x2A, 0xF2, 0xFC, 0x1C, 0x39, 0xE2],
        ),
        "gEfiRscHandlerProtocolGuid",
    ),
    (
        guid_le(
            0xD2B2B828,
            0x0826,
            0x48A7,
            [0xB3, 0xDF, 0x98, 0x3C, 0x00, 0x60, 0x24, 0xF0],
        ),
        "gEfiStatusCodeRuntimeProtocolGuid",
    ),
    (
        guid_le(
            0xF4CCBFB7,
            0xF6E0,
            0x47FD,
            [0x9D, 0xD4, 0x10, 0xA8, 0xF1, 0x50, 0xC1, 0x91],
        ),
        "gEfiSmmBase2ProtocolGuid",
    ),
    (
        guid_le(
            0xC2702B74,
            0x800C,
            0x4131,
            [0x87, 0x46, 0x8F, 0xB5, 0xB8, 0x9C, 0xE4, 0xAC],
        ),
        "gEfiSmmAccess2ProtocolGuid",
    ),
    (
        guid_le(
            0xC68ED8E2,
            0x9DC6,
            0x4CBD,
            [0x9D, 0x94, 0xDB, 0x65, 0xAC, 0xC5, 0xC3, 0x32],
        ),
        "gEfiSmmCommunicationProtocolGuid",
    ),
    (
        guid_le(
            0x60FF8964,
            0xE906,
            0x41D0,
            [0xAF, 0xED, 0xF2, 0x41, 0xE9, 0x74, 0xE0, 0x8E],
        ),
        "gEfiDxeSmmReadyToLockProtocolGuid",
    ),
    (
        guid_le(
            0x47B7FA8C,
            0xF4BD,
            0x4AF6,
            [0x82, 0x00, 0x33, 0x30, 0x86, 0xF0, 0xD2, 0xC8],
        ),
        "gEfiSmmReadyToLockProtocolGuid",
    ),
    (
        guid_le(
            0x24E70042,
            0xD5C5,
            0x426D,
            [0x8C, 0x83, 0x6C, 0x65, 0xBE, 0x04, 0x83, 0x30],
        ),
        "gEfiSmmEndOfDxeProtocolGuid",
    ),
    (
        guid_le(
            0x843DC720,
            0xAB1E,
            0x42CB,
            [0x93, 0x57, 0x8A, 0x00, 0x78, 0xF3, 0x56, 0x1B],
        ),
        "gEfiSmmControl2ProtocolGuid",
    ),
    (
        guid_le(
            0x18A3C6DC,
            0x5EEA,
            0x48C8,
            [0xA1, 0xC1, 0xB5, 0x33, 0x89, 0xF9, 0x89, 0x99],
        ),
        "gEfiSmmSwDispatch2ProtocolGuid",
    ),
    (
        guid_le(
            0xEB346B97,
            0x975F,
            0x4A9F,
            [0x8B, 0x22, 0xF8, 0xE9, 0x2B, 0xB3, 0xD5, 0x69],
        ),
        "gEfiSmmCpuProtocolGuid",
    ),
    (
        guid_le(
            0xED32D533,
            0x99E6,
            0x4209,
            [0x9C, 0xC0, 0x2D, 0x72, 0xCD, 0xD9, 0x98, 0xA7],
        ),
        "gEfiSmmVariableProtocolGuid",
    ),
    (
        guid_le(
            0x1E5668E2,
            0x8481,
            0x11D4,
            [0xBC, 0xF1, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
        ),
        "gEfiVariableArchProtocolGuid",
    ),
    (
        guid_le(
            0x6441F818,
            0x6362,
            0x4E44,
            [0xB5, 0x70, 0x7D, 0xBA, 0x31, 0xDD, 0x24, 0x53],
        ),
        "gEfiVariableWriteArchProtocolGuid",
    ),
    (
        guid_le(
            0xAD61F191,
            0xAE5F,
            0x4C0E,
            [0xB9, 0xFA, 0xE8, 0x69, 0xD2, 0x88, 0xC6, 0x4F],
        ),
        "gEfiCpuIo2ProtocolGuid",
    ),
    (
        guid_le(
            0x3FDDA605,
            0xA76E,
            0x4F46,
            [0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08],
        ),
        "gEfiMpServiceProtocolGuid",
    ),
    (
        guid_le(
            0x220E73B6,
            0x6BDB,
            0x4413,
            [0x84, 0x05, 0xB9, 0x74, 0xB1, 0x08, 0x61, 0x9A],
        ),
        "gEfiFirmwareVolume2ProtocolGuid",
    ),
    (
        guid_le(
            0xA46423E3,
            0x4617,
            0x49F1,
            [0xB9, 0xFF, 0xD1, 0xBF, 0xA9, 0x11, 0x58, 0x39],
        ),
        "gEfiSecurityArchProtocolGuid",
    ),
    (
        guid_le(
            0x94AB2F58,
            0x1438,
            0x4EF1,
            [0x91, 0x52, 0x18, 0x94, 0x1A, 0x3A, 0x0E, 0x68],
        ),
        "gEfiSecurity2ArchProtocolGuid",
    ),
    (
        guid_le(
            0xB7DFB4E1,
            0x052F,
            0x449F,
            [0x87, 0xBE, 0x98, 0x18, 0xFC, 0x91, 0xB7, 0x33],
        ),
        "gEfiRuntimeArchProtocolGuid",
    ),
    (
        guid_le(
            0x665E3FF5,
            0x46CC,
            0x11D4,
            [0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiWatchdogTimerArchProtocolGuid",
    ),
    (
        guid_le(
            0x26BACCB3,
            0x6F42,
            0x11D4,
            [0xBC, 0xE7, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
        ),
        "gEfiTimerArchProtocolGuid",
    ),
    (
        guid_le(
            0x26BACCB1,
            0x6F42,
            0x11D4,
            [0xBC, 0xE7, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
        ),
        "gEfiCpuArchProtocolGuid",
    ),
    (
        guid_le(
            0x26BACCB2,
            0x6F42,
            0x11D4,
            [0xBC, 0xE7, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
        ),
        "gEfiMetronomeArchProtocolGuid",
    ),
    (
        guid_le(
            0x27CFAC87,
            0x46CC,
            0x11D4,
            [0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiRealTimeClockArchProtocolGuid",
    ),
    (
        guid_le(
            0x27CFAC88,
            0x46CC,
            0x11D4,
            [0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiResetArchProtocolGuid",
    ),
    (
        guid_le(
            0x1DA97072,
            0xBDDC,
            0x4B30,
            [0x99, 0xF1, 0x72, 0xA0, 0xB5, 0x6F, 0xFF, 0x2A],
        ),
        "gEfiMonotonicCounterArchProtocolGuid",
    ),
    (
        guid_le(
            0x665E3FF6,
            0x46CC,
            0x11D4,
            [0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiBdsArchProtocolGuid",
    ),
    (
        guid_le(
            0x5053697E,
            0x2CBC,
            0x4819,
            [0x90, 0xD9, 0x05, 0x80, 0xDE, 0xEE, 0x57, 0x54],
        ),
        "gEfiCapsuleArchProtocolGuid",
    ),
    (
        guid_le(
            0x70101EAF,
            0x85FB,
            0x440C,
            [0x86, 0xC9, 0x59, 0x29, 0x44, 0xB4, 0x18, 0x80],
        ),
        "gEfiLegacyRegion2ProtocolGuid",
    ),
    (
        guid_le(
            0xDBC9FD21,
            0xFAD8,
            0x45B0,
            [0x9E, 0x78, 0x27, 0x15, 0x88, 0x67, 0xCC, 0x93],
        ),
        "gBdsAllDriversConnectedProtocolGuid",
    ),
    (
        guid_le(
            0xD088A413,
            0xA70C,
            0x4217,
            [0xBA, 0x55, 0x9A, 0x3C, 0xB6, 0x5C, 0x41, 0xB3],
        ),
        "gEfiExitPmAuthProtocolGuid",
    ),
    (
        guid_le(
            0xD3B36F2B,
            0xD551,
            0x11D4,
            [0x9A, 0x46, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiConsoleInDeviceGuid",
    ),
    (
        guid_le(
            0xD3B36F2C,
            0xD551,
            0x11D4,
            [0x9A, 0x46, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiConsoleOutDeviceGuid",
    ),
    (
        guid_le(
            0xD3B36F2D,
            0xD551,
            0x11D4,
            [0x9A, 0x46, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
        ),
        "gEfiStandardErrorDeviceGuid",
    ),
    (
        guid_le(
            0x977C97C1,
            0x47E1,
            0x4B6B,
            [0x96, 0x69, 0x43, 0x66, 0x99, 0xCB, 0xE4, 0x5B],
        ),
        "gSiPkgTokenSpaceGuid",
    ),
    (
        guid_le(
            0x651B7EBD,
            0xCE13,
            0x41D0,
            [0x82, 0xE5, 0xA0, 0x63, 0xAB, 0xBE, 0x9B, 0xB6],
        ),
        "gGopComponentName2ProtocolGuid",
    ),
];

fn sorted_guid_table() -> &'static [([u8; 16], &'static str)] {
    static SORTED: OnceLock<Vec<([u8; 16], &'static str)>> = OnceLock::new();
    SORTED
        .get_or_init(|| {
            let mut v = PUBLIC_UEFI_GUIDS.to_vec();
            v.sort_by_key(|(b, _)| *b);
            v
        })
        .as_slice()
}

/// Look up a 16-byte little-endian `EFI_GUID` in the public EDK2/UEFI/PI database.
pub fn lookup_guid(bytes: &[u8; 16]) -> Option<&'static str> {
    let table = sorted_guid_table();
    table
        .binary_search_by_key(bytes, |(b, _)| *b)
        .ok()
        .map(|idx| table[idx].1)
}

/// Format a 16-byte little-endian `EFI_GUID` in canonical RFC/UEFI hyphenated hex.
pub fn format_guid_rfc(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Deterministic C-identifier fallback name for an unknown vendor/OEM GUID.
pub fn format_unknown_guid_ident(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!("guid_{d1:08x}_{d2:04x}_{d3:04x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_210_vtable_offsets_match_spec() {
        // 64-bit Boot Services
        assert_eq!(EFI_BOOT_SERVICES_METHODS.len(), 44);
        let check_bs = |name: &str, off64: u64, off32: u64, args: usize| {
            let m = lookup_protocol_service(UefiTableKind::BootServices, off64, 8)
                .unwrap_or_else(|| panic!("missing BS 64-bit offset 0x{off64:X} for {name}"));
            assert_eq!(m.name, name);
            assert_eq!(m.offset_32, off32);
            assert_eq!(m.param_count, args);
            let m32 = lookup_protocol_service(UefiTableKind::BootServices, off32, 4)
                .unwrap_or_else(|| panic!("missing BS 32-bit offset 0x{off32:X} for {name}"));
            assert_eq!(m32.name, name);
        };
        check_bs("RaiseTPL", 0x18, 0x18, 1);
        check_bs("RestoreTPL", 0x20, 0x1C, 1);
        check_bs("AllocatePages", 0x28, 0x20, 4);
        check_bs("AllocatePool", 0x40, 0x2C, 3);
        check_bs("FreePool", 0x48, 0x30, 1);
        check_bs("CreateEvent", 0x50, 0x34, 5);
        check_bs("InstallProtocolInterface", 0x80, 0x4C, 4);
        check_bs("HandleProtocol", 0x98, 0x58, 3);
        check_bs("RegisterProtocolNotify", 0xA8, 0x60, 3);
        check_bs("LocateHandle", 0xB0, 0x64, 5);
        check_bs("OpenProtocol", 0x118, 0x98, 6);
        check_bs("LocateHandleBuffer", 0x138, 0xA8, 5);
        check_bs("LocateProtocol", 0x140, 0xAC, 3);
        check_bs("CalculateCrc32", 0x158, 0xB8, 3);
        check_bs("CopyMem", 0x160, 0xBC, 3);
        check_bs("SetMem", 0x168, 0xC0, 3);
        check_bs("CreateEventEx", 0x170, 0xC4, 6);

        // 64-bit & 32-bit Runtime Services
        assert_eq!(EFI_RUNTIME_SERVICES_METHODS.len(), 14);
        let check_rt = |name: &str, off64: u64, off32: u64, args: usize| {
            let m = lookup_protocol_service(UefiTableKind::RuntimeServices, off64, 8)
                .unwrap_or_else(|| panic!("missing RT 64-bit offset 0x{off64:X} for {name}"));
            assert_eq!(m.name, name);
            assert_eq!(m.offset_32, off32);
            assert_eq!(m.param_count, args);
        };
        check_rt("GetTime", 0x18, 0x18, 2);
        check_rt("GetVariable", 0x48, 0x30, 5);
        check_rt("GetNextVariableName", 0x50, 0x34, 3);
        check_rt("SetVariable", 0x58, 0x38, 5);
        check_rt("ResetSystem", 0x68, 0x40, 4);
        check_rt("QueryVariableInfo", 0x80, 0x4C, 4);

        // System Table fields
        assert_eq!(
            lookup_system_table_field(0x58, 8),
            Some(("RuntimeServices", UefiGlobalKind::RuntimeServices))
        );
        assert_eq!(
            lookup_system_table_field(0x60, 8),
            Some(("BootServices", UefiGlobalKind::BootServices))
        );
        assert_eq!(
            lookup_system_table_field(0x38, 4),
            Some(("RuntimeServices", UefiGlobalKind::RuntimeServices))
        );
        assert_eq!(
            lookup_system_table_field(0x3C, 4),
            Some(("BootServices", UefiGlobalKind::BootServices))
        );
    }

    #[test]
    fn guid_db_lookup_and_unknown_fallback() {
        let table = sorted_guid_table();
        // Ensure zero duplicate keys in the GUID database.
        for pair in table.windows(2) {
            assert_ne!(
                pair[0].0, pair[1].0,
                "duplicate GUID bytes for {} and {}",
                pair[0].1, pair[1].1
            );
        }

        let pci_io = guid_le(
            0x4CF5B200,
            0x68B8,
            0x4CA5,
            [0x9E, 0xEC, 0xB2, 0x3E, 0x3F, 0x50, 0x02, 0x9A],
        );
        assert_eq!(lookup_guid(&pci_io), Some("gEfiPciIoProtocolGuid"));
        assert_eq!(
            format_guid_rfc(&pci_io),
            "4cf5b200-68b8-4ca5-9eec-b23e3f50029a"
        );

        let global_var = guid_le(
            0x8BE4DF61,
            0x93CA,
            0x11D2,
            [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
        );
        assert_eq!(lookup_guid(&global_var), Some("gEfiGlobalVariableGuid"));

        let setup_var = guid_le(
            0xEC87D643,
            0xEBA4,
            0x4BB5,
            [0xA1, 0xE5, 0x3F, 0x3E, 0x36, 0xB2, 0x0D, 0xA9],
        );
        assert_eq!(lookup_guid(&setup_var), Some("gSetupVariableGuid"));

        let end_of_dxe = guid_le(
            0x02CE967A,
            0xDD7E,
            0x4FFC,
            [0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80],
        );
        assert_eq!(lookup_guid(&end_of_dxe), Some("gEfiEndOfDxeEventGroupGuid"));

        let dxe_services = guid_le(
            0x05AD34BA,
            0x6F02,
            0x4214,
            [0x95, 0x2E, 0x4D, 0xA0, 0x39, 0x8E, 0x2B, 0xB9],
        );
        assert_eq!(lookup_guid(&dxe_services), Some("gEfiDxeServicesTableGuid"));

        let oem = guid_le(
            0xDEADBEEF,
            0x1234,
            0x5678,
            [0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44],
        );
        assert_eq!(lookup_guid(&oem), None);
        assert_eq!(format_unknown_guid_ident(&oem), "guid_deadbeef_1234_5678");
        assert_eq!(
            format_guid_rfc(&oem),
            "deadbeef-1234-5678-9abc-def011223344"
        );
    }

    #[test]
    fn populate_uefi_types_registers_32_and_64_bit_layouts() {
        let mut lib64 = TypeLibrary::default();
        populate_uefi_types(&mut lib64, 64);
        assert_eq!(
            lib64.get("EFI_STATUS"),
            Some(&TypeKind::Int {
                bits: 64,
                signed: true
            })
        );
        assert!(lib64.get("EFI_SYSTEM_TABLE").is_some());
        assert!(lib64.get("EFI_BOOT_SERVICES").is_some());
        assert!(lib64.get("EFI_RUNTIME_SERVICES").is_some());

        let mut lib32 = TypeLibrary::default();
        populate_uefi_types(&mut lib32, 32);
        assert_eq!(
            lib32.get("EFI_STATUS"),
            Some(&TypeKind::Int {
                bits: 32,
                signed: true
            })
        );
    }
}
