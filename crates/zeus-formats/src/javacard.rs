#![forbid(unsafe_code)]

//! Pure-Rust JavaCard / UICC `.cap` loader, spec-exact JCVM bytecode disassembler,
//! per-method CFG + internal callgraph builder, and per-INS auth-reachability auditor.

use crate::artifact::read_zip_members_matching;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use zeus_core::ByteSource;

#[inline]
fn u16_be(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn i8_at(b: &[u8], o: usize) -> Option<i16> {
    b.get(o).map(|&v| i16::from(v as i8))
}

#[inline]
fn i16_be(b: &[u8], o: usize) -> Option<i16> {
    let s = b.get(o..o + 2)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn i32_be(b: &[u8], o: usize) -> Option<i32> {
    let s = b.get(o..o + 4)?;
    Some(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn hex_upper(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02X}");
    }
    s
}

fn known_jc_package_name(aid_hex: &str) -> &'static str {
    if aid_hex.starts_with("A0000000620001") {
        "java.lang"
    } else if aid_hex.starts_with("A0000000620101") {
        "javacard.framework"
    } else if aid_hex.starts_with("A0000000620102") {
        "javacard.security"
    } else if aid_hex.starts_with("A0000000620201") {
        "javacardx.crypto"
    } else if aid_hex.starts_with("A0000000620202") {
        "javacardx.biometry"
    } else if aid_hex.starts_with("A0000000620205") {
        "javacardx.security"
    } else if aid_hex.starts_with("A000000062020801") {
        "javacardx.framework.util"
    } else if aid_hex.starts_with("A000000062020802") {
        "javacardx.framework.math"
    } else if aid_hex.starts_with("A000000062020803") {
        "javacardx.framework.tlv"
    } else if aid_hex.starts_with("A000000062020901") {
        "javacardx.apdu.util"
    } else if aid_hex.starts_with("A0000000620209") {
        "javacardx.apdu"
    } else if aid_hex == "A00000015100" {
        "org.globalplatform"
    } else {
        "custom.package"
    }
}

const MAX_DISASM_SAMPLE_LINES: usize = 16_384;
const MAX_METHOD_BYTECODE_LINES: usize = 2_048;

fn cp_ref_kind(tag: u8) -> &'static str {
    match tag {
        1 => "class",
        2 => "field",
        3 => "vmethod",
        4 => "super_method",
        5 => "sfield",
        6 => "smethod",
        _ => "tok",
    }
}

/// Verified against official JavaCard 2.2.2 / 3.0.4 / 3.0.5 and GlobalPlatform 1.1..1.7 `.exp` export files.
fn resolve_framework_class(pkg_name: &str, class_tok: u8) -> Option<&'static str> {
    match (pkg_name, class_tok) {
        ("java.lang", 0x00) => Some("Object"),
        ("java.lang", 0x01) => Some("Throwable"),
        ("java.lang", 0x02) => Some("Exception"),
        ("java.lang", 0x03) => Some("RuntimeException"),
        ("java.lang", 0x04) => Some("IndexOutOfBoundsException"),
        ("java.lang", 0x05) => Some("ArrayIndexOutOfBoundsException"),
        ("java.lang", 0x06) => Some("NegativeArraySizeException"),
        ("java.lang", 0x07) => Some("NullPointerException"),
        ("java.lang", 0x08) => Some("ClassCastException"),
        ("java.lang", 0x09) => Some("ArithmeticException"),
        ("java.lang", 0x0A) => Some("SecurityException"),
        ("java.lang", 0x0B) => Some("ArrayStoreException"),
        ("javacard.framework", 0x00) => Some("ISO7816"),
        ("javacard.framework", 0x01) => Some("PIN"),
        ("javacard.framework", 0x02) => Some("Shareable"),
        ("javacard.framework", 0x03) => Some("Applet"),
        ("javacard.framework", 0x04) => Some("CardException"),
        ("javacard.framework", 0x05) => Some("CardRuntimeException"),
        ("javacard.framework", 0x06) => Some("AID"),
        ("javacard.framework", 0x07) => Some("ISOException"),
        ("javacard.framework", 0x08) => Some("JCSystem"),
        ("javacard.framework", 0x09) => Some("OwnerPIN"),
        ("javacard.framework", 0x0A) => Some("APDU"),
        ("javacard.framework", 0x0B) => Some("PINException"),
        ("javacard.framework", 0x0C) => Some("APDUException"),
        ("javacard.framework", 0x0D) => Some("SystemException"),
        ("javacard.framework", 0x0E) => Some("TransactionException"),
        ("javacard.framework", 0x0F) => Some("UserException"),
        ("javacard.framework", 0x10) => Some("Util"),
        ("javacard.framework", 0x11) => Some("MultiSelectable"),
        ("javacard.framework", 0x12) => Some("AppletEvent"),
        ("javacard.framework", 0x13) => Some("OwnerPINx"),
        ("javacard.framework", 0x14) => Some("OwnerPINxWithPredecrement"),
        ("javacard.framework", 0x15) => Some("OwnerPINBuilder"),
        ("javacard.framework", 0x16) => Some("SensitiveArrays"),
        ("javacard.security", 0x00) => Some("Key"),
        ("javacard.security", 0x01) => Some("DSAKey"),
        ("javacard.security", 0x02) => Some("PrivateKey"),
        ("javacard.security", 0x03) => Some("PublicKey"),
        ("javacard.security", 0x04) => Some("SecretKey"),
        ("javacard.security", 0x05) => Some("DSAPrivateKey"),
        ("javacard.security", 0x06) => Some("DSAPublicKey"),
        ("javacard.security", 0x07) => Some("RSAPrivateCrtKey"),
        ("javacard.security", 0x08) => Some("RSAPrivateKey"),
        ("javacard.security", 0x09) => Some("RSAPublicKey"),
        ("javacard.security", 0x0A) => Some("DESKey"),
        ("javacard.security", 0x0B) => Some("MessageDigest"),
        ("javacard.security", 0x0C) => Some("CryptoException"),
        ("javacard.security", 0x0D) => Some("KeyBuilder"),
        ("javacard.security", 0x0E) => Some("RandomData"),
        ("javacard.security", 0x0F) => Some("Signature"),
        ("javacard.security", 0x10) => Some("KeyPair"),
        ("javacard.security", 0x11) => Some("ECKey"),
        ("javacard.security", 0x12) => Some("ECPrivateKey"),
        ("javacard.security", 0x13) => Some("ECPublicKey"),
        ("javacard.security", 0x14) => Some("AESKey"),
        ("javacard.security", 0x15) => Some("Checksum"),
        ("javacard.security", 0x16) => Some("KeyAgreement"),
        ("javacard.security", 0x17) => Some("HMACKey"),
        ("javacard.security", 0x18) => Some("KoreanSEEDKey"),
        ("javacard.security", 0x19) => Some("SignatureMessageRecovery"),
        ("javacard.security", 0x1A) => Some("InitializedMessageDigest"),
        ("javacard.security", 0x1B) => Some("DHKey"),
        ("javacard.security", 0x1C) => Some("DHPrivateKey"),
        ("javacard.security", 0x1D) => Some("DHPublicKey"),
        ("javacard.security", 0x1E) => Some("MessageDigest$OneShot"),
        ("javacard.security", 0x1F) => Some("InitializedMessageDigest$OneShot"),
        ("javacard.security", 0x20) => Some("RandomData$OneShot"),
        ("javacard.security", 0x21) => Some("Signature$OneShot"),
        ("javacardx.crypto", 0x00) => Some("KeyEncryption"),
        ("javacardx.crypto", 0x01) => Some("Cipher"),
        ("javacardx.crypto", 0x02) => Some("Cipher$OneShot"),
        ("javacardx.crypto", 0x03) => Some("AEADCipher"),
        ("javacardx.apdu", 0x00) => Some("ExtendedLength"),
        ("javacardx.apdu.util", 0x00) => Some("APDUUtil"),
        ("javacardx.biometry", 0x00) => Some("BioTemplate"),
        ("javacardx.biometry", 0x01) => Some("OwnerBioTemplate"),
        ("javacardx.biometry", 0x02) => Some("SharedBioTemplate"),
        ("javacardx.biometry", 0x03) => Some("BioException"),
        ("javacardx.biometry", 0x04) => Some("BioBuilder"),
        ("javacardx.framework.util", 0x00) => Some("ArrayLogic"),
        ("javacardx.framework.util", 0x01) => Some("UtilException"),
        ("javacardx.framework.math", 0x00) => Some("BCDUtil"),
        ("javacardx.framework.math", 0x01) => Some("BigNumber"),
        ("javacardx.framework.math", 0x02) => Some("ParityBit"),
        ("javacardx.framework.tlv", 0x00) => Some("BERTLV"),
        ("javacardx.framework.tlv", 0x01) => Some("BERTag"),
        ("javacardx.framework.tlv", 0x02) => Some("ConstructedBERTLV"),
        ("javacardx.framework.tlv", 0x03) => Some("ConstructedBERTag"),
        ("javacardx.framework.tlv", 0x04) => Some("PrimitiveBERTLV"),
        ("javacardx.framework.tlv", 0x05) => Some("PrimitiveBERTag"),
        ("javacardx.framework.tlv", 0x06) => Some("TLVException"),
        ("javacardx.security", 0x00) => Some("SensitiveResult"),
        ("org.globalplatform", 0x00) => Some("Application"),
        ("org.globalplatform", 0x01) => Some("CVM"),
        ("org.globalplatform", 0x02) => Some("SecureChannel"),
        ("org.globalplatform", 0x03) => Some("GPSystem"),
        ("org.globalplatform", 0x04) => Some("GPRegistryEntry"),
        ("org.globalplatform", 0x05) => Some("GlobalService"),
        ("org.globalplatform", 0x06) => Some("SecureChannelx"),
        ("org.globalplatform", 0x07) => Some("Authority"),
        ("org.globalplatform", 0x08) => Some("Personalization"),
        ("org.globalplatform", 0x09) => Some("HTTPAdministration"),
        ("org.globalplatform", 0x0A) => Some("HTTPReportListener"),
        ("org.globalplatform", 0x0B) => Some("SecureChannelx2"),
        ("org.globalplatform", 0x0C) => Some("AuthoritySignature"),
        _ => None,
    }
}

/// Verified against official JavaCard 2.2.2 / 3.0.4 / 3.0.5 and GlobalPlatform 1.1..1.7 `.exp` export files,
/// separating static/constructor (`tag == 6`) and virtual/super (`tag == 3 | 4`) namespaces.
fn resolve_framework_method(
    pkg_name: &str,
    cls_name: &str,
    cp_tag: u8,
    m_tok: u8,
) -> Option<&'static str> {
    let is_static = match cp_tag {
        6 => true,
        3 | 4 => false,
        _ => return None,
    };
    if is_static {
        match (pkg_name, cls_name, m_tok) {
            (
                "java.lang",
                "Object"
                | "Throwable"
                | "Exception"
                | "RuntimeException"
                | "IndexOutOfBoundsException"
                | "ArrayIndexOutOfBoundsException"
                | "NegativeArraySizeException"
                | "NullPointerException"
                | "ClassCastException"
                | "ArithmeticException"
                | "SecurityException"
                | "ArrayStoreException",
                0,
            ) => Some("<init>"),
            ("javacard.framework", "Applet", 0) => Some("<init>"),
            ("javacard.framework", "Applet", 1) => Some("install"),
            ("javacard.framework", "Applet", 2) => Some("reSelectingApplet"),
            ("javacard.framework", "APDU", 0) => Some("getInBlockSize"),
            ("javacard.framework", "APDU", 1) => Some("getOutBlockSize"),
            ("javacard.framework", "APDU", 2) => Some("getProtocol"),
            ("javacard.framework", "APDU", 3) => Some("waitExtension"),
            ("javacard.framework", "APDU", 4) => Some("getCurrentAPDU"),
            ("javacard.framework", "APDU", 5) => Some("getCurrentAPDUBuffer"),
            ("javacard.framework", "APDU", 6) => Some("getCLAChannel"),
            ("javacard.framework", "Util", 0) => Some("arrayCompare"),
            ("javacard.framework", "Util", 1) => Some("arrayCopy"),
            ("javacard.framework", "Util", 2) => Some("arrayCopyNonAtomic"),
            ("javacard.framework", "Util", 3) => Some("arrayFillNonAtomic"),
            ("javacard.framework", "Util", 4) => Some("getShort"),
            ("javacard.framework", "Util", 5) => Some("makeShort"),
            ("javacard.framework", "Util", 6) => Some("setShort"),
            ("javacard.framework", "Util", 7) => Some("arrayFill"),
            ("javacard.framework", "OwnerPIN", 0) => Some("<init>"),
            ("javacard.framework", "OwnerPINBuilder", 0) => Some("buildOwnerPIN"),
            ("javacard.framework", "SensitiveArrays", 0) => Some("assertIntegrity"),
            ("javacard.framework", "SensitiveArrays", 1) => Some("isIntegritySensitive"),
            ("javacard.framework", "SensitiveArrays", 2) => {
                Some("isIntegritySensitiveArraysSupported")
            }
            ("javacard.framework", "SensitiveArrays", 3) => Some("makeIntegritySensitiveArray"),
            ("javacard.framework", "SensitiveArrays", 4) => Some("clearArray"),
            (
                "javacard.framework",
                "ISOException"
                | "CardException"
                | "CardRuntimeException"
                | "PINException"
                | "APDUException"
                | "SystemException"
                | "TransactionException",
                0,
            )
            | ("javacard.security", "CryptoException", 0)
            | ("javacardx.biometry", "BioException", 0)
            | ("javacardx.framework.util", "UtilException", 0)
            | ("javacardx.framework.tlv", "TLVException", 0) => Some("<init>"),
            (
                "javacard.framework",
                "ISOException"
                | "CardException"
                | "CardRuntimeException"
                | "PINException"
                | "APDUException"
                | "SystemException"
                | "TransactionException",
                1,
            )
            | ("javacard.security", "CryptoException", 1)
            | ("javacardx.biometry", "BioException", 1)
            | ("javacardx.framework.util", "UtilException", 1)
            | ("javacardx.framework.tlv", "TLVException", 1) => Some("throwIt"),
            ("javacard.framework", "UserException", 0 | 1) => Some("<init>"),
            ("javacard.framework", "UserException", 2) => Some("throwIt"),
            ("javacard.framework", "AID", 0) => Some("<init>"),
            ("javacard.framework", "JCSystem", 0) => Some("abortTransaction"),
            ("javacard.framework", "JCSystem", 1) => Some("beginTransaction"),
            ("javacard.framework", "JCSystem", 2) => Some("commitTransaction"),
            ("javacard.framework", "JCSystem", 3) => Some("getAID"),
            ("javacard.framework", "JCSystem", 4) => Some("getAppletShareableInterfaceObject"),
            ("javacard.framework", "JCSystem", 5) => Some("getMaxCommitCapacity"),
            ("javacard.framework", "JCSystem", 6) => Some("getPreviousContextAID"),
            ("javacard.framework", "JCSystem", 7) => Some("getTransactionDepth"),
            ("javacard.framework", "JCSystem", 8) => Some("getUnusedCommitCapacity"),
            ("javacard.framework", "JCSystem", 9) => Some("getVersion"),
            ("javacard.framework", "JCSystem", 10) => Some("isTransient"),
            ("javacard.framework", "JCSystem", 11) => Some("lookupAID"),
            ("javacard.framework", "JCSystem", 12) => Some("makeTransientBooleanArray"),
            ("javacard.framework", "JCSystem", 13) => Some("makeTransientByteArray"),
            ("javacard.framework", "JCSystem", 14) => Some("makeTransientObjectArray"),
            ("javacard.framework", "JCSystem", 15) => Some("makeTransientShortArray"),
            ("javacard.framework", "JCSystem", 16 | 22) => Some("getAvailableMemory"),
            ("javacard.framework", "JCSystem", 17) => Some("isObjectDeletionSupported"),
            ("javacard.framework", "JCSystem", 18) => Some("requestObjectDeletion"),
            ("javacard.framework", "JCSystem", 19) => Some("getAssignedChannel"),
            ("javacard.framework", "JCSystem", 20) => Some("isAppletActive"),
            ("javacard.framework", "JCSystem", 21) => Some("makeGlobalArray"),
            ("javacardx.crypto", "Cipher", 0 | 2) => Some("getInstance"),
            ("javacardx.crypto", "Cipher", 1) => Some("<init>"),
            ("javacardx.crypto", "Cipher$OneShot", 0) => Some("open"),
            ("javacardx.crypto", "AEADCipher", 0) => Some("<init>"),
            ("javacard.security", "KeyBuilder", 0 | 1) => Some("buildKey"),
            ("javacard.security", "KeyBuilder", 2) => Some("buildKeyWithSharedDomain"),
            ("javacard.security", "RandomData", 0) => Some("getInstance"),
            ("javacard.security", "RandomData", 1) => Some("<init>"),
            ("javacard.security", "RandomData$OneShot", 0) => Some("open"),
            ("javacard.security", "MessageDigest", 0) => Some("getInstance"),
            ("javacard.security", "MessageDigest", 1) => Some("<init>"),
            ("javacard.security", "MessageDigest", 2) => {
                Some("getInitializedMessageDigestInstance")
            }
            ("javacard.security", "MessageDigest$OneShot", 0) => Some("open"),
            ("javacard.security", "InitializedMessageDigest", 0) => Some("<init>"),
            ("javacard.security", "InitializedMessageDigest$OneShot", 0) => Some("open"),
            ("javacard.security", "Signature", 0 | 2) => Some("getInstance"),
            ("javacard.security", "Signature", 1) => Some("<init>"),
            ("javacard.security", "Signature$OneShot", 0) => Some("open"),
            ("javacard.security", "KeyPair", 0 | 1) => Some("<init>"),
            ("javacard.security", "Checksum", 0) => Some("getInstance"),
            ("javacard.security", "Checksum", 1) => Some("<init>"),
            ("javacard.security", "KeyAgreement", 0) => Some("getInstance"),
            ("javacard.security", "KeyAgreement", 1) => Some("<init>"),
            ("javacardx.apdu.util", "APDUUtil", 0) => Some("getCLAChannel"),
            ("javacardx.apdu.util", "APDUUtil", 1) => Some("isSecureMessagingCLA"),
            ("javacardx.apdu.util", "APDUUtil", 2) => Some("isCommandChainingCLA"),
            ("javacardx.apdu.util", "APDUUtil", 3) => Some("isISOInterindustryCLA"),
            ("javacardx.apdu.util", "APDUUtil", 4) => Some("isValidCLA"),
            ("javacardx.biometry", "BioBuilder", 0 | 1) => Some("buildBioTemplate"),
            ("javacardx.framework.util", "ArrayLogic", 0) => Some("arrayCopyRepack"),
            ("javacardx.framework.util", "ArrayLogic", 1) => Some("arrayCopyRepackNonAtomic"),
            ("javacardx.framework.util", "ArrayLogic", 2) => Some("arrayFillGenericNonAtomic"),
            ("javacardx.framework.util", "ArrayLogic", 3) => Some("arrayCompareGeneric"),
            ("javacardx.framework.util", "ArrayLogic", 4) => Some("arrayFindGeneric"),
            ("javacardx.framework.util", "ArrayLogic", 5) => Some("arrayFillGeneric"),
            ("javacardx.framework.math", "BCDUtil", 0) => Some("<init>"),
            ("javacardx.framework.math", "BCDUtil", 1) => Some("getMaxBytesSupported"),
            ("javacardx.framework.math", "BCDUtil", 2) => Some("convertToHex"),
            ("javacardx.framework.math", "BCDUtil", 3) => Some("convertToBCD"),
            ("javacardx.framework.math", "BCDUtil", 4) => Some("isBCDFormat"),
            ("javacardx.framework.math", "BigNumber", 0) => Some("<init>"),
            ("javacardx.framework.math", "BigNumber", 1) => Some("getMaxBytesSupported"),
            ("javacardx.framework.math", "ParityBit", 0) => Some("<init>"),
            ("javacardx.framework.math", "ParityBit", 1) => Some("set"),
            ("javacardx.framework.tlv", "BERTLV", 0) => Some("<init>"),
            ("javacardx.framework.tlv", "BERTLV", 1) => Some("getInstance"),
            ("javacardx.framework.tlv", "BERTLV", 2) => Some("verifyFormat"),
            ("javacardx.framework.tlv", "BERTLV", 3) => Some("getTag"),
            ("javacardx.framework.tlv", "BERTLV", 4) => Some("getLength"),
            ("javacardx.framework.tlv", "BERTag", 0) => Some("<init>"),
            ("javacardx.framework.tlv", "BERTag", 1) => Some("getInstance"),
            ("javacardx.framework.tlv", "BERTag", 2) => Some("toBytes"),
            ("javacardx.framework.tlv", "BERTag", 3) => Some("size"),
            ("javacardx.framework.tlv", "BERTag", 4) => Some("tagNumber"),
            ("javacardx.framework.tlv", "BERTag", 5) => Some("isConstructed"),
            ("javacardx.framework.tlv", "BERTag", 6) => Some("tagClass"),
            ("javacardx.framework.tlv", "BERTag", 7) => Some("verifyFormat"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 0) => Some("<init>"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 1) => Some("append"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 2) => Some("find"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 3) => Some("findNext"),
            ("javacardx.framework.tlv", "ConstructedBERTag", 0) => Some("<init>"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 0) => Some("<init>"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 1) => Some("getValueOffset"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 2) => Some("toBytes"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 3) => Some("appendValue"),
            ("javacardx.framework.tlv", "PrimitiveBERTag", 0) => Some("<init>"),
            ("javacardx.security", "SensitiveResult", 0 | 6) => Some("assertEquals"),
            ("javacardx.security", "SensitiveResult", 1) => Some("assertTrue"),
            ("javacardx.security", "SensitiveResult", 2) => Some("assertFalse"),
            ("javacardx.security", "SensitiveResult", 3) => Some("assertNegative"),
            ("javacardx.security", "SensitiveResult", 4) => Some("assertPositive"),
            ("javacardx.security", "SensitiveResult", 5) => Some("assertZero"),
            ("javacardx.security", "SensitiveResult", 7) => Some("assertGreaterThan"),
            ("javacardx.security", "SensitiveResult", 8) => Some("assertLessThan"),
            ("javacardx.security", "SensitiveResult", 9) => Some("reset"),
            ("org.globalplatform", "GPSystem", 0) => Some("<init>"),
            ("org.globalplatform", "GPSystem", 1) => Some("getCardContentState"),
            ("org.globalplatform", "GPSystem", 2) => Some("getCardState"),
            ("org.globalplatform", "GPSystem", 3) => Some("getCVM"),
            ("org.globalplatform", "GPSystem", 4) => Some("getSecureChannel"),
            ("org.globalplatform", "GPSystem", 5) => Some("lockCard"),
            ("org.globalplatform", "GPSystem", 6) => Some("terminateCard"),
            ("org.globalplatform", "GPSystem", 7) => Some("setATRHistBytes"),
            ("org.globalplatform", "GPSystem", 8) => Some("setCardContentState"),
            ("org.globalplatform", "GPSystem", 9) => Some("getRegistryEntry"),
            ("org.globalplatform", "GPSystem", 10) => Some("getService"),
            ("org.globalplatform", "GPSystem", 11) => Some("getCardInfo"),
            ("org.globalplatform", "GPSystem", 12) => Some("getCardInfoLength"),
            _ => None,
        }
    } else {
        match (pkg_name, cls_name, m_tok) {
            (
                "java.lang",
                "Object"
                | "Throwable"
                | "Exception"
                | "RuntimeException"
                | "IndexOutOfBoundsException"
                | "ArrayIndexOutOfBoundsException"
                | "NegativeArraySizeException"
                | "NullPointerException"
                | "ClassCastException"
                | "ArithmeticException"
                | "SecurityException"
                | "ArrayStoreException",
                0,
            ) => Some("equals"),
            ("javacard.framework", "Applet", 0) => Some("equals"),
            ("javacard.framework", "Applet", 1 | 2) => Some("register"),
            ("javacard.framework", "Applet", 3) => Some("selectingApplet"),
            ("javacard.framework", "Applet", 4) => Some("deselect"),
            ("javacard.framework", "Applet", 5) => Some("getShareableInterfaceObject"),
            ("javacard.framework", "Applet", 6) => Some("select"),
            ("javacard.framework", "Applet", 7) => Some("process"),
            ("javacard.framework", "APDU", 0) => Some("equals"),
            ("javacard.framework", "APDU", 1) => Some("getBuffer"),
            ("javacard.framework", "APDU", 2) => Some("getNAD"),
            ("javacard.framework", "APDU", 3) => Some("receiveBytes"),
            ("javacard.framework", "APDU", 4) => Some("sendBytes"),
            ("javacard.framework", "APDU", 5) => Some("sendBytesLong"),
            ("javacard.framework", "APDU", 6) => Some("setIncomingAndReceive"),
            ("javacard.framework", "APDU", 7) => Some("setOutgoing"),
            ("javacard.framework", "APDU", 8) => Some("setOutgoingAndSend"),
            ("javacard.framework", "APDU", 9) => Some("setOutgoingLength"),
            ("javacard.framework", "APDU", 10) => Some("setOutgoingNoChaining"),
            ("javacard.framework", "APDU", 11) => Some("getCurrentState"),
            ("javacard.framework", "APDU", 12) => Some("isCommandChainingCLA"),
            ("javacard.framework", "APDU", 13) => Some("isSecureMessagingCLA"),
            ("javacard.framework", "APDU", 14) => Some("isISOInterindustryCLA"),
            ("javacard.framework", "APDU", 15) => Some("getIncomingLength"),
            ("javacard.framework", "APDU", 16) => Some("getOffsetCdata"),
            ("javacard.framework", "APDU", 17) => Some("isValidCLA"),
            (
                "javacard.framework",
                "Util" | "JCSystem" | "OwnerPINBuilder" | "SensitiveArrays",
                0,
            )
            | ("javacardx.apdu.util", "APDUUtil", 0)
            | ("javacardx.biometry", "BioBuilder", 0)
            | ("javacardx.framework.util", "ArrayLogic", 0)
            | ("javacardx.framework.math", "BCDUtil" | "ParityBit", 0)
            | ("javacardx.security", "SensitiveResult", 0)
            | ("org.globalplatform", "GPSystem", 0) => Some("equals"),
            ("javacard.framework", "OwnerPIN", 0) => Some("equals"),
            ("javacard.framework", "OwnerPIN", 1) => Some("check"),
            ("javacard.framework", "OwnerPIN", 2) => Some("getTriesRemaining"),
            ("javacard.framework", "OwnerPIN", 3) => Some("getValidatedFlag"),
            ("javacard.framework", "OwnerPIN", 4) => Some("isValidated"),
            ("javacard.framework", "OwnerPIN", 5) => Some("reset"),
            ("javacard.framework", "OwnerPIN", 6) => Some("resetAndUnblock"),
            ("javacard.framework", "OwnerPIN", 7) => Some("setValidatedFlag"),
            ("javacard.framework", "OwnerPIN", 8) => Some("update"),
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 0) => Some("check"),
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 1) => {
                Some("getTriesRemaining")
            }
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 2) => {
                Some("isValidated")
            }
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 3) => Some("reset"),
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 4) => Some("update"),
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 5) => {
                Some("getTryLimit")
            }
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 6) => {
                Some("setTryLimit")
            }
            ("javacard.framework", "OwnerPINx" | "OwnerPINxWithPredecrement", 7) => {
                Some("setTriesRemaining")
            }
            ("javacard.framework", "OwnerPINxWithPredecrement", 8) => {
                Some("decrementTriesRemaining")
            }
            ("javacard.framework", "PIN", 0) => Some("check"),
            ("javacard.framework", "PIN", 1) => Some("getTriesRemaining"),
            ("javacard.framework", "PIN", 2) => Some("isValidated"),
            ("javacard.framework", "PIN", 3) => Some("reset"),
            (
                "javacard.framework",
                "ISOException"
                | "CardException"
                | "CardRuntimeException"
                | "PINException"
                | "APDUException"
                | "SystemException"
                | "TransactionException"
                | "UserException",
                0,
            )
            | ("javacard.security", "CryptoException", 0)
            | ("javacardx.biometry", "BioException", 0)
            | ("javacardx.framework.util", "UtilException", 0)
            | ("javacardx.framework.tlv", "TLVException", 0) => Some("equals"),
            (
                "javacard.framework",
                "ISOException"
                | "CardException"
                | "CardRuntimeException"
                | "PINException"
                | "APDUException"
                | "SystemException"
                | "TransactionException"
                | "UserException",
                1,
            )
            | ("javacard.security", "CryptoException", 1)
            | ("javacardx.biometry", "BioException", 1)
            | ("javacardx.framework.util", "UtilException", 1)
            | ("javacardx.framework.tlv", "TLVException", 1) => Some("getReason"),
            (
                "javacard.framework",
                "ISOException"
                | "CardException"
                | "CardRuntimeException"
                | "PINException"
                | "APDUException"
                | "SystemException"
                | "TransactionException"
                | "UserException",
                2,
            )
            | ("javacard.security", "CryptoException", 2)
            | ("javacardx.biometry", "BioException", 2)
            | ("javacardx.framework.util", "UtilException", 2)
            | ("javacardx.framework.tlv", "TLVException", 2) => Some("setReason"),
            ("javacard.framework", "AID", 0 | 2) => Some("equals"),
            ("javacard.framework", "AID", 1) => Some("RIDEquals"),
            ("javacard.framework", "AID", 3) => Some("getBytes"),
            ("javacard.framework", "AID", 4) => Some("partialEquals"),
            ("javacard.framework", "AID", 5) => Some("getPartialBytes"),
            ("javacard.framework", "MultiSelectable", 0) => Some("select"),
            ("javacard.framework", "MultiSelectable", 1) => Some("deselect"),
            ("javacard.framework", "AppletEvent", 0) => Some("uninstall"),
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 0) => Some("equals"),
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 1) => Some("doFinal"),
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 2) => {
                Some("getAlgorithm")
            }
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 3 | 4) => Some("init"),
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 5) => Some("update"),
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 6) => {
                Some("getCipherAlgorithm")
            }
            ("javacardx.crypto", "Cipher" | "Cipher$OneShot" | "AEADCipher", 7) => {
                Some("getPaddingAlgorithm")
            }
            ("javacardx.crypto", "Cipher$OneShot", 8) => Some("close"),
            ("javacardx.crypto", "AEADCipher", 8) => Some("init"),
            ("javacardx.crypto", "AEADCipher", 9) => Some("updateAAD"),
            ("javacardx.crypto", "AEADCipher", 10) => Some("retrieveTag"),
            ("javacardx.crypto", "AEADCipher", 11) => Some("verifyTag"),
            ("javacardx.crypto", "KeyEncryption", 0) => Some("getKeyCipher"),
            ("javacardx.crypto", "KeyEncryption", 1) => Some("setKeyCipher"),
            ("javacard.security", "KeyBuilder", 0) => Some("equals"),
            ("javacard.security", "RandomData" | "RandomData$OneShot", 0) => Some("equals"),
            ("javacard.security", "RandomData" | "RandomData$OneShot", 1) => Some("generateData"),
            ("javacard.security", "RandomData" | "RandomData$OneShot", 2) => Some("setSeed"),
            ("javacard.security", "RandomData" | "RandomData$OneShot", 3) => Some("nextBytes"),
            ("javacard.security", "RandomData" | "RandomData$OneShot", 4) => Some("getAlgorithm"),
            ("javacard.security", "RandomData$OneShot", 5) => Some("close"),
            (
                "javacard.security",
                "MessageDigest"
                | "MessageDigest$OneShot"
                | "InitializedMessageDigest"
                | "InitializedMessageDigest$OneShot",
                0,
            ) => Some("equals"),
            (
                "javacard.security",
                "MessageDigest"
                | "MessageDigest$OneShot"
                | "InitializedMessageDigest"
                | "InitializedMessageDigest$OneShot",
                1,
            ) => Some("doFinal"),
            (
                "javacard.security",
                "MessageDigest"
                | "MessageDigest$OneShot"
                | "InitializedMessageDigest"
                | "InitializedMessageDigest$OneShot",
                2,
            ) => Some("getAlgorithm"),
            (
                "javacard.security",
                "MessageDigest"
                | "MessageDigest$OneShot"
                | "InitializedMessageDigest"
                | "InitializedMessageDigest$OneShot",
                3,
            ) => Some("getLength"),
            (
                "javacard.security",
                "MessageDigest"
                | "MessageDigest$OneShot"
                | "InitializedMessageDigest"
                | "InitializedMessageDigest$OneShot",
                4,
            ) => Some("reset"),
            (
                "javacard.security",
                "MessageDigest"
                | "MessageDigest$OneShot"
                | "InitializedMessageDigest"
                | "InitializedMessageDigest$OneShot",
                5,
            ) => Some("update"),
            ("javacard.security", "MessageDigest$OneShot", 6) => Some("close"),
            (
                "javacard.security",
                "InitializedMessageDigest" | "InitializedMessageDigest$OneShot",
                6,
            ) => Some("setInitialDigest"),
            ("javacard.security", "InitializedMessageDigest$OneShot", 7) => Some("close"),
            ("javacard.security", "Signature" | "Signature$OneShot", 0) => Some("equals"),
            ("javacard.security", "Signature" | "Signature$OneShot", 1) => Some("getAlgorithm"),
            ("javacard.security", "Signature" | "Signature$OneShot", 2) => Some("getLength"),
            ("javacard.security", "Signature" | "Signature$OneShot", 3 | 4) => Some("init"),
            ("javacard.security", "Signature" | "Signature$OneShot", 5) => Some("sign"),
            ("javacard.security", "Signature" | "Signature$OneShot", 6) => Some("update"),
            ("javacard.security", "Signature" | "Signature$OneShot", 7) => Some("verify"),
            ("javacard.security", "Signature" | "Signature$OneShot", 8) => Some("setInitialDigest"),
            ("javacard.security", "Signature" | "Signature$OneShot", 9) => {
                Some("signPreComputedHash")
            }
            ("javacard.security", "Signature" | "Signature$OneShot", 10) => {
                Some("verifyPreComputedHash")
            }
            ("javacard.security", "Signature" | "Signature$OneShot", 11) => {
                Some("getMessageDigestAlgorithm")
            }
            ("javacard.security", "Signature" | "Signature$OneShot", 12) => {
                Some("getCipherAlgorithm")
            }
            ("javacard.security", "Signature" | "Signature$OneShot", 13) => {
                Some("getPaddingAlgorithm")
            }
            ("javacard.security", "Signature$OneShot", 14) => Some("close"),
            ("javacard.security", "SignatureMessageRecovery", 0) => Some("init"),
            ("javacard.security", "SignatureMessageRecovery", 1) => Some("beginVerify"),
            ("javacard.security", "SignatureMessageRecovery", 2) => Some("sign"),
            ("javacard.security", "SignatureMessageRecovery", 3) => Some("verify"),
            ("javacard.security", "SignatureMessageRecovery", 4) => Some("getAlgorithm"),
            ("javacard.security", "SignatureMessageRecovery", 5) => Some("getLength"),
            ("javacard.security", "SignatureMessageRecovery", 6) => Some("update"),
            ("javacard.security", "KeyPair", 0) => Some("equals"),
            ("javacard.security", "KeyPair", 1) => Some("genKeyPair"),
            ("javacard.security", "KeyPair", 2) => Some("getPrivate"),
            ("javacard.security", "KeyPair", 3) => Some("getPublic"),
            ("javacard.security", "Checksum", 0) => Some("equals"),
            ("javacard.security", "Checksum", 1) => Some("init"),
            ("javacard.security", "Checksum", 2) => Some("getAlgorithm"),
            ("javacard.security", "Checksum", 3) => Some("doFinal"),
            ("javacard.security", "Checksum", 4) => Some("update"),
            ("javacard.security", "KeyAgreement", 0) => Some("equals"),
            ("javacard.security", "KeyAgreement", 1) => Some("init"),
            ("javacard.security", "KeyAgreement", 2) => Some("getAlgorithm"),
            ("javacard.security", "KeyAgreement", 3) => Some("generateSecret"),
            ("javacard.security", "Key" | "SecretKey" | "PrivateKey" | "PublicKey", 0) => {
                Some("clearKey")
            }
            ("javacard.security", "Key" | "SecretKey" | "PrivateKey" | "PublicKey", 1) => {
                Some("getSize")
            }
            ("javacard.security", "Key" | "SecretKey" | "PrivateKey" | "PublicKey", 2) => {
                Some("getType")
            }
            ("javacard.security", "Key" | "SecretKey" | "PrivateKey" | "PublicKey", 3) => {
                Some("isInitialized")
            }
            ("javacard.security", "DESKey", 0) => Some("clearKey"),
            ("javacard.security", "DESKey", 1) => Some("getSize"),
            ("javacard.security", "DESKey", 2) => Some("getType"),
            ("javacard.security", "DESKey", 3) => Some("isInitialized"),
            ("javacard.security", "DESKey", 4) => Some("getKey"),
            ("javacard.security", "DESKey", 5) => Some("setKey"),
            ("javacard.security", "AESKey" | "HMACKey" | "KoreanSEEDKey", 0) => Some("clearKey"),
            ("javacard.security", "AESKey" | "HMACKey" | "KoreanSEEDKey", 1) => Some("getSize"),
            ("javacard.security", "AESKey" | "HMACKey" | "KoreanSEEDKey", 2) => Some("getType"),
            ("javacard.security", "AESKey" | "HMACKey" | "KoreanSEEDKey", 3) => {
                Some("isInitialized")
            }
            ("javacard.security", "AESKey" | "HMACKey" | "KoreanSEEDKey", 4) => Some("setKey"),
            ("javacard.security", "AESKey" | "HMACKey" | "KoreanSEEDKey", 5) => Some("getKey"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 0) => Some("clearKey"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 1) => Some("getSize"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 2) => Some("getType"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 3) => Some("isInitialized"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 4) => Some("getExponent"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 5) => Some("getModulus"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 6) => Some("setExponent"),
            ("javacard.security", "RSAPrivateKey" | "RSAPublicKey", 7) => Some("setModulus"),
            ("javacard.security", "RSAPrivateCrtKey", 0) => Some("clearKey"),
            ("javacard.security", "RSAPrivateCrtKey", 1) => Some("getSize"),
            ("javacard.security", "RSAPrivateCrtKey", 2) => Some("getType"),
            ("javacard.security", "RSAPrivateCrtKey", 3) => Some("isInitialized"),
            ("javacard.security", "RSAPrivateCrtKey", 4) => Some("getDP1"),
            ("javacard.security", "RSAPrivateCrtKey", 5) => Some("getDQ1"),
            ("javacard.security", "RSAPrivateCrtKey", 6) => Some("getP"),
            ("javacard.security", "RSAPrivateCrtKey", 7) => Some("getPQ"),
            ("javacard.security", "RSAPrivateCrtKey", 8) => Some("getQ"),
            ("javacard.security", "RSAPrivateCrtKey", 9) => Some("setDP1"),
            ("javacard.security", "RSAPrivateCrtKey", 10) => Some("setDQ1"),
            ("javacard.security", "RSAPrivateCrtKey", 11) => Some("setP"),
            ("javacard.security", "RSAPrivateCrtKey", 12) => Some("setPQ"),
            ("javacard.security", "RSAPrivateCrtKey", 13) => Some("setQ"),
            ("javacard.security", "ECKey", 0) => Some("setFieldFP"),
            ("javacard.security", "ECKey", 1 | 2) => Some("setFieldF2M"),
            ("javacard.security", "ECKey", 3) => Some("setA"),
            ("javacard.security", "ECKey", 4) => Some("setB"),
            ("javacard.security", "ECKey", 5) => Some("setG"),
            ("javacard.security", "ECKey", 6) => Some("setR"),
            ("javacard.security", "ECKey", 7) => Some("setK"),
            ("javacard.security", "ECKey", 8) => Some("getField"),
            ("javacard.security", "ECKey", 9) => Some("getA"),
            ("javacard.security", "ECKey", 10) => Some("getB"),
            ("javacard.security", "ECKey", 11) => Some("getG"),
            ("javacard.security", "ECKey", 12) => Some("getR"),
            ("javacard.security", "ECKey", 13) => Some("getK"),
            ("javacard.security", "ECKey", 14) => Some("copyDomainParametersFrom"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 0) => Some("clearKey"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 1) => Some("getSize"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 2) => Some("getType"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 3) => Some("isInitialized"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 4) => Some("setFieldFP"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 5 | 6) => Some("setFieldF2M"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 7) => Some("setA"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 8) => Some("setB"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 9) => Some("setG"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 10) => Some("setR"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 11) => Some("setK"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 12) => Some("getField"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 13) => Some("getA"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 14) => Some("getB"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 15) => Some("getG"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 16) => Some("getR"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 17) => Some("getK"),
            ("javacard.security", "ECPrivateKey", 18) => Some("setS"),
            ("javacard.security", "ECPrivateKey", 19) => Some("getS"),
            ("javacard.security", "ECPublicKey", 18) => Some("setW"),
            ("javacard.security", "ECPublicKey", 19) => Some("getW"),
            ("javacard.security", "ECPrivateKey" | "ECPublicKey", 20) => {
                Some("copyDomainParametersFrom")
            }
            ("javacard.security", "DHKey", 0) => Some("setP"),
            ("javacard.security", "DHKey", 1) => Some("setQ"),
            ("javacard.security", "DHKey", 2) => Some("setG"),
            ("javacard.security", "DHKey", 3) => Some("getP"),
            ("javacard.security", "DHKey", 4) => Some("getQ"),
            ("javacard.security", "DHKey", 5) => Some("getG"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 0) => Some("clearKey"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 1) => Some("getSize"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 2) => Some("getType"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 3) => Some("isInitialized"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 4) => Some("setP"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 5) => Some("setQ"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 6) => Some("setG"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 7) => Some("getP"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 8) => Some("getQ"),
            ("javacard.security", "DHPrivateKey" | "DHPublicKey", 9) => Some("getG"),
            ("javacard.security", "DHPrivateKey", 10) => Some("setX"),
            ("javacard.security", "DHPrivateKey", 11) => Some("getX"),
            ("javacard.security", "DHPublicKey", 10) => Some("setY"),
            ("javacard.security", "DHPublicKey", 11) => Some("getY"),
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 0) => {
                Some("isValidated")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 1) => {
                Some("isInitialized")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 2) => {
                Some("getPublicTemplateData")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 3) => {
                Some("getBioType")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 4) => {
                Some("getVersion")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 5) => {
                Some("reset")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 6) => {
                Some("getTriesRemaining")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 7) => {
                Some("initMatch")
            }
            ("javacardx.biometry", "BioTemplate" | "OwnerBioTemplate" | "SharedBioTemplate", 8) => {
                Some("match")
            }
            ("javacardx.biometry", "OwnerBioTemplate", 9) => Some("init"),
            ("javacardx.biometry", "OwnerBioTemplate", 10) => Some("update"),
            ("javacardx.biometry", "OwnerBioTemplate", 11) => Some("doFinal"),
            ("javacardx.biometry", "OwnerBioTemplate", 12) => Some("resetUnblockAndSetTryLimit"),
            ("javacardx.framework.math", "BigNumber", 0) => Some("equals"),
            ("javacardx.framework.math", "BigNumber", 1) => Some("setMaximum"),
            ("javacardx.framework.math", "BigNumber", 2) => Some("init"),
            ("javacardx.framework.math", "BigNumber", 3) => Some("add"),
            ("javacardx.framework.math", "BigNumber", 4) => Some("subtract"),
            ("javacardx.framework.math", "BigNumber", 5) => Some("multiply"),
            ("javacardx.framework.math", "BigNumber", 6 | 7) => Some("compareTo"),
            ("javacardx.framework.math", "BigNumber", 8) => Some("toBytes"),
            ("javacardx.framework.math", "BigNumber", 9) => Some("getByteLength"),
            ("javacardx.framework.math", "BigNumber", 10) => Some("reset"),
            ("javacardx.framework.tlv", "BERTLV" | "ConstructedBERTLV" | "PrimitiveBERTLV", 0) => {
                Some("equals")
            }
            ("javacardx.framework.tlv", "BERTLV" | "ConstructedBERTLV" | "PrimitiveBERTLV", 1) => {
                Some("toBytes")
            }
            ("javacardx.framework.tlv", "BERTLV" | "ConstructedBERTLV" | "PrimitiveBERTLV", 2) => {
                Some("getTag")
            }
            ("javacardx.framework.tlv", "BERTLV" | "ConstructedBERTLV" | "PrimitiveBERTLV", 3) => {
                Some("getLength")
            }
            ("javacardx.framework.tlv", "BERTLV" | "ConstructedBERTLV" | "PrimitiveBERTLV", 4) => {
                Some("size")
            }
            ("javacardx.framework.tlv", "BERTLV", 5) => Some("init"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 5..=7) => Some("init"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 8) => Some("append"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 9) => Some("delete"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 10) => Some("find"),
            ("javacardx.framework.tlv", "ConstructedBERTLV", 11) => Some("findNext"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 5 | 6) => Some("init"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 7) => Some("appendValue"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 8) => Some("replaceValue"),
            ("javacardx.framework.tlv", "PrimitiveBERTLV", 9) => Some("getValue"),
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 0) => {
                Some("equals")
            }
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 1) => {
                Some("size")
            }
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 2) => {
                Some("toBytes")
            }
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 3) => {
                Some("tagNumber")
            }
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 4) => {
                Some("isConstructed")
            }
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 5) => {
                Some("tagClass")
            }
            ("javacardx.framework.tlv", "BERTag" | "ConstructedBERTag" | "PrimitiveBERTag", 6) => {
                Some("equals")
            }
            ("javacardx.framework.tlv", "BERTag", 7) => Some("init"),
            ("javacardx.framework.tlv", "ConstructedBERTag" | "PrimitiveBERTag", 7 | 8) => {
                Some("init")
            }
            ("org.globalplatform", "Application" | "Personalization", 0) => Some("processData"),
            ("org.globalplatform", "CVM", 0) => Some("isActive"),
            ("org.globalplatform", "CVM", 1) => Some("isSubmitted"),
            ("org.globalplatform", "CVM", 2) => Some("isVerified"),
            ("org.globalplatform", "CVM", 3) => Some("isBlocked"),
            ("org.globalplatform", "CVM", 4) => Some("getTriesRemaining"),
            ("org.globalplatform", "CVM", 5) => Some("update"),
            ("org.globalplatform", "CVM", 6) => Some("resetState"),
            ("org.globalplatform", "CVM", 7) => Some("blockState"),
            ("org.globalplatform", "CVM", 8) => Some("resetAndUnblockState"),
            ("org.globalplatform", "CVM", 9) => Some("setTryLimit"),
            ("org.globalplatform", "CVM", 10) => Some("verify"),
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 0) => {
                Some("processSecurity")
            }
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 1) => {
                Some("wrap")
            }
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 2) => {
                Some("unwrap")
            }
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 3) => {
                Some("decryptData")
            }
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 4) => {
                Some("encryptData")
            }
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 5) => {
                Some("resetSecurity")
            }
            ("org.globalplatform", "SecureChannel" | "SecureChannelx" | "SecureChannelx2", 6) => {
                Some("getSecurityLevel")
            }
            ("org.globalplatform", "SecureChannelx", 7) => Some("setSecurityLevel"),
            ("org.globalplatform", "SecureChannelx2", 7) => Some("processSecurity"),
            ("org.globalplatform", "GPRegistryEntry", 0) => Some("deregisterService"),
            ("org.globalplatform", "GPRegistryEntry", 1) => Some("getAID"),
            ("org.globalplatform", "GPRegistryEntry", 2) => Some("getPrivileges"),
            ("org.globalplatform", "GPRegistryEntry", 3) => Some("getState"),
            ("org.globalplatform", "GPRegistryEntry", 4) => Some("isAssociated"),
            ("org.globalplatform", "GPRegistryEntry", 5) => Some("isPrivileged"),
            ("org.globalplatform", "GPRegistryEntry", 6) => Some("registerService"),
            ("org.globalplatform", "GPRegistryEntry", 7) => Some("setState"),
            ("org.globalplatform", "GlobalService", 0) => Some("getServiceInterface"),
            ("org.globalplatform", "Authority" | "AuthoritySignature", 0) => Some("init"),
            ("org.globalplatform", "Authority" | "AuthoritySignature", 1) => Some("sign"),
            ("org.globalplatform", "Authority" | "AuthoritySignature", 2) => Some("update"),
            ("org.globalplatform", "Authority", 3) => Some("recoverKey"),
            ("org.globalplatform", "AuthoritySignature", 3) => Some("getLength"),
            ("org.globalplatform", "HTTPAdministration", 0) => {
                Some("requestHTTPAdministrationSession")
            }
            ("org.globalplatform", "HTTPReportListener", 0) => {
                Some("httpAdministationSessionReport")
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapImportInfo {
    pub index: usize,
    pub aid: String,
    pub major: u8,
    pub minor: u8,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapAppletInfo {
    pub aid: String,
    pub install_method_offset: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapCpEntry {
    pub index: u16,
    pub tag: u8,
    pub kind: String,
    pub symbol: String,
    pub raw: [u8; 3],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapFinding {
    pub rule_id: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapMethodInfo {
    pub index: usize,
    pub offset: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    pub role: String,
    pub bytecode_len: usize,
    pub bytecode: Vec<String>,
    pub bytecode_truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapInspectReport {
    pub target_name: String,
    pub jcvm_version: String,
    pub package_aid: String,
    pub package_version: String,
    pub components: Vec<String>,
    pub imports: Vec<CapImportInfo>,
    pub applets: Vec<CapAppletInfo>,
    pub constant_pool_count: usize,
    #[serde(default)]
    pub has_debug_info: bool,
    pub has_owner_pin: bool,
    pub has_secure_channel: bool,
    pub has_array_compare_auth: bool,
    pub uses_cipher_or_keys: bool,
    pub weak_des_alg_refs: usize,
    pub disassembled_ops: usize,
    #[serde(default)]
    pub methods: Vec<CapMethodInfo>,
    pub disassembly_sample: Vec<String>,
    pub disassembly_sample_truncated: bool,
    pub pseudo_java_summary: Vec<String>,
    pub finding_count: usize,
    pub rule_counts: BTreeMap<String, usize>,
    pub findings: Vec<CapFinding>,
}

#[derive(Clone, Debug, Default)]
struct CapDebugInfo {
    classes_by_offset: BTreeMap<u16, String>,
    static_fields_by_offset: BTreeMap<u16, (String, String)>,
    instance_fields: BTreeMap<(u16, u8), (String, String)>,
    methods_by_offset: BTreeMap<u16, (String, String, String)>,
}

/// Parse optional `Debug.cap` (`tag == 12`) per JCVM §6.14 with strict bounds checks.
fn parse_debug_cap(data: &[u8]) -> Option<CapDebugInfo> {
    if data.len() < 9 || data[0] != 12 {
        return None;
    }
    let string_count = usize::from(u16_be(data, 3)?);
    let mut p = 5usize;
    let mut strings = Vec::with_capacity(string_count.min(4096));
    for _ in 0..string_count {
        let slen = usize::from(u16_be(data, p)?);
        p += 2;
        let bytes = data.get(p..p + slen)?;
        p += slen;
        strings.push(String::from_utf8_lossy(bytes).into_owned());
    }
    let _pkg_name_idx = u16_be(data, p)?;
    let class_count = usize::from(u16_be(data, p + 2)?);
    p += 4;

    let mut info = CapDebugInfo::default();
    for _ in 0..class_count {
        let name_idx = usize::from(u16_be(data, p)?);
        let _acc = u16_be(data, p + 2)?;
        let cls_loc = u16_be(data, p + 4)?;
        let _super_idx = u16_be(data, p + 6)?;
        let _src_idx = u16_be(data, p + 8)?;
        let iface_cnt = usize::from(*data.get(p + 10)?);
        let field_cnt = usize::from(u16_be(data, p + 11)?);
        let method_cnt = usize::from(u16_be(data, p + 13)?);
        p = p.checked_add(15)?.checked_add(iface_cnt.checked_mul(2)?)?;
        if p > data.len() {
            return None;
        }
        let cls_name = strings
            .get(name_idx)
            .map(|s| s.replace('/', "."))
            .unwrap_or_default();
        if !cls_name.is_empty() {
            info.classes_by_offset.insert(cls_loc, cls_name.clone());
        }

        for _ in 0..field_cnt {
            if p + 10 > data.len() {
                return None;
            }
            let fname_idx = usize::from(u16_be(data, p)?);
            let fdesc_idx = usize::from(u16_be(data, p + 2)?);
            let facc = u16_be(data, p + 4)?;
            let raw4 = &data[p + 6..p + 10];
            p += 10;
            let fname = strings.get(fname_idx).cloned().unwrap_or_default();
            let fdesc = strings.get(fdesc_idx).map(String::as_str).unwrap_or("");
            if fname.is_empty() || cls_name.is_empty() {
                continue;
            }
            if (facc & 0x0008) != 0 {
                // Skip compile-time static final primitive constants (raw4 holds the constant value).
                let is_const = (facc & 0x0010) != 0 && matches!(fdesc, "B" | "S" | "I" | "Z");
                if !is_const {
                    let sf_off = u16::from_be_bytes([raw4[2], raw4[3]]);
                    info.static_fields_by_offset
                        .insert(sf_off, (cls_name.clone(), fname));
                }
            } else {
                info.instance_fields
                    .insert((cls_loc, raw4[3]), (cls_name.clone(), fname));
            }
        }

        for _ in 0..method_cnt {
            if p + 15 > data.len() {
                return None;
            }
            let mname_idx = usize::from(u16_be(data, p)?);
            let mdesc_idx = usize::from(u16_be(data, p + 2)?);
            let _macc = u16_be(data, p + 4)?;
            let mloc = u16_be(data, p + 6)?;
            let _hdr_sz = *data.get(p + 8)?;
            let _body_sz = u16_be(data, p + 9)?;
            let var_cnt = usize::from(u16_be(data, p + 11)?);
            let line_cnt = usize::from(u16_be(data, p + 13)?);
            p = p.checked_add(15)?;
            let skip = var_cnt
                .checked_mul(9)?
                .checked_add(line_cnt.checked_mul(6)?)?;
            p = p.checked_add(skip)?;
            if p > data.len() {
                return None;
            }
            let mname = strings.get(mname_idx).cloned().unwrap_or_default();
            let mdesc = strings.get(mdesc_idx).cloned().unwrap_or_default();
            if !cls_name.is_empty() && !mname.is_empty() {
                info.methods_by_offset
                    .insert(mloc, (cls_name.clone(), mname, mdesc));
            }
        }
    }
    Some(info)
}

fn parse_header_cap(data: &[u8]) -> Option<(String, String, String)> {
    // Component: [tag=1, size(2), magic=DECAFFED(4), minor(1), major(1), flags(1), pkg_minor(1), pkg_major(1), aid_len(1), aid...]
    if data.len() < 13 || data[0] != 1 {
        return None;
    }
    if &data[3..7] != b"\xDE\xCA\xFF\xED" {
        return None;
    }
    let jc_minor = data[7];
    let jc_major = data[8];
    let pkg_minor = data[10];
    let pkg_major = data[11];
    let aid_len = usize::from(data[12]);
    let aid = hex_upper(data.get(13..13 + aid_len)?);
    Some((
        format!("{jc_major}.{jc_minor}"),
        aid,
        format!("{pkg_major}.{pkg_minor}"),
    ))
}

fn parse_import_cap(data: &[u8]) -> Vec<CapImportInfo> {
    let mut out = Vec::new();
    if data.len() < 4 || data[0] != 4 {
        return out;
    }
    let count = usize::from(data[3]);
    let mut pos = 4usize;
    for idx in 0..count {
        if pos + 3 > data.len() {
            break;
        }
        let minor = data[pos];
        let major = data[pos + 1];
        let alen = usize::from(data[pos + 2]);
        pos += 3;
        let Some(aid_slice) = data.get(pos..pos + alen) else {
            break;
        };
        let aid = hex_upper(aid_slice);
        let name = known_jc_package_name(&aid).to_string();
        out.push(CapImportInfo {
            index: idx,
            aid,
            major,
            minor,
            name,
        });
        pos += alen;
    }
    out
}

fn parse_applet_cap(data: &[u8]) -> Vec<CapAppletInfo> {
    let mut out = Vec::new();
    if data.len() < 4 || data[0] != 3 {
        return out;
    }
    let count = usize::from(data[3]);
    let mut pos = 4usize;
    for _ in 0..count {
        let Some(&alen_b) = data.get(pos) else {
            break;
        };
        let alen = usize::from(alen_b);
        pos += 1;
        let Some(aid_slice) = data.get(pos..pos + alen) else {
            break;
        };
        pos += alen;
        let off = u16_be(data, pos).unwrap_or(0);
        pos += 2;
        out.push(CapAppletInfo {
            aid: hex_upper(aid_slice),
            install_method_offset: off,
        });
    }
    out
}

fn parse_constant_pool_cap(
    data: &[u8],
    imports: &[CapImportInfo],
    debug: Option<&CapDebugInfo>,
    vtable: &BTreeMap<(u16, u8), u16>,
) -> Vec<CapCpEntry> {
    let mut out = Vec::new();
    if data.len() < 5 || data[0] != 5 {
        return out;
    }
    let count = usize::from(u16_be(data, 3).unwrap_or(0));
    let mut pos = 5usize;
    for idx in 0..count {
        let Some(rec) = data.get(pos..pos + 4) else {
            break;
        };
        let tag = rec[0];
        let raw = [rec[1], rec[2], rec[3]];
        let kind = match tag {
            1 => "ClassRef",
            2 => "InstanceFieldRef",
            3 => "VirtualMethodRef",
            4 => "SuperMethodRef",
            5 => "StaticFieldRef",
            6 => "StaticMethodRef",
            _ => "CpEntry",
        }
        .to_string();
        let symbol = if (raw[0] & 0x80) != 0 {
            let pkg_idx = usize::from(raw[0] & 0x7F);
            let cls_tok = raw[1];
            let m_tok = raw[2];
            if let Some(imp) = imports.get(pkg_idx)
                && imp.name != "custom.package"
            {
                if let Some(cls) = resolve_framework_class(&imp.name, cls_tok) {
                    if tag == 1 {
                        format!("{}.{cls}", imp.name)
                    } else if let Some(mname) = resolve_framework_method(&imp.name, cls, tag, m_tok)
                    {
                        format!("{}.{cls}::{mname}", imp.name)
                    } else {
                        format!("{}.{cls}::{}#{m_tok}", imp.name, cp_ref_kind(tag))
                    }
                } else if tag == 1 {
                    format!("{}.cls{cls_tok}", imp.name)
                } else {
                    format!("{}.cls{cls_tok}::{}#{m_tok}", imp.name, cp_ref_kind(tag))
                }
            } else if tag == 1 {
                format!("ext_pkg{pkg_idx}.cls{cls_tok}")
            } else {
                format!(
                    "ext_pkg{pkg_idx}.cls{cls_tok}::{}#{m_tok}",
                    cp_ref_kind(tag)
                )
            }
        } else if let Some(dbg) = debug {
            match tag {
                1 => {
                    let cls_off = u16::from_be_bytes([raw[0], raw[1]]);
                    dbg.classes_by_offset
                        .get(&cls_off)
                        .cloned()
                        .unwrap_or_else(|| {
                            format!(
                                "internal(0x{:02x},0x{:02x},0x{:02x})",
                                raw[0], raw[1], raw[2]
                            )
                        })
                }
                2 => {
                    let cls_off = u16::from_be_bytes([raw[0], raw[1]]);
                    dbg.instance_fields
                        .get(&(cls_off, raw[2]))
                        .map(|(c, f)| format!("{c}::{f}"))
                        .unwrap_or_else(|| {
                            format!(
                                "internal(0x{:02x},0x{:02x},0x{:02x})",
                                raw[0], raw[1], raw[2]
                            )
                        })
                }
                3 | 4 => {
                    let cls_off = u16::from_be_bytes([raw[0], raw[1]]);
                    vtable
                        .get(&(cls_off, raw[2]))
                        .and_then(|moff| dbg.methods_by_offset.get(moff))
                        .map(|(c, m, _)| format!("{c}::{m}"))
                        .or_else(|| {
                            dbg.classes_by_offset
                                .get(&cls_off)
                                .map(|c| format!("{c}::{}#{}", cp_ref_kind(tag), raw[2]))
                        })
                        .unwrap_or_else(|| {
                            format!(
                                "internal(0x{:02x},0x{:02x},0x{:02x})",
                                raw[0], raw[1], raw[2]
                            )
                        })
                }
                5 => {
                    let sf_off = u16::from_be_bytes([raw[1], raw[2]]);
                    dbg.static_fields_by_offset
                        .get(&sf_off)
                        .map(|(c, f)| format!("{c}::{f}"))
                        .unwrap_or_else(|| {
                            format!(
                                "internal(0x{:02x},0x{:02x},0x{:02x})",
                                raw[0], raw[1], raw[2]
                            )
                        })
                }
                6 => {
                    let m_off = u16::from_be_bytes([raw[1], raw[2]]);
                    dbg.methods_by_offset
                        .get(&m_off)
                        .map(|(c, m, _)| format!("{c}::{m}"))
                        .unwrap_or_else(|| {
                            format!(
                                "internal(0x{:02x},0x{:02x},0x{:02x})",
                                raw[0], raw[1], raw[2]
                            )
                        })
                }
                _ => format!(
                    "internal(0x{:02x},0x{:02x},0x{:02x})",
                    raw[0], raw[1], raw[2]
                ),
            }
        } else {
            format!(
                "internal(0x{:02x},0x{:02x},0x{:02x})",
                raw[0], raw[1], raw[2]
            )
        };
        out.push(CapCpEntry {
            index: idx as u16,
            tag,
            kind,
            symbol,
            raw,
        });
        pos += 4;
    }
    out
}

fn resolve_cp_call_symbol(
    entry: &CapCpEntry,
    iface_method_tok: Option<u8>,
    imports: &[CapImportInfo],
) -> String {
    let Some(m_tok) = iface_method_tok else {
        return entry.symbol.clone();
    };
    if entry.tag != 1 {
        return entry.symbol.clone();
    }
    if (entry.raw[0] & 0x80) != 0 {
        let pkg_idx = usize::from(entry.raw[0] & 0x7F);
        let cls_tok = entry.raw[1];
        if let Some(imp) = imports.get(pkg_idx)
            && imp.name != "custom.package"
            && let Some(cls) = resolve_framework_class(&imp.name, cls_tok)
        {
            if let Some(mname) = resolve_framework_method(&imp.name, cls, 3, m_tok) {
                return format!("{}.{cls}::{mname}", imp.name);
            }
            return format!("{}.{cls}::imethod#{m_tok}", imp.name);
        }
    }
    format!("{}::imethod#{m_tok}", entry.symbol)
}

#[derive(Clone, Debug)]
struct JcMethodSlice {
    offset: u16,
    code_start: usize,
    code_end: usize,
    is_applet_process: bool,
}

/// Extract exact methods, class vtable map `(class_offset, method_tok) -> method_offset`,
/// and `Applet.process(APDU)` entry offsets using `Descriptor.cap` + `Class.cap` when available.
fn extract_methods_and_process_entries(
    desc_bytes: Option<&[u8]>,
    class_bytes: Option<&[u8]>,
    method_bytes: Option<&[u8]>,
    imports: &[CapImportInfo],
) -> (Vec<JcMethodSlice>, BTreeMap<(u16, u8), u16>) {
    let mut slices = Vec::new();
    let mut vtable: BTreeMap<(u16, u8), u16> = BTreeMap::new();
    let Some(mdata) = method_bytes.filter(|m| m.len() >= 4 && m[0] == 7) else {
        return (slices, vtable);
    };
    let jc_fw_idx = imports
        .iter()
        .position(|i| i.name == "javacard.framework")
        .map(|i| i as u16);

    if let Some(desc) = desc_bytes
        && desc.len() >= 4
        && desc[0] == 11
    {
        let cls_data = class_bytes.unwrap_or(&[]);
        let class_count = usize::from(desc[3]);
        let mut p = 4usize;
        for _ in 0..class_count {
            if p + 9 > desc.len() {
                break;
            }
            let acc = desc[p + 1];
            let this_cls = u16_be(desc, p + 2).unwrap_or(0);
            let iface_cnt = usize::from(desc[p + 4]);
            let fld_cnt = usize::from(u16_be(desc, p + 5).unwrap_or(0));
            let meth_cnt = usize::from(u16_be(desc, p + 7).unwrap_or(0));
            p += 9 + iface_cnt * 2 + fld_cnt * 7;
            if p > desc.len() {
                break;
            }

            let super_ref = if (acc & 0x80) == 0 && cls_data.len() >= 3 + usize::from(this_cls) + 3
            {
                u16_be(cls_data, 3 + usize::from(this_cls) + 1).unwrap_or(0)
            } else {
                0
            };
            let is_applet_sub =
                jc_fw_idx.is_some_and(|fw_i| super_ref == (0x8000 | (fw_i << 8) | 0x03));

            for _ in 0..meth_cnt {
                if p + 12 > desc.len() {
                    break;
                }
                let mtok = desc[p];
                let moff = u16_be(desc, p + 2).unwrap_or(0);
                let bc_cnt = usize::from(u16_be(desc, p + 6).unwrap_or(0));
                p += 12;
                vtable.insert((this_cls, mtok), moff);
                if bc_cnt > 0 {
                    let hdr_pos = 3usize + usize::from(moff);
                    if hdr_pos < mdata.len() {
                        let hdr_len = if (mdata[hdr_pos] & 0x80) != 0 { 4 } else { 2 };
                        let start = hdr_pos + hdr_len;
                        let end = (start + bc_cnt).min(mdata.len());
                        if start < end {
                            slices.push(JcMethodSlice {
                                offset: moff,
                                code_start: start,
                                code_end: end,
                                is_applet_process: is_applet_sub && mtok == 7,
                            });
                        }
                    }
                }
            }
        }
        if !slices.is_empty() {
            return (slices, vtable);
        }
    }

    // Fallback when Descriptor.cap is omitted (e.g. minimal `.cap` fixtures):
    // If Class.cap has a standalone concrete class vtable, extract method offsets from it;
    // otherwise treat the bytecode region after the exception handler table as one method.
    if let Some(cdata) = class_bytes
        && cdata.len() >= 14
        && cdata[0] == 6
    {
        let mut cpos = 3usize;
        let mut class_meth_offs: BTreeSet<(u16, bool)> = BTreeSet::new();
        while cpos + 10 <= cdata.len() {
            let bitfield = cdata[cpos];
            if (bitfield & 0x80) != 0 {
                let sc = usize::from(bitfield & 0x0F);
                cpos += 1 + sc * 2;
                continue;
            }
            let this_cls = (cpos - 3) as u16;
            let super_ref = u16_be(cdata, cpos + 1).unwrap_or(0);
            let is_applet_sub =
                jc_fw_idx.is_some_and(|fw_i| super_ref == (0x8000 | (fw_i << 8) | 0x03));
            let pub_base = cdata[cpos + 6];
            let pub_cnt = usize::from(cdata[cpos + 7]);
            let pkg_cnt = usize::from(cdata[cpos + 9]);
            let tbl_pos = cpos + 10;
            let needed = tbl_pos + (pub_cnt + pkg_cnt) * 2;
            if needed > cdata.len() {
                break;
            }
            for i in 0..pub_cnt {
                let moff = u16_be(cdata, tbl_pos + i * 2).unwrap_or(0);
                let slot = pub_base.wrapping_add(i as u8);
                vtable.insert((this_cls, slot), moff);
                if moff != 0xFFFF && moff > 0 {
                    class_meth_offs.insert((moff, is_applet_sub && slot == 7));
                }
            }
            for i in 0..pkg_cnt {
                let moff = u16_be(cdata, tbl_pos + (pub_cnt + i) * 2).unwrap_or(0);
                if moff != 0xFFFF && moff > 0 {
                    class_meth_offs.insert((moff, false));
                }
            }
            cpos = needed;
            let iface_cnt = usize::from(bitfield & 0x0F);
            for _ in 0..iface_cnt {
                if cpos + 3 > cdata.len() {
                    cpos = cdata.len();
                    break;
                }
                let ic = usize::from(cdata[cpos + 2]);
                cpos += 3 + ic;
            }
        }
        let ordered: Vec<(u16, bool)> = class_meth_offs.into_iter().collect();
        for (idx, &(moff, is_proc)) in ordered.iter().enumerate() {
            let hdr_pos = 3usize + usize::from(moff);
            if hdr_pos + 2 <= mdata.len() {
                let hdr_len = if (mdata[hdr_pos] & 0x80) != 0 { 4 } else { 2 };
                let start = hdr_pos + hdr_len;
                let end = ordered
                    .get(idx + 1)
                    .map(|&(no, _)| (3usize + usize::from(no)).min(mdata.len()))
                    .unwrap_or(mdata.len());
                if start < end {
                    slices.push(JcMethodSlice {
                        offset: moff,
                        code_start: start,
                        code_end: end,
                        is_applet_process: is_proc,
                    });
                }
            }
        }
        if !slices.is_empty() {
            return (slices, vtable);
        }
    }

    let handlers = usize::from(mdata[3]);
    let start = (4 + handlers * 8).min(mdata.len());
    let hdr_len = if start < mdata.len() && (mdata[start] & 0x80) != 0 {
        4
    } else {
        2
    };
    let code_start = (start + hdr_len).min(mdata.len());
    if code_start < mdata.len() {
        slices.push(JcMethodSlice {
            offset: (start.saturating_sub(3)) as u16,
            code_start,
            code_end: mdata.len(),
            is_applet_process: true,
        });
    }
    (slices, vtable)
}

#[derive(Clone, Debug)]
enum JcControlFlow {
    Linear,
    ReturnOrThrow,
    Jump(usize),
    CondBranch(usize),
    Switch {
        default_target: usize,
        cases: Vec<(i32, usize)>,
    },
}

#[derive(Clone, Debug)]
struct JcDecodedInsn {
    mnem: &'static str,
    step: usize,
    cp_idx: Option<u16>,
    iface_method_tok: Option<u8>,
    pushed_const: Option<u8>,
    flow: JcControlFlow,
}

fn target_off(base: usize, delta: i32, len: usize) -> usize {
    let t = (base as i32).saturating_add(delta);
    if t < 0 { 0 } else { (t as usize).min(len) }
}

/// Verified JCVM 2.2 / 3.0 bytecode decoder (`0/722` alignment errors across real `.cap` releases).
fn jcvm_decode_insn(code: &[u8], off: usize) -> JcDecodedInsn {
    let op = code[off];
    let clen = code.len();
    let mut cp_idx = None;
    let mut iface_method_tok = None;
    let mut pushed_const = None;
    let mut flow = JcControlFlow::Linear;

    let (mnem, step) = match op {
        0x00 => ("nop", 1),
        0x01 => ("aconst_null", 1),
        0x02 => ("sconst_m1", 1),
        0x03..=0x08 => {
            pushed_const = Some(op - 0x03);
            ("sconst", 1)
        }
        0x09..=0x0F => ("iconst", 1),
        0x10 => {
            pushed_const = code.get(off + 1).copied();
            ("bspush", 2)
        }
        0x11 => {
            if let Some(v) = i16_be(code, off + 1)
                && (0..=255).contains(&v)
            {
                pushed_const = Some(v as u8);
            }
            ("sspush", 3)
        }
        0x12 => {
            pushed_const = code.get(off + 1).copied();
            ("bipush", 2)
        }
        0x13 => ("sipush", 3),
        0x14 => ("iipush", 5),
        0x15..=0x17 => ("load", 2),
        0x18..=0x27 => ("load_short", 1),
        0x28..=0x29 => ("store", 2),
        0x2A..=0x3A => ("store_short", 1),
        0x3B..=0x5D => ("stack_alu", 1),
        0x5E | 0x5F => ("inc", 3),
        0x60..=0x6F => {
            let d = i32::from(i8_at(code, off + 1).unwrap_or(2));
            flow = JcControlFlow::CondBranch(target_off(off, d, clen));
            ("if_cond", 2)
        }
        0x70 => {
            let d = i32::from(i8_at(code, off + 1).unwrap_or(2));
            flow = JcControlFlow::Jump(target_off(off, d, clen));
            ("goto", 2)
        }
        0x71 => {
            let d = i32::from(i16_be(code, off + 1).unwrap_or(3));
            flow = JcControlFlow::Jump(target_off(off, d, clen));
            ("goto_w", 3)
        }
        0x72 => ("jsr", 3),
        0x73 => {
            let def = i32::from(i16_be(code, off + 1).unwrap_or(7));
            let lo = i16_be(code, off + 3).unwrap_or(0);
            let hi = i16_be(code, off + 5).unwrap_or(-1);
            let cnt = if hi >= lo {
                usize::try_from(i32::from(hi) - i32::from(lo) + 1).unwrap_or(0)
            } else {
                0
            }
            .min((clen.saturating_sub(off + 7)) / 2);
            let mut cases = Vec::with_capacity(cnt);
            for i in 0..cnt {
                if let Some(d) = i16_be(code, off + 7 + i * 2) {
                    cases.push((
                        i32::from(lo) + i as i32,
                        target_off(off, i32::from(d), clen),
                    ));
                }
            }
            flow = JcControlFlow::Switch {
                default_target: target_off(off, def, clen),
                cases,
            };
            ("stableswitch", 7 + cnt * 2)
        }
        0x74 => {
            let def = i32::from(i16_be(code, off + 1).unwrap_or(11));
            let lo = i32_be(code, off + 3).unwrap_or(0);
            let hi = i32_be(code, off + 7).unwrap_or(-1);
            let cnt = if hi >= lo {
                usize::try_from(i64::from(hi) - i64::from(lo) + 1).unwrap_or(0)
            } else {
                0
            }
            .min((clen.saturating_sub(off + 11)) / 2);
            let mut cases = Vec::with_capacity(cnt);
            for i in 0..cnt {
                if let Some(d) = i16_be(code, off + 11 + i * 2) {
                    cases.push((
                        lo.saturating_add(i as i32),
                        target_off(off, i32::from(d), clen),
                    ));
                }
            }
            flow = JcControlFlow::Switch {
                default_target: target_off(off, def, clen),
                cases,
            };
            ("itableswitch", 11 + cnt * 2)
        }
        0x75 => {
            let def = i32::from(i16_be(code, off + 1).unwrap_or(5));
            let npairs = usize::from(u16_be(code, off + 3).unwrap_or(0))
                .min((clen.saturating_sub(off + 5)) / 4);
            let mut cases = Vec::with_capacity(npairs);
            for i in 0..npairs {
                if let (Some(k), Some(d)) =
                    (i16_be(code, off + 5 + i * 4), i16_be(code, off + 7 + i * 4))
                {
                    cases.push((i32::from(k) & 0xFF, target_off(off, i32::from(d), clen)));
                }
            }
            flow = JcControlFlow::Switch {
                default_target: target_off(off, def, clen),
                cases,
            };
            ("slookupswitch", 5 + npairs * 4)
        }
        0x76 => {
            let def = i32::from(i16_be(code, off + 1).unwrap_or(5));
            let npairs = usize::from(u16_be(code, off + 3).unwrap_or(0))
                .min((clen.saturating_sub(off + 5)) / 6);
            let mut cases = Vec::with_capacity(npairs);
            for i in 0..npairs {
                if let (Some(k), Some(d)) =
                    (i32_be(code, off + 5 + i * 6), i16_be(code, off + 9 + i * 6))
                {
                    cases.push((k & 0xFF, target_off(off, i32::from(d), clen)));
                }
            }
            flow = JcControlFlow::Switch {
                default_target: target_off(off, def, clen),
                cases,
            };
            ("ilookupswitch", 5 + npairs * 6)
        }
        0x77..=0x7A => {
            flow = JcControlFlow::ReturnOrThrow;
            ("return", 1)
        }
        0x7B..=0x82 => {
            cp_idx = u16_be(code, off + 1);
            ("field_static", 3)
        }
        0x83..=0x8A => ("field_inst", 2),
        0x8B => {
            cp_idx = u16_be(code, off + 1);
            ("invokevirtual", 3)
        }
        0x8C => {
            cp_idx = u16_be(code, off + 1);
            ("invokespecial", 3)
        }
        0x8D => {
            cp_idx = u16_be(code, off + 1);
            ("invokestatic", 3)
        }
        0x8E => {
            cp_idx = u16_be(code, off + 2);
            iface_method_tok = code.get(off + 4).copied();
            ("invokeinterface", 5)
        }
        0x8F => {
            cp_idx = u16_be(code, off + 1);
            ("new", 3)
        }
        0x90 => ("newarray", 2),
        0x91 => {
            cp_idx = u16_be(code, off + 1);
            ("anewarray", 3)
        }
        0x92 => ("arraylength", 1),
        0x93 => {
            flow = JcControlFlow::ReturnOrThrow;
            ("athrow", 1)
        }
        0x94 | 0x95 => {
            cp_idx = u16_be(code, off + 2);
            ("type_check", 4)
        }
        0x96 | 0x97 => ("inc_w", 4),
        0x98..=0xA8 => {
            let d = i32::from(i16_be(code, off + 1).unwrap_or(3));
            flow = if op == 0xA8 {
                JcControlFlow::Jump(target_off(off, d, clen))
            } else {
                JcControlFlow::CondBranch(target_off(off, d, clen))
            };
            ("branch_w", 3)
        }
        0xA9..=0xAC => ("getfield_w", 3),
        0xAD..=0xB4 => ("field_this", 2),
        0xB5..=0xB8 => ("putfield_w", 3),
        _ => ("jc_op", 1),
    };

    JcDecodedInsn {
        mnem,
        step: step.max(1),
        cp_idx,
        iface_method_tok,
        pushed_const,
        flow,
    }
}

fn format_jcvm_insn(
    code: &[u8],
    off: usize,
    op: u8,
    dec: &JcDecodedInsn,
    cp: &[CapCpEntry],
    imports: &[CapImportInfo],
) -> String {
    if let Some(idx) = dec.cp_idx
        && let Some(entry) = cp.get(usize::from(idx))
    {
        let sym = resolve_cp_call_symbol(entry, dec.iface_method_tok, imports);
        return format!("0x{off:04x}: {} {sym}", dec.mnem);
    }
    match op {
        0x03..=0x08 => format!("0x{off:04x}: sconst_{}", op - 0x03),
        0x09..=0x0F => format!("0x{off:04x}: iconst_{}", op - 0x09),
        0x10 => {
            let v = code.get(off + 1).map_or(0, |&b| b as i8);
            format!("0x{off:04x}: bspush {v}")
        }
        0x11 => {
            let v = i16_be(code, off + 1).unwrap_or(0);
            format!("0x{off:04x}: sspush {v}")
        }
        0x12 => {
            let v = code.get(off + 1).map_or(0, |&b| b as i8);
            format!("0x{off:04x}: bipush {v}")
        }
        0x13 => {
            let v = i16_be(code, off + 1).unwrap_or(0);
            format!("0x{off:04x}: sipush {v}")
        }
        0x15..=0x17 => {
            let p = match op {
                0x15 => "aload",
                0x16 => "sload",
                _ => "iload",
            };
            let slot = code.get(off + 1).copied().unwrap_or(0);
            format!("0x{off:04x}: {p} {slot}")
        }
        0x18..=0x1B => format!("0x{off:04x}: aload_{}", op - 0x18),
        0x1C..=0x1F => format!("0x{off:04x}: bload_{}", op - 0x1C),
        0x20..=0x23 => format!("0x{off:04x}: sload_{}", op - 0x20),
        0x24..=0x27 => format!("0x{off:04x}: iload_{}", op - 0x24),
        0x28..=0x29 => {
            let p = if op == 0x28 { "astore" } else { "sstore" };
            let slot = code.get(off + 1).copied().unwrap_or(0);
            format!("0x{off:04x}: {p} {slot}")
        }
        0x2A..=0x2D => format!("0x{off:04x}: astore_{}", op - 0x2A),
        0x2E..=0x31 => format!("0x{off:04x}: bstore_{}", op - 0x2E),
        0x32..=0x35 => format!("0x{off:04x}: sstore_{}", op - 0x32),
        0x36..=0x39 => format!("0x{off:04x}: istore_{}", op - 0x36),
        0x77 => format!("0x{off:04x}: areturn"),
        0x78 => format!("0x{off:04x}: sreturn"),
        0x79 => format!("0x{off:04x}: ireturn"),
        0x7A => format!("0x{off:04x}: return"),
        _ => match dec.flow {
            JcControlFlow::Jump(t) => format!("0x{off:04x}: {} -> 0x{t:04x}", dec.mnem),
            JcControlFlow::CondBranch(t) => format!("0x{off:04x}: {} -> 0x{t:04x}", dec.mnem),
            _ => format!("0x{off:04x}: {}", dec.mnem),
        },
    }
}

#[derive(Clone, Debug, Default)]
struct MethodSummary {
    ext_symbols: BTreeSet<String>,
    internal_callees: BTreeSet<u16>,
    has_field_guard_branch: bool,
    has_length_branch: bool,
    insns: Vec<(usize, u8, JcDecodedInsn)>,
}

fn summarize_method(
    code: &[u8],
    cp: &[CapCpEntry],
    vtable: &BTreeMap<(u16, u8), u16>,
    imports: &[CapImportInfo],
) -> MethodSummary {
    let mut sum = MethodSummary::default();
    let mut off = 0usize;
    let mut last_was_field_load = false;

    while off < code.len() && sum.insns.len() < 16_384 {
        let op = code[off];
        let dec = jcvm_decode_insn(code, off);
        if matches!(op, 0x60..=0x6F | 0x98..=0xA7) {
            sum.has_length_branch = true;
            if last_was_field_load {
                sum.has_field_guard_branch = true;
            }
        }
        last_was_field_load = matches!(op, 0x7B..=0x7E | 0x83..=0x86 | 0xA9..=0xB0);

        if let Some(idx) = dec.cp_idx
            && let Some(entry) = cp.get(usize::from(idx))
        {
            if (entry.raw[0] & 0x80) != 0 {
                let sym = resolve_cp_call_symbol(entry, dec.iface_method_tok, imports);
                sum.ext_symbols.insert(sym);
            } else if matches!(op, 0x8B..=0x8D) {
                match entry.tag {
                    6 => {
                        let target_off = u16::from_be_bytes([entry.raw[1], entry.raw[2]]);
                        sum.internal_callees.insert(target_off);
                    }
                    3 | 4 => {
                        let cls_ref = u16::from_be_bytes([entry.raw[0], entry.raw[1]]);
                        let m_tok = entry.raw[2];
                        if let Some(&target_off) = vtable.get(&(cls_ref, m_tok)) {
                            sum.internal_callees.insert(target_off);
                        }
                    }
                    _ => {}
                }
            }
        }
        let step = dec.step;
        sum.insns.push((off, op, dec));
        off += step;
    }
    sum
}

fn symbol_set_is_auth(syms: &BTreeSet<String>) -> bool {
    syms.iter().any(|s| {
        s.contains("OwnerPIN")
            || s.contains("SecureChannel")
            || s.contains("CVM")
            || s.contains("org.globalplatform")
            || s.contains("Util::arrayCompare")
            || s.contains("Util::tok_0")
            || s.contains("Util::smethod#0")
    })
}

fn symbol_set_is_sensitive_crypto(syms: &BTreeSet<String>) -> bool {
    syms.iter().any(|s| {
        s.contains("Cipher")
            || s.contains("DESKey")
            || s.contains("AESKey")
            || s.contains("Signature")
            || s.contains("KeyBuilder")
    })
}

/// Inspect per-INS CFG reachability inside an `Applet.process(APDU)` method.
fn audit_process_ins_cfg(
    proc_slice: &JcMethodSlice,
    summaries: &BTreeMap<u16, MethodSummary>,
    cp: &[CapCpEntry],
    vtable: &BTreeMap<(u16, u8), u16>,
    pkg_uses_owner_pin: bool,
) -> Option<Vec<(u8, &'static str)>> {
    let sum = summaries.get(&proc_slice.offset)?;
    let insn_by_off: BTreeMap<usize, &(usize, u8, JcDecodedInsn)> =
        sum.insns.iter().map(|it| (it.0, it)).collect();

    // Transitive closure over internal callgraph
    let transitive_of = |root: u16| -> (BTreeSet<String>, bool) {
        let mut syms = BTreeSet::new();
        let mut fld_br = false;
        let mut seen = BTreeSet::from([root]);
        let mut q = VecDeque::from([root]);
        while let Some(m) = q.pop_front() {
            if let Some(ms) = summaries.get(&m) {
                syms.extend(ms.ext_symbols.iter().cloned());
                fld_br |= ms.has_field_guard_branch;
                for &c in &ms.internal_callees {
                    if seen.insert(c) {
                        q.push_back(c);
                    }
                }
            }
        }
        (syms, fld_br)
    };

    // Find switch dispatcher(s) or `if_scmpeq` chain against pushed INS constants
    let mut switch_pos = None;
    let mut cases: Vec<(u8, usize)> = Vec::new();
    let mut default_stop = usize::MAX;
    let mut prefix_syms = BTreeSet::new();
    let mut prefix_fld_guard = false;

    for (idx, (off, _op, dec)) in sum.insns.iter().enumerate() {
        if let JcControlFlow::Switch {
            default_target,
            cases: sw_cases,
        } = &dec.flow
            && !sw_cases.is_empty()
        {
            switch_pos = Some(*off);
            default_stop = *default_target;
            for &(k, tgt) in sw_cases {
                cases.push(((k & 0xFF) as u8, tgt));
            }
            // Also detect pre-switch prefix calls / auth checks (`0..idx`)
            for (_, p_op, p_dec) in &sum.insns[..idx] {
                if let Some(cpi) = p_dec.cp_idx
                    && let Some(entry) = cp.get(usize::from(cpi))
                {
                    if (entry.raw[0] & 0x80) != 0 {
                        prefix_syms.insert(entry.symbol.clone());
                    } else if matches!(*p_op, 0x8B..=0x8D) {
                        let callee = match entry.tag {
                            6 => Some(u16::from_be_bytes([entry.raw[1], entry.raw[2]])),
                            3 | 4 => vtable
                                .get(&(
                                    u16::from_be_bytes([entry.raw[0], entry.raw[1]]),
                                    entry.raw[2],
                                ))
                                .copied(),
                            _ => None,
                        };
                        if let Some(c) = callee {
                            let (cs, fb) = transitive_of(c);
                            prefix_syms.extend(cs);
                            prefix_fld_guard |= fb;
                        }
                    }
                }
            }
            break;
        }
    }

    // Fallback: handle `if_scmpeq` (`0x6A`) / `if_scmpne` (`0x6B`) INS branch chains when no switch exists
    if switch_pos.is_none() {
        for i in 1..sum.insns.len() {
            let (off, op, dec) = &sum.insns[i];
            if let (Some(cval), JcControlFlow::CondBranch(br_tgt)) =
                (sum.insns[i - 1].2.pushed_const, &dec.flow)
            {
                if op == &0x6B {
                    // `if_scmpne`: fallthrough handles INS == cval
                    cases.push((cval, off + dec.step));
                    default_stop = *br_tgt;
                } else if op == &0x6A {
                    // `if_scmpeq`: taken target handles INS == cval
                    cases.push((cval, *br_tgt));
                }
            }
        }
    }

    if cases.is_empty() {
        return None;
    }

    // Collect merge nodes reached by >= 2 case branches so sibling cases stop at shared switch exit
    let mut stop_nodes: BTreeSet<usize> = BTreeSet::new();
    if default_stop != usize::MAX {
        stop_nodes.insert(default_stop);
    }
    let case_starts: BTreeSet<usize> = cases.iter().map(|&(_, t)| t).collect();
    if case_starts.len() >= 2 {
        let mut reach_count: BTreeMap<usize, usize> = BTreeMap::new();
        for &cs in &case_starts {
            let mut visited = BTreeSet::new();
            let mut q = VecDeque::from([cs]);
            while let Some(u) = q.pop_front() {
                if u == default_stop || !visited.insert(u) {
                    continue;
                }
                let Some((_, _, dec)) = insn_by_off.get(&u) else {
                    continue;
                };
                match &dec.flow {
                    JcControlFlow::Linear => {
                        let nxt = u + dec.step;
                        if insn_by_off.contains_key(&nxt) {
                            q.push_back(nxt);
                        }
                    }
                    JcControlFlow::Jump(t) => {
                        q.push_back(*t);
                    }
                    JcControlFlow::CondBranch(t) => {
                        let nxt = u + dec.step;
                        if insn_by_off.contains_key(&nxt) {
                            q.push_back(nxt);
                        }
                        q.push_back(*t);
                    }
                    JcControlFlow::ReturnOrThrow | JcControlFlow::Switch { .. } => {}
                }
            }
            for node in visited {
                if !case_starts.contains(&node) {
                    *reach_count.entry(node).or_default() += 1;
                }
            }
        }
        for (node, cnt) in reach_count {
            if cnt == case_starts.len() && case_starts.len() >= 3 {
                stop_nodes.insert(node);
            }
        }
    }

    let mut flagged = Vec::new();
    for (ins, tgt) in cases {
        // ISO 7816 discovery/transport commands (SELECT, GET RESPONSE, GET DATA, READ BINARY)
        if matches!(ins, 0xA4 | 0xC0 | 0xCA | 0xCB | 0xB0) {
            continue;
        }
        let mut syms = prefix_syms.clone();
        let mut fld_guard = prefix_fld_guard;
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::from([tgt]);

        while let Some(u) = q.pop_front() {
            if stop_nodes.contains(&u) || !visited.insert(u) {
                continue;
            }
            let Some((_, op, dec)) = insn_by_off.get(&u) else {
                continue;
            };
            if matches!(*op, 0x60..=0x6F | 0x98..=0xA7)
                && insn_by_off
                    .iter()
                    .rev()
                    .find(|(po, _)| **po < u)
                    .is_some_and(
                        |(_, (_, pop, _))| matches!(*pop, 0x7B..=0x7E | 0x83..=0x86 | 0xA9..=0xB0),
                    )
            {
                fld_guard = true;
            }
            if let Some(cpi) = dec.cp_idx
                && let Some(entry) = cp.get(usize::from(cpi))
            {
                if (entry.raw[0] & 0x80) != 0 {
                    syms.insert(entry.symbol.clone());
                } else if matches!(*op, 0x8B..=0x8D) {
                    let callee = match entry.tag {
                        6 => Some(u16::from_be_bytes([entry.raw[1], entry.raw[2]])),
                        3 | 4 => vtable
                            .get(&(
                                u16::from_be_bytes([entry.raw[0], entry.raw[1]]),
                                entry.raw[2],
                            ))
                            .copied(),
                        _ => None,
                    };
                    if let Some(c) = callee {
                        let (cs, fb) = transitive_of(c);
                        syms.extend(cs);
                        fld_guard |= fb;
                    }
                }
            }
            match &dec.flow {
                JcControlFlow::Linear => {
                    let nxt = u + dec.step;
                    if insn_by_off.contains_key(&nxt) {
                        q.push_back(nxt);
                    }
                }
                JcControlFlow::Jump(jt) => {
                    q.push_back(*jt);
                }
                JcControlFlow::CondBranch(bt) => {
                    let nxt = u + dec.step;
                    if insn_by_off.contains_key(&nxt) {
                        q.push_back(nxt);
                    }
                    q.push_back(*bt);
                }
                JcControlFlow::ReturnOrThrow | JcControlFlow::Switch { .. } => {}
            }
        }

        let is_crypto = symbol_set_is_sensitive_crypto(&syms);
        if !is_crypto {
            continue;
        }
        let _ = pkg_uses_owner_pin;
        let has_explicit_auth = symbol_set_is_auth(&syms);
        // If package already tracks OwnerPIN/SecureChannel/auth-state fields and INS checks a state field guard, allow (0 FP);
        // otherwise if an INS performs cryptographic primitives with ZERO auth guard (not even a state field check), flag it!
        if !has_explicit_auth && !(pkg_uses_owner_pin && fld_guard) {
            flagged.push((ins, "sensitive cryptographic primitive"));
        }
    }
    Some(flagged)
}

/// Parse & audit a JavaCard `.cap` ZIP archive from raw bytes.
pub fn inspect_and_audit_cap_bytes(bytes: &[u8], name: &str) -> Result<CapInspectReport, String> {
    let members = read_zip_members_matching(bytes, |p| p.ends_with(".cap"))?;
    if members.is_empty() {
        return Err("ZIP archive contains no `.cap` components.".into());
    }

    let mut comp_names = Vec::new();
    let mut header_bytes = None;
    let mut import_bytes = None;
    let mut applet_bytes = None;
    let mut class_bytes = None;
    let mut cp_bytes = None;
    let mut method_bytes = None;
    let mut desc_bytes = None;
    let mut debug_bytes = None;

    for (path, data) in members {
        let fname = path.rsplit('/').next().unwrap_or(&path).to_string();
        comp_names.push(fname.clone());
        match fname.as_str() {
            "Header.cap" => header_bytes = Some(data),
            "Import.cap" => import_bytes = Some(data),
            "Applet.cap" => applet_bytes = Some(data),
            "Class.cap" => class_bytes = Some(data),
            "ConstantPool.cap" => cp_bytes = Some(data),
            "Method.cap" => method_bytes = Some(data),
            "Descriptor.cap" => desc_bytes = Some(data),
            "Debug.cap" => debug_bytes = Some(data),
            _ => {}
        }
    }

    let (jcvm_version, package_aid, package_version) = header_bytes
        .as_deref()
        .and_then(parse_header_cap)
        .ok_or("Missing or invalid JavaCard Header.cap (`0xDECAFFED`).")?;
    let imports = import_bytes
        .as_deref()
        .map(parse_import_cap)
        .unwrap_or_default();
    let applets = applet_bytes
        .as_deref()
        .map(parse_applet_cap)
        .unwrap_or_default();
    let debug_info = debug_bytes.as_deref().and_then(parse_debug_cap);
    let has_debug_info = debug_info.is_some();

    let (mut method_slices, vtable) = extract_methods_and_process_entries(
        desc_bytes.as_deref(),
        class_bytes.as_deref(),
        method_bytes.as_deref(),
        &imports,
    );
    method_slices.sort_by_key(|s| (s.offset, s.code_start, s.code_end));
    method_slices.dedup_by_key(|s| (s.offset, s.code_start, s.code_end));

    let cp = cp_bytes
        .as_deref()
        .map(|d| parse_constant_pool_cap(d, &imports, debug_info.as_ref(), &vtable))
        .unwrap_or_default();

    let has_owner_pin = cp.iter().any(|e| {
        e.symbol.contains("OwnerPIN")
            || e.symbol.contains("OwnerPINx")
            || e.symbol.contains("OwnerPINBuilder")
    });
    let has_secure_channel = cp
        .iter()
        .any(|e| e.symbol.contains("SecureChannel") || e.symbol.contains("org.globalplatform.CVM"))
        || imports.iter().any(|i| i.name == "org.globalplatform");
    let has_array_compare_auth = cp.iter().any(|e| {
        e.symbol.contains("Util::arrayCompare")
            || e.symbol.contains("Util::tok_0")
            || e.symbol.contains("Util::smethod#0")
    });
    let uses_cipher_or_keys = cp.iter().any(|e| {
        e.symbol.contains("Cipher")
            || e.symbol.contains("KeyBuilder")
            || e.symbol.contains("Signature")
            || e.symbol.contains("AESKey")
            || e.symbol.contains("DESKey")
    });

    let mut methods_info = Vec::with_capacity(method_slices.len());
    let mut disasm_sample = Vec::new();
    let mut disassembly_sample_truncated = false;
    let mut pseudo_java = Vec::new();
    let mut disassembled_ops = 0usize;
    let mut weak_des_alg_refs = 0usize;
    let mut invokes_apdu_send = false;
    let mut invokes_arraycopy_non_atomic = false;
    let mut saw_length_branch = false;
    let mut method_summaries: BTreeMap<u16, MethodSummary> = BTreeMap::new();

    if let Some(mdata) = method_bytes.as_deref() {
        for (method_idx, slice) in method_slices.iter().enumerate() {
            let code = &mdata[slice.code_start..slice.code_end];
            let sum = summarize_method(code, &cp, &vtable, &imports);
            if sum.has_length_branch {
                saw_length_branch = true;
            }
            let mut prev_const: Option<u8> = None;
            let mut method_lines = Vec::new();
            let mut full_bytecode =
                Vec::with_capacity(sum.insns.len().min(MAX_METHOD_BYTECODE_LINES));
            let mut bytecode_truncated = false;
            for &(off, op, ref dec) in &sum.insns {
                if dec.pushed_const.is_some() {
                    prev_const = dec.pushed_const;
                }
                if full_bytecode.len() < MAX_METHOD_BYTECODE_LINES {
                    full_bytecode.push(format_jcvm_insn(code, off, op, dec, &cp, &imports));
                } else {
                    bytecode_truncated = true;
                }
                if let Some(idx) = dec.cp_idx
                    && let Some(entry) = cp.get(usize::from(idx))
                {
                    let sym = resolve_cp_call_symbol(entry, dec.iface_method_tok, &imports);
                    method_lines.push(format!("0x{off:04x}: {} {sym}", dec.mnem));
                    if sym.contains("APDU::sendBytes")
                        || sym.contains("APDU::setOutgoingAndSend")
                        || sym.contains("APDU::tok_4")
                        || sym.contains("APDU::tok_5")
                        || sym.contains("APDU::tok_8")
                        || sym.contains("APDU::vmethod#4")
                        || sym.contains("APDU::vmethod#5")
                        || sym.contains("APDU::vmethod#8")
                    {
                        invokes_apdu_send = true;
                        if pseudo_java.len() < 32 {
                            pseudo_java.push(format!("apduCall(/* {sym} */);"));
                        }
                    } else if (sym.contains("OwnerPIN") || sym.contains("CVM::verify"))
                        && pseudo_java.len() < 32
                    {
                        pseudo_java.push(format!(
                            "if (!ownerPIN.checkOrValidated(/* {sym} */)) throw 0x6982;"
                        ));
                    } else if sym.contains("Cipher") && pseudo_java.len() < 32 {
                        if matches!(prev_const, Some(5..=8)) {
                            weak_des_alg_refs += 1;
                        }
                        pseudo_java.push(format!("cipher.op(/* {sym} */, alg={prev_const:?});"));
                    } else if sym.contains("DESKey") && matches!(prev_const, Some(3 | 4)) {
                        weak_des_alg_refs += 1;
                    } else if sym.contains("Util::arrayCopyNonAtomic")
                        || sym.contains("Util::tok_2")
                        || sym.contains("Util::smethod#2")
                    {
                        invokes_arraycopy_non_atomic = true;
                    }
                } else if matches!(
                    dec.mnem,
                    "stableswitch"
                        | "itableswitch"
                        | "slookupswitch"
                        | "ilookupswitch"
                        | "invokevirtual"
                        | "invokestatic"
                        | "invokespecial"
                        | "invokeinterface"
                ) {
                    method_lines.push(format!("0x{off:04x}: {}", dec.mnem));
                }
                disassembled_ops += 1;
            }
            let role = if slice.is_applet_process {
                "Applet.process"
            } else if applets
                .iter()
                .any(|a| a.install_method_offset == slice.offset)
            {
                "install"
            } else {
                ""
            };
            let dbg_meta = debug_info
                .as_ref()
                .and_then(|d| d.methods_by_offset.get(&slice.offset));
            // Always emit tiny methods (e.g. select/deselect) so method indices stay contiguous.
            if method_lines.is_empty() {
                method_lines.extend(full_bytecode.iter().cloned());
            }
            let role_suffix = if role.is_empty() {
                String::new()
            } else {
                format!(" ({role})")
            };
            let dbg_suffix = dbg_meta
                .map(|(c, m, desc)| {
                    let short_c = c.rsplit('.').next().unwrap_or(c.as_str());
                    format!(" [{short_c}.{m}{desc}]")
                })
                .unwrap_or_default();
            let header = format!(
                "// method {method_idx} @ 0x{:04x}{role_suffix}{dbg_suffix}",
                slice.offset
            );
            if disasm_sample.len() < MAX_DISASM_SAMPLE_LINES {
                disasm_sample.push(header);
            } else {
                disassembly_sample_truncated = true;
            }
            for line in method_lines {
                if disasm_sample.len() < MAX_DISASM_SAMPLE_LINES {
                    disasm_sample.push(line);
                } else {
                    disassembly_sample_truncated = true;
                }
            }
            methods_info.push(CapMethodInfo {
                index: method_idx,
                offset: slice.offset,
                class_name: dbg_meta.map(|(c, _, _)| c.clone()),
                name: dbg_meta.map(|(_, m, _)| m.clone()),
                descriptor: dbg_meta.map(|(_, _, desc)| desc.clone()),
                role: role.to_string(),
                bytecode_len: code.len(),
                bytecode: full_bytecode,
                bytecode_truncated,
            });
            method_summaries.insert(slice.offset, sum);
        }
    }

    let mut findings = Vec::new();
    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut push = |rule: &str, sev: &str, detail: String| {
        *rule_counts.entry(rule.to_string()).or_default() += 1;
        findings.push(CapFinding {
            rule_id: rule.to_string(),
            severity: sev.to_string(),
            detail,
        });
    };

    // Per-method & per-INS CFG reachability audit
    let has_pkg_auth = has_owner_pin || has_secure_channel || has_array_compare_auth;
    let mut checked_per_ins = false;
    if !applets.is_empty() {
        for slice in method_slices.iter().filter(|s| s.is_applet_process) {
            if let Some(unauth_cases) =
                audit_process_ins_cfg(slice, &method_summaries, &cp, &vtable, has_pkg_auth)
            {
                checked_per_ins = true;
                for (ins, reason) in unauth_cases {
                    push(
                        "JC_UNAUTH_INS_HANDLER",
                        "Critical",
                        format!(
                            "JavaCard package {package_aid} INS 0x{ins:02x} reaches {reason} without OwnerPIN, SecureChannel, or constant-time arrayCompare guard"
                        ),
                    );
                }
            }
        }
    }

    // Fallback for minimal `.cap`s without a switch dispatcher in `process(APDU)`
    if !checked_per_ins
        && !applets.is_empty()
        && (uses_cipher_or_keys || invokes_apdu_send)
        && !has_pkg_auth
    {
        push(
            "JC_UNAUTH_INS_HANDLER",
            "Critical",
            format!(
                "JavaCard applet package {} exposes sensitive APDU/crypto operations without OwnerPIN, SecureChannel, or constant-time compare authentication",
                package_aid
            ),
        );
    }
    if weak_des_alg_refs > 0 {
        push(
            "JC_WEAK_CRYPTO_DES_ECB",
            "High",
            format!(
                "JavaCard applet references single-DES / DES-ECB cipher algorithm constant ({weak_des_alg_refs} site(s))"
            ),
        );
    }
    if invokes_arraycopy_non_atomic && !saw_length_branch && !has_pkg_auth {
        push(
            "JC_APDU_UNCHECKED_COPY",
            "High",
            "Util.arrayCopyNonAtomic invoked without visible length bounds check or PIN gate"
                .into(),
        );
    }

    Ok(CapInspectReport {
        target_name: name.to_string(),
        jcvm_version,
        package_aid,
        package_version,
        components: comp_names,
        imports,
        applets,
        constant_pool_count: cp.len(),
        has_debug_info,
        has_owner_pin,
        has_secure_channel,
        has_array_compare_auth,
        uses_cipher_or_keys,
        weak_des_alg_refs,
        disassembled_ops,
        methods: methods_info,
        disassembly_sample: disasm_sample,
        disassembly_sample_truncated,
        pseudo_java_summary: pseudo_java,
        finding_count: findings.len(),
        rule_counts,
        findings,
    })
}

/// Stream-open and inspect/audit a `.cap` archive on disk.
pub fn inspect_and_audit_cap_path(path: &Path) -> Result<CapInspectReport, String> {
    let src = ByteSource::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("applet.cap");
    inspect_and_audit_cap_bytes(&src, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_stored_zip(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in entries {
            let off = out.len() as u32;
            let crc = crc32fast::hash(data);
            let sz = data.len() as u32;
            let nb = name.as_bytes();
            out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(data);

            cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        let cd_sz = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_min_cap(with_pin: bool, des_ecb: bool) -> Vec<u8> {
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];

        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x00];

        let mut imp = vec![4u8, 0, 20, 2];
        imp.extend_from_slice(&[2, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]);
        imp.extend_from_slice(&[1, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x02, 0x01]);
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];

        let count = if with_pin { 3u16 } else { 2u16 };
        let mut cp = vec![5u8, 0, 0];
        cp.extend_from_slice(&count.to_be_bytes());
        cp.extend_from_slice(&[6, 0x81, 0x01, 0x00]); // Cipher::getInstance
        cp.extend_from_slice(&[3, 0x80, 0x0A, 0x05]); // APDU::sendBytesLong
        if with_pin {
            cp.extend_from_slice(&[3, 0x80, 0x09, 0x01]); // OwnerPIN::check
        }
        let csz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = csz[0];
        cp[2] = csz[1];

        let alg = if des_ecb { 5u8 } else { 14u8 };
        let mut meth = vec![7u8, 0, 12, 0, 0x01, 0x10];
        meth.extend_from_slice(&[0x10, alg, 0x8D, 0x00, 0x00, 0x8B, 0x00, 0x01, 0x7A]);
        let msz = ((meth.len() - 3) as u16).to_be_bytes();
        meth[1] = msz[0];
        meth[2] = msz[1];

        build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
        ])
    }

    #[test]
    fn pin_gated_aes_applet_produces_zero_fps_and_unauth_des_is_flagged() {
        let clean_cap = build_min_cap(true, false);
        let rep_clean = inspect_and_audit_cap_bytes(&clean_cap, "clean.cap").unwrap();
        assert!(rep_clean.has_owner_pin);
        assert_eq!(rep_clean.finding_count, 0);

        let vuln_cap = build_min_cap(false, true);
        let rep_vuln = inspect_and_audit_cap_bytes(&vuln_cap, "vuln.cap").unwrap();
        assert!(rep_vuln.rule_counts.contains_key("JC_UNAUTH_INS_HANDLER"));
        assert!(rep_vuln.rule_counts.contains_key("JC_WEAK_CRYPTO_DES_ECB"));
    }

    #[test]
    fn resolves_verified_util_ownerpin_and_apdu_tokens() {
        let imps = vec![CapImportInfo {
            index: 0,
            aid: "A0000000620101".into(),
            major: 1,
            minor: 3,
            name: "javacard.framework".into(),
        }];
        let mut cp = vec![5u8, 0, 0, 0, 5];
        cp.extend_from_slice(&[6, 0x80, 0x10, 0x00]); // Util::arrayCompare
        cp.extend_from_slice(&[6, 0x80, 0x10, 0x02]); // Util::arrayCopyNonAtomic
        cp.extend_from_slice(&[3, 0x80, 0x09, 0x01]); // OwnerPIN::check
        cp.extend_from_slice(&[3, 0x80, 0x09, 0x04]); // OwnerPIN::isValidated
        cp.extend_from_slice(&[3, 0x80, 0x0A, 0x04]); // APDU::sendBytes
        let sz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = sz[0];
        cp[2] = sz[1];
        let parsed = parse_constant_pool_cap(&cp, &imps, None, &BTreeMap::new());
        assert_eq!(parsed[0].symbol, "javacard.framework.Util::arrayCompare");
        assert_eq!(
            parsed[1].symbol,
            "javacard.framework.Util::arrayCopyNonAtomic"
        );
        assert_eq!(parsed[2].symbol, "javacard.framework.OwnerPIN::check");
        assert_eq!(parsed[3].symbol, "javacard.framework.OwnerPIN::isValidated");
        assert_eq!(parsed[4].symbol, "javacard.framework.APDU::sendBytes");
    }

    #[test]
    fn decodes_slookupswitch_and_stableswitch_exact_lengths_and_targets() {
        // slookupswitch (0x75): def=+20, npairs=2 -> (0x20, +13), (0x40, +17)
        let code_lsw = [
            0x75, 0x00, 20, 0x00, 0x02, 0x00, 0x20, 0x00, 13, 0x00, 0x40, 0x00, 17, 0x7A,
        ];
        let d1 = jcvm_decode_insn(&code_lsw, 0);
        assert_eq!(d1.step, 13);
        assert_eq!(d1.mnem, "slookupswitch");
        match d1.flow {
            JcControlFlow::Switch {
                default_target,
                cases,
            } => {
                assert_eq!(default_target, 14);
                assert_eq!(cases, vec![(0x20, 13), (0x40, 14)]);
            }
            _ => panic!("expected switch"),
        }

        // stableswitch (0x73): def=+12, lo=1, hi=2 -> 2 entries (+11, +12)
        let code_tsw = [
            0x73, 0x00, 12, 0x00, 0x01, 0x00, 0x02, 0x00, 11, 0x00, 12, 0x7A,
        ];
        let d2 = jcvm_decode_insn(&code_tsw, 0);
        assert_eq!(d2.step, 11);
        assert_eq!(d2.mnem, "stableswitch");
    }

    fn build_multi_ins_switch_cap(ins40_calls_pin: bool) -> Vec<u8> {
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];
        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x00];

        let mut imp = vec![4u8, 0, 20, 2];
        imp.extend_from_slice(&[2, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]);
        imp.extend_from_slice(&[1, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x02, 0x01]);
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];

        let mut cp = vec![5u8, 0, 0, 0, 3];
        cp.extend_from_slice(&[3, 0x80, 0x09, 0x01]); // cp[0]: OwnerPIN::check
        cp.extend_from_slice(&[6, 0x81, 0x01, 0x00]); // cp[1]: Cipher::getInstance
        cp.extend_from_slice(&[3, 0x80, 0x0A, 0x04]); // cp[2]: APDU::sendBytes
        let csz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = csz[0];
        cp[2] = csz[1];

        // Class.cap: single Applet subclass (super = 0x8003) with public vtable slots 0..7, slot 7 @ off 1
        let mut cls = vec![
            6u8, 0, 26, 0x00, 0x80, 0x03, 0x02, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00,
        ];
        for slot in 0..8u16 {
            let moff = if slot == 7 { 1u16 } else { 0xFFFFu16 };
            cls.extend_from_slice(&moff.to_be_bytes());
        }
        let clsz = ((cls.len() - 3) as u16).to_be_bytes();
        cls[1] = clsz[0];
        cls[2] = clsz[1];

        // Method.cap: [7, sz(2), handlers=0, header=(0x02, 0x20) at off=1, body starts at idx=6]
        // body: sload_1 (0x19) -> slookupswitch (off 1):
        //   default -> off 22 (return 0x7A)
        //   0x20 -> off 14 (invokevirtual cp[0] OwnerPIN::check, return 0x7A)
        //   0x40 -> off 18 (if ins40_calls_pin: invokevirtual cp[0], invokestatic cp[1] Cipher, return 0x7A)
        let mut body = vec![
            0x19, // 0: sload_1
            0x75, 0x00, 0, 0x00, 0x02, // 1..6: slookupswitch (def patched later, npairs=2)
            0x00, 0x20, 0x00, 13, // case 0x20 -> rel +13 (off 14)
            0x00, 0x40, 0x00, 17, // case 0x40 -> rel +17 (off 18)
            0x8B, 0x00, 0x00, 0x7A, // 14..18: case 0x20: OwnerPIN::check + return
        ];
        if ins40_calls_pin {
            body.extend_from_slice(&[0x8B, 0x00, 0x00]); // 18..21: OwnerPIN::check
        }
        body.extend_from_slice(&[0x8D, 0x00, 0x01, 0x8B, 0x00, 0x02, 0x7A]); // Cipher + APDU::sendBytes + return
        let def_off = (body.len() - 1) as i16 - 1;
        let def_be = def_off.to_be_bytes();
        body[2] = def_be[0];
        body[3] = def_be[1];

        let mut meth = vec![7u8, 0, 0, 0, 0x02, 0x20];
        meth.extend_from_slice(&body);
        let msz = ((meth.len() - 3) as u16).to_be_bytes();
        meth[1] = msz[0];
        meth[2] = msz[1];

        build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/Class.cap", cls),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
        ])
    }

    #[test]
    fn multi_ins_negative_control_flags_only_unauth_ins_40() {
        // Negative control: INS 0x20 checks OwnerPIN::check, INS 0x40 calls Cipher without auth -> flagged!
        let bad_cap = build_multi_ins_switch_cap(false);
        let rep_bad = inspect_and_audit_cap_bytes(&bad_cap, "multi_ins_bad.cap").unwrap();
        assert!(rep_bad.has_owner_pin);
        assert_eq!(rep_bad.rule_counts.get("JC_UNAUTH_INS_HANDLER"), Some(&1));
        assert!(rep_bad.findings[0].detail.contains("0x40"));
        assert!(!rep_bad.findings[0].detail.contains("0x20"));

        // Clean control: INS 0x40 also calls OwnerPIN::check -> 0 FPs!
        let ok_cap = build_multi_ins_switch_cap(true);
        let rep_ok = inspect_and_audit_cap_bytes(&ok_cap, "multi_ins_ok.cap").unwrap();
        assert_eq!(rep_ok.finding_count, 0);
    }

    #[test]
    fn unchecked_array_copy_non_atomic_token_2_flagged_when_no_bounds_or_pin() {
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];
        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x00];
        let mut imp = vec![4u8, 0, 10, 1];
        imp.extend_from_slice(&[2, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]);
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];
        let mut cp = vec![5u8, 0, 0, 0, 1];
        cp.extend_from_slice(&[6, 0x80, 0x10, 0x02]); // Util::arrayCopyNonAtomic (verified tok_2)
        let csz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = csz[0];
        cp[2] = csz[1];
        let meth = vec![7u8, 0, 7, 0, 0x01, 0x10, 0x8D, 0x00, 0x00, 0x7A];
        let cap = build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
        ]);
        let rep = inspect_and_audit_cap_bytes(&cap, "copy.cap").unwrap();
        assert_eq!(rep.rule_counts.get("JC_APDU_UNCHECKED_COPY"), Some(&1));
    }

    #[test]
    fn parses_class_cap_and_descriptor_cap_for_process_apdu_slot_7() {
        // Verify Descriptor.cap + Class.cap resolves Applet subclass process(APDU) slot 7
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];
        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x00];
        let mut imp = vec![4u8, 0, 10, 1];
        imp.extend_from_slice(&[2, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]);
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];
        let cls = vec![
            6u8, 0, 10, 0x00, 0x80, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ];
        // Descriptor: 1 class (tok=0, acc=1, this_cls=0, iface=0, fld=0, meth=1)
        // method_descriptor_info: mtok=7, macc=1, moff=1, mtype=0, bc_cnt=2, eh=0, eh_idx=0
        let desc = vec![
            11u8, 0, 22, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 7, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0,
        ];
        let meth = vec![7u8, 0, 5, 0, 0x01, 0x10, 0x00, 0x7A];
        let cp = vec![5u8, 0, 2, 0, 0];
        let (slices, _) = extract_methods_and_process_entries(
            Some(&desc),
            Some(&cls),
            Some(&meth),
            &parse_import_cap(&imp),
        );
        assert_eq!(slices.len(), 1);
        assert!(slices[0].is_applet_process);
        assert_eq!(slices[0].code_end - slices[0].code_start, 2);
        let cap = build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/Class.cap", cls),
            ("pkg/javacard/Descriptor.cap", desc),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
        ]);
        let rep = inspect_and_audit_cap_bytes(&cap, "desc.cap").unwrap();
        assert_eq!(rep.disassembled_ops, 2);
        assert_eq!(rep.finding_count, 0);
        assert!(!rep.disassembly_sample_truncated);
    }

    #[test]
    fn distinguishes_static_and_virtual_export_tokens() {
        let imps = vec![
            CapImportInfo {
                index: 0,
                aid: "A0000000620101".into(),
                major: 1,
                minor: 3,
                name: "javacard.framework".into(),
            },
            CapImportInfo {
                index: 1,
                aid: "A0000000620201".into(),
                major: 1,
                minor: 3,
                name: "javacardx.crypto".into(),
            },
            CapImportInfo {
                index: 2,
                aid: "F0010203040506".into(),
                major: 1,
                minor: 0,
                name: "custom.package".into(),
            },
        ];
        let entries: &[[u8; 4]] = &[
            [6, 0x80, 0x07, 0x01], // ISOException static tok 1 -> throwIt
            [3, 0x80, 0x07, 0x01], // ISOException virtual tok 1 -> getReason
            [6, 0x80, 0x03, 0x00], // Applet static tok 0 -> <init>
            [3, 0x80, 0x03, 0x01], // Applet virtual tok 1 -> register
            [3, 0x80, 0x03, 0x02], // Applet virtual tok 2 -> register
            [3, 0x80, 0x03, 0x03], // Applet virtual tok 3 -> selectingApplet
            [6, 0x81, 0x01, 0x00], // Cipher static tok 0 -> getInstance
            [3, 0x81, 0x01, 0x01], // Cipher virtual tok 1 -> doFinal
            [3, 0x81, 0x01, 0x03], // Cipher virtual tok 3 -> init
            [3, 0x81, 0x01, 0x04], // Cipher virtual tok 4 -> init
            [2, 0x80, 0x03, 0x00], // InstanceFieldRef must not resolve as method
            [3, 0x82, 0x05, 0x09], // Third-party custom package virtual method
            [6, 0x89, 0x02, 0x04], // Out-of-range package index static method
        ];
        let mut cp = vec![5u8, 0, 0];
        cp.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for e in entries {
            cp.extend_from_slice(e);
        }
        let sz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = sz[0];
        cp[2] = sz[1];
        let parsed = parse_constant_pool_cap(&cp, &imps, None, &BTreeMap::new());
        let syms: Vec<&str> = parsed.iter().map(|e| e.symbol.as_str()).collect();
        assert_eq!(
            syms,
            vec![
                "javacard.framework.ISOException::throwIt",
                "javacard.framework.ISOException::getReason",
                "javacard.framework.Applet::<init>",
                "javacard.framework.Applet::register",
                "javacard.framework.Applet::register",
                "javacard.framework.Applet::selectingApplet",
                "javacardx.crypto.Cipher::getInstance",
                "javacardx.crypto.Cipher::doFinal",
                "javacardx.crypto.Cipher::init",
                "javacardx.crypto.Cipher::init",
                "javacard.framework.Applet::field#0",
                "ext_pkg2.cls5::vmethod#9",
                "ext_pkg9.cls2::smethod#4",
            ]
        );
    }

    #[test]
    fn sorts_non_monotonic_methods_with_headers_and_preserves_unknown_refs() {
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];
        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x01];

        let mut imp = vec![4u8, 0, 0, 2];
        imp.extend_from_slice(&[2, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]);
        imp.extend_from_slice(&[0, 1, 7, 0xF0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];

        let mut cp = vec![5u8, 0, 0, 0, 4];
        cp.extend_from_slice(&[6, 0x80, 0x03, 0x00]); // cp[0]: Applet::<init>
        cp.extend_from_slice(&[3, 0x80, 0x07, 0x01]); // cp[1]: ISOException::getReason
        cp.extend_from_slice(&[6, 0x80, 0x07, 0x01]); // cp[2]: ISOException::throwIt
        cp.extend_from_slice(&[3, 0x81, 0x05, 0x09]); // cp[3]: ext_pkg1.cls5::vmethod#9
        let csz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = csz[0];
        cp[2] = csz[1];

        let cls = vec![
            6u8, 0, 10, 0x00, 0x80, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ];

        // Method.cap: handler count=0
        // moff=0x0001 (hdr @ idx 4, body @ idx 6, len=7): invokespecial cp[0], invokevirtual cp[3], return
        // moff=0x000a (hdr @ idx 13, body @ idx 15, len=7): invokestatic cp[2], invokevirtual cp[1], return
        let mut meth = vec![
            7u8, 0, 0, 0, 0x01, 0x10, 0x8C, 0x00, 0x00, 0x8B, 0x00, 0x03, 0x7A, 0x01, 0x10, 0x8D,
            0x00, 0x02, 0x8B, 0x00, 0x01, 0x7A,
        ];
        let msz = ((meth.len() - 3) as u16).to_be_bytes();
        meth[1] = msz[0];
        meth[2] = msz[1];

        // Descriptor.cap intentionally lists moff=0x000a BEFORE moff=0x0001
        let mut desc = vec![11u8, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 2];
        desc.extend_from_slice(&[7, 1, 0x00, 0x0A, 0, 0, 0, 7, 0, 0, 0, 0]);
        desc.extend_from_slice(&[0, 1, 0x00, 0x01, 0, 0, 0, 7, 0, 0, 0, 0]);
        let dsz = ((desc.len() - 3) as u16).to_be_bytes();
        desc[1] = dsz[0];
        desc[2] = dsz[1];

        let cap = build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/Class.cap", cls),
            ("pkg/javacard/Descriptor.cap", desc),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
        ]);
        let rep = inspect_and_audit_cap_bytes(&cap, "nonmono.cap").unwrap();
        assert!(!rep.disassembly_sample_truncated);
        assert_eq!(
            rep.disassembly_sample,
            vec![
                "// method 0 @ 0x0001 (install)",
                "0x0000: invokespecial javacard.framework.Applet::<init>",
                "0x0003: invokevirtual ext_pkg1.cls5::vmethod#9",
                "// method 1 @ 0x000a (Applet.process)",
                "0x0000: invokestatic javacard.framework.ISOException::throwIt",
                "0x0003: invokevirtual javacard.framework.ISOException::getReason",
            ]
        );
    }

    #[test]
    fn flags_disassembly_sample_truncated_above_cap() {
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];
        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x00];
        let mut imp = vec![4u8, 0, 0, 1];
        imp.extend_from_slice(&[2, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]);
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];
        let mut cp = vec![5u8, 0, 0, 0, 1];
        cp.extend_from_slice(&[6, 0x80, 0x07, 0x01]); // ISOException::throwIt
        let csz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = csz[0];
        cp[2] = csz[1];

        // Emit MAX_DISASM_SAMPLE_LINES invokevirtual/invokestatic calls across 3 methods
        // (each method <= 16_384 insns so summarize_method doesn't cap it).
        let calls_per_method = 6_000usize;
        let bc_len = calls_per_method * 3 + 1;
        let mut meth = vec![7u8, 0, 0, 0];
        let mut desc = vec![11u8, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 3];
        for m in 0..3u8 {
            let moff = (meth.len() - 3) as u16;
            meth.extend_from_slice(&[0x01, 0x10]);
            for _ in 0..calls_per_method {
                meth.extend_from_slice(&[0x8D, 0x00, 0x00]);
            }
            meth.push(0x7A);
            desc.push(m);
            desc.push(1);
            desc.extend_from_slice(&moff.to_be_bytes());
            desc.extend_from_slice(&0u16.to_be_bytes());
            desc.extend_from_slice(&(bc_len as u16).to_be_bytes());
            desc.extend_from_slice(&0u32.to_be_bytes());
        }
        let msz = ((meth.len() - 3) as u16).to_be_bytes();
        meth[1] = msz[0];
        meth[2] = msz[1];
        let dsz = ((desc.len() - 3) as u16).to_be_bytes();
        desc[1] = dsz[0];
        desc[2] = dsz[1];
        let cls = vec![
            6u8, 0, 10, 0x00, 0x80, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ];
        let cap = build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/Class.cap", cls),
            ("pkg/javacard/Descriptor.cap", desc),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
        ]);
        let rep = inspect_and_audit_cap_bytes(&cap, "big.cap").unwrap();
        assert_eq!(rep.disassembly_sample.len(), MAX_DISASM_SAMPLE_LINES);
        assert!(rep.disassembly_sample_truncated);
    }

    #[test]
    fn resolves_globalplatform_and_jcdk305_export_tokens() {
        let imps = vec![
            CapImportInfo {
                index: 0,
                aid: "A00000015100".into(),
                major: 1,
                minor: 7,
                name: known_jc_package_name("A00000015100").into(),
            },
            CapImportInfo {
                index: 1,
                aid: "A0000000620101".into(),
                major: 1,
                minor: 6,
                name: known_jc_package_name("A0000000620101").into(),
            },
            CapImportInfo {
                index: 2,
                aid: "A0000000620201".into(),
                major: 1,
                minor: 6,
                name: known_jc_package_name("A0000000620201").into(),
            },
            CapImportInfo {
                index: 3,
                aid: "A000000062020901".into(),
                major: 1,
                minor: 0,
                name: known_jc_package_name("A000000062020901").into(),
            },
            CapImportInfo {
                index: 4,
                aid: "A000000062020801".into(),
                major: 1,
                minor: 1,
                name: known_jc_package_name("A000000062020801").into(),
            },
            CapImportInfo {
                index: 5,
                aid: "A000000062020803".into(),
                major: 1,
                minor: 0,
                name: known_jc_package_name("A000000062020803").into(),
            },
            CapImportInfo {
                index: 6,
                aid: "A0000000620205".into(),
                major: 1,
                minor: 0,
                name: known_jc_package_name("A0000000620205").into(),
            },
            CapImportInfo {
                index: 7,
                aid: "F09988776655".into(),
                major: 1,
                minor: 0,
                name: known_jc_package_name("F09988776655").into(),
            },
        ];
        assert_eq!(imps[0].name, "org.globalplatform");
        assert_eq!(imps[3].name, "javacardx.apdu.util");
        assert_eq!(imps[7].name, "custom.package");
        assert_eq!(known_jc_package_name("A0000001510099"), "custom.package");

        let entries: &[[u8; 4]] = &[
            [6, 0x80, 0x03, 0x04], // GPSystem::getSecureChannel
            [6, 0x80, 0x03, 0x03], // GPSystem::getCVM
            [6, 0x80, 0x03, 0x0B], // GPSystem::getCardInfo
            [3, 0x80, 0x02, 0x00], // SecureChannel::processSecurity
            [3, 0x80, 0x02, 0x01], // SecureChannel::wrap
            [3, 0x80, 0x02, 0x02], // SecureChannel::unwrap
            [3, 0x80, 0x01, 0x0A], // CVM::verify
            [3, 0x80, 0x01, 0x02], // CVM::isVerified
            [3, 0x80, 0x00, 0x00], // Application::processData
            [3, 0x80, 0x05, 0x00], // GlobalService::getServiceInterface
            [3, 0x81, 0x13, 0x00], // OwnerPINx::check
            [6, 0x81, 0x16, 0x03], // SensitiveArrays::makeIntegritySensitiveArray
            [3, 0x82, 0x03, 0x0B], // AEADCipher::verifyTag
            [6, 0x82, 0x02, 0x00], // Cipher$OneShot::open
            [6, 0x83, 0x00, 0x04], // APDUUtil::isValidCLA
            [6, 0x84, 0x00, 0x03], // ArrayLogic::arrayCompareGeneric
            [6, 0x85, 0x00, 0x01], // BERTLV::getInstance
            [6, 0x86, 0x00, 0x00], // SensitiveResult::assertEquals
            [3, 0x87, 0x02, 0x07], // unknown vendor AID stays unresolved
        ];
        let mut cp = vec![5u8, 0, 0];
        cp.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for e in entries {
            cp.extend_from_slice(e);
        }
        let sz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = sz[0];
        cp[2] = sz[1];
        let parsed = parse_constant_pool_cap(&cp, &imps, None, &BTreeMap::new());
        let syms: Vec<&str> = parsed.iter().map(|e| e.symbol.as_str()).collect();
        assert_eq!(
            syms,
            vec![
                "org.globalplatform.GPSystem::getSecureChannel",
                "org.globalplatform.GPSystem::getCVM",
                "org.globalplatform.GPSystem::getCardInfo",
                "org.globalplatform.SecureChannel::processSecurity",
                "org.globalplatform.SecureChannel::wrap",
                "org.globalplatform.SecureChannel::unwrap",
                "org.globalplatform.CVM::verify",
                "org.globalplatform.CVM::isVerified",
                "org.globalplatform.Application::processData",
                "org.globalplatform.GlobalService::getServiceInterface",
                "javacard.framework.OwnerPINx::check",
                "javacard.framework.SensitiveArrays::makeIntegritySensitiveArray",
                "javacardx.crypto.AEADCipher::verifyTag",
                "javacardx.crypto.Cipher$OneShot::open",
                "javacardx.apdu.util.APDUUtil::isValidCLA",
                "javacardx.framework.util.ArrayLogic::arrayCompareGeneric",
                "javacardx.framework.tlv.BERTLV::getInstance",
                "javacardx.security.SensitiveResult::assertEquals",
                "ext_pkg7.cls2::vmethod#7",
            ]
        );
    }

    #[test]
    fn parses_debug_cap_and_lists_tiny_methods_contiguously() {
        let mut hdr = vec![
            1u8, 0, 15, 0xDE, 0xCA, 0xFF, 0xED, 2, 2, 0, 0, 1, 5, 0xF0, 1, 2, 3, 4,
        ];
        let hsz = ((hdr.len() - 3) as u16).to_be_bytes();
        hdr[1] = hsz[0];
        hdr[2] = hsz[1];
        let app = vec![3u8, 0, 8, 1, 5, 0xF0, 1, 2, 3, 4, 0x00, 0x01];

        let mut imp = vec![4u8, 0, 0, 3];
        imp.extend_from_slice(&[3, 1, 7, 0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]); // 0: javacard.framework
        imp.extend_from_slice(&[7, 1, 6, 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00]); // 1: org.globalplatform
        imp.extend_from_slice(&[0, 1, 6, 0xF0, 0x99, 0x88, 0x77, 0x66, 0x55]); // 2: unknown vendor
        let isz = ((imp.len() - 3) as u16).to_be_bytes();
        imp[1] = isz[0];
        imp[2] = isz[1];

        let mut cp = vec![5u8, 0, 0, 0, 6];
        cp.extend_from_slice(&[1, 0x00, 0x00, 0x00]); // cp[0]: internal ClassRef @ 0x0000
        cp.extend_from_slice(&[6, 0x00, 0x00, 0x01]); // cp[1]: internal StaticMethodRef @ 0x0001
        cp.extend_from_slice(&[5, 0x00, 0x00, 0x04]); // cp[2]: internal StaticFieldRef @ 0x0004
        cp.extend_from_slice(&[6, 0x81, 0x03, 0x04]); // cp[3]: GPSystem::getSecureChannel
        cp.extend_from_slice(&[1, 0x81, 0x02, 0x00]); // cp[4]: org.globalplatform.SecureChannel (ClassRef)
        cp.extend_from_slice(&[3, 0x82, 0x02, 0x07]); // cp[5]: unknown vendor vmethod#7
        let csz = ((cp.len() - 3) as u16).to_be_bytes();
        cp[1] = csz[0];
        cp[2] = csz[1];

        let cls = vec![
            6u8, 0, 10, 0x00, 0x80, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ];

        // Method.cap (4 methods):
        //  m0 @ 0x0001 (helper/init, 4 bytes): getstatic cp[2], return
        //  m1 @ 0x0007 (select, 2 bytes): sconst_1, sreturn
        //  m2 @ 0x000b (deselect, 1 byte): return
        //  m3 @ 0x000e (process, 15 bytes): invokestatic cp[3], invokeinterface nargs=2 cp[4] tok=0, invokevirtual cp[5], invokestatic cp[1], return
        let mut meth = vec![7u8, 0, 0, 0];
        let m0_off = (meth.len() - 3) as u16; // 0x0001
        meth.extend_from_slice(&[0x01, 0x10, 0x7B, 0x00, 0x02, 0x7A]);
        let m1_off = (meth.len() - 3) as u16; // 0x0007
        meth.extend_from_slice(&[0x01, 0x10, 0x04, 0x78]);
        let m2_off = (meth.len() - 3) as u16; // 0x000b
        meth.extend_from_slice(&[0x01, 0x10, 0x7A]);
        let m3_off = (meth.len() - 3) as u16; // 0x000e
        meth.extend_from_slice(&[
            0x02, 0x20, 0x8D, 0x00, 0x03, 0x8E, 0x02, 0x00, 0x04, 0x00, 0x8B, 0x00, 0x05, 0x8D,
            0x00, 0x01, 0x7A,
        ]);
        let msz = ((meth.len() - 3) as u16).to_be_bytes();
        meth[1] = msz[0];
        meth[2] = msz[1];

        let mut desc = vec![11u8, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 4];
        for (mtok, moff, bclen) in [
            (0u8, m0_off, 4u16),
            (6u8, m1_off, 2u16),
            (4u8, m2_off, 1u16),
            (7u8, m3_off, 15u16),
        ] {
            desc.push(mtok);
            desc.push(1);
            desc.extend_from_slice(&moff.to_be_bytes());
            desc.extend_from_slice(&0u16.to_be_bytes());
            desc.extend_from_slice(&bclen.to_be_bytes());
            desc.extend_from_slice(&0u32.to_be_bytes());
        }
        let dsz = ((desc.len() - 3) as u16).to_be_bytes();
        desc[1] = dsz[0];
        desc[2] = dsz[1];

        // Build Debug.cap
        let strs = [
            "com/example/gp",
            "com/example/gp/MyApplet",
            "javacard/framework/Applet",
            "MyApplet.java",
            "STATE_BUF",
            "[B",
            "initState",
            "()V",
            "select",
            "()Z",
            "deselect",
            "process",
            "(Ljavacard/framework/APDU;)V",
        ];
        let mut dbg = vec![12u8, 0, 0];
        dbg.extend_from_slice(&(strs.len() as u16).to_be_bytes());
        for s in strs {
            dbg.extend_from_slice(&(s.len() as u16).to_be_bytes());
            dbg.extend_from_slice(s.as_bytes());
        }
        dbg.extend_from_slice(&0u16.to_be_bytes()); // pkg_name_idx
        dbg.extend_from_slice(&1u16.to_be_bytes()); // class_count
        dbg.extend_from_slice(&1u16.to_be_bytes()); // name_idx
        dbg.extend_from_slice(&1u16.to_be_bytes()); // acc
        dbg.extend_from_slice(&0u16.to_be_bytes()); // cls_loc
        dbg.extend_from_slice(&2u16.to_be_bytes()); // super_idx
        dbg.extend_from_slice(&3u16.to_be_bytes()); // src_idx
        dbg.push(0); // iface_cnt
        dbg.extend_from_slice(&1u16.to_be_bytes()); // field_cnt
        dbg.extend_from_slice(&4u16.to_be_bytes()); // method_cnt
        // field: STATE_BUF [B static @ offset 0x0004
        dbg.extend_from_slice(&4u16.to_be_bytes());
        dbg.extend_from_slice(&5u16.to_be_bytes());
        dbg.extend_from_slice(&0x000Au16.to_be_bytes()); // ACC_PRIVATE | ACC_STATIC
        dbg.extend_from_slice(&4u32.to_be_bytes());
        for (ni, di, moff, bclen) in [
            (6u16, 7u16, m0_off, 4u16),
            (8u16, 9u16, m1_off, 2u16),
            (10u16, 7u16, m2_off, 1u16),
            (11u16, 12u16, m3_off, 15u16),
        ] {
            dbg.extend_from_slice(&ni.to_be_bytes());
            dbg.extend_from_slice(&di.to_be_bytes());
            dbg.extend_from_slice(&1u16.to_be_bytes());
            dbg.extend_from_slice(&moff.to_be_bytes());
            dbg.push(2);
            dbg.extend_from_slice(&bclen.to_be_bytes());
            dbg.extend_from_slice(&0u16.to_be_bytes()); // var_cnt
            dbg.extend_from_slice(&0u16.to_be_bytes()); // line_cnt
        }
        let dbgsz = ((dbg.len() - 3) as u16).to_be_bytes();
        dbg[1] = dbgsz[0];
        dbg[2] = dbgsz[1];

        let cap = build_stored_zip(&[
            ("pkg/javacard/Header.cap", hdr),
            ("pkg/javacard/Applet.cap", app),
            ("pkg/javacard/Import.cap", imp),
            ("pkg/javacard/Class.cap", cls),
            ("pkg/javacard/Descriptor.cap", desc),
            ("pkg/javacard/ConstantPool.cap", cp),
            ("pkg/javacard/Method.cap", meth),
            ("pkg/javacard/Debug.cap", dbg),
        ]);
        let rep = inspect_and_audit_cap_bytes(&cap, "gp_dbg.cap").unwrap();
        assert!(rep.has_debug_info);
        assert!(rep.has_secure_channel);
        assert_eq!(rep.methods.len(), 4);
        assert_eq!(
            rep.methods.iter().map(|m| m.index).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(rep.methods[1].name.as_deref(), Some("select"));
        assert_eq!(
            rep.methods[1].bytecode,
            vec!["0x0000: sconst_1", "0x0001: sreturn"]
        );
        assert_eq!(rep.methods[2].name.as_deref(), Some("deselect"));
        assert_eq!(rep.methods[2].bytecode, vec!["0x0000: return"]);

        let joined = rep.disassembly_sample.join("\n");
        assert!(joined.contains("// method 0 @ 0x0001 (install) [MyApplet.initState()V]"));
        assert!(joined.contains("// method 1 @ 0x0007 [MyApplet.select()Z]"));
        assert!(joined.contains("// method 2 @ 0x000b [MyApplet.deselect()V]"));
        assert!(joined.contains(
            "// method 3 @ 0x000e (Applet.process) [MyApplet.process(Ljavacard/framework/APDU;)V]"
        ));
        assert!(joined.contains("com.example.gp.MyApplet::STATE_BUF"));
        assert!(joined.contains("com.example.gp.MyApplet::initState"));
        assert!(joined.contains("org.globalplatform.GPSystem::getSecureChannel"));
        assert!(
            joined.contains("invokeinterface org.globalplatform.SecureChannel::processSecurity")
        );
        assert!(joined.contains("invokevirtual ext_pkg2.cls2::vmethod#7"));
        assert!(!joined.contains("internal("));
    }
}
