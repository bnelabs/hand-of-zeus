<div align="center">

<img src="assets/hand-of-zeus-banner.jpg" alt="Hand of Zeus" width="720">

Source-available reverse-engineering toolkit: desktop UI (`zeus`), headless CLI and MCP server (`zeus-headless`), remote debug stub (`zeus-stub`), and sync daemon (`zeus-sync`).

[Releases](https://github.com/bnelabs/hand-of-zeus/releases/latest) · [Changelog](CHANGELOG.md) · [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [Limits](docs/LIMITS.md) · [Wiki](docs/wiki/Home.md) · [MCP Reference](docs/wiki/MCP-and-AI-Agents.md)

</div>

---

## Overview

Hand of Zeus is a source-available reverse-engineering toolkit written in Rust. It provides static binary analysis, SSA-based decompilation to C11, firmware and managed-code inspection, bounded emulation and differential verification, a desktop UI, a CLI, and an MCP server for automated workflows.

The codebase does not depend on external disassembly engines. It is designed for low memory usage and explicit reporting of what was decoded, lowered, and verified.

---

## Download & Install

Prebuilt packages for **Linux (`x86_64`, `aarch64`)**, **macOS (`arm64`, `x86_64`)**, **Windows (`x86_64`, `arm64`)**, and **FreeBSD (`amd64`)** are attached to the `v0.5.9` [GitHub Release](https://github.com/bnelabs/hand-of-zeus/releases/latest) (mirrored on [GitLab](https://gitlab.com/bnelabs/hand-of-zeus/-/releases/v0.5.9)) along with `SHA256SUMS.txt` (with `v0.6.0-rc.1` available as a pre-release).

| Platform | Architectures | Artifacts |
|---|---|---|
| **Linux (Ubuntu / Debian)** | `x86_64` (`amd64`), `aarch64` (`arm64`) | `.deb`, portable `.tar.gz` |
| **Linux (Fedora / RHEL)** | `x86_64`, `aarch64` | `.rpm`, portable `.tar.gz` |
| **Linux (Arch)** | `x86_64`, `aarch64` | `.pkg.tar.zst`, [`PKGBUILD`](packaging/linux/PKGBUILD) |
| **macOS** | `arm64`, `x86_64` | `.dmg` (app bundle + CLI tools), `.tar.gz` |
| **Windows** | `x86_64`, `arm64` | `-setup.exe` installer, portable `.zip` |
| **FreeBSD** | `amd64` | `.pkg`, portable `.tar.xz` |

Verify downloaded packages with `sha256sum -c SHA256SUMS.txt`. Installed copies can check for or apply updates via `zeus update` / `zeus-headless update` or **Help → Check for Updates…** in the desktop UI (opt-in, SHA-256 verified, no background network calls). See [CHANGELOG.md](CHANGELOG.md) for release notes.

---

## Scope & Limits (`v0.6.0-rc.1`)

See [docs/LIMITS.md](docs/LIMITS.md) for full architecture tiers and boundaries.

### Implemented
- **Low-overhead operation:** Lazy single-function triage and decompilation, bounded whole-binary sweeps, and single-pass streaming C11 export (`export-c`).
- **Multi-ISA C11 decompilation:** `x86`, `x86_64`, `i386` (PIC GOT jump tables, x87 FP), `ARM64` (`arm64e`), `ARMv7`/`Thumb-2` (`IT` blocks, flag propagation), `RISC-V 32/64` (`Zicond`/`Zbb`/`Zba`/`Zcb`), `MIPS32/64` (including MIPS16e and `$gp`-relative GOT resolution), `Xtensa` (ESP32 family mask-ROM tables and flash auto-selection), UEFI/PE32+ (`gST`/`gBS`/`gRT` and GUID lookup), and WebAssembly 1.0/2.0.
- **Provenance and differential verification (`zeus certify`):** Incomplete functions are reported as `partial`. Results from the built-in ZIR emulator (`tentative_zir_agrees`) are separated from independent oracles: sandboxed Linux `ET_DYN`/PIE (`--unsafe-host-exec`), QEMU user-mode (`ARM32`/`Thumb-2`, static-PIE, `MIPS`), and sandboxed `wasmi` for WebAssembly.
- **Debug info, firmware, and managed code:** Lazy PDB TPI and DWARF (up to `64 MiB`), external `.ztil`/`.zsigpack` runtime packs ([`scripts/generate_packs.py`](scripts/generate_packs.py)), Go ABIInternal and Rust idioms, firmware extraction (`SquashFS`, `UBIFS`, `LittleFS v2`, `uImage`, `UF2`, validated stream carving), IoT/ICS/automotive/telecom/TEE dissectors, Android DEX/OAT/Kotlin, and .NET/NativeAOT/IL2CPP.
- **Deobfuscation, unpacking, symbolic solving, and patching:** User-mode W^X unpacking (including Win32 CRT stubs and Linux `mmap`/`mprotect`/`munmap`) with file-backed entropy metrics and noise-filtered string recovery, Windows/Linux anti-debug API virtualization with patched-code `shadow_clean_read`, automated string decryptor emulation (`zeus_deobf action="decrypt_strings"`), hardware and runtime crypto detection (`AES-NI`/`SHA-NI`/`ARMv8` and AES/RC4 S-boxes), bounded `<= 64`-bit symbolic input solving (`zeus_deobf action="solve"`) with original-ZIR verification, combined CFF/BCF/MBA deobfuscation, generalized looping/nested VM devirtualization with separate `training_checks`/`held_out_checks`, and local patched binary export (`zeus_patch action="export"`).

### Known Limits
- **Decompiler output:** Complex or large functions may retain extra casts, `goto` statements, conservative struct layouts, or unresolved indirect calls. Functions that hit per-function budgets or unmodeled instructions are marked `partial`.
- **Embedded and WebAssembly coverage:** Some runtime dispatch tables stay typed function-pointer calls. WebAssembly exports using ambient host imports, `externref`, or `>2`-value multivalue shims remain `unchecked`. Thin built-in `.slaspec` definitions (`8051`, `s390x`, `SPARC`, `SuperH`) require external `.sla` files for full instruction coverage.
- **Verification scope:** Host execution in `zeus certify` targets Linux `ET_DYN`/PIE ELFs (`--unsafe-host-exec`). Cross-ISA `ARM32`/`Thumb-2`/`MIPS` verification requires QEMU user-mode binaries on the host. Windows PE DLLs use the built-in ZIR emulator only.
- **Binary size:** `zeus-headless` (`--no-default-features`) is `36.52 MiB` (`38,298,576 B`), with signature and type packs kept external.

---

## MCP Integration

```json
{
  "mcpServers": {
    "hand-of-zeus": {
      "command": "/path/to/zeus-headless",
      "args": ["--mcp", "--output-dir", "/tmp/hoz-findings", "--", "/path/to/binary-or-project.zeusdb"]
    }
  }
}
```

- **Transports:** Stdio JSON-RPC (`--mcp`) and concurrent loopback Streamable HTTP (`--mcp-http 127.0.0.1:PORT`).
- **Contract:** `43` MCP tools (`44` with `--output-dir`, enabling `zeus_save_findings`), defaulting to the `18`-tool `--tools core` profile (pass `--tools all` or `ZEUS_MCP_TOOLS=all` for the full set). `zeus_decompile_ssa` defaults to `provenance_mode="compact"`. List/page views use `1 <= limit <= 64` with `next_call` hints, responses carry `origin` and per-instruction `Fate`, and mutating calls (`zeus_note`, `zeus_remap`) require the latest `revision`.
- **Batching and DSC:** Use `zeus_decompile_ssa_batch` (`1..=16` locations) for scans, and `zeus_dsc action="index_build"` before selectively mounting `dyld_shared_cache` frameworks.
- **References:** See [AGENTS.md](AGENTS.md) and [llms.txt](llms.txt) for workspace layout and contract notes.

---

## Capabilities

| Domain | Scope |
|---|---|
| **Decompiler & Multi-ISA** | Native: `x86`, `x86_64`, `ARM64` (`arm64e`), `ARMv7`/`Thumb-2`, `RISC-V`, `MIPS`, `AVR`, `Hexagon` (`QDSP6`), `Xtensa`, `Wasm 2.0`; Built-in SLEIGH: rich packs for `TriCore`, `PPC32/VLE`, `RH850`, `C28x`, `RL78`, `HCS12`, plus medium/thin subset packs (see [docs/LIMITS.md](docs/LIMITS.md)). Value+Memory SSA, SCCP, GVN/CSE, Tarjan SCC interproc summaries, HIR+SAILR structuring, `Fate` provenance, struct synthesis, `.zsigpack`/FLIRT/BinDiff, built-in rule matching + opt-in `--features yara` (`yara-x`) |
| **Apple, Mobile & Managed** | Swift 5/6 demangler & ObjC metadata/blocks, streaming `dyld_shared_cache` `.zeusdb` (Slide v1–v5), Android APK/DEX/OAT & Kotlin coroutine unwinding/JNI, .NET CIL async/iterator unwinding, R2R/NativeAOT & IL2CPP metadata recovery |
| **Automotive ECU & Bus** | Heuristic AUTOSAR Classic (`Dcm`/`CanIf`) & Adaptive JSON manifests, ODX 2.2.0/PDX/CDD parsing, `VBF`/`ODX-F` flash containers (plus experimental `SGO`/`FRF`), calibration maps & A2L migration, static HSM/MMIO triage & SecOC AES-128-CMAC, `CAN`/`CAN XL`/`FlexRay`/`DoIP`/`SOME/IP`/`MDF4` parsing with DBC/ARXML per-frame signal decoding |
| **IoT Firmware & Protocols** | `SquashFS` (incl. LZO1X), `UBIFS`, `LittleFS v2`, `YAFFS2`, `ext2–4`, `cpio`, `uImage`, `FIT`, `UF2` & `ESP32` NVS unpackers; validated gzip/PNG/zlib/LZMA stream carving; Cortex-M vector-table & Thumb discovery; external `FreeRTOS`/`Zephyr`/`ESP32` `.zsigpack` packs; `BLE`, `Zigbee`, `MQTT`, `CoAP` (incl. CBOR), `Modbus`, `6LoWPAN` (reassembly & HC1/IPHC/NHC), key-assisted `Matter` (AES-128-CCM/HKDF/TLV), `BACnet` ASN.1, `DNP3` (CRC/CROB) & `S7comm` (COTP/SZL) |
| **Baseband, 3GPP & TEE** | `Hexagon` (`QDSP6`) VLIW decoder/lifter, Qualcomm `MBN`/`PIL`/`QSR`, Samsung `Shannon` & MediaTek `md1img`/`GFH` parsers; 5G NR/LTE/GSM NAS, RRC UPER, NGAP/S1AP, GTP, Diameter, SIP & SS7 header/signaling dissectors; static OP-TEE TA, Secure Boot (`TF-A` FIP/`AVB`/`FIT`/`HAB`), JavaCard `.cap` (GlobalPlatform/JCDK 3.0.x & `Debug.cap`) & UICC APDU trace auditing |
| **Dynamic, TTD & Certify** | Bounded `ZirEmulator` (CoW memory & taint), e-graph MBA, bounded `<= 64`-bit CDCL SMT (+ optional external `z3`), OLLVM CFF/BCF unflattening & trace-guided VM devirtualization, W^X PE64/PE32 unpacking with on-disk `.idata2` rebuild, LZ4 `redb` TTD, KDNet v2 framing, `zeus export-c`, differential C11 `zeus certify` |
| **Workstation, Plugins & Sync** | `egui` desktop GUI (`zeus`), Rhai/Wasm/IPC P-256-signed plugins, encrypted (`ZENC` P-256 ECDH + AES-256-GCM) CRDT `zeus-sync`, ECDSA P-256 attestation chains |

---

## CLI Usage

```sh
zeus-headless triage --json "/path/to/binary"                   # Lazy triage (compiler, mitigations, functions)
zeus-headless sweep --workers auto -- "/path/to/binary"          # Host-adaptive whole-binary decompile sweep
zeus-headless certify "/path/to/binary" all --max-functions 25   # Bounded differential C11 verification
zeus inspect "/path/to/binary"                                   # Overview, hashes, sections, security
zeus index --output "/tmp/proj.zeusdb" "/path/to/binary"         # Build redb project index
zeus export-c "/path/to/binary" --out "/tmp/out-c" --verify-compile
zeus ecu triage "/path/to/ecu.elf"                               # Automotive calibration, UDS, HSM
zeus iot inspect "/path/to/firmware.bin"                         # Containers, filesystems, ESP32, NVS
zeus iot unpack "/path/to/firmware.bin" --out "/tmp/fw-out"      # Unpack containers & carved streams
zeus telecom baseband-inspect "/path/to/modem.mbn"               # MBN/PIL/Shannon/MTK, 3GPP PCAP/audit
zeus tee inspect "/path/to/ta-or-applet.cap"                     # OP-TEE, Secure Boot, JavaCard & APDU
zeus-headless tools                                              # List MCP tool schemas as JSON
zeus-headless tool zeus_decompile_ssa --args '{"location":"_main","fold_arc":true}' "/path/to/binary"
zeus update --check                                              # Opt-in release check (GitHub / GitLab)
```

---

## Building from Source

Prefix `cargo` with `YRX_REGENERATE_MODULES_RS=false` and size `-j N` from available RAM (rustc/link jobs peak around 1.5–2 GiB RSS each, capped by core count — see [AGENTS.md](AGENTS.md)):

```sh
cargo fmt --check
RAM_GIB=$(awk '/MemTotal/{printf "%d", $2/1048576}' /proc/meminfo)   # macOS: $(( $(sysctl -n hw.memsize) / 1073741824 ))
J=$(( RAM_GIB / 3 )); [ "$J" -lt 1 ] && J=1
J=$(( J < $(nproc) ? J : $(nproc) ))
YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j "$J" -- -D warnings
YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets --features zeus/yara -j "$J" -- -D warnings
YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j "$J"
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus-headless --bin zeus-sync --no-default-features -j "$J"
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus-stub --bin zeus-stub -j "$J"
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus -j "$J"
```

---

## Documentation

- **Guides & References:** [Limits](docs/LIMITS.md) · [Architecture](docs/wiki/Architecture.md) · [MCP Reference](docs/wiki/MCP-and-AI-Agents.md) · [Wiki](docs/wiki/Home.md) · [AGENTS.md](AGENTS.md)
- **License & Credits:** [LICENSE](LICENSE) (`MITNC-1.1`, source-available) · [CREDITS.md](CREDITS.md)
