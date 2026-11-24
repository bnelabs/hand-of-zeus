# Hand of Zeus analysis behavior

Hand of Zeus reads the file and maps supported layouts for static analysis. Firmware results keep file offsets in the original image. In the code workspace, the address and file offset come from the active mapping. Saved projects restore that mapping and check the SHA-256 of the original file.

## Firmware format coverage

| Region | Evidence shown in Hand of Zeus |
| --- | --- |
| U-Boot legacy image | Valid header CRC and an in-bounds declared payload size. |
| UEFI firmware volume | Volume header checksum and matching block map. |
| SquashFS 4.0 | In-bounds size and metadata pointers, block size, and compression ID. |
| Flattened device tree | Compatible version and bounded reservation, structure, and string blocks. |
| ELF, PE, and thin Mach-O | File extent calculated from in-bounds headers and file-backed ranges. |
| gzip | A candidate member header. Expanding the member validates its trailer and writes up to 256 MiB. |
| Cortex-M | A suggested Thumb layout based on an aligned stack pointer and multiple matching handler pointers. |

The region scan covers files up to 256 MiB and displays up to 512 results. Byte entropy is calculated over consecutive windows. Region totals count overlapping sized regions only once. Region exports preserve the declared byte range. gzip export decodes one member. Raw code uses the selected processor and load address.

The firmware scanner uses the published format definitions. [U-Boot legacy header](https://raw.githubusercontent.com/u-boot/u-boot/master/include/image.h), [UEFI volume layout](https://raw.githubusercontent.com/tianocore/edk2/master/MdePkg/Include/Pi/PiFirmwareVolume.h), [SquashFS superblock](https://raw.githubusercontent.com/torvalds/linux/master/fs/squashfs/squashfs_fs.h), [Flattened Devicetree format](https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html), [gzip specification](https://www.rfc-editor.org/rfc/rfc1952).

Executable ranges use the public file layout definitions. [ELF format](https://gabi.xinuos.com/elf/), [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [Mach-O load commands](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/EXTERNAL_HEADERS/mach-o/loader.h).

## Code and navigation

Hand of Zeus decodes executable regions with Capstone. Function discovery uses file symbols, entry points, Mach-O function metadata, and visible direct calls. Graphs show control flow derived from decoded branches and fallthrough. Cross-references link to recognized operand targets and direct call paths show one shortest chain between recognized functions.

The Rust decompiler translates common ARM64, ARM, Thumb, x86, and RISC-V instructions in native executables, embedded executables, and raw code mappings. It reconstructs direct control flow and simple loops. It shows a stack address relative to the function’s entry stack pointer when reachable paths agree on the offset. Registers keep their architectural aliases and widths. Calls refer to known names or addresses, with arguments and return values following the machine calling convention. Indirect transfers and untranslated instructions carry a review marker. Each pseudocode line links to the corresponding original instruction. The view handles up to 12,000 instructions and 2,000 control-flow blocks per function.

The default strings view lists null-terminated ASCII strings of at least five characters. Enable UTF-16 in the Strings tab. The linear code view shows instruction addresses, with an option to show bytes. Press **G** to jump, **X** for cross-references, or **Shift+F9** for direct call paths.
