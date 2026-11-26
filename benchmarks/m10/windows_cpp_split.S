// Keep the C++ throw and destructor compiler-generated. Author the runtime
// records to place the throw in a separate segment without relying on PGO.
.intel_syntax noprefix
.text
.p2align 4
.globl m10_cpp_split_case
m10_cpp_split_case:
    sub rsp, 72
.Lprologue:
    mov dword ptr [rip + m10_cpp_split_trace], 0
    test ecx, ecx
    jnz m10_cpp_split_bridge
    mov eax, 11
    add rsp, 72
    ret
.globl m10_cpp_split_hot_resume
m10_cpp_split_hot_resume:
    mov eax, dword ptr [rsp + 56]
    add eax, 100
    add rsp, 72
    ret
.Lprimary_end:

.p2align 4
.globl m10_cpp_split_bridge
m10_cpp_split_bridge:
    jmp m10_cpp_split_cold
.Lbridge_end:

.p2align 4
.globl m10_cpp_split_cold
m10_cpp_split_cold:
    mov dword ptr [rsp + 32], 1
    mov dword ptr [rsp + 36], 2
.globl m10_cpp_split_call
m10_cpp_split_call:
    call m10_cpp_split_throw
    int3
.globl m10_cpp_split_cold_resume
m10_cpp_split_cold_resume:
    mov eax, dword ptr [rsp + 56]
    add eax, 200
    add rsp, 72
    ret
.Lcold_end:

.macro cleanup name, offset
.p2align 4
.globl \name
.seh_proc \name
\name:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    lea rcx, [rdx + \offset]
    call m10_cpp_split_destroy
    add rsp, 40
    ret
    .seh_endproc
.endm
cleanup m10_cpp_split_outer, 32
cleanup m10_cpp_split_inner, 36

.p2align 4
.globl m10_cpp_split_catch
.seh_proc m10_cpp_split_catch
m10_cpp_split_catch:
    .seh_endprologue
    mov eax, dword ptr [rip + m10_cpp_split_trace]
    lea eax, [rax + 4 * rax]
    lea eax, [2 * rax + 3]
    mov dword ptr [rip + m10_cpp_split_trace], eax
    mov eax, dword ptr [rdx + 56]
    and eax, 1
#if M10_FH == 3
    jnz .Lcatch_cold
    lea rax, [rip + m10_cpp_split_hot_resume]
    ret
.Lcatch_cold:
    lea rax, [rip + m10_cpp_split_cold_resume]
#endif
    ret
    .seh_endproc

.section .xdata,"dr"
.p2align 2
.Lprimary_unwind:
    .byte 25, .Lprologue - m10_cpp_split_case, 1, 0
    .byte .Lprologue - m10_cpp_split_case, 0x82, 0, 0 // UWOP_ALLOC_SMALL, 72 bytes
#if M10_FH == 3
    .rva __CxxFrameHandler3
#else
    .rva __CxxFrameHandler4
#endif
    .rva m10_cpp_split_info
.Lbridge_unwind:
    .byte 33, 0, 0, 0
    .rva m10_cpp_split_case, .Lprimary_end, .Lprimary_unwind
.Lcold_unwind:
    .byte 33, 0, 0, 0
    .rva m10_cpp_split_bridge, .Lbridge_end, .Lbridge_unwind

.section .pdata,"dr"
.p2align 2
    .rva m10_cpp_split_case, .Lprimary_end, .Lprimary_unwind
    .rva m10_cpp_split_bridge, .Lbridge_end, .Lbridge_unwind
    .rva m10_cpp_split_cold, .Lcold_end, .Lcold_unwind

.section .rdata,"dr"
.p2align 2
.globl m10_cpp_split_info
m10_cpp_split_info:
#if M10_FH == 3
    .long 0x19930522, 4
    .rva .Lunwind
    .long 1
    .rva .Ltry
    .long 3
    .rva .Lip
    .long 0, 0, 1
.Lunwind:
    .long -1, 0, 0
    .rva m10_cpp_split_outer
    .long 1
    .rva m10_cpp_split_inner
    .long 0, 0
.Ltry:
    .long 0, 2, 3, 1
    .rva .Lhandlers
.Lhandlers:
    .long 0
    .rva "??_R0?AUM10SplitFault@@@8"
    .long 56
    .rva m10_cpp_split_catch
    .long 0
.Lip:
    .rva m10_cpp_split_case
    .long -1
    .rva m10_cpp_split_call + 1
    .long 2
    .rva m10_cpp_split_cold_resume
    .long -1
#else
    .byte 0x3a // separated IP maps, unwind map, try map, EHs
    .rva .Lunwind, .Ltry, .Lsegments
.Lunwind:
    .byte 4 * 2
.Lstate0:
    .byte ((.Lstate0 - .Lunwind) * 4) * 2
.Lstate1:
    .byte ((.Lstate1 - .Lstate0) * 4 + 3) * 2
    .rva m10_cpp_split_outer
.Lstate2:
    .byte ((.Lstate2 - .Lstate1) * 4 + 3) * 2
    .rva m10_cpp_split_inner
.Lstate3:
    .byte ((.Lstate3 - .Lstate0) * 4) * 2
.Ltry:
    .byte 1 * 2, 0 * 2, 2 * 2, 3 * 2
    .rva .Lhandlers
.Lhandlers:
    .byte 1 * 2, 0x2e // typed catch, frame slot, two image-relative continuations
    .rva "??_R0?AUM10SplitFault@@@8"
    .byte 56 * 2
    .rva m10_cpp_split_catch, m10_cpp_split_hot_resume, m10_cpp_split_cold_resume
.Lsegments:
    .byte 1 * 2
    .rva m10_cpp_split_cold, .Lip
.Lip:
    .byte 2 * 2
    .byte (m10_cpp_split_call + 1 - m10_cpp_split_cold) * 2, 3 * 2
    .byte (m10_cpp_split_cold_resume - m10_cpp_split_call - 1) * 2, 0
#endif
