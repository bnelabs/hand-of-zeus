// Minimal Win64 FH4 runtime fixture. The compact maps are authored to cover
// two distinct destructor argument forms and a two-way catch continuation.
.intel_syntax noprefix
.text
.globl m10_fh4_case
.seh_proc m10_fh4_case
m10_fh4_case:
    sub rsp, 72
    .seh_stackalloc 72
    .seh_endprologue
    mov dword ptr [rsp + 32], 1
    mov dword ptr [rsp + 36], 2
    lea rax, [rsp + 36]
    mov qword ptr [rsp + 48], rax
    mov dword ptr [rsp + 40], ecx
    lea rcx, [rsp + 40]
    lea rdx, [rip + .Lthrow_info]
.Lraise:
    call _CxxThrowException
    int3
.Lfirst:
    mov eax, dword ptr [rsp + 56]
    add eax, 100
    add rsp, 72
    ret
.Lsecond:
    mov eax, dword ptr [rsp + 56]
    add eax, 200
    add rsp, 72
    ret
    .seh_handler __CxxFrameHandler4, @unwind, @except
    .seh_handlerdata
    .rva .Lfunction_info
    .text
    .seh_endproc

.p2align 4
.globl m10_fh4_cleanup
m10_fh4_cleanup:
    mov eax, dword ptr [rip + m10_fh4_trace]
    imul eax, eax, 10
    add eax, dword ptr [rcx]
    mov dword ptr [rip + m10_fh4_trace], eax
    ret

.p2align 4
.globl m10_fh4_handler
m10_fh4_handler:
    mov eax, dword ptr [rdx + 56]
    and eax, 1
    ret

.p2align 4
.globl m10_fh4_main
.seh_proc m10_fh4_main
m10_fh4_main:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov dword ptr [rip + m10_fh4_trace], 0
    mov ecx, 6
    call m10_fh4_case
    cmp eax, 106
    jne .Lwrong_result
    cmp dword ptr [rip + m10_fh4_trace], 21
    jne .Lwrong_cleanup
    mov dword ptr [rip + m10_fh4_trace], 0
    mov ecx, 7
    call m10_fh4_case
    cmp eax, 207
    jne .Lwrong_result
    cmp dword ptr [rip + m10_fh4_trace], 21
    jne .Lwrong_cleanup
    xor ecx, ecx
    jmp .Lexit
.Lwrong_result:
    mov ecx, 1
    jmp .Lexit
.Lwrong_cleanup:
    mov ecx, 2
.Lexit:
    call qword ptr [rip + __imp_ExitProcess]
    int3
    .seh_endproc

.section .rdata,"dr"
.Lfunction_info:
    .byte 0x38 // EHs, unwind map, try map
    .rva .Lunwind, .Ltry, .Lip
.Lunwind:
    .byte 4 * 2
.Lunwind0:
    .byte ((.Lunwind0 - .Lunwind) * 4) * 2
.Lunwind1:
    .byte ((.Lunwind1 - .Lunwind0) * 4 + 1) * 2
    .rva m10_fh4_cleanup
    .byte 32 * 2
.Lunwind2:
    .byte ((.Lunwind2 - .Lunwind1) * 4 + 2) * 2
    .rva m10_fh4_cleanup
    .byte 48 * 2
.Lunwind3:
    .byte ((.Lunwind3 - .Lunwind0) * 4) * 2
.Ltry:
    .byte 1 * 2, 0 * 2, 2 * 2, 3 * 2 // count, low, high, catch-high
    .rva .Lhandlers
.Lhandlers:
    .byte 1 * 2, 0x26 // type, destination slot, two relative continuations
    .rva .Lint_type
    .byte 56 * 2
    .rva m10_fh4_handler
    .byte (.Lfirst - m10_fh4_case) * 2, (.Lsecond - m10_fh4_case) * 2
.Lip:
    .byte 3 * 2
    .byte 0, 1 * 2
    .byte (.Lraise + 1 - m10_fh4_case) * 2, 3 * 2
    .byte (.Lfirst - .Lraise - 1) * 2, 1 * 2

.p2align 2
.Lthrow_info:
    .long 0, 0, 0
    .rva .Lcatchable_types
.Lcatchable_types:
    .long 1
    .rva .Lcatchable_int
.Lcatchable_int:
    .long 1
    .rva .Lint_type
    .long 0, -1, 0, 4, 0 // PMD, size, copy constructor

.data
.p2align 3
.Lint_type:
    .quad 0, 0
    .asciz ".H"
.p2align 2
.globl m10_fh4_trace
m10_fh4_trace:
    .long 0
