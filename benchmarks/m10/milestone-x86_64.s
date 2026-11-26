.text

.globl _m10_vector256
_m10_vector256:
    vmovdqu (%rsi), %ymm0
    vpaddd (%rdx), %ymm0, %ymm1
    vpxor %ymm0, %ymm1, %ymm1
    vmovdqu %ymm1, (%rdi)
    vzeroupper
    vmovdqu %ymm1, 32(%rdi)
    xorl %eax, %eax
    retq

.globl _m10_vector_aliasing
_m10_vector_aliasing:
    vmovdqu (%rsi), %ymm0
    pxor %xmm0, %xmm0
    vmovdqu %ymm0, (%rdi)
    vpaddd %xmm1, %xmm1, %xmm0
    vmovdqu %ymm0, 32(%rdi)
    xorl %eax, %eax
    retq

.globl _m10_packed_shuffle
_m10_packed_shuffle:
    stc
    vmovdqu (%rsi), %ymm0
    pshufd $0x1b, %xmm0, %xmm0
    vmovdqu %ymm0, (%rdi)
    vpshufd $0xb1, (%rsi), %ymm1
    vmovdqu %ymm1, 32(%rdi)
    vpshufd $0, %xmm0, %xmm0
    vmovdqu %ymm0, 64(%rdi)
    vpcmpgtd (%rdx), %ymm1, %ymm2
    vmovdqu %ymm2, 96(%rdi)
    vpcmpeqd (%rdx), %ymm1, %ymm3
    vmovdqu %ymm3, 128(%rdi)
    setc %al
    movzbl %al, %eax
    vzeroupper
    retq

.globl _m10_bit_effects
_m10_bit_effects:
    movq %rdi, %rax
    btsq %rsi, %rax
    setc %r10b
    btrq %rsi, %rax
    setc %r11b
    btcq %rsi, %rax
    btq %rsi, %rax
    setc %r8b
    stc
    cmc
    setc %r9b
    movb %r10b, (%rdx)
    movb %r11b, 1(%rdx)
    movb %r8b, 2(%rdx)
    movb %r9b, 3(%rdx)
    retq

.globl _m10_bit_memory
_m10_bit_memory:
    cmpq %rdi, %rdi
    btsq %rsi, (%rdi)
    setc %r8b
    btrq %rsi, (%rdi)
    setc %r9b
    btcq %rsi, (%rdi)
    btq %rsi, (%rdi)
    setc %r10b
    sete %r11b
    movb %r8b, (%rdx)
    movb %r9b, 1(%rdx)
    movb %r10b, 2(%rdx)
    movb %r11b, 3(%rdx)
    xorl %eax, %eax
    retq

.globl _m10_bit_memory_widths
_m10_bit_memory_widths:
    btw %si, (%rdi)
    setc %r8b
    btl %esi, (%rdi)
    setc %r9b
    btq $47, (%rdi)
    setc %r10b
    movb %r8b, (%rdx)
    movb %r9b, 1(%rdx)
    movb %r10b, 2(%rdx)
    xorl %eax, %eax
    retq

#ifdef PADDED
#define FP_ENTRY _m10_fingerprint_target
#else
#define FP_ENTRY _m10_fingerprint_source
#endif
.globl FP_ENTRY
FP_ENTRY:
    movl %edi, %eax
    testl %eax, %eax
#ifdef PADDED
    .byte 0x0f, 0x84
    .long Lzero - . - 4
    nopl (%rax)
#else
    je Lzero
#endif
    addl $777, %eax
Lzero:
    retq

.globl _m10_fingerprint_other
_m10_fingerprint_other:
    movl %edi, %eax
    testl %eax, %eax
    je Lother_zero
    subl $777, %eax
Lother_zero:
    retq

.globl _m10_switch_taken
_m10_switch_taken:
    cmpl $2, %edi
    jbe Ldispatch
    movl $91, %eax
    retq
Ldispatch:
    leaq Ltable(%rip), %rcx
    movl %edi, %edi
    movslq (%rcx,%rdi,4), %rax
    addq %rcx, %rax
    jmpq *%rax
Lcase0:
    movl $21, %eax
    retq
Lcase1:
    movl $32, %eax
    retq
Lcase2:
    movl $43, %eax
    retq

.p2align 2
Ltable:
    .long Lcase0 - Ltable, Lcase1 - Ltable, Lcase2 - Ltable

.globl _m10_callback_field
_m10_callback_field:
    pushq %rbx
    movq %rdi, %rbx
    movq 8(%rbx), %rax
    movl (%rbx), %edi
    callq *%rax
    addl (%rbx), %eax
    popq %rbx
    retq
