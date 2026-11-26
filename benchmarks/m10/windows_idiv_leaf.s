.text
.globl m10_idiv_leaf
m10_idiv_leaf:
    movq %rcx, %rax
    movq %rdx, %rcx
    cqto
.globl m10_idiv_fault_ip
m10_idiv_fault_ip:
    idivq %rcx
    retq

.globl m10_ud2_leaf
m10_ud2_leaf:
    clc
.globl m10_ud2_fault_ip
m10_ud2_fault_ip:
    ud2
.globl m10_ud2_continuation
m10_ud2_continuation:
    adcq $0, %rax
    retq

.globl m10_xmm_leaf
m10_xmm_leaf:
    movdqu .Lxmm_seed(%rip), %xmm1
.globl m10_xmm_fault_ip
m10_xmm_fault_ip:
    ud2
.globl m10_xmm_continuation
m10_xmm_continuation:
    movdqu %xmm1, (%rcx)
    movl $124, %eax
    retq

.p2align 4
.globl m10_chain_primary
m10_chain_primary:
    jmp m10_chain_child
.Lprimary_end:
    .p2align 4
m10_chain_child:
    nop
.Lchain_fault:
    ud2
    xorl %eax, %eax
    retq
.Lchain_catch:
    movl $77, %eax
    retq
.Lchild_end:

.section .rdata,"dr"
.p2align 4
.Lxmm_seed:
    .quad 0x1122334455667788, 0xffeeddccbbaa0099

.section .xdata,"dr"
.p2align 2
.Lunwind_primary:
    .byte 9, 0, 0, 0
    .rva __C_specific_handler
    .long 1
    .rva .Lchain_fault, .Lchain_catch
    .long 1
    .rva .Lchain_catch
.Lunwind_child:
    .byte 33, 0, 0, 0
    .rva m10_chain_primary, .Lprimary_end, .Lunwind_primary

.section .pdata,"dr"
.p2align 2
    .rva m10_chain_primary, .Lprimary_end, .Lunwind_primary
    .rva m10_chain_child, .Lchild_end, .Lunwind_child
