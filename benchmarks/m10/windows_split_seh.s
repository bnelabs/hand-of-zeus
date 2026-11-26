.text
.p2align 4
.globl m10_split_primary
m10_split_primary:
    subq $40, %rsp
.Lbody:
    movl %ecx, 32(%rsp)
    movl $11, 36(%rsp)
    jmp m10_split_cold

.globl m10_split_continue_ip
m10_split_continue_ip:
    movdqu %xmm1, (%rsp)
    adcl 36(%rsp), %eax
    addl (%rsp), %eax
    addq $40, %rsp
    retq

.globl m10_split_catch_ip
m10_split_catch_ip:
    movl 36(%rsp), %eax
    addl $200, %eax
    addq $40, %rsp
    retq
.Lprimary_end:

.p2align 4
m10_split_cold:
    movdqu .Lvector(%rip), %xmm1
.globl m10_split_fault_ip
m10_split_fault_ip:
    ud2
    xorl %eax, %eax
    addq $40, %rsp
    retq
.Lcold_end:

.section .rdata,"dr"
.p2align 4
.Lvector:
    .quad 0x1122334455667788, 0xffeeddccbbaa0099

.section .xdata,"dr"
.p2align 2
.Lprimary_unwind:
    .byte 25, .Lbody - m10_split_primary, 1, 0
    .byte .Lbody - m10_split_primary, 0x42, 0, 0
    .rva __C_specific_handler
    .long 2
    .rva m10_split_fault_ip, .Lcold_end, m10_split_cleanup
    .long 0
    .rva m10_split_fault_ip, .Lcold_end, m10_split_filter, m10_split_catch_ip
.Lcold_unwind:
    .byte 33, 0, 0, 0
    .rva m10_split_primary, .Lprimary_end, .Lprimary_unwind

.section .pdata,"dr"
.p2align 2
    .rva m10_split_primary, .Lprimary_end, .Lprimary_unwind
    .rva m10_split_cold, .Lcold_end, .Lcold_unwind
