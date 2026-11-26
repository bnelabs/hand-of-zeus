.text

.globl m10_ext_rep_copy
m10_ext_rep_copy:
    # rcx = dst, rdx = src, r8 = count
    pushq %rdi
    pushq %rsi
    movq %rcx, %rdi
    movq %rdx, %rsi
    movq %r8, %rcx
    cld
    rep movsb
    popq %rsi
    popq %rdi
    retq

.globl m10_ext_dr_tf_chain, m10_ext_int3_ip, m10_ext_tf_ip, m10_ext_dr_ip
.seh_proc m10_ext_dr_tf_chain
m10_ext_dr_tf_chain:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
m10_ext_int3_ip:
    int3
m10_ext_tf_ip:
    nop
m10_ext_dr_ip:
    movl %eax, %eax
    addq $40, %rsp
    retq
.seh_endproc
