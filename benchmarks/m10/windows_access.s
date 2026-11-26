.text

.globl m10_av_read, m10_av_read_ip, m10_av_read_after
m10_av_read:
m10_av_read_ip:
    movq (%rcx), %rax
m10_av_read_after:
    addq $3, %rax
    retq

.globl m10_av_write, m10_av_write_ip
m10_av_write:
m10_av_write_ip:
    movq %rdx, (%rcx)
    movq (%rcx), %rax
    retq

.globl m10_av_rmw, m10_av_rmw_ip
m10_av_rmw:
    stc
m10_av_rmw_ip:
    addq $5, (%rcx)
    movq (%rcx), %rax
    retq

.globl m10_av_wide, m10_av_wide_ip
m10_av_wide:
    movdqu m10_av_source(%rip), %xmm0
m10_av_wide_ip:
    movdqu %xmm0, (%rcx)
    movq 8(%rcx), %rax
    retq

.globl m10_av_redirect
m10_av_redirect:
    movl $137, %eax
    retq

.globl m10_av_call
.seh_proc m10_av_call
m10_av_call:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    callq *%rcx
    addq $40, %rsp
    retq
.seh_endproc

.section .rdata,"dr"
.p2align 4
m10_av_source:
    .quad 41, 91

.section .avdata,"bw"
    .zero 4088
.globl m10_av_tail
m10_av_tail:
    .zero 8

.section .avnext,"dr"
    .quad 0
