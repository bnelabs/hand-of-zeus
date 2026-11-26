.text

.globl m10_disp_int3, m10_disp_int3_ip, m10_disp_int3_after
m10_disp_int3:
    movl $10, %eax
m10_disp_int3_ip:
    int3
m10_disp_int3_after:
    addl $5, %eax
    retq

.globl m10_disp_custom_frame, m10_disp_custom_fault_ip, m10_disp_custom_after
m10_disp_custom_frame:
    subq $40, %rsp
    movq %rcx, 32(%rsp)
    movl $100, %eax
m10_disp_custom_fault_ip:
    ud2
m10_disp_custom_after:
    addl $17, %eax
    addq $40, %rsp
    retq
.Lcustom_end:

.section .xdata,"dr"
.balign 4
.Lcustom_unwind:
    .byte 25
    .byte 4
    .byte 1
    .byte 0
    .byte 4, 0x42
    .short 0
    .rva m10_custom_personality
    .long 0x13572468

.section .pdata,"dr"
.balign 4
    .rva m10_disp_custom_frame, .Lcustom_end, .Lcustom_unwind

.text

.globl m10_disp_tf_entry, m10_disp_tf_arm, m10_disp_tf_step1, m10_disp_tf_step2, m10_disp_tf_done
m10_disp_tf_entry:
    movl $1, %eax
m10_disp_tf_arm:
    int3
m10_disp_tf_step1:
    addl $10, %eax
m10_disp_tf_step2:
    addl $20, %eax
m10_disp_tf_done:
    retq

.globl m10_disp_tail_jmp, m10_disp_tail_target
m10_disp_tail_jmp:
    jmpq *%rcx
m10_disp_tail_target:
    movl $444, %eax
    retq

.globl m10_disp_leaf_call, m10_disp_leaf_ret_ip
.seh_proc m10_disp_leaf_call
m10_disp_leaf_call:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    callq *%rcx
m10_disp_leaf_ret_ip:
    addl $100, %eax
    addq $40, %rsp
    retq
.seh_endproc

.globl m10_disp_dr_probe, m10_disp_dr_int3_ip, m10_disp_dr_target, m10_disp_dr_after_store
m10_disp_dr_probe:
    movl $10, %eax
m10_disp_dr_int3_ip:
    int3
m10_disp_dr_target:
    addl $5, %eax
    movl $0x12345678, (%rcx)
m10_disp_dr_after_store:
    addl $7, %eax
    retq

.globl m10_disp_unwind_outer, m10_disp_unwind_resume
m10_disp_unwind_outer:
    pushq %rbx
    subq $32, %rsp
    movl $0x55, %ebx
    callq *%rcx
m10_disp_unwind_resume:
    addq %rbx, %rax
    addq $32, %rsp
    popq %rbx
    retq
.Lunwind_outer_end:

.section .xdata,"dr"
.balign 4
.Lunwind_outer_info:
    .byte 25
    .byte 5
    .byte 2
    .byte 0
    .byte 5, 0x32
    .byte 1, 0x30
    .rva m10_unwind_personality
    .long 0x24681357

.section .pdata,"dr"
.balign 4
    .rva m10_disp_unwind_outer, .Lunwind_outer_end, .Lunwind_outer_info

.text

.globl m10_disp_uef_int3, m10_disp_uef_ip, m10_disp_uef_after
m10_disp_uef_int3:
    movl $1, %eax
m10_disp_uef_ip:
    int3
m10_disp_uef_after:
    retq
