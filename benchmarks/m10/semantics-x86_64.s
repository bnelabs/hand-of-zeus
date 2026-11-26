.text
.intel_syntax noprefix

.globl _m10_flag_join
_m10_flag_join:
    test edx, edx
    jz Lreverse
    cmp edi, esi
    mov edi, 7
    jmp Ljoin
Lreverse:
    cmp esi, edi
    mov esi, 11
Ljoin:
    setb al
    movzx eax, al
    ret

.globl _m10_carry
_m10_carry:
    xor eax, eax
    add edi, esi
    inc edx
    adc eax, 0
    ret

.globl _m10_subregister
_m10_subregister:
    mov rax, rdi
    mov edx, esi
    mov ah, dl
    and al, 0xf0
    movzx ecx, ah
    xor al, cl
    ret

.globl _m10_unordered
_m10_unordered:
    ucomisd xmm0, xmm1
    setp al
    movzx eax, al
    ret
