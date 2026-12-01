.intel_syntax noprefix
.section .text
.global _start
_start:
    movabs rbp, 0x100003000
    cmp qword ptr [rbp], 200
    jne renderer
    call draw
    cmp rax,-13
    jne failure
    mov rax,[rbp+16]
    mov dword ptr [rax],0x00ff00ff
    jmp failure
renderer:
    mov rax,0x360
    mov rdi,[rbp+8]
    mov rsi,[rbp+16]
    mov rdx,20
    int 0x80
    cmp rax,-14
    jne failure
    mov dword ptr [rbp+24],0xffffffff
    call draw
    cmp rax,-22
    jne failure
    mov dword ptr [rbp+24],160
    call draw
    test rax,rax
    jne failure
    mov rax,0x361
    mov rdi,[rbp+8]
    int 0x80
    test rax,rax
    jne failure
    call draw
    cmp rax,-13
    jne failure
    mov rax,0x362
    xor edi,edi
    int 0x80
failure:
    ud2
draw:
    mov rax,0x360
    mov rdi,[rbp+8]
    lea rsi,[rbp+24]
    mov rdx,20
    int 0x80
    ret
