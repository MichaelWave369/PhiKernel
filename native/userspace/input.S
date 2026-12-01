.intel_syntax noprefix
.section .text
.global _start
_start:
    movabs rbp,0x100003000
    cmp qword ptr [rbp],210
    jne client
    call read_event
    cmp rax,-13
    jne failure
    mov edx,0x60
    in al,dx
    jmp failure
client:
    mov rax,0x370
    mov rdi,[rbp+8]
    mov rsi,[rbp+24]
    mov edx,1
    int 0x80
    cmp rax,-14
    jne failure
    xor r12d,r12d
next:
    mov byte ptr [rbp+32],0xff
    call read_event
    test rax,rax
    jne failure
    movzx edx,byte ptr [rbp+32]
    cmp edx,9
    ja failure
    mov rax,0x371
    mov rdi,[rbp+16]
    mov rsi,r12
    int 0x80
    test rax,rax
    jne failure
    inc r12
    cmp r12,6
    jb next
    mov rax,0x372
    mov rdi,[rbp+8]
    mov rsi,[rbp+16]
    int 0x80
    test rax,rax
    jne failure
    call read_event
    cmp rax,-13
    jne failure
    mov rax,0x371
    mov rdi,[rbp+16]
    xor esi,esi
    xor edx,edx
    int 0x80
    cmp rax,-13
    jne failure
    mov rax,0x373
    int 0x80
failure:
    ud2
read_event:
    mov rax,0x370
    mov rdi,[rbp+8]
    lea rsi,[rbp+32]
    mov edx,1
    int 0x80
    ret
