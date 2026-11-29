/* Original x86_64 reference application. No host libc, runtime or external code. */
.intel_syntax noprefix
.include "abi.inc"
.section .text
.global _start
_start:
    movabs rbp, 0x100003000
    mov rax, [rbp + 64]
    mov rbx, rax
    lea r8, [rax + 8]
    lea r9, [rax + 9]
    lea r10, [rax + 10]
    lea r11, [rax + 11]
    lea r12, [rax + 12]
    lea r13, [rax + 13]
    lea r14, [rax + 14]
    lea r15, [rax + 15]
    movq xmm0, rax
    add rax, 21
    movq xmm15, rax
    ldmxcsr [rbp + 88]
    fldcw [rbp + 96]
    fld1
    mov rax, SYS_ARM
    int 0x80
    test rax, rax
    jnz failure
    mov rax, [rbp]
    cmp rax, 0
    je receiver
    cmp rax, 1
    je worker_a
    cmp rax, 2
    je worker_b
    cmp rax, 3
    je fault_kernel
    cmp rax, 4
    je fault_foreign
    cmp rax, 5
    je fault_nx
    cmp rax, 6
    je fault_io
    jmp stall

receiver:
    mov rax, SYS_LOOKUP
    lea rdi, [rbp + 136]
    mov rsi, 4
    mov rdx, 2
    int 0x80
    cmp rax, [rbp + 32]
    jne failure
    mov rax, SYS_MAP_SHARED
    mov rdi, [rbp + 120]
    int 0x80
    movabs rcx, 0x100006000
    cmp rax, rcx
    jne failure
    mov rax, SYS_RECEIVE
    mov rdi, [rbp + 32]
    lea rsi, [rbp + 160]
    mov rdx, 64
    int 0x80
    cmp rax, 5
    jne failure
    cmp dword ptr [rbp + 160], 0x6c6c6568
    jne failure
    cmp byte ptr [rbp + 164], 0x6f
    jne failure
    movabs rcx, 0x100006000
    cmp qword ptr [rcx], 0x369ca11
    jne failure
    jmp busy

worker_a:
    call memory_checks
    mov rax, SYS_LOOKUP
    lea rdi, [rbp + 136]
    mov rsi, 4
    mov rdx, 1
    int 0x80
    cmp rax, ERR_PERMISSION
    jne failure
    mov rax, SYS_MAP_SHARED
    mov rdi, [rbp + 48]
    int 0x80
    cmp rax, ERR_PERMISSION
    jne failure
    mov rax, 0xdead
    int 0x80
    cmp rax, ERR_UNSUPPORTED
    jne failure
    mov rax, SYS_SEND
    mov rdi, -1
    lea rsi, [rbp + 128]
    mov rdx, 5
    int 0x80
    cmp rax, ERR_BAD_HANDLE
    jne failure
    mov rax, SYS_SLEEP
    mov rdi, 5
    int 0x80
    test rax, rax
    jnz failure
    mov rax, SYS_SEND
    mov rdi, [rbp + 40]
    lea rsi, [rbp + 128]
    mov rdx, 5
    int 0x80
    cmp rax, ERR_EXPIRED
    jne failure
    jmp busy

worker_b:
    call memory_checks
    mov rax, SYS_LOOKUP
    lea rdi, [rbp + 136]
    mov rsi, 4
    mov rdx, 1
    int 0x80
    cmp rax, [rbp + 24]
    jne failure
    mov rax, SYS_MAP_SHARED
    mov rdi, [rbp + 24]
    int 0x80
    cmp rax, ERR_PERMISSION
    jne failure
    mov rax, SYS_MAP_SHARED
    mov rdi, [rbp + 120]
    int 0x80
    movabs rcx, 0x100006000
    cmp rax, rcx
    jne failure
    mov qword ptr [rax], 0x369ca11
    mov rax, SYS_MAP_SHARED
    int 0x80
    cmp rax, ERR_INVALID
    jne failure
    mov rax, SYS_SLEEP
    mov rdi, 2
    int 0x80
    mov rax, SYS_RECEIVE
    mov rdi, [rbp + 24]
    lea rsi, [rbp + 160]
    mov rdx, 64
    int 0x80
    cmp rax, ERR_PERMISSION
    jne failure
    mov rax, SYS_SEND
    mov rdi, [rbp + 48]
    lea rsi, [rbp + 128]
    mov rdx, 5
    int 0x80
    cmp rax, ERR_PERMISSION
    jne failure
    mov rax, SYS_SEND
    mov rdi, [rbp + 24]
    xor esi, esi
    mov rdx, 5
    int 0x80
    cmp rax, ERR_POINTER
    jne failure
    mov rax, SYS_SEND
    mov rdi, [rbp + 24]
    lea rsi, [rbp + 128]
    mov rdx, 5
    int 0x80
    cmp rax, 5
    jne failure
    xor ecx, ecx
queue_fill:
    mov rax, SYS_SEND
    mov rdi, [rbp + 104]
    lea rsi, [rbp + 128]
    mov rdx, 5
    int 0x80
    cmp rax, 5
    jne failure
    inc ecx
    cmp ecx, 4
    jne queue_fill
    mov rax, SYS_SEND
    int 0x80
    cmp rax, ERR_QUEUE_FULL
    jne failure
    mov rax, SYS_REVOKE
    mov rdi, [rbp + 24]
    int 0x80
    test rax, rax
    jnz failure
    mov rax, SYS_SEND
    lea rsi, [rbp + 128]
    mov rdx, 5
    int 0x80
    cmp rax, ERR_REVOKED
    jne failure
    jmp busy

busy:
    inc qword ptr [rbp + 72]
    stc
    mov rax, SYS_TICKS
    int 0x80
    jnc failure
    cmp rax, 4
    jb busy
    mov rax, SYS_REPORT
    mov rdi, 0x369
    int 0x80
    xor edi, edi
    mov rax, SYS_EXIT
    int 0x80
    ud2

fault_kernel:
    mov rax, [rbp + 56]
    cmp dword ptr [rbp + 112], 0
    jne write_kernel
    mov rax, [rax]
    jmp failure
write_kernel:
    mov qword ptr [rax], 0x369
    jmp failure
fault_foreign:
    movabs rax, 0x100005000
    cmp dword ptr [rbp + 116], 0
    je 2f
    movabs rax, 0x100006000
    jmp 1f
2:
    cmp dword ptr [rbp + 112], 0
    je 1f
    movabs rax, 0x100007000
1:
    mov rax, [rax]
    jmp failure
fault_nx:
    cmp dword ptr [rbp + 116], 0
    jne write_shared
    cmp dword ptr [rbp + 112], 0
    jne write_code
    lea rax, [rbp + 128]
    jmp rax
write_code:
    movabs rax, 0x100001000
    mov qword ptr [rax], 0x369
    jmp failure
write_shared:
    mov rax, SYS_MAP_SHARED
    mov rdi, [rbp + 120]
    int 0x80
    movabs rcx, 0x100006000
    cmp rax, rcx
    jne failure
    mov qword ptr [rax], 0x369
    jmp failure
fault_io:
    cmp qword ptr [rbp + 112], 0
    jne privileged_cli
    mov dx, 0xe9
    mov al, 0x58
    out dx, al
    jmp failure
privileged_cli:
    cli
    jmp failure
stall:
    mov rax, SYS_SLEEP
    mov rdi, 8
    int 0x80
stall_loop:
    inc qword ptr [rbp + 72]
    pause
    jmp stall_loop

memory_checks:
    xor ecx, ecx
allocate_loop:
    mov rax, SYS_ALLOCATE
    mov rdi, 4096
    mov rsi, 4096
    int 0x80
    test rax, rax
    js failure
    mov [rbp + 256 + rcx*8], rax
    mov qword ptr [rax], 0x369
    inc ecx
    cmp ecx, 4
    jne allocate_loop
    mov rax, SYS_ALLOCATE
    int 0x80
    cmp rax, ERR_EXHAUSTED
    jne failure
    mov rax, SYS_RELEASE
    mov rdi, [rbp + 256]
    inc rdi
    int 0x80
    cmp rax, ERR_INVALID
    jne failure
    mov rax, SYS_RELEASE
    mov rdi, [rbp + 256]
    int 0x80
    test rax, rax
    jnz failure
    mov rax, SYS_RELEASE
    int 0x80
    cmp rax, ERR_INVALID
    jne failure
    mov rax, SYS_ALLOCATE
    mov rdi, 4096
    mov rsi, 4096
    int 0x80
    cmp rax, [rbp + 256]
    jne failure
    cmp qword ptr [rax], 0
    jne failure
    ret

failure:
    mov edi, 1
    mov rax, SYS_EXIT
    int 0x80
    ud2
