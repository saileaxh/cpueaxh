OPTION CASEMAP:NONE

CTX_RAX    EQU 0
CTX_RCX    EQU 8
CTX_RDX    EQU 16
CTX_RBX    EQU 24
CTX_RSP    EQU 32
CTX_RBP    EQU 40
CTX_RSI    EQU 48
CTX_RDI    EQU 56
CTX_R8     EQU 64
CTX_R9     EQU 72
CTX_R10    EQU 80
CTX_R11    EQU 88
CTX_R12    EQU 96
CTX_R13    EQU 104
CTX_R14    EQU 112
CTX_R15    EQU 120
CTX_RIP    EQU 128
CTX_RFLAGS EQU 136
CTX_XMM0   EQU 144
CTX_XMM1   EQU 160
CTX_XMM2   EQU 176
CTX_XMM3   EQU 192
CTX_XMM4   EQU 208
CTX_XMM5   EQU 224
CTX_XMM6   EQU 240
CTX_XMM7   EQU 256
CTX_XMM8   EQU 272
CTX_XMM9   EQU 288
CTX_XMM10  EQU 304
CTX_XMM11  EQU 320
CTX_XMM12  EQU 336
CTX_XMM13  EQU 352
CTX_XMM14  EQU 368
CTX_XMM15  EQU 384
CTX_YMM_UPPER0  EQU 400
CTX_YMM_UPPER1  EQU 416
CTX_YMM_UPPER2  EQU 432
CTX_YMM_UPPER3  EQU 448
CTX_YMM_UPPER4  EQU 464
CTX_YMM_UPPER5  EQU 480
CTX_YMM_UPPER6  EQU 496
CTX_YMM_UPPER7  EQU 512
CTX_YMM_UPPER8  EQU 528
CTX_YMM_UPPER9  EQU 544
CTX_YMM_UPPER10 EQU 560
CTX_YMM_UPPER11 EQU 576
CTX_YMM_UPPER12 EQU 592
CTX_YMM_UPPER13 EQU 608
CTX_YMM_UPPER14 EQU 624
CTX_YMM_UPPER15 EQU 640
CTX_MXCSR  EQU 1296

BLOCK_HOST_RSP     EQU 0
BLOCK_CTXPTR       EQU 8
BLOCK_GUEST_RSP    EQU 16
BLOCK_SAVED_STACK0 EQU 24
BLOCK_SAVED_STACK1 EQU 32
BLOCK_SAVED_STACK2 EQU 40
BLOCK_GUEST_RAX    EQU 48
BLOCK_GUEST_R10    EQU 56
BLOCK_HAS_AVX      EQU 64

LOCAL_XMM0   EQU 0
LOCAL_XMM1   EQU 16
LOCAL_XMM2   EQU 32
LOCAL_XMM3   EQU 48
LOCAL_XMM4   EQU 64
LOCAL_XMM5   EQU 80
LOCAL_XMM6   EQU 96
LOCAL_XMM7   EQU 112
LOCAL_XMM8   EQU 128
LOCAL_XMM9   EQU 144
LOCAL_XMM10  EQU 160
LOCAL_XMM11  EQU 176
LOCAL_XMM12  EQU 192
LOCAL_XMM13  EQU 208
LOCAL_XMM14  EQU 224
LOCAL_XMM15  EQU 240
LOCAL_MXCSR  EQU 256
LOCAL_YMM_UPPER0  EQU 272
LOCAL_YMM_UPPER1  EQU 288
LOCAL_YMM_UPPER2  EQU 304
LOCAL_YMM_UPPER3  EQU 320
LOCAL_YMM_UPPER4  EQU 336
LOCAL_YMM_UPPER5  EQU 352
LOCAL_YMM_UPPER6  EQU 368
LOCAL_YMM_UPPER7  EQU 384
LOCAL_YMM_UPPER8  EQU 400
LOCAL_YMM_UPPER9  EQU 416
LOCAL_YMM_UPPER10 EQU 432
LOCAL_YMM_UPPER11 EQU 448
LOCAL_YMM_UPPER12 EQU 464
LOCAL_YMM_UPPER13 EQU 480
LOCAL_YMM_UPPER14 EQU 496
LOCAL_YMM_UPPER15 EQU 512
LOCAL_SIZE        EQU 528

.code

cpueaxh_test_run_native PROC
    pushfq
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    sub rsp, LOCAL_SIZE

    movdqu xmmword ptr [rsp + LOCAL_XMM0], xmm0
    movdqu xmmword ptr [rsp + LOCAL_XMM1], xmm1
    movdqu xmmword ptr [rsp + LOCAL_XMM2], xmm2
    movdqu xmmword ptr [rsp + LOCAL_XMM3], xmm3
    movdqu xmmword ptr [rsp + LOCAL_XMM4], xmm4
    movdqu xmmword ptr [rsp + LOCAL_XMM5], xmm5
    movdqu xmmword ptr [rsp + LOCAL_XMM6], xmm6
    movdqu xmmword ptr [rsp + LOCAL_XMM7], xmm7
    movdqu xmmword ptr [rsp + LOCAL_XMM8], xmm8
    movdqu xmmword ptr [rsp + LOCAL_XMM9], xmm9
    movdqu xmmword ptr [rsp + LOCAL_XMM10], xmm10
    movdqu xmmword ptr [rsp + LOCAL_XMM11], xmm11
    movdqu xmmword ptr [rsp + LOCAL_XMM12], xmm12
    movdqu xmmword ptr [rsp + LOCAL_XMM13], xmm13
    movdqu xmmword ptr [rsp + LOCAL_XMM14], xmm14
    movdqu xmmword ptr [rsp + LOCAL_XMM15], xmm15
    stmxcsr dword ptr [rsp + LOCAL_MXCSR]
    cmp qword ptr [r8 + BLOCK_HAS_AVX], 0
    je skip_save_host_ymm
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER0], ymm0, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER1], ymm1, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER2], ymm2, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER3], ymm3, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER4], ymm4, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER5], ymm5, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER6], ymm6, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER7], ymm7, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER8], ymm8, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER9], ymm9, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER10], ymm10, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER11], ymm11, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER12], ymm12, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER13], ymm13, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER14], ymm14, 1
    vextractf128 xmmword ptr [rsp + LOCAL_YMM_UPPER15], ymm15, 1
skip_save_host_ymm:

    mov qword ptr [r8 + BLOCK_HOST_RSP], rsp
    mov qword ptr [r8 + BLOCK_CTXPTR], rcx
    mov r9, qword ptr [rcx + CTX_RSP]
    mov qword ptr [r8 + BLOCK_GUEST_RSP], r9
    mov r10, qword ptr [r9]
    mov qword ptr [r8 + BLOCK_SAVED_STACK0], r10
    mov r10, qword ptr [r9 + 8]
    mov qword ptr [r8 + BLOCK_SAVED_STACK1], r10
    mov r10, qword ptr [r9 + 16]
    mov qword ptr [r8 + BLOCK_SAVED_STACK2], r10
    lea r10, cpueaxh_test_resume
    mov qword ptr [r9], r10
    mov qword ptr [r9 + 8], r8
    mov qword ptr [r9 + 16], rdx

    cmp qword ptr [r8 + BLOCK_HAS_AVX], 0
    je load_guest_sse_only
    vzeroupper
load_guest_sse_only:
    ldmxcsr dword ptr [rcx + CTX_MXCSR]
    movdqu xmm0, xmmword ptr [rcx + CTX_XMM0]
    movdqu xmm1, xmmword ptr [rcx + CTX_XMM1]
    movdqu xmm2, xmmword ptr [rcx + CTX_XMM2]
    movdqu xmm3, xmmword ptr [rcx + CTX_XMM3]
    movdqu xmm4, xmmword ptr [rcx + CTX_XMM4]
    movdqu xmm5, xmmword ptr [rcx + CTX_XMM5]
    movdqu xmm6, xmmword ptr [rcx + CTX_XMM6]
    movdqu xmm7, xmmword ptr [rcx + CTX_XMM7]
    movdqu xmm8, xmmword ptr [rcx + CTX_XMM8]
    movdqu xmm9, xmmword ptr [rcx + CTX_XMM9]
    movdqu xmm10, xmmword ptr [rcx + CTX_XMM10]
    movdqu xmm11, xmmword ptr [rcx + CTX_XMM11]
    movdqu xmm12, xmmword ptr [rcx + CTX_XMM12]
    movdqu xmm13, xmmword ptr [rcx + CTX_XMM13]
    movdqu xmm14, xmmword ptr [rcx + CTX_XMM14]
    movdqu xmm15, xmmword ptr [rcx + CTX_XMM15]
    cmp qword ptr [r8 + BLOCK_HAS_AVX], 0
    je skip_load_guest_ymm
    vinsertf128 ymm0, ymm0, xmmword ptr [rcx + CTX_YMM_UPPER0], 1
    vinsertf128 ymm1, ymm1, xmmword ptr [rcx + CTX_YMM_UPPER1], 1
    vinsertf128 ymm2, ymm2, xmmword ptr [rcx + CTX_YMM_UPPER2], 1
    vinsertf128 ymm3, ymm3, xmmword ptr [rcx + CTX_YMM_UPPER3], 1
    vinsertf128 ymm4, ymm4, xmmword ptr [rcx + CTX_YMM_UPPER4], 1
    vinsertf128 ymm5, ymm5, xmmword ptr [rcx + CTX_YMM_UPPER5], 1
    vinsertf128 ymm6, ymm6, xmmword ptr [rcx + CTX_YMM_UPPER6], 1
    vinsertf128 ymm7, ymm7, xmmword ptr [rcx + CTX_YMM_UPPER7], 1
    vinsertf128 ymm8, ymm8, xmmword ptr [rcx + CTX_YMM_UPPER8], 1
    vinsertf128 ymm9, ymm9, xmmword ptr [rcx + CTX_YMM_UPPER9], 1
    vinsertf128 ymm10, ymm10, xmmword ptr [rcx + CTX_YMM_UPPER10], 1
    vinsertf128 ymm11, ymm11, xmmword ptr [rcx + CTX_YMM_UPPER11], 1
    vinsertf128 ymm12, ymm12, xmmword ptr [rcx + CTX_YMM_UPPER12], 1
    vinsertf128 ymm13, ymm13, xmmword ptr [rcx + CTX_YMM_UPPER13], 1
    vinsertf128 ymm14, ymm14, xmmword ptr [rcx + CTX_YMM_UPPER14], 1
    vinsertf128 ymm15, ymm15, xmmword ptr [rcx + CTX_YMM_UPPER15], 1
skip_load_guest_ymm:

    mov rax, qword ptr [rcx + CTX_RFLAGS]
    push rax
    popfq

    mov r10, rcx
    mov rax, qword ptr [r10 + CTX_RAX]
    mov rcx, qword ptr [r10 + CTX_RCX]
    mov rdx, qword ptr [r10 + CTX_RDX]
    mov rbx, qword ptr [r10 + CTX_RBX]
    mov rbp, qword ptr [r10 + CTX_RBP]
    mov rsi, qword ptr [r10 + CTX_RSI]
    mov rdi, qword ptr [r10 + CTX_RDI]
    mov r8, qword ptr [r10 + CTX_R8]
    mov r9, qword ptr [r10 + CTX_R9]
    mov r11, qword ptr [r10 + CTX_R11]
    mov r12, qword ptr [r10 + CTX_R12]
    mov r13, qword ptr [r10 + CTX_R13]
    mov r14, qword ptr [r10 + CTX_R14]
    mov r15, qword ptr [r10 + CTX_R15]
    mov rsp, qword ptr [r10 + CTX_RSP]
    mov r10, qword ptr [r10 + CTX_R10]
    jmp qword ptr [rsp + 16]

cpueaxh_test_resume LABEL PROC
    xchg r11, qword ptr [rsp]
    mov qword ptr [r11 + BLOCK_GUEST_RAX], rax
    mov qword ptr [r11 + BLOCK_GUEST_R10], r10
    mov r10, qword ptr [r11 + BLOCK_CTXPTR]

    mov rax, qword ptr [r11 + BLOCK_GUEST_RAX]
    mov qword ptr [r10 + CTX_RAX], rax
    mov qword ptr [r10 + CTX_RCX], rcx
    mov qword ptr [r10 + CTX_RDX], rdx
    mov qword ptr [r10 + CTX_RBX], rbx
    mov qword ptr [r10 + CTX_RSP], rsp
    mov qword ptr [r10 + CTX_RBP], rbp
    mov qword ptr [r10 + CTX_RSI], rsi
    mov qword ptr [r10 + CTX_RDI], rdi
    mov qword ptr [r10 + CTX_R8], r8
    mov qword ptr [r10 + CTX_R9], r9
    mov rax, qword ptr [r11 + BLOCK_GUEST_R10]
    mov qword ptr [r10 + CTX_R10], rax
    mov rax, qword ptr [rsp]
    mov qword ptr [r10 + CTX_R11], rax
    mov qword ptr [r10 + CTX_R12], r12
    mov qword ptr [r10 + CTX_R13], r13
    mov qword ptr [r10 + CTX_R14], r14
    mov qword ptr [r10 + CTX_R15], r15

    pushfq
    pop rax
    mov qword ptr [r10 + CTX_RFLAGS], rax
    stmxcsr dword ptr [r10 + CTX_MXCSR]
    movdqu xmmword ptr [r10 + CTX_XMM0], xmm0
    movdqu xmmword ptr [r10 + CTX_XMM1], xmm1
    movdqu xmmword ptr [r10 + CTX_XMM2], xmm2
    movdqu xmmword ptr [r10 + CTX_XMM3], xmm3
    movdqu xmmword ptr [r10 + CTX_XMM4], xmm4
    movdqu xmmword ptr [r10 + CTX_XMM5], xmm5
    movdqu xmmword ptr [r10 + CTX_XMM6], xmm6
    movdqu xmmword ptr [r10 + CTX_XMM7], xmm7
    movdqu xmmword ptr [r10 + CTX_XMM8], xmm8
    movdqu xmmword ptr [r10 + CTX_XMM9], xmm9
    movdqu xmmword ptr [r10 + CTX_XMM10], xmm10
    movdqu xmmword ptr [r10 + CTX_XMM11], xmm11
    movdqu xmmword ptr [r10 + CTX_XMM12], xmm12
    movdqu xmmword ptr [r10 + CTX_XMM13], xmm13
    movdqu xmmword ptr [r10 + CTX_XMM14], xmm14
    movdqu xmmword ptr [r10 + CTX_XMM15], xmm15
    cmp qword ptr [r11 + BLOCK_HAS_AVX], 0
    je skip_save_guest_ymm
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER0], ymm0, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER1], ymm1, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER2], ymm2, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER3], ymm3, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER4], ymm4, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER5], ymm5, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER6], ymm6, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER7], ymm7, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER8], ymm8, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER9], ymm9, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER10], ymm10, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER11], ymm11, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER12], ymm12, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER13], ymm13, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER14], ymm14, 1
    vextractf128 xmmword ptr [r10 + CTX_YMM_UPPER15], ymm15, 1
skip_save_guest_ymm:

    mov rax, qword ptr [r11 + BLOCK_SAVED_STACK1]
    mov qword ptr [rsp], rax
    mov rax, qword ptr [r11 + BLOCK_SAVED_STACK2]
    mov qword ptr [rsp + 8], rax
    mov rax, qword ptr [r11 + BLOCK_SAVED_STACK0]
    mov qword ptr [rsp - 8], rax

    mov rsp, qword ptr [r11 + BLOCK_HOST_RSP]

    ldmxcsr dword ptr [rsp + LOCAL_MXCSR]
    movdqu xmm0, xmmword ptr [rsp + LOCAL_XMM0]
    movdqu xmm1, xmmword ptr [rsp + LOCAL_XMM1]
    movdqu xmm2, xmmword ptr [rsp + LOCAL_XMM2]
    movdqu xmm3, xmmword ptr [rsp + LOCAL_XMM3]
    movdqu xmm4, xmmword ptr [rsp + LOCAL_XMM4]
    movdqu xmm5, xmmword ptr [rsp + LOCAL_XMM5]
    movdqu xmm6, xmmword ptr [rsp + LOCAL_XMM6]
    movdqu xmm7, xmmword ptr [rsp + LOCAL_XMM7]
    movdqu xmm8, xmmword ptr [rsp + LOCAL_XMM8]
    movdqu xmm9, xmmword ptr [rsp + LOCAL_XMM9]
    movdqu xmm10, xmmword ptr [rsp + LOCAL_XMM10]
    movdqu xmm11, xmmword ptr [rsp + LOCAL_XMM11]
    movdqu xmm12, xmmword ptr [rsp + LOCAL_XMM12]
    movdqu xmm13, xmmword ptr [rsp + LOCAL_XMM13]
    movdqu xmm14, xmmword ptr [rsp + LOCAL_XMM14]
    movdqu xmm15, xmmword ptr [rsp + LOCAL_XMM15]
    cmp qword ptr [r11 + BLOCK_HAS_AVX], 0
    je skip_restore_host_ymm
    vinsertf128 ymm0, ymm0, xmmword ptr [rsp + LOCAL_YMM_UPPER0], 1
    vinsertf128 ymm1, ymm1, xmmword ptr [rsp + LOCAL_YMM_UPPER1], 1
    vinsertf128 ymm2, ymm2, xmmword ptr [rsp + LOCAL_YMM_UPPER2], 1
    vinsertf128 ymm3, ymm3, xmmword ptr [rsp + LOCAL_YMM_UPPER3], 1
    vinsertf128 ymm4, ymm4, xmmword ptr [rsp + LOCAL_YMM_UPPER4], 1
    vinsertf128 ymm5, ymm5, xmmword ptr [rsp + LOCAL_YMM_UPPER5], 1
    vinsertf128 ymm6, ymm6, xmmword ptr [rsp + LOCAL_YMM_UPPER6], 1
    vinsertf128 ymm7, ymm7, xmmword ptr [rsp + LOCAL_YMM_UPPER7], 1
    vinsertf128 ymm8, ymm8, xmmword ptr [rsp + LOCAL_YMM_UPPER8], 1
    vinsertf128 ymm9, ymm9, xmmword ptr [rsp + LOCAL_YMM_UPPER9], 1
    vinsertf128 ymm10, ymm10, xmmword ptr [rsp + LOCAL_YMM_UPPER10], 1
    vinsertf128 ymm11, ymm11, xmmword ptr [rsp + LOCAL_YMM_UPPER11], 1
    vinsertf128 ymm12, ymm12, xmmword ptr [rsp + LOCAL_YMM_UPPER12], 1
    vinsertf128 ymm13, ymm13, xmmword ptr [rsp + LOCAL_YMM_UPPER13], 1
    vinsertf128 ymm14, ymm14, xmmword ptr [rsp + LOCAL_YMM_UPPER14], 1
    vinsertf128 ymm15, ymm15, xmmword ptr [rsp + LOCAL_YMM_UPPER15], 1
skip_restore_host_ymm:

    add rsp, LOCAL_SIZE
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    popfq
    xor eax, eax
    ret
cpueaxh_test_run_native ENDP

; VEH fault recovery landing pad: entered with RSP = BLOCK_HOST_RSP and
; RCX = BLOCK_HAS_AVX after a hardware fault inside the native test snippet.
cpueaxh_test_fault_recover PROC
    ldmxcsr dword ptr [rsp + LOCAL_MXCSR]
    movdqu xmm0, xmmword ptr [rsp + LOCAL_XMM0]
    movdqu xmm1, xmmword ptr [rsp + LOCAL_XMM1]
    movdqu xmm2, xmmword ptr [rsp + LOCAL_XMM2]
    movdqu xmm3, xmmword ptr [rsp + LOCAL_XMM3]
    movdqu xmm4, xmmword ptr [rsp + LOCAL_XMM4]
    movdqu xmm5, xmmword ptr [rsp + LOCAL_XMM5]
    movdqu xmm6, xmmword ptr [rsp + LOCAL_XMM6]
    movdqu xmm7, xmmword ptr [rsp + LOCAL_XMM7]
    movdqu xmm8, xmmword ptr [rsp + LOCAL_XMM8]
    movdqu xmm9, xmmword ptr [rsp + LOCAL_XMM9]
    movdqu xmm10, xmmword ptr [rsp + LOCAL_XMM10]
    movdqu xmm11, xmmword ptr [rsp + LOCAL_XMM11]
    movdqu xmm12, xmmword ptr [rsp + LOCAL_XMM12]
    movdqu xmm13, xmmword ptr [rsp + LOCAL_XMM13]
    movdqu xmm14, xmmword ptr [rsp + LOCAL_XMM14]
    movdqu xmm15, xmmword ptr [rsp + LOCAL_XMM15]
    test rcx, rcx
    jz skip_fault_restore_ymm
    vinsertf128 ymm0, ymm0, xmmword ptr [rsp + LOCAL_YMM_UPPER0], 1
    vinsertf128 ymm1, ymm1, xmmword ptr [rsp + LOCAL_YMM_UPPER1], 1
    vinsertf128 ymm2, ymm2, xmmword ptr [rsp + LOCAL_YMM_UPPER2], 1
    vinsertf128 ymm3, ymm3, xmmword ptr [rsp + LOCAL_YMM_UPPER3], 1
    vinsertf128 ymm4, ymm4, xmmword ptr [rsp + LOCAL_YMM_UPPER4], 1
    vinsertf128 ymm5, ymm5, xmmword ptr [rsp + LOCAL_YMM_UPPER5], 1
    vinsertf128 ymm6, ymm6, xmmword ptr [rsp + LOCAL_YMM_UPPER6], 1
    vinsertf128 ymm7, ymm7, xmmword ptr [rsp + LOCAL_YMM_UPPER7], 1
    vinsertf128 ymm8, ymm8, xmmword ptr [rsp + LOCAL_YMM_UPPER8], 1
    vinsertf128 ymm9, ymm9, xmmword ptr [rsp + LOCAL_YMM_UPPER9], 1
    vinsertf128 ymm10, ymm10, xmmword ptr [rsp + LOCAL_YMM_UPPER10], 1
    vinsertf128 ymm11, ymm11, xmmword ptr [rsp + LOCAL_YMM_UPPER11], 1
    vinsertf128 ymm12, ymm12, xmmword ptr [rsp + LOCAL_YMM_UPPER12], 1
    vinsertf128 ymm13, ymm13, xmmword ptr [rsp + LOCAL_YMM_UPPER13], 1
    vinsertf128 ymm14, ymm14, xmmword ptr [rsp + LOCAL_YMM_UPPER14], 1
    vinsertf128 ymm15, ymm15, xmmword ptr [rsp + LOCAL_YMM_UPPER15], 1
skip_fault_restore_ymm:
    add rsp, LOCAL_SIZE
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    popfq
    mov eax, 1
    ret
cpueaxh_test_fault_recover ENDP

END
