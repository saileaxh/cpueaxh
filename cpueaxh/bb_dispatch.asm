; cpueaxh/bb_dispatch.asm
; Static MASM64 Direct-Threaded BasicBlock/Superblock Dispatcher with:
;   * Per-opcode inline indirect dispatch (multi-site BTB prediction)
;   * Host non-volatile register pinning (regs, op_ptr, frame, start_rip, FastTLB)
;   * Native hardware EFLAGS harvesting via LAHF + SETO
;   * 64-entry L1 Addend FastTLB (host_ptr = guest_va + addend)
;   * Macro-op fused CMP/TEST + JCC superinstructions
;   * In-ASM same-page direct BasicBlock chaining
;
; Zero dynamic executable memory / zero JIT (100% static .text, HVCI & WDK kernel safe).

OPTION CASEMAP:NONE

; --- BBAsmExecFrame offsets ---
FRM_REGS         EQU 0
FRM_P_RIP        EQU 8
FRM_P_RFLAGS     EQU 16
FRM_P_LAST_SIZE  EQU 24
FRM_FAST_TLB_R   EQU 32
FRM_FAST_TLB_W   EQU 40
FRM_BB_SLOTS     EQU 48
FRM_OP_POOL      EQU 56
FRM_CUR_BB       EQU 64
FRM_BUDGET       EQU 72
FRM_UNTIL_RIP    EQU 80
FRM_STOP_REQ     EQU 88
FRM_PENDING_IRQ  EQU 96
FRM_NEED_NOT_ESC EQU 104
FRM_OUT_TAKEN    EQU 108
FRM_EXECUTED_ADD EQU 112
FRM_SLOW_ADDR    EQU 120
FRM_SLOW_KIND    EQU 128
FRM_RESUME_IDX   EQU 132
FRM_START_OP     EQU 136
FRM_BB_SLOT_MASK EQU 144

; --- BBTraceExecFrame offsets ---
TFRM_REGS          EQU 0
TFRM_P_RIP         EQU 8
TFRM_P_RFLAGS      EQU 16
TFRM_P_LAST_SIZE   EQU 24
TFRM_OP_POOL       EQU 32
TFRM_CUR_BB        EQU 40
TFRM_BUDGET        EQU 48
TFRM_UNTIL_RIP     EQU 56
TFRM_STOP_REQ      EQU 64
TFRM_PENDING_IRQ   EQU 72
TFRM_EXECUTED_ADD  EQU 80
TFRM_P_HOOK_VER    EQU 88
TFRM_ENGINE        EQU 96
TFRM_CODE_PRE_CB   EQU 104
TFRM_USER_DATA     EQU 112
TFRM_HOOK_BEGIN    EQU 120
TFRM_HOOK_END      EQU 128
TFRM_BB_SLOTS      EQU 136
TFRM_INIT_HOOK_VER EQU 144
TFRM_OUT_OP_IDX    EQU 148
TFRM_BB_SLOT_MASK  EQU 152
TFRM_RESUME_IDX    EQU 156
TFRM_START_OP      EQU 160

; --- BBMicroOp offsets (sizeof = 16) ---
OP_KIND          EQU 0
OP_U_OP          EQU 1
OP_U_DST         EQU 2
OP_U_SRC         EQU 3
OP_IMM32         EQU 4
OP_RIP_OFF       EQU 8
OP_LENGTH        EQU 10
OP_FLAGS         EQU 11
OP_IC_SLOT       EQU 12
OP_SIB_INDEX     EQU 14
OP_SIB_SCALE     EQU 15
OP_BRANCH_REL32  EQU 12
SIZEOF_OP        EQU 16

; --- BasicBlock offsets (sizeof = 48) ---
BB_START_RIP     EQU 0
BB_END_RIP       EQU 8
BB_PHYS_TAG      EQU 16
BB_VERSION       EQU 24
BB_OP_OFFSET     EQU 32
BB_NEXT_IDX      EQU 36
BB_TARGET_IDX    EQU 38
BB_MODE_BITS     EQU 40
BB_COUNT         EQU 41
BB_NOT_ESCAPE    EQU 42
BB_ENDS_BRANCH   EQU 43
BB_HAS_NEXT      EQU 44
BB_HAS_TARGET    EQU 45
BB_INST_COUNT    EQU 46
SIZEOF_BB        EQU 48

; --- Return codes ---
BB_ASM_RET_OK         EQU 0
BB_ASM_RET_CHAIN_MISS EQU 1
BB_ASM_RET_SLOWPATH   EQU 2
BB_ASM_RET_POST_CB    EQU 3

; --- Pinned register convention inside cpueaxh_bb_exec_asm ---
; R12 = uint64_t* regs (&ctx->regs[0])
; R13 = const BBMicroOp* op
; R14 = BBAsmExecFrame* frame
; R15 = uint64_t start_rip (cur_bb->start_rip)
; RBP = lea bb_asm_dispatch_table
; RSI = CpuFastTlbEntry* fast_tlb_r
; RDI = CpuFastTlbEntry* fast_tlb_w
; RBX = uint64_t* p_rflags (&ctx->rflags)

DISPATCH_NEXT MACRO
    add   r13, SIZEOF_OP
    movzx eax, byte ptr [r13]
    jmp   qword ptr [rbp + rax*8]
ENDM

EVAL_JCC_R9_TO_EDX MACRO
    LOCAL @call_eval, @have_cond
    movzx ecx, byte ptr [r13 + OP_U_OP]
    and   ecx, 0Fh
    mov   edx, ecx
    and   edx, 0Eh
    cmp   edx, 4
    jne   @call_eval
    mov   eax, r9d
    shr   eax, 6
    and   eax, 1
    and   ecx, 1
    xor   eax, ecx
    jmp   @have_cond
@call_eval:
    mov   rdx, r9
    call  eval_jcc_from_rflags
@have_cond:
    mov   edx, eax
ENDM

; Harvest CF|PF|AF|ZF|SF|OF (0x8D5) from live host EFLAGS into [rbx] (*p_rflags)
HARVEST_FLAGS_ALL MACRO
    seto  dl
    lahf
    movzx eax, ah
    and   eax, 0D5h
    movzx edx, dl
    shl   edx, 11
    or    eax, edx
    mov   rcx, qword ptr [rbx]
    and   rcx, NOT 08D5h
    or    rcx, rax
    mov   qword ptr [rbx], rcx
ENDM

; Harvest logic flags PF|ZF|SF (clears CF=0, AF=0, OF=0 -> clears 0x8D5, sets ah & 0xC4)
HARVEST_FLAGS_LOGIC MACRO
    lahf
    movzx eax, ah
    and   eax, 0C4h
    mov   rcx, qword ptr [rbx]
    and   rcx, NOT 08D5h
    or    rcx, rax
    mov   qword ptr [rbx], rcx
ENDM

; Harvest INC/DEC flags PF|AF|ZF|SF|OF (0x8D4), preserving guest CF (0x001)
HARVEST_FLAGS_INCDEC MACRO
    seto  dl
    lahf
    movzx eax, ah
    and   eax, 0D4h
    movzx edx, dl
    shl   edx, 11
    or    eax, edx
    mov   rcx, qword ptr [rbx]
    and   rcx, NOT 08D4h
    or    rcx, rax
    mov   qword ptr [rbx], rcx
ENDM

.code

; Evaluate Jcc condition code in CL (0..15) against guest RFLAGS in RDX.
; Returns AL = 1 if taken, 0 if not taken. Clobbers EAX, ECX, EDX, R8D.
eval_jcc_from_rflags PROC
    ; Hot fast-path for JZ (4) and JNZ (5) (~70% of all real-world branches!)
    mov   eax, ecx
    and   eax, 0Eh
    cmp   eax, 4
    jne   @jcc_general
    mov   eax, edx
    shr   eax, 6
    and   eax, 1
    and   ecx, 1
    xor   eax, ecx
    ret
@jcc_general:
    mov   eax, ecx
    shr   eax, 1
    and   eax, 7
    cmp   eax, 4
    jae @jcc_hi4
    cmp   eax, 2
    jae @jcc_23
    test  eax, eax
    jnz @jcc_1
    ; 0: O / NO (OF = bit 11)
    mov   eax, edx
    shr   eax, 11
    jmp @jcc_fin
@jcc_1:
    ; 1: B / NB (CF = bit 0)
    mov   eax, edx
    jmp @jcc_fin
@jcc_23:
    cmp   eax, 3
    je @jcc_3
    ; 2: Z / NZ (ZF = bit 6)
    mov   eax, edx
    shr   eax, 6
    jmp @jcc_fin
@jcc_3:
    ; 3: BE / NBE (CF | ZF)
    mov   eax, edx
    shr   eax, 6
    or    eax, edx
    jmp @jcc_fin
@jcc_hi4:
    cmp   eax, 6
    jae @jcc_67
    cmp   eax, 5
    je @jcc_5
    ; 4: S / NS (SF = bit 7)
    mov   eax, edx
    shr   eax, 7
    jmp @jcc_fin
@jcc_5:
    ; 5: P / NP (PF = bit 2)
    mov   eax, edx
    shr   eax, 2
    jmp @jcc_fin
@jcc_67:
    ; SF ^ OF
    mov   eax, edx
    shr   eax, 7
    mov   r8d, edx
    shr   r8d, 11
    xor   eax, r8d
    cmp    ecx, 14
    jb @jcc_fin
    ; 7: LE / NLE ((SF ^ OF) | ZF)
    mov   r8d, edx
    shr   r8d, 6
    or    eax, r8d
@jcc_fin:
    and   eax, 1
    and   ecx, 1
    xor   eax, ecx
    ret
eval_jcc_from_rflags ENDP

ALIGN 16
cpueaxh_bb_exec_asm PROC FRAME
    push  rbx
    .pushreg rbx
    push  rbp
    .pushreg rbp
    push  rsi
    .pushreg rsi
    push  rdi
    .pushreg rdi
    push  r12
    .pushreg r12
    push  r13
    .pushreg r13
    push  r14
    .pushreg r14
    push  r15
    .pushreg r15
    sub   rsp, 40
    .allocstack 40
    .endprolog

    mov   r14, rcx
    mov   r12, qword ptr [r14 + FRM_REGS]
    mov   rbx, qword ptr [r14 + FRM_P_RFLAGS]
    mov   rsi, qword ptr [r14 + FRM_FAST_TLB_R]
    mov   rdi, qword ptr [r14 + FRM_FAST_TLB_W]
    lea   rbp, [bb_asm_dispatch_table]

    mov   rcx, qword ptr [r14 + FRM_CUR_BB]
    mov   r15, qword ptr [rcx + BB_START_RIP]
    mov   rax, qword ptr [r14 + FRM_START_OP]
    test  rax, rax
    jnz   @have_resume_op
    mov   eax, dword ptr [rcx + BB_OP_OFFSET]
    shl   rax, 4
    add   rax, qword ptr [r14 + FRM_OP_POOL]
@have_resume_op:
    mov   qword ptr [r14 + FRM_START_OP], 0
    mov   r13, rax

    movzx eax, byte ptr [r13]
    jmp   qword ptr [rbp + rax*8]

; ============================================================================
; Shared Exits & In-ASM Block Chaining
; ============================================================================
ALIGN 16
asm_tlb_miss_r:
    mov   qword ptr [r14 + FRM_SLOW_ADDR], rax
    mov   dword ptr [r14 + FRM_SLOW_KIND], 1
    jmp asm_slowpath_common

ALIGN 16
asm_tlb_miss_w:
    mov   qword ptr [r14 + FRM_SLOW_ADDR], rax
    mov   dword ptr [r14 + FRM_SLOW_KIND], 2
    jmp asm_slowpath_common

ALIGN 16
asm_tlb_miss_w_r8:
    mov   qword ptr [r14 + FRM_SLOW_ADDR], r8
    mov   dword ptr [r14 + FRM_SLOW_KIND], 2
    jmp asm_slowpath_common

ALIGN 16
asm_slowpath_bounce::
    mov   dword ptr [r14 + FRM_SLOW_KIND], 0

asm_slowpath_common:
    ; Current op at R13 has NOT modified architectural state yet.
    ; Compute op_index = (r13 - &op_pool[cur_bb->op_offset]) >> 4
    mov   rcx, qword ptr [r14 + FRM_CUR_BB]
    mov   eax, dword ptr [rcx + BB_OP_OFFSET]
    shl   rax, 4
    add   rax, qword ptr [r14 + FRM_OP_POOL]
    mov   rdx, r13
    sub   rdx, rax
    shr   rdx, 4                        ; edx = absolute op_index in cur_bb
    mov   dword ptr [r14 + FRM_OUT_TAKEN], edx
    mov   ecx, dword ptr [r14 + FRM_RESUME_IDX]
    sub   rdx, rcx                      ; rdx = instructions completed in this ASM call
    mov   dword ptr [r14 + FRM_RESUME_IDX], 0
    add   qword ptr [r14 + FRM_EXECUTED_ADD], rdx
    sub   qword ptr [r14 + FRM_BUDGET], rdx
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    add   rax, r15
    mov   rcx, qword ptr [r14 + FRM_P_RIP]
    mov   qword ptr [rcx], rax
    mov   eax, BB_ASM_RET_SLOWPATH
    jmp   asm_epilogue

; Complete block with direct branch/fallthrough:
;   RAX = dst_rip (already validated canonical!)
;   EDX = taken (0 = fallthrough / not-taken, 1 = taken direct branch)
ALIGN 16
asm_finish_direct_branch:
    mov   rcx, qword ptr [r14 + FRM_P_RIP]
    mov   qword ptr [rcx], rax
    mov   dword ptr [r14 + FRM_OUT_TAKEN], edx

    mov   rcx, qword ptr [r14 + FRM_CUR_BB]
    movzx r8d, byte ptr [rcx + BB_INST_COUNT]
    mov   r10d, dword ptr [r14 + FRM_RESUME_IDX]
    sub   r8, r10
    mov   dword ptr [r14 + FRM_RESUME_IDX], 0
    add   qword ptr [r14 + FRM_EXECUTED_ADD], r8
    mov   r9, qword ptr [r14 + FRM_BUDGET]
    sub   r9, r8
    mov   qword ptr [r14 + FRM_BUDGET], r9

    ; Check pending external IRQ
    mov   r10, qword ptr [r14 + FRM_PENDING_IRQ]
    cmp   byte ptr [r10], 0
    jne asm_ret_ok

    ; Check stop_requested
    mov   r10, qword ptr [r14 + FRM_STOP_REQ]
    test  r10, r10
    jz @no_stop_chk
    cmp   dword ptr [r10], 0
    jne asm_ret_ok
@no_stop_chk:

    ; Check until_rip == dst_rip
    mov   r11, qword ptr [r14 + FRM_UNTIL_RIP]
    test  r11, r11
    jz @no_until_eq
    cmp   rax, r11
    je asm_ret_ok
@no_until_eq:

    ; Check chained slot availability on cur_bb (RCX)
    cmp   edx, 2
    je @chain_indirect
    test  edx, edx
    jz @chain_fallthrough
    cmp   byte ptr [rcx + BB_HAS_TARGET], 0
    je asm_ret_chain_miss
    movzx edx, word ptr [rcx + BB_TARGET_IDX]
    jmp @chain_have_idx
@chain_fallthrough:
    cmp   byte ptr [rcx + BB_HAS_NEXT], 0
    je asm_ret_chain_miss
    movzx edx, word ptr [rcx + BB_NEXT_IDX]
    jmp @chain_have_idx
@chain_indirect:
    ; Direct in-ASM BB cache lookup for RET / JMP r64 / CALL r64:
    ; idx = (dst_rip ^ (dst_rip >> 11) ^ (dst_rip >> 23)) & bb_slot_mask
    mov   rdx, rax
    mov   r8, rax
    shr   r8, 11
    xor   rdx, r8
    mov   r8, rax
    shr   r8, 23
    xor   rdx, r8
    and   edx, dword ptr [r14 + FRM_BB_SLOT_MASK]

@chain_have_idx:
    ; Fast same-page guard: (dst_rip ^ start_rip) < 4096 guarantees identical
    ; page permissions, CPL validity, physical mapping, and page_code_version!
    mov   r8, rax
    xor   r8, r15
    cmp   r8, 1000h
    jae asm_ret_chain_miss

    ; Compute next_bb = &bb_slots[edx * 48]
    lea   r8, [rdx + rdx*2]
    shl   r8, 4
    add   r8, qword ptr [r14 + FRM_BB_SLOTS]

    ; Verify start_rip, phys_tag, version, mode_bits, count != 0
    cmp   qword ptr [r8 + BB_START_RIP], rax
    jne asm_ret_chain_miss
    mov   r10, qword ptr [rcx + BB_PHYS_TAG]
    cmp   qword ptr [r8 + BB_PHYS_TAG], r10
    jne asm_ret_chain_miss
    mov   r10, qword ptr [rcx + BB_VERSION]
    cmp   qword ptr [r8 + BB_VERSION], r10
    jne asm_ret_chain_miss
    mov   r10b, byte ptr [rcx + BB_MODE_BITS]
    cmp   byte ptr [r8 + BB_MODE_BITS], r10b
    jne asm_ret_chain_miss
    cmp   byte ptr [r8 + BB_COUNT], 0
    je asm_ret_chain_miss

    ; Verify escape constraint
    cmp   dword ptr [r14 + FRM_NEED_NOT_ESC], 0
    je @esc_ok
    cmp   byte ptr [r8 + BB_NOT_ESCAPE], 0
    je asm_ret_ok
@esc_ok:

    ; Verify budget >= next_bb->inst_count
    movzx r10d, byte ptr [r8 + BB_INST_COUNT]
    cmp   r9, r10
    jb asm_ret_ok

    ; Verify until_rip does not fall strictly inside (next_bb->start_rip, next_bb->end_rip)
    test  r11, r11
    jz @enter_chained_bb
    cmp   r11, rax
    jbe @enter_chained_bb
    cmp   r11, qword ptr [r8 + BB_END_RIP]
    jb asm_ret_ok

@enter_chained_bb:
    mov   qword ptr [r14 + FRM_CUR_BB], r8
    mov   r15, rax
    mov   eax, dword ptr [r8 + BB_OP_OFFSET]
    shl   rax, 4
    add   rax, qword ptr [r14 + FRM_OP_POOL]
    mov   r13, rax
    movzx eax, byte ptr [r13]
    jmp   qword ptr [rbp + rax*8]

asm_ret_chain_miss:
    mov   eax, BB_ASM_RET_CHAIN_MISS
    jmp asm_epilogue

asm_ret_ok:
    xor   eax, eax

asm_epilogue:
    add   rsp, 40
    pop   r15
    pop   r14
    pop   r13
    pop   r12
    pop   rdi
    pop   rsi
    pop   rbp
    pop   rbx
    ret

; ============================================================================
; 1..10: Flag-Free 64-bit ALU (DFE)
; ============================================================================
ALIGN 16
h_add64_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    add   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_sub64_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    sub   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_xor64_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    xor   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_and64_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    and   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_or64_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    or    qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_add64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    add   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_sub64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    sub   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_xor64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    xor   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_and64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    and   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_or64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    or    qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

; 11: BB_OP_ALU64_LOAD_NF
h_alu64_load_nf::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    add   rax, qword ptr [rsi + rdx + 8]
    mov   rdx, qword ptr [rax]
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    cmp   ecx, 0
    je @alunf_add
    cmp   ecx, 5
    je @alunf_sub
    cmp   ecx, 6
    je @alunf_xor
    cmp   ecx, 4
    je @alunf_and
    cmp   ecx, 1
    je @alunf_or
    DISPATCH_NEXT
@alunf_add:
    add   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT
@alunf_sub:
    sub   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT
@alunf_xor:
    xor   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT
@alunf_and:
    and   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT
@alunf_or:
    or    qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

; ============================================================================
; 12..21: Flag-Free 32-bit ALU (DFE, zero-extends to 64-bit)
; ============================================================================
h_add32_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    add   edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_sub32_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    sub   edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_xor32_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    xor   edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_and32_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    and   edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_or32_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    or    edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_add32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    add   edx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_sub32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    sub   edx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_xor32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    xor   edx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_and32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    and   edx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_or32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    or    edx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

; ============================================================================
; 22..33: Flag-Free INC / DEC / SHIFT / IMUL (DFE)
; ============================================================================
h_inc64_r_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    inc   qword ptr [r12 + rax*8]
    DISPATCH_NEXT

h_dec64_r_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    dec   qword ptr [r12 + rax*8]
    DISPATCH_NEXT

h_inc32_r_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    inc   edx
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_dec32_r_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    dec   edx
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_shl64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    shl   qword ptr [r12 + rax*8], cl
    DISPATCH_NEXT

h_shr64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    shr   qword ptr [r12 + rax*8], cl
    DISPATCH_NEXT

h_sar64_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    sar   qword ptr [r12 + rax*8], cl
    DISPATCH_NEXT

h_shl32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    shl   edx, cl
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_shr32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    shr   edx, cl
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_sar32_ri_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    sar   edx, cl
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_imul64_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rax*8]
    imul  rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_imul32_rr_nf::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    imul  edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

; ============================================================================
; 34..48: Full-Flag ALU, INC/DEC, SHIFT, IMUL, TEST (Native Host EFLAGS!)
; DecodedAluOp: 0=ADD, 1=OR, 4=AND, 5=SUB, 6=XOR, 7=CMP
; ============================================================================
h_alu64_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   r8, qword ptr [r12 + rcx*8]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    jmp asm_exec_alu64

h_alu64_ri::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd r8, dword ptr [r13 + OP_IMM32]
    movzx ecx, byte ptr [r13 + OP_U_OP]

asm_exec_alu64:
    cmp   ecx, 5
    je @a64_sub
    ja @a64_67
    cmp   ecx, 0
    je @a64_add
    cmp   ecx, 1
    je @a64_or
    ; 4 = AND
    and   qword ptr [r12 + rax*8], r8
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT
@a64_add:
    add   qword ptr [r12 + rax*8], r8
    HARVEST_FLAGS_ALL
    DISPATCH_NEXT
@a64_sub:
    sub   qword ptr [r12 + rax*8], r8
    HARVEST_FLAGS_ALL
    DISPATCH_NEXT
@a64_or:
    or    qword ptr [r12 + rax*8], r8
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT
@a64_67:
    cmp   ecx, 6
    je @a64_xor
    ; 7 = CMP
    cmp   qword ptr [r12 + rax*8], r8
    HARVEST_FLAGS_ALL
    DISPATCH_NEXT
@a64_xor:
    xor   qword ptr [r12 + rax*8], r8
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT

h_alu32_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   r8d, dword ptr [r12 + rcx*8]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    jmp asm_exec_alu32

h_alu32_ri::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   r8d, dword ptr [r13 + OP_IMM32]
    movzx ecx, byte ptr [r13 + OP_U_OP]

asm_exec_alu32:
    mov   r9d, dword ptr [r12 + rax*8]
    cmp   ecx, 5
    je @a32_sub
    ja @a32_67
    cmp   ecx, 0
    je @a32_add
    cmp   ecx, 1
    je @a32_or
    ; 4 = AND
    and   r9d, r8d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT
@a32_add:
    add   r9d, r8d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_ALL
    DISPATCH_NEXT
@a32_sub:
    sub   r9d, r8d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_ALL
    DISPATCH_NEXT
@a32_or:
    or    r9d, r8d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT
@a32_67:
    cmp   ecx, 6
    je @a32_xor
    ; 7 = CMP (does not modify destination!)
    cmp   r9d, r8d
    HARVEST_FLAGS_ALL
    DISPATCH_NEXT
@a32_xor:
    xor   r9d, r8d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT

h_inc64_r::
    movzx eax, byte ptr [r13 + OP_U_DST]
    inc   qword ptr [r12 + rax*8]
    HARVEST_FLAGS_INCDEC
    DISPATCH_NEXT

h_dec64_r::
    movzx eax, byte ptr [r13 + OP_U_DST]
    dec   qword ptr [r12 + rax*8]
    HARVEST_FLAGS_INCDEC
    DISPATCH_NEXT

h_inc32_r::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   r9d, dword ptr [r12 + rax*8]
    inc   r9d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_INCDEC
    DISPATCH_NEXT

h_dec32_r::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   r9d, dword ptr [r12 + rax*8]
    dec   r9d
    mov   qword ptr [r12 + rax*8], r9
    HARVEST_FLAGS_INCDEC
    DISPATCH_NEXT

; Constant shifts (count in 1..63): AF always cleared to 0, OF updated iff count == 1
h_shift64_ri::
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movzx eax, byte ptr [r13 + OP_U_OP]
    cmp   eax, 1
    je @sh64_shr
    ja @sh64_sar
    shl   qword ptr [r12 + r8*8], cl
    jmp @sh_harvest
@sh64_shr:
    shr   qword ptr [r12 + r8*8], cl
    jmp @sh_harvest
@sh64_sar:
    sar   qword ptr [r12 + r8*8], cl
@sh_harvest:
    seto  dl
    lahf
    movzx eax, ah
    and   eax, 0C5h                     ; CF|PF|ZF|SF, AF=0
    mov   r9, qword ptr [rbx]
    cmp   cl, 1
    jne @sh_no_of
    movzx edx, dl
    shl   edx, 11
    or    eax, edx
    and   r9, NOT 08D5h
    or    r9, rax
    mov   qword ptr [rbx], r9
    DISPATCH_NEXT
@sh_no_of:
    and   r9, NOT 00D5h                 ; preserve OF when count > 1
    or    r9, rax
    mov   qword ptr [rbx], r9
    DISPATCH_NEXT

h_shift32_ri::
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movzx eax, byte ptr [r13 + OP_U_OP]
    mov   r10d, dword ptr [r12 + r8*8]
    cmp   eax, 1
    je @sh32_shr
    ja @sh32_sar
    shl   r10d, cl
    mov   qword ptr [r12 + r8*8], r10
    jmp @sh_harvest
@sh32_shr:
    shr   r10d, cl
    mov   qword ptr [r12 + r8*8], r10
    jmp @sh_harvest
@sh32_sar:
    sar   r10d, cl
    mov   qword ptr [r12 + r8*8], r10
    jmp @sh_harvest

h_imul64_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rax*8]
    imul  rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    seto  cl
    mov   rax, qword ptr [rbx]
    and   rax, NOT 0801h
    test  cl, cl
    jz @im64_done
    or    rax, 0801h
@im64_done:
    mov   qword ptr [rbx], rax
    DISPATCH_NEXT

h_imul32_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    imul  edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    seto  cl
    mov   rax, qword ptr [rbx]
    and   rax, NOT 0801h
    test  cl, cl
    jz @im32_done
    or    rax, 0801h
@im32_done:
    mov   qword ptr [rbx], rax
    DISPATCH_NEXT

h_test64_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rax*8]
    test  rdx, qword ptr [r12 + rcx*8]
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT

h_test32_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    test  edx, dword ptr [r12 + rcx*8]
    HARVEST_FLAGS_LOGIC
    DISPATCH_NEXT

h_alu64_load::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    add   rax, qword ptr [rsi + rdx + 8]
    mov   r8, qword ptr [rax]
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    jmp   asm_exec_alu64

; ============================================================================
; 49..62: Data Movement, Bit-Ops, CMOVcc & LEA
; ============================================================================
h_mov64_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_mov32_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_mov32_ri::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_mov64_ri32::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_movsxd_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rdx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_movzx8_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movzx edx, byte ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_movzx16_rr::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movzx edx, word ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_not64_r::
    movzx eax, byte ptr [r13 + OP_U_DST]
    not   qword ptr [r12 + rax*8]
    DISPATCH_NEXT

h_not32_r::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   edx, dword ptr [r12 + rax*8]
    not   edx
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_cmovcc64_rr::
    movzx ecx, byte ptr [r13 + OP_U_OP]
    mov   rdx, qword ptr [rbx]
    call  eval_jcc_from_rflags
    test  eax, eax
    jz @cmov64_skip
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
@cmov64_skip:
    DISPATCH_NEXT

h_cmovcc32_rr::
    movzx ecx, byte ptr [r13 + OP_U_OP]
    mov   rdx, qword ptr [rbx]
    call  eval_jcc_from_rflags
    movzx ecx, byte ptr [r13 + OP_U_DST]
    test  eax, eax
    jz @cmov32_false
    movzx eax, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rax*8]
    mov   qword ptr [r12 + rcx*8], rdx
    DISPATCH_NEXT
@cmov32_false:
    ; Architectural x86-64 rule: 32-bit CMOVcc zero-extends upper 32 bits even when false!
    mov   edx, dword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rcx*8], rdx
    DISPATCH_NEXT

h_lea64_disp::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    add   rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_lea64_sib::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_SIB_SCALE]
    movzx edx, byte ptr [r13 + OP_SIB_INDEX]
    mov   rdx, qword ptr [r12 + rdx*8]
    shl   rdx, cl
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    add   rdx, qword ptr [r12 + rcx*8]
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rdx, rcx
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_lea64_rip::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx edx, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rdx, rcx
    add   rdx, r15
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rdx, rcx
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

; ============================================================================
; 63..78: 64-Entry Addend FastTLB Loads, Stores & Stack Ops
; ============================================================================
h_mov64_load::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
@load64_common:
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    add   rax, qword ptr [rsi + rdx + 8]
    mov   rdx, qword ptr [rax]
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_mov64_load_sib::
    movzx ecx, byte ptr [r13 + OP_SIB_SCALE]
    movzx eax, byte ptr [r13 + OP_SIB_INDEX]
    mov   rax, qword ptr [r12 + rax*8]
    shl   rax, cl
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    add   rax, qword ptr [r12 + rcx*8]
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @load64_common

h_mov64_load_rip::
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @load64_common

h_mov64_store::
    movzx ecx, byte ptr [r13 + OP_U_DST]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
@store64_common:
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rdi + rdx]
    jne   asm_tlb_miss_w
    add   rax, qword ptr [rdi + rdx + 8]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [rax], rdx
    DISPATCH_NEXT

h_mov64_store_sib::
    movzx ecx, byte ptr [r13 + OP_SIB_SCALE]
    movzx eax, byte ptr [r13 + OP_SIB_INDEX]
    mov   rax, qword ptr [r12 + rax*8]
    shl   rax, cl
    movzx ecx, byte ptr [r13 + OP_U_DST]
    add   rax, qword ptr [r12 + rcx*8]
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @store64_common

h_mov64_store_rip::
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @store64_common

h_mov32_load::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
@load32_common:
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FFCh
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    add   rax, qword ptr [rsi + rdx + 8]
    mov   edx, dword ptr [rax]
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_mov32_load_rip::
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @load32_common

h_mov32_store::
    movzx ecx, byte ptr [r13 + OP_U_DST]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
@store32_common:
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FFCh
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rdi + rdx]
    jne   asm_tlb_miss_w
    add   rax, qword ptr [rdi + rdx + 8]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   edx, dword ptr [r12 + rcx*8]
    mov   dword ptr [rax], edx
    DISPATCH_NEXT

h_mov32_store_rip::
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @store32_common

h_movzx8_load::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
@load8_common:
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    add   rax, qword ptr [rsi + rdx + 8]
    movzx edx, byte ptr [rax]
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_movzx8_load_sib::
    movzx ecx, byte ptr [r13 + OP_SIB_SCALE]
    movzx eax, byte ptr [r13 + OP_SIB_INDEX]
    mov   rax, qword ptr [r12 + rax*8]
    shl   rax, cl
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    add   rax, qword ptr [r12 + rcx*8]
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @load8_common

h_movzx16_load::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    add   rax, qword ptr [r12 + rcx*8]
@load16_common:
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FFEh
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    add   rax, qword ptr [rsi + rdx + 8]
    movzx edx, word ptr [rax]
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   qword ptr [r12 + rax*8], rdx
    DISPATCH_NEXT

h_movzx16_load_sib::
    movzx ecx, byte ptr [r13 + OP_SIB_SCALE]
    movzx eax, byte ptr [r13 + OP_SIB_INDEX]
    mov   rax, qword ptr [r12 + rax*8]
    shl   rax, cl
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    add   rax, qword ptr [r12 + rcx*8]
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    jmp @load16_common

h_push_r64::
    mov   rax, qword ptr [r12 + 4*8]    ; REG_RSP = 4
    sub   rax, 8
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rdi + rdx]
    jne   asm_tlb_miss_w
    mov   r8, rax
    add   r8, qword ptr [rdi + rdx + 8]
    ; Read u_src BEFORE updating RSP (architectural PUSH RSP rule!)
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]
    mov   qword ptr [r8], rdx
    mov   qword ptr [r12 + 4*8], rax
    DISPATCH_NEXT

h_pop_r64::
    mov   rax, qword ptr [r12 + 4*8]
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    mov   r8, rax
    add   r8, qword ptr [rsi + rdx + 8]
    mov   rdx, qword ptr [r8]
    add   rax, 8
    mov   qword ptr [r12 + 4*8], rax
    ; Write u_dst AFTER RSP increment (architectural POP RSP rule!)
    movzx ecx, byte ptr [r13 + OP_U_DST]
    mov   qword ptr [r12 + rcx*8], rdx
    DISPATCH_NEXT

; ============================================================================
; 79..90: Control Flow & Macro-Op Fused CMP/TEST + JCC Superinstructions
; ============================================================================
h_jcc_long::
    movzx ecx, byte ptr [r13 + OP_U_OP]
    mov   rdx, qword ptr [rbx]
    call  eval_jcc_from_rflags
    mov   edx, eax                      ; edx = taken (0 or 1)
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    add   rax, rcx
    add   rax, r15                      ; rax = next_rip
    test  edx, edx
    jz @jcc_chk_canon
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
@jcc_chk_canon:
    mov   rcx, rax
    shl   rcx, 16
    sar   rcx, 16
    cmp   rcx, rax
    jne   asm_slowpath_bounce
    jmp   asm_finish_direct_branch

h_jmp_long::
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    add   rax, rcx
    add   rax, r15
    movsxd rcx, dword ptr [r13 + OP_IMM32]
    add   rax, rcx
    mov   rcx, rax
    shl   rcx, 16
    sar   rcx, 16
    cmp   rcx, rax
    jne   asm_slowpath_bounce
    mov   edx, 1
    jmp   asm_finish_direct_branch

h_jmp_r64::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rax, qword ptr [r12 + rcx*8]
    mov   rcx, rax
    shl   rcx, 16
    sar   rcx, 16
    cmp   rcx, rax
    jne   asm_slowpath_bounce
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    mov   edx, 2
    jmp   asm_finish_direct_branch

h_call_rel32::
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15                      ; rax = next_rip (return address)
    movsxd rdx, dword ptr [r13 + OP_IMM32]
    add   rdx, rax                      ; rdx = call target
    mov   r8, rdx
    shl   r8, 16
    sar   r8, 16
    cmp   r8, rdx
    jne   asm_slowpath_bounce
    ; Push next_rip via FastTLB_W
    mov   r8, qword ptr [r12 + 4*8]
    sub   r8, 8
    mov   r9d, r8d
    and   r9d, 0FFFh
    cmp   r9d, 0FF8h
    ja    asm_slowpath_bounce
    mov   r9, r8
    shr   r9, 8
    and   r9d, 03F0h
    mov   r10, r8
    and   r10, -4096
    cmp   r10, qword ptr [rdi + r9]
    jne   asm_tlb_miss_w_r8
    mov   r10, r8
    add   r10, qword ptr [rdi + r9 + 8]
    mov   qword ptr [r10], rax
    mov   qword ptr [r12 + 4*8], r8
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    mov   rax, rdx
    mov   edx, 1
    jmp   asm_finish_direct_branch

h_call_r64::
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   rdx, qword ptr [r12 + rcx*8]  ; rdx = call target
    mov   r8, rdx
    shl   r8, 16
    sar   r8, 16
    cmp   r8, rdx
    jne   asm_slowpath_bounce
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15                      ; rax = next_rip
    mov   r8, qword ptr [r12 + 4*8]
    sub   r8, 8
    mov   r9d, r8d
    and   r9d, 0FFFh
    cmp   r9d, 0FF8h
    ja    asm_slowpath_bounce
    mov   r9, r8
    shr   r9, 8
    and   r9d, 03F0h
    mov   r10, r8
    and   r10, -4096
    cmp   r10, qword ptr [rdi + r9]
    jne   asm_tlb_miss_w_r8
    mov   r10, r8
    add   r10, qword ptr [rdi + r9 + 8]
    mov   qword ptr [r10], rax
    mov   qword ptr [r12 + 4*8], r8
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    mov   rax, rdx
    mov   edx, 2
    jmp   asm_finish_direct_branch

h_ret_near64::
    mov   rax, qword ptr [r12 + 4*8]
    mov   ecx, eax
    and   ecx, 0FFFh
    cmp   ecx, 0FF8h
    ja    asm_slowpath_bounce
    mov   rdx, rax
    shr   rdx, 8
    and   edx, 03F0h
    mov   rcx, rax
    and   rcx, -4096
    cmp   rcx, qword ptr [rsi + rdx]
    jne   asm_tlb_miss_r
    mov   r8, rax
    add   r8, qword ptr [rsi + rdx + 8]
    mov   rdx, qword ptr [r8]           ; rdx = popped target RIP
    mov   r9, rdx
    shl   r9, 16
    sar   r9, 16
    cmp   r9, rdx
    jne   asm_slowpath_bounce
    add   rax, 8
    mov   qword ptr [r12 + 4*8], rax
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    mov   rax, rdx
    mov   edx, 2
    jmp   asm_finish_direct_branch

; --- Macro-Op Fused CMP/TEST + JCC Superinstructions ---
; Layout:
;   u_op low 4 bits  = Jcc cond (0..15)
;   u_op high 4 bits = Jcc instruction byte length (2 or 6)
;   rip_off          = CMP/TEST's rip_off
;   length           = CMP/TEST length + JCC length
;   branch_rel32     = JCC signed rel32 (+12)
;   Notice: before writing RFLAGS, we validate canonical target RIP so on a
;   non-canonical branch target we bounce cleanly at CMP/TEST's rip_off!
h_cmp64_rr_jcc::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   r8, qword ptr [r12 + rax*8]
    cmp   r8, qword ptr [r12 + rcx*8]
    jmp asm_fused_cmp_jcc_tail

h_cmp64_ri_jcc::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movsxd r9, dword ptr [r13 + OP_IMM32]
    cmp   qword ptr [r12 + rax*8], r9
    jmp asm_fused_cmp_jcc_tail

h_cmp32_rr_jcc::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   r8d, dword ptr [r12 + rax*8]
    cmp   r8d, dword ptr [r12 + rcx*8]
    jmp asm_fused_cmp_jcc_tail

h_cmp32_ri_jcc::
    movzx eax, byte ptr [r13 + OP_U_DST]
    mov   r8d, dword ptr [r12 + rax*8]
    cmp   r8d, dword ptr [r13 + OP_IMM32]

asm_fused_cmp_jcc_tail:
    seto  dl
    lahf
    movzx eax, ah
    and   eax, 0D5h
    movzx edx, dl
    shl   edx, 11
    or    eax, edx
    mov   r9, qword ptr [rbx]
    and   r9, NOT 08D5h
    or    r9, rax                       ; r9 = candidate new RFLAGS (not committed yet!)
    EVAL_JCC_R9_TO_EDX
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15                      ; rax = next_rip
    test  edx, edx
    jz @fcmp_canon
    movsxd rcx, dword ptr [r13 + OP_BRANCH_REL32]
    add   rax, rcx
@fcmp_canon:
    mov   rcx, rax
    shl   rcx, 16
    sar   rcx, 16
    cmp   rcx, rax
    jne   asm_slowpath_bounce           ; bounces BEFORE modifying [rbx]!
    mov   qword ptr [rbx], r9           ; commit RFLAGS
    movzx ecx, byte ptr [r13 + OP_U_OP]
    shr   ecx, 4
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    jmp   asm_finish_direct_branch

h_test64_rr_jcc::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   r8, qword ptr [r12 + rax*8]
    test  r8, qword ptr [r12 + rcx*8]
    jmp asm_fused_test_jcc_tail

h_test32_rr_jcc::
    movzx eax, byte ptr [r13 + OP_U_DST]
    movzx ecx, byte ptr [r13 + OP_U_SRC]
    mov   r8d, dword ptr [r12 + rax*8]
    test  r8d, dword ptr [r12 + rcx*8]

asm_fused_test_jcc_tail:
    lahf
    movzx eax, ah
    and   eax, 0C4h
    mov   r9, qword ptr [rbx]
    and   r9, NOT 08D5h
    or    r9, rax                       ; r9 = candidate new RFLAGS
    EVAL_JCC_R9_TO_EDX
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    test  edx, edx
    jz @ftst_canon
    movsxd rcx, dword ptr [r13 + OP_BRANCH_REL32]
    add   rax, rcx
@ftst_canon:
    mov   rcx, rax
    shl   rcx, 16
    sar   rcx, 16
    cmp   rcx, rax
    jne   asm_slowpath_bounce
    mov   qword ptr [rbx], r9
    movzx ecx, byte ptr [r13 + OP_U_OP]
    shr   ecx, 4
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    jmp   asm_finish_direct_branch

h_dec64_r_jcc::
    movzx r10d, byte ptr [r13 + OP_U_DST]
    mov   r11, qword ptr [r12 + r10*8]
    dec   r11
    jmp   asm_fused_dec_jcc_tail

h_dec32_r_jcc::
    movzx r10d, byte ptr [r13 + OP_U_DST]
    mov   r11d, dword ptr [r12 + r10*8]
    dec   r11d

asm_fused_dec_jcc_tail:
    seto  dl
    lahf
    movzx eax, ah
    and   eax, 0D4h
    movzx edx, dl
    shl   edx, 11
    or    eax, edx
    mov   r9, qword ptr [rbx]
    and   r9, NOT 08D4h
    or    r9, rax                       ; r9 = candidate new RFLAGS (preserves CF!)
    EVAL_JCC_R9_TO_EDX
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    test  edx, edx
    jz    @fdec_canon
    movsxd rcx, dword ptr [r13 + OP_BRANCH_REL32]
    add   rax, rcx
@fdec_canon:
    mov   rcx, rax
    shl   rcx, 16
    sar   rcx, 16
    cmp   rcx, rax
    jne   asm_slowpath_bounce
    mov   qword ptr [r12 + r10*8], r11
    mov   qword ptr [rbx], r9
    movzx ecx, byte ptr [r13 + OP_U_OP]
    shr   ecx, 4
    mov   r8, qword ptr [r14 + FRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    jmp   asm_finish_direct_branch

; 94: BB_OP_END_BLOCK (sentinel after straight-line block)
ALIGN 16
h_end_block::
    mov   rcx, qword ptr [r14 + FRM_CUR_BB]
    mov   rax, qword ptr [rcx + BB_END_RIP]
    xor   edx, edx                      ; taken = 0 (fallthrough)
    jmp   asm_finish_direct_branch

cpueaxh_bb_exec_asm ENDP

; ============================================================================
; Dedicated Traced BasicBlock Executor (single active CPUEAXH_HOOK_CODE_PRE)
; Keeps zero overhead on the unhooked cpueaxh_bb_exec_asm fast path while
; giving hooked execution hardware LAHF+SETO flags & direct callback dispatch!
; Pinned callee-saved regs (both Win64 & SysV): R12=regs, R13=op, R14=frame,
; R15=start_rip, RBX=p_rflags, RBP=budget.
; ============================================================================
ALIGN 16
cpueaxh_trace_exec_asm PROC FRAME
    push  rbx
    .pushreg rbx
    push  rbp
    .pushreg rbp
    push  r12
    .pushreg r12
    push  r13
    .pushreg r13
    push  r14
    .pushreg r14
    push  r15
    .pushreg r15
    sub   rsp, 40
    .allocstack 40
    .endprolog

    mov   r14, rcx
    mov   r12, qword ptr [r14 + TFRM_REGS]
    mov   rbx, qword ptr [r14 + TFRM_P_RFLAGS]
    mov   rbp, qword ptr [r14 + TFRM_BUDGET]
    mov   rcx, qword ptr [r14 + TFRM_CUR_BB]
    mov   r15, qword ptr [rcx + BB_START_RIP]
    mov   rax, qword ptr [r14 + TFRM_START_OP]
    test  rax, rax
    jnz   @tr_have_start
    mov   eax, dword ptr [rcx + BB_OP_OFFSET]
    shl   rax, 4
    add   rax, qword ptr [r14 + TFRM_OP_POOL]
@tr_have_start:
    mov   qword ptr [r14 + TFRM_START_OP], 0
    mov   r13, rax

ALIGN 16
@tr_loop:
    test  rbp, rbp
    jz    @tr_ret_ok
    movzx eax, byte ptr [r13 + OP_KIND]
    cmp   eax, 94
    je    @tr_end_block

    ; cur_rip = start_rip + op->rip_off
    movzx r8d, word ptr [r13 + OP_RIP_OFF]
    add   r8, r15
    mov   r9, qword ptr [r14 + TFRM_P_RIP]
    mov   qword ptr [r9], r8
    mov   r9, qword ptr [r14 + TFRM_UNTIL_RIP]
    test  r9, r9
    jz    @tr_no_until
    cmp   r8, r9
    je    @tr_ret_ok
@tr_no_until:

    ; Range check matching cpueaxh_range_contains:
    ;   end == 0 => address >= begin (so (0, 0) matches all)
    ;   end != 0 => address >= begin && address <= end
    mov   r9, qword ptr [r14 + TFRM_HOOK_BEGIN]
    mov   r10, qword ptr [r14 + TFRM_HOOK_END]
    test  r10, r10
    jz    @tr_end_zero
    cmp   r8, r9
    jb    @tr_exec_op
    cmp   r8, r10
    ja    @tr_exec_op
    jmp   @tr_fire_cb
@tr_end_zero:
    cmp   r8, r9
    jb    @tr_exec_op

@tr_fire_cb:
    mov   rcx, qword ptr [r14 + TFRM_ENGINE]
    mov   rdx, r8
    mov   r8, qword ptr [r14 + TFRM_USER_DATA]
    call  qword ptr [r14 + TFRM_CODE_PRE_CB]

    ; Check stop_req, hook_ver mutation, or RIP modified by callback
    mov   rcx, qword ptr [r14 + TFRM_STOP_REQ]
    test  rcx, rcx
    jz    @tr_chk_ver
    cmp   dword ptr [rcx], 0
    jne   @tr_ret_ok
@tr_chk_ver:
    mov   rcx, qword ptr [r14 + TFRM_P_HOOK_VER]
    mov   eax, dword ptr [rcx]
    cmp   eax, dword ptr [r14 + TFRM_INIT_HOOK_VER]
    jne   @tr_ret_post_cb
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    add   rax, r15
    mov   rcx, qword ptr [r14 + TFRM_P_RIP]
    cmp   qword ptr [rcx], rax
    jne   @tr_ret_post_cb

@tr_exec_op:
    movzx eax, byte ptr [r13 + OP_KIND]
    cmp   eax, 34
    je    @tr_alu64_rr
    cmp   eax, 35
    je    @tr_alu64_ri
    cmp   eax, 36
    je    @tr_alu32_rr
    cmp   eax, 37
    je    @tr_alu32_ri
    cmp   eax, 38
    je    @tr_inc64
    cmp   eax, 39
    je    @tr_dec64
    cmp   eax, 40
    je    @tr_inc32
    cmp   eax, 41
    je    @tr_dec32
    cmp   eax, 46
    je    @tr_test64
    cmp   eax, 47
    je    @tr_test32
    cmp   eax, 49
    je    @tr_mov64_rr
    cmp   eax, 50
    je    @tr_mov32_rr
    cmp   eax, 51
    je    @tr_mov32_ri
    cmp   eax, 52
    je    @tr_mov64_ri32
    cmp   eax, 79
    je    @tr_jcc_long
    cmp   eax, 80
    je    @tr_jmp_long
    jmp   @tr_slowpath

@tr_alu64_rr:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx r9d, byte ptr [r13 + OP_U_SRC]
    mov   r10, qword ptr [r12 + r9*8]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    cmp   ecx, 0
    je    @tr_a64rr_add
    cmp   ecx, 1
    je    @tr_a64rr_or
    cmp   ecx, 4
    je    @tr_a64rr_and
    cmp   ecx, 5
    je    @tr_a64rr_sub
    cmp   ecx, 6
    je    @tr_a64rr_xor
    cmp   ecx, 7
    jne   @tr_slowpath
    cmp   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a64rr_add:
    add   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a64rr_sub:
    sub   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a64rr_xor:
    xor   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op
@tr_a64rr_and:
    and   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op
@tr_a64rr_or:
    or    qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op

@tr_alu64_ri:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movsxd r10, dword ptr [r13 + OP_IMM32]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    cmp   ecx, 0
    je    @tr_a64ri_add
    cmp   ecx, 1
    je    @tr_a64ri_or
    cmp   ecx, 4
    je    @tr_a64ri_and
    cmp   ecx, 5
    je    @tr_a64ri_sub
    cmp   ecx, 6
    je    @tr_a64ri_xor
    cmp   ecx, 7
    jne   @tr_slowpath
    cmp   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a64ri_add:
    add   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a64ri_sub:
    sub   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a64ri_xor:
    xor   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op
@tr_a64ri_and:
    and   qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op
@tr_a64ri_or:
    or    qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op

@tr_alu32_rr:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx r9d, byte ptr [r13 + OP_U_SRC]
    mov   r10d, dword ptr [r12 + r9*8]
    mov   r11d, dword ptr [r12 + r8*8]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    cmp   ecx, 0
    je    @tr_a32rr_add
    cmp   ecx, 1
    je    @tr_a32rr_or
    cmp   ecx, 4
    je    @tr_a32rr_and
    cmp   ecx, 5
    je    @tr_a32rr_sub
    cmp   ecx, 6
    je    @tr_a32rr_xor
    cmp   ecx, 7
    jne   @tr_slowpath
    cmp   r11d, r10d
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a32rr_add:
    add   r11d, r10d
    HARVEST_FLAGS_ALL
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32rr_sub:
    sub   r11d, r10d
    HARVEST_FLAGS_ALL
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32rr_xor:
    xor   r11d, r10d
    HARVEST_FLAGS_LOGIC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32rr_and:
    and   r11d, r10d
    HARVEST_FLAGS_LOGIC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32rr_or:
    or    r11d, r10d
    HARVEST_FLAGS_LOGIC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op

@tr_alu32_ri:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    mov   r10d, dword ptr [r13 + OP_IMM32]
    mov   r11d, dword ptr [r12 + r8*8]
    movzx ecx, byte ptr [r13 + OP_U_OP]
    cmp   ecx, 0
    je    @tr_a32ri_add
    cmp   ecx, 1
    je    @tr_a32ri_or
    cmp   ecx, 4
    je    @tr_a32ri_and
    cmp   ecx, 5
    je    @tr_a32ri_sub
    cmp   ecx, 6
    je    @tr_a32ri_xor
    cmp   ecx, 7
    jne   @tr_slowpath
    cmp   r11d, r10d
    HARVEST_FLAGS_ALL
    jmp   @tr_next_op
@tr_a32ri_add:
    add   r11d, r10d
    HARVEST_FLAGS_ALL
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32ri_sub:
    sub   r11d, r10d
    HARVEST_FLAGS_ALL
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32ri_xor:
    xor   r11d, r10d
    HARVEST_FLAGS_LOGIC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32ri_and:
    and   r11d, r10d
    HARVEST_FLAGS_LOGIC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op
@tr_a32ri_or:
    or    r11d, r10d
    HARVEST_FLAGS_LOGIC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op

@tr_inc64:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    inc   qword ptr [r12 + r8*8]
    HARVEST_FLAGS_INCDEC
    jmp   @tr_next_op

@tr_dec64:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    dec   qword ptr [r12 + r8*8]
    HARVEST_FLAGS_INCDEC
    jmp   @tr_next_op

@tr_inc32:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    mov   r11d, dword ptr [r12 + r8*8]
    inc   r11d
    HARVEST_FLAGS_INCDEC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op

@tr_dec32:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    mov   r11d, dword ptr [r12 + r8*8]
    dec   r11d
    HARVEST_FLAGS_INCDEC
    mov   qword ptr [r12 + r8*8], r11
    jmp   @tr_next_op

@tr_test64:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx r9d, byte ptr [r13 + OP_U_SRC]
    mov   r10, qword ptr [r12 + r9*8]
    test  qword ptr [r12 + r8*8], r10
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op

@tr_test32:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx r9d, byte ptr [r13 + OP_U_SRC]
    mov   r10d, dword ptr [r12 + r9*8]
    test  dword ptr [r12 + r8*8], r10d
    HARVEST_FLAGS_LOGIC
    jmp   @tr_next_op

@tr_mov64_rr:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx r9d, byte ptr [r13 + OP_U_SRC]
    mov   rax, qword ptr [r12 + r9*8]
    mov   qword ptr [r12 + r8*8], rax
    jmp   @tr_next_op

@tr_mov32_rr:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movzx r9d, byte ptr [r13 + OP_U_SRC]
    mov   eax, dword ptr [r12 + r9*8]
    mov   qword ptr [r12 + r8*8], rax
    jmp   @tr_next_op

@tr_mov32_ri:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    mov   eax, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + r8*8], rax
    jmp   @tr_next_op

@tr_mov64_ri32:
    movzx r8d, byte ptr [r13 + OP_U_DST]
    movsxd rax, dword ptr [r13 + OP_IMM32]
    mov   qword ptr [r12 + r8*8], rax
    jmp   @tr_next_op

@tr_jcc_long:
    mov   r9, qword ptr [rbx]
    EVAL_JCC_R9_TO_EDX
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15                      ; rax = fallthrough RIP
    test  edx, edx
    jz    @tr_branch_have_dst
    movsxd r8, dword ptr [r13 + OP_IMM32]
    add   rax, r8
    jmp   @tr_branch_have_dst

@tr_jmp_long:
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    add   rax, rcx
    add   rax, r15
    movsxd r8, dword ptr [r13 + OP_IMM32]
    add   rax, r8

@tr_branch_have_dst:
    mov   r8, rax
    shl   r8, 16
    sar   r8, 16
    cmp   r8, rax
    jne   @tr_slowpath
    mov   r8, qword ptr [r14 + TFRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    mov   r8, qword ptr [r14 + TFRM_P_RIP]
    mov   qword ptr [r8], rax
    inc   qword ptr [r14 + TFRM_EXECUTED_ADD]
    dec   rbp
    jz    @tr_ret_ok
    mov   rcx, qword ptr [r14 + TFRM_PENDING_IRQ]
    cmp   byte ptr [rcx], 0
    jne   @tr_ret_ok
    jmp   @tr_chain_to_rax

@tr_next_op:
    inc   qword ptr [r14 + TFRM_EXECUTED_ADD]
    dec   rbp
    jz    @tr_ret_ok_adv
    mov   rcx, qword ptr [r14 + TFRM_PENDING_IRQ]
    cmp   byte ptr [rcx], 0
    jne   @tr_ret_ok_adv
    add   r13, SIZEOF_OP
    jmp   @tr_loop

@tr_ret_ok_adv:
    movzx eax, word ptr [r13 + OP_RIP_OFF]
    movzx ecx, byte ptr [r13 + OP_LENGTH]
    mov   r8, qword ptr [r14 + TFRM_P_LAST_SIZE]
    mov   dword ptr [r8], ecx
    add   rax, rcx
    add   rax, r15
    mov   rcx, qword ptr [r14 + TFRM_P_RIP]
    mov   qword ptr [rcx], rax
    jmp   @tr_ret_ok

@tr_end_block:
    mov   rcx, qword ptr [r14 + TFRM_CUR_BB]
    mov   rax, qword ptr [rcx + BB_END_RIP]
    mov   r8, qword ptr [r14 + TFRM_P_RIP]
    mov   qword ptr [r8], rax

@tr_chain_to_rax:
    ; Same-page direct lookup in bb_slots for traced BB (mode_bits already has 0x80)
    mov   r8, rax
    xor   r8, r15
    cmp   r8, 1000h
    jae   @tr_ret_ok
    mov   rdx, rax
    mov   r8, rax
    shr   r8, 11
    xor   rdx, r8
    mov   r8, rax
    shr   r8, 23
    xor   rdx, r8
    and   edx, dword ptr [r14 + TFRM_BB_SLOT_MASK]
    lea   r8, [rdx + rdx*2]
    shl   r8, 4
    add   r8, qword ptr [r14 + TFRM_BB_SLOTS]
    mov   rcx, qword ptr [r14 + TFRM_CUR_BB]
    cmp   qword ptr [r8 + BB_START_RIP], rax
    jne   @tr_ret_ok
    mov   r10, qword ptr [rcx + BB_PHYS_TAG]
    cmp   qword ptr [r8 + BB_PHYS_TAG], r10
    jne   @tr_ret_ok
    mov   r10, qword ptr [rcx + BB_VERSION]
    cmp   qword ptr [r8 + BB_VERSION], r10
    jne   @tr_ret_ok
    mov   r10b, byte ptr [rcx + BB_MODE_BITS]
    cmp   byte ptr [r8 + BB_MODE_BITS], r10b
    jne   @tr_ret_ok
    cmp   byte ptr [r8 + BB_COUNT], 0
    je    @tr_ret_ok
    mov   qword ptr [r14 + TFRM_CUR_BB], r8
    mov   r15, rax
    mov   eax, dword ptr [r8 + BB_OP_OFFSET]
    shl   rax, 4
    add   rax, qword ptr [r14 + TFRM_OP_POOL]
    mov   r13, rax
    jmp   @tr_loop

@tr_slowpath:
    ; Callback ALREADY fired for r13; tell C++ to execute op_idx directly and resume!
    mov   rcx, qword ptr [r14 + TFRM_CUR_BB]
    mov   eax, dword ptr [rcx + BB_OP_OFFSET]
    shl   rax, 4
    add   rax, qword ptr [r14 + TFRM_OP_POOL]
    mov   rdx, r13
    sub   rdx, rax
    shr   rdx, 4
    mov   dword ptr [r14 + TFRM_OUT_OP_IDX], edx
    mov   eax, BB_ASM_RET_SLOWPATH
    jmp   @tr_epilogue

@tr_ret_post_cb:
    mov   eax, BB_ASM_RET_POST_CB
    jmp   @tr_epilogue

@tr_ret_ok:
    xor   eax, eax

@tr_epilogue:
    mov   qword ptr [r14 + TFRM_BUDGET], rbp
    add   rsp, 40
    pop   r15
    pop   r14
    pop   r13
    pop   r12
    pop   rbp
    pop   rbx
    ret

cpueaxh_trace_exec_asm ENDP

; ============================================================================
; Direct-Threaded Dispatch Table (must match BBOpKind 0..92 one-for-one)
; ============================================================================
.const
ALIGN 8
bb_asm_dispatch_table LABEL QWORD
    DQ asm_slowpath_bounce  ; 0:  BB_OP_NONE
    DQ h_add64_rr_nf        ; 1:  BB_OP_ADD64_RR_NF
    DQ h_sub64_rr_nf        ; 2:  BB_OP_SUB64_RR_NF
    DQ h_xor64_rr_nf        ; 3:  BB_OP_XOR64_RR_NF
    DQ h_and64_rr_nf        ; 4:  BB_OP_AND64_RR_NF
    DQ h_or64_rr_nf         ; 5:  BB_OP_OR64_RR_NF
    DQ h_add64_ri_nf        ; 6:  BB_OP_ADD64_RI_NF
    DQ h_sub64_ri_nf        ; 7:  BB_OP_SUB64_RI_NF
    DQ h_xor64_ri_nf        ; 8:  BB_OP_XOR64_RI_NF
    DQ h_and64_ri_nf        ; 9:  BB_OP_AND64_RI_NF
    DQ h_or64_ri_nf         ; 10: BB_OP_OR64_RI_NF
    DQ h_alu64_load_nf      ; 11: BB_OP_ALU64_LOAD_NF
    DQ h_add32_rr_nf        ; 12: BB_OP_ADD32_RR_NF
    DQ h_sub32_rr_nf        ; 13: BB_OP_SUB32_RR_NF
    DQ h_xor32_rr_nf        ; 14: BB_OP_XOR32_RR_NF
    DQ h_and32_rr_nf        ; 15: BB_OP_AND32_RR_NF
    DQ h_or32_rr_nf         ; 16: BB_OP_OR32_RR_NF
    DQ h_add32_ri_nf        ; 17: BB_OP_ADD32_RI_NF
    DQ h_sub32_ri_nf        ; 18: BB_OP_SUB32_RI_NF
    DQ h_xor32_ri_nf        ; 19: BB_OP_XOR32_RI_NF
    DQ h_and32_ri_nf        ; 20: BB_OP_AND32_RI_NF
    DQ h_or32_ri_nf         ; 21: BB_OP_OR32_RI_NF
    DQ h_inc64_r_nf         ; 22: BB_OP_INC64_R_NF
    DQ h_dec64_r_nf         ; 23: BB_OP_DEC64_R_NF
    DQ h_inc32_r_nf         ; 24: BB_OP_INC32_R_NF
    DQ h_dec32_r_nf         ; 25: BB_OP_DEC32_R_NF
    DQ h_shl64_ri_nf        ; 26: BB_OP_SHL64_RI_NF
    DQ h_shr64_ri_nf        ; 27: BB_OP_SHR64_RI_NF
    DQ h_sar64_ri_nf        ; 28: BB_OP_SAR64_RI_NF
    DQ h_shl32_ri_nf        ; 29: BB_OP_SHL32_RI_NF
    DQ h_shr32_ri_nf        ; 30: BB_OP_SHR32_RI_NF
    DQ h_sar32_ri_nf        ; 31: BB_OP_SAR32_RI_NF
    DQ h_imul64_rr_nf       ; 32: BB_OP_IMUL64_RR_NF
    DQ h_imul32_rr_nf       ; 33: BB_OP_IMUL32_RR_NF
    DQ h_alu64_rr           ; 34: BB_OP_ALU64_RR
    DQ h_alu64_ri           ; 35: BB_OP_ALU64_RI
    DQ h_alu32_rr           ; 36: BB_OP_ALU32_RR
    DQ h_alu32_ri           ; 37: BB_OP_ALU32_RI
    DQ h_inc64_r            ; 38: BB_OP_INC64_R
    DQ h_dec64_r            ; 39: BB_OP_DEC64_R
    DQ h_inc32_r            ; 40: BB_OP_INC32_R
    DQ h_dec32_r            ; 41: BB_OP_DEC32_R
    DQ h_shift64_ri         ; 42: BB_OP_SHIFT64_RI
    DQ h_shift32_ri         ; 43: BB_OP_SHIFT32_RI
    DQ h_imul64_rr          ; 44: BB_OP_IMUL64_RR
    DQ h_imul32_rr          ; 45: BB_OP_IMUL32_RR
    DQ h_test64_rr          ; 46: BB_OP_TEST64_RR
    DQ h_test32_rr          ; 47: BB_OP_TEST32_RR
    DQ h_alu64_load         ; 48: BB_OP_ALU64_LOAD
    DQ h_mov64_rr           ; 49: BB_OP_MOV64_RR
    DQ h_mov32_rr           ; 50: BB_OP_MOV32_RR
    DQ h_mov32_ri           ; 51: BB_OP_MOV32_RI
    DQ h_mov64_ri32         ; 52: BB_OP_MOV64_RI32
    DQ h_movsxd_rr          ; 53: BB_OP_MOVSXD_RR
    DQ h_movzx8_rr          ; 54: BB_OP_MOVZX8_RR
    DQ h_movzx16_rr         ; 55: BB_OP_MOVZX16_RR
    DQ h_not64_r            ; 56: BB_OP_NOT64_R
    DQ h_not32_r            ; 57: BB_OP_NOT32_R
    DQ h_cmovcc64_rr        ; 58: BB_OP_CMOVCC64_RR
    DQ h_cmovcc32_rr        ; 59: BB_OP_CMOVCC32_RR
    DQ h_lea64_disp         ; 60: BB_OP_LEA64_DISP
    DQ h_lea64_sib          ; 61: BB_OP_LEA64_SIB
    DQ h_lea64_rip          ; 62: BB_OP_LEA64_RIP
    DQ h_mov64_load         ; 63: BB_OP_MOV64_LOAD
    DQ h_mov64_load_sib     ; 64: BB_OP_MOV64_LOAD_SIB
    DQ h_mov64_load_rip     ; 65: BB_OP_MOV64_LOAD_RIP
    DQ h_mov64_store        ; 66: BB_OP_MOV64_STORE
    DQ h_mov64_store_sib    ; 67: BB_OP_MOV64_STORE_SIB
    DQ h_mov64_store_rip    ; 68: BB_OP_MOV64_STORE_RIP
    DQ h_mov32_load         ; 69: BB_OP_MOV32_LOAD
    DQ h_mov32_load_rip     ; 70: BB_OP_MOV32_LOAD_RIP
    DQ h_mov32_store        ; 71: BB_OP_MOV32_STORE
    DQ h_mov32_store_rip    ; 72: BB_OP_MOV32_STORE_RIP
    DQ h_movzx8_load        ; 73: BB_OP_MOVZX8_LOAD
    DQ h_movzx8_load_sib    ; 74: BB_OP_MOVZX8_LOAD_SIB
    DQ h_movzx16_load       ; 75: BB_OP_MOVZX16_LOAD
    DQ h_movzx16_load_sib   ; 76: BB_OP_MOVZX16_LOAD_SIB
    DQ h_push_r64           ; 77: BB_OP_PUSH_R64
    DQ h_pop_r64            ; 78: BB_OP_POP_R64
    DQ h_jcc_long           ; 79: BB_OP_JCC_LONG
    DQ h_jmp_long           ; 80: BB_OP_JMP_LONG
    DQ h_jmp_r64            ; 81: BB_OP_JMP_R64
    DQ h_call_rel32         ; 82: BB_OP_CALL_REL32
    DQ h_call_r64           ; 83: BB_OP_CALL_R64
    DQ h_ret_near64         ; 84: BB_OP_RET_NEAR64
    DQ h_cmp64_rr_jcc       ; 85: BB_OP_CMP64_RR_JCC
    DQ h_cmp64_ri_jcc       ; 86: BB_OP_CMP64_RI_JCC
    DQ h_cmp32_rr_jcc       ; 87: BB_OP_CMP32_RR_JCC
    DQ h_cmp32_ri_jcc       ; 88: BB_OP_CMP32_RI_JCC
    DQ h_test64_rr_jcc      ; 89: BB_OP_TEST64_RR_JCC
    DQ h_test32_rr_jcc      ; 90: BB_OP_TEST32_RR_JCC
    DQ h_dec64_r_jcc        ; 91: BB_OP_DEC64_R_JCC
    DQ h_dec32_r_jcc        ; 92: BB_OP_DEC32_R_JCC
    DQ asm_slowpath_bounce  ; 93: BB_OP_FALLBACK
    DQ h_end_block          ; 94: BB_OP_END_BLOCK

END
