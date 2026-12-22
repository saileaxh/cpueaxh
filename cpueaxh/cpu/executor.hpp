// cpu/executor.hpp - Instruction fetch-decode-dispatch main loop.
//
// The instruction stream is decoded once per static program counter and the
// resulting DecodedInst is cached by RIP, code-version and CPU-mode key (see
// cpu/inst_cache.hpp). On a hit we skip prefix scanning, opcode classification
// and the long if/else dispatch ladder, going straight to the cached handler.

// Maximum bytes we fetch ahead per instruction (Intel max is 15 bytes). The
// canonical definition lives in dispatch_helpers.hpp; we re-affirm the value
// here so other translation units that include just executor.hpp keep working.
#ifndef MAX_INST_FETCH
#define MAX_INST_FETCH 15
#endif

static_assert(MAX_INST_FETCH == DECODED_INST_MAX_BYTES,
    "MAX_INST_FETCH and DECODED_INST_MAX_BYTES must match");

// Result codes for cpu_step / cpu_run
#define CPU_STEP_OK        0
#define CPU_STEP_HALT      1   // HLT encountered
#define CPU_STEP_FETCH_ERR 2   // no bytes readable at rip
#define CPU_STEP_UD        3   // unrecognised opcode
#define CPU_STEP_EXCEPTION 4   // pending CPU exception

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// Fetch up to MAX_INST_FETCH bytes from virtual memory starting at addr.
// Returns the number of bytes actually read. Intentionally does NOT trigger
// MEM_FETCH hooks: the prefetch buffer is up to 15 bytes wide, far larger
// than the 1..11 bytes any single instruction actually consumes, so notifying
// at fetch time would over-fire on the bytes that belong to the *next*
// instruction. The notify pass below (cpu_executor_notify_fetched_bytes)
// runs once we know the decoder's true consumption count and notifies only
// the bytes that this instruction is actually executing.
int fetch_instruction_bytes(CPU_CONTEXT* ctx, uint64_t addr, uint8_t* buf) {
    if (!ctx || !buf || cpu_has_exception(ctx)) {
        return 0;
    }

    if (cpu_can_use_page_fast_path(ctx)) {
        int n = 0;
        while (n < MAX_INST_FETCH) {
            const uint64_t current_address = addr + (uint64_t)n;
            uint8_t* ptr = NULL;
            if (cpu_resolve_memory_access(ctx, current_address, MM_PROT_EXEC, &ptr, current_address, 1, 0) != MM_ACCESS_OK) {
                break;
            }

            size_t chunk = cpu_page_bytes_remaining(current_address);
            const size_t remaining = (size_t)(MAX_INST_FETCH - n);
            if (chunk > remaining) {
                chunk = remaining;
            }

            CPUEAXH_MEMCPY(buf + n, ptr, chunk);
            mm_mark_page_executed(ctx->mem_mgr, current_address);
            n += (int)chunk;
        }
        return n;
    }

    // Slow path (resolver doesn't allow a contiguous host pointer): walk
    // the instruction byte-by-byte. We do NOT notify MEM_FETCH here for the
    // same reason as the fast path above -- the post-decode notify pass
    // (cpu_executor_notify_fetched_bytes) fires hooks once the decoder has
    // told us how many bytes the instruction actually consumed.
    int n = 0;
    for (int i = 0; i < MAX_INST_FETCH; i++) {
        uint8_t* ptr = NULL;
        if (cpu_resolve_memory_access(ctx, addr + (uint64_t)i, MM_PROT_EXEC, &ptr, addr + (uint64_t)i, 1, 0) != MM_ACCESS_OK) {
            break;
        }
        buf[i] = *ptr;
        mm_mark_page_executed(ctx->mem_mgr, addr + (uint64_t)i);
        n++;
    }
    return n;
}

// Fire MEM_FETCH hooks for the bytes the decoder actually consumed for this
// instruction. Called once we have a resolved DecodedInst (either from cache
// or freshly decoded) and right before the handler runs, so the user-visible
// notification order matches "fetch -> read/write" expected by Unicorn-style
// hosts. Bytes are read out of decoded->bytes (the cache entry's own copy),
// which is what the executor will actually execute against.
//
// IMPORTANT: byte_count records how many bytes were COPIED into the cache
// (up to MAX_INST_FETCH=15, the prefetch-buffer width), NOT how many bytes
// the decoded instruction actually executes. The "true" length lives in
// `length`, which the fast-handler attach pass and the inline RET/Jcc path
// stamp from the underlying decode_*_instruction probe. Using byte_count
// here would re-fire MEM_FETCH for bytes belonging to the *next* instruction,
// which is exactly the bug this notify pass exists to fix.
//
// For the rare entries where `length == 0` (handler attached but no probe ran
// successfully -- e.g. an exotic shape that fell through every attach_one
// branch), fall back to byte_count so we still notify *something* rather
// than silently dropping the hook. That degraded case is at worst the old
// behaviour, never worse.
static inline void cpu_executor_notify_fetched_bytes(CPU_CONTEXT* ctx, uint64_t rip, const DecodedInst* decoded) {
    if (!cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_FETCH)) {
        return;
    }
    int count = (int)decoded->length;
    if (count <= 0) {
        count = (int)decoded->byte_count;
    }
    if (count > (int)decoded->byte_count) {
        count = (int)decoded->byte_count;
    }
    for (int i = 0; i < count; i++) {
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_FETCH, rip + (uint64_t)i, 1, decoded->bytes[i]);
    }
}

// Inline RET near (0xC3) implementation. Mirrors the legacy fast path so
// hot return-heavy workloads avoid an extra function call indirection.
static inline void cpu_executor_inline_ret_no_imm(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    ctx->last_inst_size = (int)dec->near_ret_prefix_len + 1;
    if (dec->near_ret_op_size == 16) {
        uint16_t target = pop_value16(ctx);
        if (cpu_has_exception(ctx)) {
            return;
        }
        cpu_assign_rip_checked(ctx, target, 16);
    }
    else if (dec->near_ret_op_size == 32) {
        uint32_t target = pop_value32(ctx);
        if (cpu_has_exception(ctx)) {
            return;
        }
        cpu_assign_rip_checked(ctx, target, 32);
    }
    else {
        uint64_t target = pop_value64(ctx);
        if (cpu_has_exception(ctx)) {
            return;
        }
        cpu_assign_rip_checked(ctx, target, 64);
    }
}

// Inline RET near with imm16 release (0xC2). Same rationale as above.
static inline void cpu_executor_inline_ret_imm16(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    const int near_ret_prefix_len = (int)dec->near_ret_prefix_len;
    const int operand_size = (int)dec->near_ret_op_size;
    const uint16_t imm16 = dec->inline_imm16;

    ctx->last_inst_size = near_ret_prefix_len + 3;
    if (operand_size == 16) {
        uint16_t target = pop_value16(ctx);
        if (cpu_has_exception(ctx)) {
            return;
        }
        cpu_assign_rip_checked(ctx, target, 16);
    }
    else if (operand_size == 32) {
        uint32_t target = pop_value32(ctx);
        if (cpu_has_exception(ctx)) {
            return;
        }
        cpu_assign_rip_checked(ctx, target, 32);
    }
    else {
        uint64_t target = pop_value64(ctx);
        if (cpu_has_exception(ctx)) {
            return;
        }
        if (!cpu_assign_rip_checked(ctx, target, 64)) {
            return;
        }
    }

    if (get_stack_addr_size(ctx) == 64) {
        ctx->regs[REG_RSP] += imm16;
    }
    else if (get_stack_addr_size(ctx) == 32) {
        uint32_t esp = (uint32_t)(ctx->regs[REG_RSP] & 0xFFFFFFFFu);
        esp += imm16;
        ctx->regs[REG_RSP] = (ctx->regs[REG_RSP] & ~0xFFFFFFFFULL) | esp;
    }
    else {
        uint16_t sp = (uint16_t)(ctx->regs[REG_RSP] & 0xFFFFu);
        sp = (uint16_t)(sp + imm16);
        ctx->regs[REG_RSP] = (ctx->regs[REG_RSP] & ~0xFFFFULL) | sp;
    }
}

// Evaluate a Jcc condition code (low 4 bits of opcode) directly from RFLAGS.
// Shared between the short and near long-mode inline paths.
static inline bool cpu_executor_eval_jcc_condition(uint64_t flags, uint8_t cond) {
    const bool cf = (flags & RFLAGS_CF) != 0;
    const bool zf = (flags & RFLAGS_ZF) != 0;
    const bool sf = (flags & RFLAGS_SF) != 0;
    const bool of = (flags & RFLAGS_OF) != 0;
    const bool pf = (flags & RFLAGS_PF) != 0;
    switch (cond) {
    case 0x0: return of;                    // JO
    case 0x1: return !of;                   // JNO
    case 0x2: return cf;                    // JB
    case 0x3: return !cf;                   // JAE
    case 0x4: return zf;                    // JE
    case 0x5: return !zf;                   // JNE
    case 0x6: return cf || zf;              // JBE
    case 0x7: return !cf && !zf;            // JA
    case 0x8: return sf;                    // JS
    case 0x9: return !sf;                   // JNS
    case 0xA: return pf;                    // JP
    case 0xB: return !pf;                   // JNP
    case 0xC: return sf != of;              // JL
    case 0xD: return sf == of;              // JGE
    case 0xE: return zf || (sf != of);      // JLE
    default:  return !zf && (sf == of);     // JG (cond == 0xF)
    }
}

// Inline short Jcc rel8 evaluation in 64-bit long mode. The decoder pre-stamps
// the condition code and signed displacement; we re-derive the boolean from
// RFLAGS and either fall through (rip += 2) or take the branch.
static inline void cpu_executor_inline_jcc_short_longmode(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    const uint64_t next_rip = ctx->rip + 2u;
    if (cpu_executor_eval_jcc_condition(ctx->rflags, dec->inline_jcc_cond)) {
        cpu_assign_rip_checked(ctx, next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp, 64);
    } else {
        cpu_assign_rip_checked(ctx, next_rip, 64);
    }
    ctx->last_inst_size = 2;
}

// Inline near Jcc rel32 evaluation in 64-bit long mode (0x0F 0x80..0x8F).
static inline void cpu_executor_inline_jcc_near_longmode(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    const uint64_t next_rip = ctx->rip + 6u;
    if (cpu_executor_eval_jcc_condition(ctx->rflags, dec->inline_jcc_cond)) {
        cpu_assign_rip_checked(ctx, next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32, 64);
    } else {
        cpu_assign_rip_checked(ctx, next_rip, 64);
    }
    ctx->last_inst_size = 6;
}

// Execute a specialized 64-bit long-mode inline ALU micro-op on (dst_val, rhs).
static inline void cpu_executor_apply_alu64(CPU_CONTEXT* ctx, uint8_t u_op, uint8_t dst_reg, uint64_t dst_val, uint64_t rhs) {
    switch (u_op) {
    case DECODED_ALU_ADD: {
        const uint64_t res = dst_val + rhs;
        ctx->regs[dst_reg] = res;
        cpu_set_flags_add64(ctx, dst_val, rhs, res);
        break;
    }
    case DECODED_ALU_SUB: {
        const uint64_t res = dst_val - rhs;
        ctx->regs[dst_reg] = res;
        cpu_set_flags_sub64(ctx, dst_val, rhs, res);
        break;
    }
    case DECODED_ALU_XOR: {
        const uint64_t res = dst_val ^ rhs;
        ctx->regs[dst_reg] = res;
        cpu_set_flags_logic64(ctx, res);
        break;
    }
    case DECODED_ALU_AND: {
        const uint64_t res = dst_val & rhs;
        ctx->regs[dst_reg] = res;
        cpu_set_flags_logic64(ctx, res);
        break;
    }
    case DECODED_ALU_OR: {
        const uint64_t res = dst_val | rhs;
        ctx->regs[dst_reg] = res;
        cpu_set_flags_logic64(ctx, res);
        break;
    }
    default: { // DECODED_ALU_CMP
        const uint64_t res = dst_val - rhs;
        cpu_set_flags_sub64(ctx, dst_val, rhs, res);
        break;
    }
    }
}

// Execute a specialized 32-bit long-mode inline ALU micro-op (zero-extends to 64-bit).
static inline void cpu_executor_apply_alu32(CPU_CONTEXT* ctx, uint8_t u_op, uint8_t dst_reg, uint32_t dst_val, uint32_t rhs) {
    switch (u_op) {
    case DECODED_ALU_ADD: {
        const uint32_t res = dst_val + rhs;
        ctx->regs[dst_reg] = (uint64_t)res;
        cpu_set_flags_add32(ctx, dst_val, rhs, res);
        break;
    }
    case DECODED_ALU_SUB: {
        const uint32_t res = dst_val - rhs;
        ctx->regs[dst_reg] = (uint64_t)res;
        cpu_set_flags_sub32(ctx, dst_val, rhs, res);
        break;
    }
    case DECODED_ALU_XOR: {
        const uint32_t res = dst_val ^ rhs;
        ctx->regs[dst_reg] = (uint64_t)res;
        cpu_set_flags_logic32(ctx, res);
        break;
    }
    case DECODED_ALU_AND: {
        const uint32_t res = dst_val & rhs;
        ctx->regs[dst_reg] = (uint64_t)res;
        cpu_set_flags_logic32(ctx, res);
        break;
    }
    case DECODED_ALU_OR: {
        const uint32_t res = dst_val | rhs;
        ctx->regs[dst_reg] = (uint64_t)res;
        cpu_set_flags_logic32(ctx, res);
        break;
    }
    default: { // DECODED_ALU_CMP
        const uint32_t res = dst_val - rhs;
        cpu_set_flags_sub32(ctx, dst_val, rhs, res);
        break;
    }
    }
}

// Execute any specialized inline micro-op (excluding RET/Jcc handled above).
// Returns true if handled (RIP is already updated for both branch and non-branch
// forms).
static inline bool cpu_executor_exec_inline_uop(CPU_CONTEXT* ctx, const DecodedInst* dec, uint64_t rip_pre) {
    switch (dec->inline_kind) {
    case DECODED_INLINE_ALU64_RR: {
        const uint8_t dst = dec->u_dst;
        cpu_executor_apply_alu64(ctx, dec->u_op, dst, ctx->regs[dst], ctx->regs[dec->u_src]);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_ALU64_RI: {
        const uint8_t dst = dec->u_dst;
        cpu_executor_apply_alu64(ctx, dec->u_op, dst, ctx->regs[dst], (uint64_t)(int64_t)dec->inline_jcc_disp32);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_ALU32_RR: {
        const uint8_t dst = dec->u_dst;
        cpu_executor_apply_alu32(ctx, dec->u_op, dst, (uint32_t)ctx->regs[dst], (uint32_t)ctx->regs[dec->u_src]);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_ALU32_RI: {
        const uint8_t dst = dec->u_dst;
        cpu_executor_apply_alu32(ctx, dec->u_op, dst, (uint32_t)ctx->regs[dst], (uint32_t)dec->inline_jcc_disp32);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_TEST64_RR: {
        cpu_set_flags_logic64(ctx, ctx->regs[dec->u_dst] & ctx->regs[dec->u_src]);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_TEST32_RR: {
        cpu_set_flags_logic32(ctx, (uint32_t)ctx->regs[dec->u_dst] & (uint32_t)ctx->regs[dec->u_src]);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOV64_RR: {
        ctx->regs[dec->u_dst] = ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOV32_RR: {
        ctx->regs[dec->u_dst] = (uint64_t)(uint32_t)ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOV32_RI: {
        ctx->regs[dec->u_dst] = (uint64_t)(uint32_t)dec->inline_jcc_disp32;
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOV64_RI32: {
        ctx->regs[dec->u_dst] = (uint64_t)(int64_t)dec->inline_jcc_disp32;
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOVSXD_RR: {
        ctx->regs[dec->u_dst] = (uint64_t)(int64_t)(int32_t)ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_LEA64_DISP: {
        uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        ctx->regs[dec->u_dst] = addr;
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOV64_LOAD_DISP: {
        uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        const uint64_t val = read_memory_qword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dec->u_dst] = val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOV64_STORE_DISP: {
        uint64_t addr = ctx->regs[dec->u_dst] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        write_memory_qword(ctx, addr, ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_LOAD_DISP: {
        const uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        const uint32_t val = read_memory_dword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dec->u_dst] = (uint64_t)val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_STORE_DISP: {
        const uint64_t addr = ctx->regs[dec->u_dst] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        write_memory_dword(ctx, addr, (uint32_t)ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_ALU64_LOAD_DISP: {
        const uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        const uint64_t rhs = read_memory_qword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            const uint8_t dst = dec->u_dst;
            cpu_executor_apply_alu64(ctx, dec->u_op, dst, ctx->regs[dst], rhs);
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_PUSH_R64: {
        const uint64_t val = ctx->regs[dec->u_src];
        const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
        ctx->regs[REG_RSP] = new_rsp;
        write_memory_qword(ctx, new_rsp, val);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_POP_R64: {
        const uint64_t old_rsp = ctx->regs[REG_RSP];
        const uint64_t val = read_memory_qword(ctx, old_rsp);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[REG_RSP] = old_rsp + 8ULL;
            ctx->regs[dec->u_dst] = val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_CALL_REL32: {
        const uint64_t next_rip = rip_pre + (uint64_t)dec->length;
        const uint64_t target = next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        ctx->last_inst_size = dec->length;
        if (!cpu_is_canonical_address(target)) {
            raise_gp_ctx(ctx, 0);
            return true;
        }
        const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
        ctx->regs[REG_RSP] = new_rsp;
        write_memory_qword(ctx, new_rsp, next_rip);
        if (!cpu_has_exception(ctx)) {
            ctx->rip = target;
        }
        return true;
    }
    case DECODED_INLINE_JMP_REL32: {
        const uint64_t next_rip = rip_pre + (uint64_t)dec->length;
        const uint64_t target = next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        ctx->last_inst_size = dec->length;
        cpu_assign_rip_checked(ctx, target, 64);
        return true;
    }
    case DECODED_INLINE_INC64_R: {
        const uint64_t res = ctx->regs[dec->u_dst] + 1ULL;
        ctx->regs[dec->u_dst] = res;
        cpu_set_flags_inc64(ctx, res);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_DEC64_R: {
        const uint64_t dst = ctx->regs[dec->u_dst];
        const uint64_t res = dst - 1ULL;
        ctx->regs[dec->u_dst] = res;
        cpu_set_flags_dec64(ctx, dst, res);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_INC32_R: {
        const uint32_t res = (uint32_t)ctx->regs[dec->u_dst] + 1U;
        ctx->regs[dec->u_dst] = (uint64_t)res;
        cpu_set_flags_inc32(ctx, res);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_DEC32_R: {
        const uint32_t dst = (uint32_t)ctx->regs[dec->u_dst];
        const uint32_t res = dst - 1U;
        ctx->regs[dec->u_dst] = (uint64_t)res;
        cpu_set_flags_dec32(ctx, dst, res);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_SHIFT64_RI: {
        cpu_apply_shift64_const(ctx, dec->u_op, dec->u_dst, dec->u_src);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_SHIFT32_RI: {
        cpu_apply_shift32_const(ctx, dec->u_op, dec->u_dst, dec->u_src);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_LEA64_RIP: {
        ctx->regs[dec->u_dst] = rip_pre + (uint64_t)dec->length + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOV64_LOAD_RIP: {
        const uint64_t addr = rip_pre + (uint64_t)dec->length + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        const uint64_t val = read_memory_qword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dec->u_dst] = val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOV64_STORE_RIP: {
        const uint64_t addr = rip_pre + (uint64_t)dec->length + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        write_memory_qword(ctx, addr, ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_LOAD_RIP: {
        const uint64_t addr = rip_pre + (uint64_t)dec->length + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        const uint32_t val = read_memory_dword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dec->u_dst] = (uint64_t)val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_STORE_RIP: {
        const uint64_t addr = rip_pre + (uint64_t)dec->length + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        write_memory_dword(ctx, addr, (uint32_t)ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_JMP_R64: {
        const uint64_t target = ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        cpu_assign_rip_checked(ctx, target, 64);
        return true;
    }
    case DECODED_INLINE_CALL_R64: {
        const uint64_t next_rip = rip_pre + (uint64_t)dec->length;
        const uint64_t target = ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        if (!cpu_is_canonical_address(target)) {
            raise_gp_ctx(ctx, 0);
            return true;
        }
        const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
        ctx->regs[REG_RSP] = new_rsp;
        write_memory_qword(ctx, new_rsp, next_rip);
        if (!cpu_has_exception(ctx)) {
            ctx->rip = target;
        }
        return true;
    }
    case DECODED_INLINE_MOVZX8_RR: {
        ctx->regs[dec->u_dst] = (uint64_t)(uint8_t)ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOVZX16_RR: {
        ctx->regs[dec->u_dst] = (uint64_t)(uint16_t)ctx->regs[dec->u_src];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_MOVZX8_LOAD: {
        uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        const uint8_t val = read_memory_byte(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dec->u_dst] = (uint64_t)val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_MOVZX16_LOAD: {
        uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        const uint16_t val = read_memory_word(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dec->u_dst] = (uint64_t)val;
            ctx->last_inst_size = dec->length;
            ctx->rip = rip_pre + (uint64_t)dec->length;
        }
        return true;
    }
    case DECODED_INLINE_NOT64_R: {
        ctx->regs[dec->u_dst] = ~ctx->regs[dec->u_dst];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_NOT32_R: {
        ctx->regs[dec->u_dst] = (uint64_t)(uint32_t)(~(uint32_t)ctx->regs[dec->u_dst]);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_CMOVCC64_RR: {
        if (cpu_executor_eval_jcc_condition(ctx->rflags, dec->u_op)) {
            ctx->regs[dec->u_dst] = ctx->regs[dec->u_src];
        }
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_CMOVCC32_RR: {
        ctx->regs[dec->u_dst] = cpu_executor_eval_jcc_condition(ctx->rflags, dec->u_op)
            ? (uint64_t)(uint32_t)ctx->regs[dec->u_src]
            : (uint64_t)(uint32_t)ctx->regs[dec->u_dst];
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_IMUL64_RR: {
        __int64 hi = 0;
        const __int64 lo = _mul128((__int64)ctx->regs[dec->u_dst], (__int64)ctx->regs[dec->u_src], &hi);
        ctx->regs[dec->u_dst] = (uint64_t)lo;
        if (hi != (lo >> 63)) ctx->rflags |= (RFLAGS_CF | RFLAGS_OF);
        else ctx->rflags &= ~(RFLAGS_CF | RFLAGS_OF);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    case DECODED_INLINE_IMUL32_RR: {
        const int64_t prod = (int64_t)(int32_t)ctx->regs[dec->u_dst] * (int64_t)(int32_t)ctx->regs[dec->u_src];
        const int32_t res = (int32_t)prod;
        ctx->regs[dec->u_dst] = (uint64_t)(uint32_t)res;
        if (prod != (int64_t)res) ctx->rflags |= (RFLAGS_CF | RFLAGS_OF);
        else ctx->rflags &= ~(RFLAGS_CF | RFLAGS_OF);
        ctx->last_inst_size = dec->length;
        ctx->rip = rip_pre + (uint64_t)dec->length;
        return true;
    }
    default:
        return false;
    }
}

// Execute one already-resolved DecodedInst. Shared by cpu_step_with_prefetch
// (which performs its own cache lookup / decode) and cpu_step_decoded (the
// outer-loop fast path that has already validated a cache hit and wants to
// avoid repeating the lookup work). `decoded` MUST point to a non-empty
// DecodedInst whose `bytes` are still valid for the lifetime of this call.
// `rip_pre` is the value of ctx->rip at entry; passed in so we don't have to
// re-read it after the handler may have mutated rip.
static inline int cpu_step_dispatch_decoded(CPU_CONTEXT* ctx, DecodedInst* decoded, uint64_t rip_pre, bool skip_fetch_notify = false) {
    CPU_SCALAR_SNAPSHOT saved_scalar;
    CPU_VECTOR_SNAPSHOT saved_vector;
    bool scalar_snapshot_valid = false;
    bool vector_snapshot_valid = false;
    int result_code = CPU_STEP_OK;

    // Notify MEM_FETCH for exactly the bytes the decoder consumed, before
    // any handler runs. This restores the Unicorn-style "fetch then
    // read/write" ordering even when:
    //   * the prefetch buffer over-read past the instruction (page fast
    //     path), and
    //   * cache hits skipped fetch_instruction_bytes entirely.
    if (!skip_fetch_notify) {
        cpu_executor_notify_fetched_bytes(ctx, rip_pre, decoded);
    }

    {
        uint8_t* exec_bytes = decoded->bytes;
        int exec_fetched = (int)decoded->byte_count;

        // Segment override was resolved by the decoder and stamped into the
        // cache entry; no need to rescan prefix bytes on every step.
        ctx->segment_override = (int)decoded->segment_override;

        // Quick #UD / #BP / HLT exits captured at decode time.
        if (decoded->flags & DECODED_FLAG_HALT) {
            ctx->last_inst_size = decoded->length ? decoded->length : 1;
            ctx->rip = rip_pre + (uint64_t)ctx->last_inst_size;
            ctx->segment_override = -1;
            return CPU_STEP_HALT;
        }
        if (decoded->flags & DECODED_FLAG_UD) {
            raise_ud_ctx(ctx);
            result_code = CPU_STEP_UD;
            goto cpu_step_finish;
        }
        if (decoded->flags & DECODED_FLAG_BP) {
            ctx->last_inst_size = decoded->length ? decoded->length : 1;
            raise_bp_ctx(ctx);
            result_code = CPU_STEP_EXCEPTION;
            goto cpu_step_finish;
        }

        // Snapshot policy:
        //   * scalar snapshot is taken unless the decoder proved the handler
        //     cannot fault (DECODED_FLAG_NO_FAULT). This sidesteps a ~440 byte
        //     memcpy on every ALU / control-flow step.
        //   * vector snapshot is taken only when the handler may touch SIMD
        //     state, gated by DECODED_FLAG_TOUCHES_VECTOR.
        if (!(decoded->flags & DECODED_FLAG_NO_FAULT)) {
            cpu_capture_scalar_snapshot(&saved_scalar, ctx);
            scalar_snapshot_valid = true;
        }
        if (decoded->flags & DECODED_FLAG_TOUCHES_VECTOR) {
            cpu_capture_vector_snapshot(&saved_vector, ctx);
            vector_snapshot_valid = true;
        }

        // Inline forms (RET / Jcc / specialized 64-bit micro-ops) avoid a
        // function pointer call entirely, dramatically tightening the inner
        // loop on hot ALU / memory / branch / call-return paths.
        if (decoded->inline_kind != DECODED_INLINE_NONE) {
            if (decoded->inline_kind == DECODED_INLINE_JCC_SHORT_LONGMODE) {
                cpu_executor_inline_jcc_short_longmode(ctx, decoded);
                goto cpu_step_finish;
            }
            if (decoded->inline_kind == DECODED_INLINE_JCC_NEAR_LONGMODE) {
                cpu_executor_inline_jcc_near_longmode(ctx, decoded);
                goto cpu_step_finish;
            }
            if (decoded->inline_kind == DECODED_INLINE_RET_NEAR_NO_IMM) {
                cpu_executor_inline_ret_no_imm(ctx, decoded);
                goto cpu_step_finish;
            }
            if (decoded->inline_kind == DECODED_INLINE_RET_NEAR_IMM16) {
                cpu_executor_inline_ret_imm16(ctx, decoded);
                goto cpu_step_finish;
            }
            if (cpu_executor_exec_inline_uop(ctx, decoded, rip_pre)) {
                goto cpu_step_finish;
            }
        }

        // Prefer the cached fast handler when available: it consumes the
        // pre-decoded DecodedInstruction stored in `decoded->cached`, so the
        // legacy decode_* prefix scan + ModRM/operand-size classification
        // never runs on cache hits. We still pass through `decoded->handler`
        // for instruction families that do not yet have a fast wrapper, and
        // for shapes (e.g. memory-form ModRM) where the cached payload would
        // depend on dynamic register state and is therefore unsafe to reuse.
        // The fast handler is responsible for setting ctx->last_inst_size
        // (typically from dec->length), so the post-handler RIP advance
        // below sees the correct value without re-running the decoder.
        if (decoded->fast_handler) {
            decoded->fast_handler(ctx, decoded);
        }
        else if (decoded->handler) {
            decoded->handler(ctx, exec_bytes, (size_t)exec_fetched);
        }
        // handler == NULL && no flags: matches the legacy "0x0F1E NOP-like"
        // fallthrough where the original dispatcher invoked nothing yet still
        // advanced past the instruction using last_inst_size.
    }

    if (cpu_has_exception(ctx)) {
        goto cpu_step_finish;
    }

    if (!(decoded->flags & DECODED_FLAG_BRANCH)) {
        ctx->rip = rip_pre + (uint64_t)ctx->last_inst_size;
    }

cpu_step_finish:
    if (cpu_has_exception(ctx)) {
        CPU_EXCEPTION_STATE exception_state = ctx->exception;
        uint64_t saved_cr2 = ctx->control_regs[REG_CR2];
        if (scalar_snapshot_valid) {
            if (decoded->flags & DECODED_FLAG_PARTIAL_PROGRESS) {
                cpu_restore_decode_transient_snapshot(ctx, &saved_scalar);
            }
            else {
                cpu_restore_scalar_snapshot(ctx, &saved_scalar);
                if (vector_snapshot_valid) {
                    cpu_restore_vector_snapshot(ctx, &saved_vector);
                }
            }
        }
        ctx->exception = exception_state;
        ctx->control_regs[REG_CR2] = saved_cr2;
        ctx->segment_override = -1;
        return CPU_STEP_EXCEPTION;
    }

    ctx->segment_override = -1;
    return result_code;
}

// ---------------------------------------------------------------------------
// cpu_step - execute one instruction at ctx->rip
// ---------------------------------------------------------------------------
bool cpu_try_deliver_exception_via_idt(CPU_CONTEXT* ctx);

int cpu_step_with_prefetch(CPU_CONTEXT* ctx, const uint8_t* prefetched_bytes, int prefetched_size) {
    if (cpu_has_exception(ctx)) {
        return CPU_STEP_EXCEPTION;
    }

    // Skip cpu_clear_exception(): we just verified exception.code is NONE, so
    // resetting it (along with error_code) is a wasted store on the hot path.
    // cpu_raise_exception always overwrites error_code when it fires, so a
    // stale value never reaches the guest.

    if (ctx->pending_irq_valid && cpu_try_deliver_pending_irq(ctx)) {
        return CPU_STEP_OK;
    }
    const uint64_t rip_pre = ctx->rip;

    // Resolve the cached decoded instruction (or decode one if absent /
    // version-mismatched) before touching scratch state.
    //
    // Cache is consulted on BOTH paths (with and without a prefetched
    // buffer). This used to be skipped when prefetched_bytes was non-NULL
    // ("might have been mutated by hook/escape callbacks"), but in practice:
    //   * cache hits compare on (rip, code_version, mode), not on the
    //     prefetched bytes themselves;
    //   * code_version is bumped by the memory manager on any code-page
    //     mutation, so SMC and remap correctly invalidate the cache;
    //   * the executor below uses decoded->bytes (the cache entry's own
    //     copy), not the caller-supplied prefetched_bytes, so even a callback
    //     that scribbles on its bytes argument cannot perturb dispatch.
    // Letting hook/escape paths share the cache is the difference between
    // ~0 Msteps/s and full fast-path throughput when escapes are registered
    // but rarely fire (the dominant pattern for whole-binary emulation).
    InstCache* const cache = ctx->inst_cache;
    const InstCacheModeKey mode_key = cpu_inst_cache_mode_key(ctx);
    InstCacheEntry* hit = NULL;
    if (cache && cache->slots) {
        InstCacheEntry* const slot = &cache->slots[cpu_inst_cache_index(cache, rip_pre)];
        const uint64_t current_version = mm_get_page_code_version(ctx->mem_mgr, rip_pre);
        const bool is_hit = (slot->tag == rip_pre) &&
                            (slot->version == current_version) &&
                            (slot->mode.bits == mode_key.bits);
        if (is_hit) {
            hit = slot;
        }
#if defined(CPUEAXH_INST_CACHE_STATS)
        if (is_hit) cache->hits++; else cache->misses++;
#endif
    }

    DecodedInst local_decoded;
    DecodedInst* decoded = NULL;
    uint8_t local_buf[MAX_INST_FETCH];
    int fetched = 0;
    CPU_EXCEPTION_STATE speculative_fetch_pf = { CPU_EXCEPTION_NONE, 0 };
    uint64_t speculative_fetch_cr2 = 0;

    if (hit) {
        decoded = &hit->decoded;
        fetched = (int)decoded->byte_count;
    }
    else {
        const uint64_t pre_cr2 = ctx->control_regs[REG_CR2];
        if (prefetched_bytes && prefetched_size > 0) {
            fetched = prefetched_size > MAX_INST_FETCH ? MAX_INST_FETCH : prefetched_size;
            CPUEAXH_MEMCPY(local_buf, prefetched_bytes, (size_t)fetched);
        }
        else {
            fetched = fetch_instruction_bytes(ctx, rip_pre, local_buf);
        }
        if (fetched == 0) {
            ctx->segment_override = -1;
            return cpu_has_exception(ctx) ? CPU_STEP_EXCEPTION : CPU_STEP_FETCH_ERR;
        }
        if (cpu_has_exception(ctx)) {
            speculative_fetch_pf = ctx->exception;
            speculative_fetch_cr2 = ctx->control_regs[REG_CR2];
            cpu_clear_exception(ctx);
            ctx->control_regs[REG_CR2] = pre_cr2;
        }

        cpu_decode_instruction(ctx, local_buf, fetched, &local_decoded);

        if (local_decoded.byte_count == 0) {
            if (speculative_fetch_pf.code != CPU_EXCEPTION_NONE) {
                ctx->exception = speculative_fetch_pf;
                ctx->control_regs[REG_CR2] = speculative_fetch_cr2;
                ctx->segment_override = -1;
                return CPU_STEP_EXCEPTION;
            }
            ctx->segment_override = -1;
            return cpu_has_exception(ctx) ? CPU_STEP_EXCEPTION : CPU_STEP_FETCH_ERR;
        }

        // Only cache into InstCache when no cross-page prefetch fault occurred,
        // or when the decoded instruction's exact length fits entirely inside
        // the valid bytes fetched before the faulting page boundary.
        const bool fits_before_fault = (speculative_fetch_pf.code == CPU_EXCEPTION_NONE) ||
            (local_decoded.length > 0 && (int)local_decoded.length <= fetched);
        if (fits_before_fault && speculative_fetch_pf.code != CPU_EXCEPTION_NONE) {
            speculative_fetch_pf.code = CPU_EXCEPTION_NONE;
        }

        if (cache && fits_before_fault) {
            InstCacheEntry* slot = cpu_inst_cache_reserve(cache, rip_pre);
            if (slot) {
                slot->decoded = local_decoded;
                cpu_inst_cache_commit(slot, ctx->mem_mgr, rip_pre, mode_key);
                decoded = &slot->decoded;
            }
            else {
                decoded = &local_decoded;
            }
        }
        else {
            decoded = &local_decoded;
        }
    }

    if (decoded->byte_count == 0) {
        ctx->segment_override = -1;
        return cpu_has_exception(ctx) ? CPU_STEP_EXCEPTION : CPU_STEP_FETCH_ERR;
    }

    int dispatch_res = cpu_step_dispatch_decoded(ctx, decoded, rip_pre);
    if (speculative_fetch_pf.code != CPU_EXCEPTION_NONE &&
        dispatch_res == CPU_STEP_EXCEPTION &&
        ctx->exception.code == CPU_EXCEPTION_GP) {
        ctx->exception = speculative_fetch_pf;
        ctx->control_regs[REG_CR2] = speculative_fetch_cr2;
    }
    if ((dispatch_res == CPU_STEP_EXCEPTION || dispatch_res == CPU_STEP_UD) &&
        cpu_try_deliver_exception_via_idt(ctx)) {
        return CPU_STEP_OK;
    }
    return dispatch_res;
}

bool cpu_try_deliver_exception_via_idt(CPU_CONTEXT* ctx) {
    if (!ctx || !ctx->system_mode_enabled || !cpu_has_exception(ctx)) {
        return false;
    }
    bool has_err = false;
    const uint32_t exc_code = ctx->exception.code;
    const uint8_t vec = cpu_exception_to_x86_vector(exc_code, &has_err);
    if (vec == 0xFF) {
        return false;
    }
    const uint64_t saved_rip = ctx->rip;
    if (exc_code == CPU_EXCEPTION_BP || exc_code == CPU_EXCEPTION_OF) {
        const uint64_t trap_len = (ctx->last_inst_size > 0) ? (uint64_t)ctx->last_inst_size : 1ULL;
        ctx->rip = saved_rip + trap_len;
    }
    if (!cpu_deliver_idt_vector(ctx, vec, has_err, ctx->exception.error_code)) {
        ctx->rip = saved_rip;
        return false;
    }
    return true;
}

// Execute the instruction whose decoded form already lives in `slot`. Used by
// the executor outer loop's KNOWN_NOT_ESCAPE fast path: it has already done
// the (rip, version, mode) tag comparison to validate the slot, so repeating
// the lookup inside cpu_step_with_prefetch is wasted work. The caller MUST
// have verified the slot is a hit at the *current* ctx->rip; the dispatcher
// trusts that and goes straight to handler invocation.
//
// Compatible-by-design: writes a single ctx->rip read (rip_pre) and then
// hands off to the same cpu_step_dispatch_decoded path that cpu_step uses,
// so behaviour is identical to "cache-hit branch of cpu_step" with one fewer
// lookup.
int cpu_step_decoded_slot(CPU_CONTEXT* ctx, InstCacheEntry* slot) {
    if (cpu_has_exception(ctx)) {
        return CPU_STEP_EXCEPTION;
    }
    return cpu_step_dispatch_decoded(ctx, &slot->decoded, ctx->rip);
}

DecodedInst* cpu_resolve_decoded_at(CPU_CONTEXT* ctx, uint64_t rip, DecodedInst* local_storage, int* out_error_status) {
    if (out_error_status) {
        *out_error_status = CPU_STEP_OK;
    }
    if (!ctx || !local_storage) {
        if (out_error_status) *out_error_status = CPU_STEP_FETCH_ERR;
        return NULL;
    }
    if (cpu_has_exception(ctx)) {
        if (out_error_status) *out_error_status = CPU_STEP_EXCEPTION;
        return NULL;
    }

    InstCache* const cache = ctx->inst_cache;
    const InstCacheModeKey mode_key = cpu_inst_cache_mode_key(ctx);
    if (cache && cache->slots) {
        InstCacheEntry* const slot = &cache->slots[cpu_inst_cache_index(cache, rip)];
        if (slot->tag == rip &&
            slot->version == mm_get_page_code_version(ctx->mem_mgr, rip) &&
            slot->mode.bits == mode_key.bits) {
            return &slot->decoded;
        }
    }

    const uint64_t pre_cr2 = ctx->control_regs[REG_CR2];
    uint8_t local_buf[MAX_INST_FETCH];
    int fetched = fetch_instruction_bytes(ctx, rip, local_buf);
    if (fetched == 0) {
        ctx->segment_override = -1;
        if (out_error_status) {
            *out_error_status = cpu_has_exception(ctx) ? CPU_STEP_EXCEPTION : CPU_STEP_FETCH_ERR;
        }
        return NULL;
    }

    CPU_EXCEPTION_STATE speculative_fetch_pf = { CPU_EXCEPTION_NONE, 0 };
    uint64_t speculative_fetch_cr2 = 0;
    if (cpu_has_exception(ctx)) {
        speculative_fetch_pf = ctx->exception;
        speculative_fetch_cr2 = ctx->control_regs[REG_CR2];
        cpu_clear_exception(ctx);
        ctx->control_regs[REG_CR2] = pre_cr2;
    }

    cpu_decode_instruction(ctx, local_buf, fetched, local_storage);
    if (local_storage->byte_count == 0) {
        if (speculative_fetch_pf.code != CPU_EXCEPTION_NONE) {
            ctx->exception = speculative_fetch_pf;
            ctx->control_regs[REG_CR2] = speculative_fetch_cr2;
        }
        ctx->segment_override = -1;
        if (out_error_status) {
            *out_error_status = cpu_has_exception(ctx) ? CPU_STEP_EXCEPTION : CPU_STEP_FETCH_ERR;
        }
        return NULL;
    }

    if (speculative_fetch_pf.code != CPU_EXCEPTION_NONE) {
        if (local_storage->length > 0 && (int)local_storage->length <= fetched) {
            speculative_fetch_pf.code = CPU_EXCEPTION_NONE;
        }
        else {
            // Execute/fail cleanly without poisoning InstCache; if truncated
            // mid-instruction, restore the exact cross-page #PF.
            if (local_storage->handler) {
                DecoderCtxScratch scratch;
                decoder_save_ctx_scratch(&scratch, ctx);
                int probe_st = cpu_step_dispatch_decoded(ctx, local_storage, rip, true);
                const bool was_trunc_gp = (probe_st == CPU_STEP_EXCEPTION && ctx->exception.code == CPU_EXCEPTION_GP);
                decoder_restore_ctx_scratch(ctx, &scratch);
                if (was_trunc_gp) {
                    ctx->exception = speculative_fetch_pf;
                    ctx->control_regs[REG_CR2] = speculative_fetch_cr2;
                    if (out_error_status) *out_error_status = CPU_STEP_EXCEPTION;
                    return NULL;
                }
            }
            return local_storage;
        }
    }

    if (cache && cache->slots) {
        InstCacheEntry* slot = cpu_inst_cache_reserve(cache, rip);
        if (slot) {
            slot->decoded = *local_storage;
            cpu_inst_cache_commit(slot, ctx->mem_mgr, rip, mode_key);
            return &slot->decoded;
        }
    }
    return local_storage;
}

int cpu_step_resolved_decoded(CPU_CONTEXT* ctx, DecodedInst* decoded, uint64_t rip_pre, bool skip_fetch_notify) {
    if (cpu_has_exception(ctx)) {
        return CPU_STEP_EXCEPTION;
    }
    return cpu_step_dispatch_decoded(ctx, decoded, rip_pre, skip_fetch_notify);
}

void cpu_notify_decoded_fetch(CPU_CONTEXT* ctx, uint64_t rip, const DecodedInst* decoded) {
    cpu_executor_notify_fetched_bytes(ctx, rip, decoded);
}

static inline int cpu_step_decoded(CPU_CONTEXT* ctx, InstCacheEntry* slot) {
    return cpu_step_decoded_slot(ctx, slot);
}

// Direct-threaded fast burst execution loop for workloads without CODE_PRE,
// CODE_POST, or MEM_FETCH hooks. Chains consecutive InstCache slots via
// next_idx / target_idx so tight loops skip RIP hash computation, outer
// wrapper calls, and redundant segment_override/snapshot bookkeeping.
//
// Returns:
//   CPU_STEP_OK        - stopped due to count, until, stop_requested, or
//                        encountering a potential escape / cache miss when
//                        `require_known_not_escape` is true (caller resumes).
//   CPU_STEP_HALT      - HLT encountered.
//   CPU_STEP_EXCEPTION / CPU_STEP_UD / CPU_STEP_FETCH_ERR - terminal error.
int cpu_run_fast_burst(CPU_CONTEXT* ctx,
                              uint64_t until,
                              size_t max_count,
                              const int* stop_requested,
                              bool require_known_not_escape,
                              size_t* io_executed,
                              uint64_t deadline_us = 0)
{
    InstCache* const cache = ctx->inst_cache;
    if (!cache || !cache->slots) {
        return CPU_STEP_OK;
    }
    InstCacheEntry* const slots = cache->slots;
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;
    size_t executed = *io_executed;
    size_t next_timeout_check = executed + 4096;
    InstCacheEntry* prev_slot = NULL;
    bool prev_was_taken_branch = false;
    uint16_t hint_idx = 0;
    bool has_hint = false;

    for (;;) {
        if (max_count != 0 && executed >= max_count) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (deadline_us != 0 && executed >= next_timeout_check) {
            if (cpueaxh_platform_now_us() >= deadline_us) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            next_timeout_check = executed + 4096;
        }
        const uint64_t rip = ctx->rip;
        if (until != 0 && rip == until) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (stop_requested && *stop_requested) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (cpu_has_hook_type(ctx, CPUEAXH_HOOK_CODE_PRE) ||
            cpu_has_hook_type(ctx, CPUEAXH_HOOK_CODE_POST) ||
            cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_FETCH) ||
            (!require_known_not_escape && cpu_has_any_escape(ctx))) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        const uint64_t ver = mm_get_page_code_version(mem_mgr, rip);
        const uint8_t mode_bits = cpu_inst_cache_mode_key(ctx).bits;

        InstCacheEntry* slot = NULL;
        uint32_t slot_idx = 0;
        if (has_hint) {
            InstCacheEntry* const cand = &slots[hint_idx];
            if (cand->tag == rip && cand->version == ver && cand->mode.bits == mode_bits) {
                slot = cand;
                slot_idx = hint_idx;
            }
        }
        if (!slot) {
            slot_idx = cpu_inst_cache_index(cache, rip);
            InstCacheEntry* const cand = &slots[slot_idx];
            if (cand->tag == rip && cand->version == ver && cand->mode.bits == mode_bits) {
                slot = cand;
            }
            else {
                if (require_known_not_escape) {
                    // Let the outer loop fetch + check escapes + populate cache.
                    *io_executed = executed;
                    return CPU_STEP_OK;
                }
                int status = cpu_step_with_prefetch(ctx, NULL, 0);
                prev_slot = NULL;
                has_hint = false;
                if (status == CPU_STEP_OK) {
                    executed++;
                    continue;
                }
                *io_executed = executed;
                return status;
            }
        }

        // Link previous slot directly to this slot for subsequent iterations.
        if (prev_slot && prev_slot->version == mm_get_page_code_version(mem_mgr, prev_slot->tag)) {
            if (prev_was_taken_branch) {
                prev_slot->target_idx = (uint16_t)slot_idx;
                prev_slot->has_target = 1;
            }
            else {
                prev_slot->next_idx = (uint16_t)slot_idx;
                prev_slot->has_next = 1;
            }
        }

        DecodedInst* const dec = &slot->decoded;
        if (require_known_not_escape && !(dec->flags & DECODED_FLAG_KNOWN_NOT_ESCAPE)) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        // Fast inline micro-op execution directly inside the burst loop.
        const uint8_t ik = dec->inline_kind;
        if (ik != DECODED_INLINE_NONE && (dec->flags & DECODED_FLAG_NO_FAULT)) {
            switch (ik) {
            case DECODED_INLINE_ALU64_RR: {
                const uint8_t dst = dec->u_dst;
                cpu_executor_apply_alu64(ctx, dec->u_op, dst, ctx->regs[dst], ctx->regs[dec->u_src]);
                ctx->rip = rip + (uint64_t)dec->length;
                executed++;
                prev_slot = slot;
                prev_was_taken_branch = false;
                has_hint = slot->has_next != 0;
                hint_idx = slot->next_idx;
                continue;
            }
            case DECODED_INLINE_ALU64_RI: {
                const uint8_t dst = dec->u_dst;
                cpu_executor_apply_alu64(ctx, dec->u_op, dst, ctx->regs[dst], (uint64_t)(int64_t)dec->inline_jcc_disp32);
                ctx->rip = rip + (uint64_t)dec->length;
                executed++;
                prev_slot = slot;
                prev_was_taken_branch = false;
                has_hint = slot->has_next != 0;
                hint_idx = slot->next_idx;
                continue;
            }
            case DECODED_INLINE_MOV64_RR: {
                ctx->regs[dec->u_dst] = ctx->regs[dec->u_src];
                ctx->rip = rip + (uint64_t)dec->length;
                executed++;
                prev_slot = slot;
                prev_was_taken_branch = false;
                has_hint = slot->has_next != 0;
                hint_idx = slot->next_idx;
                continue;
            }
            case DECODED_INLINE_MOV32_RR: {
                ctx->regs[dec->u_dst] = (uint64_t)(uint32_t)ctx->regs[dec->u_src];
                ctx->rip = rip + (uint64_t)dec->length;
                executed++;
                prev_slot = slot;
                prev_was_taken_branch = false;
                has_hint = slot->has_next != 0;
                hint_idx = slot->next_idx;
                continue;
            }
            default:
                break;
            }
        }

        // Fast inline Jcc short / near in 64-bit long mode with branch-target chaining.
        if (ik == DECODED_INLINE_JCC_SHORT_LONGMODE) {
            const uint64_t next_rip = rip + 2u;
            const bool taken = cpu_executor_eval_jcc_condition(ctx->rflags, dec->inline_jcc_cond);
            const uint64_t dst_rip = taken ? (next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp) : next_rip;
            if (!cpu_is_canonical_address(dst_rip)) {
                raise_gp_ctx(ctx, 0);
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->rip = dst_rip;
            ctx->last_inst_size = 2;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = taken;
            has_hint = taken ? (slot->has_target != 0) : (slot->has_next != 0);
            hint_idx = taken ? slot->target_idx : slot->next_idx;
            continue;
        }
        if (ik == DECODED_INLINE_JCC_NEAR_LONGMODE) {
            const uint64_t next_rip = rip + 6u;
            const bool taken = cpu_executor_eval_jcc_condition(ctx->rflags, dec->inline_jcc_cond);
            const uint64_t dst_rip = taken ? (next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32) : next_rip;
            if (!cpu_is_canonical_address(dst_rip)) {
                raise_gp_ctx(ctx, 0);
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->rip = dst_rip;
            ctx->last_inst_size = 6;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = taken;
            has_hint = taken ? (slot->has_target != 0) : (slot->has_next != 0);
            hint_idx = taken ? slot->target_idx : slot->next_idx;
            continue;
        }
        if (ik == DECODED_INLINE_JMP_REL32) {
            const uint64_t dst_rip = rip + (uint64_t)dec->length + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            if (!cpu_is_canonical_address(dst_rip)) {
                raise_gp_ctx(ctx, 0);
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->rip = dst_rip;
            ctx->last_inst_size = dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = true;
            has_hint = slot->has_target != 0;
            hint_idx = slot->target_idx;
            continue;
        }

        // Commit-on-success inline memory / stack / call / ret micro-ops:
        // these validate canonical addresses and perform memory I/O BEFORE
        // mutating any architectural register, so on #PF/#GP guest state is
        // untouched and we can safely skip the ~440-byte scalar snapshot.
        switch (ik) {
        case DECODED_INLINE_MOV64_LOAD_DISP: {
            const uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            const uint64_t val = read_memory_qword(ctx, addr);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[dec->u_dst] = val;
            ctx->rip = rip + (uint64_t)dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_MOV64_STORE_DISP: {
            const uint64_t addr = ctx->regs[dec->u_dst] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            write_memory_qword(ctx, addr, ctx->regs[dec->u_src]);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->rip = rip + (uint64_t)dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_ALU64_LOAD_DISP: {
            const uint64_t addr = ctx->regs[dec->u_src] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            const uint64_t rhs = read_memory_qword(ctx, addr);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            const uint8_t dst = dec->u_dst;
            cpu_executor_apply_alu64(ctx, dec->u_op, dst, ctx->regs[dst], rhs);
            ctx->rip = rip + (uint64_t)dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_PUSH_R64: {
            const uint64_t val = ctx->regs[dec->u_src];
            const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
            write_memory_qword(ctx, new_rsp, val);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[REG_RSP] = new_rsp;
            ctx->rip = rip + (uint64_t)dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_POP_R64: {
            const uint64_t old_rsp = ctx->regs[REG_RSP];
            const uint64_t val = read_memory_qword(ctx, old_rsp);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[REG_RSP] = old_rsp + 8ULL;
            ctx->regs[dec->u_dst] = val;
            ctx->rip = rip + (uint64_t)dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_CALL_REL32: {
            const uint64_t next_rip = rip + (uint64_t)dec->length;
            const uint64_t target = next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            if (!cpu_is_canonical_address(target)) {
                raise_gp_ctx(ctx, 0);
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
            write_memory_qword(ctx, new_rsp, next_rip);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[REG_RSP] = new_rsp;
            ctx->rip = target;
            ctx->last_inst_size = dec->length;
            executed++;
            prev_slot = slot;
            prev_was_taken_branch = true;
            has_hint = slot->has_target != 0;
            hint_idx = slot->target_idx;
            continue;
        }
        case DECODED_INLINE_RET_NEAR_NO_IMM: {
            if (dec->near_ret_op_size == 64 && ctx->cs.descriptor.long_mode) {
                const uint64_t old_rsp = ctx->regs[REG_RSP];
                const uint64_t target = read_memory_qword(ctx, old_rsp);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed;
                    return CPU_STEP_EXCEPTION;
                }
                if (!cpu_is_canonical_address(target)) {
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed;
                    return CPU_STEP_EXCEPTION;
                }
                ctx->regs[REG_RSP] = old_rsp + 8ULL;
                ctx->rip = target;
                ctx->last_inst_size = (int)dec->near_ret_prefix_len + 1;
                executed++;
                prev_slot = NULL;
                has_hint = false;
                continue;
            }
            break;
        }
        default:
            break;
        }

        // General cached dispatch (handles SIMD, fast_handlers, and legacy handlers).
        int status = cpu_step_dispatch_decoded(ctx, dec, rip);
        if (status != CPU_STEP_OK) {
            *io_executed = executed;
            return status;
        }

        executed++;
        // If a memory hook callback dynamically installed a code/fetch hook,
        // yield back to the outer loop immediately.
        if (require_known_not_escape &&
            (cpu_has_hook_type(ctx, CPUEAXH_HOOK_CODE_PRE) ||
             cpu_has_hook_type(ctx, CPUEAXH_HOOK_CODE_POST) ||
             cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_FETCH))) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        if (!(dec->flags & DECODED_FLAG_BRANCH)) {
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
        }
        else {
            prev_slot = NULL;
            has_hint = false;
        }
    }
}

// Compile a BasicBlock starting at `start_rip` into `bb`, applying intra-block
// Dead-Flag Elimination (DFE). Never allocates executable memory and never
// crosses a 4KB page boundary during speculative decode.
static bool cpu_bb_compile(CPU_CONTEXT* ctx,
                           BasicBlock* bb,
                           uint64_t start_rip,
                           InstCacheModeKey mode,
                           bool require_known_not_escape)
{
    InstCache* const icache = ctx->inst_cache;
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;
    if (!icache || !icache->slots || !mem_mgr) {
        return false;
    }

    const uint64_t page_base = start_rip & CPUEAXH_PAGE_MASK;
    const uint64_t page_end  = page_base + CPUEAXH_PAGE_SIZE;
    const uint64_t ver       = mm_get_page_code_version(mem_mgr, start_rip);

    uint64_t cur_rip = start_rip;
    uint8_t  count   = 0;
    uint8_t  all_not_escape = 1;
    uint8_t  ends_with_branch = 0;
    BBMicroOp temp_ops[CPU_BB_MAX_OPS];

    while (count < CPU_BB_MAX_OPS) {
        if (count > 0 && (cur_rip < page_base || cur_rip >= page_end)) {
            break;
        }
        if ((cur_rip - start_rip) > 0xFF00ULL) {
            break;
        }

        const uint32_t ic_idx = cpu_inst_cache_index(icache, cur_rip);
        InstCacheEntry* slot = &icache->slots[ic_idx];
        if (!(slot->tag == cur_rip && slot->version == ver && slot->mode.bits == mode.bits)) {
            uint8_t local_buf[MAX_INST_FETCH];
            CPU_EXCEPTION_STATE saved_exc = ctx->exception;
            uint64_t saved_cr2 = ctx->control_regs[REG_CR2];
            int fetched = fetch_instruction_bytes(ctx, cur_rip, local_buf);
            if (fetched == 0 || cpu_has_exception(ctx)) {
                ctx->exception = saved_exc;
                ctx->control_regs[REG_CR2] = saved_cr2;
                if (count > 0) {
                    break;
                }
                return false;
            }

            DecodedInst local_dec;
            cpu_decode_instruction(ctx, local_buf, fetched, &local_dec);
            if (local_dec.byte_count == 0) {
                ctx->exception = saved_exc;
                ctx->control_regs[REG_CR2] = saved_cr2;
                if (count > 0) {
                    break;
                }
                return false;
            }
            slot->decoded = local_dec;
            cpu_inst_cache_commit(slot, mem_mgr, cur_rip, mode);
        }

        const DecodedInst* dec = &slot->decoded;
        if (dec->flags & (DECODED_FLAG_UD | DECODED_FLAG_BP | DECODED_FLAG_HALT)) {
            if (count == 0) {
                return false;
            }
            break;
        }

        const bool is_not_escape = (dec->flags & DECODED_FLAG_KNOWN_NOT_ESCAPE) != 0;
        if (require_known_not_escape && !is_not_escape) {
            if (count == 0) {
                return false;
            }
            break;
        }
        if (!is_not_escape) {
            all_not_escape = 0;
        }

        BBMicroOp op = {};
        op.rip_off = (uint16_t)(cur_rip - start_rip);
        op.ic_slot_idx = (uint16_t)ic_idx;
        op.length = dec->length;

        bool terminate = false;
        switch (dec->inline_kind) {
        case DECODED_INLINE_ALU64_RR:
            op.kind  = BB_OP_ALU64_RR;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = (dec->flags & DECODED_FLAG_NO_FAULT) ? 0 : BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_ALU64_RI:
            op.kind  = BB_OP_ALU64_RI;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = (dec->flags & DECODED_FLAG_NO_FAULT) ? 0 : BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_ALU32_RR:
            op.kind  = BB_OP_ALU32_RR;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = (dec->flags & DECODED_FLAG_NO_FAULT) ? 0 : BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_ALU32_RI:
            op.kind  = BB_OP_ALU32_RI;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = (dec->flags & DECODED_FLAG_NO_FAULT) ? 0 : BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_TEST64_RR:
            op.kind  = BB_OP_TEST64_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_TEST32_RR:
            op.kind  = BB_OP_TEST32_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOV64_RR:
            op.kind  = BB_OP_MOV64_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOV32_RR:
            op.kind  = BB_OP_MOV32_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOV32_RI:
            op.kind  = BB_OP_MOV32_RI;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOV64_RI32:
            op.kind  = BB_OP_MOV64_RI32;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOVSXD_RR:
            op.kind  = BB_OP_MOVSXD_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_LEA64_DISP:
            op.kind      = (dec->u_sib_index == 0xFF) ? BB_OP_LEA64_DISP : BB_OP_LEA64_SIB;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.sib_index = dec->u_sib_index;
            op.sib_scale = dec->u_sib_scale;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = 0;
            break;
        case DECODED_INLINE_MOV64_LOAD_DISP:
            op.kind      = (dec->u_sib_index == 0xFF) ? BB_OP_MOV64_LOAD : BB_OP_MOV64_LOAD_SIB;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.sib_index = dec->u_sib_index;
            op.sib_scale = dec->u_sib_scale;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_MOV64_STORE_DISP:
            op.kind      = (dec->u_sib_index == 0xFF) ? BB_OP_MOV64_STORE : BB_OP_MOV64_STORE_SIB;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.sib_index = dec->u_sib_index;
            op.sib_scale = dec->u_sib_scale;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE;
            break;
        case DECODED_INLINE_MOV32_LOAD_DISP:
            op.kind      = BB_OP_MOV32_LOAD;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_MOV32_STORE_DISP:
            op.kind      = BB_OP_MOV32_STORE;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE;
            break;
        case DECODED_INLINE_ALU64_LOAD_DISP:
            op.kind  = BB_OP_ALU64_LOAD;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_PUSH_R64:
            op.kind  = BB_OP_PUSH_R64;
            op.u_src = dec->u_src;
            op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE;
            break;
        case DECODED_INLINE_POP_R64:
            op.kind  = BB_OP_POP_R64;
            op.u_dst = dec->u_dst;
            op.op_flags = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_INC64_R:
            op.kind  = BB_OP_INC64_R;
            op.u_dst = dec->u_dst;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_DEC64_R:
            op.kind  = BB_OP_DEC64_R;
            op.u_dst = dec->u_dst;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_INC32_R:
            op.kind  = BB_OP_INC32_R;
            op.u_dst = dec->u_dst;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_DEC32_R:
            op.kind  = BB_OP_DEC32_R;
            op.u_dst = dec->u_dst;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_SHIFT64_RI:
            op.kind  = BB_OP_SHIFT64_RI;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_SHIFT32_RI:
            op.kind  = BB_OP_SHIFT32_RI;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_LEA64_RIP:
            op.kind  = BB_OP_LEA64_RIP;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOV64_LOAD_RIP:
            op.kind  = BB_OP_MOV64_LOAD_RIP;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_MOV64_STORE_RIP:
            op.kind  = BB_OP_MOV64_STORE_RIP;
            op.u_src = dec->u_src;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE;
            break;
        case DECODED_INLINE_MOV32_LOAD_RIP:
            op.kind  = BB_OP_MOV32_LOAD_RIP;
            op.u_dst = dec->u_dst;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_MOV32_STORE_RIP:
            op.kind  = BB_OP_MOV32_STORE_RIP;
            op.u_src = dec->u_src;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE;
            break;
        case DECODED_INLINE_JMP_R64:
            op.kind  = BB_OP_JMP_R64;
            op.u_src = dec->u_src;
            op.op_flags = BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        case DECODED_INLINE_CALL_R64:
            op.kind  = BB_OP_CALL_R64;
            op.u_src = dec->u_src;
            op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE | BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        case DECODED_INLINE_MOVZX8_RR:
            op.kind  = BB_OP_MOVZX8_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOVZX16_RR:
            op.kind  = BB_OP_MOVZX16_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_MOVZX8_LOAD:
            op.kind      = (dec->u_sib_index == 0xFF) ? BB_OP_MOVZX8_LOAD : BB_OP_MOVZX8_LOAD_SIB;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.sib_index = dec->u_sib_index;
            op.sib_scale = dec->u_sib_scale;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_MOVZX16_LOAD:
            op.kind      = (dec->u_sib_index == 0xFF) ? BB_OP_MOVZX16_LOAD : BB_OP_MOVZX16_LOAD_SIB;
            op.u_dst     = dec->u_dst;
            op.u_src     = dec->u_src;
            op.sib_index = dec->u_sib_index;
            op.sib_scale = dec->u_sib_scale;
            op.imm32     = dec->inline_jcc_disp32;
            op.op_flags  = BB_OP_FLAG_MAY_FAULT;
            break;
        case DECODED_INLINE_NOT64_R:
            op.kind  = BB_OP_NOT64_R;
            op.u_dst = dec->u_dst;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_NOT32_R:
            op.kind  = BB_OP_NOT32_R;
            op.u_dst = dec->u_dst;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_CMOVCC64_RR:
            op.kind  = BB_OP_CMOVCC64_RR;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_CMOVCC32_RR:
            op.kind  = BB_OP_CMOVCC32_RR;
            op.u_op  = dec->u_op;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_IMUL64_RR:
            op.kind  = BB_OP_IMUL64_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_IMUL32_RR:
            op.kind  = BB_OP_IMUL32_RR;
            op.u_dst = dec->u_dst;
            op.u_src = dec->u_src;
            op.op_flags = 0;
            break;
        case DECODED_INLINE_JCC_SHORT_LONGMODE:
            op.kind   = BB_OP_JCC_LONG;
            op.u_op   = dec->inline_jcc_cond;
            op.imm32  = (int32_t)dec->inline_jcc_disp;
            op.length = 2;
            op.op_flags = BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        case DECODED_INLINE_JCC_NEAR_LONGMODE:
            op.kind   = BB_OP_JCC_LONG;
            op.u_op   = dec->inline_jcc_cond;
            op.imm32  = dec->inline_jcc_disp32;
            op.length = 6;
            op.op_flags = BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        case DECODED_INLINE_JMP_REL32:
            op.kind  = BB_OP_JMP_LONG;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        case DECODED_INLINE_CALL_REL32:
            op.kind  = BB_OP_CALL_REL32;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE | BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        case DECODED_INLINE_RET_NEAR_NO_IMM:
            if (dec->near_ret_op_size == 64 && ctx->cs.descriptor.long_mode) {
                op.kind = BB_OP_RET_NEAR64;
                op.length = (uint8_t)(dec->near_ret_prefix_len + 1);
                op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_IS_BRANCH;
                terminate = true;
                ends_with_branch = 1;
                break;
            }
            // Fall through to general fallback for 16/32-bit RET.
            op.kind = BB_OP_FALLBACK;
            op.op_flags = BB_OP_FLAG_MAY_FAULT | BB_OP_FLAG_MAY_WRITE | BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        default:
            if (dec->length == 0 && count > 0) {
                // Never append a 0-length fallback op onto a multi-op block;
                // otherwise bb->end_rip fails to cover the trailing op's RIP
                // for `until` boundary checks. Execute it in the next block.
                terminate = true;
                break;
            }
            op.kind = BB_OP_FALLBACK;
            op.op_flags = ((dec->flags & DECODED_FLAG_NO_FAULT) ? 0 : BB_OP_FLAG_MAY_FAULT) |
                          BB_OP_FLAG_MAY_WRITE |
                          ((dec->flags & DECODED_FLAG_BRANCH) ? BB_OP_FLAG_IS_BRANCH : 0);
            if ((dec->flags & DECODED_FLAG_BRANCH) || dec->length == 0) {
                terminate = true;
                // When length == 0, the fallback handler sets ctx->rip via
                // ctx->last_inst_size; mark ends_with_branch = 1 so the BB
                // epilogue never overwrites ctx->rip with bb->end_rip.
                ends_with_branch = 1;
            }
            break;
        }

        if (terminate && op.kind == BB_OP_NONE) {
            break;
        }
        temp_ops[count++] = op;
        cur_rip += (uint64_t)op.length;
        if (terminate || op.length == 0) {
            break;
        }
    }

    if (count == 0) {
        return false;
    }

    uint32_t op_offset = 0;
    BBMicroOp* const dst_ops = cpu_bb_arena_alloc(ctx->bb_cache, count, &op_offset);
    if (!dst_ops) {
        return false;
    }
    CPUEAXH_MEMCPY(dst_ops, temp_ops, sizeof(BBMicroOp) * count);

    bb->start_rip = start_rip;
    bb->end_rip   = cur_rip;
    bb->version   = ver;
    bb->op_offset = op_offset;
    bb->mode_bits = mode.bits;
    bb->count     = count;
    bb->all_known_not_escape = all_not_escape;
    bb->ends_with_branch = ends_with_branch;
    bb->has_next   = 0;
    bb->has_target = 0;

    cpu_bb_run_dfe(bb, dst_ops);
    return true;
}

// High-throughput Basic Block execution loop with intra-block DFE and direct
// block chaining. Falls back cleanly to single-instruction dispatch whenever
// `until` falls inside a block, `max_count` has fewer remaining steps than the
// block length, or an escape/hook boundary is reached.
int cpu_run_bb_loop(CPU_CONTEXT* ctx,
                           uint64_t until,
                           size_t max_count,
                           const int* stop_requested,
                           bool require_known_not_escape,
                           size_t* io_executed,
                           uint64_t deadline_us = 0)
{
    BasicBlockCache* const bb_cache = ctx->bb_cache;
    InstCache* const icache = ctx->inst_cache;
    if (!bb_cache || !bb_cache->slots || !bb_cache->op_pool || !icache || !icache->slots) {
        return cpu_run_fast_burst(ctx, until, max_count, stop_requested, require_known_not_escape, io_executed, deadline_us);
    }

    BasicBlock* const bb_slots = bb_cache->slots;
    const BBMicroOp* const bb_op_pool = bb_cache->op_pool;
    InstCacheEntry* const ic_slots = icache->slots;
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;
    uint64_t* const regs = ctx->regs;

    size_t executed = *io_executed;
    size_t next_timeout_check = executed + 4096;
    BasicBlock* prev_bb = NULL;
    bool prev_taken = false;
    uint16_t hint_idx = 0;
    bool has_hint = false;

    const uint32_t outer_yield_mask = CPU_CODE_FETCH_HOOKS_MASK |
        (require_known_not_escape ? 0u : CPU_ACTIVE_ESCAPE_BIT);

    // Register-resident L0 Micro-TLB for non-faulting same-page Stack, Read,
    // and Write accesses when no patches or memory hooks interfere.
    // Page tags are initialized to 1ULL (odd -> never matches `addr & ~0xFFF`).
    uint64_t tlb_s_page = 1ULL;
    uint8_t* tlb_s_host = NULL;
    uint64_t tlb_r_page = 1ULL;
    const uint8_t* tlb_r_host = NULL;
    uint64_t tlb_w_page = 1ULL;
    uint8_t* tlb_w_host = NULL;

    auto try_fill_l0_read = [&](uint64_t addr) {
        if (!mm_page_may_have_patch(mem_mgr, addr) && (ctx->active_hook_mask & (1u << CPUEAXH_HOOK_MEM_READ)) == 0) {
            const uint64_t page_base = addr & CPUEAXH_PAGE_MASK;
            const MM_PAGE_CACHE_ENTRY* const e = &mem_mgr->page_cache[mm_cache_slot(addr)];
            if (e->valid && e->page_base == page_base && (e->perms & MM_PROT_READ) != 0 &&
                (ctx->cpl != 3 || (e->cpu_attrs & MM_CPU_ATTR_USER) != 0) &&
                (!cpu_uses_canonical_addresses(ctx) || cpu_is_canonical_address(addr))) {
                tlb_r_page = page_base;
                tlb_r_host = e->host_page;
            }
        }
    };

    auto try_fill_l0_write = [&](uint64_t addr, bool for_stack) {
        if (!mm_page_may_have_patch(mem_mgr, addr) && (ctx->active_hook_mask & (1u << CPUEAXH_HOOK_MEM_WRITE)) == 0) {
            const uint64_t page_base = addr & CPUEAXH_PAGE_MASK;
            const MM_PAGE_CACHE_ENTRY* const e = &mem_mgr->page_cache[mm_cache_slot(addr)];
            const uint32_t req = for_stack ? (MM_PROT_READ | MM_PROT_WRITE) : MM_PROT_WRITE;
            if (e->valid && e->page_base == page_base &&
                (e->perms & req) == req && (e->perms & MM_PROT_EXEC) == 0 &&
                (ctx->cpl != 3 || (e->cpu_attrs & MM_CPU_ATTR_USER) != 0) &&
                (!cpu_uses_canonical_addresses(ctx) || cpu_is_canonical_address(addr))) {
                if (for_stack && (ctx->active_hook_mask & (1u << CPUEAXH_HOOK_MEM_READ)) == 0) {
                    tlb_s_page = page_base;
                    tlb_s_host = e->host_page;
                }
                else if (!for_stack) {
                    tlb_w_page = page_base;
                    tlb_w_host = e->host_page;
                }
            }
        }
    };

    for (;;) {
        if (max_count != 0 && executed >= max_count) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (deadline_us != 0 && executed >= next_timeout_check) {
            if (cpueaxh_platform_now_us() >= deadline_us) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            next_timeout_check = executed + 4096;
        }
        const uint64_t rip = ctx->rip;
        if (until != 0 && rip == until) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (stop_requested && *stop_requested) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (ctx->pending_irq_valid && cpu_try_deliver_pending_irq(ctx)) {
            tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
            prev_bb = NULL;
            has_hint = false;
            continue;
        }
        if ((ctx->active_hook_mask & outer_yield_mask) != 0) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        const uint64_t ver = mm_get_page_code_version(mem_mgr, rip);
        const InstCacheModeKey mode = cpu_inst_cache_mode_key(ctx);

        BasicBlock* bb = NULL;
        uint32_t bb_idx = 0;
        if (has_hint) {
            BasicBlock* const cand = &bb_slots[hint_idx];
            if (cand->start_rip == rip && cand->version == ver && cand->mode_bits == mode.bits && cand->count != 0) {
                bb = cand;
                bb_idx = hint_idx;
            }
        }
        if (!bb) {
            bb_idx = cpu_bb_cache_index(bb_cache, rip);
            BasicBlock* const cand = &bb_slots[bb_idx];
            if (cand->start_rip == rip && cand->version == ver && cand->mode_bits == mode.bits && cand->count != 0) {
                bb = cand;
            }
            else {
                if (!cpu_bb_compile(ctx, cand, rip, mode, require_known_not_escape)) {
                    if (require_known_not_escape) {
                        *io_executed = executed;
                        return CPU_STEP_OK;
                    }
                    int st = cpu_step_with_prefetch(ctx, NULL, 0);
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    prev_bb = NULL;
                    has_hint = false;
                    if (st == CPU_STEP_OK) {
                        executed++;
                        continue;
                    }
                    *io_executed = executed;
                    return st;
                }
                bb = cand;
            }
        }

        // Only link previous block on unhinted transitions (avoids redundant
        // version hashing and cacheline writes on steady-state loops).
        if (prev_bb && prev_bb->count != 0 && prev_bb->version == mm_get_page_code_version(mem_mgr, prev_bb->start_rip)) {
            if (prev_taken) {
                prev_bb->target_idx = (uint16_t)bb_idx;
                prev_bb->has_target = 1;
            }
            else {
                prev_bb->next_idx = (uint16_t)bb_idx;
                prev_bb->has_next = 1;
            }
        }

        if (require_known_not_escape && !bb->all_known_not_escape) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        // Exact-boundary guard: if `until` falls strictly inside this block, or
        // `max_count` would terminate mid-block, step a single instruction
        // without DFE so RFLAGS at the stop point is 100% architecturally exact.
        const bool until_inside = (until != 0 && until > bb->start_rip && until < bb->end_rip);
        const bool count_short  = (max_count != 0 && (max_count - executed) < (size_t)bb->count);
        if (until_inside || count_short) {
            int st = cpu_step_with_prefetch(ctx, NULL, 0);
            tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
            prev_bb = NULL;
            has_hint = false;
            if (st == CPU_STEP_OK) {
                executed++;
                continue;
            }
            *io_executed = executed;
            return st;
        }

        // Execute the compiled micro-op array tightly in L1 cache.
        const BBMicroOp* const ops = &bb_op_pool[bb->op_offset];
        const uint8_t n = bb->count;
        const uint64_t start_rip = bb->start_rip;
        bool exited_early = false;

        const uint32_t mem_cb_mask = CPU_MEM_CALLBACK_HOOKS_MASK;
        auto should_yield_for_dyn_hook = [&]() -> bool {
            return (ctx->active_hook_mask & outer_yield_mask) != 0;
        };

        for (uint8_t i = 0; i < n; ++i) {
            const BBMicroOp& op = ops[i];
            switch (op.kind) {
            // --- Flag-free 64-bit ALU (DFE-downgraded) ---
            case BB_OP_ADD64_RR_NF: regs[op.u_dst] += regs[op.u_src]; continue;
            case BB_OP_SUB64_RR_NF: regs[op.u_dst] -= regs[op.u_src]; continue;
            case BB_OP_XOR64_RR_NF: regs[op.u_dst] ^= regs[op.u_src]; continue;
            case BB_OP_AND64_RR_NF: regs[op.u_dst] &= regs[op.u_src]; continue;
            case BB_OP_OR64_RR_NF:  regs[op.u_dst] |= regs[op.u_src]; continue;
            case BB_OP_ADD64_RI_NF: regs[op.u_dst] += (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_SUB64_RI_NF: regs[op.u_dst] -= (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_XOR64_RI_NF: regs[op.u_dst] ^= (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_AND64_RI_NF: regs[op.u_dst] &= (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_OR64_RI_NF:  regs[op.u_dst] |= (uint64_t)(int64_t)op.imm32; continue;

            // --- Flag-free 32-bit ALU (DFE-downgraded, zero-extends to 64-bit) ---
            case BB_OP_ADD32_RR_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] + (uint32_t)regs[op.u_src]); continue;
            case BB_OP_SUB32_RR_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] - (uint32_t)regs[op.u_src]); continue;
            case BB_OP_XOR32_RR_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] ^ (uint32_t)regs[op.u_src]); continue;
            case BB_OP_AND32_RR_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] & (uint32_t)regs[op.u_src]); continue;
            case BB_OP_OR32_RR_NF:  regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] | (uint32_t)regs[op.u_src]); continue;
            case BB_OP_ADD32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] + (uint32_t)op.imm32); continue;
            case BB_OP_SUB32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] - (uint32_t)op.imm32); continue;
            case BB_OP_XOR32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] ^ (uint32_t)op.imm32); continue;
            case BB_OP_AND32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] & (uint32_t)op.imm32); continue;
            case BB_OP_OR32_RI_NF:  regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] | (uint32_t)op.imm32); continue;

            // --- Flag-free INC / DEC / SHIFT (DFE-downgraded) ---
            case BB_OP_INC64_R_NF:  regs[op.u_dst] += 1ULL; continue;
            case BB_OP_DEC64_R_NF:  regs[op.u_dst] -= 1ULL; continue;
            case BB_OP_INC32_R_NF:  regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] + 1U); continue;
            case BB_OP_DEC32_R_NF:  regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] - 1U); continue;
            case BB_OP_SHL64_RI_NF: regs[op.u_dst] <<= op.u_src; continue;
            case BB_OP_SHR64_RI_NF: regs[op.u_dst] >>= op.u_src; continue;
            case BB_OP_SAR64_RI_NF: regs[op.u_dst] = (uint64_t)((int64_t)regs[op.u_dst] >> op.u_src); continue;
            case BB_OP_SHL32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] << op.u_src); continue;
            case BB_OP_SHR32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] >> op.u_src); continue;
            case BB_OP_SAR32_RI_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((int32_t)(uint32_t)regs[op.u_dst] >> op.u_src); continue;
            case BB_OP_IMUL64_RR_NF: regs[op.u_dst] *= regs[op.u_src]; continue;
            case BB_OP_IMUL32_RR_NF: regs[op.u_dst] = (uint64_t)(uint32_t)((uint32_t)regs[op.u_dst] * (uint32_t)regs[op.u_src]); continue;

            // --- Full-flag 64-bit / 32-bit ALU, INC/DEC, SHIFT & TEST ---
            case BB_OP_ALU64_RR:
                cpu_executor_apply_alu64(ctx, op.u_op, op.u_dst, regs[op.u_dst], regs[op.u_src]);
                continue;
            case BB_OP_ALU64_RI:
                cpu_executor_apply_alu64(ctx, op.u_op, op.u_dst, regs[op.u_dst], (uint64_t)(int64_t)op.imm32);
                continue;
            case BB_OP_ALU32_RR:
                cpu_executor_apply_alu32(ctx, op.u_op, op.u_dst, (uint32_t)regs[op.u_dst], (uint32_t)regs[op.u_src]);
                continue;
            case BB_OP_ALU32_RI:
                cpu_executor_apply_alu32(ctx, op.u_op, op.u_dst, (uint32_t)regs[op.u_dst], (uint32_t)op.imm32);
                continue;
            case BB_OP_INC64_R: {
                const uint64_t res = regs[op.u_dst] + 1ULL;
                regs[op.u_dst] = res;
                cpu_set_flags_inc64(ctx, res);
                continue;
            }
            case BB_OP_DEC64_R: {
                const uint64_t dst = regs[op.u_dst];
                const uint64_t res = dst - 1ULL;
                regs[op.u_dst] = res;
                cpu_set_flags_dec64(ctx, dst, res);
                continue;
            }
            case BB_OP_INC32_R: {
                const uint32_t res = (uint32_t)regs[op.u_dst] + 1U;
                regs[op.u_dst] = (uint64_t)res;
                cpu_set_flags_inc32(ctx, res);
                continue;
            }
            case BB_OP_DEC32_R: {
                const uint32_t dst = (uint32_t)regs[op.u_dst];
                const uint32_t res = dst - 1U;
                regs[op.u_dst] = (uint64_t)res;
                cpu_set_flags_dec32(ctx, dst, res);
                continue;
            }
            case BB_OP_SHIFT64_RI:
                cpu_apply_shift64_const(ctx, op.u_op, op.u_dst, op.u_src);
                continue;
            case BB_OP_SHIFT32_RI:
                cpu_apply_shift32_const(ctx, op.u_op, op.u_dst, op.u_src);
                continue;
            case BB_OP_IMUL64_RR: {
                __int64 hi = 0;
                const __int64 lo = _mul128((__int64)regs[op.u_dst], (__int64)regs[op.u_src], &hi);
                regs[op.u_dst] = (uint64_t)lo;
                if (hi != (lo >> 63)) ctx->rflags |= (RFLAGS_CF | RFLAGS_OF);
                else ctx->rflags &= ~(RFLAGS_CF | RFLAGS_OF);
                continue;
            }
            case BB_OP_IMUL32_RR: {
                const int64_t prod = (int64_t)(int32_t)regs[op.u_dst] * (int64_t)(int32_t)regs[op.u_src];
                const int32_t res = (int32_t)prod;
                regs[op.u_dst] = (uint64_t)(uint32_t)res;
                if (prod != (int64_t)res) ctx->rflags |= (RFLAGS_CF | RFLAGS_OF);
                else ctx->rflags &= ~(RFLAGS_CF | RFLAGS_OF);
                continue;
            }
            case BB_OP_TEST64_RR:
                cpu_set_flags_logic64(ctx, regs[op.u_dst] & regs[op.u_src]);
                continue;
            case BB_OP_TEST32_RR:
                cpu_set_flags_logic32(ctx, (uint32_t)regs[op.u_dst] & (uint32_t)regs[op.u_src]);
                continue;

            // --- Register MOV, MOVZX, NOT, CMOVcc & LEA ---
            case BB_OP_MOV64_RR:    regs[op.u_dst] = regs[op.u_src]; continue;
            case BB_OP_MOV32_RR:    regs[op.u_dst] = (uint64_t)(uint32_t)regs[op.u_src]; continue;
            case BB_OP_MOV32_RI:    regs[op.u_dst] = (uint64_t)(uint32_t)op.imm32; continue;
            case BB_OP_MOV64_RI32:  regs[op.u_dst] = (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_MOVSXD_RR:   regs[op.u_dst] = (uint64_t)(int64_t)(int32_t)regs[op.u_src]; continue;
            case BB_OP_MOVZX8_RR:   regs[op.u_dst] = (uint64_t)(uint8_t)regs[op.u_src]; continue;
            case BB_OP_MOVZX16_RR:  regs[op.u_dst] = (uint64_t)(uint16_t)regs[op.u_src]; continue;
            case BB_OP_NOT64_R:     regs[op.u_dst] = ~regs[op.u_dst]; continue;
            case BB_OP_NOT32_R:     regs[op.u_dst] = (uint64_t)(uint32_t)(~(uint32_t)regs[op.u_dst]); continue;
            case BB_OP_CMOVCC64_RR:
                if (cpu_executor_eval_jcc_condition(ctx->rflags, op.u_op)) regs[op.u_dst] = regs[op.u_src];
                continue;
            case BB_OP_CMOVCC32_RR:
                regs[op.u_dst] = cpu_executor_eval_jcc_condition(ctx->rflags, op.u_op)
                    ? (uint64_t)(uint32_t)regs[op.u_src]
                    : (uint64_t)(uint32_t)regs[op.u_dst];
                continue;
            case BB_OP_LEA64_DISP:  regs[op.u_dst] = regs[op.u_src] + (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_LEA64_SIB:   regs[op.u_dst] = regs[op.u_src] + (regs[op.sib_index] << op.sib_scale) + (uint64_t)(int64_t)op.imm32; continue;
            case BB_OP_LEA64_RIP:   regs[op.u_dst] = start_rip + op.rip_off + op.length + (uint64_t)(int64_t)op.imm32; continue;

            // --- Commit-on-Success Memory & Stack (L0 Micro-TLB accelerated) ---
            case BB_OP_MOV64_LOAD: {
                const uint64_t addr = regs[op.u_src] + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFF8ULL)) {
                    regs[op.u_dst] = *reinterpret_cast<const uint64_t __unaligned*>(tlb_r_host + off);
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint64_t val = read_memory_qword(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_MOV64_LOAD_SIB: {
                const uint64_t addr = regs[op.u_src] + (regs[op.sib_index] << op.sib_scale) + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFF8ULL)) {
                    regs[op.u_dst] = *reinterpret_cast<const uint64_t __unaligned*>(tlb_r_host + off);
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint64_t val = read_memory_qword(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_MOV64_STORE: {
                const uint64_t addr = regs[op.u_dst] + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_w_page) && (off <= 0xFF8ULL)) {
                    *reinterpret_cast<uint64_t __unaligned*>(tlb_w_host + off) = regs[op.u_src];
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                write_memory_qword(ctx, addr, regs[op.u_src]);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_write(addr, false);
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver || should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            case BB_OP_MOV64_STORE_SIB: {
                const uint64_t addr = regs[op.u_dst] + (regs[op.sib_index] << op.sib_scale) + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_w_page) && (off <= 0xFF8ULL)) {
                    *reinterpret_cast<uint64_t __unaligned*>(tlb_w_host + off) = regs[op.u_src];
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                write_memory_qword(ctx, addr, regs[op.u_src]);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_write(addr, false);
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver || should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            case BB_OP_MOV32_LOAD: {
                const uint64_t addr = regs[op.u_src] + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFFCULL)) {
                    regs[op.u_dst] = (uint64_t)(*reinterpret_cast<const uint32_t __unaligned*>(tlb_r_host + off));
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint32_t val = read_memory_dword(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = (uint64_t)val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFFCULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_MOV32_STORE: {
                const uint64_t addr = regs[op.u_dst] + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_w_page) && (off <= 0xFFCULL)) {
                    *reinterpret_cast<uint32_t __unaligned*>(tlb_w_host + off) = (uint32_t)regs[op.u_src];
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                write_memory_dword(ctx, addr, (uint32_t)regs[op.u_src]);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                }
                else if (off <= 0xFFCULL) {
                    try_fill_l0_write(addr, false);
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver || should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            case BB_OP_ALU64_LOAD: {
                const uint64_t addr = regs[op.u_src] + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFF8ULL)) {
                    const uint64_t rhs = *reinterpret_cast<const uint64_t __unaligned*>(tlb_r_host + off);
                    cpu_executor_apply_alu64(ctx, op.u_op, op.u_dst, regs[op.u_dst], rhs);
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint64_t rhs = read_memory_qword(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                cpu_executor_apply_alu64(ctx, op.u_op, op.u_dst, regs[op.u_dst], rhs);
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_ALU64_LOAD_NF: {
                const uint64_t addr = regs[op.u_src] + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                uint64_t rhs;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFF8ULL)) {
                    rhs = *reinterpret_cast<const uint64_t __unaligned*>(tlb_r_host + off);
                }
                else {
                    ctx->rip = start_rip + op.rip_off;
                    rhs = read_memory_qword(ctx, addr);
                    if (cpu_has_exception(ctx)) {
                        *io_executed = executed + i;
                        return CPU_STEP_EXCEPTION;
                    }
                    if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                        tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    }
                    else if (off <= 0xFF8ULL) {
                        try_fill_l0_read(addr);
                    }
                }
                switch (op.u_op) {
                case DECODED_ALU_ADD: regs[op.u_dst] += rhs; break;
                case DECODED_ALU_SUB: regs[op.u_dst] -= rhs; break;
                case DECODED_ALU_XOR: regs[op.u_dst] ^= rhs; break;
                case DECODED_ALU_AND: regs[op.u_dst] &= rhs; break;
                case DECODED_ALU_OR:  regs[op.u_dst] |= rhs; break;
                default: break;
                }
                if ((ctx->active_hook_mask & mem_cb_mask) != 0 && should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    *io_executed = executed + i + 1;
                    return CPU_STEP_OK;
                }
                continue;
            }
            case BB_OP_PUSH_R64: {
                const uint64_t new_rsp = regs[REG_RSP] - 8ULL;
                const uint64_t off = new_rsp & 0xFFFULL;
                if (((new_rsp & CPUEAXH_PAGE_MASK) == tlb_s_page) && (off <= 0xFF8ULL)) {
                    const uint64_t src_val = regs[op.u_src];
                    *reinterpret_cast<uint64_t __unaligned*>(tlb_s_host + off) = src_val;
                    regs[REG_RSP] = new_rsp;
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                write_memory_qword(ctx, new_rsp, regs[op.u_src]);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[REG_RSP] = new_rsp;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_write(new_rsp, true);
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver || should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            case BB_OP_POP_R64: {
                const uint64_t old_rsp = regs[REG_RSP];
                const uint64_t off = old_rsp & 0xFFFULL;
                if (((old_rsp & CPUEAXH_PAGE_MASK) == tlb_s_page) && (off <= 0xFF8ULL)) {
                    const uint64_t val = *reinterpret_cast<const uint64_t __unaligned*>(tlb_s_host + off);
                    regs[REG_RSP] = old_rsp + 8ULL;
                    regs[op.u_dst] = val;
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint64_t val = read_memory_qword(ctx, old_rsp);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[REG_RSP] = old_rsp + 8ULL;
                regs[op.u_dst] = val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_write(old_rsp, true);
                }
                continue;
            }

            case BB_OP_MOV64_LOAD_RIP: {
                const uint64_t addr = start_rip + op.rip_off + op.length + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFF8ULL)) {
                    regs[op.u_dst] = *reinterpret_cast<const uint64_t __unaligned*>(tlb_r_host + off);
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint64_t val = read_memory_qword(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_MOV64_STORE_RIP: {
                const uint64_t addr = start_rip + op.rip_off + op.length + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_w_page) && (off <= 0xFF8ULL)) {
                    *reinterpret_cast<uint64_t __unaligned*>(tlb_w_host + off) = regs[op.u_src];
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                write_memory_qword(ctx, addr, regs[op.u_src]);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                }
                else if (off <= 0xFF8ULL) {
                    try_fill_l0_write(addr, false);
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver || should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            case BB_OP_MOV32_LOAD_RIP: {
                const uint64_t addr = start_rip + op.rip_off + op.length + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFFCULL)) {
                    regs[op.u_dst] = (uint64_t)(*reinterpret_cast<const uint32_t __unaligned*>(tlb_r_host + off));
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint32_t val = read_memory_dword(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = (uint64_t)val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFFCULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_MOV32_STORE_RIP: {
                const uint64_t addr = start_rip + op.rip_off + op.length + (uint64_t)(int64_t)op.imm32;
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_w_page) && (off <= 0xFFCULL)) {
                    *reinterpret_cast<uint32_t __unaligned*>(tlb_w_host + off) = (uint32_t)regs[op.u_src];
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                write_memory_dword(ctx, addr, (uint32_t)regs[op.u_src]);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                }
                else if (off <= 0xFFCULL) {
                    try_fill_l0_write(addr, false);
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver || should_yield_for_dyn_hook()) {
                    ctx->rip = start_rip + op.rip_off + op.length;
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            case BB_OP_MOVZX8_LOAD:
            case BB_OP_MOVZX8_LOAD_SIB: {
                uint64_t addr = regs[op.u_src] + (uint64_t)(int64_t)op.imm32;
                if (op.kind == BB_OP_MOVZX8_LOAD_SIB) {
                    addr += regs[op.sib_index] << op.sib_scale;
                }
                const uint64_t off = addr & 0xFFFULL;
                if ((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) {
                    regs[op.u_dst] = (uint64_t)tlb_r_host[off];
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint8_t val = read_memory_byte(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = (uint64_t)val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_MOVZX16_LOAD:
            case BB_OP_MOVZX16_LOAD_SIB: {
                uint64_t addr = regs[op.u_src] + (uint64_t)(int64_t)op.imm32;
                if (op.kind == BB_OP_MOVZX16_LOAD_SIB) {
                    addr += regs[op.sib_index] << op.sib_scale;
                }
                const uint64_t off = addr & 0xFFFULL;
                if (((addr & CPUEAXH_PAGE_MASK) == tlb_r_page) && (off <= 0xFFEULL)) {
                    regs[op.u_dst] = (uint64_t)(*reinterpret_cast<const uint16_t __unaligned*>(tlb_r_host + off));
                    continue;
                }
                ctx->rip = start_rip + op.rip_off;
                const uint16_t val = read_memory_word(ctx, addr);
                if (cpu_has_exception(ctx)) {
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[op.u_dst] = (uint64_t)val;
                if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                    tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    if (should_yield_for_dyn_hook()) {
                        ctx->rip = start_rip + op.rip_off + op.length;
                        *io_executed = executed + i + 1;
                        return CPU_STEP_OK;
                    }
                }
                else if (off <= 0xFFEULL) {
                    try_fill_l0_read(addr);
                }
                continue;
            }
            case BB_OP_JMP_R64: {
                const uint64_t target = regs[op.u_src];
                if (!cpu_is_canonical_address(target)) {
                    ctx->rip = start_rip + op.rip_off;
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                ctx->rip = target;
                ctx->last_inst_size = op.length;
                executed += n;
                prev_bb = NULL;
                has_hint = false;
                exited_early = true;
                break;
            }
            case BB_OP_CALL_R64: {
                const uint64_t op_rip = start_rip + op.rip_off;
                const uint64_t next_rip = op_rip + op.length;
                const uint64_t target = regs[op.u_src];
                if (!cpu_is_canonical_address(target)) {
                    ctx->rip = op_rip;
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                const uint64_t new_rsp = regs[REG_RSP] - 8ULL;
                const uint64_t off = new_rsp & 0xFFFULL;
                if (((new_rsp & CPUEAXH_PAGE_MASK) == tlb_s_page) && (off <= 0xFF8ULL)) {
                    *reinterpret_cast<uint64_t __unaligned*>(tlb_s_host + off) = next_rip;
                }
                else {
                    ctx->rip = op_rip;
                    write_memory_qword(ctx, new_rsp, next_rip);
                    if (cpu_has_exception(ctx)) {
                        *io_executed = executed + i;
                        return CPU_STEP_EXCEPTION;
                    }
                    if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                        tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    }
                    else if (off <= 0xFF8ULL) {
                        try_fill_l0_write(new_rsp, true);
                    }
                }
                regs[REG_RSP] = new_rsp;
                ctx->rip = target;
                ctx->last_inst_size = op.length;
                executed += n;
                prev_bb = NULL;
                has_hint = false;
                exited_early = true;
                break;
            }

            // --- Block-terminating control flow ---
            case BB_OP_JCC_LONG: {
                const uint64_t next_rip = start_rip + op.rip_off + op.length;
                const bool taken = cpu_executor_eval_jcc_condition(ctx->rflags, op.u_op);
                const uint64_t dst_rip = taken ? (next_rip + (uint64_t)(int64_t)op.imm32) : next_rip;
                if (!cpu_is_canonical_address(dst_rip)) {
                    ctx->rip = start_rip + op.rip_off;
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                ctx->rip = dst_rip;
                ctx->last_inst_size = op.length;
                executed += n;
                has_hint = taken ? (bb->has_target != 0) : (bb->has_next != 0);
                hint_idx = taken ? bb->target_idx : bb->next_idx;
                prev_bb = has_hint ? NULL : bb;
                prev_taken = taken;
                exited_early = true;
                break;
            }
            case BB_OP_JMP_LONG: {
                const uint64_t next_rip = start_rip + op.rip_off + op.length;
                const uint64_t dst_rip = next_rip + (uint64_t)(int64_t)op.imm32;
                if (!cpu_is_canonical_address(dst_rip)) {
                    ctx->rip = start_rip + op.rip_off;
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                ctx->rip = dst_rip;
                ctx->last_inst_size = op.length;
                executed += n;
                has_hint = bb->has_target != 0;
                hint_idx = bb->target_idx;
                prev_bb = has_hint ? NULL : bb;
                prev_taken = true;
                exited_early = true;
                break;
            }
            case BB_OP_CALL_REL32: {
                const uint64_t op_rip = start_rip + op.rip_off;
                const uint64_t next_rip = op_rip + op.length;
                const uint64_t target = next_rip + (uint64_t)(int64_t)op.imm32;
                if (!cpu_is_canonical_address(target)) {
                    ctx->rip = op_rip;
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                const uint64_t new_rsp = regs[REG_RSP] - 8ULL;
                const uint64_t off = new_rsp & 0xFFFULL;
                if (((new_rsp & CPUEAXH_PAGE_MASK) == tlb_s_page) && (off <= 0xFF8ULL)) {
                    *reinterpret_cast<uint64_t __unaligned*>(tlb_s_host + off) = next_rip;
                }
                else {
                    ctx->rip = op_rip;
                    write_memory_qword(ctx, new_rsp, next_rip);
                    if (cpu_has_exception(ctx)) {
                        *io_executed = executed + i;
                        return CPU_STEP_EXCEPTION;
                    }
                    if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                        tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    }
                    else if (off <= 0xFF8ULL) {
                        try_fill_l0_write(new_rsp, true);
                    }
                }
                regs[REG_RSP] = new_rsp;
                ctx->rip = target;
                ctx->last_inst_size = op.length;
                executed += n;
                has_hint = bb->has_target != 0;
                hint_idx = bb->target_idx;
                prev_bb = has_hint ? NULL : bb;
                prev_taken = true;
                exited_early = true;
                break;
            }
            case BB_OP_RET_NEAR64: {
                const uint64_t op_rip = start_rip + op.rip_off;
                const uint64_t old_rsp = regs[REG_RSP];
                const uint64_t off = old_rsp & 0xFFFULL;
                uint64_t target;
                if (((old_rsp & CPUEAXH_PAGE_MASK) == tlb_s_page) && (off <= 0xFF8ULL)) {
                    target = *reinterpret_cast<const uint64_t __unaligned*>(tlb_s_host + off);
                }
                else {
                    ctx->rip = op_rip;
                    target = read_memory_qword(ctx, old_rsp);
                    if (cpu_has_exception(ctx)) {
                        *io_executed = executed + i;
                        return CPU_STEP_EXCEPTION;
                    }
                    if ((ctx->active_hook_mask & mem_cb_mask) != 0) {
                        tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                    }
                    else if (off <= 0xFF8ULL) {
                        try_fill_l0_write(old_rsp, true);
                    }
                }
                if (!cpu_is_canonical_address(target)) {
                    ctx->rip = op_rip;
                    raise_gp_ctx(ctx, 0);
                    *io_executed = executed + i;
                    return CPU_STEP_EXCEPTION;
                }
                regs[REG_RSP] = old_rsp + 8ULL;
                ctx->rip = target;
                ctx->last_inst_size = op.length;
                executed += n;
                prev_bb = NULL;
                has_hint = false;
                exited_early = true;
                break;
            }

            // --- General fallback ---
            default: {
                const uint64_t op_rip = start_rip + op.rip_off;
                ctx->rip = op_rip;
                InstCacheEntry* const ic_entry = &ic_slots[op.ic_slot_idx];
                int st;
                if (ic_entry->tag == op_rip && ic_entry->version == ver && ic_entry->mode.bits == mode.bits) {
                    st = cpu_step_dispatch_decoded(ctx, &ic_entry->decoded, op_rip);
                }
                else {
                    st = cpu_step_with_prefetch(ctx, NULL, 0);
                }
                tlb_s_page = tlb_r_page = tlb_w_page = 1ULL;
                if (st != CPU_STEP_OK) {
                    *io_executed = executed + i;
                    return st;
                }
                if (mm_get_page_code_version(mem_mgr, start_rip) != ver ||
                    should_yield_for_dyn_hook()) {
                    executed += (size_t)(i + 1);
                    prev_bb = NULL;
                    has_hint = false;
                    exited_early = true;
                    break;
                }
                continue;
            }
            } // switch

            if (exited_early) {
                break;
            }
        } // for ops

        if (!exited_early) {
            executed += n;
            if (!bb->ends_with_branch) {
                ctx->rip = bb->end_rip;
                has_hint = bb->has_next != 0;
                hint_idx = bb->next_idx;
                prev_bb = has_hint ? NULL : bb;
                prev_taken = false;
            }
            else {
                prev_bb = NULL;
                has_hint = false;
            }
        }

        // If a memory hook callback dynamically installed a code/fetch hook
        // or escape during the block, yield back to the outer loop immediately.
        if (should_yield_for_dyn_hook()) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
    }
}

int cpu_step(CPU_CONTEXT* ctx) {
    return cpu_step_with_prefetch(ctx, NULL, 0);
}

// ---------------------------------------------------------------------------
// cpu_run - run until HLT, exception, or max_steps
// ---------------------------------------------------------------------------

// max_steps == 0 means unlimited (run until HLT or exception propagates out).
// Returns the number of instructions successfully executed.
uint64_t cpu_run(CPU_CONTEXT* ctx, uint64_t max_steps) {
    uint64_t count = 0;
    for (;;) {
        if (max_steps != 0 && count >= max_steps) break;
        int result = cpu_step_with_prefetch(ctx, NULL, 0);
        if (result == CPU_STEP_HALT) break;
        if (result != CPU_STEP_OK)  break;
        count++;
    }
    return count;
}
