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
#define CPU_STEP_FETCH_ERR     2   // no bytes readable at rip
#define CPU_STEP_UD            3   // unrecognised opcode
#define CPU_STEP_EXCEPTION     4   // pending CPU exception
#define CPU_STEP_POST_CODE_PRE 5   // CODE_PRE already fired; finish 1 step in outer loop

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
            if (cpu_resolve_memory_access(ctx, current_address, MM_PROT_EXEC, &ptr, current_address, 1, 0, n == 0) != MM_ACCESS_OK) {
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
        if (cpu_resolve_memory_access(ctx, addr + (uint64_t)i, MM_PROT_EXEC, &ptr, addr + (uint64_t)i, 1, 0, i == 0) != MM_ACCESS_OK) {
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
    if (count > MAX_INST_FETCH) {
        count = MAX_INST_FETCH;
    }
    uint8_t local_bytes[MAX_INST_FETCH] = {};
    if (count > 0) {
        CPUEAXH_MEMCPY(local_bytes, decoded->bytes, (size_t)count);
    }
    for (int i = 0; i < count; i++) {
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_FETCH, rip + (uint64_t)i, 1, local_bytes[i]);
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
        const uint8_t dst = dec->u_dst;
        const uint8_t base = dec->u_src;
        const uint8_t len = dec->length;
        uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 8)) {
            return true;
        }
        const uint64_t val = read_memory_qword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dst] = val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOV64_STORE_DISP: {
        const uint8_t base = dec->u_dst;
        const uint8_t len = dec->length;
        uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 8)) {
            return true;
        }
        write_memory_qword(ctx, addr, ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_LOAD_DISP: {
        const uint8_t dst = dec->u_dst;
        const uint8_t base = dec->u_src;
        const uint8_t len = dec->length;
        const uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 4)) {
            return true;
        }
        const uint32_t val = read_memory_dword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dst] = (uint64_t)val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_STORE_DISP: {
        const uint8_t base = dec->u_dst;
        const uint8_t len = dec->length;
        const uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 4)) {
            return true;
        }
        write_memory_dword(ctx, addr, (uint32_t)ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_ALU64_LOAD_DISP: {
        const uint8_t dst = dec->u_dst;
        const uint8_t base = dec->u_src;
        const uint8_t op = dec->u_op;
        const uint8_t len = dec->length;
        const uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 8)) {
            return true;
        }
        const uint64_t rhs = read_memory_qword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            cpu_executor_apply_alu64(ctx, op, dst, ctx->regs[dst], rhs);
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_PUSH_R64: {
        const uint8_t len = dec->length;
        const uint64_t val = ctx->regs[dec->u_src];
        const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
        if (!cpu_validate_stack_range(ctx, new_rsp, 8)) {
            return true;
        }
        write_memory_qword(ctx, new_rsp, val);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[REG_RSP] = new_rsp;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_POP_R64: {
        const uint8_t dst = dec->u_dst;
        const uint8_t len = dec->length;
        const uint64_t old_rsp = ctx->regs[REG_RSP];
        if (!cpu_validate_stack_range(ctx, old_rsp, 8)) {
            return true;
        }
        const uint64_t val = read_memory_qword(ctx, old_rsp);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[REG_RSP] = old_rsp + 8ULL;
            ctx->regs[dst] = val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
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
        if (!cpu_validate_stack_range(ctx, new_rsp, 8)) {
            return true;
        }
        write_memory_qword(ctx, new_rsp, next_rip);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[REG_RSP] = new_rsp;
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
        const uint8_t dst = dec->u_dst;
        const uint8_t len = dec->length;
        const uint64_t addr = rip_pre + (uint64_t)len + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        const uint64_t val = read_memory_qword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dst] = val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOV64_STORE_RIP: {
        const uint8_t len = dec->length;
        const uint64_t addr = rip_pre + (uint64_t)len + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        write_memory_qword(ctx, addr, ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_LOAD_RIP: {
        const uint8_t dst = dec->u_dst;
        const uint8_t len = dec->length;
        const uint64_t addr = rip_pre + (uint64_t)len + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        const uint32_t val = read_memory_dword(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dst] = (uint64_t)val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOV32_STORE_RIP: {
        const uint8_t len = dec->length;
        const uint64_t addr = rip_pre + (uint64_t)len + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        write_memory_dword(ctx, addr, (uint32_t)ctx->regs[dec->u_src]);
        if (!cpu_has_exception(ctx)) {
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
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
        if (!cpu_validate_stack_range(ctx, new_rsp, 8)) {
            return true;
        }
        write_memory_qword(ctx, new_rsp, next_rip);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[REG_RSP] = new_rsp;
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
        const uint8_t dst = dec->u_dst;
        const uint8_t base = dec->u_src;
        const uint8_t len = dec->length;
        uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 1)) {
            return true;
        }
        const uint8_t val = read_memory_byte(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dst] = (uint64_t)val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
        }
        return true;
    }
    case DECODED_INLINE_MOVZX16_LOAD: {
        const uint8_t dst = dec->u_dst;
        const uint8_t base = dec->u_src;
        const uint8_t len = dec->length;
        uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
        if (dec->u_sib_index != 0xFF) {
            addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
        }
        if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 2)) {
            return true;
        }
        const uint16_t val = read_memory_word(ctx, addr);
        if (!cpu_has_exception(ctx)) {
            ctx->regs[dst] = (uint64_t)val;
            ctx->last_inst_size = len;
            ctx->rip = rip_pre + (uint64_t)len;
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
        int64_t hi = 0;
        const int64_t lo = cpueaxh_mul128((int64_t)ctx->regs[dec->u_dst], (int64_t)ctx->regs[dec->u_src], &hi);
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
    DecodedInst safe_copy;
    const uint32_t copy_hook_mask = CPU_MEM_CALLBACK_HOOKS_MASK | (1u << CPUEAXH_HOOK_MEM_FETCH);
    if ((ctx->active_hook_mask & copy_hook_mask) != 0) {
        safe_copy = *decoded;
        decoded = &safe_copy;
    }
    if (!skip_fetch_notify && cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_FETCH)) {
        cpu_executor_notify_fetched_bytes(ctx, rip_pre, decoded);
    }
    const uint16_t saved_dec_flags = decoded->flags;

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
        const uint16_t dec_flags = decoded->flags;
        if (decoded->fast_handler) {
            decoded->fast_handler(ctx, decoded);
        }
        else if (decoded->handler) {
            decoded->handler(ctx, exec_bytes, (size_t)exec_fetched);
        }
        // handler == NULL && no flags: matches the legacy "0x0F1E NOP-like"
        // fallthrough where the original dispatcher invoked nothing yet still
        // advanced past the instruction using last_inst_size.

        if (cpu_has_exception(ctx)) {
            goto cpu_step_finish_with_flags;
        }

        if (!(dec_flags & DECODED_FLAG_BRANCH)) {
            ctx->rip = rip_pre + (uint64_t)ctx->last_inst_size;
        }

cpu_step_finish_with_flags:
        if (cpu_has_exception(ctx)) {
            CPU_EXCEPTION_STATE exception_state = ctx->exception;
            uint64_t saved_cr2 = ctx->control_regs[REG_CR2];
            const int fault_inst_size = ctx->last_inst_size;
            if (scalar_snapshot_valid) {
                if (dec_flags & DECODED_FLAG_PARTIAL_PROGRESS) {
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
            ctx->last_inst_size = fault_inst_size;
            ctx->segment_override = -1;
            return CPU_STEP_EXCEPTION;
        }

        ctx->segment_override = -1;
        return result_code;
    }

cpu_step_finish:
    if (cpu_has_exception(ctx)) {
        CPU_EXCEPTION_STATE exception_state = ctx->exception;
        uint64_t saved_cr2 = ctx->control_regs[REG_CR2];
        if (scalar_snapshot_valid) {
            if (saved_dec_flags & DECODED_FLAG_PARTIAL_PROGRESS) {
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

    if (ctx->pending_irq_valid) {
        if (cpu_try_deliver_pending_irq(ctx)) {
            return CPU_STEP_OK;
        }
        if (cpu_has_exception(ctx)) {
            return CPU_STEP_EXCEPTION;
        }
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
    const bool check_canon = cpu_uses_canonical_addresses(ctx);
    InstCacheEntry* hit = cpu_inst_cache_lookup(cache, ctx->mem_mgr, ctx->cpl, check_canon, rip_pre, mode_key);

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
            if (cpu_has_exception(ctx)) {
                if (cpu_try_deliver_exception_via_idt(ctx)) {
                    return CPU_STEP_OK;
                }
                return CPU_STEP_EXCEPTION;
            }
            return CPU_STEP_FETCH_ERR;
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
                if (cpu_try_deliver_exception_via_idt(ctx)) {
                    return CPU_STEP_OK;
                }
                return CPU_STEP_EXCEPTION;
            }
            ctx->segment_override = -1;
            if (!cpu_has_exception(ctx) && fetched >= MAX_INST_FETCH) {
                raise_gp_ctx(ctx, 0);
            }
            if (cpu_has_exception(ctx)) {
                if (cpu_try_deliver_exception_via_idt(ctx)) {
                    return CPU_STEP_OK;
                }
                return CPU_STEP_EXCEPTION;
            }
            return CPU_STEP_FETCH_ERR;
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
                cpu_inst_cache_commit(slot, ctx->mem_mgr, ctx->cpl, check_canon, rip_pre, mode_key);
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

    if (speculative_fetch_pf.code != CPU_EXCEPTION_NONE) {
        ctx->last_inst_size = 0;
    }
    int dispatch_res = cpu_step_dispatch_decoded(ctx, decoded, rip_pre);
    if (speculative_fetch_pf.code != CPU_EXCEPTION_NONE &&
        dispatch_res == CPU_STEP_EXCEPTION &&
        ctx->exception.code == CPU_EXCEPTION_GP &&
        !(ctx->last_inst_size > 0 && ctx->last_inst_size <= (int)decoded->byte_count)) {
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

DecodedInst* cpu_resolve_decoded_at(CPU_CONTEXT* ctx, uint64_t rip, DecodedInst* local_storage, int* out_error_status,
                                    CPU_EXCEPTION_STATE* out_spec_pf = NULL, uint64_t* out_spec_cr2 = NULL) {
    if (out_spec_pf) {
        out_spec_pf->code = CPU_EXCEPTION_NONE;
        out_spec_pf->error_code = 0;
    }
    if (out_spec_cr2) {
        *out_spec_cr2 = 0;
    }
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
    const bool check_canon = cpu_uses_canonical_addresses(ctx);
    if (InstCacheEntry* const hit_slot = cpu_inst_cache_lookup(cache, ctx->mem_mgr, ctx->cpl, check_canon, rip, mode_key)) {
        return &hit_slot->decoded;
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
        else if (!cpu_has_exception(ctx) && fetched >= MAX_INST_FETCH) {
            raise_gp_ctx(ctx, 0);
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
            // Do NOT execute local_storage->handler as a live probe here (that
            // would commit side effects twice!). Propagate the speculative
            // cross-page #PF to the caller so a truncation #GP during actual
            // execution is cleanly promoted to the exact cross-page #PF.
            if (out_spec_pf) *out_spec_pf = speculative_fetch_pf;
            if (out_spec_cr2) *out_spec_cr2 = speculative_fetch_cr2;
            return local_storage;
        }
    }

    if (cache && cache->slots) {
        InstCacheEntry* slot = cpu_inst_cache_reserve(cache, rip);
        if (slot) {
            slot->decoded = *local_storage;
            cpu_inst_cache_commit(slot, ctx->mem_mgr, ctx->cpl, check_canon, rip, mode_key);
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
            ctx->pending_irq_valid ||
            cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_FETCH) ||
            (!require_known_not_escape && cpu_has_any_escape(ctx))) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (ctx->inst_cache != cache || cache->slots != slots) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        uint64_t phys_tag = 0, ver = 0;
        const bool code_ok = cpu_resolve_exec_code_tag(
            mem_mgr, ctx->cpl, cpu_uses_canonical_addresses(ctx), rip, &phys_tag, &ver);
        const uint8_t mode_bits = cpu_inst_cache_mode_key(ctx).bits;

        InstCacheEntry* slot = NULL;
        uint32_t slot_idx = 0;
        if (code_ok && has_hint) {
            InstCacheEntry* const cand = &slots[hint_idx];
            if (cand->tag == rip && cand->phys_tag == phys_tag && cand->version == ver && cand->mode.bits == mode_bits) {
                slot = cand;
                slot_idx = hint_idx;
            }
        }
        if (!slot) {
            slot_idx = cpu_inst_cache_index(cache, rip);
            InstCacheEntry* const cand = &slots[slot_idx];
            if (code_ok && cand->tag == rip && cand->phys_tag == phys_tag && cand->version == ver && cand->mode.bits == mode_bits) {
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
        if (prev_slot && prev_slot->version == mm_get_page_code_version(mem_mgr, prev_slot->phys_tag)) {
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
            const uint8_t dst_reg = dec->u_dst;
            const uint8_t base = dec->u_src;
            const uint8_t len = dec->length;
            uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            if (dec->u_sib_index != 0xFFu) {
                addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
            }
            if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 8)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            const uint64_t val = read_memory_qword(ctx, addr);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[dst_reg] = val;
            ctx->rip = rip + (uint64_t)len;
            executed++;
            if (ctx->inst_cache != cache || cache->slots != slots) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_MOV64_STORE_DISP: {
            const uint8_t base = dec->u_dst;
            const uint8_t len = dec->length;
            uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            if (dec->u_sib_index != 0xFFu) {
                addr += ctx->regs[dec->u_sib_index] << dec->u_sib_scale;
            }
            if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 8)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            write_memory_qword(ctx, addr, ctx->regs[dec->u_src]);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->rip = rip + (uint64_t)len;
            executed++;
            if (ctx->inst_cache != cache || cache->slots != slots) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_ALU64_LOAD_DISP: {
            const uint8_t dst = dec->u_dst;
            const uint8_t base = dec->u_src;
            const uint8_t op = dec->u_op;
            const uint8_t len = dec->length;
            const uint64_t addr = ctx->regs[base] + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            if ((base == REG_RSP || base == REG_RBP) && !cpu_validate_stack_range(ctx, addr, 8)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            const uint64_t rhs = read_memory_qword(ctx, addr);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            cpu_executor_apply_alu64(ctx, op, dst, ctx->regs[dst], rhs);
            ctx->rip = rip + (uint64_t)len;
            executed++;
            if (ctx->inst_cache != cache || cache->slots != slots) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_PUSH_R64: {
            const uint8_t len = dec->length;
            const uint64_t val = ctx->regs[dec->u_src];
            const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
            if (!cpu_validate_stack_range(ctx, new_rsp, 8)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            write_memory_qword(ctx, new_rsp, val);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[REG_RSP] = new_rsp;
            ctx->rip = rip + (uint64_t)len;
            executed++;
            if (ctx->inst_cache != cache || cache->slots != slots) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_POP_R64: {
            const uint8_t dst_reg = dec->u_dst;
            const uint8_t len = dec->length;
            const uint64_t old_rsp = ctx->regs[REG_RSP];
            if (!cpu_validate_stack_range(ctx, old_rsp, 8)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            const uint64_t val = read_memory_qword(ctx, old_rsp);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[REG_RSP] = old_rsp + 8ULL;
            ctx->regs[dst_reg] = val;
            ctx->rip = rip + (uint64_t)len;
            executed++;
            if (ctx->inst_cache != cache || cache->slots != slots) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            prev_slot = slot;
            prev_was_taken_branch = false;
            has_hint = slot->has_next != 0;
            hint_idx = slot->next_idx;
            continue;
        }
        case DECODED_INLINE_CALL_REL32: {
            const uint8_t len = dec->length;
            const uint64_t next_rip = rip + (uint64_t)len;
            const uint64_t target = next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            if (!cpu_is_canonical_address(target)) {
                raise_gp_ctx(ctx, 0);
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            const uint64_t new_rsp = ctx->regs[REG_RSP] - 8ULL;
            if (!cpu_validate_stack_range(ctx, new_rsp, 8)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            write_memory_qword(ctx, new_rsp, next_rip);
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
            ctx->regs[REG_RSP] = new_rsp;
            ctx->rip = target;
            ctx->last_inst_size = len;
            executed++;
            if (ctx->inst_cache != cache || cache->slots != slots) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            prev_slot = slot;
            prev_was_taken_branch = true;
            has_hint = slot->has_target != 0;
            hint_idx = slot->target_idx;
            continue;
        }
        case DECODED_INLINE_RET_NEAR_NO_IMM: {
            if (dec->near_ret_op_size == 64 && ctx->cs.descriptor.long_mode) {
                const int ret_len = (int)dec->near_ret_prefix_len + 1;
                const uint64_t old_rsp = ctx->regs[REG_RSP];
                if (!cpu_validate_stack_range(ctx, old_rsp, 8)) {
                    *io_executed = executed;
                    return CPU_STEP_EXCEPTION;
                }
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
                ctx->last_inst_size = ret_len;
                executed++;
                if (ctx->inst_cache != cache || cache->slots != slots) {
                    *io_executed = executed;
                    return CPU_STEP_OK;
                }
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
        const uint16_t dec_flags_saved = dec->flags;
        int status = cpu_step_dispatch_decoded(ctx, dec, rip);
        if (status != CPU_STEP_OK) {
            *io_executed = executed;
            return status;
        }

        executed++;
        if (ctx->inst_cache != cache || cache->slots != slots) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        // If a memory hook callback dynamically installed a code/fetch hook,
        // yield back to the outer loop immediately.
        if (require_known_not_escape &&
            (cpu_has_hook_type(ctx, CPUEAXH_HOOK_CODE_PRE) ||
             cpu_has_hook_type(ctx, CPUEAXH_HOOK_CODE_POST) ||
             cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_FETCH))) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        if (!(dec_flags_saved & DECODED_FLAG_BRANCH)) {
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
                           bool require_known_not_escape,
                           bool trace_mode = false)
{
    InstCache* const icache = ctx->inst_cache;
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;
    if (!icache || !icache->slots || !mem_mgr) {
        return false;
    }

    const bool check_canon = cpu_uses_canonical_addresses(ctx);
    uint64_t start_phys_tag = 0;
    uint64_t ver = 0;
    if (!cpu_resolve_exec_code_tag(mem_mgr, ctx->cpl, check_canon, start_rip, &start_phys_tag, &ver)) {
        return false;
    }

    const uint64_t page_base = start_rip & CPUEAXH_PAGE_MASK;
    const uint64_t page_end  = page_base + CPUEAXH_PAGE_SIZE;
    const uint64_t safe_end  = (mem_mgr->paging_enabled || ctx->cpl == 3u) ? (page_end - MAX_INST_FETCH) : page_end;

    uint64_t cur_rip = start_rip;
    uint8_t  count   = 0;
    uint8_t  inst_count = 0;
    uint8_t  jmp_inline_budget = 4;
    uint8_t  all_not_escape = 1;
    uint8_t  ends_with_branch = 0;
    BBMicroOp temp_ops[CPU_BB_MAX_OPS];

    while (count < CPU_BB_MAX_OPS) {
        if (count > 0 && (cur_rip < page_base || cur_rip >= safe_end)) {
            break;
        }
        if ((cur_rip - start_rip) > 0xFF00ULL) {
            break;
        }

        uint64_t cur_phys_tag = cur_rip;
        uint64_t cur_ver = ver;
        if (!cpu_resolve_exec_code_tag(mem_mgr, ctx->cpl, check_canon, cur_rip, &cur_phys_tag, &cur_ver) ||
            cur_ver != ver) {
            if (count > 0) {
                break;
            }
            return false;
        }

        const uint32_t ic_idx = cpu_inst_cache_index(icache, cur_rip);
        InstCacheEntry* slot = &icache->slots[ic_idx];
        if (!(slot->tag == cur_rip && slot->phys_tag == cur_phys_tag && slot->version == ver && slot->mode.bits == mode.bits)) {
            uint8_t local_buf[MAX_INST_FETCH];
            CPU_EXCEPTION_STATE saved_exc = ctx->exception;
            uint64_t saved_cr2 = ctx->control_regs[REG_CR2];
            int fetched = fetch_instruction_bytes(ctx, cur_rip, local_buf);
            if (ctx->inst_cache != icache || !icache->slots || !ctx->bb_cache || !ctx->bb_cache->slots) {
                return false;
            }
            slot = &icache->slots[ic_idx];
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
            cpu_inst_cache_commit(slot, mem_mgr, ctx->cpl, check_canon, cur_rip, mode);
        }

        const DecodedInst* dec = &slot->decoded;
        if (dec->flags & (DECODED_FLAG_UD | DECODED_FLAG_BP | DECODED_FLAG_HALT)) {
            if (count == 0) {
                return false;
            }
            break;
        }

        const bool is_not_escape = (dec->escape_insn_id == CPUEAXH_ESCAPE_INSN_NONE) ||
            ((dec->escape_insn_id <= CPUEAXH_ESCAPE_INSN_MAX) &&
             ((ctx->active_escape_mask & (1ULL << dec->escape_insn_id)) == 0));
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
        case DECODED_INLINE_JMP_REL32: {
            const uint64_t next_rip = cur_rip + (uint64_t)dec->length;
            const uint64_t jmp_target = next_rip + (uint64_t)(int64_t)dec->inline_jcc_disp32;
            // Superblock trace chaining: inline forward same-page unconditional JMPs
            // so DFE crosses jump boundaries and block dispatch overhead vanishes.
            if (!trace_mode && jmp_inline_budget > 0 && (count + 1u) < CPU_BB_MAX_OPS &&
                jmp_target >= next_rip && jmp_target < safe_end &&
                (jmp_target - start_rip) <= 0xFF00ULL &&
                (!check_canon || cpu_is_canonical_address(jmp_target))) {
                op.kind  = BB_OP_MOV64_RR;
                op.u_dst = 0;
                op.u_src = 0;
                op.op_flags = 0;
                temp_ops[count++] = op;
                inst_count++;
                jmp_inline_budget--;
                cur_rip = jmp_target;
                continue;
            }
            op.kind  = BB_OP_JMP_LONG;
            op.imm32 = dec->inline_jcc_disp32;
            op.op_flags = BB_OP_FLAG_IS_BRANCH;
            terminate = true;
            ends_with_branch = 1;
            break;
        }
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
            if ((dec->handler == execute_nop || dec->handler == execute_endbr || dec->handler == execute_pause) &&
                dec->length > 0 && ((dec->flags & DECODED_FLAG_NO_FAULT) != 0 || dec->fast_handler != NULL)) {
                op.kind  = BB_OP_MOV64_RR;
                op.u_dst = 0;
                op.u_src = 0;
                op.op_flags = 0;
                break;
            }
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
        inst_count++;
        cur_rip += (uint64_t)op.length;
        if (terminate || op.length == 0) {
            break;
        }
    }

    if (count == 0) {
        return false;
    }

    // Macro-Op Fusion: fuse trailing adjacent CMP/TEST + JCC into a single
    // superinstruction (saves 1 dispatch & directly evaluates condition).
    if (!trace_mode && count >= 2u && temp_ops[count - 1u].kind == BB_OP_JCC_LONG) {
        BBMicroOp& prev = temp_ops[count - 2u];
        const BBMicroOp& jcc = temp_ops[count - 1u];
        if ((jcc.length == 2u || jcc.length == 6u) &&
            ((uint32_t)prev.rip_off + (uint32_t)prev.length == (uint32_t)jcc.rip_off) &&
            ((uint32_t)prev.length + (uint32_t)jcc.length <= 255u)) {
            uint8_t fused_kind = BB_OP_NONE;
            if (prev.kind == BB_OP_ALU64_RR && prev.u_op == DECODED_ALU_CMP)      fused_kind = BB_OP_CMP64_RR_JCC;
            else if (prev.kind == BB_OP_ALU64_RI && prev.u_op == DECODED_ALU_CMP) fused_kind = BB_OP_CMP64_RI_JCC;
            else if (prev.kind == BB_OP_ALU32_RR && prev.u_op == DECODED_ALU_CMP) fused_kind = BB_OP_CMP32_RR_JCC;
            else if (prev.kind == BB_OP_ALU32_RI && prev.u_op == DECODED_ALU_CMP) fused_kind = BB_OP_CMP32_RI_JCC;
            else if (prev.kind == BB_OP_TEST64_RR)                                fused_kind = BB_OP_TEST64_RR_JCC;
            else if (prev.kind == BB_OP_TEST32_RR)                                fused_kind = BB_OP_TEST32_RR_JCC;
            else if (prev.kind == BB_OP_DEC64_R)                                  fused_kind = BB_OP_DEC64_R_JCC;
            else if (prev.kind == BB_OP_DEC32_R)                                  fused_kind = BB_OP_DEC32_R_JCC;

            if (fused_kind != BB_OP_NONE) {
                prev.kind = fused_kind;
                prev.u_op = (uint8_t)((jcc.u_op & 0x0Fu) | (jcc.length << 4));
                prev.length = (uint8_t)(prev.length + jcc.length);
                prev.op_flags = BB_OP_FLAG_IS_BRANCH;
                prev.branch_rel32 = jcc.imm32;
                count--;
            }
        }
    }

    uint32_t op_offset = 0;
    BBMicroOp* const dst_ops = cpu_bb_arena_alloc(ctx->bb_cache, (uint8_t)(count + 1u), &op_offset);
    if (!dst_ops) {
        return false;
    }
    CPUEAXH_MEMCPY(dst_ops, temp_ops, sizeof(BBMicroOp) * count);
    CPUEAXH_MEMSET(&dst_ops[count], 0, sizeof(BBMicroOp));
    dst_ops[count].kind = BB_OP_END_BLOCK;

    bb->start_rip  = start_rip;
    bb->end_rip    = cur_rip;
    bb->phys_tag   = start_phys_tag;
    bb->version    = ver;
    bb->op_offset  = op_offset;
    bb->mode_bits  = (uint8_t)(mode.bits | (trace_mode ? 0x80u : 0u));
    bb->count      = count;
    bb->inst_count = inst_count;
    bb->all_known_not_escape = all_not_escape;
    bb->ends_with_branch = ends_with_branch;
    bb->has_next   = 0;
    bb->has_target = 0;

    if (!trace_mode) {
        cpu_bb_run_dfe(bb, dst_ops);
    }
    return true;
}

#if !defined(CPUEAXH_USE_MASM_BB_DISPATCH)
#if (defined(_MSC_VER) && defined(_M_X64)) || \
    ((defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__))
#define CPUEAXH_USE_MASM_BB_DISPATCH 1
#else
#define CPUEAXH_USE_MASM_BB_DISPATCH 0
#endif
#endif

#define BB_ASM_RET_OK         0
#define BB_ASM_RET_CHAIN_MISS 1
#define BB_ASM_RET_SLOWPATH   2
#define BB_ASM_RET_POST_CB    3

struct BBAsmExecFrame {
    uint64_t*         regs;          // +0
    uint64_t*         p_rip;         // +8
    uint64_t*         p_rflags;      // +16
    int32_t*          p_last_size;   // +24
    CpuFastTlbEntry*  fast_tlb_r;    // +32
    CpuFastTlbEntry*  fast_tlb_w;    // +40
    BasicBlock*       bb_slots;      // +48
    const BBMicroOp*  op_pool;       // +56
    BasicBlock*       cur_bb;        // +64
    uint64_t          budget;        // +72
    uint64_t          until_rip;     // +80
    const int32_t*    stop_req;      // +88
    const uint8_t*    pending_irq;   // +96
    uint32_t          need_not_esc;  // +104
    uint32_t          out_taken;     // +108
    uint64_t          executed_add;  // +112
    uint64_t          slow_addr;     // +120
    uint32_t          slow_kind;     // +128 (0 = non-TLB, 1 = read miss, 2 = write miss)
    uint32_t          resume_idx;    // +132 (starting op index when resuming mid-block)
    const BBMicroOp*  start_op;      // +136 (non-NULL to resume mid-block)
    uint32_t          bb_slot_mask;  // +144 (for in-ASM indirect branch chaining)
    uint32_t          _pad_mask;     // +148
};

static_assert(sizeof(BasicBlock) == 48, "BasicBlock must match SIZEOF_BB in bb_dispatch.asm");
static_assert(sizeof(CpuFastTlbEntry) == 16, "CpuFastTlbEntry must be 16 bytes");
static_assert(offsetof(BBAsmExecFrame, start_op) == 136, "BBAsmExecFrame layout mismatch with bb_dispatch.asm");
static_assert(offsetof(BBAsmExecFrame, bb_slot_mask) == 144, "BBAsmExecFrame bb_slot_mask offset mismatch");
static_assert(BB_OP_ADD64_RR_NF == 1 && BB_OP_ALU64_RR == 34 && BB_OP_MOV64_RR == 49 &&
              BB_OP_MOV64_LOAD == 63 && BB_OP_JCC_LONG == 79 && BB_OP_CMP64_RR_JCC == 85 &&
              BB_OP_DEC64_R_JCC == 91 && BB_OP_FALLBACK == 93 && BB_OP_END_BLOCK == 94 && BB_OP_KIND_COUNT == 95,
              "BBOpKind enum mismatch with bb_dispatch.asm");

#if CPUEAXH_USE_MASM_BB_DISPATCH
struct BBTraceExecFrame {
    uint64_t*         regs;          // +0
    uint64_t*         p_rip;         // +8
    uint64_t*         p_rflags;      // +16
    int32_t*          p_last_size;   // +24
    const BBMicroOp*  op_pool;       // +32
    BasicBlock*       cur_bb;        // +40
    uint64_t          budget;        // +48
    uint64_t          until_rip;     // +56
    const int32_t*    stop_req;      // +64
    const uint8_t*    pending_irq;   // +72
    uint64_t          executed_add;  // +80
    const uint32_t*   p_hook_ver;    // +88
    void*             engine;        // +96
    void*             code_pre_cb;   // +104
    void*             user_data;     // +112
    uint64_t          hook_begin;    // +120
    uint64_t          hook_end;      // +128
    BasicBlock*       bb_slots;      // +136
    uint32_t          init_hook_ver; // +144
    uint32_t          out_op_idx;    // +148
    uint32_t          bb_slot_mask;  // +152
    uint32_t          resume_idx;    // +156
    const BBMicroOp*  start_op;      // +160
};

static_assert(offsetof(BBTraceExecFrame, executed_add) == 80, "BBTraceExecFrame executed_add mismatch");
static_assert(offsetof(BBTraceExecFrame, p_hook_ver) == 88, "BBTraceExecFrame p_hook_ver mismatch");
static_assert(offsetof(BBTraceExecFrame, init_hook_ver) == 144, "BBTraceExecFrame init_hook_ver mismatch");
static_assert(offsetof(BBTraceExecFrame, start_op) == 160, "BBTraceExecFrame start_op mismatch");

extern "C" int cpueaxh_bb_exec_asm(BBAsmExecFrame* frame);
extern "C" int cpueaxh_trace_exec_asm(BBTraceExecFrame* frame);
#endif

static inline void cpu_fast_tlb_flush_all(CPU_CONTEXT* ctx) {
    for (size_t k = 0; k < CPU_FAST_TLB_SIZE; ++k) {
        ctx->fast_tlb_r[k].page_tag = 1ULL;
        ctx->fast_tlb_r[k].addend   = 0;
        ctx->fast_tlb_w[k].page_tag = 1ULL;
        ctx->fast_tlb_w[k].addend   = 0;
    }
}

static constexpr uint64_t CPU_FAST_TLB_GEN_DISABLED = ~0ULL;

static inline void cpu_fast_tlb_sync(CPU_CONTEXT* ctx) {
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;
    if ((ctx->active_hook_mask & CPU_MEM_CALLBACK_HOOKS_MASK) != 0) {
        if (ctx->fast_tlb_gen != CPU_FAST_TLB_GEN_DISABLED) {
            cpu_fast_tlb_flush_all(ctx);
            ctx->fast_tlb_gen = CPU_FAST_TLB_GEN_DISABLED;
        }
        return;
    }
    if (ctx->fast_tlb_gen != mem_mgr->tlb_generation || ctx->fast_tlb_cpl != ctx->cpl) {
        cpu_fast_tlb_flush_all(ctx);
        ctx->fast_tlb_gen = mem_mgr->tlb_generation;
        ctx->fast_tlb_cpl = ctx->cpl;
    }
}

static inline void cpu_fast_tlb_try_fill(CPU_CONTEXT* ctx, uint64_t addr, bool is_write) {
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;
    if (ctx->fast_tlb_gen == CPU_FAST_TLB_GEN_DISABLED ||
        (ctx->active_hook_mask & CPU_MEM_CALLBACK_HOOKS_MASK) != 0 ||
        mm_page_may_have_patch(mem_mgr, addr) ||
        (cpu_uses_canonical_addresses(ctx) && !cpu_is_canonical_address(addr))) {
        return;
    }
    const uint64_t page_base = addr & CPUEAXH_PAGE_MASK;
    const MM_PAGE_CACHE_ENTRY* const e = &mem_mgr->page_cache[mm_cache_slot(addr)];
    if (!e->valid || e->page_base != page_base || !e->host_page) {
        return;
    }
    if (ctx->cpl == 3u && (e->cpu_attrs & MM_CPU_ATTR_USER) == 0) {
        return;
    }
    const size_t idx = (size_t)((addr >> 12) & CPU_FAST_TLB_MASK);
    const uintptr_t addend = (uintptr_t)e->host_page - (uintptr_t)page_base;

    if ((e->perms & MM_PROT_READ) != 0) {
        ctx->fast_tlb_r[idx].page_tag = page_base;
        ctx->fast_tlb_r[idx].addend   = addend;
    }
    if (is_write && (e->perms & MM_PROT_WRITE) != 0) {
        // Never cache executed code pages in FastTLB_W so SMC writes always
        // bounce to slowpath and bump page_code_version immediately.
        const bool code_page = mm_is_page_executed(mem_mgr, e->phys_page_base) ||
            (!mem_mgr->paging_enabled && e->phys_page_base >= CPUEAXH_PAGE_SIZE &&
             mm_is_page_executed(mem_mgr, e->phys_page_base - CPUEAXH_PAGE_SIZE));
        if (!code_page) {
            ctx->fast_tlb_w[idx].page_tag = page_base;
            ctx->fast_tlb_w[idx].addend   = addend;
        }
    }
}

// High-throughput Basic Block execution loop with MASM64 direct-threaded
// dispatch (MSVC x64) or portable pure-C++ FastTLB+chained dispatcher (Linux/
// macOS/Win32/ARM64), 64-entry Addend FastTLB, CMP/TEST/DEC+JCC macro-op
// fusion, forward-JMP superblock chaining, and physical-tagged code cache.
int cpu_run_bb_loop(CPU_CONTEXT* ctx,
                           uint64_t until,
                           size_t max_count,
                           const int* stop_requested,
                           bool require_known_not_escape,
                           size_t* io_executed,
                           uint64_t deadline_us = 0)
{
#if !CPUEAXH_USE_MASM_BB_DISPATCH
    return cpu_run_fast_burst(ctx, until, max_count, stop_requested, require_known_not_escape, io_executed, deadline_us);
#else
    BasicBlockCache* const bb_cache = ctx->bb_cache;
    InstCache* const icache = ctx->inst_cache;
    if (!bb_cache || !bb_cache->slots || !bb_cache->op_pool || !icache || !icache->slots) {
        return cpu_run_fast_burst(ctx, until, max_count, stop_requested, require_known_not_escape, io_executed, deadline_us);
    }

    BasicBlock* const bb_slots = bb_cache->slots;
    const BBMicroOp* const bb_op_pool = bb_cache->op_pool;
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;

    size_t executed = *io_executed;
    size_t next_timeout_check = executed + 4096;
    BasicBlock* prev_bb = NULL;
    bool prev_taken = false;
    uint16_t hint_idx = 0;
    bool has_hint = false;
    uint64_t smc_phys_page = ~0ULL;
    uint64_t smc_last_ver = 0;
    uint32_t smc_streak = 0;

    const uint32_t outer_yield_mask = CPU_CODE_FETCH_HOOKS_MASK |
        (require_known_not_escape ? 0u : CPU_ACTIVE_ESCAPE_BIT);

    cpu_fast_tlb_sync(ctx);

    BBAsmExecFrame frame = {};
    frame.regs         = ctx->regs;
    frame.p_rip        = &ctx->rip;
    frame.p_rflags     = &ctx->rflags;
    frame.p_last_size  = &ctx->last_inst_size;
    frame.fast_tlb_r   = ctx->fast_tlb_r;
    frame.fast_tlb_w   = ctx->fast_tlb_w;
    frame.bb_slots     = bb_slots;
    frame.op_pool      = bb_op_pool;
    frame.until_rip    = until;
    frame.stop_req     = stop_requested;
    frame.pending_irq  = &ctx->pending_irq_valid;
    frame.need_not_esc = require_known_not_escape ? 1u : 0u;
    frame.bb_slot_mask = bb_cache->slot_mask;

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
        if (ctx->pending_irq_valid) {
            if (cpu_try_deliver_pending_irq(ctx)) {
                cpu_fast_tlb_sync(ctx);
                prev_bb = NULL;
                has_hint = false;
                continue;
            }
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
        }
        if ((ctx->active_hook_mask & outer_yield_mask) != 0) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (ctx->bb_cache != bb_cache || ctx->inst_cache != icache ||
            bb_cache->slots != bb_slots || bb_cache->op_pool != bb_op_pool ||
            !icache->slots) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }

        const bool check_canon = cpu_uses_canonical_addresses(ctx);
        uint64_t phys_tag = 0, ver = 0;
        const bool code_ok = cpu_resolve_exec_code_tag(mem_mgr, ctx->cpl, check_canon, rip, &phys_tag, &ver);
        const InstCacheModeKey mode = cpu_inst_cache_mode_key(ctx);

        BasicBlock* bb = NULL;
        uint32_t bb_idx = 0;
        if (code_ok && has_hint) {
            BasicBlock* const cand = &bb_slots[hint_idx];
            if (cand->start_rip == rip && cand->phys_tag == phys_tag && cand->version == ver &&
                cand->mode_bits == mode.bits && cand->count != 0) {
                bb = cand;
                bb_idx = hint_idx;
            }
        }
        if (!bb) {
            // Adaptive High-SMC bypass: if the current code page has mutated repeatedly,
            // skip BasicBlock compilation and run directly via single-step decode/exec.
            const uint64_t cur_phys_page = phys_tag & CPUEAXH_PAGE_MASK;
            if (code_ok) {
                if (cur_phys_page == smc_phys_page) {
                    if (ver != smc_last_ver) {
                        smc_last_ver = ver;
                        if (smc_streak < 16u) smc_streak++;
                    }
                }
                else {
                    smc_phys_page = cur_phys_page;
                    smc_last_ver = ver;
                    smc_streak = 0;
                }
            }

            bb_idx = cpu_bb_cache_index(bb_cache, rip);
            BasicBlock* const cand = &bb_slots[bb_idx];
            if (code_ok && smc_streak < 3u && cand->start_rip == rip && cand->phys_tag == phys_tag &&
                cand->version == ver && cand->mode_bits == mode.bits && cand->count != 0) {
                bb = cand;
            }
            else {
                if (!code_ok || smc_streak >= 3u || !cpu_bb_compile(ctx, cand, rip, mode, require_known_not_escape)) {
                    if (require_known_not_escape) {
                        *io_executed = executed;
                        return CPU_STEP_OK;
                    }
                    // Tight single-page SMC fast loop when the current page is mutating
                    // repeatedly: avoids redundant code-tag resolution, InstCache commit,
                    // and fetch mm_query on every instruction while preserving exact SMC!
                    if (code_ok && smc_streak >= 3u && !mem_mgr->paging_enabled &&
                        !mm_page_may_have_patch(mem_mgr, rip) &&
                        (ctx->active_hook_mask & CPU_MEM_CALLBACK_HOOKS_MASK) == 0) {
                        const uint64_t smc_vpage = rip & CPUEAXH_PAGE_MASK;
                        const MM_PAGE_CACHE_ENTRY* const pe = &mem_mgr->page_cache[mm_cache_slot(rip)];
                        if (pe->valid && pe->page_base == smc_vpage && pe->host_page &&
                            (pe->perms & MM_PROT_EXEC) != 0 &&
                            (ctx->cpl != 3u || (pe->cpu_attrs & MM_CPU_ATTR_USER) != 0)) {
                            const uint8_t* const page_host = pe->host_page;
                            const uint64_t init_tlb_gen = mem_mgr->tlb_generation;
                            const uint8_t init_cpl = ctx->cpl;
                            InstCacheEntry* const ic_slots = icache->slots;
                            const uint32_t ic_mask = icache->slot_mask;
                            mm_mark_page_executed(mem_mgr, smc_vpage);
                            prev_bb = NULL;
                            has_hint = false;
                            bool smc_need_fallback = false;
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
                                const uint64_t cur_rip = ctx->rip;
                                if (until != 0 && cur_rip == until) {
                                    *io_executed = executed;
                                    return CPU_STEP_OK;
                                }
                                if ((stop_requested && *stop_requested) ||
                                    ctx->pending_irq_valid ||
                                    (ctx->active_hook_mask & (outer_yield_mask | CPU_MEM_CALLBACK_HOOKS_MASK)) != 0 ||
                                    mem_mgr->tlb_generation != init_tlb_gen ||
                                    ctx->cpl != init_cpl ||
                                    (cur_rip & CPUEAXH_PAGE_MASK) != smc_vpage) {
                                    break;
                                }
                                const uint64_t page_off = cur_rip & (CPUEAXH_PAGE_SIZE - 1);
                                if (page_off > CPUEAXH_PAGE_SIZE - MAX_INST_FETCH) {
                                    smc_need_fallback = true;
                                    break; // let general path handle cross-page fetch
                                }
                                const InstCacheModeKey cur_mode = cpu_inst_cache_mode_key(ctx);
                                const uint64_t cur_ver = mm_get_page_code_version(mem_mgr, smc_vpage);
                                InstCacheEntry* const slot = &ic_slots[(cur_rip ^ (cur_rip >> 11) ^ (cur_rip >> 23)) & ic_mask];
                                bool slot_hit = (slot->tag == cur_rip && slot->phys_tag == cur_rip && slot->mode.bits == cur_mode.bits);
                                if (slot_hit && slot->version != cur_ver) {
                                    const uint64_t len = (uint64_t)slot->decoded.length;
                                    if (cur_ver != 0 &&
                                        slot->version + 1ULL == cur_ver &&
                                        cur_ver == mem_mgr->smc_last_new_ver &&
                                        len != 0 &&
                                        (((cur_rip ^ mem_mgr->smc_last_phys_start) & CPUEAXH_PAGE_MASK) == 0) &&
                                        (cur_rip + len <= mem_mgr->smc_last_phys_start || cur_rip >= mem_mgr->smc_last_phys_end)) {
                                        slot->version = cur_ver;
                                        mm_mark_page_executed(mem_mgr, cur_rip);
                                    }
                                    else {
                                        slot_hit = false;
                                    }
                                }
                                if (!slot_hit) {
                                    cpu_decode_instruction(ctx, page_host + page_off, MAX_INST_FETCH, &slot->decoded);
                                    if (slot->decoded.byte_count == 0) {
                                        slot->tag = ~0ULL;
                                        slot->version = 0;
                                        smc_need_fallback = true;
                                        break;
                                    }
                                    slot->tag      = cur_rip;
                                    slot->phys_tag = cur_rip;
                                    slot->version  = cur_ver;
                                    slot->mode     = cur_mode;
                                    slot->has_next = 0;
                                    slot->has_target = 0;
                                    mm_mark_page_executed(mem_mgr, cur_rip);
                                }
                                DecodedInst* const d = &slot->decoded;
                                if ((d->flags & (DECODED_FLAG_NO_FAULT | DECODED_FLAG_HALT | DECODED_FLAG_UD | DECODED_FLAG_BP)) == DECODED_FLAG_NO_FAULT &&
                                    d->inline_kind != DECODED_INLINE_NONE) {
                                    if (d->inline_kind == DECODED_INLINE_JCC_SHORT_LONGMODE) {
                                        cpu_executor_inline_jcc_short_longmode(ctx, d);
                                        if (!cpu_has_exception(ctx)) {
                                            executed++;
                                            continue;
                                        }
                                    }
                                    else if (cpu_executor_exec_inline_uop(ctx, d, cur_rip)) {
                                        if (!cpu_has_exception(ctx)) {
                                            executed++;
                                            continue;
                                        }
                                    }
                                }
                                int st = cpu_step_dispatch_decoded(ctx, d, cur_rip, true);
                                if ((st == CPU_STEP_EXCEPTION || st == CPU_STEP_UD) &&
                                    cpu_try_deliver_exception_via_idt(ctx)) {
                                    st = CPU_STEP_OK;
                                }
                                if (st == CPU_STEP_OK) {
                                    executed++;
                                    continue;
                                }
                                *io_executed = executed;
                                return st;
                            }
                            if (!smc_need_fallback) {
                                continue;
                            }
                        }
                    }
                    int st = cpu_step_with_prefetch(ctx, NULL, 0);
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

        if (prev_bb && prev_bb->count != 0 && prev_bb->version == mm_get_page_code_version(mem_mgr, prev_bb->phys_tag)) {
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

        const bool until_inside = (until != 0 && until > bb->start_rip && until < bb->end_rip);
        const bool count_short  = (max_count != 0 && (max_count - executed) < (size_t)bb->inst_count);
        if (until_inside || count_short) {
            int st = cpu_step_with_prefetch(ctx, NULL, 0);
            cpu_fast_tlb_sync(ctx);
            prev_bb = NULL;
            has_hint = false;
            if (st == CPU_STEP_OK) {
                executed++;
                continue;
            }
            *io_executed = executed;
            return st;
        }

        frame.cur_bb       = bb;
        frame.resume_idx   = 0;
        frame.start_op     = NULL;

        for (;;) {
            cpu_fast_tlb_sync(ctx);

            uint64_t budget = 4096ULL;
            if (max_count != 0) {
                const uint64_t rem = (uint64_t)(max_count - executed);
                if (rem < budget) {
                    budget = rem;
                }
            }

            frame.budget       = budget;
            frame.executed_add = 0;
            frame.out_taken    = 0;
            frame.slow_kind    = 0;

            const int asm_ret = cpueaxh_bb_exec_asm(&frame);
            executed += (size_t)frame.executed_add;

            if (asm_ret == BB_ASM_RET_CHAIN_MISS) {
                if (frame.out_taken < 2u) {
                    BasicBlock* const fin_bb = frame.cur_bb;
                    const bool taken = (frame.out_taken != 0);
                    has_hint = taken ? (fin_bb->has_target != 0) : (fin_bb->has_next != 0);
                    hint_idx = taken ? fin_bb->target_idx : fin_bb->next_idx;
                    prev_bb  = has_hint ? NULL : fin_bb;
                    prev_taken = taken;
                }
                else {
                    prev_bb = NULL;
                    has_hint = false;
                }
                break;
            }

            if (asm_ret == BB_ASM_RET_SLOWPATH) {
                BasicBlock* const slow_bb = frame.cur_bb;
                const uint32_t op_idx = frame.out_taken;
                const BBMicroOp& slow_op = bb_op_pool[slow_bb->op_offset + op_idx];
                const uint64_t op_rip = ctx->rip;
                const uint8_t pre_cpl = ctx->cpl;
                const uint64_t pre_smc_ver = mem_mgr->smc_last_new_ver;
                const uint64_t pre_code_ver = mem_mgr->code_version;
                const uint64_t pre_tlb_gen = mem_mgr->tlb_generation;

                int st;
                // Fused CMP/TEST/DEC+JCC ops overwrite `ic_slot_idx` via the union with
                // `branch_rel32`; never index `icache->slots` with a fused op!
                const bool is_fused = (slow_op.kind >= BB_OP_CMP64_RR_JCC && slow_op.kind <= BB_OP_DEC32_R_JCC);
                InstCacheEntry* const ic_entry = (!is_fused && icache->slots)
                    ? &icache->slots[slow_op.ic_slot_idx & icache->slot_mask]
                    : NULL;
                const uint64_t exp_phys = mem_mgr->paging_enabled
                    ? ((slow_bb->phys_tag & CPUEAXH_PAGE_MASK) | (op_rip & (CPUEAXH_PAGE_SIZE - 1)))
                    : op_rip;
                if (ic_entry && ic_entry->tag == op_rip && ic_entry->phys_tag == exp_phys &&
                    ic_entry->version == slow_bb->version && ic_entry->mode.bits == slow_bb->mode_bits) {
                    st = cpu_step_dispatch_decoded(ctx, &ic_entry->decoded, op_rip);
                    if ((st == CPU_STEP_EXCEPTION || st == CPU_STEP_UD) &&
                        cpu_try_deliver_exception_via_idt(ctx)) {
                        st = CPU_STEP_OK;
                    }
                }
                else {
                    st = cpu_step_with_prefetch(ctx, NULL, 0);
                }

                cpu_fast_tlb_sync(ctx);
                if (st != CPU_STEP_OK) {
                    *io_executed = executed;
                    return st;
                }
                executed++;
                if (ctx->bb_cache != bb_cache || ctx->inst_cache != icache ||
                    bb_cache->slots != bb_slots || bb_cache->op_pool != bb_op_pool ||
                    !icache->slots) {
                    *io_executed = executed;
                    return CPU_STEP_OK;
                }
                // Do not install a write page into fast_tlb_w if this write just
                // triggered SMC (mm_bump_page_code_version cleared exec_page_bloom).
                const bool smc_triggered = (mem_mgr->smc_last_new_ver != pre_smc_ver ||
                                            mem_mgr->code_version != pre_code_ver);
                if (frame.slow_kind != 0 && ctx->cpl == pre_cpl &&
                    !(frame.slow_kind == 2u && smc_triggered)) {
                    cpu_fast_tlb_try_fill(ctx, frame.slow_addr, frame.slow_kind == 2u);
                }

                // Resume directly inside `slow_bb` at `op_idx + 1` whenever the
                // slow-path instruction fell through cleanly without SMC/hooks/IRQ/TLB/mode change!
                const uint32_t next_op_idx = op_idx + 1u;
                const bool tlb_and_mode_ok = (mem_mgr->tlb_generation == pre_tlb_gen) &&
                                             (cpu_inst_cache_mode_key(ctx).bits == slow_bb->mode_bits);
                if (next_op_idx < slow_bb->count &&
                    !(slow_op.op_flags & BB_OP_FLAG_IS_BRANCH) &&
                    ctx->cpl == pre_cpl &&
                    tlb_and_mode_ok &&
                    ctx->rip == (op_rip + (uint64_t)slow_op.length) &&
                    !ctx->pending_irq_valid &&
                    !(stop_requested && *stop_requested) &&
                    (ctx->active_hook_mask & outer_yield_mask) == 0 &&
                    (max_count == 0 || (max_count - executed) >= (size_t)(slow_bb->inst_count - next_op_idx)) &&
                    mm_get_page_code_version(mem_mgr, slow_bb->phys_tag) == slow_bb->version) {
                    frame.cur_bb     = slow_bb;
                    frame.resume_idx = next_op_idx;
                    frame.start_op   = &bb_op_pool[slow_bb->op_offset + next_op_idx];
                    continue;
                }

                // If `slow_op` was the final non-branch op of `slow_bb`, preserve
                // `slow_bb`'s outgoing fallthrough chain!
                if (next_op_idx == slow_bb->count &&
                    !slow_bb->ends_with_branch &&
                    ctx->cpl == pre_cpl &&
                    tlb_and_mode_ok &&
                    ctx->rip == slow_bb->end_rip &&
                    mm_get_page_code_version(mem_mgr, slow_bb->phys_tag) == slow_bb->version) {
                    has_hint = slow_bb->has_next != 0;
                    hint_idx = slow_bb->next_idx;
                    prev_bb  = has_hint ? NULL : slow_bb;
                    prev_taken = false;
                    break;
                }

                prev_bb = NULL;
                has_hint = false;
                break;
            }

            // BB_ASM_RET_OK: budget exhausted, until/stop/IRQ pending, or indirect branch.
            prev_bb = NULL;
            has_hint = false;
            break;
        }
    }
#endif
}

// Dedicated ASM BasicBlock execution loop when a single CPUEAXH_HOOK_CODE_PRE
// hook is active (and no CODE_POST, MEM_FETCH, or escape hooks are active).
// Uses non-DFE / non-fused traced BasicBlocks (mode_bits | 0x80) and native
// LAHF+SETO hardware flags while invoking the user CODE_PRE callback directly
// on every instruction with zero overhead on the unhooked fast path.
int cpu_run_code_pre_bb_loop(CPU_CONTEXT* ctx,
                             void* engine,
                             void* code_pre_cb,
                             void* user_data,
                             uint64_t hook_begin,
                             uint64_t hook_end,
                             const uint32_t* p_hook_ver,
                             uint32_t init_hook_ver,
                             uint64_t until,
                             size_t max_count,
                             const int* stop_requested,
                             size_t* io_executed,
                             uint64_t deadline_us = 0)
{
#if !CPUEAXH_USE_MASM_BB_DISPATCH
    (void)ctx; (void)engine; (void)code_pre_cb; (void)user_data;
    (void)hook_begin; (void)hook_end; (void)p_hook_ver; (void)init_hook_ver;
    (void)until; (void)max_count; (void)stop_requested; (void)io_executed; (void)deadline_us;
    return CPU_STEP_OK;
#else
    BasicBlockCache* const bb_cache = ctx->bb_cache;
    InstCache* const icache = ctx->inst_cache;
    if (!bb_cache || !bb_cache->slots || !bb_cache->op_pool || !icache || !icache->slots || !code_pre_cb) {
        return CPU_STEP_OK;
    }

    BasicBlock* const bb_slots = bb_cache->slots;
    const BBMicroOp* const bb_op_pool = bb_cache->op_pool;
    MEMORY_MANAGER* const mem_mgr = ctx->mem_mgr;

    size_t executed = *io_executed;
    size_t next_timeout_check = executed + 4096;

    BBTraceExecFrame frame = {};
    frame.regs          = ctx->regs;
    frame.p_rip         = &ctx->rip;
    frame.p_rflags      = &ctx->rflags;
    frame.p_last_size   = &ctx->last_inst_size;
    frame.op_pool       = bb_op_pool;
    frame.until_rip     = until;
    frame.stop_req      = stop_requested;
    frame.pending_irq   = &ctx->pending_irq_valid;
    frame.p_hook_ver    = p_hook_ver;
    frame.engine        = engine;
    frame.code_pre_cb   = code_pre_cb;
    frame.user_data     = user_data;
    frame.hook_begin    = hook_begin;
    frame.hook_end      = hook_end;
    frame.bb_slots      = bb_slots;
    frame.init_hook_ver = init_hook_ver;
    frame.bb_slot_mask  = bb_cache->slot_mask;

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
        if (*p_hook_ver != init_hook_ver ||
            (ctx->active_hook_mask & ((1u << CPUEAXH_HOOK_MEM_FETCH_UNMAPPED) | (1u << CPUEAXH_HOOK_MEM_FETCH_PROT))) != 0 ||
            ctx->bb_cache != bb_cache || ctx->inst_cache != icache ||
            bb_cache->slots != bb_slots || bb_cache->op_pool != bb_op_pool ||
            !icache->slots) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        if (ctx->pending_irq_valid) {
            if (cpu_try_deliver_pending_irq(ctx)) {
                continue;
            }
            if (cpu_has_exception(ctx)) {
                *io_executed = executed;
                return CPU_STEP_EXCEPTION;
            }
        }

        const bool check_canon = cpu_uses_canonical_addresses(ctx);
        uint64_t phys_tag = 0, ver = 0;
        if (!cpu_resolve_exec_code_tag(mem_mgr, ctx->cpl, check_canon, rip, &phys_tag, &ver)) {
            *io_executed = executed;
            return CPU_STEP_OK;
        }
        const InstCacheModeKey mode = cpu_inst_cache_mode_key(ctx);
        const uint8_t trace_mode_bits = (uint8_t)(mode.bits | 0x80u);

        const uint32_t bb_idx = cpu_bb_cache_index(bb_cache, rip);
        BasicBlock* const cand = &bb_slots[bb_idx];
        if (!(cand->start_rip == rip && cand->phys_tag == phys_tag &&
              cand->version == ver && cand->mode_bits == trace_mode_bits && cand->count != 0)) {
            if (!cpu_bb_compile(ctx, cand, rip, mode, false, true)) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
            if (*p_hook_ver != init_hook_ver || (stop_requested && *stop_requested) ||
                ctx->bb_cache != bb_cache || bb_cache->slots != bb_slots || bb_cache->op_pool != bb_op_pool) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }
        }

        frame.cur_bb     = cand;
        frame.resume_idx = 0;
        frame.start_op   = NULL;

        for (;;) {
            uint64_t budget = 4096ULL;
            if (max_count != 0) {
                const uint64_t rem = (uint64_t)(max_count - executed);
                if (rem < budget) {
                    budget = rem;
                }
            }
            if (budget == 0) {
                *io_executed = executed;
                return CPU_STEP_OK;
            }

            frame.budget       = budget;
            frame.executed_add = 0;
            frame.out_op_idx   = 0;

            const int asm_ret = cpueaxh_trace_exec_asm(&frame);
            executed += (size_t)frame.executed_add;

            if (asm_ret == BB_ASM_RET_SLOWPATH) {
                // CODE_PRE already fired for op_idx and left RIP unchanged.
                BasicBlock* const slow_bb = frame.cur_bb;
                const uint32_t op_idx = frame.out_op_idx;
                const BBMicroOp& slow_op = bb_op_pool[slow_bb->op_offset + op_idx];
                const uint64_t op_rip = ctx->rip;
                const uint8_t pre_cpl = ctx->cpl;
                const uint64_t pre_tlb_gen = mem_mgr->tlb_generation;

                int st;
                InstCacheEntry* const ic_entry = &icache->slots[slow_op.ic_slot_idx];
                const uint64_t exp_phys = mem_mgr->paging_enabled
                    ? ((slow_bb->phys_tag & CPUEAXH_PAGE_MASK) | (op_rip & (CPUEAXH_PAGE_SIZE - 1)))
                    : op_rip;
                const uint8_t raw_mode_bits = (uint8_t)(slow_bb->mode_bits & 0x7Fu);
                if (ic_entry->tag == op_rip && ic_entry->phys_tag == exp_phys &&
                    ic_entry->version == slow_bb->version && ic_entry->mode.bits == raw_mode_bits) {
                    st = cpu_step_dispatch_decoded(ctx, &ic_entry->decoded, op_rip);
                    if ((st == CPU_STEP_EXCEPTION || st == CPU_STEP_UD) &&
                        cpu_try_deliver_exception_via_idt(ctx)) {
                        st = CPU_STEP_OK;
                    }
                }
                else {
                    st = cpu_step_with_prefetch(ctx, NULL, 0);
                }

                if (st != CPU_STEP_OK) {
                    *io_executed = executed;
                    return st;
                }
                executed++;
                if (ctx->bb_cache != bb_cache || ctx->inst_cache != icache ||
                    bb_cache->slots != bb_slots || bb_cache->op_pool != bb_op_pool ||
                    !icache->slots || *p_hook_ver != init_hook_ver) {
                    *io_executed = executed;
                    return CPU_STEP_OK;
                }

                const uint32_t next_op_idx = op_idx + 1u;
                if (next_op_idx < slow_bb->count &&
                    !(slow_op.op_flags & BB_OP_FLAG_IS_BRANCH) &&
                    ctx->cpl == pre_cpl &&
                    ctx->rip == (op_rip + (uint64_t)slow_op.length) &&
                    !ctx->pending_irq_valid &&
                    !(stop_requested && *stop_requested) &&
                    *p_hook_ver == init_hook_ver &&
                    mem_mgr->tlb_generation == pre_tlb_gen &&
                    (uint8_t)(cpu_inst_cache_mode_key(ctx).bits | 0x80u) == slow_bb->mode_bits &&
                    (max_count == 0 || executed < max_count) &&
                    mm_get_page_code_version(mem_mgr, slow_bb->phys_tag) == slow_bb->version) {
                    frame.cur_bb     = slow_bb;
                    frame.resume_idx = next_op_idx;
                    frame.start_op   = &bb_op_pool[slow_bb->op_offset + next_op_idx];
                    continue;
                }
                break;
            }

            if (asm_ret == BB_ASM_RET_POST_CB) {
                // CODE_PRE already fired for the current instruction, and either
                // hook_state_ver changed (e.g. mem_write / hook_add / escape_add /
                // cache_trim) or ctx->rip was redirected. Let cpueaxh_emu_start
                // finish this single post-CODE_PRE step without re-firing CODE_PRE!
                *io_executed = executed;
                return CPU_STEP_POST_CODE_PRE;
            }

            // BB_ASM_RET_OK: budget exhausted, until/stop/IRQ/cross-page.
            break;
        }
    }
#endif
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
