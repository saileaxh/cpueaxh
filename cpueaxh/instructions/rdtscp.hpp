// instrusments/rdtscp.hpp - RDTSCP instruction implementation

static inline bool cpu_has_rdtscp_feature() {
    int cpu_info[4] = {};
    cpu_query_cpuid(cpu_info, 0x80000000u, 0);
    if (static_cast<uint32_t>(cpu_info[0]) < 0x80000001u) {
        return false;
    }
    cpu_query_cpuid(cpu_info, 0x80000001u, 0);
    return (cpu_info[3] & (1 << 27)) != 0;
}

static inline bool rdtscp_tsd_forbidden(CPU_CONTEXT* ctx) {
    if (!ctx) {
        return false;
    }
    const bool protected_mode = (ctx->control_regs[0] & 0x1ULL) != 0;
    const bool tsd = (ctx->control_regs[4] & (1ULL << 2)) != 0;
    return protected_mode && tsd && ctx->cpl > 0;
}

DecodedInstruction decode_rdtscp_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;

    ctx->rex_present = false;
    ctx->rex_w = false;
    ctx->rex_r = false;
    ctx->rex_x = false;
    ctx->rex_b = false;
    ctx->operand_size_override = false;
    ctx->address_size_override = false;

    while (offset < code_size) {
        uint8_t prefix = code[offset];
        if (prefix == 0x66) {
            ctx->operand_size_override = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (prefix == 0x67) {
            ctx->address_size_override = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (cpu_try_apply_rex_prefix(ctx, prefix)) {
            offset++;
        }
        else if (prefix == 0xF0) {
            has_lock_prefix = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E ||
                 prefix == 0x64 || prefix == 0x65 || prefix == 0xF2 || prefix == 0xF3) {
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else {
            break;
        }
    }

    if (offset + 3 > code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    if (code[offset++] != 0x0F) {
        raise_ud_ctx(ctx);
    }

    if (code[offset++] != 0x01 || code[offset++] != 0xF9) {
        raise_ud_ctx(ctx);
    }

    if (has_lock_prefix || !cpu_has_rdtscp_feature()) {
        raise_ud_ctx(ctx);
    }

    inst.opcode = 0xF9;
    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

inline void execute_rdtscp_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* /*inst_ptr*/) {
    if (rdtscp_tsd_forbidden(ctx)) {
        raise_gp_ctx(ctx, 0);
        return;
    }

    uint32_t tsc_aux = 0;
    uint64_t tsc = cpueaxh_host_rdtscp(&tsc_aux);
    set_reg32(ctx, REG_RAX, (uint32_t)(tsc & 0xFFFFFFFFULL));
    set_reg32(ctx, REG_RDX, (uint32_t)(tsc >> 32));
    set_reg32(ctx, REG_RCX, ctx->processor_id);
}

void execute_rdtscp(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_rdtscp_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    execute_rdtscp_with_decoded(ctx, &inst);
}

inline void execute_rdtscp_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_rdtscp_with_decoded(ctx, &dec->cached);
}
