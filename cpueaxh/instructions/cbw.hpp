// instrusments/cbw.hpp - CBW/CWDE/CDQE instruction implementation

int decode_cbw_operand_size(CPU_CONTEXT* ctx) {
    if (ctx->cs.descriptor.long_mode) {
        if (ctx->rex_w) {
            return 64;
        }
        return ctx->operand_size_override ? 16 : 32;
    }
    return ctx->operand_size_override ? 16 : 32;
}

DecodedInstruction decode_cbw_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;

    bool has_lock_prefix = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock_prefix);

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    inst.opcode = code[offset++];
    if (inst.opcode != 0x98) {
        raise_ud_ctx(ctx);
    }

    if (has_lock_prefix) {
        raise_ud_ctx(ctx);
    }

    inst.operand_size = decode_cbw_operand_size(ctx);
    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

inline void execute_cbw_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    const DecodedInstruction& inst = *inst_ptr;

    if (inst.operand_size == 16) {
        int16_t value = (int8_t)get_reg8(ctx, REG_RAX);
        set_reg16(ctx, REG_RAX, (uint16_t)value);
    }
    else if (inst.operand_size == 32) {
        int32_t value = (int16_t)get_reg16(ctx, REG_RAX);
        set_reg32(ctx, REG_RAX, (uint32_t)value);
    }
    else {
        int64_t value = (int32_t)get_reg32(ctx, REG_RAX);
        set_reg64(ctx, REG_RAX, (uint64_t)value);
    }
}

void execute_cbw(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_cbw_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    execute_cbw_with_decoded(ctx, &inst);
}

inline void execute_cbw_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_cbw_with_decoded(ctx, &dec->cached);
}
