// instrusments/movsxd.hpp - MOVSXD instruction implementation

int decode_movsxd_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

int decode_movsxd_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

uint32_t read_movsxd_rm_operand(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr) {
    uint8_t mod = (modrm >> 6) & 0x03;
    int rm = decode_movsxd_rm_index(ctx, modrm);

    if (mod == 3) {
        return get_reg32(ctx, rm);
    }

    return read_memory_dword(ctx, mem_addr);
}

void write_movsxd_reg_operand(CPU_CONTEXT* ctx, uint8_t modrm, int64_t value) {
    int reg = decode_movsxd_reg_index(ctx, modrm);
    set_reg64(ctx, reg, (uint64_t)value);
}

void movsxd_r_rm(CPU_CONTEXT* ctx, uint8_t modrm, int operand_size, uint64_t mem_addr) {
    uint8_t mod = (modrm >> 6) & 0x03;
    int reg = decode_movsxd_reg_index(ctx, modrm);
    int rm = decode_movsxd_rm_index(ctx, modrm);
    if (operand_size == 64) {
        int32_t value = (int32_t)read_movsxd_rm_operand(ctx, modrm, mem_addr);
        if (cpu_has_exception(ctx)) return;
        set_reg64(ctx, reg, (uint64_t)(int64_t)value);
    }
    else if (operand_size == 32) {
        uint32_t value = (mod == 3) ? get_reg32(ctx, rm) : read_memory_dword(ctx, mem_addr);
        if (cpu_has_exception(ctx)) return;
        set_reg32(ctx, reg, value);
    }
    else {
        uint16_t value = (mod == 3) ? get_reg16(ctx, rm) : read_memory_word(ctx, mem_addr);
        if (cpu_has_exception(ctx)) return;
        set_reg16(ctx, reg, value);
    }
}

void decode_modrm_movsxd(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset, bool has_lock_prefix) {
    if (*offset >= code_size) {
        raise_gp_ctx(ctx, 0);
return;
    }

    inst->has_modrm = true;
    inst->modrm = code[(*offset)++];

    uint8_t mod = (inst->modrm >> 6) & 0x03;
    uint8_t rm = inst->modrm & 0x07;

    if (mod != 3 && rm == 4 && inst->address_size != 16) {
        if (*offset >= code_size) {
            raise_gp_ctx(ctx, 0);
return;
        }
        inst->has_sib = true;
        inst->sib = code[(*offset)++];
    }

    if (mod == 0 && ((inst->address_size == 16 && rm == 6) || (inst->address_size != 16 && rm == 5))) {
        inst->disp_size = (inst->address_size == 16) ? 2 : 4;
    }
    else if (mod == 0 && inst->has_sib && (inst->sib & 0x07) == 5) {
        inst->disp_size = 4;
    }
    else if (mod == 1) {
        inst->disp_size = 1;
    }
    else if (mod == 2) {
        inst->disp_size = (inst->address_size == 16) ? 2 : 4;
    }

    if (inst->disp_size > 0) {
        if (*offset + inst->disp_size > code_size) {
            raise_gp_ctx(ctx, 0);
return;
        }

        inst->displacement = 0;
        for (int i = 0; i < inst->disp_size; i++) {
            inst->displacement |= ((int32_t)code[(*offset)++]) << (i * 8);
        }

        if (inst->disp_size == 1) {
            inst->displacement = (int8_t)inst->displacement;
        }
        else if (inst->disp_size == 2) {
            inst->displacement = (int16_t)inst->displacement;
        }
    }

    if (mod != 3) {
        inst->mem_address = get_effective_address(ctx, inst->modrm, &inst->sib, &inst->displacement, inst->address_size);
    }

    if (has_lock_prefix) {
        raise_ud_ctx(ctx);
    }
}

DecodedInstruction decode_movsxd_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;

    bool has_lock_prefix = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock_prefix);

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    inst.opcode = code[offset++];
    if (inst.opcode != 0x63) {
        raise_ud_ctx(ctx);
    }

    if (!ctx->cs.descriptor.long_mode) {
        raise_ud_ctx(ctx);
    }

    inst.operand_size = ctx->rex_w ? 64 : (ctx->operand_size_override ? 16 : 32);
    inst.address_size = ctx->address_size_override ? 32 : 64;

    decode_modrm_movsxd(ctx, &inst, code, code_size, &offset, has_lock_prefix);

    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

inline void execute_movsxd_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    const DecodedInstruction& inst = *inst_ptr;
    movsxd_r_rm(ctx, inst.modrm, inst.operand_size, inst.mem_address);
}

void execute_movsxd(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_movsxd_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    execute_movsxd_with_decoded(ctx, &inst);
}

inline void execute_movsxd_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    if (!decoded_inst_needs_mem_recompute(&dec->cached)) {
        execute_movsxd_with_decoded(ctx, &dec->cached);
        return;
    }
    DecodedInstruction live = dec->cached;
    live.mem_address = get_effective_address(ctx, live.modrm, &live.sib, &live.displacement,
                                             live.address_size, dec->length);
    execute_movsxd_with_decoded(ctx, &live);
}
