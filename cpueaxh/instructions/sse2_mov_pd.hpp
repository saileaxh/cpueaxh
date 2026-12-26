// instrusments/sse2_mov_pd.hpp - MOVAPD/MOVUPD/MOVSD/MOVLPD/MOVHPD/MOVMSKPD implementation

int decode_sse2_mov_pd_xmm_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

int decode_sse2_mov_pd_xmm_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

int decode_sse2_mov_pd_gpr_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

void decode_modrm_sse2_mov_pd(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset, bool has_lock_prefix) {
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

DecodedInstruction decode_sse2_mov_pd_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size, uint8_t* mandatory_prefix) {
    DecodedInstruction inst = {};
    size_t offset = 0;

    ctx->rex_present = false;
    ctx->rex_w = false;
    ctx->rex_r = false;
    ctx->rex_x = false;
    ctx->rex_b = false;
    ctx->operand_size_override = false;
    ctx->address_size_override = false;

    bool has_lock_prefix = false;
    bool has_unsupported_simd_prefix = false;
    *mandatory_prefix = 0;

    while (offset < code_size) {
        uint8_t prefix = code[offset];
        if (prefix == 0x66 || prefix == 0xF2 || prefix == 0xF3) {
            if (prefix == 0xF2 || prefix == 0xF3) {
                if (*mandatory_prefix == 0 || *mandatory_prefix == 0x66 || *mandatory_prefix == prefix) {
                    *mandatory_prefix = prefix;
                }
                else {
                    has_unsupported_simd_prefix = true;
                }
            }
            else if (*mandatory_prefix == 0) {
                *mandatory_prefix = 0x66;
            }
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
                 prefix == 0x64 || prefix == 0x65) {
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else {
            break;
        }
    }

    if (offset + 2 > code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    if (code[offset++] != 0x0F) {
        raise_ud_ctx(ctx);
    }

    inst.opcode = code[offset++];
    if (inst.opcode != 0x10 && inst.opcode != 0x11 && inst.opcode != 0x12 && inst.opcode != 0x13 &&
        inst.opcode != 0x16 && inst.opcode != 0x17 && inst.opcode != 0x28 && inst.opcode != 0x29 && inst.opcode != 0x50) {
        raise_ud_ctx(ctx);
    }

    if (has_unsupported_simd_prefix || *mandatory_prefix == 0) {
        raise_ud_ctx(ctx);
    }

    if (inst.opcode == 0x10 || inst.opcode == 0x11) {
        if (*mandatory_prefix != 0x66 && *mandatory_prefix != 0xF2) {
            raise_ud_ctx(ctx);
        }
    }
    else if (*mandatory_prefix != 0x66) {
        raise_ud_ctx(ctx);
    }

    if (ctx->cs.descriptor.long_mode) {
        inst.address_size = ctx->address_size_override ? 32 : 64;
    }
    else {
        inst.address_size = ctx->address_size_override ? 16 : 32;
    }

    decode_modrm_sse2_mov_pd(ctx, &inst, code, code_size, &offset, has_lock_prefix);

    uint8_t mod = (inst.modrm >> 6) & 0x03;
    if ((inst.opcode == 0x12 || inst.opcode == 0x13 || inst.opcode == 0x16 || inst.opcode == 0x17) && mod == 3) {
        raise_ud_ctx(ctx);
    }
    if (inst.opcode == 0x50 && mod != 3) {
        raise_ud_ctx(ctx);
    }

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

void validate_movapd_memory_alignment(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    if ((inst->mem_address & 0x0FULL) != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }
}

XMMRegister read_sse2_mov_pd_rm128(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (mod == 3) {
        return get_xmm128(ctx, decode_sse2_mov_pd_xmm_rm_index(ctx, inst->modrm));
    }

    return read_xmm_memory(ctx, inst->mem_address);
}

void write_sse2_mov_pd_rm128(CPU_CONTEXT* ctx, const DecodedInstruction* inst, XMMRegister value) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (mod == 3) {
        set_xmm128(ctx, decode_sse2_mov_pd_xmm_rm_index(ctx, inst->modrm), value);
        return;
    }

    write_xmm_memory(ctx, inst->mem_address, value);
}

void execute_movupd_pd(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    if (inst->opcode == 0x10) {
        int dest = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
        set_xmm128(ctx, dest, read_sse2_mov_pd_rm128(ctx, inst));
        return;
    }

    XMMRegister src = get_xmm128(ctx, decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm));
    write_sse2_mov_pd_rm128(ctx, inst, src);
}

void execute_movapd_pd(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (mod != 3) {
        validate_movapd_memory_alignment(ctx, inst);
        if (cpu_has_exception(ctx)) {
            return;
        }
    }

    if (inst->opcode == 0x28) {
        int dest = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
        set_xmm128(ctx, dest, read_sse2_mov_pd_rm128(ctx, inst));
        return;
    }

    XMMRegister src = get_xmm128(ctx, decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm));
    write_sse2_mov_pd_rm128(ctx, inst, src);
}

void execute_movsd_pd(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (inst->opcode == 0x10) {
        int dest = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
        XMMRegister result = get_xmm128(ctx, dest);
        if (mod == 3) {
            result.low = get_xmm128(ctx, decode_sse2_mov_pd_xmm_rm_index(ctx, inst->modrm)).low;
        }
        else {
            result.low = read_memory_qword(ctx, inst->mem_address);
            result.high = 0;
        }
        set_xmm128(ctx, dest, result);
        return;
    }

    XMMRegister src = get_xmm128(ctx, decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm));
    if (mod == 3) {
        int dest = decode_sse2_mov_pd_xmm_rm_index(ctx, inst->modrm);
        XMMRegister result = get_xmm128(ctx, dest);
        result.low = src.low;
        set_xmm128(ctx, dest, result);
        return;
    }

    write_memory_qword(ctx, inst->mem_address, src.low);
}

void execute_movlpd_load(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    int dest = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
    XMMRegister value = get_xmm128(ctx, dest);
    value.low = read_memory_qword(ctx, inst->mem_address);
    set_xmm128(ctx, dest, value);
}

void execute_movhpd_load(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    int dest = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
    XMMRegister value = get_xmm128(ctx, dest);
    value.high = read_memory_qword(ctx, inst->mem_address);
    set_xmm128(ctx, dest, value);
}

void execute_movlpd_store(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    int src = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
    write_memory_qword(ctx, inst->mem_address, get_xmm128(ctx, src).low);
}

void execute_movhpd_store(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    int src = decode_sse2_mov_pd_xmm_reg_index(ctx, inst->modrm);
    write_memory_qword(ctx, inst->mem_address, get_xmm128(ctx, src).high);
}

void execute_movmskpd_pd(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    int dest = decode_sse2_mov_pd_gpr_reg_index(ctx, inst->modrm);
    XMMRegister src = get_xmm128(ctx, decode_sse2_mov_pd_xmm_rm_index(ctx, inst->modrm));
    uint32_t mask = (uint32_t)((src.low >> 63) & 0x1ULL) | (uint32_t)(((src.high >> 63) & 0x1ULL) << 1);
    set_reg32(ctx, dest, mask);
}

inline void execute_sse2_mov_pd_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    const DecodedInstruction& inst = *inst_ptr;
    uint8_t mandatory_prefix = inst.mandatory_prefix;

    if (mandatory_prefix == 0xF2) {
        execute_movsd_pd(ctx, &inst);
        return;
    }

    switch (inst.opcode) {
    case 0x10:
    case 0x11:
        execute_movupd_pd(ctx, &inst);
        return;
    case 0x28:
    case 0x29:
        execute_movapd_pd(ctx, &inst);
        return;
    case 0x12:
        execute_movlpd_load(ctx, &inst);
        return;
    case 0x13:
        execute_movlpd_store(ctx, &inst);
        return;
    case 0x16:
        execute_movhpd_load(ctx, &inst);
        return;
    case 0x17:
        execute_movhpd_store(ctx, &inst);
        return;
    case 0x50:
        execute_movmskpd_pd(ctx, &inst);
        return;
    default:
        raise_ud_ctx(ctx);
    }
}

inline DecodedInstruction decode_sse2_mov_pd_instruction_no_aux(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    uint8_t mandatory_prefix = 0;
    DecodedInstruction inst = decode_sse2_mov_pd_instruction(ctx, code, code_size, &mandatory_prefix);
    inst.mandatory_prefix = mandatory_prefix;
    return inst;
}

void execute_sse2_mov_pd(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    uint8_t mandatory_prefix = 0;
    DecodedInstruction inst = decode_sse2_mov_pd_instruction(ctx, code, code_size, &mandatory_prefix);
    inst.mandatory_prefix = mandatory_prefix;
    execute_sse2_mov_pd_with_decoded(ctx, &inst);
}

inline void execute_sse2_mov_pd_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_sse2_mov_pd_with_decoded(ctx, &dec->cached);
}
