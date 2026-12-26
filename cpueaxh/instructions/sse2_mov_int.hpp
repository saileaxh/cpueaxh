// instrusments/sse2_mov_int.hpp - MOVDQA/MOVDQU/PMOVMSKB implementation

int decode_sse2_mov_int_xmm_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

int decode_sse2_mov_int_xmm_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

int decode_sse2_mov_int_gpr_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

void decode_modrm_sse2_mov_int(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset, bool has_lock_prefix) {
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

    if (has_lock_prefix) {
        raise_ud_ctx(ctx);
    }

    if (mod != 3) {
        inst->mem_address = get_effective_address(ctx, inst->modrm, &inst->sib, &inst->displacement, inst->address_size);
    }
}

DecodedInstruction decode_sse2_mov_int_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size, uint8_t* mandatory_prefix) {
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
    bool has_unsupported_prefix = false;
    *mandatory_prefix = 0;

    while (offset < code_size) {
        uint8_t prefix = code[offset];
        if (prefix == 0x66 || prefix == 0xF2 || prefix == 0xF3) {
            if (prefix == 0xF2 || prefix == 0xF3) {
                if (*mandatory_prefix == 0 || *mandatory_prefix == 0x66 || *mandatory_prefix == prefix) {
                    *mandatory_prefix = prefix;
                }
                else {
                    has_unsupported_prefix = true;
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
    if (inst.opcode != 0x6F && inst.opcode != 0x7F && inst.opcode != 0xD7) {
        raise_ud_ctx(ctx);
    }

    if (has_unsupported_prefix) {
        raise_ud_ctx(ctx);
    }

    if ((inst.opcode == 0x6F || inst.opcode == 0x7F) && *mandatory_prefix != 0x66 && *mandatory_prefix != 0xF3) {
        raise_ud_ctx(ctx);
    }

    if (inst.opcode == 0xD7 && *mandatory_prefix != 0x66) {
        raise_ud_ctx(ctx);
    }

    if (ctx->cs.descriptor.long_mode) {
        inst.address_size = ctx->address_size_override ? 32 : 64;
    }
    else {
        inst.address_size = ctx->address_size_override ? 16 : 32;
    }

    decode_modrm_sse2_mov_int(ctx, &inst, code, code_size, &offset, has_lock_prefix);

    if (inst.opcode == 0xD7 && ((inst.modrm >> 6) & 0x03) != 0x03) {
        raise_ud_ctx(ctx);
    }

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

void validate_sse2_movdqa_alignment(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    if (((inst->modrm >> 6) & 0x03) != 3 && (inst->mem_address & 0x0F) != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }
}

XMMRegister read_sse2_mov_int_rm128(CPU_CONTEXT* ctx, const DecodedInstruction* inst, bool aligned) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (mod == 3) {
        return get_xmm128(ctx, decode_sse2_mov_int_xmm_rm_index(ctx, inst->modrm));
    }

    if (aligned) {
        validate_sse2_movdqa_alignment(ctx, inst);
        if (cpu_has_exception(ctx)) {
            return {};
        }
    }
    return read_xmm_memory(ctx, inst->mem_address);
}

void write_sse2_mov_int_rm128(CPU_CONTEXT* ctx, const DecodedInstruction* inst, XMMRegister value, bool aligned) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (mod == 3) {
        set_xmm128(ctx, decode_sse2_mov_int_xmm_rm_index(ctx, inst->modrm), value);
        return;
    }

    if (aligned) {
        validate_sse2_movdqa_alignment(ctx, inst);
        if (cpu_has_exception(ctx)) {
            return;
        }
    }
    write_xmm_memory(ctx, inst->mem_address, value);
}

uint32_t compute_sse2_pmovmskb_mask(XMMRegister value) {
    uint8_t bytes[16] = {};
    uint32_t mask = 0;
    for (int i = 0; i < 8; i++) {
        bytes[i] = (uint8_t)((value.low >> (i * 8)) & 0xFFU);
        bytes[8 + i] = (uint8_t)((value.high >> (i * 8)) & 0xFFU);
    }
    for (int i = 0; i < 16; i++) {
        mask |= (uint32_t)((bytes[i] >> 7) & 0x1U) << i;
    }
    return mask;
}

inline void execute_sse2_mov_int_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    const DecodedInstruction& inst = *inst_ptr;
    uint8_t mandatory_prefix = inst.mandatory_prefix;

    if (inst.opcode == 0x6F) {
        bool aligned = mandatory_prefix == 0x66;
        int dest = decode_sse2_mov_int_xmm_reg_index(ctx, inst.modrm);
        set_xmm128(ctx, dest, read_sse2_mov_int_rm128(ctx, &inst, aligned));
        return;
    }

    if (inst.opcode == 0x7F) {
        bool aligned = mandatory_prefix == 0x66;
        int src = decode_sse2_mov_int_xmm_reg_index(ctx, inst.modrm);
        write_sse2_mov_int_rm128(ctx, &inst, get_xmm128(ctx, src), aligned);
        return;
    }

    if (inst.opcode == 0xD7) {
        int dest = decode_sse2_mov_int_gpr_reg_index(ctx, inst.modrm);
        int src = decode_sse2_mov_int_xmm_rm_index(ctx, inst.modrm);
        set_reg32(ctx, dest, compute_sse2_pmovmskb_mask(get_xmm128(ctx, src)));
        return;
    }

    raise_ud_ctx(ctx);
}

inline DecodedInstruction decode_sse2_mov_int_instruction_no_aux(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    uint8_t mandatory_prefix = 0;
    DecodedInstruction inst = decode_sse2_mov_int_instruction(ctx, code, code_size, &mandatory_prefix);
    inst.mandatory_prefix = mandatory_prefix;
    return inst;
}

void execute_sse2_mov_int(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    uint8_t mandatory_prefix = 0;
    DecodedInstruction inst = decode_sse2_mov_int_instruction(ctx, code, code_size, &mandatory_prefix);
    if (cpu_has_exception(ctx)) {
        return;
    }
    inst.mandatory_prefix = mandatory_prefix;
    execute_sse2_mov_int_with_decoded(ctx, &inst);
}

inline void execute_sse2_mov_int_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_sse2_mov_int_with_decoded(ctx, &dec->cached);
}
