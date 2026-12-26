// instrusments/pcmpestri.hpp - PCMPESTRI instruction implementation

static int decode_pcmpestri_segment_override(uint8_t prefix) {
    switch (prefix) {
    case 0x26: return SEG_ES;
    case 0x2E: return SEG_CS;
    case 0x36: return SEG_SS;
    case 0x3E: return SEG_DS;
    case 0x64: return SEG_FS;
    case 0x65: return SEG_GS;
    default:   return -1;
    }
}

static uint64_t pcmpestri_segment_base(CPU_CONTEXT* ctx, int segment_index) {
    return cpu_segment_base_for_addressing(ctx, segment_index);
}

static int decode_pcmpestri_xmm_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

static int decode_pcmpestri_xmm_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

static void decode_modrm_pcmpestri(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset) {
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
}

static XMMRegister read_pcmpestri_source(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    if (((inst->modrm >> 6) & 0x03) == 3) {
        return get_xmm128(ctx, decode_pcmpestri_xmm_rm_index(ctx, inst->modrm));
    }
    if ((inst->mem_address & 0x0FULL) != 0ULL) {
        raise_gp_ctx(ctx, 0);
        return XMMRegister{};
    }
    return read_xmm_memory(ctx, inst->mem_address);
}

bool is_pcmpestri_instruction(const uint8_t* code, int len, int prefix_len) {
    if (prefix_len + 3 >= len) {
        return false;
    }
    return code[prefix_len] == 0x0F && code[prefix_len + 1] == 0x3A && code[prefix_len + 2] == 0x61;
}

DecodedInstruction decode_pcmpestri_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;
    uint8_t mandatory_prefix = 0;
    bool has_unsupported_prefix = false;

    ctx->rex_present = false;
    ctx->rex_w = false;
    ctx->rex_r = false;
    ctx->rex_x = false;
    ctx->rex_b = false;
    ctx->operand_size_override = false;
    ctx->address_size_override = false;

    while (offset < code_size) {
        uint8_t prefix = code[offset];
        if (prefix == 0x66 || prefix == 0xF2 || prefix == 0xF3) {
            if (mandatory_prefix == 0 || mandatory_prefix == prefix) {
                mandatory_prefix = prefix;
            }
            else {
                has_unsupported_prefix = true;
            }
            if (prefix == 0x66) {
                ctx->operand_size_override = true;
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
        else if (prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E || prefix == 0x64 || prefix == 0x65) {
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else {
            break;
        }
    }

    if (has_lock_prefix || has_unsupported_prefix || mandatory_prefix != 0x66) {
        raise_ud_ctx(ctx);
    }

    if (offset + 4 > code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    if (code[offset++] != 0x0F || code[offset++] != 0x3A) {
        raise_ud_ctx(ctx);
    }

    inst.opcode = code[offset++];
    if (inst.opcode != 0x61) {
        raise_ud_ctx(ctx);
    }

    if (ctx->cs.descriptor.long_mode) {
        inst.address_size = ctx->address_size_override ? 32 : 64;
    }
    else {
        inst.address_size = ctx->address_size_override ? 16 : 32;
    }

    decode_modrm_pcmpestri(ctx, &inst, code, code_size, &offset);

    inst.imm_size = 1;
    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }
    inst.immediate = code[offset++];

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);

    ctx->last_inst_size = (int)offset;
    return inst;
}

void execute_pcmpestri(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_pcmpestri_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    int lhs_index = decode_pcmpestri_xmm_reg_index(ctx, inst.modrm);
    __m128i lhs = avx_xmm_to_m128i(get_xmm128(ctx, lhs_index));
    XMMRegister rhs_xmm = read_pcmpestri_source(ctx, &inst);
    if (cpu_has_exception(ctx)) {
        return;
    }
    __m128i rhs = avx_xmm_to_m128i(rhs_xmm);
    int length_a = avx_pcmpestr_length(ctx, REG_RAX, ctx->rex_w, (uint8_t)inst.immediate);
    int length_b = avx_pcmpestr_length(ctx, REG_RDX, ctx->rex_w, (uint8_t)inst.immediate);
    AVXPcmpstrResult result = avx_execute_pcmpestr(lhs, length_a, rhs, length_b, (uint8_t)inst.immediate);
    update_avx_pcmpstr_flags(ctx, result.cf, result.zf, result.sf, result.of);
    set_reg32(ctx, REG_RCX, result.index);
}
