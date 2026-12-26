// instrusments/aesenc.hpp - AES round instruction implementation

static inline bool cpu_has_aes_feature() {
    int cpu_info[4] = {};
    cpu_query_cpuid(cpu_info, 1, 0);
    return (cpu_info[2] & (1 << 25)) != 0;
}

static int decode_aesenc_xmm_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

static int decode_aesenc_xmm_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

static void decode_modrm_aesenc(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset) {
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

static __m128i aesenc_xmm_to_m128i(XMMRegister value) {
    return _mm_set_epi64x((long long)value.high, (long long)value.low);
}

static XMMRegister aesenc_m128i_to_xmm(__m128i value) {
    XMMRegister result = {};
    alignas(16) uint64_t qwords[2] = {};
    _mm_storeu_si128((__m128i*)qwords, value);
    result.low = qwords[0];
    result.high = qwords[1];
    return result;
}

CPUEAXH_TARGET_ATTR("aes")
static XMMRegister apply_aes_round128(XMMRegister state, XMMRegister round_key, bool is_last_round) {
    __m128i state_value = aesenc_xmm_to_m128i(state);
    __m128i round_key_value = aesenc_xmm_to_m128i(round_key);
    return aesenc_m128i_to_xmm(is_last_round
        ? _mm_aesenclast_si128(state_value, round_key_value)
        : _mm_aesenc_si128(state_value, round_key_value));
}

CPUEAXH_TARGET_ATTR("aes")
static XMMRegister apply_aesdec_round128(XMMRegister state, XMMRegister round_key, bool is_last_round) {
    __m128i state_value = aesenc_xmm_to_m128i(state);
    __m128i round_key_value = aesenc_xmm_to_m128i(round_key);
    return aesenc_m128i_to_xmm(is_last_round
        ? _mm_aesdeclast_si128(state_value, round_key_value)
        : _mm_aesdec_si128(state_value, round_key_value));
}

static XMMRegister apply_aesenc128(XMMRegister state, XMMRegister round_key) {
    return apply_aes_round128(state, round_key, false);
}

static XMMRegister apply_aesenclast128(XMMRegister state, XMMRegister round_key) {
    return apply_aes_round128(state, round_key, true);
}

static XMMRegister apply_aesdec128(XMMRegister state, XMMRegister round_key) {
    return apply_aesdec_round128(state, round_key, false);
}

static XMMRegister apply_aesdeclast128(XMMRegister state, XMMRegister round_key) {
    return apply_aesdec_round128(state, round_key, true);
}

static XMMRegister read_aesenc_source_operand(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    if (((inst->modrm >> 6) & 0x03) == 0x03) {
        return get_xmm128(ctx, decode_aesenc_xmm_rm_index(ctx, inst->modrm));
    }
    if ((inst->mem_address & 0x0FULL) != 0ULL) {
        raise_gp_ctx(ctx, 0);
        return XMMRegister{};
    }
    return read_xmm_memory(ctx, inst->mem_address);
}

inline bool is_aesenc_instruction(const uint8_t* code, int len, int prefix_len) {
    if (!code || prefix_len + 3 >= len) {
        return false;
    }
    return code[prefix_len] == 0x0F && code[prefix_len + 1] == 0x38 && code[prefix_len + 2] == 0xDC;
}

inline bool is_aesenclast_instruction(const uint8_t* code, int len, int prefix_len) {
    if (!code || prefix_len + 3 >= len) {
        return false;
    }
    return code[prefix_len] == 0x0F && code[prefix_len + 1] == 0x38 && code[prefix_len + 2] == 0xDD;
}

inline bool is_aesdec_instruction(const uint8_t* code, int len, int prefix_len) {
    if (!code || prefix_len + 3 >= len) {
        return false;
    }
    return code[prefix_len] == 0x0F && code[prefix_len + 1] == 0x38 && code[prefix_len + 2] == 0xDE;
}

inline bool is_aesdeclast_instruction(const uint8_t* code, int len, int prefix_len) {
    if (!code || prefix_len + 3 >= len) {
        return false;
    }
    return code[prefix_len] == 0x0F && code[prefix_len + 1] == 0x38 && code[prefix_len + 2] == 0xDF;
}

inline DecodedInstruction decode_aes_round_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size, uint8_t expected_opcode) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;
    bool has_unsupported_simd_prefix = false;
    uint8_t mandatory_prefix = 0;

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
                has_unsupported_simd_prefix = true;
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

    if (has_lock_prefix || has_unsupported_simd_prefix || mandatory_prefix != 0x66 || !cpu_has_aes_feature()) {
        raise_ud_ctx(ctx);
        return inst;
    }

    if (offset + 4 > code_size) {
        raise_gp_ctx(ctx, 0);
        return inst;
    }

    if (code[offset++] != 0x0F || code[offset++] != 0x38) {
        raise_ud_ctx(ctx);
        return inst;
    }

    inst.opcode = code[offset++];
    inst.mandatory_prefix = mandatory_prefix;
    if (inst.opcode != expected_opcode) {
        raise_ud_ctx(ctx);
        return inst;
    }

    if (ctx->cs.descriptor.long_mode) {
        inst.address_size = ctx->address_size_override ? 32 : 64;
    }
    else {
        inst.address_size = ctx->address_size_override ? 16 : 32;
    }

    decode_modrm_aesenc(ctx, &inst, code, code_size, &offset);
    if (cpu_has_exception(ctx)) {
        return inst;
    }

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, inst.inst_size);
    ctx->last_inst_size = inst.inst_size;
    return inst;
}

inline DecodedInstruction decode_aesenc_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    return decode_aes_round_instruction(ctx, code, code_size, 0xDC);
}

inline void execute_aesenc(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_aesenc_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }

    int dest = decode_aesenc_xmm_reg_index(ctx, inst.modrm);
    XMMRegister state = get_xmm128(ctx, dest);
    XMMRegister round_key = read_aesenc_source_operand(ctx, &inst);
    set_xmm128(ctx, dest, apply_aesenc128(state, round_key));
}

inline DecodedInstruction decode_aesenclast_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    return decode_aes_round_instruction(ctx, code, code_size, 0xDD);
}

inline void execute_aesenclast(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_aesenclast_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }

    int dest = decode_aesenc_xmm_reg_index(ctx, inst.modrm);
    XMMRegister state = get_xmm128(ctx, dest);
    XMMRegister round_key = read_aesenc_source_operand(ctx, &inst);
    set_xmm128(ctx, dest, apply_aesenclast128(state, round_key));
}

inline DecodedInstruction decode_aesdec_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    return decode_aes_round_instruction(ctx, code, code_size, 0xDE);
}

inline void execute_aesdec(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_aesdec_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }

    int dest = decode_aesenc_xmm_reg_index(ctx, inst.modrm);
    XMMRegister state = get_xmm128(ctx, dest);
    XMMRegister round_key = read_aesenc_source_operand(ctx, &inst);
    set_xmm128(ctx, dest, apply_aesdec128(state, round_key));
}

inline DecodedInstruction decode_aesdeclast_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    return decode_aes_round_instruction(ctx, code, code_size, 0xDF);
}

inline void execute_aesdeclast(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_aesdeclast_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }

    int dest = decode_aesenc_xmm_reg_index(ctx, inst.modrm);
    XMMRegister state = get_xmm128(ctx, dest);
    XMMRegister round_key = read_aesenc_source_operand(ctx, &inst);
    set_xmm128(ctx, dest, apply_aesdeclast128(state, round_key));
}
