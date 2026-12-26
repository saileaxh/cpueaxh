// instrusments/evex.hpp - Shared EVEX prefix/decode helpers

#define CPUEAXH_EVEX_VL_128 0x01
#define CPUEAXH_EVEX_VL_256 0x02
#define CPUEAXH_EVEX_VL_512 0x04

struct EVEXPrefix {
    uint8_t byte1;
    uint8_t byte2;
    uint8_t byte3;
    uint8_t opcode;
    size_t modrm_offset;
    bool addr_size_override;
};

struct EVEXDecodedInstructionInfo {
    EVEXPrefix prefix;
    int vector_bits;
    int source1;
    int writemask;
    bool zeroing;
};

static inline EVEXPrefix decode_evex_prefix(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    EVEXPrefix prefix = {};
    size_t pfx_off = 0;
    int seg_ov = -1;
    bool addr_ov = false;
    cpu_scan_vex_pre_prefixes(code, code_size, &pfx_off, &seg_ov, &addr_ov);
    if (seg_ov >= 0) {
        ctx->segment_override = seg_ov;
    }
    if (code_size < pfx_off + 7) {
        raise_gp_ctx(ctx, 0);
        return prefix;
    }
    if (!cpu_is_vex_or_evex_at(ctx, code, code_size, pfx_off, 0x62)) {
        raise_ud_ctx(ctx);
        return prefix;
    }

    prefix.byte1 = code[pfx_off + 1];
    prefix.byte2 = code[pfx_off + 2];
    prefix.byte3 = code[pfx_off + 3];
    prefix.opcode = code[pfx_off + 4];
    prefix.modrm_offset = pfx_off + 5;
    prefix.addr_size_override = addr_ov;
    return prefix;
}

static inline int evex_source1_index(const EVEXPrefix* prefix) {
    return (int)((~((prefix->byte2 >> 3) & 0x0F)) & 0x0F);
}

static inline int evex_writemask_index(const EVEXPrefix* prefix) {
    return (int)(prefix->byte3 & 0x07);
}

static inline bool evex_zeroing(const EVEXPrefix* prefix) {
    return (prefix->byte3 & 0x80) != 0;
}

static inline int evex_decode_vector_bits(CPU_CONTEXT* ctx, const EVEXPrefix* prefix, int allowed_vector_mask) {
    int vector_bits = 0;
    switch (prefix->byte3 & 0x60) {
    case 0x00:
        vector_bits = 128;
        break;
    case 0x20:
        vector_bits = 256;
        break;
    case 0x40:
        vector_bits = 512;
        break;
    default:
        raise_ud_ctx(ctx);
        return 0;
    }

    const int vector_flag = (vector_bits == 128) ? CPUEAXH_EVEX_VL_128
        : (vector_bits == 256) ? CPUEAXH_EVEX_VL_256
        : CPUEAXH_EVEX_VL_512;
    if ((allowed_vector_mask & vector_flag) == 0) {
        raise_ud_ctx(ctx);
        return 0;
    }
    return vector_bits;
}

static inline void apply_evex_state(CPU_CONTEXT* ctx, const EVEXPrefix* prefix) {
    const bool is64 = cpu_is_64bit_code(ctx);
    ctx->rex_present = true;
    ctx->rex_w = ((prefix->byte2 >> 7) & 1) != 0;
    ctx->rex_r = is64 && ((prefix->byte1 & 0x80) == 0);
    ctx->rex_x = is64 && ((prefix->byte1 & 0x40) == 0);
    ctx->rex_b = is64 && ((prefix->byte1 & 0x20) == 0);
    ctx->operand_size_override = false;
    ctx->address_size_override = prefix->addr_size_override;
}

static inline bool evex_validate_common(
    CPU_CONTEXT* ctx,
    const EVEXPrefix* prefix,
    uint8_t opcode,
    uint8_t map_select,
    uint8_t mandatory_prefix,
    int allowed_vector_mask,
    bool allow_writemask,
    bool allow_zeroing,
    EVEXDecodedInstructionInfo* info) {
    if (prefix->opcode != opcode ||
        (prefix->byte1 & 0x0C) != 0 ||
        (cpu_is_64bit_code(ctx) && (prefix->byte1 & 0x10) == 0) ||
        (prefix->byte1 & 0x03) != map_select ||
        (prefix->byte2 & 0x03) != mandatory_prefix ||
        (prefix->byte2 & 0x04) == 0 ||
        (prefix->byte3 & 0x18) != 0x08) {
        raise_ud_ctx(ctx);
        return false;
    }

    if (info) {
        info->vector_bits = evex_decode_vector_bits(ctx, prefix, allowed_vector_mask);
        if (cpu_has_exception(ctx)) {
            return false;
        }
        const int raw_src1 = evex_source1_index(prefix);
        if (!cpu_is_64bit_code(ctx) && (raw_src1 & 0x08) != 0) {
            raise_ud_ctx(ctx);
            return false;
        }
        info->source1 = cpu_is_64bit_code(ctx) ? raw_src1 : (raw_src1 & 0x07);
        info->writemask = evex_writemask_index(prefix);
        info->zeroing = evex_zeroing(prefix);
    }

    if (!allow_writemask && evex_writemask_index(prefix) != 0) {
        raise_ud_ctx(ctx);
        return false;
    }
    if (!allow_zeroing && evex_zeroing(prefix)) {
        raise_ud_ctx(ctx);
        return false;
    }
    if (evex_zeroing(prefix) && evex_writemask_index(prefix) == 0) {
        raise_ud_ctx(ctx);
        return false;
    }
    return true;
}

static inline DecodedInstruction decode_evex_modrm_imm_instruction(
    CPU_CONTEXT* ctx,
    uint8_t* code,
    size_t code_size,
    uint8_t opcode,
    uint8_t map_select,
    uint8_t mandatory_prefix,
    int allowed_vector_mask,
    bool allow_writemask,
    bool allow_zeroing,
    EVEXDecodedInstructionInfo* info) {
    DecodedInstruction inst = {};
    if (!info) {
        raise_ud_ctx(ctx);
        return inst;
    }

    info->prefix = decode_evex_prefix(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return inst;
    }

    if (!evex_validate_common(ctx, &info->prefix, opcode, map_select, mandatory_prefix, allowed_vector_mask, allow_writemask, allow_zeroing, info)) {
        return inst;
    }

    apply_evex_state(ctx, &info->prefix);
    inst.address_size = cpu_decode_default_address_size(ctx);

    size_t offset = info->prefix.modrm_offset;
    const bool bcast = (info->prefix.byte3 & 0x10u) != 0;
    int disp8_scale = bcast ? (ctx->rex_w ? 8 : 4) : (info->vector_bits / 8);
    if (map_select == 1u && opcode == 0xC4u) {
        disp8_scale = 2; // VPINSRW: Tuple1 scalar m16
    }
    else if (map_select == 3u) {
        if (opcode == 0x14u || opcode == 0x20u) {
            disp8_scale = 1; // VPEXTRB / VPINSRB: Tuple1 scalar m8
        }
        else if (opcode == 0x15u) {
            disp8_scale = 2; // VPEXTRW: Tuple1 scalar m16
        }
        else if (opcode == 0x16u || opcode == 0x22u) {
            disp8_scale = ctx->rex_w ? 8 : 4; // VPEXTRD/Q / VPINSRD/Q: Tuple1 scalar m32/m64
        }
    }
    decode_modrm_movdq(ctx, &inst, code, code_size, &offset, false, disp8_scale);
    if (cpu_has_exception(ctx)) {
        return inst;
    }
    const bool rm_is_gpr = (map_select == 1u && opcode == 0xC4u) ||
                           (map_select == 3u && (opcode == 0x14u || opcode == 0x15u || opcode == 0x16u ||
                                                 opcode == 0x20u || opcode == 0x22u));
    if (!rm_is_gpr && cpu_is_64bit_code(ctx) && ((inst.modrm >> 6) & 0x03u) == 3u && (info->prefix.byte1 & 0x40) == 0) {
        raise_ud_ctx(ctx);
        return inst;
    }

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
        return inst;
    }

    inst.opcode = opcode;
    inst.imm_size = 1;
    inst.immediate = code[offset++];
    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}
