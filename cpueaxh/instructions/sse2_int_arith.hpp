// instrusments/sse2_int_arith.hpp - PADD*/PSUB*/PMULLW/PMULUDQ/PMADDWD implementation

int decode_sse2_int_arith_xmm_reg_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int reg = (modrm >> 3) & 0x07;
    if (ctx->rex_r) {
        reg |= 0x08;
    }
    return reg;
}

int decode_sse2_int_arith_xmm_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

void decode_modrm_sse2_int_arith(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset, bool has_lock_prefix) {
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

DecodedInstruction decode_sse2_int_arith_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size, uint8_t* mandatory_prefix) {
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
    if (inst.opcode != 0xD4 && inst.opcode != 0xD5 && inst.opcode != 0xD8 && inst.opcode != 0xD9 &&
        inst.opcode != 0xDA && inst.opcode != 0xDC && inst.opcode != 0xDD && inst.opcode != 0xDE &&
        inst.opcode != 0xE0 && inst.opcode != 0xE3 && inst.opcode != 0xE4 && inst.opcode != 0xE5 &&
        inst.opcode != 0xE8 && inst.opcode != 0xE9 && inst.opcode != 0xEA && inst.opcode != 0xEC &&
        inst.opcode != 0xED && inst.opcode != 0xEE && inst.opcode != 0xF4 && inst.opcode != 0xF5 &&
        inst.opcode != 0xF6 && inst.opcode != 0xF8 && inst.opcode != 0xF9 && inst.opcode != 0xFA &&
        inst.opcode != 0xFB && inst.opcode != 0xFC && inst.opcode != 0xFD && inst.opcode != 0xFE) {
        raise_ud_ctx(ctx);
    }

    if (has_unsupported_simd_prefix) {
        raise_ud_ctx(ctx);
    }

    if (*mandatory_prefix != 0x66) {
        raise_ud_ctx(ctx);
    }

    if (ctx->cs.descriptor.long_mode) {
        inst.address_size = ctx->address_size_override ? 32 : 64;
    }
    else {
        inst.address_size = ctx->address_size_override ? 16 : 32;
    }

    decode_modrm_sse2_int_arith(ctx, &inst, code, code_size, &offset, has_lock_prefix);

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

void sse2_int_arith_xmm_to_bytes(XMMRegister value, uint8_t bytes[16]) {
    for (int index = 0; index < 8; index++) {
        bytes[index] = (uint8_t)((value.low >> (index * 8)) & 0xFFU);
        bytes[8 + index] = (uint8_t)((value.high >> (index * 8)) & 0xFFU);
    }
}

XMMRegister sse2_int_arith_bytes_to_xmm(const uint8_t bytes[16]) {
    XMMRegister value = {};
    for (int index = 0; index < 8; index++) {
        value.low |= ((uint64_t)bytes[index]) << (index * 8);
        value.high |= ((uint64_t)bytes[8 + index]) << (index * 8);
    }
    return value;
}

uint16_t sse2_int_arith_read_u16(const uint8_t bytes[16], int index) {
    int offset = index * 2;
    return (uint16_t)bytes[offset] | ((uint16_t)bytes[offset + 1] << 8);
}

uint32_t sse2_int_arith_read_u32(const uint8_t bytes[16], int index) {
    int offset = index * 4;
    return (uint32_t)bytes[offset]
         | ((uint32_t)bytes[offset + 1] << 8)
         | ((uint32_t)bytes[offset + 2] << 16)
         | ((uint32_t)bytes[offset + 3] << 24);
}

uint64_t sse2_int_arith_read_u64(const uint8_t bytes[16], int index) {
    int offset = index * 8;
    uint64_t value = 0;
    for (int byte_index = 0; byte_index < 8; byte_index++) {
        value |= ((uint64_t)bytes[offset + byte_index]) << (byte_index * 8);
    }
    return value;
}

int16_t sse2_int_arith_read_i16(const uint8_t bytes[16], int index) {
    return (int16_t)sse2_int_arith_read_u16(bytes, index);
}

void sse2_int_arith_write_u16(uint8_t bytes[16], int index, uint16_t value) {
    int offset = index * 2;
    bytes[offset] = (uint8_t)(value & 0xFFU);
    bytes[offset + 1] = (uint8_t)((value >> 8) & 0xFFU);
}

void sse2_int_arith_write_u32(uint8_t bytes[16], int index, uint32_t value) {
    int offset = index * 4;
    bytes[offset] = (uint8_t)(value & 0xFFU);
    bytes[offset + 1] = (uint8_t)((value >> 8) & 0xFFU);
    bytes[offset + 2] = (uint8_t)((value >> 16) & 0xFFU);
    bytes[offset + 3] = (uint8_t)((value >> 24) & 0xFFU);
}

void sse2_int_arith_write_u64(uint8_t bytes[16], int index, uint64_t value) {
    int offset = index * 8;
    for (int byte_index = 0; byte_index < 8; byte_index++) {
        bytes[offset + byte_index] = (uint8_t)((value >> (byte_index * 8)) & 0xFFU);
    }
}

int8_t sse2_int_arith_saturate_i16_to_i8(int16_t value) {
    if (value > 127) {
        return 127;
    }
    if (value < -128) {
        return -128;
    }
    return (int8_t)value;
}

uint8_t sse2_int_arith_saturate_i16_to_u8(int16_t value) {
    if (value < 0) {
        return 0;
    }
    if (value > 255) {
        return 255;
    }
    return (uint8_t)value;
}

int16_t sse2_int_arith_saturate_i32_to_i16(int32_t value) {
    if (value > 32767) {
        return 32767;
    }
    if (value < -32768) {
        return -32768;
    }
    return (int16_t)value;
}

uint8_t sse2_int_arith_average_u8(uint8_t lhs, uint8_t rhs) {
    return (uint8_t)(((uint16_t)lhs + (uint16_t)rhs + 1U) >> 1);
}

uint16_t sse2_int_arith_average_u16(uint16_t lhs, uint16_t rhs) {
    return (uint16_t)(((uint32_t)lhs + (uint32_t)rhs + 1U) >> 1);
}

XMMRegister read_sse2_int_arith_source_operand(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    uint8_t mod = (inst->modrm >> 6) & 0x03;
    if (mod == 3) {
        return get_xmm128(ctx, decode_sse2_int_arith_xmm_rm_index(ctx, inst->modrm));
    }

    if ((inst->mem_address & 0x0FULL) != 0ULL) {
        raise_gp_ctx(ctx, 0);
        return XMMRegister{};
    }
    return read_xmm_memory(ctx, inst->mem_address);
}

inline void execute_sse2_int_arith_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    const DecodedInstruction& inst = *inst_ptr;
    int dest = decode_sse2_int_arith_xmm_reg_index(ctx, inst.modrm);
    uint8_t lhs_bytes[16] = {};
    uint8_t rhs_bytes[16] = {};
    uint8_t result_bytes[16] = {};

    sse2_int_arith_xmm_to_bytes(get_xmm128(ctx, dest), lhs_bytes);
    sse2_int_arith_xmm_to_bytes(read_sse2_int_arith_source_operand(ctx, &inst), rhs_bytes);

    switch (inst.opcode) {
    case 0xDA:
        for (int index = 0; index < 16; index++) {
            result_bytes[index] = (lhs_bytes[index] < rhs_bytes[index]) ? lhs_bytes[index] : rhs_bytes[index];
        }
        break;
    case 0xDE:
        for (int index = 0; index < 16; index++) {
            result_bytes[index] = (lhs_bytes[index] > rhs_bytes[index]) ? lhs_bytes[index] : rhs_bytes[index];
        }
        break;
    case 0xEA:
        for (int index = 0; index < 8; index++) {
            int16_t lhs = sse2_int_arith_read_i16(lhs_bytes, index);
            int16_t rhs = sse2_int_arith_read_i16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)((lhs < rhs) ? lhs : rhs));
        }
        break;
    case 0xEE:
        for (int index = 0; index < 8; index++) {
            int16_t lhs = sse2_int_arith_read_i16(lhs_bytes, index);
            int16_t rhs = sse2_int_arith_read_i16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)((lhs > rhs) ? lhs : rhs));
        }
        break;
    case 0xE0:
        for (int index = 0; index < 16; index++) {
            result_bytes[index] = sse2_int_arith_average_u8(lhs_bytes[index], rhs_bytes[index]);
        }
        break;
    case 0xE3:
        for (int index = 0; index < 8; index++) {
            sse2_int_arith_write_u16(result_bytes, index, sse2_int_arith_average_u16(sse2_int_arith_read_u16(lhs_bytes, index), sse2_int_arith_read_u16(rhs_bytes, index)));
        }
        break;
    case 0xE4:
        for (int index = 0; index < 8; index++) {
            uint32_t product = (uint32_t)sse2_int_arith_read_u16(lhs_bytes, index) * (uint32_t)sse2_int_arith_read_u16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)(product >> 16));
        }
        break;
    case 0xE5:
        for (int index = 0; index < 8; index++) {
            int32_t product = (int32_t)sse2_int_arith_read_i16(lhs_bytes, index) * (int32_t)sse2_int_arith_read_i16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)((product >> 16) & 0xFFFF));
        }
        break;
    case 0xF6:
        for (int block = 0; block < 2; block++) {
            uint64_t sum = 0;
            for (int index = 0; index < 8; index++) {
                int offset = block * 8 + index;
                sum += (uint64_t)((lhs_bytes[offset] > rhs_bytes[offset]) ? (lhs_bytes[offset] - rhs_bytes[offset]) : (rhs_bytes[offset] - lhs_bytes[offset]));
            }
            sse2_int_arith_write_u64(result_bytes, block, sum);
        }
        break;
    case 0xFC:
        for (int index = 0; index < 16; index++) {
            result_bytes[index] = (uint8_t)(lhs_bytes[index] + rhs_bytes[index]);
        }
        break;
    case 0xFD:
        for (int index = 0; index < 8; index++) {
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)(sse2_int_arith_read_u16(lhs_bytes, index) + sse2_int_arith_read_u16(rhs_bytes, index)));
        }
        break;
    case 0xFE:
        for (int index = 0; index < 4; index++) {
            sse2_int_arith_write_u32(result_bytes, index, sse2_int_arith_read_u32(lhs_bytes, index) + sse2_int_arith_read_u32(rhs_bytes, index));
        }
        break;
    case 0xD4:
        for (int index = 0; index < 2; index++) {
            sse2_int_arith_write_u64(result_bytes, index, sse2_int_arith_read_u64(lhs_bytes, index) + sse2_int_arith_read_u64(rhs_bytes, index));
        }
        break;
    case 0xDC:
        for (int index = 0; index < 16; index++) {
            uint16_t sum = (uint16_t)lhs_bytes[index] + (uint16_t)rhs_bytes[index];
            result_bytes[index] = (sum > 0xFFU) ? 0xFFU : (uint8_t)sum;
        }
        break;
    case 0xDD:
        for (int index = 0; index < 8; index++) {
            uint32_t sum = (uint32_t)sse2_int_arith_read_u16(lhs_bytes, index) + (uint32_t)sse2_int_arith_read_u16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)(sum > 0xFFFFU ? 0xFFFFU : sum));
        }
        break;
    case 0xEC:
        for (int index = 0; index < 16; index++) {
            int16_t sum = (int16_t)(int8_t)lhs_bytes[index] + (int16_t)(int8_t)rhs_bytes[index];
            result_bytes[index] = (uint8_t)sse2_int_arith_saturate_i16_to_i8(sum);
        }
        break;
    case 0xED:
        for (int index = 0; index < 8; index++) {
            int32_t sum = (int32_t)sse2_int_arith_read_i16(lhs_bytes, index) + (int32_t)sse2_int_arith_read_i16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)sse2_int_arith_saturate_i32_to_i16(sum));
        }
        break;
    case 0xF8:
        for (int index = 0; index < 16; index++) {
            result_bytes[index] = (uint8_t)(lhs_bytes[index] - rhs_bytes[index]);
        }
        break;
    case 0xF9:
        for (int index = 0; index < 8; index++) {
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)(sse2_int_arith_read_u16(lhs_bytes, index) - sse2_int_arith_read_u16(rhs_bytes, index)));
        }
        break;
    case 0xFA:
        for (int index = 0; index < 4; index++) {
            sse2_int_arith_write_u32(result_bytes, index, sse2_int_arith_read_u32(lhs_bytes, index) - sse2_int_arith_read_u32(rhs_bytes, index));
        }
        break;
    case 0xFB:
        for (int index = 0; index < 2; index++) {
            sse2_int_arith_write_u64(result_bytes, index, sse2_int_arith_read_u64(lhs_bytes, index) - sse2_int_arith_read_u64(rhs_bytes, index));
        }
        break;
    case 0xD8:
        for (int index = 0; index < 16; index++) {
            result_bytes[index] = (lhs_bytes[index] < rhs_bytes[index]) ? 0 : (uint8_t)(lhs_bytes[index] - rhs_bytes[index]);
        }
        break;
    case 0xD9:
        for (int index = 0; index < 8; index++) {
            uint16_t lhs = sse2_int_arith_read_u16(lhs_bytes, index);
            uint16_t rhs = sse2_int_arith_read_u16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, lhs < rhs ? 0 : (uint16_t)(lhs - rhs));
        }
        break;
    case 0xE8:
        for (int index = 0; index < 16; index++) {
            int16_t diff = (int16_t)(int8_t)lhs_bytes[index] - (int16_t)(int8_t)rhs_bytes[index];
            result_bytes[index] = (uint8_t)sse2_int_arith_saturate_i16_to_i8(diff);
        }
        break;
    case 0xE9:
        for (int index = 0; index < 8; index++) {
            int32_t diff = (int32_t)sse2_int_arith_read_i16(lhs_bytes, index) - (int32_t)sse2_int_arith_read_i16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)sse2_int_arith_saturate_i32_to_i16(diff));
        }
        break;
    case 0xD5:
        for (int index = 0; index < 8; index++) {
            int32_t product = (int32_t)sse2_int_arith_read_i16(lhs_bytes, index) * (int32_t)sse2_int_arith_read_i16(rhs_bytes, index);
            sse2_int_arith_write_u16(result_bytes, index, (uint16_t)product);
        }
        break;
    case 0xF4: {
        uint64_t product0 = (uint64_t)sse2_int_arith_read_u32(lhs_bytes, 0) * (uint64_t)sse2_int_arith_read_u32(rhs_bytes, 0);
        uint64_t product1 = (uint64_t)sse2_int_arith_read_u32(lhs_bytes, 2) * (uint64_t)sse2_int_arith_read_u32(rhs_bytes, 2);
        sse2_int_arith_write_u64(result_bytes, 0, product0);
        sse2_int_arith_write_u64(result_bytes, 1, product1);
        break;
    }
    case 0xF5:
        for (int index = 0; index < 4; index++) {
            int base = index * 2;
            int64_t sum = (int64_t)sse2_int_arith_read_i16(lhs_bytes, base) * (int64_t)sse2_int_arith_read_i16(rhs_bytes, base)
                        + (int64_t)sse2_int_arith_read_i16(lhs_bytes, base + 1) * (int64_t)sse2_int_arith_read_i16(rhs_bytes, base + 1);
            sse2_int_arith_write_u32(result_bytes, index, (uint32_t)sum);
        }
        break;
    default:
        raise_ud_ctx(ctx);
        break;
    }

    set_xmm128(ctx, dest, sse2_int_arith_bytes_to_xmm(result_bytes));
}

inline DecodedInstruction decode_sse2_int_arith_instruction_no_aux(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    uint8_t mandatory_prefix = 0;
    DecodedInstruction inst = decode_sse2_int_arith_instruction(ctx, code, code_size, &mandatory_prefix);
    inst.mandatory_prefix = mandatory_prefix;
    return inst;
}

void execute_sse2_int_arith(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    uint8_t mandatory_prefix = 0;
    DecodedInstruction inst = decode_sse2_int_arith_instruction(ctx, code, code_size, &mandatory_prefix);
    execute_sse2_int_arith_with_decoded(ctx, &inst);
}

inline void execute_sse2_int_arith_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_sse2_int_arith_with_decoded(ctx, &dec->cached);
}
