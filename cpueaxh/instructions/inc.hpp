// instrusments/inc.hpp - INC instruction implementation

// --- INC internal helpers ---

int decode_inc_rm_index(CPU_CONTEXT* ctx, uint8_t modrm) {
    int rm = modrm & 0x07;
    if (ctx->rex_b) {
        rm |= 0x08;
    }
    return rm;
}

uint64_t read_inc_rm_operand(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int operand_size) {
    uint8_t mod = (modrm >> 6) & 0x03;
    int rm = decode_inc_rm_index(ctx, modrm);

    if (mod == 3) {
        switch (operand_size) {
        case 8:  return get_reg8(ctx, rm);
        case 16: return get_reg16(ctx, rm);
        case 32: return get_reg32(ctx, rm);
        case 64: return get_reg64(ctx, rm);
        default: raise_ud_ctx(ctx); return 0;
        }
    }

    switch (operand_size) {
    case 8:  return read_memory_byte(ctx, mem_addr);
    case 16: return read_memory_word(ctx, mem_addr);
    case 32: return read_memory_dword(ctx, mem_addr);
    case 64: return read_memory_qword(ctx, mem_addr);
    default: raise_ud_ctx(ctx); return 0;
    }
}

void write_inc_rm_operand(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int operand_size, uint64_t value) {
    uint8_t mod = (modrm >> 6) & 0x03;
    int rm = decode_inc_rm_index(ctx, modrm);

    if (mod == 3) {
        switch (operand_size) {
        case 8:  set_reg8(ctx, rm, (uint8_t)value); break;
        case 16: set_reg16(ctx, rm, (uint16_t)value); break;
        case 32: set_reg32(ctx, rm, (uint32_t)value); break;
        case 64: set_reg64(ctx, rm, value); break;
        default: raise_ud_ctx(ctx);
        }
        return;
    }

    switch (operand_size) {
    case 8:  write_memory_byte(ctx, mem_addr, (uint8_t)value); break;
    case 16: write_memory_word(ctx, mem_addr, (uint16_t)value); break;
    case 32: write_memory_dword(ctx, mem_addr, (uint32_t)value); break;
    case 64: write_memory_qword(ctx, mem_addr, value); break;
    default: raise_ud_ctx(ctx);
    }
}

// --- INC execution helpers ---

bool inc_rm_atomic(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int operand_size) {
    if (((modrm >> 6) & 0x03) == 3) {
        return false;
    }

    uint64_t old_value = 0;
    uint64_t new_value = 0;
    if (!cpu_atomic_add_memory(ctx, mem_addr, operand_size, 1, &old_value, &new_value)) {
        return true;
    }

    switch (operand_size) {
    case 8:  update_flags_inc8(ctx, (uint8_t)old_value, (uint8_t)new_value); break;
    case 16: update_flags_inc16(ctx, (uint16_t)old_value, (uint16_t)new_value); break;
    case 32: update_flags_inc32(ctx, (uint32_t)old_value, (uint32_t)new_value); break;
    case 64: update_flags_inc64(ctx, old_value, new_value); break;
    default: raise_ud_ctx(ctx); break;
    }
    return true;
}

// FE /0 - INC r/m8
void inc_rm8(CPU_CONTEXT* ctx, uint8_t modrm, uint8_t sib, int32_t disp, uint64_t mem_addr, bool has_lock_prefix) {
    (void)sib;
    (void)disp;
    if (has_lock_prefix && inc_rm_atomic(ctx, modrm, mem_addr, 8)) {
        return;
    }
    uint8_t src = (uint8_t)read_inc_rm_operand(ctx, modrm, mem_addr, 8);
    if (cpu_has_exception(ctx)) {
        return;
    }
    uint8_t result = (uint8_t)(src + 1);
    write_inc_rm_operand(ctx, modrm, mem_addr, 8, result);
    if (cpu_has_exception(ctx)) {
        return;
    }
    update_flags_inc8(ctx, src, result);
}

// FF /0 - INC r/m16
void inc_rm16(CPU_CONTEXT* ctx, uint8_t modrm, uint8_t sib, int32_t disp, uint64_t mem_addr, bool has_lock_prefix) {
    (void)sib;
    (void)disp;
    if (has_lock_prefix && inc_rm_atomic(ctx, modrm, mem_addr, 16)) {
        return;
    }
    uint16_t src = (uint16_t)read_inc_rm_operand(ctx, modrm, mem_addr, 16);
    if (cpu_has_exception(ctx)) {
        return;
    }
    uint16_t result = (uint16_t)(src + 1);
    write_inc_rm_operand(ctx, modrm, mem_addr, 16, result);
    if (cpu_has_exception(ctx)) {
        return;
    }
    update_flags_inc16(ctx, src, result);
}

// FF /0 - INC r/m32
void inc_rm32(CPU_CONTEXT* ctx, uint8_t modrm, uint8_t sib, int32_t disp, uint64_t mem_addr, bool has_lock_prefix) {
    (void)sib;
    (void)disp;
    if (has_lock_prefix && inc_rm_atomic(ctx, modrm, mem_addr, 32)) {
        return;
    }
    uint32_t src = (uint32_t)read_inc_rm_operand(ctx, modrm, mem_addr, 32);
    if (cpu_has_exception(ctx)) {
        return;
    }
    uint32_t result = (uint32_t)(src + 1);
    write_inc_rm_operand(ctx, modrm, mem_addr, 32, result);
    if (cpu_has_exception(ctx)) {
        return;
    }
    update_flags_inc32(ctx, src, result);
}

// REX.W + FF /0 - INC r/m64
void inc_rm64(CPU_CONTEXT* ctx, uint8_t modrm, uint8_t sib, int32_t disp, uint64_t mem_addr, bool has_lock_prefix) {
    (void)sib;
    (void)disp;
    if (has_lock_prefix && inc_rm_atomic(ctx, modrm, mem_addr, 64)) {
        return;
    }
    uint64_t src = read_inc_rm_operand(ctx, modrm, mem_addr, 64);
    if (cpu_has_exception(ctx)) {
        return;
    }
    uint64_t result = src + 1;
    write_inc_rm_operand(ctx, modrm, mem_addr, 64, result);
    if (cpu_has_exception(ctx)) {
        return;
    }
    update_flags_inc64(ctx, src, result);
}

// --- INC decode helpers ---

void decode_modrm_inc(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset, bool has_lock_prefix) {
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

    if (has_lock_prefix && mod == 3) {
        raise_ud_ctx(ctx);
    }
}

// --- INC instruction decoder ---

DecodedInstruction decode_inc_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;

    cpu_reset_prefix_state(ctx);

    bool has_lock_prefix = false;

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

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    inst.opcode = code[offset++];
    inst.operand_size = 32;
    if (ctx->rex_w) {
        inst.operand_size = 64;
    }
    else if (ctx->operand_size_override) {
        inst.operand_size = 16;
    }

    inst.address_size = ctx->address_size_override
        ? (cpu_default_address_size(ctx) == 64 ? 32 : 16)
        : cpu_default_address_size(ctx);
    inst.has_lock_prefix = has_lock_prefix;

    switch (inst.opcode) {
    case 0x40: case 0x41: case 0x42: case 0x43:
    case 0x44: case 0x45: case 0x46: case 0x47:
        if (cpu_is_64bit_code(ctx) || has_lock_prefix) {
            raise_ud_ctx(ctx);
            break;
        }
        break;
    // FE /0 - INC r/m8
    case 0xFE:
        inst.operand_size = 8;
        decode_modrm_inc(ctx, &inst, code, code_size, &offset, has_lock_prefix);
        if (((inst.modrm >> 3) & 0x07) != 0) {
            raise_ud_ctx(ctx);
        }
        break;

    // FF /0 - INC r/m16 / INC r/m32 / REX.W + INC r/m64
    case 0xFF:
        decode_modrm_inc(ctx, &inst, code, code_size, &offset, has_lock_prefix);
        if (((inst.modrm >> 3) & 0x07) != 0) {
            raise_ud_ctx(ctx);
        }
        break;

    default:
        raise_ud_ctx(ctx);
    }

    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

// --- INC instruction executor ---

inline void execute_inc_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    const DecodedInstruction& inst = *inst_ptr;

    switch (inst.opcode) {
    case 0x40: case 0x41: case 0x42: case 0x43:
    case 0x44: case 0x45: case 0x46: case 0x47:
        {
        const uint8_t reg_modrm = (uint8_t)(0xC0u | (inst.opcode - 0x40u));
        if (ctx->operand_size_override) {
            inc_rm16(ctx, reg_modrm, 0, 0, 0, false);
        }
        else {
            inc_rm32(ctx, reg_modrm, 0, 0, 0, false);
        }
        break;
        }
    // FE /0 - INC r/m8
    case 0xFE:
        inc_rm8(ctx, inst.modrm, inst.sib, inst.displacement, inst.mem_address, inst.has_lock_prefix);
        break;

    // FF /0 - INC r/m16 / INC r/m32 / REX.W + INC r/m64
    case 0xFF:
        if (ctx->rex_w) {
            inc_rm64(ctx, inst.modrm, inst.sib, inst.displacement, inst.mem_address, inst.has_lock_prefix);
        }
        else if (ctx->operand_size_override) {
            inc_rm16(ctx, inst.modrm, inst.sib, inst.displacement, inst.mem_address, inst.has_lock_prefix);
        }
        else {
            inc_rm32(ctx, inst.modrm, inst.sib, inst.displacement, inst.mem_address, inst.has_lock_prefix);
        }
        break;
    }
}

void execute_inc(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_inc_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    execute_inc_with_decoded(ctx, &inst);
}

inline void execute_inc_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_inc_with_decoded(ctx, &dec->cached);
}
