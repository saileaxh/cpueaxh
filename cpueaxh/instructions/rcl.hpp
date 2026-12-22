// instrusments/rcl.hpp - RCL instruction implementation

uint8_t get_rcl_count(CPU_CONTEXT* ctx, int operand_size, uint8_t raw_count) {
    unsigned int count = raw_count & get_rol_count_mask(operand_size);
    switch (operand_size) {
    case 8:  return (uint8_t)(count % 9u);
    case 16: return (uint8_t)(count % 17u);
    case 32:
    case 64: return (uint8_t)count;
    default:
        raise_ud_ctx(ctx);
        return 0;
    }
}

void update_flags_rcl(CPU_CONTEXT* ctx, uint64_t result, int operand_size, unsigned int count, bool carry_out) {
    if (count == 0) {
        return;
    }

    set_flag(ctx, RFLAGS_CF, carry_out);
    if (count == 1) {
        bool msb = (result & get_rol_sign_mask(ctx, operand_size)) != 0;
        set_flag(ctx, RFLAGS_OF, msb ^ carry_out);
    }
}

void rcl_rm(CPU_CONTEXT* ctx, uint8_t modrm, uint8_t sib, int32_t disp, uint64_t mem_addr, int operand_size, uint8_t raw_count) {
    (void)sib;
    (void)disp;

    uint64_t mask = get_rol_operand_mask(ctx, operand_size);
    uint64_t sign_mask = get_rol_sign_mask(ctx, operand_size);
    unsigned int count = get_rcl_count(ctx, operand_size, raw_count);
    if (cpu_has_exception(ctx)) {
        return;
    }

    uint64_t result = read_rol_rm_operand(ctx, modrm, mem_addr, operand_size) & mask;
    if (cpu_has_exception(ctx)) {
        return;
    }
    if (count == 0) {
        if (((modrm >> 6) & 0x03) == 3 && operand_size == 32 && (raw_count & get_rol_count_mask(operand_size)) == 0) {
            write_rol_rm_operand(ctx, modrm, mem_addr, 32, result);
        }
        return;
    }

    bool carry_out = false;
    for (unsigned int i = 0; i < count; i++) {
        bool carry_in = (ctx->rflags & RFLAGS_CF) != 0;
        carry_out = (result & sign_mask) != 0;
        result = ((result << 1) | (carry_in ? 1ULL : 0ULL)) & mask;
        set_flag(ctx, RFLAGS_CF, carry_out);
    }

    write_rol_rm_operand(ctx, modrm, mem_addr, operand_size, result);
    update_flags_rcl(ctx, result, operand_size, count, carry_out);
}

DecodedInstruction decode_rcl_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock_prefix);

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
        return inst;
    }

    inst.opcode = code[offset++];
    inst.operand_size = cpu_decode_default_operand_size(ctx);
    inst.address_size = cpu_decode_default_address_size(ctx);

    switch (inst.opcode) {
    case 0xD0:
    case 0xD2:
    case 0xC0:
        inst.operand_size = 8;
        decode_modrm_rol(ctx, &inst, code, code_size, &offset, has_lock_prefix);
        if (((inst.modrm >> 3) & 0x07) != 2) {
            raise_ud_ctx(ctx);
        }
        if (inst.opcode == 0xC0) {
            if (offset >= code_size) {
                raise_gp_ctx(ctx, 0);
                return inst;
            }
            inst.immediate = code[offset++];
            inst.imm_size = 1;
        }
        break;

    case 0xD1:
    case 0xD3:
    case 0xC1:
        decode_modrm_rol(ctx, &inst, code, code_size, &offset, has_lock_prefix);
        if (((inst.modrm >> 3) & 0x07) != 2) {
            raise_ud_ctx(ctx);
        }
        if (inst.opcode == 0xC1) {
            if (offset >= code_size) {
                raise_gp_ctx(ctx, 0);
                return inst;
            }
            inst.immediate = code[offset++];
            inst.imm_size = 1;
        }
        break;

    default:
        raise_ud_ctx(ctx);
    }

    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

inline void execute_rcl_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst_ptr) {
    DecodedInstruction inst = *inst_ptr;
    uint8_t count = decode_rol_count(ctx, &inst);
    rcl_rm(ctx, inst.modrm, inst.sib, inst.displacement, inst.mem_address, inst.operand_size, count);
}

void execute_rcl(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_rcl_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    execute_rcl_with_decoded(ctx, &inst);
}

inline void execute_rcl_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_rcl_with_decoded(ctx, &dec->cached);
}
