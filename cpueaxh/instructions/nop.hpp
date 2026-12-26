// instrusments/nop.hpp - NOP instruction implementation

static void decode_nop_modrm(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset) {
    if (*offset >= code_size) {
        raise_gp_ctx(ctx, 0);
        return;
    }

    inst->has_modrm = true;
    inst->modrm = code[(*offset)++];

    uint8_t mod = (inst->modrm >> 6) & 0x03;
    uint8_t reg = (inst->modrm >> 3) & 0x07;
    uint8_t rm = inst->modrm & 0x07;

    if (reg != 0) {
        raise_ud_ctx(ctx);
        return;
    }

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
        inst->mem_address = get_effective_offset(ctx, inst->modrm, &inst->sib, &inst->displacement, inst->address_size);
    }
}

DecodedInstruction decode_nop_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;
    bool has_pause_prefix = false;

    ctx->rex_present = false;
    ctx->rex_w = false;
    ctx->rex_r = false;
    ctx->rex_x = false;
    ctx->rex_b = false;
    ctx->operand_size_override = false;
    ctx->address_size_override = false;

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
        else if (prefix == 0xF3) {
            has_pause_prefix = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E ||
                 prefix == 0x64 || prefix == 0x65 || prefix == 0xF2) {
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

    const int default_addr_size = ctx->cs.descriptor.long_mode ? 64 : (ctx->cs.descriptor.db ? 32 : 16);
    if (ctx->address_size_override) {
        inst.address_size = (default_addr_size == 64) ? 32 : ((default_addr_size == 32) ? 16 : 32);
    }
    else {
        inst.address_size = default_addr_size;
    }

    inst.opcode = code[offset++];
    if (inst.opcode == 0x90) {
        if (has_lock_prefix || has_pause_prefix || ctx->rex_b) {
            raise_ud_ctx(ctx);
        }
    }
    else if (inst.opcode == 0x0F) {
        if (offset >= code_size) {
            raise_gp_ctx(ctx, 0);
return inst;
        }
        else {
            uint8_t opcode2 = code[offset++];
            if ((opcode2 != 0x1F && opcode2 != 0x1E) || has_lock_prefix) {
                raise_ud_ctx(ctx);
            }
            else {
                inst.opcode = opcode2;
                decode_nop_modrm(ctx, &inst, code, code_size, &offset);
            }
        }
    }
    else {
        raise_ud_ctx(ctx);
    }

    inst.inst_size = (int)offset;
    ctx->last_inst_size = (int)offset;
    return inst;
}

inline void execute_nop_with_decoded(CPU_CONTEXT* /*ctx*/, const DecodedInstruction* /*inst_ptr*/) {
    // NOP has no architectural effect beyond advancing RIP.
}

void execute_nop(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    decode_nop_instruction(ctx, code, code_size);
}

inline void execute_nop_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_nop_with_decoded(ctx, &dec->cached);
}
