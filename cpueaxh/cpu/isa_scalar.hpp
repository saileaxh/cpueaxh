// cpu/isa_scalar.hpp - Unified, table-driven & template-parameterized scalar
// instruction engine (ALU, Shift/Rotate, BMI1, BMI2, LZCNT/TZCNT, ADX).
//
// Replaces 16 duplicated per-instruction scalar files (~8,700+ lines) with one
// authoritative ModRM/SIB/operand/atomic/flag engine, while adding full BMI1,
// BMI2, LZCNT, TZCNT, and ADX support with zero external dependencies and full
// user-mode / Windows kernel-mode (kcpueaxh) compatibility.

#pragma once

// Included from cpueaxh_internal.hpp after def.h, memory.hpp, helper.hpp,
// calc.hpp, decoded.hpp, and unified_decode.hpp.

// ============================================================================
// 1. Unified Scalar Operand & ModRM/SIB Frontend
// ============================================================================

inline int isa_rm_index(const CPU_CONTEXT* ctx, uint8_t modrm) {
    return (int)(modrm & 0x07u) | (ctx->rex_b ? 8 : 0);
}

inline int isa_reg_index(const CPU_CONTEXT* ctx, uint8_t modrm) {
    return (int)((modrm >> 3) & 0x07u) | (ctx->rex_r ? 8 : 0);
}

inline uint64_t isa_width_mask(int width) {
    switch (width) {
    case 8:  return 0xFFULL;
    case 16: return 0xFFFFULL;
    case 32: return 0xFFFFFFFFULL;
    default: return 0xFFFFFFFFFFFFFFFFULL;
    }
}

inline uint64_t isa_read_reg(CPU_CONTEXT* ctx, int reg, int width) {
    switch (width) {
    case 8:  return get_reg8(ctx, reg);
    case 16: return get_reg16(ctx, reg);
    case 32: return get_reg32(ctx, reg);
    case 64: return get_reg64(ctx, reg);
    default: raise_ud_ctx(ctx); return 0;
    }
}

inline void isa_write_reg(CPU_CONTEXT* ctx, int reg, int width, uint64_t value) {
    switch (width) {
    case 8:  set_reg8(ctx, reg, (uint8_t)value); break;
    case 16: set_reg16(ctx, reg, (uint16_t)value); break;
    case 32: set_reg32(ctx, reg, (uint32_t)value); break;
    case 64: set_reg64(ctx, reg, value); break;
    default: raise_ud_ctx(ctx); break;
    }
}

inline uint64_t isa_read_rm(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int width) {
    if (((modrm >> 6) & 0x03u) == 3u) {
        return isa_read_reg(ctx, isa_rm_index(ctx, modrm), width);
    }
    switch (width) {
    case 8:  return read_memory_byte(ctx, mem_addr);
    case 16: return read_memory_word(ctx, mem_addr);
    case 32: return read_memory_dword(ctx, mem_addr);
    case 64: return read_memory_qword(ctx, mem_addr);
    default: raise_ud_ctx(ctx); return 0;
    }
}

inline void isa_write_rm(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int width, uint64_t value) {
    if (((modrm >> 6) & 0x03u) == 3u) {
        isa_write_reg(ctx, isa_rm_index(ctx, modrm), width, value);
        return;
    }
    switch (width) {
    case 8:  write_memory_byte(ctx, mem_addr, (uint8_t)value); break;
    case 16: write_memory_word(ctx, mem_addr, (uint16_t)value); break;
    case 32: write_memory_dword(ctx, mem_addr, (uint32_t)value); break;
    case 64: write_memory_qword(ctx, mem_addr, value); break;
    default: raise_ud_ctx(ctx); break;
    }
}

// Legacy aliases kept for shld.hpp compatibility.
inline uint64_t read_shl_rm_operand(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int operand_size) {
    return isa_read_rm(ctx, modrm, mem_addr, operand_size);
}
inline void write_shl_rm_operand(CPU_CONTEXT* ctx, uint8_t modrm, uint64_t mem_addr, int operand_size, uint64_t value) {
    isa_write_rm(ctx, modrm, mem_addr, operand_size, value);
}
inline uint64_t get_shl_operand_mask(CPU_CONTEXT*, int operand_size) {
    return isa_width_mask(operand_size);
}
inline uint64_t get_shl_sign_mask(CPU_CONTEXT*, int operand_size) {
    return 1ULL << (operand_size - 1);
}
inline unsigned int get_shl_count_mask(int operand_size) {
    return (operand_size == 64) ? 0x3Fu : 0x1Fu;
}

// Decode ModRM + optional SIB + displacement into `inst`, advancing `offset`.
// Does NOT compute mem_address until `inst->inst_size` is finalized (needed for
// RIP-relative addressing when trailing immediates follow ModRM).
inline bool isa_parse_modrm_disp(CPU_CONTEXT* ctx,
                                 const uint8_t* code,
                                 size_t code_size,
                                 size_t* io_offset,
                                 DecodedInstruction* inst) {
    size_t offset = *io_offset;
    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
        return false;
    }
    inst->has_modrm = true;
    inst->modrm = code[offset++];

    const uint8_t mod = (inst->modrm >> 6) & 0x03u;
    const uint8_t rm  = inst->modrm & 0x07u;

    if (mod != 3 && rm == 4 && inst->address_size != 16) {
        if (offset >= code_size) {
            raise_gp_ctx(ctx, 0);
            return false;
        }
        inst->has_sib = true;
        inst->sib = code[offset++];
    }

    if (mod == 0 && ((inst->address_size == 16 && rm == 6) || (inst->address_size != 16 && rm == 5))) {
        inst->disp_size = (inst->address_size == 16) ? 2 : 4;
    }
    else if (mod == 0 && inst->has_sib && (inst->sib & 0x07u) == 5u) {
        inst->disp_size = 4;
    }
    else if (mod == 1) {
        inst->disp_size = 1;
    }
    else if (mod == 2) {
        inst->disp_size = (inst->address_size == 16) ? 2 : 4;
    }

    if (inst->disp_size > 0) {
        if (offset + (size_t)inst->disp_size > code_size) {
            raise_gp_ctx(ctx, 0);
            return false;
        }
        if (inst->disp_size == 1) {
            inst->displacement = (int8_t)code[offset];
        }
        else if (inst->disp_size == 2) {
            inst->displacement = (int16_t)(code[offset] | (code[offset + 1] << 8));
        }
        else {
            inst->displacement = (int32_t)(
                (uint32_t)code[offset] |
                ((uint32_t)code[offset + 1] << 8) |
                ((uint32_t)code[offset + 2] << 16) |
                ((uint32_t)code[offset + 3] << 24));
        }
        offset += (size_t)inst->disp_size;
    }

    *io_offset = offset;
    return true;
}

inline bool isa_parse_imm(CPU_CONTEXT* ctx,
                          const uint8_t* code,
                          size_t code_size,
                          size_t* io_offset,
                          int imm_bytes,
                          bool sign_extend,
                          DecodedInstruction* inst) {
    size_t offset = *io_offset;
    if (offset + (size_t)imm_bytes > code_size) {
        raise_gp_ctx(ctx, 0);
        return false;
    }
    inst->imm_size = imm_bytes;
    uint64_t val = 0;
    for (int i = 0; i < imm_bytes; ++i) {
        val |= ((uint64_t)code[offset + (size_t)i]) << (i * 8);
    }
    if (sign_extend) {
        if (imm_bytes == 1)      val = (uint64_t)(int64_t)(int8_t)val;
        else if (imm_bytes == 2) val = (uint64_t)(int64_t)(int16_t)val;
        else if (imm_bytes == 4) val = (uint64_t)(int64_t)(int32_t)val;
    }
    inst->immediate = val;
    *io_offset = offset + (size_t)imm_bytes;
    return true;
}

inline void isa_finalize_ea(CPU_CONTEXT* ctx, DecodedInstruction* inst, size_t total_len) {
    inst->inst_size = (int)total_len;
    ctx->last_inst_size = (int)total_len;
    if (inst->has_modrm && ((inst->modrm >> 6) & 0x03u) != 3u) {
        inst->mem_address = get_effective_address(
            ctx, inst->modrm, &inst->sib, &inst->displacement, inst->address_size, inst->inst_size);
    }
}

inline void decode_modrm_shl(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset, bool has_lock_prefix) {
    if (has_lock_prefix) {
        raise_ud_ctx(ctx);
        return;
    }
    isa_parse_modrm_disp(ctx, code, code_size, offset, inst);
}

// ============================================================================
// 2. Unified ALU Engine (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP, TEST)
// ============================================================================

enum IsaAluKind : uint8_t {
    ISA_ALU_ADD  = 0,
    ISA_ALU_OR   = 1,
    ISA_ALU_ADC  = 2,
    ISA_ALU_SBB  = 3,
    ISA_ALU_AND  = 4,
    ISA_ALU_SUB  = 5,
    ISA_ALU_XOR  = 6,
    ISA_ALU_CMP  = 7,
    ISA_ALU_TEST = 8,
};

struct IsaAluAtomicCtx {
    uint64_t src;
    uint8_t  carry_in;
    IsaAluKind kind;
};

inline uint64_t isa_alu_atomic_cb(uint64_t cur, void* ud) {
    const IsaAluAtomicCtx* a = reinterpret_cast<const IsaAluAtomicCtx*>(ud);
    switch (a->kind) {
    case ISA_ALU_ADD: return cur + a->src;
    case ISA_ALU_OR:  return cur | a->src;
    case ISA_ALU_ADC: return cur + a->src + a->carry_in;
    case ISA_ALU_SBB: return cur - a->src - a->carry_in;
    case ISA_ALU_AND: return cur & a->src;
    case ISA_ALU_SUB: return cur - a->src;
    case ISA_ALU_XOR: return cur ^ a->src;
    default:          return cur;
    }
}

template <IsaAluKind Kind>
inline uint64_t isa_alu_compute_and_flags(CPU_CONTEXT* ctx, int width, uint64_t dst, uint64_t src) {
    const uint8_t cf = (ctx->rflags & RFLAGS_CF) ? 1u : 0u;
    if (Kind == ISA_ALU_ADD) {
        if (width == 8)  { uint16_t r = (uint16_t)(uint8_t)dst + (uint16_t)(uint8_t)src; update_flags_add8(ctx, (uint8_t)dst, (uint8_t)src, r); return (uint8_t)r; }
        if (width == 16) { uint32_t r = (uint32_t)(uint16_t)dst + (uint32_t)(uint16_t)src; update_flags_add16(ctx, (uint16_t)dst, (uint16_t)src, r); return (uint16_t)r; }
        if (width == 32) { uint64_t r = (uint64_t)(uint32_t)dst + (uint64_t)(uint32_t)src; update_flags_add32(ctx, (uint32_t)dst, (uint32_t)src, r); return (uint32_t)r; }
        uint64_t r = dst + src; update_flags_add64(ctx, dst, src, r); return r;
    }
    if (Kind == ISA_ALU_ADC) {
        if (width == 8)  { uint16_t r = (uint16_t)(uint8_t)dst + (uint16_t)(uint8_t)src + cf; update_flags_adc8(ctx, (uint8_t)dst, (uint8_t)src, cf, r); return (uint8_t)r; }
        if (width == 16) { uint32_t r = (uint32_t)(uint16_t)dst + (uint32_t)(uint16_t)src + cf; update_flags_adc16(ctx, (uint16_t)dst, (uint16_t)src, cf, r); return (uint16_t)r; }
        if (width == 32) { uint64_t r = (uint64_t)(uint32_t)dst + (uint64_t)(uint32_t)src + cf; update_flags_adc32(ctx, (uint32_t)dst, (uint32_t)src, cf, r); return (uint32_t)r; }
        uint64_t r = dst + src + cf; update_flags_adc64(ctx, dst, src, cf, r); return r;
    }
    if (Kind == ISA_ALU_SUB || Kind == ISA_ALU_CMP) {
        if (width == 8)  { uint16_t r = (uint16_t)(uint8_t)dst - (uint16_t)(uint8_t)src; update_flags_sub8(ctx, (uint8_t)dst, (uint8_t)src, r); return (uint8_t)r; }
        if (width == 16) { uint32_t r = (uint32_t)(uint16_t)dst - (uint32_t)(uint16_t)src; update_flags_sub16(ctx, (uint16_t)dst, (uint16_t)src, r); return (uint16_t)r; }
        if (width == 32) { uint64_t r = (uint64_t)(uint32_t)dst - (uint64_t)(uint32_t)src; update_flags_sub32(ctx, (uint32_t)dst, (uint32_t)src, r); return (uint32_t)r; }
        uint64_t r = dst - src; update_flags_sub64(ctx, dst, src, r); return r;
    }
    if (Kind == ISA_ALU_SBB) {
        if (width == 8)  { uint16_t r = (uint16_t)(uint8_t)dst - (uint16_t)(uint8_t)src - cf; update_flags_sbb8(ctx, (uint8_t)dst, (uint8_t)src, cf, r); return (uint8_t)r; }
        if (width == 16) { uint32_t r = (uint32_t)(uint16_t)dst - (uint32_t)(uint16_t)src - cf; update_flags_sbb16(ctx, (uint16_t)dst, (uint16_t)src, cf, r); return (uint16_t)r; }
        if (width == 32) { uint64_t r = (uint64_t)(uint32_t)dst - (uint64_t)(uint32_t)src - cf; update_flags_sbb32(ctx, (uint32_t)dst, (uint32_t)src, cf, r); return (uint32_t)r; }
        uint64_t r = dst - src - cf; update_flags_sbb64(ctx, dst, src, cf, r); return r;
    }
    uint64_t r = (Kind == ISA_ALU_OR) ? (dst | src) : (Kind == ISA_ALU_XOR) ? (dst ^ src) : (dst & src);
    if (width == 8)       update_flags_and8(ctx, (uint8_t)r);
    else if (width == 16) update_flags_and16(ctx, (uint16_t)r);
    else if (width == 32) update_flags_and32(ctx, (uint32_t)r);
    else                  update_flags_and64(ctx, r);
    return r & isa_width_mask(width);
}

template <IsaAluKind Kind>
inline DecodedInstruction isa_decode_alu_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
        return inst;
    }

    inst.opcode = code[offset++];
    inst.has_lock_prefix = has_lock;
    inst.address_size = cpu_decode_default_address_size(ctx);
    const int def_op = cpu_decode_default_operand_size(ctx);

    if (Kind == ISA_ALU_TEST) {
        if (has_lock) {
            raise_ud_ctx(ctx);
            return inst;
        }
        switch (inst.opcode) {
        case 0xA8:
            inst.operand_size = 8;
            if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return inst;
            break;
        case 0xA9:
            inst.operand_size = def_op;
            if (!isa_parse_imm(ctx, code, code_size, &offset, (def_op == 16) ? 2 : 4, def_op == 64, &inst)) return inst;
            break;
        case 0x84:
        case 0x85:
            inst.operand_size = (inst.opcode == 0x84) ? 8 : def_op;
            if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return inst;
            break;
        case 0xF6:
        case 0xF7: {
            inst.operand_size = (inst.opcode == 0xF6) ? 8 : def_op;
            if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return inst;
            const uint8_t reg_ext = (inst.modrm >> 3) & 0x07u;
            if (reg_ext != 0 && reg_ext != 1) {
                raise_ud_ctx(ctx);
                return inst;
            }
            const int ib = (inst.opcode == 0xF6) ? 1 : ((def_op == 16) ? 2 : 4);
            if (!isa_parse_imm(ctx, code, code_size, &offset, ib, def_op == 64 && inst.opcode == 0xF7, &inst)) return inst;
            break;
        }
        default:
            raise_ud_ctx(ctx);
            return inst;
        }
        isa_finalize_ea(ctx, &inst, offset);
        return inst;
    }

    // Standard 8 ALU opcodes: base = Kind * 8 (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38)
    const uint8_t base = (uint8_t)(Kind * 8u);
    if (inst.opcode == base + 4u) {
        if (has_lock) { raise_ud_ctx(ctx); return inst; }
        inst.operand_size = 8;
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return inst;
    }
    else if (inst.opcode == base + 5u) {
        if (has_lock) { raise_ud_ctx(ctx); return inst; }
        inst.operand_size = def_op;
        if (!isa_parse_imm(ctx, code, code_size, &offset, (def_op == 16) ? 2 : 4, def_op == 64, &inst)) return inst;
    }
    else if (inst.opcode >= base && inst.opcode <= base + 3u) {
        const bool is_byte = ((inst.opcode - base) & 1u) == 0;
        const bool dst_is_reg = ((inst.opcode - base) & 2u) != 0;
        inst.operand_size = is_byte ? 8 : def_op;
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return inst;
        if (has_lock && (Kind == ISA_ALU_CMP || dst_is_reg || ((inst.modrm >> 6) & 0x03u) == 3u)) {
            raise_ud_ctx(ctx);
            return inst;
        }
    }
    else if (inst.opcode == 0x80 || inst.opcode == 0x81 || inst.opcode == 0x82 || inst.opcode == 0x83) {
        if (inst.opcode == 0x82 && cpu_is_64bit_code(ctx)) {
            raise_ud_ctx(ctx);
            return inst;
        }
        inst.operand_size = (inst.opcode == 0x80 || inst.opcode == 0x82) ? 8 : def_op;
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return inst;
        if (((inst.modrm >> 3) & 0x07u) != (uint8_t)Kind) {
            raise_ud_ctx(ctx);
            return inst;
        }
        if (has_lock && (Kind == ISA_ALU_CMP || ((inst.modrm >> 6) & 0x03u) == 3u)) {
            raise_ud_ctx(ctx);
            return inst;
        }
        const int ib = (inst.opcode == 0x81) ? ((def_op == 16) ? 2 : 4) : 1;
        const bool sext = (inst.opcode == 0x83) || (inst.opcode == 0x81 && def_op == 64);
        if (!isa_parse_imm(ctx, code, code_size, &offset, ib, sext, &inst)) return inst;
    }
    else {
        raise_ud_ctx(ctx);
        return inst;
    }

    isa_finalize_ea(ctx, &inst, offset);
    return inst;
}

template <IsaAluKind Kind>
inline void isa_exec_alu_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    const int w = inst->operand_size;
    if (Kind == ISA_ALU_TEST) {
        if (inst->opcode == 0xA8 || inst->opcode == 0xA9) {
            uint64_t dst = isa_read_reg(ctx, REG_RAX, w);
            isa_alu_compute_and_flags<ISA_ALU_TEST>(ctx, w, dst, inst->immediate);
            return;
        }
        uint64_t dst = isa_read_rm(ctx, inst->modrm, inst->mem_address, w);
        if (cpu_has_exception(ctx)) return;
        uint64_t src = (inst->opcode == 0x84 || inst->opcode == 0x85)
            ? isa_read_reg(ctx, isa_reg_index(ctx, inst->modrm), w)
            : inst->immediate;
        isa_alu_compute_and_flags<ISA_ALU_TEST>(ctx, w, dst, src);
        return;
    }

    const uint8_t base = (uint8_t)(Kind * 8u);
    constexpr bool writes_result = (Kind != ISA_ALU_CMP);

    // AL/AX/EAX/RAX, imm
    if (inst->opcode == base + 4u || inst->opcode == base + 5u) {
        uint64_t dst = isa_read_reg(ctx, REG_RAX, w);
        uint64_t res = isa_alu_compute_and_flags<Kind>(ctx, w, dst, inst->immediate);
        if (writes_result) {
            isa_write_reg(ctx, REG_RAX, w, res);
        }
        return;
    }

    // reg, r/m
    if (inst->opcode == base + 2u || inst->opcode == base + 3u) {
        const int reg = isa_reg_index(ctx, inst->modrm);
        uint64_t src = isa_read_rm(ctx, inst->modrm, inst->mem_address, w);
        if (cpu_has_exception(ctx)) return;
        uint64_t dst = isa_read_reg(ctx, reg, w);
        uint64_t res = isa_alu_compute_and_flags<Kind>(ctx, w, dst, src);
        if (writes_result) {
            isa_write_reg(ctx, reg, w, res);
        }
        return;
    }

    // r/m, reg  OR  r/m, imm
    const bool is_rm_reg = (inst->opcode == base || inst->opcode == base + 1u);
    const uint64_t src = is_rm_reg
        ? isa_read_reg(ctx, isa_reg_index(ctx, inst->modrm), w)
        : inst->immediate;

    const bool is_mem = ((inst->modrm >> 6) & 0x03u) != 3u;
    if (writes_result && inst->has_lock_prefix && is_mem) {
        IsaAluAtomicCtx actx = { src, (uint8_t)((ctx->rflags & RFLAGS_CF) ? 1u : 0u), Kind };
        uint64_t old_val = 0;
        uint64_t new_val = 0;
        if (!cpu_atomic_rmw_memory(ctx, inst->mem_address, w, isa_alu_atomic_cb, &actx, &old_val, &new_val)) {
            return;
        }
        isa_alu_compute_and_flags<Kind>(ctx, w, old_val, src);
        return;
    }

    uint64_t dst = isa_read_rm(ctx, inst->modrm, inst->mem_address, w);
    if (cpu_has_exception(ctx)) return;
    const uint64_t saved_rflags = ctx->rflags;
    uint64_t res = isa_alu_compute_and_flags<Kind>(ctx, w, dst, src);
    if (writes_result) {
        isa_write_rm(ctx, inst->modrm, inst->mem_address, w, res);
        if (cpu_has_exception(ctx)) {
            ctx->rflags = saved_rflags;
        }
    }
}

template <IsaAluKind Kind>
inline void isa_exec_alu_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->cached.inst_size;
    if (!decoded_inst_needs_mem_recompute(&dec->cached)) {
        isa_exec_alu_with_decoded<Kind>(ctx, &dec->cached);
        return;
    }
    DecodedInstruction live = dec->cached;
    live.mem_address = get_effective_address(ctx, live.modrm, &live.sib, &live.displacement, live.address_size, live.inst_size);
    isa_exec_alu_with_decoded<Kind>(ctx, &live);
}

template <IsaAluKind Kind>
inline void isa_exec_alu(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = isa_decode_alu_instruction<Kind>(ctx, code, code_size);
    if (cpu_has_exception(ctx)) return;
    isa_exec_alu_with_decoded<Kind>(ctx, &inst);
}

// ============================================================================
// 3. Unified Shift / Rotate Engine (ROL, ROR, RCL, RCR, SHL, SHR, SAR)
// ============================================================================

enum IsaShiftKind : uint8_t {
    ISA_SHIFT_ROL = 0,
    ISA_SHIFT_ROR = 1,
    ISA_SHIFT_RCL = 2,
    ISA_SHIFT_RCR = 3,
    ISA_SHIFT_SHL = 4,
    ISA_SHIFT_SHR = 5,
    ISA_SHIFT_SAR = 7,
};

template <IsaShiftKind Kind>
inline DecodedInstruction isa_decode_shift_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);

    if (offset >= code_size) {
        raise_gp_ctx(ctx, 0);
        return inst;
    }
    if (has_lock) {
        raise_ud_ctx(ctx);
        return inst;
    }

    inst.opcode = code[offset++];
    inst.address_size = cpu_decode_default_address_size(ctx);
    const int def_op = cpu_decode_default_operand_size(ctx);

    switch (inst.opcode) {
    case 0xC0: case 0xD0: case 0xD2: inst.operand_size = 8; break;
    case 0xC1: case 0xD1: case 0xD3: inst.operand_size = def_op; break;
    default: raise_ud_ctx(ctx); return inst;
    }

    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return inst;
    const uint8_t ext = (inst.modrm >> 3) & 0x07u;
    if (Kind == ISA_SHIFT_SHL) {
        if (ext != 4 && ext != 6) { raise_ud_ctx(ctx); return inst; }
    }
    else if (ext != (uint8_t)Kind) {
        raise_ud_ctx(ctx);
        return inst;
    }

    if (inst.opcode == 0xC0 || inst.opcode == 0xC1) {
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return inst;
    }
    else if (inst.opcode == 0xD0 || inst.opcode == 0xD1) {
        inst.immediate = 1;
    }

    isa_finalize_ea(ctx, &inst, offset);
    return inst;
}

template <IsaShiftKind Kind>
inline void isa_exec_shift_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* inst) {
    const int w = inst->operand_size;
    const uint64_t mask = isa_width_mask(w);
    const uint64_t sign_bit = 1ULL << (w - 1);

    uint64_t val = isa_read_rm(ctx, inst->modrm, inst->mem_address, w) & mask;
    if (cpu_has_exception(ctx)) return;

    const uint8_t raw_cnt = (inst->opcode == 0xD2 || inst->opcode == 0xD3)
        ? (uint8_t)(ctx->regs[REG_RCX] & 0xFFu)
        : (uint8_t)(inst->immediate & 0xFFu);
    const uint32_t count = raw_cnt & ((w == 64) ? 0x3Fu : 0x1Fu);

    if (count == 0) {
        if (((inst->modrm >> 6) & 0x03u) == 3u && w == 32) {
            isa_write_rm(ctx, inst->modrm, inst->mem_address, 32, val);
        }
        return;
    }

    uint64_t res = val;
    bool new_cf = false;
    bool new_of = (ctx->rflags & RFLAGS_OF) != 0;

    if (Kind == ISA_SHIFT_SHL) {
        if (count <= (uint32_t)w) {
            new_cf = ((val >> (w - (int)count)) & 1ULL) != 0;
            res = (count == (uint32_t)w) ? 0ULL : ((val << count) & mask);
        }
        else {
            new_cf = false;
            res = 0;
        }
        if (count == 1) new_of = (((res & sign_bit) != 0) != new_cf);
    }
    else if (Kind == ISA_SHIFT_SHR) {
        if (count <= (uint32_t)w) {
            new_cf = ((val >> (count - 1)) & 1ULL) != 0;
            res = (count == (uint32_t)w) ? 0ULL : (val >> count);
        }
        else {
            new_cf = false;
            res = 0;
        }
        if (count == 1) new_of = (val & sign_bit) != 0;
    }
    else if (Kind == ISA_SHIFT_SAR) {
        const bool neg = (val & sign_bit) != 0;
        if (count >= (uint32_t)w) {
            new_cf = neg;
            res = neg ? mask : 0ULL;
        }
        else {
            new_cf = ((val >> (count - 1)) & 1ULL) != 0;
            res = (val >> count) | (neg ? (mask << (w - (int)count)) : 0ULL);
            res &= mask;
        }
        if (count == 1) new_of = false;
    }
    else if (Kind == ISA_SHIFT_ROL) {
        const uint32_t eff = count % (uint32_t)w;
        res = (eff != 0) ? (((val << eff) | (val >> ((uint32_t)w - eff))) & mask) : val;
        new_cf = (res & 1ULL) != 0;
        if (count == 1) new_of = (((res & sign_bit) != 0) != new_cf);
    }
    else if (Kind == ISA_SHIFT_ROR) {
        const uint32_t eff = count % (uint32_t)w;
        res = (eff != 0) ? (((val >> eff) | (val << ((uint32_t)w - eff))) & mask) : val;
        new_cf = (res & sign_bit) != 0;
        if (count == 1) new_of = (((res & sign_bit) != 0) != (((res >> (w - 2)) & 1ULL) != 0));
    }
    else if (Kind == ISA_SHIFT_RCL) {
        const uint32_t mod_c = (w == 8) ? (count % 9u) : (w == 16) ? (count % 17u) : count;
        bool cf = (ctx->rflags & RFLAGS_CF) != 0;
        res = val;
        for (uint32_t i = 0; i < mod_c; ++i) {
            bool msb = (res & sign_bit) != 0;
            res = ((res << 1) | (cf ? 1ULL : 0ULL)) & mask;
            cf = msb;
        }
        new_cf = cf;
        if (count == 1) new_of = (((res & sign_bit) != 0) != new_cf);
    }
    else if (Kind == ISA_SHIFT_RCR) {
        const uint32_t mod_c = (w == 8) ? (count % 9u) : (w == 16) ? (count % 17u) : count;
        bool cf = (ctx->rflags & RFLAGS_CF) != 0;
        if (count == 1) new_of = (((val & sign_bit) != 0) != cf);
        res = val;
        for (uint32_t i = 0; i < mod_c; ++i) {
            bool lsb = (res & 1ULL) != 0;
            res = (res >> 1) | (cf ? sign_bit : 0ULL);
            cf = lsb;
        }
        new_cf = cf;
    }

    isa_write_rm(ctx, inst->modrm, inst->mem_address, w, res);
    if (cpu_has_exception(ctx)) return;

    set_flag(ctx, RFLAGS_CF, new_cf);
    if (count == 1) {
        set_flag(ctx, RFLAGS_OF, new_of);
    }
    if (Kind == ISA_SHIFT_SHL || Kind == ISA_SHIFT_SHR || Kind == ISA_SHIFT_SAR) {
        set_flag(ctx, RFLAGS_SF, (res & sign_bit) != 0);
        set_flag(ctx, RFLAGS_ZF, res == 0);
        set_flag(ctx, RFLAGS_PF, calc_parity((uint8_t)res));
        set_flag(ctx, RFLAGS_AF, false);
    }
}

template <IsaShiftKind Kind>
inline void isa_exec_shift_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->cached.inst_size;
    if (!decoded_inst_needs_mem_recompute(&dec->cached)) {
        isa_exec_shift_with_decoded<Kind>(ctx, &dec->cached);
        return;
    }
    DecodedInstruction live = dec->cached;
    live.mem_address = get_effective_address(ctx, live.modrm, &live.sib, &live.displacement, live.address_size, live.inst_size);
    isa_exec_shift_with_decoded<Kind>(ctx, &live);
}

template <IsaShiftKind Kind>
inline void isa_exec_shift(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = isa_decode_shift_instruction<Kind>(ctx, code, code_size);
    if (cpu_has_exception(ctx)) return;
    isa_exec_shift_with_decoded<Kind>(ctx, &inst);
}

// ============================================================================
// 4. Unified BMI1 + BMI2 + LZCNT/TZCNT + ADX Engine
// ============================================================================

inline uint32_t isa_ctz64(uint64_t v, int width) {
    if (v == 0) return (uint32_t)width;
    uint32_t n = 0;
    while ((v & 1ULL) == 0) { v >>= 1; ++n; }
    return n;
}

inline uint32_t isa_clz64(uint64_t v, int width) {
    if (v == 0) return (uint32_t)width;
    uint32_t n = 0;
    uint64_t bit = 1ULL << (width - 1);
    while ((v & bit) == 0) { bit >>= 1; ++n; }
    return n;
}

inline uint64_t isa_pdep(uint64_t src, uint64_t mask, int width) {
    uint64_t res = 0;
    uint64_t k = 0;
    for (int i = 0; i < width; ++i) {
        if ((mask >> i) & 1ULL) {
            if ((src >> k) & 1ULL) res |= (1ULL << i);
            ++k;
        }
    }
    return res;
}

inline uint64_t isa_pext(uint64_t src, uint64_t mask, int width) {
    uint64_t res = 0;
    uint64_t k = 0;
    for (int i = 0; i < width; ++i) {
        if ((mask >> i) & 1ULL) {
            if ((src >> i) & 1ULL) res |= (1ULL << k);
            ++k;
        }
    }
    return res;
}

inline void isa_umul128(uint64_t a, uint64_t b, uint64_t* out_lo, uint64_t* out_hi) {
    *out_lo = cpueaxh_umul128(a, b, out_hi);
}

// Execute F3 0F BC (TZCNT) and F3 0F BD (LZCNT).
inline void execute_tzcnt_lzcnt(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 2 > code_size || code[offset] != 0x0F) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op2 = code[offset + 1];
    if (op2 != 0xBC && op2 != 0xBD) {
        raise_ud_ctx(ctx);
        return;
    }
    offset += 2;
    inst.opcode = op2;
    inst.operand_size = cpu_decode_default_operand_size(ctx);
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int w = inst.operand_size;
    const uint64_t src = isa_read_rm(ctx, inst.modrm, inst.mem_address, w) & isa_width_mask(w);
    if (cpu_has_exception(ctx)) return;
    const uint64_t res = (op2 == 0xBC) ? (uint64_t)isa_ctz64(src, w) : (uint64_t)isa_clz64(src, w);
    isa_write_reg(ctx, isa_reg_index(ctx, inst.modrm), w, res);
    set_flag(ctx, RFLAGS_CF, src == 0);
    set_flag(ctx, RFLAGS_ZF, res == 0);
}

// Execute 66 0F 38 F6 (ADCX) and F3 0F 38 F6 (ADOX).
inline void execute_adx(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock = false;
    const bool allow_rex = cpu_allows_rex_prefix(ctx);

    ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false;
    ctx->operand_size_override = ctx->address_size_override = false;
    bool has_66 = false, has_f2 = false, has_f3 = false;
    while (offset < code_size) {
        const uint8_t p = code[offset];
        if (p == 0x66) { ctx->operand_size_override = true; has_66 = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0x67) { ctx->address_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (allow_rex && p >= 0x40 && p <= 0x4F) {
            ctx->rex_present = true;
            ctx->rex_w = ((p >> 3) & 1) != 0;
            ctx->rex_r = ((p >> 2) & 1) != 0;
            ctx->rex_x = ((p >> 1) & 1) != 0;
            ctx->rex_b = (p & 1) != 0;
            offset++;
        }
        else if (p == 0xF0) { has_lock = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF2) { has_f2 = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF3) { has_f3 = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E ||
                 p == 0x64 || p == 0x65) { ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else break;
    }
    if (has_lock || has_f2 || (has_66 == has_f3) || offset + 3 > code_size ||
        code[offset] != 0x0F || code[offset + 1] != 0x38 || code[offset + 2] != 0xF6) {
        raise_ud_ctx(ctx);
        return;
    }
    const bool is_adcx = has_66;
    offset += 3;
    inst.operand_size = ctx->rex_w ? 64 : 32;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int w = inst.operand_size;
    const int dst_reg = isa_reg_index(ctx, inst.modrm);
    const uint64_t src = isa_read_rm(ctx, inst.modrm, inst.mem_address, w) & isa_width_mask(w);
    if (cpu_has_exception(ctx)) return;
    const uint64_t dst = isa_read_reg(ctx, dst_reg, w) & isa_width_mask(w);
    const uint64_t cin = is_adcx ? ((ctx->rflags & RFLAGS_CF) ? 1ULL : 0ULL)
                                 : ((ctx->rflags & RFLAGS_OF) ? 1ULL : 0ULL);

    uint64_t res = 0;
    bool cout = false;
    if (w == 32) {
        const uint64_t sum = dst + src + cin;
        res = (uint32_t)sum;
        cout = (sum >> 32) != 0;
    }
    else {
        const uint64_t s1 = dst + src;
        const bool c1 = s1 < dst;
        res = s1 + cin;
        cout = c1 || (res < s1);
    }
    isa_write_reg(ctx, dst_reg, w, res);
    set_flag(ctx, is_adcx ? RFLAGS_CF : RFLAGS_OF, cout);
}

// Execute VEX-encoded BMI1 / BMI2 scalar instructions (3-byte C4 VEX, L=0).
// Returns true if handled (or raised architectural fault), false if not a BMI op.
inline bool try_execute_vex_bmi(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t pfx_off = 0;
    int seg_ov = -1;
    bool addr_ov = false;
    cpu_scan_vex_pre_prefixes(code, code_size, &pfx_off, &seg_ov, &addr_ov);
    if (code_size < pfx_off + 5 || !cpu_is_vex_or_evex_at(ctx, code, code_size, pfx_off, 0xC4)) {
        return false;
    }
    const uint8_t b1 = code[pfx_off + 1];
    const uint8_t b2 = code[pfx_off + 2];
    const uint8_t map = b1 & 0x1Fu;
    const uint8_t pp  = b2 & 0x03u;
    const bool    L   = (b2 & 0x04u) != 0;
    const bool    W   = (b2 & 0x80u) != 0;
    const uint8_t opc = code[pfx_off + 3];

    // Check if (map, pp, opc) matches a BMI1/BMI2 scalar opcode.
    bool is_bmi = false;
    bool has_imm8 = false;
    if (map == 2u) { // 0F38
        if (opc == 0xF2 && pp == 0u) is_bmi = true; // ANDN
        else if (opc == 0xF3 && pp == 0u) is_bmi = true; // BLSR/BLSMSK/BLSI
        else if (opc == 0xF5 && (pp == 0u || pp == 2u || pp == 3u)) is_bmi = true; // BZHI / PEXT / PDEP
        else if (opc == 0xF6 && pp == 3u) is_bmi = true; // MULX
        else if (opc == 0xF7) is_bmi = true; // BEXTR (pp=0) / SHLX (pp=1) / SARX (pp=2) / SHRX (pp=3)
    }
    else if (map == 3u && opc == 0xF0 && pp == 3u) { // 0F3A F2 F0: RORX
        is_bmi = true;
        has_imm8 = true;
    }
    if (!is_bmi) {
        return false;
    }
    if (seg_ov >= 0) {
        ctx->segment_override = seg_ov;
    }
    if (L) {
        raise_ud_ctx(ctx);
        return true;
    }

    const bool is64 = cpu_is_64bit_code(ctx);
    const int raw_vvvv = (int)((~(b2 >> 3)) & 0x0Fu);
    if (!is64 && (raw_vvvv & 0x08) != 0) {
        raise_ud_ctx(ctx);
        return true;
    }
    ctx->rex_present = true;
    ctx->rex_w = is64 && W;
    ctx->rex_r = is64 && ((b1 & 0x80u) == 0);
    ctx->rex_x = is64 && ((b1 & 0x40u) == 0);
    ctx->rex_b = is64 && ((b1 & 0x20u) == 0);
    ctx->operand_size_override = false;
    ctx->address_size_override = addr_ov;

    const int w = (is64 && W) ? 64 : 32;
    const uint64_t mask = isa_width_mask(w);
    const uint64_t sign_bit = 1ULL << (w - 1);
    const int vvvv = is64 ? raw_vvvv : (raw_vvvv & 0x07);

    DecodedInstruction inst = {};
    inst.opcode = opc;
    inst.operand_size = w;
    inst.address_size = cpu_decode_default_address_size(ctx);
    size_t offset = pfx_off + 4;
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
    if (has_imm8) {
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return true;
    }
    isa_finalize_ea(ctx, &inst, offset);

    // Validate #UD encoding constraints BEFORE reading memory operands!
    if (map == 3u && vvvv != 0) {
        raise_ud_ctx(ctx);
        return true;
    }
    if (map == 2u && opc == 0xF3) {
        const uint8_t ext = (inst.modrm >> 3) & 0x07u;
        if (ext < 1u || ext > 3u) {
            raise_ud_ctx(ctx);
            return true;
        }
    }

    const int reg = isa_reg_index(ctx, inst.modrm);
    const uint64_t rm_val = isa_read_rm(ctx, inst.modrm, inst.mem_address, w) & mask;
    if (cpu_has_exception(ctx)) return true;
    const uint64_t v_val = isa_read_reg(ctx, vvvv, w) & mask;

    if (map == 3u) {
        // RORX r, r/m, imm8 (no flags)
        const uint32_t cnt = (uint32_t)(inst.immediate & (uint64_t)(w - 1));
        const uint64_t res = (cnt == 0) ? rm_val : (((rm_val >> cnt) | (rm_val << ((uint32_t)w - cnt))) & mask);
        isa_write_reg(ctx, reg, w, res);
        return true;
    }

    if (opc == 0xF2) {
        // ANDN r, v, r/m
        const uint64_t res = ((~v_val) & rm_val) & mask;
        isa_write_reg(ctx, reg, w, res);
        set_flag(ctx, RFLAGS_SF, (res & sign_bit) != 0);
        set_flag(ctx, RFLAGS_ZF, res == 0);
        set_flag(ctx, RFLAGS_CF, false);
        set_flag(ctx, RFLAGS_OF, false);
        return true;
    }

    if (opc == 0xF3) {
        const uint8_t ext = (inst.modrm >> 3) & 0x07u;
        uint64_t res = 0;
        if (ext == 1) { // BLSR v, r/m
            res = ((rm_val - 1ULL) & rm_val) & mask;
            set_flag(ctx, RFLAGS_CF, rm_val == 0);
            set_flag(ctx, RFLAGS_ZF, res == 0);
        }
        else if (ext == 2) { // BLSMSK v, r/m
            res = ((rm_val - 1ULL) ^ rm_val) & mask;
            set_flag(ctx, RFLAGS_CF, rm_val == 0);
            set_flag(ctx, RFLAGS_ZF, false);
        }
        else if (ext == 3) { // BLSI v, r/m
            res = ((0ULL - rm_val) & rm_val) & mask;
            set_flag(ctx, RFLAGS_CF, rm_val != 0);
            set_flag(ctx, RFLAGS_ZF, res == 0);
        }
        else {
            raise_ud_ctx(ctx);
            return true;
        }
        isa_write_reg(ctx, vvvv, w, res);
        set_flag(ctx, RFLAGS_SF, (res & sign_bit) != 0);
        set_flag(ctx, RFLAGS_OF, false);
        return true;
    }

    if (opc == 0xF5) {
        if (pp == 0u) { // BZHI r, r/m, v
            const uint32_t idx = (uint32_t)(v_val & 0xFFu);
            uint64_t res = rm_val;
            if (idx < (uint32_t)w) {
                res = rm_val & ((1ULL << idx) - 1ULL);
            }
            isa_write_reg(ctx, reg, w, res);
            set_flag(ctx, RFLAGS_SF, (res & sign_bit) != 0);
            set_flag(ctx, RFLAGS_ZF, res == 0);
            set_flag(ctx, RFLAGS_CF, idx >= (uint32_t)w);
            set_flag(ctx, RFLAGS_OF, false);
        }
        else if (pp == 2u) { // PEXT r, v, r/m (F3)
            isa_write_reg(ctx, reg, w, isa_pext(v_val, rm_val, w));
        }
        else { // PDEP r, v, r/m (F2)
            isa_write_reg(ctx, reg, w, isa_pdep(v_val, rm_val, w));
        }
        return true;
    }

    if (opc == 0xF6) {
        // MULX r_hi(reg), r_lo(vvvv), r/m  (RDX * r/m, no flags; if reg==vvvv, hi wins)
        const uint64_t rdx_val = isa_read_reg(ctx, REG_RDX, w) & mask;
        uint64_t lo = 0, hi = 0;
        if (w == 32) {
            const uint64_t prod = rdx_val * rm_val;
            lo = (uint32_t)prod;
            hi = (uint32_t)(prod >> 32);
        }
        else {
            isa_umul128(rdx_val, rm_val, &lo, &hi);
        }
        isa_write_reg(ctx, vvvv, w, lo);
        isa_write_reg(ctx, reg, w, hi);
        return true;
    }

    if (opc == 0xF7) {
        if (pp == 0u) { // BEXTR r, r/m, v
            const uint32_t start = (uint32_t)(v_val & 0xFFu);
            const uint32_t len   = (uint32_t)((v_val >> 8) & 0xFFu);
            uint64_t res = 0;
            if (start < (uint32_t)w && len > 0) {
                const uint64_t shifted = rm_val >> start;
                res = (len >= (uint32_t)w) ? shifted : (shifted & ((1ULL << len) - 1ULL));
            }
            isa_write_reg(ctx, reg, w, res);
            set_flag(ctx, RFLAGS_ZF, res == 0);
            set_flag(ctx, RFLAGS_CF, false);
            set_flag(ctx, RFLAGS_OF, false);
        }
        else {
            const uint32_t cnt = (uint32_t)(v_val & (uint64_t)(w - 1));
            uint64_t res = rm_val;
            if (pp == 1u) { // SHLX (66)
                res = (rm_val << cnt) & mask;
            }
            else if (pp == 3u) { // SHRX (F2)
                res = rm_val >> cnt;
            }
            else { // SARX (F3)
                const bool neg = (rm_val & sign_bit) != 0;
                res = (cnt == 0) ? rm_val : (((rm_val >> cnt) | (neg ? (mask << (w - (int)cnt)) : 0ULL)) & mask);
            }
            isa_write_reg(ctx, reg, w, res);
        }
        return true;
    }

    return false;
}

// ============================================================================
// 5. Drop-in Entry Points Replacing Legacy 16 ALU/Shift Headers
// ============================================================================

#define CPUEAXH_DEFINE_ALU_ENTRYPOINTS(name, kind) \
    inline DecodedInstruction decode_##name##_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) { \
        return isa_decode_alu_instruction<kind>(ctx, code, code_size); \
    } \
    inline void execute_##name(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) { \
        isa_exec_alu<kind>(ctx, code, code_size); \
    } \
    inline void execute_##name##_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) { \
        isa_exec_alu_fast<kind>(ctx, dec); \
    }

CPUEAXH_DEFINE_ALU_ENTRYPOINTS(add,  ISA_ALU_ADD)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(or,   ISA_ALU_OR)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(adc,  ISA_ALU_ADC)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(sbb,  ISA_ALU_SBB)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(and,  ISA_ALU_AND)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(sub,  ISA_ALU_SUB)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(xor,  ISA_ALU_XOR)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(cmp,  ISA_ALU_CMP)
CPUEAXH_DEFINE_ALU_ENTRYPOINTS(test, ISA_ALU_TEST)
#undef CPUEAXH_DEFINE_ALU_ENTRYPOINTS

#define CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(name, kind) \
    inline DecodedInstruction decode_##name##_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) { \
        return isa_decode_shift_instruction<kind>(ctx, code, code_size); \
    } \
    inline void execute_##name(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) { \
        isa_exec_shift<kind>(ctx, code, code_size); \
    } \
    inline void execute_##name##_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) { \
        isa_exec_shift_fast<kind>(ctx, dec); \
    }

CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(rol, ISA_SHIFT_ROL)
CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(ror, ISA_SHIFT_ROR)
CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(rcl, ISA_SHIFT_RCL)
CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(rcr, ISA_SHIFT_RCR)
CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(shl, ISA_SHIFT_SHL)
CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(shr, ISA_SHIFT_SHR)
CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS(sar, ISA_SHIFT_SAR)
#undef CPUEAXH_DEFINE_SHIFT_ENTRYPOINTS

// ============================================================================
// 6. System-Query, FSGSBASE, Cache-Control & Legacy 32-bit Compat Misc Ops
// ============================================================================

// Execute F3 0F AE /0..3 (RDFSBASE, RDGSBASE, WRFSBASE, WRGSBASE).
inline void execute_fsgsbase(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || !cpu_is_64bit_code(ctx) || offset + 3 > code_size ||
        code[offset] != 0x0F || code[offset + 1] != 0xAE) {
        raise_ud_ctx(ctx);
        return;
    }
    if ((ctx->control_regs[REG_CR4] & (1ULL << 16)) == 0) {
        raise_ud_ctx(ctx);
        return;
    }
    int leaf0[4] = {};
    cpueaxh_host_cpuidex(leaf0, 0, 0);
    if (leaf0[0] < 7) {
        raise_ud_ctx(ctx);
        return;
    }
    int leaf7[4] = {};
    cpueaxh_host_cpuidex(leaf7, 7, 0);
    if ((leaf7[1] & (1 << 0)) == 0) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t modrm = code[offset + 2];
    if (((modrm >> 6) & 3u) != 3u) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t reg = (modrm >> 3) & 7u;
    const int rm = isa_rm_index(ctx, modrm);
    const int w = ctx->rex_w ? 64 : 32;
    ctx->last_inst_size = (int)(offset + 3);

    switch (reg) {
    case 0: isa_write_reg(ctx, rm, w, ctx->fs.descriptor.base); return; // RDFSBASE
    case 1: isa_write_reg(ctx, rm, w, ctx->gs.descriptor.base); return; // RDGSBASE
    case 2: { // WRFSBASE
        const uint64_t val = isa_read_reg(ctx, rm, w);
        if (w == 64 && !cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
        ctx->fs.descriptor.base = val;
        return;
    }
    case 3: { // WRGSBASE
        const uint64_t val = isa_read_reg(ctx, rm, w);
        if (w == 64 && !cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
        ctx->gs.descriptor.base = val;
        return;
    }
    default: raise_ud_ctx(ctx); return;
    }
}

// Execute SGDT (0F 01 /0), SIDT (0F 01 /1), SMSW (0F 01 /4), SLDT (0F 00 /0).
inline void execute_sys_store_desc(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 2 > code_size || code[offset] != 0x0F) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op2 = code[offset + 1];
    offset += 2;
    DecodedInstruction inst = {};
    inst.opcode = op2;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const uint8_t mod = (inst.modrm >> 6) & 3u;
    const uint8_t reg = (inst.modrm >> 3) & 7u;
    if (op2 == 0x00 && reg == 0) { // SLDT r/m16 (or r32/r64 zero-ext)
        const int w = (mod == 3) ? cpu_decode_default_operand_size(ctx) : 16;
        isa_write_rm(ctx, inst.modrm, inst.mem_address, w, (uint64_t)ctx->ldtr_selector);
        return;
    }
    if (op2 == 0x01 && reg == 4) { // SMSW r/m16 (or r32/r64)
        const int w = (mod == 3) ? cpu_decode_default_operand_size(ctx) : 16;
        isa_write_rm(ctx, inst.modrm, inst.mem_address, w, ctx->control_regs[REG_CR0] & 0xFFFFULL);
        return;
    }
    if (op2 == 0x01 && (reg == 0 || reg == 1) && mod != 3) { // SGDT / SIDT m
        const uint16_t lim = (reg == 0) ? ctx->gdtr_limit : ctx->idtr_limit;
        const uint64_t base = (reg == 0) ? ctx->gdtr_base : ctx->idtr_base;
        uint8_t buf[10];
        cpu_store_u16_le(buf, lim);
        if (cpu_is_64bit_code(ctx)) {
            cpu_store_u64_le(buf + 2, base);
            cpu_write_linear_bytes(ctx, inst.mem_address, buf, 10, base);
        }
        else {
            cpu_store_u32_le(buf + 2, (uint32_t)base);
            cpu_write_linear_bytes(ctx, inst.mem_address, buf, 6, (uint32_t)base);
        }
        return;
    }
    raise_ud_ctx(ctx);
}

// Execute standalone FWAIT (0x9B) or INT1/ICEBP (0xF1) or 32-bit compat BCD/SALC/INTO.
inline void execute_misc_legacy(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset >= code_size) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t opc = code[offset++];
    ctx->last_inst_size = (int)offset;

    if (opc == 0x9B) return; // standalone FWAIT -> NOP
    if (opc == 0xF1) { cpu_raise_exception(ctx, CPU_EXCEPTION_DB, 0); return; } // INT1 / ICEBP

    if (cpu_is_64bit_code(ctx)) {
        raise_ud_ctx(ctx);
        return;
    }

    // 32-bit compatibility mode legacy instructions
    uint8_t al = (uint8_t)(ctx->regs[REG_RAX] & 0xFFu);
    uint8_t ah = (uint8_t)((ctx->regs[REG_RAX] >> 8) & 0xFFu);
    if (opc == 0xD6) { // SALC
        set_reg8(ctx, REG_RAX, (ctx->rflags & RFLAGS_CF) ? 0xFFu : 0x00u);
        return;
    }
    if (opc == 0xCE) { // INTO
        if (ctx->rflags & RFLAGS_OF) cpu_raise_exception(ctx, CPU_EXCEPTION_OF, 0);
        return;
    }
    if (opc == 0x27 || opc == 0x2F) { // DAA / DAS
        const uint8_t old_al = al;
        const bool old_cf = (ctx->rflags & RFLAGS_CF) != 0;
        const bool old_af = (ctx->rflags & RFLAGS_AF) != 0;
        bool new_cf = false;
        bool new_af = false;
        if (((al & 0x0Fu) > 9u) || old_af) {
            uint16_t t = (opc == 0x27) ? ((uint16_t)al + 6u) : ((uint16_t)al - 6u);
            al = (uint8_t)t;
            new_cf = old_cf || (t > 0xFFu);
            new_af = true;
        }
        if ((old_al > 0x99u) || old_cf) {
            al = (opc == 0x27) ? (uint8_t)(al + 0x60u) : (uint8_t)(al - 0x60u);
            new_cf = true;
        }
        set_reg8(ctx, REG_RAX, al);
        set_flag(ctx, RFLAGS_CF, new_cf);
        set_flag(ctx, RFLAGS_AF, new_af);
        set_flag(ctx, RFLAGS_SF, (al & 0x80u) != 0);
        set_flag(ctx, RFLAGS_ZF, al == 0);
        set_flag(ctx, RFLAGS_PF, calc_parity(al));
        return;
    }
    if (opc == 0x37 || opc == 0x3F) { // AAA / AAS
        const bool old_af = (ctx->rflags & RFLAGS_AF) != 0;
        if (((al & 0x0Fu) > 9u) || old_af) {
            uint16_t ax = (uint16_t)(ctx->regs[REG_RAX] & 0xFFFFu);
            ax = (opc == 0x37) ? (uint16_t)(ax + 0x0106u) : (uint16_t)(ax - 0x0106u);
            ax &= 0xFF0Fu;
            set_reg16(ctx, REG_RAX, ax);
            set_flag(ctx, RFLAGS_AF, true);
            set_flag(ctx, RFLAGS_CF, true);
        }
        else {
            set_reg8(ctx, REG_RAX, al & 0x0Fu);
            set_flag(ctx, RFLAGS_AF, false);
            set_flag(ctx, RFLAGS_CF, false);
        }
        return;
    }
    if (opc == 0xD4 || opc == 0xD5) { // AAM / AAD imm8
        if (offset >= code_size) { raise_gp_ctx(ctx, 0); return; }
        const uint8_t base = code[offset++];
        ctx->last_inst_size = (int)offset;
        if (opc == 0xD4) {
            if (base == 0) { cpu_raise_exception(ctx, CPU_EXCEPTION_DE, 0); return; }
            ah = al / base;
            al = al % base;
        }
        else {
            al = (uint8_t)(al + ah * base);
            ah = 0;
        }
        set_reg16(ctx, REG_RAX, (uint16_t)(((uint16_t)ah << 8) | al));
        set_flag(ctx, RFLAGS_SF, (al & 0x80u) != 0);
        set_flag(ctx, RFLAGS_ZF, al == 0);
        set_flag(ctx, RFLAGS_PF, calc_parity(al));
        return;
    }
    raise_ud_ctx(ctx);
}
