// instrusments/sse_state.hpp - LDMXCSR/STMXCSR/fence/CLFLUSH implementation

static void decode_sse_state_modrm(CPU_CONTEXT* ctx, DecodedInstruction* inst, uint8_t* code, size_t code_size, size_t* offset) {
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
        for (int index = 0; index < inst->disp_size; index++) {
            inst->displacement |= ((int32_t)code[(*offset)++]) << (index * 8);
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

DecodedInstruction decode_sse_state_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;
    bool has_66_prefix = false;
    bool has_rep_prefix = false;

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
            has_66_prefix = true;
            ctx->operand_size_override = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (prefix == 0xF2 || prefix == 0xF3) {
            has_rep_prefix = true;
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
    if (inst.opcode != 0xAE) {
        raise_ud_ctx(ctx);
    }

    if (has_lock_prefix || has_rep_prefix) {
        raise_ud_ctx(ctx);
    }

    if (ctx->cs.descriptor.long_mode) {
        inst.address_size = ctx->address_size_override ? 32 : 64;
    }
    else {
        inst.address_size = ctx->address_size_override ? 16 : 32;
    }

    decode_sse_state_modrm(ctx, &inst, code, code_size, &offset);

    uint8_t mod = (inst.modrm >> 6) & 0x03;
    uint8_t reg = (inst.modrm >> 3) & 0x07;
    if (has_66_prefix) {
        // 66 0F AE /6 (mod != 3) = CLWB m8; 66 0F AE /7 (mod != 3) = CLFLUSHOPT m8.
        if (mod == 3 || (reg != 6 && reg != 7)) {
            raise_ud_ctx(ctx);
        }
    }
    else if (reg <= 4) {
        // /0 FXSAVE, /1 FXRSTOR, /2 LDMXCSR, /3 STMXCSR, /4 XSAVE: all require memory operand
        if (mod == 3) {
            raise_ud_ctx(ctx);
        }
    }
    // /5: mod==3 is LFENCE (0xE8..0xEF), mod!=3 is XRSTOR m
    // /6: mod==3 is MFENCE (0xF0..0xF7), mod!=3 is XSAVEOPT m
    // /7: mod==3 is SFENCE (0xF8..0xFF), mod!=3 is CLFLUSH m8

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

static void sse_state_validate_mxcsr(CPU_CONTEXT* ctx, uint32_t value) {
    if ((value & 0xFFFF0000U) != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }
}

static void sse_state_validate_fx_area(CPU_CONTEXT* ctx, uint64_t address) {
    if ((address & 0x0FULL) != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }
}

static constexpr size_t kSseStateFxImageSize = 0x1A0;

static uint8_t sse_state_abridged_ftw(uint16_t full_tag_word) {
    uint8_t abridged = 0;
    for (int i = 0; i < 8; ++i) {
        if (((full_tag_word >> (i * 2)) & 0x3u) != 0x3u) {
            abridged |= (uint8_t)(1u << i);
        }
    }
    return abridged;
}

static uint16_t sse_state_expand_ftw(uint8_t abridged) {
    uint16_t full = 0;
    for (int i = 0; i < 8; ++i) {
        const uint16_t tag = ((abridged >> i) & 1u) ? 0x0u : 0x3u;
        full |= (uint16_t)(tag << (i * 2));
    }
    return full;
}

static void sse_state_pack_f80(double v, uint64_t* out_mant, uint16_t* out_sexp) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &v, 8);
    const uint16_t sign = (uint16_t)((bits >> 63) << 15);
    const int exp64 = (int)((bits >> 52) & 0x7FFu);
    const uint64_t frac = bits & 0x000FFFFFFFFFFFFFULL;
    if (exp64 == 0 && frac == 0) {
        *out_mant = 0;
        *out_sexp = sign;
    }
    else if (exp64 == 0) {
        // Subnormal double: normalize significand for 80-bit extended representation.
        uint64_t f = frac;
        int e = -1022;
        while ((f & 0x0010000000000000ULL) == 0) {
            f <<= 1;
            --e;
        }
        *out_mant = f << 11;
        *out_sexp = (uint16_t)(sign | (uint16_t)(e + 16383));
    }
    else if (exp64 == 0x7FF) {
        *out_mant = 0x8000000000000000ULL | (frac << 11);
        *out_sexp = (uint16_t)(sign | 0x7FFFu);
    }
    else {
        *out_mant = 0x8000000000000000ULL | (frac << 11);
        *out_sexp = (uint16_t)(sign | (uint16_t)(exp64 - 1023 + 16383));
    }
}

static double sse_state_unpack_f80(uint64_t mant, uint16_t sexp) {
    const uint64_t sign = ((uint64_t)(sexp >> 15)) << 63;
    const int exp80 = (int)(sexp & 0x7FFFu);
    if (exp80 == 0 && mant == 0) {
        double d = 0.0;
        CPUEAXH_MEMCPY(&d, &sign, 8);
        return d;
    }
    if (exp80 == 0x7FFF) {
        uint64_t out = sign | 0x7FF0000000000000ULL | (((mant & 0x7FFFFFFFFFFFFFFFULL) != 0) ? 0x0008000000000000ULL : 0ULL);
        double d = 0.0;
        CPUEAXH_MEMCPY(&d, &out, 8);
        return d;
    }
    const int exp64 = exp80 - 16383 + 1023;
    if (exp64 <= 0) {
        const int shift = 1 - exp64;
        uint64_t out = sign;
        if (shift <= 53) {
            const int rshift = 11 + shift;
            uint64_t frac = 0;
            if (rshift == 64) {
                frac = (mant > 0x8000000000000000ULL) ? 1ULL : 0ULL;
            }
            else {
                frac = mant >> rshift;
                const uint64_t rem = mant & ((1ULL << rshift) - 1ULL);
                const uint64_t half = 1ULL << (rshift - 1);
                if (rem > half || (rem == half && (frac & 1ULL) != 0ULL)) {
                    frac++;
                }
            }
            out |= frac;
        }
        double d = 0.0;
        CPUEAXH_MEMCPY(&d, &out, 8);
        return d;
    }
    if (exp64 >= 2047) {
        uint64_t out = sign | 0x7FF0000000000000ULL;
        double d = 0.0;
        CPUEAXH_MEMCPY(&d, &out, 8);
        return d;
    }
    const uint64_t frac = (mant >> 11) & 0x000FFFFFFFFFFFFFULL;
    uint64_t out = sign | ((uint64_t)exp64 << 52) | frac;
    double d = 0.0;
    CPUEAXH_MEMCPY(&d, &out, 8);
    return d;
}

static uint16_t sse_state_classify_f80_tag(double val) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &val, 8);
    const uint32_t exp = (uint32_t)((bits >> 52) & 0x7FFu);
    const uint64_t frac = bits & 0x000FFFFFFFFFFFFFULL;
    if (exp == 0u) return (frac == 0ULL) ? 1u : 2u;
    if (exp == 0x7FFu) return 2u;
    return 0u;
}

static void sse_state_pack_fxsave(CPU_CONTEXT* ctx, uint8_t bytes[kSseStateFxImageSize]) {
    cpu_store_u16_le(bytes + 0x00, ctx->x87_control_word);
    cpu_store_u16_le(bytes + 0x02, ctx->x87_status_word);
    bytes[0x04] = sse_state_abridged_ftw(ctx->x87_tag_word);
    bytes[0x05] = 0x00U;
    cpu_store_u16_le(bytes + 0x06, ctx->x87_last_opcode);
    cpu_store_u64_le(bytes + 0x08, ctx->x87_instruction_pointer);
    cpu_store_u64_le(bytes + 0x10, ctx->x87_data_pointer);
    cpu_store_u32_le(bytes + 0x18, ctx->mxcsr & 0x0000FFFFU);
    cpu_store_u32_le(bytes + 0x1C, 0x0000FFFFU);

    const int top = (int)((ctx->x87_status_word >> 11) & 7u);
    for (int index = 0; index < 8; ++index) {
        const size_t register_offset = 0x20 + static_cast<size_t>(index) * 0x10;
        const int phys = (top + index) & 7;
        if (ctx->x87_mmx_active) {
            cpu_store_u64_le(bytes + register_offset, ctx->mm[index]);
            cpu_store_u64_le(bytes + register_offset + 0x08, 0xFFFFULL);
        }
        else if (((ctx->x87_tag_word >> (phys * 2)) & 3u) != 3u) {
            uint64_t mant = 0;
            uint16_t sexp = 0;
            sse_state_pack_f80(ctx->x87_st[phys], &mant, &sexp);
            cpu_store_u64_le(bytes + register_offset, mant);
            cpu_store_u64_le(bytes + register_offset + 0x08, (uint64_t)sexp);
        }
        else {
            cpu_store_u64_le(bytes + register_offset, ctx->mm[index]);
            cpu_store_u64_le(bytes + register_offset + 0x08, 0);
        }
    }

    const int vec_regs = cpu_is_64bit_code(ctx) ? 16 : 8;
    for (int index = 0; index < vec_regs; ++index) {
        const XMMRegister value = get_xmm128(ctx, index);
        const size_t register_offset = 0xA0 + static_cast<size_t>(index) * 0x10;
        cpu_store_u64_le(bytes + register_offset, value.low);
        cpu_store_u64_le(bytes + register_offset + 0x08, value.high);
    }
}

static void sse_state_notify_fxsave_write_hooks(CPU_CONTEXT* ctx, uint64_t address, const uint8_t bytes[kSseStateFxImageSize]) {
    if (!cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_WRITE)) {
        return;
    }

    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x00, 2, cpu_load_u16_le(bytes + 0x00));
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x02, 2, cpu_load_u16_le(bytes + 0x02));
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x04, 1, bytes[0x04]);
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x05, 1, bytes[0x05]);
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x06, 2, cpu_load_u16_le(bytes + 0x06));
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x08, 8, cpu_load_u64_le(bytes + 0x08));
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x10, 8, cpu_load_u64_le(bytes + 0x10));
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x18, 4, cpu_load_u32_le(bytes + 0x18));
    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, address + 0x1C, 4, cpu_load_u32_le(bytes + 0x1C));

    for (int index = 0; index < 8; ++index) {
        const uint64_t register_address = address + 0x20 + static_cast<uint64_t>(index) * 0x10;
        const size_t register_offset = 0x20 + static_cast<size_t>(index) * 0x10;
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, register_address, 8, cpu_load_u64_le(bytes + register_offset));
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, register_address + 0x08, 8, cpu_load_u64_le(bytes + register_offset + 0x08));
    }

    for (int index = 0; index < 16; ++index) {
        const uint64_t register_address = address + 0xA0 + static_cast<uint64_t>(index) * 0x10;
        const size_t register_offset = 0xA0 + static_cast<size_t>(index) * 0x10;
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, register_address, 8, cpu_load_u64_le(bytes + register_offset));
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, register_address + 0x08, 8, cpu_load_u64_le(bytes + register_offset + 0x08));
    }
}

static void sse_state_notify_fxrstor_read_hooks(CPU_CONTEXT* ctx, uint64_t address, const uint8_t bytes[kSseStateFxImageSize]) {
    if (!cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_READ)) {
        return;
    }

    for (int index = 0; index < 8; ++index) {
        const uint64_t register_address = address + 0x20 + static_cast<uint64_t>(index) * 0x10;
        const size_t register_offset = 0x20 + static_cast<size_t>(index) * 0x10;
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_READ, register_address, 8, cpu_load_u64_le(bytes + register_offset));
    }
    for (int index = 0; index < 16; ++index) {
        const uint64_t register_address = address + 0xA0 + static_cast<uint64_t>(index) * 0x10;
        const size_t register_offset = 0xA0 + static_cast<size_t>(index) * 0x10;
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_READ, register_address, 8, cpu_load_u64_le(bytes + register_offset));
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_READ, register_address + 0x08, 8, cpu_load_u64_le(bytes + register_offset + 0x08));
    }
}

static void sse_state_write_fxsave(CPU_CONTEXT* ctx, uint64_t address) {
    sse_state_validate_fx_area(ctx, address);
    if (cpu_has_exception(ctx)) {
        return;
    }

    uint8_t bytes[kSseStateFxImageSize] = {};
    uint8_t* byte_ptrs[kSseStateFxImageSize] = {};
    const size_t write_size = cpu_is_64bit_code(ctx) ? kSseStateFxImageSize : 0x120u;
    sse_state_pack_fxsave(ctx, bytes);
    if (!cpu_resolve_linear_write_byte_ptrs(ctx, address, write_size, byte_ptrs, cpu_load_u16_le(bytes))) {
        return;
    }
    sse_state_notify_fxsave_write_hooks(ctx, address, bytes);
    cpu_commit_linear_write_bytes(bytes, write_size, byte_ptrs);
    mm_notify_guest_write(ctx->mem_mgr, address, write_size);
}

static void sse_state_read_fxrstor(CPU_CONTEXT* ctx, uint64_t address) {
    sse_state_validate_fx_area(ctx, address);
    if (cpu_has_exception(ctx)) {
        return;
    }

    uint8_t bytes[kSseStateFxImageSize] = {};
    if (!cpu_read_linear_bytes_large(ctx, address, bytes, sizeof(bytes))) {
        return;
    }
    if (cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_READ)) {
        cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_READ, address + 0x18, 4, cpu_load_u32_le(bytes + 0x18));
    }

    const uint32_t Mxcsr = cpu_load_u32_le(bytes + 0x18);
    sse_state_validate_mxcsr(ctx, Mxcsr);
    if (cpu_has_exception(ctx)) {
        return;
    }

    sse_state_notify_fxrstor_read_hooks(ctx, address, bytes);
    ctx->x87_control_word = cpu_load_u16_le(bytes + 0x00);
    ctx->x87_status_word = cpu_load_u16_le(bytes + 0x02);
    const uint8_t ftw_ab = bytes[0x04];
    ctx->x87_last_opcode = cpu_load_u16_le(bytes + 0x06) & 0x07FFu;
    ctx->x87_instruction_pointer = cpu_load_u64_le(bytes + 0x08);
    ctx->x87_data_pointer = cpu_load_u64_le(bytes + 0x10);
    ctx->mxcsr = Mxcsr & 0x0000FFFFU;
    const int top = (int)((ctx->x87_status_word >> 11) & 7u);
    uint16_t full_ftw = 0xFFFFU;
    bool all_mmx_exp = (ftw_ab == 0xFFu && top == 0);
    for (int index = 0; index < 8; ++index) {
        const size_t register_offset = 0x20 + static_cast<size_t>(index) * 0x10;
        const uint64_t mant = cpu_load_u64_le(bytes + register_offset);
        const uint16_t sexp = cpu_load_u16_le(bytes + register_offset + 0x08);
        if (sexp != 0xFFFFu) all_mmx_exp = false;
        ctx->mm[index] = mant;
        const int phys = (top + index) & 7;
        const double val = sse_state_unpack_f80(mant, sexp);
        ctx->x87_st[phys] = val;
        if ((ftw_ab & (1u << phys)) != 0) {
            const uint16_t tag = sse_state_classify_f80_tag(val);
            full_ftw = (uint16_t)((full_ftw & ~(3u << (phys * 2))) | ((tag & 3u) << (phys * 2)));
        }
    }
    ctx->x87_tag_word = all_mmx_exp ? 0u : full_ftw;
    ctx->x87_mmx_active = all_mmx_exp ? 1 : 0;

    const int vec_regs = cpu_is_64bit_code(ctx) ? 16 : 8;
    for (int index = 0; index < vec_regs; ++index) {
        XMMRegister value = {};
        const size_t register_offset = 0xA0 + static_cast<size_t>(index) * 0x10;
        value.low = cpu_load_u64_le(bytes + register_offset);
        value.high = cpu_load_u64_le(bytes + register_offset + 0x08);
        set_xmm128(ctx, index, value);
    }
}

static inline bool sse_state_check_osxsave(CPU_CONTEXT* ctx, uint64_t* out_xcr0) {
    int leaf1[4] = {};
    cpueaxh_host_cpuidex(leaf1, 1, 0);
    if ((leaf1[2] & ((1 << 26) | (1 << 27))) != ((1 << 26) | (1 << 27)) ||
        (ctx->control_regs[REG_CR4] & (1ULL << 18)) == 0) {
        raise_ud_ctx(ctx);
        return false;
    }
    *out_xcr0 = cpueaxh_host_xgetbv(0) & 0x7ULL;
    return true;
}

static inline bool sse_state_host_has_leaf_d1_bit(int bit) {
    int d1[4] = {};
    cpueaxh_host_cpuidex(d1, 0x0D, 1);
    return (d1[0] & (1 << bit)) != 0;
}

static inline bool sse_state_host_has_leaf7_ebx_bit(int bit) {
    int l0[4] = {};
    cpueaxh_host_cpuidex(l0, 0, 0);
    if (l0[0] < 7) return false;
    int l7[4] = {};
    cpueaxh_host_cpuidex(l7, 7, 0);
    return (l7[1] & (1 << bit)) != 0;
}

static inline bool sse_state_precheck_write_range(CPU_CONTEXT* ctx, uint64_t address, size_t total_bytes) {
    uint8_t* ptr = NULL;
    if (cpu_resolve_memory_access(ctx, address, MM_PROT_WRITE, &ptr, address, 8, 0) != MM_ACCESS_OK) {
        return false;
    }
    const uint64_t last_addr = address + total_bytes - 1ULL;
    if ((last_addr & CPUEAXH_PAGE_MASK) != (address & CPUEAXH_PAGE_MASK)) {
        const uint64_t page2 = last_addr & CPUEAXH_PAGE_MASK;
        if (cpu_resolve_memory_access(ctx, page2, MM_PROT_WRITE, &ptr, page2, 8, 0) != MM_ACCESS_OK) {
            return false;
        }
    }
    return true;
}

static inline void sse_state_execute_xsave_common(CPU_CONTEXT* ctx, uint64_t address, bool compacted) {
    uint64_t xcr0 = 0;
    if (!sse_state_check_osxsave(ctx, &xcr0)) {
        return;
    }
    if ((address & 0x3FULL) != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }
    const uint64_t edx_eax = ((uint64_t)get_reg32(ctx, REG_RDX) << 32) | (uint64_t)get_reg32(ctx, REG_RAX);
    const uint64_t rfbm = xcr0 & edx_eax;
    const size_t total_size = ((rfbm & 0x4ULL) != 0) ? 0x340u : 0x240u;

    uint64_t old_xstate_bv = 0;
    if (!compacted) {
        old_xstate_bv = read_memory_qword(ctx, address + 0x200ULL);
        if (cpu_has_exception(ctx)) return;
    }
    if (!sse_state_precheck_write_range(ctx, address, total_size)) {
        return;
    }

    const int vec_regs = cpu_is_64bit_code(ctx) ? 16 : 8;

    if ((rfbm & 0x1ULL) != 0) {
        uint8_t ftw_abridged = 0;
        for (int r = 0; r < 8; ++r) {
            if (((ctx->x87_tag_word >> (r * 2)) & 3u) != 3u) {
                ftw_abridged |= (uint8_t)(1u << r);
            }
        }
        write_memory_word(ctx, address + 0x00ULL, ctx->x87_control_word);
        write_memory_word(ctx, address + 0x02ULL, ctx->x87_status_word);
        write_memory_byte(ctx, address + 0x04ULL, ftw_abridged);
        write_memory_byte(ctx, address + 0x05ULL, 0u);
        write_memory_word(ctx, address + 0x06ULL, ctx->x87_last_opcode);
        write_memory_qword(ctx, address + 0x08ULL, ctx->x87_instruction_pointer);
        write_memory_qword(ctx, address + 0x10ULL, ctx->x87_data_pointer);
        const int top = (int)((ctx->x87_status_word >> 11) & 7u);
        for (int i = 0; i < 8; ++i) {
            const int phys = (top + i) & 7;
            if (ctx->x87_mmx_active) {
                write_memory_qword(ctx, address + 0x20ULL + (uint64_t)i * 0x10ULL, ctx->mm[i]);
                write_memory_qword(ctx, address + 0x28ULL + (uint64_t)i * 0x10ULL, 0xFFFFULL);
            }
            else if (((ctx->x87_tag_word >> (phys * 2)) & 3u) != 3u) {
                uint64_t mant = 0;
                uint16_t sexp = 0;
                sse_state_pack_f80(ctx->x87_st[phys], &mant, &sexp);
                write_memory_qword(ctx, address + 0x20ULL + (uint64_t)i * 0x10ULL, mant);
                write_memory_qword(ctx, address + 0x28ULL + (uint64_t)i * 0x10ULL, (uint64_t)sexp);
            }
            else {
                write_memory_qword(ctx, address + 0x20ULL + (uint64_t)i * 0x10ULL, ctx->mm[i]);
                write_memory_qword(ctx, address + 0x28ULL + (uint64_t)i * 0x10ULL, 0ULL);
            }
        }
    }
    const bool save_mxcsr = compacted ? ((rfbm & 0x2ULL) != 0) : ((rfbm & 0x6ULL) != 0);
    if (save_mxcsr) {
        write_memory_dword(ctx, address + 0x18ULL, ctx->mxcsr & 0x0000FFFFU);
        write_memory_dword(ctx, address + 0x1CULL, 0x0000FFFFU);
    }
    if ((rfbm & 0x2ULL) != 0) {
        for (int i = 0; i < vec_regs; ++i) {
            const XMMRegister xm = get_xmm128(ctx, i);
            write_memory_qword(ctx, address + 0xA0ULL + (uint64_t)i * 0x10ULL, xm.low);
            write_memory_qword(ctx, address + 0xA8ULL + (uint64_t)i * 0x10ULL, xm.high);
        }
    }

    const uint64_t new_xstate_bv = compacted ? rfbm : ((old_xstate_bv & ~rfbm) | rfbm);
    write_memory_qword(ctx, address + 0x200ULL, new_xstate_bv);
    if (compacted) {
        const uint64_t new_xcomp_bv = 0x8000000000000000ULL | rfbm;
        write_memory_qword(ctx, address + 0x208ULL, new_xcomp_bv);
    }

    if ((rfbm & 0x4ULL) != 0) {
        for (int i = 0; i < vec_regs; ++i) {
            const XMMRegister yh = get_ymm_upper128(ctx, i);
            write_memory_qword(ctx, address + 0x240ULL + (uint64_t)i * 0x10ULL, yh.low);
            write_memory_qword(ctx, address + 0x248ULL + (uint64_t)i * 0x10ULL, yh.high);
        }
    }
}

static inline void sse_state_execute_xrstor(CPU_CONTEXT* ctx, uint64_t address) {
    uint64_t xcr0 = 0;
    if (!sse_state_check_osxsave(ctx, &xcr0)) {
        return;
    }
    if ((address & 0x3FULL) != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }

    uint8_t hdr[64] = {};
    if (!cpu_read_linear_bytes_large(ctx, address + 0x200ULL, hdr, sizeof(hdr))) {
        return;
    }
    const uint64_t xstate_bv = cpu_load_u64_le(hdr + 0);
    const uint64_t xcomp_bv  = cpu_load_u64_le(hdr + 8);
    const bool compacted = (xcomp_bv & 0x8000000000000000ULL) != 0;

    for (size_t off = 16; off < 64; off += 8) {
        if (cpu_load_u64_le(hdr + off) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
    }
    if (!compacted) {
        if (xcomp_bv != 0ULL || (xstate_bv & ~xcr0) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
    }
    else {
        if (!sse_state_host_has_leaf_d1_bit(1) ||
            (xcomp_bv & ~(0x8000000000000000ULL | xcr0)) != 0ULL ||
            (xstate_bv & ~xcomp_bv) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
    }

    const uint64_t edx_eax = ((uint64_t)get_reg32(ctx, REG_RDX) << 32) | (uint64_t)get_reg32(ctx, REG_RAX);
    const uint64_t rfbm = xcr0 & edx_eax;
    const uint64_t to_restore = rfbm;
    const int vec_regs = cpu_is_64bit_code(ctx) ? 16 : 8;

    uint8_t legacy[0x1A0] = {};
    if ((to_restore & 0x7ULL) != 0) {
        if (!cpu_read_linear_bytes_large(ctx, address, legacy, sizeof(legacy))) {
            return;
        }
    }
    uint8_t ymm_hi[0x100] = {};
    if ((to_restore & 0x4ULL) != 0 && (xstate_bv & 0x4ULL) != 0) {
        if (!cpu_read_linear_bytes_large(ctx, address + 0x240ULL, ymm_hi, sizeof(ymm_hi))) {
            return;
        }
    }

    // Intel SDM XRSTOR: in compacted format, MXCSR is strictly governed by
    // component 1 (RFBM[1] / XSTATE_BV[1]). In standard format, MXCSR is
    // restored from legacy+0x18 whenever SSE (bit 1) or AVX (bit 2) is in RFBM.
    const bool restore_mxcsr = compacted ? ((to_restore & 0x2ULL) != 0) : ((to_restore & 0x6ULL) != 0);
    uint32_t new_mxcsr = ctx->mxcsr;
    if (restore_mxcsr) {
        if (!compacted || (xstate_bv & 0x2ULL) != 0) {
            new_mxcsr = cpu_load_u32_le(legacy + 0x18);
            sse_state_validate_mxcsr(ctx, new_mxcsr);
            if (cpu_has_exception(ctx)) return;
            new_mxcsr &= 0x0000FFFFU;
        }
        else {
            new_mxcsr = 0x1F80U;
        }
    }

    // Commit atomically after all memory reads & #GP validations succeeded.
    if (restore_mxcsr) {
        ctx->mxcsr = new_mxcsr;
    }
    if ((to_restore & 0x1ULL) != 0) {
        if ((xstate_bv & 0x1ULL) != 0) {
            ctx->x87_control_word = cpu_load_u16_le(legacy + 0x00);
            ctx->x87_status_word  = cpu_load_u16_le(legacy + 0x02);
            const uint8_t ftw_ab  = legacy[0x04];
            ctx->x87_last_opcode = cpu_load_u16_le(legacy + 0x06) & 0x07FFu;
            ctx->x87_instruction_pointer = cpu_load_u64_le(legacy + 0x08);
            ctx->x87_data_pointer = cpu_load_u64_le(legacy + 0x10);
            const int top = (int)((ctx->x87_status_word >> 11) & 7u);
            uint16_t full_ftw = 0xFFFFU;
            bool all_mmx_exp = (ftw_ab == 0xFFu && top == 0);
            for (int i = 0; i < 8; ++i) {
                const uint64_t mant = cpu_load_u64_le(legacy + 0x20 + (size_t)i * 0x10);
                const uint16_t sexp = cpu_load_u16_le(legacy + 0x28 + (size_t)i * 0x10);
                if (sexp != 0xFFFFu) all_mmx_exp = false;
                ctx->mm[i] = mant;
                const int phys = (top + i) & 7;
                const double val = sse_state_unpack_f80(mant, sexp);
                ctx->x87_st[phys] = val;
                if ((ftw_ab & (1u << phys)) != 0) {
                    const uint16_t tag = sse_state_classify_f80_tag(val);
                    full_ftw = (uint16_t)((full_ftw & ~(3u << (phys * 2))) | ((tag & 3u) << (phys * 2)));
                }
            }
            ctx->x87_tag_word = all_mmx_exp ? 0u : full_ftw;
            ctx->x87_mmx_active = all_mmx_exp ? 1 : 0;
        }
        else {
            cpu_reset_x87_state(ctx);
            for (int i = 0; i < 8; ++i) {
                ctx->mm[i] = 0ULL;
                ctx->x87_st[i] = 0.0;
            }
        }
    }
    if ((to_restore & 0x2ULL) != 0) {
        for (int i = 0; i < vec_regs; ++i) {
            XMMRegister v = {};
            if ((xstate_bv & 0x2ULL) != 0) {
                v.low  = cpu_load_u64_le(legacy + 0xA0 + (size_t)i * 0x10);
                v.high = cpu_load_u64_le(legacy + 0xA8 + (size_t)i * 0x10);
            }
            set_xmm128(ctx, i, v);
        }
    }
    if ((to_restore & 0x4ULL) != 0) {
        for (int i = 0; i < vec_regs; ++i) {
            XMMRegister v = {};
            if ((xstate_bv & 0x4ULL) != 0) {
                v.low  = cpu_load_u64_le(ymm_hi + (size_t)i * 0x10);
                v.high = cpu_load_u64_le(ymm_hi + (size_t)i * 0x10 + 8);
            }
            set_ymm_upper128(ctx, i, v);
        }
    }
}

inline void execute_xsavec(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock = false;
    bool has_simd_pfx = false;

    ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false;
    ctx->operand_size_override = ctx->address_size_override = false;
    while (offset < code_size) {
        const uint8_t p = code[offset];
        if (p == 0x66 || p == 0xF2 || p == 0xF3) { has_simd_pfx = true; cpu_clear_rex_prefix(ctx); offset++; }
        else if (p == 0x67) { ctx->address_size_override = true; cpu_clear_rex_prefix(ctx); offset++; }
        else if (cpu_try_apply_rex_prefix(ctx, p)) { offset++; }
        else if (p == 0xF0) { has_lock = true; cpu_clear_rex_prefix(ctx); offset++; }
        else if (p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E || p == 0x64 || p == 0x65) { cpu_clear_rex_prefix(ctx); offset++; }
        else break;
    }
    if (has_lock || has_simd_pfx || !sse_state_host_has_leaf_d1_bit(1)) {
        raise_ud_ctx(ctx);
        return;
    }
    if (offset + 3 > code_size) {
        raise_gp_ctx(ctx, 0);
        return;
    }
    if (code[offset++] != 0x0F || code[offset++] != 0xC7) {
        raise_ud_ctx(ctx);
        return;
    }
    inst.opcode = 0xC7;
    inst.address_size = ctx->cs.descriptor.long_mode ? (ctx->address_size_override ? 32 : 64)
                                                     : (ctx->address_size_override ? 16 : 32);
    decode_sse_state_modrm(ctx, &inst, code, code_size, &offset);
    if (cpu_has_exception(ctx)) return;
    if (((inst.modrm >> 6) & 0x03) == 3 || ((inst.modrm >> 3) & 0x07) != 4) {
        raise_ud_ctx(ctx);
        return;
    }
    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;

    sse_state_execute_xsave_common(ctx, inst.mem_address, true);
}

void execute_sse_state(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_sse_state_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    const uint8_t mod = (inst.modrm >> 6) & 0x03;
    const uint8_t reg = (inst.modrm >> 3) & 0x07;

    if (ctx->operand_size_override) {
        // 66 0F AE /6 = CLWB m8, 66 0F AE /7 = CLFLUSHOPT m8
        if (reg == 6 && !sse_state_host_has_leaf7_ebx_bit(24)) { raise_ud_ctx(ctx); return; }
        if (reg == 7 && !sse_state_host_has_leaf7_ebx_bit(23)) { raise_ud_ctx(ctx); return; }
        return;
    }

    if (reg == 0) {
        sse_state_write_fxsave(ctx, inst.mem_address);
        return;
    }

    if (reg == 1) {
        sse_state_read_fxrstor(ctx, inst.mem_address);
        return;
    }

    if (reg == 2) {
        uint32_t value = read_memory_dword(ctx, inst.mem_address);
        if (cpu_has_exception(ctx)) {
            return;
        }
        sse_state_validate_mxcsr(ctx, value);
        if (cpu_has_exception(ctx)) {
            return;
        }
        ctx->mxcsr = value & 0x0000FFFFU;
        return;
    }

    if (reg == 3) {
        write_memory_dword(ctx, inst.mem_address, ctx->mxcsr & 0x0000FFFFU);
        return;
    }

    if (reg == 4 && mod != 3) { // XSAVE / XSAVE64
        sse_state_execute_xsave_common(ctx, inst.mem_address, false);
        return;
    }

    if (reg == 5) {
        if (mod == 3) return; // LFENCE (0xE8..0xEF)
        sse_state_execute_xrstor(ctx, inst.mem_address); // XRSTOR / XRSTOR64
        return;
    }

    if (reg == 6) {
        if (mod == 3) return; // MFENCE (0xF0..0xF7)
        if (!sse_state_host_has_leaf_d1_bit(0)) { raise_ud_ctx(ctx); return; }
        sse_state_execute_xsave_common(ctx, inst.mem_address, false); // XSAVEOPT / XSAVEOPT64
        return;
    }

    if (reg == 7) {
        return; // SFENCE (mod == 3, 0xF8..0xFF) or CLFLUSH m8 (mod != 3)
    }

    raise_ud_ctx(ctx);
}
