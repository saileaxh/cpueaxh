// cpu/isa_x87.hpp - Kernel-safe x87 FPU arithmetic stack engine (D8..DF).
//
// Implements FLD/FST/FSTP/FILD/FIST/FISTP/FXCH/FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR/
// FCOM/FUCOM/FCOMI/FUCOMI/FCHS/FABS/FTST/FLDZ/FLD1/FNOP/FINCSTP/FDECSTP/FFREE
// using pure IEEE-754 double storage in CPU_CONTEXT::x87_st[8] with zero CRT
// math dependencies, fully compatible with Windows kernel-mode (kcpueaxh).

#pragma once

inline uint32_t isa_x87_top(const CPU_CONTEXT* ctx) {
    return (uint32_t)((ctx->x87_status_word >> 11) & 0x07u);
}

inline void isa_x87_set_top(CPU_CONTEXT* ctx, uint32_t top) {
    ctx->x87_status_word = (uint16_t)((ctx->x87_status_word & ~(0x07u << 11)) | ((top & 0x07u) << 11));
}

inline double& isa_x87_st(CPU_CONTEXT* ctx, uint32_t i) {
    return ctx->x87_st[(isa_x87_top(ctx) + i) & 7u];
}

inline void isa_x87_set_tag(CPU_CONTEXT* ctx, uint32_t phys_idx, uint16_t tag2) {
    const uint32_t shift = (phys_idx & 7u) * 2u;
    ctx->x87_tag_word = (uint16_t)((ctx->x87_tag_word & ~(3u << shift)) | ((tag2 & 3u) << shift));
}

inline void isa_x87_push(CPU_CONTEXT* ctx, double val) {
    const uint32_t new_top = (isa_x87_top(ctx) - 1u) & 7u;
    isa_x87_set_top(ctx, new_top);
    ctx->x87_st[new_top] = val;
    isa_x87_set_tag(ctx, new_top, (val == 0.0) ? 1u : 0u);
}

inline void isa_x87_pop(CPU_CONTEXT* ctx) {
    const uint32_t old_top = isa_x87_top(ctx);
    isa_x87_set_tag(ctx, old_top, 3u); // empty
    isa_x87_set_top(ctx, (old_top + 1u) & 7u);
}

inline void isa_x87_set_cc(CPU_CONTEXT* ctx, bool c3, bool c2, bool c0) {
    uint16_t sw = ctx->x87_status_word & (uint16_t)~((1u << 14) | (1u << 10) | (1u << 8));
    if (c3) sw |= (1u << 14);
    if (c2) sw |= (1u << 10);
    if (c0) sw |= (1u << 8);
    ctx->x87_status_word = sw;
}

inline void isa_x87_compare(CPU_CONTEXT* ctx, double a, double b, bool to_eflags) {
    const bool unordered = !(a == a) || !(b == b);
    if (to_eflags) {
        if (unordered) {
            set_flag(ctx, RFLAGS_ZF, true);
            set_flag(ctx, RFLAGS_PF, true);
            set_flag(ctx, RFLAGS_CF, true);
        }
        else if (a > b) {
            set_flag(ctx, RFLAGS_ZF, false);
            set_flag(ctx, RFLAGS_PF, false);
            set_flag(ctx, RFLAGS_CF, false);
        }
        else if (a < b) {
            set_flag(ctx, RFLAGS_ZF, false);
            set_flag(ctx, RFLAGS_PF, false);
            set_flag(ctx, RFLAGS_CF, true);
        }
        else {
            set_flag(ctx, RFLAGS_ZF, true);
            set_flag(ctx, RFLAGS_PF, false);
            set_flag(ctx, RFLAGS_CF, false);
        }
        set_flag(ctx, RFLAGS_OF, false);
        set_flag(ctx, RFLAGS_SF, false);
        set_flag(ctx, RFLAGS_AF, false);
    }
    else {
        if (unordered)  isa_x87_set_cc(ctx, true,  true,  true);
        else if (a > b) isa_x87_set_cc(ctx, false, false, false);
        else if (a < b) isa_x87_set_cc(ctx, false, false, true);
        else            isa_x87_set_cc(ctx, true,  false, false);
    }
}

inline int64_t isa_x87_round_to_i64(const CPU_CONTEXT* ctx, double v) {
    const uint32_t rc = (ctx->x87_control_word >> 10) & 3u;
    if (rc == 3u) return (int64_t)v; // truncate toward zero
    if (rc == 1u) { // floor (-inf)
        int64_t t = (int64_t)v;
        return ((double)t > v) ? (t - 1) : t;
    }
    if (rc == 2u) { // ceil (+inf)
        int64_t t = (int64_t)v;
        return ((double)t < v) ? (t + 1) : t;
    }
    // Nearest-even
    if (v >= 0.0) {
        int64_t lo = (int64_t)v;
        double frac = v - (double)lo;
        if (frac > 0.5) return lo + 1;
        if (frac < 0.5) return lo;
        return (lo & 1) ? (lo + 1) : lo;
    }
    int64_t hi = (int64_t)v;
    double frac = (double)hi - v;
    if (frac > 0.5) return hi - 1;
    if (frac < 0.5) return hi;
    return (hi & 1) ? (hi - 1) : hi;
}

inline double isa_x87_read_f32(CPU_CONTEXT* ctx, uint64_t addr) {
    uint32_t bits = read_memory_dword(ctx, addr);
    float f = 0.0f;
    CPUEAXH_MEMCPY(&f, &bits, 4);
    return (double)f;
}

inline double isa_x87_read_f64(CPU_CONTEXT* ctx, uint64_t addr) {
    uint64_t bits = read_memory_qword(ctx, addr);
    double d = 0.0;
    CPUEAXH_MEMCPY(&d, &bits, 8);
    return d;
}

inline void isa_x87_write_f32(CPU_CONTEXT* ctx, uint64_t addr, double v) {
    float f = (float)v;
    uint32_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &f, 4);
    write_memory_dword(ctx, addr, bits);
}

inline void isa_x87_write_f64(CPU_CONTEXT* ctx, uint64_t addr, double v) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &v, 8);
    write_memory_qword(ctx, addr, bits);
}

inline double isa_x87_sqrt(double x) {
    if (!(x == x) || x < 0.0) {
        uint64_t qnan = 0x7FF8000000000000ULL;
        double d = 0.0;
        CPUEAXH_MEMCPY(&d, &qnan, 8);
        return d;
    }
    if (x == 0.0 || x - x != 0.0) return x;
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &x, 8);
    // Initial approximation via half exponent
    uint64_t guess_bits = ((bits >> 1) + (0x3FFULL << 51));
    double g = 0.0;
    CPUEAXH_MEMCPY(&g, &guess_bits, 8);
    for (int i = 0; i < 8; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g;
}

inline double isa_x87_read_f80(CPU_CONTEXT* ctx, uint64_t addr) {
    uint64_t mant = read_memory_qword(ctx, addr);
    uint16_t sexp = read_memory_word(ctx, addr + 8);
    if (cpu_has_exception(ctx)) return 0.0;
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
    if (exp64 <= 0) return 0.0;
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

inline void isa_x87_write_f80(CPU_CONTEXT* ctx, uint64_t addr, double v) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &v, 8);
    const uint16_t sign = (uint16_t)((bits >> 63) << 15);
    const int exp64 = (int)((bits >> 52) & 0x7FFu);
    const uint64_t frac = bits & 0x000FFFFFFFFFFFFFULL;
    uint64_t mant = 0;
    uint16_t sexp = sign;
    if (exp64 == 0 && frac == 0) {
        mant = 0;
    }
    else if (exp64 == 0x7FF) {
        sexp |= 0x7FFFu;
        mant = 0x8000000000000000ULL | (frac << 11);
    }
    else {
        sexp |= (uint16_t)(exp64 - 1023 + 16383);
        mant = 0x8000000000000000ULL | (frac << 11);
    }
    write_memory_qword(ctx, addr, mant);
    if (!cpu_has_exception(ctx)) {
        write_memory_word(ctx, addr + 8, sexp);
    }
}

inline void isa_x87_apply_arith(CPU_CONTEXT* ctx, uint8_t reg_op, double& dst, double rhs) {
    switch (reg_op) {
    case 0: dst = dst + rhs; break; // FADD
    case 1: dst = dst * rhs; break; // FMUL
    case 2: isa_x87_compare(ctx, dst, rhs, false); break; // FCOM
    case 3: isa_x87_compare(ctx, dst, rhs, false); isa_x87_pop(ctx); break; // FCOMP
    case 4: dst = dst - rhs; break; // FSUB
    case 5: dst = rhs - dst; break; // FSUBR
    case 6: dst = dst / rhs; break; // FDIV
    case 7: dst = rhs / dst; break; // FDIVR
    default: break;
    }
}

inline void execute_x87_arith(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset >= code_size) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t opc = code[offset++];
    if (opc < 0xD8 || opc > 0xDF) {
        raise_ud_ctx(ctx);
        return;
    }

    DecodedInstruction inst = {};
    inst.opcode = opc;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const uint8_t modrm = inst.modrm;
    const uint8_t mod   = (modrm >> 6) & 3u;
    const uint8_t reg   = (modrm >> 3) & 7u;
    const uint8_t rm    = modrm & 7u;

    if (mod != 3u) {
        // Memory operand forms
        switch (opc) {
        case 0xD8: { // m32fp arithmetic
            double rhs = isa_x87_read_f32(ctx, inst.mem_address);
            if (cpu_has_exception(ctx)) return;
            isa_x87_apply_arith(ctx, reg, isa_x87_st(ctx, 0), rhs);
            return;
        }
        case 0xDC: { // m64fp arithmetic
            double rhs = isa_x87_read_f64(ctx, inst.mem_address);
            if (cpu_has_exception(ctx)) return;
            isa_x87_apply_arith(ctx, reg, isa_x87_st(ctx, 0), rhs);
            return;
        }
        case 0xDA: { // m32int arithmetic
            double rhs = (double)(int32_t)read_memory_dword(ctx, inst.mem_address);
            if (cpu_has_exception(ctx)) return;
            isa_x87_apply_arith(ctx, reg, isa_x87_st(ctx, 0), rhs);
            return;
        }
        case 0xDE: { // m16int arithmetic
            double rhs = (double)(int16_t)read_memory_word(ctx, inst.mem_address);
            if (cpu_has_exception(ctx)) return;
            isa_x87_apply_arith(ctx, reg, isa_x87_st(ctx, 0), rhs);
            return;
        }
        case 0xD9:
            if (reg == 0) { double v = isa_x87_read_f32(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, v); return; }
            if (reg == 2) { isa_x87_write_f32(ctx, inst.mem_address, isa_x87_st(ctx, 0)); return; }
            if (reg == 3) { isa_x87_write_f32(ctx, inst.mem_address, isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            raise_ud_ctx(ctx);
            return;
        case 0xDD:
            if (reg == 0) { double v = isa_x87_read_f64(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, v); return; }
            if (reg == 2) { isa_x87_write_f64(ctx, inst.mem_address, isa_x87_st(ctx, 0)); return; }
            if (reg == 3) { isa_x87_write_f64(ctx, inst.mem_address, isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            raise_ud_ctx(ctx);
            return;
        case 0xDB:
            if (reg == 0) { int32_t v = (int32_t)read_memory_dword(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, (double)v); return; }
            if (reg == 1) { write_memory_dword(ctx, inst.mem_address, (uint32_t)(int32_t)isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTTP m32
            if (reg == 2) { write_memory_dword(ctx, inst.mem_address, (uint32_t)(int32_t)isa_x87_round_to_i64(ctx, isa_x87_st(ctx, 0))); return; }
            if (reg == 3) { write_memory_dword(ctx, inst.mem_address, (uint32_t)(int32_t)isa_x87_round_to_i64(ctx, isa_x87_st(ctx, 0))); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            if (reg == 5) { double v = isa_x87_read_f80(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, v); return; } // FLD m80fp
            if (reg == 7) { isa_x87_write_f80(ctx, inst.mem_address, isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FSTP m80fp
            raise_ud_ctx(ctx);
            return;
        case 0xDF:
            if (reg == 0) { int16_t v = (int16_t)read_memory_word(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, (double)v); return; }
            if (reg == 1) { write_memory_word(ctx, inst.mem_address, (uint16_t)(int16_t)isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTTP m16
            if (reg == 2) { write_memory_word(ctx, inst.mem_address, (uint16_t)(int16_t)isa_x87_round_to_i64(ctx, isa_x87_st(ctx, 0))); return; }
            if (reg == 3) { write_memory_word(ctx, inst.mem_address, (uint16_t)(int16_t)isa_x87_round_to_i64(ctx, isa_x87_st(ctx, 0))); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            if (reg == 5) { int64_t v = (int64_t)read_memory_qword(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, (double)v); return; } // FILD m64
            if (reg == 7) { write_memory_qword(ctx, inst.mem_address, (uint64_t)isa_x87_round_to_i64(ctx, isa_x87_st(ctx, 0))); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTP m64
            raise_ud_ctx(ctx);
            return;
        default:
            raise_ud_ctx(ctx);
            return;
        }
    }

    // Register-register forms (mod == 3)
    switch (opc) {
    case 0xD8:
        isa_x87_apply_arith(ctx, reg, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm));
        return;
    case 0xD9:
        if (reg == 0) { isa_x87_push(ctx, isa_x87_st(ctx, rm)); return; } // FLD ST(i)
        if (reg == 1) { double t = isa_x87_st(ctx, 0); isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); isa_x87_st(ctx, rm) = t; return; } // FXCH
        if (modrm == 0xD0) return; // FNOP
        if (modrm == 0xE0) { isa_x87_st(ctx, 0) = -isa_x87_st(ctx, 0); return; } // FCHS
        if (modrm == 0xE1) { double v = isa_x87_st(ctx, 0); isa_x87_st(ctx, 0) = (v < 0.0) ? -v : v; return; } // FABS
        if (modrm == 0xE4) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), 0.0, false); return; } // FTST
        if (modrm == 0xE8) { isa_x87_push(ctx, 1.0); return; } // FLD1
        if (modrm == 0xE9) { isa_x87_push(ctx, 3.32192809488736234787); return; } // FLDL2T
        if (modrm == 0xEA) { isa_x87_push(ctx, 1.44269504088896340736); return; } // FLDL2E
        if (modrm == 0xEB) { isa_x87_push(ctx, 3.14159265358979323846); return; } // FLDPI
        if (modrm == 0xEC) { isa_x87_push(ctx, 0.30102999566398119521); return; } // FLDLG2
        if (modrm == 0xED) { isa_x87_push(ctx, 0.69314718055994530942); return; } // FLDLN2
        if (modrm == 0xEE) { isa_x87_push(ctx, 0.0); return; } // FLDZ
        if (modrm == 0xF6) { isa_x87_set_top(ctx, (isa_x87_top(ctx) - 1u) & 7u); return; } // FDECSTP
        if (modrm == 0xF7) { isa_x87_set_top(ctx, (isa_x87_top(ctx) + 1u) & 7u); return; } // FINCSTP
        if (modrm == 0xFA) { isa_x87_st(ctx, 0) = isa_x87_sqrt(isa_x87_st(ctx, 0)); return; } // FSQRT
        if (modrm == 0xFC) { isa_x87_st(ctx, 0) = (double)isa_x87_round_to_i64(ctx, isa_x87_st(ctx, 0)); return; } // FRNDINT
        raise_ud_ctx(ctx);
        return;
    case 0xDA: {
        if (modrm == 0xE9) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, 1), false); isa_x87_pop(ctx); isa_x87_pop(ctx); return; } // FUCOMPP
        const bool cf = (ctx->rflags & RFLAGS_CF) != 0;
        const bool zf = (ctx->rflags & RFLAGS_ZF) != 0;
        const bool pf = (ctx->rflags & RFLAGS_PF) != 0;
        if (reg == 0) { if (cf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; }       // FCMOVB
        if (reg == 1) { if (zf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; }       // FCMOVE
        if (reg == 2) { if (cf || zf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; } // FCMOVBE
        if (reg == 3) { if (pf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; }       // FCMOVU
        raise_ud_ctx(ctx);
        return;
    }
    case 0xDB: {
        const bool cf = (ctx->rflags & RFLAGS_CF) != 0;
        const bool zf = (ctx->rflags & RFLAGS_ZF) != 0;
        const bool pf = (ctx->rflags & RFLAGS_PF) != 0;
        if (reg == 0) { if (!cf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; }        // FCMOVNB
        if (reg == 1) { if (!zf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; }        // FCMOVNE
        if (reg == 2) { if (!cf && !zf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; } // FCMOVNBE
        if (reg == 3) { if (!pf) isa_x87_st(ctx, 0) = isa_x87_st(ctx, rm); return; }        // FCMOVNU
        if (reg == 5) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); return; } // FUCOMI
        if (reg == 6) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); return; } // FCOMI
        raise_ud_ctx(ctx);
        return;
    }
    case 0xDC: {
        // DC C0..FF: ST(i) op= ST(0) (note FSUB/FSUBR and FDIV/FDIVR swapped in Intel encoding!)
        double& d = isa_x87_st(ctx, rm);
        const double s = isa_x87_st(ctx, 0);
        if (reg == 0) d = d + s;
        else if (reg == 1) d = d * s;
        else if (reg == 4) d = s - d; // FSUBR ST(i), ST(0)
        else if (reg == 5) d = d - s; // FSUB  ST(i), ST(0)
        else if (reg == 6) d = s / d; // FDIVR ST(i), ST(0)
        else if (reg == 7) d = d / s; // FDIV  ST(i), ST(0)
        else { raise_ud_ctx(ctx); return; }
        return;
    }
    case 0xDD:
        if (reg == 0) { isa_x87_set_tag(ctx, (isa_x87_top(ctx) + rm) & 7u, 3u); return; } // FFREE
        if (reg == 2) { isa_x87_st(ctx, rm) = isa_x87_st(ctx, 0); return; } // FST ST(i)
        if (reg == 3) { isa_x87_st(ctx, rm) = isa_x87_st(ctx, 0); isa_x87_pop(ctx); return; } // FSTP ST(i)
        if (reg == 4) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); return; } // FUCOM
        if (reg == 5) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); isa_x87_pop(ctx); return; } // FUCOMP
        raise_ud_ctx(ctx);
        return;
    case 0xDE: {
        if (modrm == 0xD9) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, 1), false); isa_x87_pop(ctx); isa_x87_pop(ctx); return; } // FCOMPP
        double& d = isa_x87_st(ctx, rm);
        const double s = isa_x87_st(ctx, 0);
        if (reg == 0) d = d + s;
        else if (reg == 1) d = d * s;
        else if (reg == 4) d = s - d; // FSUBRP
        else if (reg == 5) d = d - s; // FSUBP
        else if (reg == 6) d = s / d; // FDIVRP
        else if (reg == 7) d = d / s; // FDIVP
        else { raise_ud_ctx(ctx); return; }
        isa_x87_pop(ctx);
        return;
    }
    case 0xDF:
        if (reg == 5) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); isa_x87_pop(ctx); return; } // FUCOMIP
        if (reg == 6) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); isa_x87_pop(ctx); return; } // FCOMIP
        raise_ud_ctx(ctx);
        return;
    default:
        raise_ud_ctx(ctx);
        return;
    }
}
