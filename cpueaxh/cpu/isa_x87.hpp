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

inline uint16_t isa_x87_get_tag(const CPU_CONTEXT* ctx, uint32_t phys_idx) {
    return (uint16_t)((ctx->x87_tag_word >> ((phys_idx & 7u) * 2u)) & 3u);
}

inline void isa_x87_set_tag(CPU_CONTEXT* ctx, uint32_t phys_idx, uint16_t tag2) {
    const uint32_t shift = (phys_idx & 7u) * 2u;
    ctx->x87_tag_word = (uint16_t)((ctx->x87_tag_word & ~(3u << shift)) | ((tag2 & 3u) << shift));
}

inline void isa_x87_swap_st(CPU_CONTEXT* ctx, uint32_t rm) {
    const uint32_t p0 = isa_x87_top(ctx);
    const uint32_t pi = (p0 + rm) & 7u;
    const double t = ctx->x87_st[p0];
    ctx->x87_st[p0] = ctx->x87_st[pi];
    ctx->x87_st[pi] = t;
    const uint16_t tag0 = isa_x87_get_tag(ctx, p0);
    const uint16_t tagi = isa_x87_get_tag(ctx, pi);
    isa_x87_set_tag(ctx, p0, tagi);
    isa_x87_set_tag(ctx, pi, tag0);
}

inline void isa_x87_copy_st0_to(CPU_CONTEXT* ctx, uint32_t rm) {
    const uint32_t p0 = isa_x87_top(ctx);
    const uint32_t pi = (p0 + rm) & 7u;
    ctx->x87_st[pi] = ctx->x87_st[p0];
    isa_x87_set_tag(ctx, pi, isa_x87_get_tag(ctx, p0));
}

inline uint16_t isa_x87_classify_tag(double val) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &val, 8);
    const uint32_t exp = (uint32_t)((bits >> 52) & 0x7FFu);
    const uint64_t frac = bits & 0x000FFFFFFFFFFFFFULL;
    if (exp == 0u) {
        return (frac == 0ULL) ? 1u : 2u; // Zero vs Denormal (Special)
    }
    if (exp == 0x7FFu) {
        return 2u; // NaN / Inf (Special)
    }
    return 0u; // Valid
}

inline void isa_x87_update_tag(CPU_CONTEXT* ctx, uint32_t st_idx) {
    const uint32_t phys = (isa_x87_top(ctx) + st_idx) & 7u;
    isa_x87_set_tag(ctx, phys, isa_x87_classify_tag(ctx->x87_st[phys]));
}

inline void isa_x87_push(CPU_CONTEXT* ctx, double val) {
    ctx->x87_mmx_active = 0;
    const uint32_t new_top = (isa_x87_top(ctx) - 1u) & 7u;
    isa_x87_set_top(ctx, new_top);
    ctx->x87_st[new_top] = val;
    isa_x87_set_tag(ctx, new_top, isa_x87_classify_tag(val));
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

inline double isa_x87_round_fp(const CPU_CONTEXT* ctx, double v, bool force_trunc = false) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &v, 8);
    const uint64_t sign = bits & 0x8000000000000000ULL;
    const uint32_t exp  = (uint32_t)((bits >> 52) & 0x7FFu);
    if (exp == 0x7FFu || (bits & 0x7FFFFFFFFFFFFFFFULL) == 0ULL || exp >= 1023u + 52u) {
        return v;
    }
    const uint32_t rc = force_trunc ? 3u : ((ctx->x87_control_word >> 10) & 3u);
    const int64_t ti = (int64_t)v;
    const double t = (double)ti;
    const double diff = v - t;
    double r = t;
    if (rc == 1u) {
        if (diff < 0.0) r = t - 1.0;
    }
    else if (rc == 2u) {
        if (diff > 0.0) r = t + 1.0;
    }
    else if (rc == 0u) {
        const double ad = (diff < 0.0) ? -diff : diff;
        if (ad > 0.5 || (ad == 0.5 && (ti & 1LL) != 0)) {
            r = (sign != 0ULL) ? (t - 1.0) : (t + 1.0);
        }
    }
    if (r == 0.0) {
        double z = 0.0;
        CPUEAXH_MEMCPY(&z, &sign, 8);
        return z;
    }
    return r;
}

inline uint16_t isa_x87_store_int16(const CPU_CONTEXT* ctx, double v, bool trunc) {
    const double r = isa_x87_round_fp(ctx, v, trunc);
    if (!(r >= -32768.0 && r <= 32767.0)) {
        return 0x8000u;
    }
    return (uint16_t)(int16_t)r;
}

inline uint32_t isa_x87_store_int32(const CPU_CONTEXT* ctx, double v, bool trunc) {
    const double r = isa_x87_round_fp(ctx, v, trunc);
    if (!(r >= -2147483648.0 && r <= 2147483647.0)) {
        return 0x80000000u;
    }
    return (uint32_t)(int32_t)r;
}

inline uint64_t isa_x87_store_int64(const CPU_CONTEXT* ctx, double v, bool trunc) {
    const double r = isa_x87_round_fp(ctx, v, trunc);
    // 2^63 = 9223372036854775808.0 is exact in IEEE-754 binary64.
    if (!(r >= -9223372036854775808.0 && r < 9223372036854775808.0)) {
        return 0x8000000000000000ULL;
    }
    if (r == -9223372036854775808.0) {
        return 0x8000000000000000ULL;
    }
    return (uint64_t)(int64_t)r;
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

inline bool isa_x87_is_nan(double x) {
    return !(x == x);
}

inline bool isa_x87_is_inf(double x) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &x, 8);
    return (bits & 0x7FFFFFFFFFFFFFFFULL) == 0x7FF0000000000000ULL;
}

inline double isa_x87_qnan() {
    uint64_t qnan = 0x7FF8000000000000ULL;
    double d = 0.0;
    CPUEAXH_MEMCPY(&d, &qnan, 8);
    return d;
}

inline double isa_x87_inf(bool neg) {
    uint64_t bits = neg ? 0xFFF0000000000000ULL : 0x7FF0000000000000ULL;
    double d = 0.0;
    CPUEAXH_MEMCPY(&d, &bits, 8);
    return d;
}

inline double isa_x87_trunc(double x) {
    if (isa_x87_is_nan(x) || isa_x87_is_inf(x) || x >= 4503599627370496.0 || x <= -4503599627370496.0) {
        return x;
    }
    return (double)(int64_t)x;
}

inline double isa_x87_round_nearest_even_d(double x) {
    if (isa_x87_is_nan(x) || isa_x87_is_inf(x) || x >= 4503599627370496.0 || x <= -4503599627370496.0) {
        return x;
    }
    if (x >= 0.0) {
        int64_t lo = (int64_t)x;
        double frac = x - (double)lo;
        if (frac > 0.5) return (double)(lo + 1);
        if (frac < 0.5) return (double)lo;
        return (double)((lo & 1) ? (lo + 1) : lo);
    }
    int64_t hi = (int64_t)x;
    double frac = (double)hi - x;
    if (frac > 0.5) return (double)(hi - 1);
    if (frac < 0.5) return (double)hi;
    return (double)((hi & 1) ? (hi - 1) : hi);
}

inline double isa_x87_ldexp(double x, int exp_delta) {
    if (x == 0.0 || isa_x87_is_nan(x) || isa_x87_is_inf(x) || exp_delta == 0) {
        return x;
    }
    if (exp_delta > 2098) return isa_x87_inf(x < 0.0);
    if (exp_delta < -2098) return (x < 0.0) ? -0.0 : 0.0;
    // Scale in safe powers of 2^512 steps to handle subnormals cleanly
    while (exp_delta > 512) {
        x *= 1.3407807929942597e+154; // 2^512
        exp_delta -= 512;
    }
    while (exp_delta < -512) {
        x *= 7.458340731200207e-155; // 2^-512
        exp_delta += 512;
    }
    uint64_t scale_bits = (uint64_t)(exp_delta + 1023) << 52;
    double scale = 0.0;
    CPUEAXH_MEMCPY(&scale, &scale_bits, 8);
    return x * scale;
}

inline int isa_x87_unbiased_exp(double v) {
    // Precondition: v > 0 and finite.
    int adj = 0;
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &v, 8);
    int raw = (int)((bits >> 52) & 0x7FFu);
    if (raw == 0) {
        v = isa_x87_ldexp(v, 64);
        adj = -64;
        CPUEAXH_MEMCPY(&bits, &v, 8);
        raw = (int)((bits >> 52) & 0x7FFu);
    }
    return raw - 1023 + adj;
}

inline bool isa_x87_sin_cos(double x, double* out_sin, double* out_cos) {
    if (isa_x87_is_nan(x) || isa_x87_is_inf(x)) {
        *out_sin = isa_x87_qnan();
        *out_cos = isa_x87_qnan();
        return true;
    }
    // Intel SDM: |x| >= 2^63 sets C2=1 (out-of-range) and leaves x87 stack unmodified.
    const double ax0 = (x < 0.0) ? -x : x;
    if (ax0 >= 9223372036854775808.0) {
        return false;
    }

    // Stepwise 149-bit range reduction mod 2*pi down to |x| <= 65536.0
    // Each TWO_PI_1..3 part has <= 32 mantissa bits (21 trailing zeros), so
    // multiplying by a <= 17-bit integer step_k is 100% exact in IEEE-754 double.
    static constexpr double TWO_PI_1 = 6.2831853069365025;
    static constexpr double TWO_PI_2 = 2.4308402025215864e-10;
    static constexpr double TWO_PI_3 = 8.089064994844666e-21;
    static constexpr double TWO_PI_4 = 3.39137106414756e-31;
    double xr = x;
    for (int guard = 0; guard < 8; ++guard) {
        double ax = (xr < 0.0) ? -xr : xr;
        if (ax <= 65536.0) break;
        int e = isa_x87_unbiased_exp(ax);
        int sh = (e > 18) ? (e - 16) : 0;
        double scale_2pi = isa_x87_ldexp(6.2831853071795865, sh);
        int64_t step_k = (int64_t)(xr / scale_2pi);
        if (step_k == 0) break;
        double kd = (double)step_k;
        xr = (((xr - isa_x87_ldexp(kd * TWO_PI_1, sh))
                   - isa_x87_ldexp(kd * TWO_PI_2, sh))
                   - isa_x87_ldexp(kd * TWO_PI_3, sh))
                   - isa_x87_ldexp(kd * TWO_PI_4, sh);
    }

    // Final 149-bit Cody-Waite reduction by pi/2 (|k_d| <= 41723, <= 16 bits)
    static constexpr double INV_PIO2 = 0.63661977236758134307553505349006;
    static constexpr double PIO2_1   = 1.5707963267341256;
    static constexpr double PIO2_2   = 6.077100506303966e-11;
    static constexpr double PIO2_3   = 2.0222662487111665e-21;
    static constexpr double PIO2_4   = 8.4784276603689e-32;
    double k_d = isa_x87_round_nearest_even_d(xr * INV_PIO2);
    int64_t q = (int64_t)k_d;
    double r = (((xr - k_d * PIO2_1) - k_d * PIO2_2) - k_d * PIO2_3) - k_d * PIO2_4;
    double r2 = r * r;
    // High-order Taylor polynomials on [-pi/4, pi/4]
    double s = r * (1.0 + r2 * (-1.66666666666666657415e-1 +
               r2 * (8.33333333333333321769e-3 +
               r2 * (-1.98412698412698412529e-4 +
               r2 * (2.75573192239858925107e-6 +
               r2 * (-2.50521083854417202236e-8 +
               r2 * (1.60590438368216133409e-10 -
               r2 * 7.64716373181981647590e-13)))))));
    double c = 1.0 + r2 * (-0.5 +
               r2 * (4.16666666666666643537e-2 +
               r2 * (-1.38888888888888894187e-3 +
               r2 * (2.48015873015873015661e-5 +
               r2 * (-2.75573192239858883464e-7 +
               r2 * (2.08767569878681001863e-9 +
               r2 * (-1.14707455977297247139e-11 +
               r2 * 4.77947733238738529744e-14)))))));
    switch ((int)(q & 3)) {
    case 0: *out_sin =  s; *out_cos =  c; break;
    case 1: *out_sin =  c; *out_cos = -s; break;
    case 2: *out_sin = -s; *out_cos = -c; break;
    default:*out_sin = -c; *out_cos =  s; break;
    }
    return true;
}

inline double isa_x87_atan_unit(double t) {
    // Argument reduction to |u| <= tan(pi/12) ~= 0.26795
    static constexpr double TAN_PI12 = 0.26794919243112270647255365849413;
    static constexpr double PI_6     = 0.52359877559829887307710723054658;
    static constexpr double SQRT3    = 1.73205080756887729352744634150587;
    double offset = 0.0;
    if (t > TAN_PI12) {
        t = (SQRT3 * t - 1.0) / (SQRT3 + t);
        offset = PI_6;
    }
    double t2 = t * t;
    // Alternating series for atan(t) on |t| <= 0.268 (11 terms -> < 1e-16)
    double p = t * (1.0 + t2 * (-1.0 / 3.0 +
               t2 * (1.0 / 5.0 +
               t2 * (-1.0 / 7.0 +
               t2 * (1.0 / 9.0 +
               t2 * (-1.0 / 11.0 +
               t2 * (1.0 / 13.0 +
               t2 * (-1.0 / 15.0 +
               t2 * (1.0 / 17.0 +
               t2 * (-1.0 / 19.0 +
               t2 * (1.0 / 21.0 -
               t2 * (1.0 / 23.0))))))))))));
    return offset + p;
}

inline double isa_x87_atan2(double y, double x) {
    static constexpr double PI    = 3.1415926535897932384626433832795;
    static constexpr double PIO2  = 1.5707963267948966192313216916398;
    static constexpr double PIO4  = 0.7853981633974483096156608458199;
    static constexpr double PI3O4 = 2.3561944901923449288469825374596;
    if (isa_x87_is_nan(y) || isa_x87_is_nan(x)) return isa_x87_qnan();
    uint64_t xbits = 0, ybits = 0;
    CPUEAXH_MEMCPY(&xbits, &x, 8);
    CPUEAXH_MEMCPY(&ybits, &y, 8);
    const bool xneg = (xbits >> 63) != 0;
    const bool yneg = (ybits >> 63) != 0;
    if (isa_x87_is_inf(y) && isa_x87_is_inf(x)) {
        const double mag = xneg ? PI3O4 : PIO4;
        return yneg ? -mag : mag;
    }
    if (x == 0.0) {
        if (y > 0.0) return PIO2;
        if (y < 0.0) return -PIO2;
        if (!xneg) return yneg ? -0.0 : 0.0;
        return yneg ? -PI : PI;
    }
    if (y == 0.0) {
        if (!xneg) return yneg ? -0.0 : 0.0;
        return yneg ? -PI : PI;
    }
    double ay = yneg ? -y : y;
    double ax = xneg ? -x : x;
    double a;
    if (isa_x87_is_inf(ay)) {
        a = PIO2;
    }
    else if (isa_x87_is_inf(ax)) {
        a = 0.0;
    }
    else if (ay <= ax) {
        a = isa_x87_atan_unit(ay / ax);
    }
    else {
        a = PIO2 - isa_x87_atan_unit(ax / ay);
    }
    if (xneg) a = PI - a;
    return yneg ? -a : a;
}

inline double isa_x87_log2(double x) {
    if (isa_x87_is_nan(x) || x < 0.0) return isa_x87_qnan();
    if (x == 0.0) return isa_x87_inf(true);
    if (isa_x87_is_inf(x)) return isa_x87_inf(false);
    int exp2_i = 0;
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &x, 8);
    int raw_exp = (int)((bits >> 52) & 0x7FFu);
    if (raw_exp == 0) {
        // Normalize subnormal
        x = isa_x87_ldexp(x, 64);
        exp2_i -= 64;
        CPUEAXH_MEMCPY(&bits, &x, 8);
        raw_exp = (int)((bits >> 52) & 0x7FFu);
    }
    exp2_i += raw_exp - 1023;
    bits = (bits & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
    double m = 0.0;
    CPUEAXH_MEMCPY(&m, &bits, 8);
    static constexpr double SQRT2 = 1.4142135623730950488016887242097;
    if (m > SQRT2) {
        m *= 0.5;
        exp2_i++;
    }
    double u = (m - 1.0) / (m + 1.0);
    double u2 = u * u;
    double ln_m = 2.0 * u * (1.0 + u2 * (1.0 / 3.0 +
                  u2 * (1.0 / 5.0 +
                  u2 * (1.0 / 7.0 +
                  u2 * (1.0 / 9.0 +
                  u2 * (1.0 / 11.0 +
                  u2 * (1.0 / 13.0 +
                  u2 * (1.0 / 15.0))))))));
    static constexpr double LOG2E = 1.4426950408889634073599246810019;
    return (double)exp2_i + ln_m * LOG2E;
}

inline double isa_x87_exp2(double x) {
    if (isa_x87_is_nan(x)) return isa_x87_qnan();
    if (x >= 1024.0) return isa_x87_inf(false);
    if (x <= -1075.0) return 0.0;
    double n_d = isa_x87_round_nearest_even_d(x);
    int n = (int)n_d;
    static constexpr double LN2 = 0.69314718055994530941723212145818;
    double y = (x - n_d) * LN2;
    // Taylor series for exp(y) on |y| <= 0.347
    double term = 1.0;
    double sum = 1.0;
    for (int k = 1; k <= 14; ++k) {
        term = term * y / (double)k;
        sum += term;
    }
    return isa_x87_ldexp(sum, n);
}

inline double isa_x87_log2p1(double x) {
    if (isa_x87_is_nan(x) || x < -1.0) return isa_x87_qnan();
    if (x == -1.0) return isa_x87_inf(true);
    const double ax = (x < 0.0) ? -x : x;
    if (ax <= 0.375) {
        // Cancellation-free series: ln(1+x) = 2*(u + u^3/3 + ...), u = x/(2+x)
        double u = x / (2.0 + x);
        double u2 = u * u;
        double ln1p = 2.0 * u * (1.0 + u2 * (1.0 / 3.0 +
                      u2 * (1.0 / 5.0 +
                      u2 * (1.0 / 7.0 +
                      u2 * (1.0 / 9.0 +
                      u2 * (1.0 / 11.0 +
                      u2 * (1.0 / 13.0 +
                      u2 * (1.0 / 15.0))))))));
        static constexpr double LOG2E = 1.4426950408889634073599246810019;
        return ln1p * LOG2E;
    }
    return isa_x87_log2(1.0 + x);
}

inline double isa_x87_exp2m1(double x) {
    if (isa_x87_is_nan(x)) return isa_x87_qnan();
    const double ax = (x < 0.0) ? -x : x;
    if (ax <= 0.5) {
        // Cancellation-free expm1(x * ln 2) = y + y^2/2! + ...
        static constexpr double LN2 = 0.69314718055994530941723212145818;
        double y = x * LN2;
        double term = y;
        double sum = y;
        for (int k = 2; k <= 16; ++k) {
            term = term * y / (double)k;
            sum += term;
        }
        return sum;
    }
    return isa_x87_exp2(x) - 1.0;
}

inline void isa_x87_fprem_common(CPU_CONTEXT* ctx, bool ieee_round) {
    double a = isa_x87_st(ctx, 0);
    double b = isa_x87_st(ctx, 1);
    if (isa_x87_is_nan(a) || isa_x87_is_nan(b) || isa_x87_is_inf(a) || b == 0.0) {
        isa_x87_st(ctx, 0) = isa_x87_qnan();
        isa_x87_update_tag(ctx, 0);
        isa_x87_set_cc(ctx, false, false, false);
        return;
    }
    if (isa_x87_is_inf(b) || a == 0.0) {
        isa_x87_set_cc(ctx, false, false, false);
        ctx->x87_status_word &= (uint16_t)~(1u << 9); // C1 = 0
        return;
    }
    uint64_t a_bits = 0;
    CPUEAXH_MEMCPY(&a_bits, &a, 8);
    const bool a_neg = (a_bits >> 63) != 0;
    double ra = a_neg ? -a : a;
    double rb = (b < 0.0) ? -b : b;

    const int exp_a = isa_x87_unbiased_exp(ra);
    const int exp_b = isa_x87_unbiased_exp(rb);
    const int diff  = exp_a - exp_b;

    // Intel SDM: if exponent difference >= 64, reduce exponent by <64 bits (60)
    // and set C2=1 (partial remainder). Every subtraction ra -= sb satisfies
    // Sterbenz's Lemma (0.5*ra < sb <= ra), so it is 100% bit-exact in double!
    if (diff >= 64) {
        const int end_sh = diff - 60;
        for (int sh = diff; sh >= end_sh; --sh) {
            if (exp_b + sh > 1023) continue; // sb > DBL_MAX >= ra
            double sb = isa_x87_ldexp(rb, sh);
            if (ra >= sb) {
                ra -= sb;
            }
        }
        if (ra == 0.0) {
            uint64_t zbits = a_neg ? 0x8000000000000000ULL : 0ULL;
            CPUEAXH_MEMCPY(&ra, &zbits, 8);
        }
        else if (a_neg) {
            ra = -ra;
        }
        isa_x87_st(ctx, 0) = ra;
    isa_x87_update_tag(ctx, 0);
        isa_x87_update_tag(ctx, 0);
        isa_x87_set_cc(ctx, false, true, false); // C2 = 1 (incomplete reduction)
        ctx->x87_status_word &= (uint16_t)~(1u << 9);
        return;
    }

    uint64_t q_low = 0;
    if (diff >= 0) {
        for (int sh = diff; sh >= 0; --sh) {
            uint64_t bit = 0;
            if (exp_b + sh <= 1023) {
                double sb = isa_x87_ldexp(rb, sh);
                if (ra >= sb) {
                    ra -= sb;
                    bit = 1ULL;
                }
            }
            q_low = ((q_low << 1) | bit) & 7ULL;
        }
    }

    // For IEEE 754 FPREM1, round quotient to nearest-even: compare ra vs 0.5*rb
    bool flip_sign = false;
    if (ieee_round && ra > 0.0) {
        const double half_rb = 0.5 * rb;
        bool round_up = false;
        if (half_rb > 0.0) {
            round_up = (ra > half_rb) || (ra == half_rb && (q_low & 1ULL) != 0);
        }
        else {
            // Subnormal min edge where 0.5*rb underflows: compare 2*ra vs rb
            const double two_ra = 2.0 * ra;
            round_up = (two_ra > rb) || (two_ra == rb && (q_low & 1ULL) != 0);
        }
        if (round_up) {
            ra = rb - ra; // Sterbenz-exact magnitude of negative remainder
            flip_sign = true;
            q_low = (q_low + 1ULL) & 7ULL;
        }
    }

    const bool res_neg = (ra == 0.0) ? a_neg : (a_neg ^ flip_sign);
    if (ra == 0.0) {
        uint64_t zbits = res_neg ? 0x8000000000000000ULL : 0ULL;
        CPUEAXH_MEMCPY(&ra, &zbits, 8);
    }
    else if (res_neg) {
        ra = -ra;
    }
    isa_x87_st(ctx, 0) = ra;
    isa_x87_update_tag(ctx, 0);

    // Set C2=0 (complete reduction), C0=Q2, C3=Q1, C1=Q0 from |Q|
    const bool c0 = (q_low & 4ULL) != 0;
    const bool c3 = (q_low & 2ULL) != 0;
    const bool c1 = (q_low & 1ULL) != 0;
    isa_x87_set_cc(ctx, c3, false, c0);
    if (c1) ctx->x87_status_word |= (1u << 9);
    else    ctx->x87_status_word &= (uint16_t)~(1u << 9);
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

inline void isa_x87_pack_f80_bytes(double v, uint8_t out10[10]) {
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
    else if (exp64 == 0) {
        uint64_t f = frac;
        int e = -1022;
        while ((f & 0x0010000000000000ULL) == 0) {
            f <<= 1;
            --e;
        }
        sexp |= (uint16_t)(e + 16383);
        mant = f << 11;
    }
    else if (exp64 == 0x7FF) {
        sexp |= 0x7FFFu;
        mant = 0x8000000000000000ULL | (frac << 11);
    }
    else {
        sexp |= (uint16_t)(exp64 - 1023 + 16383);
        mant = 0x8000000000000000ULL | (frac << 11);
    }
    cpu_store_u64_le(out10, mant);
    cpu_store_u16_le(out10 + 8, sexp);
}

inline void isa_x87_write_f80(CPU_CONTEXT* ctx, uint64_t addr, double v) {
    uint8_t out10[10];
    isa_x87_pack_f80_bytes(v, out10);
    cpu_write_linear_bytes(ctx, addr, out10, 10, cpu_load_u64_le(out10));
}

inline void isa_x87_apply_arith(CPU_CONTEXT* ctx, uint8_t reg_op, double& dst, double rhs) {
    switch (reg_op) {
    case 0: dst = dst + rhs; isa_x87_update_tag(ctx, 0); break; // FADD
    case 1: dst = dst * rhs; isa_x87_update_tag(ctx, 0); break; // FMUL
    case 2: isa_x87_compare(ctx, dst, rhs, false); break; // FCOM
    case 3: isa_x87_compare(ctx, dst, rhs, false); isa_x87_pop(ctx); break; // FCOMP
    case 4: dst = dst - rhs; isa_x87_update_tag(ctx, 0); break; // FSUB
    case 5: dst = rhs - dst; isa_x87_update_tag(ctx, 0); break; // FSUBR
    case 6: dst = dst / rhs; isa_x87_update_tag(ctx, 0); break; // FDIV
    case 7: dst = rhs / dst; isa_x87_update_tag(ctx, 0); break; // FDIVR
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
            if (reg == 1) { write_memory_qword(ctx, inst.mem_address, isa_x87_store_int64(ctx, isa_x87_st(ctx, 0), true)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTTP m64int (SSE3)
            if (reg == 2) { isa_x87_write_f64(ctx, inst.mem_address, isa_x87_st(ctx, 0)); return; }
            if (reg == 3) { isa_x87_write_f64(ctx, inst.mem_address, isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            if (reg == 4) { // FRSTOR m94/108byte
                const bool env16 = ((cpu_default_operand_size(ctx) == 16) != ctx->operand_size_override);
                const uint64_t reg_off = env16 ? 14ULL : 28ULL;
                const uint16_t cw = read_memory_word(ctx, inst.mem_address + 0);
                const uint16_t sw = read_memory_word(ctx, inst.mem_address + (env16 ? 2ULL : 4ULL));
                const uint16_t tw = read_memory_word(ctx, inst.mem_address + (env16 ? 4ULL : 8ULL));
                if (cpu_has_exception(ctx)) return;
                double st_vals[8] = {};
                uint64_t mants[8] = {};
                bool all_sexp_ffff = true;
                for (uint32_t i = 0; i < 8u; ++i) {
                    const uint64_t slot_addr = inst.mem_address + reg_off + (uint64_t)i * 10ULL;
                    mants[i] = read_memory_qword(ctx, slot_addr);
                    const uint16_t sexp = read_memory_word(ctx, slot_addr + 8ULL);
                    if (cpu_has_exception(ctx)) return;
                    if (sexp != 0xFFFFu) all_sexp_ffff = false;
                    st_vals[i] = isa_x87_read_f80(ctx, slot_addr);
                    if (cpu_has_exception(ctx)) return;
                }
                ctx->x87_control_word = cw;
                ctx->x87_status_word  = sw;
                ctx->x87_tag_word     = tw;
                const uint32_t top = isa_x87_top(ctx);
                const bool mmx_active = (tw == 0u && top == 0u && all_sexp_ffff);
                ctx->x87_mmx_active   = mmx_active ? 1 : 0;
                for (uint32_t i = 0; i < 8u; ++i) {
                    ctx->mm[i] = mants[i];
                    ctx->x87_st[(top + i) & 7u] = st_vals[i];
                }
                return;
            }
            if (reg == 6) { // FNSAVE / FSAVE m94/108byte
                const bool env16 = ((cpu_default_operand_size(ctx) == 16) != ctx->operand_size_override);
                const size_t reg_off = env16 ? 14u : 28u;
                const size_t total_size = reg_off + 80u;
                uint8_t img[108] = {};
                if (env16) {
                    cpu_store_u16_le(img + 0, ctx->x87_control_word);
                    cpu_store_u16_le(img + 2, ctx->x87_status_word);
                    cpu_store_u16_le(img + 4, ctx->x87_tag_word);
                }
                else {
                    cpu_store_u32_le(img + 0, 0xFFFF0000u | ctx->x87_control_word);
                    cpu_store_u32_le(img + 4, 0xFFFF0000u | ctx->x87_status_word);
                    cpu_store_u32_le(img + 8, 0xFFFF0000u | ctx->x87_tag_word);
                }
                for (uint32_t i = 0; i < 8u; ++i) {
                    if (ctx->x87_mmx_active) {
                        cpu_store_u64_le(img + reg_off + (size_t)i * 10u, ctx->mm[i]);
                        cpu_store_u16_le(img + reg_off + (size_t)i * 10u + 8u, 0xFFFFu);
                    }
                    else {
                        isa_x87_pack_f80_bytes(isa_x87_st(ctx, i), img + reg_off + (size_t)i * 10u);
                    }
                }
                uint8_t* byte_ptrs[108] = {};
                if (!cpu_resolve_linear_write_byte_ptrs(ctx, inst.mem_address, total_size, byte_ptrs, cpu_load_u64_le(img))) {
                    return;
                }
                if (cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_WRITE)) {
                    const uint64_t pre_tlb = ctx->mem_mgr ? ctx->mem_mgr->tlb_generation : 0ULL;
                    cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, inst.mem_address, total_size, cpu_load_u64_le(img));
                    if (cpu_has_exception(ctx)) return;
                    if (ctx->mem_mgr && ctx->mem_mgr->tlb_generation != pre_tlb) {
                        if (!cpu_resolve_linear_write_byte_ptrs(ctx, inst.mem_address, total_size, byte_ptrs, cpu_load_u64_le(img))) {
                            return;
                        }
                    }
                }
                cpu_commit_linear_write_bytes(img, total_size, byte_ptrs);
                if (ctx->mem_mgr) {
                    mm_notify_guest_write(ctx->mem_mgr, inst.mem_address, total_size);
                }
                cpu_reset_x87_state(ctx);
                return;
            }
            raise_ud_ctx(ctx);
            return;
        case 0xDB:
            if (reg == 0) { int32_t v = (int32_t)read_memory_dword(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, (double)v); return; }
            if (reg == 1) { write_memory_dword(ctx, inst.mem_address, isa_x87_store_int32(ctx, isa_x87_st(ctx, 0), true)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTTP m32
            if (reg == 2) { write_memory_dword(ctx, inst.mem_address, isa_x87_store_int32(ctx, isa_x87_st(ctx, 0), false)); return; }
            if (reg == 3) { write_memory_dword(ctx, inst.mem_address, isa_x87_store_int32(ctx, isa_x87_st(ctx, 0), false)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            if (reg == 5) { double v = isa_x87_read_f80(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, v); return; } // FLD m80fp
            if (reg == 7) { isa_x87_write_f80(ctx, inst.mem_address, isa_x87_st(ctx, 0)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FSTP m80fp
            raise_ud_ctx(ctx);
            return;
        case 0xDF:
            if (reg == 0) { int16_t v = (int16_t)read_memory_word(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, (double)v); return; }
            if (reg == 1) { write_memory_word(ctx, inst.mem_address, isa_x87_store_int16(ctx, isa_x87_st(ctx, 0), true)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTTP m16
            if (reg == 2) { write_memory_word(ctx, inst.mem_address, isa_x87_store_int16(ctx, isa_x87_st(ctx, 0), false)); return; }
            if (reg == 3) { write_memory_word(ctx, inst.mem_address, isa_x87_store_int16(ctx, isa_x87_st(ctx, 0), false)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; }
            if (reg == 4) { // FBLD m80dec
                uint8_t bcd[10] = {};
                for (size_t i = 0; i < 10u; ++i) {
                    bcd[i] = read_memory_byte(ctx, inst.mem_address + i);
                    if (cpu_has_exception(ctx)) return;
                }
                uint64_t mag = 0;
                for (int i = 8; i >= 0; --i) {
                    mag = mag * 100ULL + (uint64_t)((bcd[i] >> 4) & 0x0Fu) * 10ULL + (uint64_t)(bcd[i] & 0x0Fu);
                }
                double val = (double)mag;
                if ((bcd[9] & 0x80u) != 0) val = -val;
                isa_x87_push(ctx, val);
                return;
            }
            if (reg == 5) { int64_t v = (int64_t)read_memory_qword(ctx, inst.mem_address); if (!cpu_has_exception(ctx)) isa_x87_push(ctx, (double)v); return; } // FILD m64
            if (reg == 6) { // FBSTP m80bcd
                const double r = isa_x87_round_fp(ctx, isa_x87_st(ctx, 0), false);
                uint64_t r_bits = 0;
                CPUEAXH_MEMCPY(&r_bits, &r, 8);
                const bool neg = (r_bits >> 63) != 0;
                const double ar = neg ? -r : r;
                uint8_t bcd[10] = {};
                if (!(ar >= 0.0 && ar < 1000000000000000000.0)) {
                    // Intel SDM Vol. 1 Table 4-3 BCD integer indefinite: FFFF C000 0000 0000 0000h
                    bcd[7] = 0xC0u; bcd[8] = 0xFFu; bcd[9] = 0xFFu;
                }
                else {
                    uint64_t mag = (uint64_t)ar;
                    for (int i = 0; i < 9; ++i) {
                        const uint8_t d0 = (uint8_t)(mag % 10ULL); mag /= 10ULL;
                        const uint8_t d1 = (uint8_t)(mag % 10ULL); mag /= 10ULL;
                        bcd[i] = (uint8_t)((d1 << 4) | d0);
                    }
                    bcd[9] = neg ? 0x80u : 0x00u;
                }
                cpu_write_linear_bytes(ctx, inst.mem_address, bcd, 10, cpu_load_u64_le(bcd));
                if (cpu_has_exception(ctx)) return;
                isa_x87_pop(ctx);
                return;
            }
            if (reg == 7) { write_memory_qword(ctx, inst.mem_address, isa_x87_store_int64(ctx, isa_x87_st(ctx, 0), false)); if (!cpu_has_exception(ctx)) isa_x87_pop(ctx); return; } // FISTP m64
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
        if (reg == 1) { isa_x87_swap_st(ctx, rm); return; } // FXCH
        if (modrm == 0xD0) return; // FNOP
        if (reg == 3) { isa_x87_copy_st0_to(ctx, rm); isa_x87_pop(ctx); return; } // FSTP1 ST(i) alias
        if (modrm == 0xE0) { isa_x87_st(ctx, 0) = -isa_x87_st(ctx, 0); return; } // FCHS
        if (modrm == 0xE1) { // FABS: unconditionally clear sign bit (including -0.0 and -NaN)
            double v = isa_x87_st(ctx, 0);
            uint64_t bits = 0;
            CPUEAXH_MEMCPY(&bits, &v, 8);
            bits &= 0x7FFFFFFFFFFFFFFFULL;
            CPUEAXH_MEMCPY(&v, &bits, 8);
            isa_x87_st(ctx, 0) = v;
            return;
        }
        if (modrm == 0xE4) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), 0.0, false); return; } // FTST
        if (modrm == 0xE5) { // FXAM
            const uint32_t top = isa_x87_top(ctx);
            const uint16_t tag = (ctx->x87_tag_word >> (top * 2u)) & 3u;
            double v = isa_x87_st(ctx, 0);
            uint64_t bits = 0;
            CPUEAXH_MEMCPY(&bits, &v, 8);
            const bool sign = (bits >> 63) != 0;
            if (sign) ctx->x87_status_word |= (1u << 9);
            else      ctx->x87_status_word &= (uint16_t)~(1u << 9);
            if (tag == 3u)              isa_x87_set_cc(ctx, true,  false, true);  // Empty    (1,0,1)
            else if (isa_x87_is_nan(v)) isa_x87_set_cc(ctx, false, false, true);  // NaN      (0,0,1)
            else if (isa_x87_is_inf(v)) isa_x87_set_cc(ctx, false, true,  true);  // Inf      (0,1,1)
            else if (v == 0.0)          isa_x87_set_cc(ctx, true,  false, false); // Zero     (1,0,0)
            else if (((bits >> 52) & 0x7FFu) == 0u)
                                        isa_x87_set_cc(ctx, true,  true,  false); // Denormal (1,1,0)
            else                        isa_x87_set_cc(ctx, false, true,  false); // Normal   (0,1,0)
            return;
        }
        if (modrm == 0xE8) { isa_x87_push(ctx, 1.0); return; } // FLD1
        if (modrm == 0xE9) { isa_x87_push(ctx, 3.32192809488736234787); return; } // FLDL2T
        if (modrm == 0xEA) { isa_x87_push(ctx, 1.44269504088896340736); return; } // FLDL2E
        if (modrm == 0xEB) { isa_x87_push(ctx, 3.14159265358979323846); return; } // FLDPI
        if (modrm == 0xEC) { isa_x87_push(ctx, 0.30102999566398119521); return; } // FLDLG2
        if (modrm == 0xED) { isa_x87_push(ctx, 0.69314718055994530942); return; } // FLDLN2
        if (modrm == 0xEE) { isa_x87_push(ctx, 0.0); return; } // FLDZ
        if (modrm == 0xF0) { // F2XM1: ST(0) = 2^ST(0) - 1
            isa_x87_st(ctx, 0) = isa_x87_exp2m1(isa_x87_st(ctx, 0));
            isa_x87_update_tag(ctx, 0);
            return;
        }
        if (modrm == 0xF1) { // FYL2X: ST(1) = ST(1) * log2(ST(0)), pop
            double res = isa_x87_st(ctx, 1) * isa_x87_log2(isa_x87_st(ctx, 0));
            isa_x87_pop(ctx);
            isa_x87_st(ctx, 0) = res;
            isa_x87_update_tag(ctx, 0);
            return;
        }
        if (modrm == 0xF2) { // FPTAN: ST(0) = tan(ST(0)), push 1.0, C2=0 (or C2=1 if |x|>=2^63)
            double s = 0.0, c = 0.0;
            if (!isa_x87_sin_cos(isa_x87_st(ctx, 0), &s, &c)) {
                ctx->x87_status_word |= (1u << 10); // C2 = 1
                return;
            }
            isa_x87_st(ctx, 0) = s / c;
            isa_x87_update_tag(ctx, 0);
            isa_x87_push(ctx, 1.0);
            ctx->x87_status_word &= (uint16_t)~(1u << 10); // C2 = 0
            return;
        }
        if (modrm == 0xF3) { // FPATAN: ST(1) = atan2(ST(1), ST(0)), pop
            double res = isa_x87_atan2(isa_x87_st(ctx, 1), isa_x87_st(ctx, 0));
            isa_x87_pop(ctx);
            isa_x87_st(ctx, 0) = res;
            isa_x87_update_tag(ctx, 0);
            return;
        }
        if (modrm == 0xF4) { // FXTRACT: ST(0) = exp, push significand in [1,2)
            double v = isa_x87_st(ctx, 0);
            if (v == 0.0) {
                isa_x87_st(ctx, 0) = isa_x87_inf(true);
                isa_x87_update_tag(ctx, 0);
                isa_x87_push(ctx, v);
            }
            else if (isa_x87_is_nan(v) || isa_x87_is_inf(v)) {
                isa_x87_st(ctx, 0) = isa_x87_is_inf(v) ? isa_x87_inf(false) : v;
                isa_x87_update_tag(ctx, 0);
                isa_x87_push(ctx, v);
            }
            else {
                uint64_t bits = 0;
                CPUEAXH_MEMCPY(&bits, &v, 8);
                int e = (int)((bits >> 52) & 0x7FFu) - 1023;
                if (e == -1023) {
                    v = isa_x87_ldexp(v, 64);
                    CPUEAXH_MEMCPY(&bits, &v, 8);
                    e = (int)((bits >> 52) & 0x7FFu) - 1023 - 64;
                }
                uint64_t sig_bits = (bits & 0x800FFFFFFFFFFFFFULL) | (1023ULL << 52);
                double sig = 0.0;
                CPUEAXH_MEMCPY(&sig, &sig_bits, 8);
                isa_x87_st(ctx, 0) = (double)e;
                isa_x87_update_tag(ctx, 0);
                isa_x87_push(ctx, sig);
            }
            return;
        }
        if (modrm == 0xF5) { isa_x87_fprem_common(ctx, true);  return; } // FPREM1
        if (modrm == 0xF6) { isa_x87_set_top(ctx, (isa_x87_top(ctx) - 1u) & 7u); return; } // FDECSTP
        if (modrm == 0xF7) { isa_x87_set_top(ctx, (isa_x87_top(ctx) + 1u) & 7u); return; } // FINCSTP
        if (modrm == 0xF8) { isa_x87_fprem_common(ctx, false); return; } // FPREM
        if (modrm == 0xF9) { // FYL2XP1: ST(1) = ST(1) * log2(ST(0) + 1.0), pop
            double res = isa_x87_st(ctx, 1) * isa_x87_log2p1(isa_x87_st(ctx, 0));
            isa_x87_pop(ctx);
            isa_x87_st(ctx, 0) = res;
            isa_x87_update_tag(ctx, 0);
            return;
        }
        if (modrm == 0xFA) { isa_x87_st(ctx, 0) = isa_x87_sqrt(isa_x87_st(ctx, 0)); isa_x87_update_tag(ctx, 0); return; } // FSQRT
        if (modrm == 0xFB) { // FSINCOS: ST(0) = sin(ST(0)), push cos(ST(0)), C2=0 (or C2=1 if |x|>=2^63)
            double s = 0.0, c = 0.0;
            if (!isa_x87_sin_cos(isa_x87_st(ctx, 0), &s, &c)) {
                ctx->x87_status_word |= (1u << 10); // C2 = 1
                return;
            }
            isa_x87_st(ctx, 0) = s;
            isa_x87_update_tag(ctx, 0);
            isa_x87_push(ctx, c);
            ctx->x87_status_word &= (uint16_t)~(1u << 10); // C2 = 0
            return;
        }
        if (modrm == 0xFC) { isa_x87_st(ctx, 0) = isa_x87_round_fp(ctx, isa_x87_st(ctx, 0), false); isa_x87_update_tag(ctx, 0); return; } // FRNDINT
        if (modrm == 0xFD) { // FSCALE: ST(0) = ST(0) * 2^trunc(ST(1))
            double st0 = isa_x87_st(ctx, 0);
            double st1 = isa_x87_st(ctx, 1);
            if (isa_x87_is_nan(st0) || isa_x87_is_nan(st1)) {
                isa_x87_st(ctx, 0) = isa_x87_qnan();
            }
            else if ((st0 == 0.0 && isa_x87_is_inf(st1) && st1 > 0.0) ||
                     (isa_x87_is_inf(st0) && isa_x87_is_inf(st1) && st1 < 0.0)) {
                isa_x87_st(ctx, 0) = isa_x87_qnan();
            }
            else {
                int exp_delta = (st1 > 4096.0) ? 4096 : ((st1 < -4096.0) ? -4096 : (int)isa_x87_trunc(st1));
                isa_x87_st(ctx, 0) = isa_x87_ldexp(st0, exp_delta);
            }
            isa_x87_update_tag(ctx, 0);
            return;
        }
        if (modrm == 0xFE) { // FSIN
            double s = 0.0, c = 0.0;
            if (!isa_x87_sin_cos(isa_x87_st(ctx, 0), &s, &c)) {
                ctx->x87_status_word |= (1u << 10); // C2 = 1
                return;
            }
            isa_x87_st(ctx, 0) = s;
            isa_x87_update_tag(ctx, 0);
            ctx->x87_status_word &= (uint16_t)~(1u << 10); // C2 = 0
            return;
        }
        if (modrm == 0xFF) { // FCOS
            double s = 0.0, c = 0.0;
            if (!isa_x87_sin_cos(isa_x87_st(ctx, 0), &s, &c)) {
                ctx->x87_status_word |= (1u << 10); // C2 = 1
                return;
            }
            isa_x87_st(ctx, 0) = c;
            isa_x87_update_tag(ctx, 0);
            ctx->x87_status_word &= (uint16_t)~(1u << 10); // C2 = 0
            return;
        }
        raise_ud_ctx(ctx);
        return;
    case 0xDA: {
        if (modrm == 0xE9) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, 1), false); isa_x87_pop(ctx); isa_x87_pop(ctx); return; } // FUCOMPP
        const bool cf = (ctx->rflags & RFLAGS_CF) != 0;
        const bool zf = (ctx->rflags & RFLAGS_ZF) != 0;
        const bool pf = (ctx->rflags & RFLAGS_PF) != 0;
        bool take = false;
        if (reg == 0) take = cf;                // FCMOVB
        else if (reg == 1) take = zf;           // FCMOVE
        else if (reg == 2) take = (cf || zf);   // FCMOVBE
        else if (reg == 3) take = pf;           // FCMOVU
        else { raise_ud_ctx(ctx); return; }
        if (take) {
            const uint32_t p0 = isa_x87_top(ctx);
            const uint32_t pi = (p0 + rm) & 7u;
            ctx->x87_st[p0] = ctx->x87_st[pi];
            isa_x87_set_tag(ctx, p0, isa_x87_get_tag(ctx, pi));
        }
        return;
    }
    case 0xDB: {
        if (modrm == 0xE0 || modrm == 0xE1 || modrm == 0xE4) return; // FNENI / FNDISI / FNSETPM (legacy 287 no-ops)
        const bool cf = (ctx->rflags & RFLAGS_CF) != 0;
        const bool zf = (ctx->rflags & RFLAGS_ZF) != 0;
        const bool pf = (ctx->rflags & RFLAGS_PF) != 0;
        if (reg <= 3) {
            bool take = false;
            if (reg == 0) take = !cf;                // FCMOVNB
            else if (reg == 1) take = !zf;           // FCMOVNE
            else if (reg == 2) take = (!cf && !zf);  // FCMOVNBE
            else if (reg == 3) take = !pf;           // FCMOVNU
            if (take) {
                const uint32_t p0 = isa_x87_top(ctx);
                const uint32_t pi = (p0 + rm) & 7u;
                ctx->x87_st[p0] = ctx->x87_st[pi];
                isa_x87_set_tag(ctx, p0, isa_x87_get_tag(ctx, pi));
            }
            return;
        }
        if (reg == 5) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); return; } // FUCOMI
        if (reg == 6) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); return; } // FCOMI
        raise_ud_ctx(ctx);
        return;
    }
    case 0xDC: {
        if (reg == 2) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); return; } // FCOM2 alias
        if (reg == 3) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); isa_x87_pop(ctx); return; } // FCOMP3 alias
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
        isa_x87_update_tag(ctx, rm);
        return;
    }
    case 0xDD:
        if (reg == 0) { isa_x87_set_tag(ctx, (isa_x87_top(ctx) + rm) & 7u, 3u); return; } // FFREE
        if (reg == 1) { isa_x87_swap_st(ctx, rm); return; } // FXCH4 alias
        if (reg == 2) { isa_x87_copy_st0_to(ctx, rm); return; } // FST ST(i)
        if (reg == 3) { isa_x87_copy_st0_to(ctx, rm); isa_x87_pop(ctx); return; } // FSTP ST(i)
        if (reg == 4) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); return; } // FUCOM
        if (reg == 5) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); isa_x87_pop(ctx); return; } // FUCOMP
        raise_ud_ctx(ctx);
        return;
    case 0xDE: {
        if (modrm == 0xD9) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, 1), false); isa_x87_pop(ctx); isa_x87_pop(ctx); return; } // FCOMPP
        if (reg == 2) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), false); isa_x87_pop(ctx); return; } // FCOMP5 alias
        double& d = isa_x87_st(ctx, rm);
        const double s = isa_x87_st(ctx, 0);
        if (reg == 0) d = d + s;
        else if (reg == 1) d = d * s;
        else if (reg == 4) d = s - d; // FSUBRP
        else if (reg == 5) d = d - s; // FSUBP
        else if (reg == 6) d = s / d; // FDIVRP
        else if (reg == 7) d = d / s; // FDIVP
        else { raise_ud_ctx(ctx); return; }
        isa_x87_update_tag(ctx, rm);
        isa_x87_pop(ctx);
        return;
    }
    case 0xDF:
        if (reg == 0) { isa_x87_set_tag(ctx, (isa_x87_top(ctx) + rm) & 7u, 3u); isa_x87_pop(ctx); return; } // FFREEP ST(i)
        if (reg == 1) { isa_x87_swap_st(ctx, rm); return; } // FXCH7 alias
        if (reg == 2 || reg == 3) { isa_x87_copy_st0_to(ctx, rm); isa_x87_pop(ctx); return; } // FSTP8 / FSTP9 aliases
        if (reg == 5) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); isa_x87_pop(ctx); return; } // FUCOMIP
        if (reg == 6) { isa_x87_compare(ctx, isa_x87_st(ctx, 0), isa_x87_st(ctx, rm), true); isa_x87_pop(ctx); return; } // FCOMIP
        raise_ud_ctx(ctx);
        return;
    default:
        raise_ud_ctx(ctx);
        return;
    }
}
