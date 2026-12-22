#include "../core/oracle.hpp"

namespace cpueaxh_test_v2 {

namespace {

bool run_alu_boundary_matrix(TestContext& tctx, DifferentialOracle& oracle) {
    const auto& vals = boundary_integers64();
    const std::array<std::uint64_t, 2> flag_polarities = { kFlagsAllClear, kFlagsAllSet };

    // Binary opcodes: ADD(0x01), ADC(0x11), SUB(0x29), SBB(0x19), CMP(0x39),
    //                 AND(0x21), OR(0x09), XOR(0x31), TEST(0x85)
    struct BinDesc {
        const char*   name;
        std::uint8_t  opc64_32_16;
        std::uint8_t  opc8;
        std::uint64_t flag_mask;
    };
    static constexpr BinDesc kBinOps[] = {
        { "add",  0x01, 0x00, kArithFlagsMask },
        { "adc",  0x11, 0x10, kArithFlagsMask },
        { "sub",  0x29, 0x28, kArithFlagsMask },
        { "sbb",  0x19, 0x18, kArithFlagsMask },
        { "cmp",  0x39, 0x38, kArithFlagsMask },
        { "and",  0x21, 0x20, kLogicFlagsMask },
        { "or",   0x09, 0x08, kLogicFlagsMask },
        { "xor",  0x31, 0x30, kLogicFlagsMask },
        { "test", 0x85, 0x84, kLogicFlagsMask },
    };

    for (const auto& op : kBinOps) {
        // Widths: 0 = 8-bit, 1 = 16-bit, 2 = 32-bit, 3 = 64-bit
        for (int w = 0; w < 4; ++w) {
            std::string cname = std::string("alu_") + op.name + "_w" + std::to_string(8 << w);
            if (!tctx.should_run_case(cname)) {
                continue;
            }

            std::vector<std::uint8_t> code;
            if (w == 0) {
                // op al/bl: ModRM 0xD8 (rm=RAX/AL, reg=RBX/BL)
                code = { op.opc8, 0xD8, 0xC3 };
            }
            else if (w == 1) {
                code = { 0x66, op.opc64_32_16, 0xD8, 0xC3 };
            }
            else if (w == 2) {
                code = { op.opc64_32_16, 0xD8, 0xC3 };
            }
            else {
                // Use R8 and R13 as well via REX.WRB (0x4D): rm=R8, reg=R11 -> 0xD8
                code = { 0x48, op.opc64_32_16, 0xD8, 0xC3 };
            }

            for (std::size_t i = 0; i < vals.size(); ++i) {
                for (std::size_t j = 0; j < vals.size(); ++j) {
                    for (std::uint64_t init_rf : flag_polarities) {
                        cpueaxh_x86_context c = oracle.make_clean_context(init_rf);
                        // Dirty upper bits to verify 8/16-bit preservation vs 32-bit zero-ext!
                        c.regs[0] = vals[i] ^ (w < 3 ? 0xCAFEBABE00000000ULL : 0ULL);
                        c.regs[3] = vals[j];
                        std::string err;
                        if (!oracle.verify_snippet(code, c, op.flag_mask, 0, nullptr, 0, false, err)) {
                            std::ostringstream detail;
                            detail << err << " (lhs=" << to_hex64(c.regs[0])
                                   << " rhs=" << to_hex64(c.regs[3])
                                   << " init_rf=" << to_hex64(init_rf) << ")";
                            if (!tctx.record_fail(cname, detail.str())) return false;
                        }
                        else {
                            tctx.record_pass();
                        }
                    }
                }
            }
        }
    }
    return true;
}

bool run_unary_and_flag_preservation_boundaries(TestContext& tctx, DifferentialOracle& oracle) {
    const auto& vals = boundary_integers64();
    const std::array<std::uint64_t, 2> flag_polarities = { kFlagsAllClear, kFlagsAllSet };

    struct UnaryCase {
        const char*               name;
        std::vector<std::uint8_t> bytes;
        std::uint64_t             flag_mask; // notice: INC/DEC include CF in mask to PROVE CF is untouched!
    };
    const UnaryCase cases[] = {
        { "inc64_preserves_cf", { 0x48, 0xFF, 0xC0, 0xC3 }, kArithFlagsMask },
        { "dec64_preserves_cf", { 0x48, 0xFF, 0xC8, 0xC3 }, kArithFlagsMask },
        { "inc32_preserves_cf", { 0xFF, 0xC0, 0xC3 },       kArithFlagsMask },
        { "dec32_preserves_cf", { 0xFF, 0xC8, 0xC3 },       kArithFlagsMask },
        { "neg64_boundaries",   { 0x48, 0xF7, 0xD8, 0xC3 }, kArithFlagsMask },
        { "neg32_boundaries",   { 0xF7, 0xD8, 0xC3 },       kArithFlagsMask },
        { "neg8_boundaries",    { 0xF6, 0xD8, 0xC3 },       kArithFlagsMask },
        { "not64_no_flags",     { 0x48, 0xF7, 0xD0, 0xC3 }, kArithFlagsMask },
        { "bswap64_no_flags",   { 0x48, 0x0F, 0xC8, 0xC3 }, kArithFlagsMask },
        { "bswap32_no_flags",   { 0x0F, 0xC8, 0xC3 },       kArithFlagsMask },
    };

    for (const auto& uc : cases) {
        if (!tctx.should_run_case(uc.name)) continue;
        for (std::uint64_t v : vals) {
            for (std::uint64_t rf : flag_polarities) {
                cpueaxh_x86_context c = oracle.make_clean_context(rf);
                c.regs[0] = v;
                std::string err;
                if (!oracle.verify_snippet(uc.bytes, c, uc.flag_mask, 0, nullptr, 0, false, err)) {
                    if (!tctx.record_fail(uc.name, err + " val=" + to_hex64(v))) return false;
                }
                else {
                    tctx.record_pass();
                }
            }
        }
    }
    return true;
}

bool run_shift_rotate_boundaries(TestContext& tctx, DifferentialOracle& oracle) {
    const auto& vals = boundary_integers64();
    const std::array<std::uint64_t, 2> flag_polarities = { kFlagsAllClear, kFlagsAllSet };

    // Group 2 CL shifts/rotates: D3 /sub (32-bit), 48 D3 /sub (64-bit), 66 D3 /sub (16-bit), D2 /sub (8-bit)
    // sub: 0=ROL, 1=ROR, 2=RCL, 3=RCR, 4=SHL, 5=SHR, 7=SAR
    struct ShiftOp {
        const char*  name;
        std::uint8_t sub;
        bool         is_rotate;
    };
    static constexpr ShiftOp kOps[] = {
        { "rol", 0, true  },
        { "ror", 1, true  },
        { "rcl", 2, true  },
        { "rcr", 3, true  },
        { "shl", 4, false },
        { "shr", 5, false },
        { "sar", 7, false },
    };

    for (const auto& sop : kOps) {
        for (int w = 0; w < 4; ++w) {
            std::string cname = std::string("shift_") + sop.name + "_w" + std::to_string(8 << w);
            if (!tctx.should_run_case(cname)) continue;

            const std::uint8_t modrm = static_cast<std::uint8_t>(0xC0 | (sop.sub << 3)); // rm = RAX
            std::vector<std::uint8_t> code;
            if (w == 0)      code = { 0xD2, modrm, 0xC3 };
            else if (w == 1) code = { 0x66, 0xD3, modrm, 0xC3 };
            else if (w == 2) code = { 0xD3, modrm, 0xC3 };
            else             code = { 0x48, 0xD3, modrm, 0xC3 };

            const int width_bits = 8 << w;
            const std::uint8_t count_mask = (w == 3) ? 0x3Fu : 0x1Fu;

            for (std::uint64_t v : vals) {
                for (std::uint8_t cnt : kBoundaryShiftCounts) {
                    const std::uint8_t eff = cnt & count_mask;
                    // Check exact architecturally defined flags:
                    //   * eff == 0 -> ALL arithmetic flags MUST remain untouched!
                    //   * eff == 1 -> CF + OF (+ SF/ZF/PF for shifts) are defined!
                    //   * eff > 1  -> CF (+ SF/ZF/PF for shifts, when eff < width_bits) defined; OF undefined.
                    std::uint64_t fmask = 0;
                    if (eff == 0) {
                        fmask = kArithFlagsMask;
                    }
                    else if (sop.is_rotate) {
                        // For RCL/RCR 8/16-bit, OF is only architecturally defined when masked count == 1.
                        fmask = (eff == 1) ? (kFlagCF | kFlagOF) : kFlagCF;
                    }
                    else {
                        if (eff == 1) {
                            fmask = kFlagCF | kFlagOF | kFlagSF | kFlagZF | kFlagPF;
                        }
                        else if (eff < width_bits) {
                            fmask = kFlagCF | kFlagSF | kFlagZF | kFlagPF;
                        }
                        else {
                            fmask = kFlagSF | kFlagZF | kFlagPF;
                        }
                    }

                    for (std::uint64_t rf : flag_polarities) {
                        cpueaxh_x86_context c = oracle.make_clean_context(rf);
                        c.regs[0] = v;
                        c.regs[1] = cnt; // CL
                        std::string err;
                        if (!oracle.verify_snippet(code, c, fmask, 0, nullptr, 0, false, err)) {
                            std::ostringstream d;
                            d << err << " (val=" << to_hex64(v) << " cnt=" << static_cast<unsigned>(cnt)
                              << " rf=" << to_hex64(rf) << ")";
                            if (!tctx.record_fail(cname, d.str())) return false;
                        }
                        else {
                            tctx.record_pass();
                        }
                    }
                }
            }
        }
    }

    // SHLD / SHRD 32-bit & 64-bit by CL (0F A5 / 0F AD)
    for (bool is_shrd : { false, true }) {
        for (bool is64 : { false, true }) {
            std::string cname = std::string(is_shrd ? "shrd_" : "shld_") + (is64 ? "64" : "32");
            if (!tctx.should_run_case(cname)) continue;
            const std::uint8_t opc2 = is_shrd ? 0xAD : 0xA5;
            std::vector<std::uint8_t> code = is64
                ? std::vector<std::uint8_t>{ 0x48, 0x0F, opc2, 0xD8, 0xC3 }
                : std::vector<std::uint8_t>{ 0x0F, opc2, 0xD8, 0xC3 };
            const int width_bits = is64 ? 64 : 32;
            const std::uint8_t cmask = is64 ? 0x3Fu : 0x1Fu;

            for (std::size_t i = 0; i < vals.size(); i += 2) {
                for (std::uint8_t cnt : kBoundaryShiftCounts) {
                    const std::uint8_t eff = cnt & cmask;
                    if (eff > width_bits) continue;
                    std::uint64_t fmask = (eff == 0)
                        ? kArithFlagsMask
                        : (eff == 1 ? (kFlagCF | kFlagOF | kFlagSF | kFlagZF | kFlagPF)
                                    : (kFlagCF | kFlagSF | kFlagZF | kFlagPF));
                    for (std::uint64_t rf : flag_polarities) {
                        cpueaxh_x86_context c = oracle.make_clean_context(rf);
                        c.regs[0] = vals[i];
                        c.regs[3] = vals[(i + 7) % vals.size()];
                        c.regs[1] = cnt;
                        std::string err;
                        if (!oracle.verify_snippet(code, c, fmask, 0, nullptr, 0, false, err)) {
                            if (!tctx.record_fail(cname, err)) return false;
                        }
                        else {
                            tctx.record_pass();
                        }
                    }
                }
            }
        }
    }
    return true;
}

bool run_simd_vex_vs_sse_upper_ymm_boundaries(TestContext& tctx, DifferentialOracle& oracle) {
    // 1) Legacy SSE / SSE2 with IEEE-754 boundary floats MUST preserve YMM_UPPER0..15!
    struct SseCase {
        const char*               name;
        std::vector<std::uint8_t> code;
        bool                      is_f64;
        std::uint64_t             flag_mask;
    };
    const SseCase sse_cases[] = {
        { "sse_addps_preserves_ymm_hi",  { 0x0F, 0x58, 0xC1, 0xC3 },       false, 0 },
        { "sse_mulps_preserves_ymm_hi",  { 0x0F, 0x59, 0xC1, 0xC3 },       false, 0 },
        { "sse_addss_preserves_lanes",   { 0xF3, 0x0F, 0x58, 0xC1, 0xC3 }, false, 0 },
        { "sse2_addpd_preserves_ymm_hi", { 0x66, 0x0F, 0x58, 0xC1, 0xC3 }, true,  0 },
        { "sse2_addsd_preserves_lanes",  { 0xF2, 0x0F, 0x58, 0xC1, 0xC3 }, true,  0 },
        { "sse_ucomiss_ieee_flags",      { 0x0F, 0x2E, 0xC1, 0xC3 },       false, kArithFlagsMask },
        { "sse2_ucomisd_ieee_flags",     { 0x66, 0x0F, 0x2E, 0xC1, 0xC3 }, true,  kArithFlagsMask },
        { "sse2_pxor_preserves_ymm_hi",  { 0x66, 0x0F, 0xEF, 0xC1, 0xC3 }, true,  0 },
    };

    for (const auto& sc : sse_cases) {
        if (!tctx.should_run_case(sc.name)) continue;
        for (std::size_t i = 0; i < 10; ++i) {
            for (std::size_t j = 0; j < 10; ++j) {
                cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllSet);
                if (sc.is_f64) {
                    c.xmm[0].low  = kBoundaryF64Bits[i];
                    c.xmm[0].high = kBoundaryF64Bits[(i + 3) % 10];
                    c.xmm[1].low  = kBoundaryF64Bits[j];
                    c.xmm[1].high = kBoundaryF64Bits[(j + 5) % 10];
                }
                else {
                    c.xmm[0].low  = (static_cast<std::uint64_t>(kBoundaryF32Bits[(i + 1) % 10]) << 32) | kBoundaryF32Bits[i];
                    c.xmm[0].high = (static_cast<std::uint64_t>(kBoundaryF32Bits[(i + 2) % 10]) << 32) | kBoundaryF32Bits[(i + 3) % 10];
                    c.xmm[1].low  = (static_cast<std::uint64_t>(kBoundaryF32Bits[(j + 1) % 10]) << 32) | kBoundaryF32Bits[j];
                    c.xmm[1].high = (static_cast<std::uint64_t>(kBoundaryF32Bits[(j + 2) % 10]) << 32) | kBoundaryF32Bits[(j + 3) % 10];
                }
                std::string err;
                if (!oracle.verify_snippet(sc.code, c, sc.flag_mask, 0, nullptr, 0, false, err)) {
                    if (!tctx.record_fail(sc.name, err)) return false;
                }
                else {
                    tctx.record_pass();
                }
            }
        }
    }

    // 2) VEX 128-bit & 256-bit (only when host supports AVX):
    //    VEX.128 MUST zero destination YMM_UPPER while leaving non-destination YMM_UPPER intact!
    if (oracle.has_avx()) {
        const SseCase vex_cases[] = {
            // vaddps xmm0, xmm1, xmm2: C5 F0 58 C2
            { "vex128_vaddps_zeros_dst_ymm_hi",  { 0xC5, 0xF0, 0x58, 0xC2, 0xC3 }, false, 0 },
            // vaddps ymm0, ymm1, ymm2: C5 F4 58 C2
            { "vex256_vaddps_full256",           { 0xC5, 0xF4, 0x58, 0xC2, 0xC3 }, false, 0 },
            // vxorps xmm3, xmm1, xmm2: C5 F0 57 DA
            { "vex128_vxorps_zeros_dst_ymm_hi",  { 0xC5, 0xF0, 0x57, 0xDA, 0xC3 }, false, 0 },
            // vaddpd ymm4, ymm0, ymm1: C5 FD 58 E1
            { "vex256_vaddpd_full256",           { 0xC5, 0xFD, 0x58, 0xE1, 0xC3 }, true,  0 },
            // vaddss xmm0, xmm1, xmm2: C5 F2 58 C2
            { "vex128_vaddss_zeros_dst_ymm_hi",  { 0xC5, 0xF2, 0x58, 0xC2, 0xC3 }, false, 0 },
        };

        for (const auto& vc : vex_cases) {
            if (!tctx.should_run_case(vc.name)) continue;
            for (std::size_t i = 0; i < 10; ++i) {
                for (std::size_t j = 0; j < 10; ++j) {
                    cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
                    c.xmm[1].low        = kBoundaryF64Bits[i];
                    c.xmm[1].high       = kBoundaryF64Bits[(i + 2) % 10];
                    c.ymm_upper[1].low  = kBoundaryF64Bits[(i + 4) % 10];
                    c.ymm_upper[1].high = kBoundaryF64Bits[(i + 6) % 10];
                    c.xmm[2].low        = kBoundaryF64Bits[j];
                    c.xmm[2].high       = kBoundaryF64Bits[(j + 3) % 10];
                    c.ymm_upper[2].low  = kBoundaryF64Bits[(j + 5) % 10];
                    c.ymm_upper[2].high = kBoundaryF64Bits[(j + 7) % 10];
                    c.xmm[0]            = c.xmm[1];
                    c.ymm_upper[0]      = c.ymm_upper[1];

                    std::string err;
                    if (!oracle.verify_snippet(vc.code, c, 0, 0, nullptr, 0, false, err)) {
                        if (!tctx.record_fail(vc.name, err)) return false;
                    }
                    else {
                        tctx.record_pass();
                    }
                }
            }
        }
    }

    return true;
}

} // namespace

bool run_suite_isa_boundaries(TestContext& ctx) {
    ctx.begin_suite("isa_boundaries");
    DifferentialOracle oracle;
    if (!oracle.ready()) {
        ctx.record_fail("oracle_init", "DifferentialOracle allocation failed");
        ctx.end_suite();
        return false;
    }

    bool ok = true;
    ok = run_alu_boundary_matrix(ctx, oracle) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = run_unary_and_flag_preservation_boundaries(ctx, oracle) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = run_shift_rotate_boundaries(ctx, oracle) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = run_simd_vex_vs_sse_upper_ymm_boundaries(ctx, oracle) && ok;

    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
