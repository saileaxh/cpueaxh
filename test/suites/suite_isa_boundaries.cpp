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

// ============================================================================
// 5. Real-Silicon Differential Matrix for BMI1, BMI2, LZCNT/TZCNT, ADX & FMA3
// ============================================================================
bool run_bmi_adx_fma3_silicon_differential(TestContext& tctx, DifferentialOracle& oracle) {
    int leaf1[4] = {};
    int leaf7[4] = {};
    int ext1[4]  = {};
    __cpuid(leaf1, 1);
    __cpuidex(leaf7, 7, 0);
    __cpuid(ext1, 0x80000001);

    const bool has_fma3  = (leaf1[2] & (1 << 12)) != 0;
    const bool has_bmi1  = (leaf7[1] & (1 << 3))  != 0;
    const bool has_bmi2  = (leaf7[1] & (1 << 8))  != 0;
    const bool has_adx   = (leaf7[1] & (1 << 19)) != 0;
    const bool has_lzcnt = (ext1[2]  & (1 << 5))  != 0;

    struct ScalarCase {
        const char* name;
        std::vector<std::uint8_t> code;
        std::uint64_t flag_check_mask;
        bool enabled;
    };

    // Flag masks to CHECK: BMI1 defines SF/ZF/CF/OF (AF/PF undefined);
    // BEXTR defines ZF/CF/OF (SF/AF/PF undefined); LZCNT/TZCNT define CF/ZF;
    // BMI2 (except BZHI) and ADX preserve all other arithmetic flags.
    constexpr std::uint64_t kChkBmi1   = kFlagSF | kFlagZF | kFlagCF | kFlagOF;
    constexpr std::uint64_t kChkBextr  = kFlagZF | kFlagCF | kFlagOF;
    constexpr std::uint64_t kChkCnt    = kFlagZF | kFlagCF;
    constexpr std::uint64_t kFlagsArith = kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF;

    const ScalarCase scalar_cases[] = {
        // BMI1 (64-bit & 32-bit)
        { "andn_r64",   { 0xC4, 0xE2, 0xE8, 0xF2, 0xC1 }, kChkBmi1,    has_bmi1 }, // andn rax, rdx, rcx
        { "andn_r32",   { 0xC4, 0xE2, 0x68, 0xF2, 0xC1 }, kChkBmi1,    has_bmi1 }, // andn eax, edx, ecx
        { "bextr_r64",  { 0xC4, 0xE2, 0xE8, 0xF7, 0xC1 }, kChkBextr,   has_bmi1 }, // bextr rax, rcx, rdx
        { "bextr_r32",  { 0xC4, 0xE2, 0x68, 0xF7, 0xC1 }, kChkBextr,   has_bmi1 }, // bextr eax, ecx, edx
        { "blsi_r64",   { 0xC4, 0xE2, 0xF8, 0xF3, 0xD9 }, kChkBmi1,    has_bmi1 }, // blsi rax, rcx
        { "blsmsk_r64", { 0xC4, 0xE2, 0xF8, 0xF3, 0xD1 }, kChkBmi1,    has_bmi1 }, // blsmsk rax, rcx
        { "blsr_r64",   { 0xC4, 0xE2, 0xF8, 0xF3, 0xC9 }, kChkBmi1,    has_bmi1 }, // blsr rax, rcx
        { "tzcnt_r64",  { 0xF3, 0x48, 0x0F, 0xBC, 0xC1 }, kChkCnt,     has_bmi1 }, // tzcnt rax, rcx
        { "tzcnt_r32",  { 0xF3, 0x0F, 0xBC, 0xC1 },       kChkCnt,     has_bmi1 }, // tzcnt eax, ecx
        { "lzcnt_r64",  { 0xF3, 0x48, 0x0F, 0xBD, 0xC1 }, kChkCnt,     has_lzcnt },// lzcnt rax, rcx
        { "lzcnt_r32",  { 0xF3, 0x0F, 0xBD, 0xC1 },       kChkCnt,     has_lzcnt },// lzcnt eax, ecx
        // BMI2 (64-bit & 32-bit)
        { "bzhi_r64",   { 0xC4, 0xE2, 0xE8, 0xF5, 0xC1 }, kChkBmi1,    has_bmi2 }, // bzhi rax, rcx, rdx
        { "mulx_r64",   { 0xC4, 0xE2, 0xEB, 0xF6, 0xC1 }, kFlagsArith, has_bmi2 }, // mulx rax, rdx, rcx
        { "mulx_r32",   { 0xC4, 0xE2, 0x6B, 0xF6, 0xC1 }, kFlagsArith, has_bmi2 }, // mulx eax, edx, ecx
        { "pdep_r64",   { 0xC4, 0xE2, 0xEB, 0xF5, 0xC1 }, kFlagsArith, has_bmi2 }, // pdep rax, rdx, rcx
        { "pext_r64",   { 0xC4, 0xE2, 0xEA, 0xF5, 0xC1 }, kFlagsArith, has_bmi2 }, // pext rax, rdx, rcx
        { "rorx_r64",   { 0xC4, 0xE3, 0xFB, 0xF0, 0xC1, 0x17 }, kFlagsArith, has_bmi2 }, // rorx rax, rcx, 23
        { "shlx_r64",   { 0xC4, 0xE2, 0xE9, 0xF7, 0xC1 }, kFlagsArith, has_bmi2 }, // shlx rax, rcx, rdx
        { "shrx_r64",   { 0xC4, 0xE2, 0xEB, 0xF7, 0xC1 }, kFlagsArith, has_bmi2 }, // shrx rax, rcx, rdx
        { "sarx_r64",   { 0xC4, 0xE2, 0xEA, 0xF7, 0xC1 }, kFlagsArith, has_bmi2 }, // sarx rax, rcx, rdx
        // ADX (64-bit & 32-bit)
        { "adcx_r64",   { 0x66, 0x48, 0x0F, 0x38, 0xF6, 0xC1 }, kFlagsArith, has_adx },  // adcx rax, rcx
        { "adox_r64",   { 0xF3, 0x48, 0x0F, 0x38, 0xF6, 0xC1 }, kFlagsArith, has_adx },  // adox rax, rcx
        { "adcx_r32",   { 0x66, 0x0F, 0x38, 0xF6, 0xC1 },       kFlagsArith, has_adx },  // adcx eax, ecx
        { "adox_r32",   { 0xF3, 0x0F, 0x38, 0xF6, 0xC1 },       kFlagsArith, has_adx },  // adox eax, ecx
    };

    const std::uint64_t vals[] = {
        0ULL, 1ULL, 0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x0123456789ABCDEFULL,
        0x5555555555555555ULL, 0x0000000000001008ULL,
    };

    for (const auto& sc : scalar_cases) {
        if (!sc.enabled || !tctx.should_run_case(sc.name)) continue;
        std::vector<std::uint8_t> code_ret = sc.code;
        code_ret.push_back(0xC3);
        for (std::uint64_t a : vals) {
            for (std::uint64_t b : vals) {
                for (std::uint64_t fl : { kFlagsAllClear, kFlagsAllSet }) {
                    cpueaxh_x86_context c = oracle.make_clean_context(fl);
                    c.regs[0] = a; // RAX
                    c.regs[1] = b; // RCX
                    c.regs[2] = a ^ 0x0000000000000804ULL; // RDX
                    std::string err;
                    if (!oracle.verify_snippet(code_ret, c, sc.flag_check_mask, 0, nullptr, 0, false, err)) {
                        if (!tctx.record_fail(sc.name, err)) return false;
                    }
                    else {
                        tctx.record_pass();
                    }
                }
            }
        }
    }

    if (has_fma3) {
        struct FmaCase {
            const char* name;
            std::vector<std::uint8_t> code;
            bool is_f64;
        };
        const FmaCase fma_cases[] = {
            { "vfmadd213ps_ymm",  { 0xC4, 0xE2, 0x75, 0xA8, 0xC2 }, false }, // vfmadd213ps ymm0, ymm1, ymm2
            { "vfmadd213pd_ymm",  { 0xC4, 0xE2, 0xF5, 0xA8, 0xC2 }, true  }, // vfmadd213pd ymm0, ymm1, ymm2
            { "vfmsub213ps_xmm",  { 0xC4, 0xE2, 0x71, 0xAA, 0xC2 }, false }, // vfmsub213ps xmm0, xmm1, xmm2
            { "vfnmadd231pd_ymm", { 0xC4, 0xE2, 0xF5, 0xBC, 0xC2 }, true  }, // vfnmadd231pd ymm0, ymm1, ymm2
            { "vfmadd213ss",      { 0xC4, 0xE2, 0x71, 0xA9, 0xC2 }, false }, // vfmadd213ss xmm0, xmm1, xmm2
            { "vfmadd213sd",      { 0xC4, 0xE2, 0xF1, 0xA9, 0xC2 }, true  }, // vfmadd213sd xmm0, xmm1, xmm2
        };
        const float f32_vals[] = { 0.0f, 1.5f, -2.25f, 1024.5f, -0.125f, 3.1415927f };
        const double f64_vals[] = { 0.0, 1.5, -2.25, 1024.5, -0.125, 3.141592653589793 };
        for (const auto& fc : fma_cases) {
            if (!tctx.should_run_case(fc.name)) continue;
            std::vector<std::uint8_t> code_ret = fc.code;
            code_ret.push_back(0xC3);
            for (std::size_t i = 0; i < 6; ++i) {
                for (std::size_t j = 0; j < 6; ++j) {
                    cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
                    if (fc.is_f64) {
                        double a0 = f64_vals[i], a1 = f64_vals[(i + 1) % 6];
                        double b0 = f64_vals[j], b1 = f64_vals[(j + 2) % 6];
                        double c0 = f64_vals[(i + j) % 6], c1 = f64_vals[(i + j + 3) % 6];
                        std::memcpy(&c.xmm[0].low, &a0, 8); std::memcpy(&c.xmm[0].high, &a1, 8);
                        std::memcpy(&c.ymm_upper[0].low, &a1, 8); std::memcpy(&c.ymm_upper[0].high, &a0, 8);
                        std::memcpy(&c.xmm[1].low, &b0, 8); std::memcpy(&c.xmm[1].high, &b1, 8);
                        std::memcpy(&c.ymm_upper[1].low, &b1, 8); std::memcpy(&c.ymm_upper[1].high, &b0, 8);
                        std::memcpy(&c.xmm[2].low, &c0, 8); std::memcpy(&c.xmm[2].high, &c1, 8);
                        std::memcpy(&c.ymm_upper[2].low, &c1, 8); std::memcpy(&c.ymm_upper[2].high, &c0, 8);
                    }
                    else {
                        float v0[4] = { f32_vals[i], f32_vals[(i+1)%6], f32_vals[(i+2)%6], f32_vals[(i+3)%6] };
                        float v1[4] = { f32_vals[j], f32_vals[(j+1)%6], f32_vals[(j+2)%6], f32_vals[(j+3)%6] };
                        float v2[4] = { f32_vals[(i+j)%6], f32_vals[(i+j+1)%6], f32_vals[(i+j+2)%6], f32_vals[(i+j+3)%6] };
                        std::memcpy(&c.xmm[0], v0, 16); std::memcpy(&c.ymm_upper[0], v0, 16);
                        std::memcpy(&c.xmm[1], v1, 16); std::memcpy(&c.ymm_upper[1], v1, 16);
                        std::memcpy(&c.xmm[2], v2, 16); std::memcpy(&c.ymm_upper[2], v2, 16);
                    }
                    std::string err;
                    if (!oracle.verify_snippet(code_ret, c, 0, 0, nullptr, 0, false, err)) {
                        if (!tctx.record_fail(fc.name, err)) return false;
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

// ============================================================================
// 6. Real-Silicon Differential Matrix for SSSE3, SSE4.1/4.2, PCLMUL, CRC32,
//    AVX2 (Var-Shift / Broadcast / Permute / Blend), and x87 FPU Stack
// ============================================================================
bool run_sse_ext_avx2_x87_silicon_differential(TestContext& tctx, DifferentialOracle& oracle) {
    int leaf1[4] = {};
    int leaf7[4] = {};
    __cpuid(leaf1, 1);
    __cpuidex(leaf7, 7, 0);

    const bool has_ssse3  = (leaf1[2] & (1 << 9))  != 0;
    const bool has_sse41  = (leaf1[2] & (1 << 19)) != 0;
    const bool has_sse42  = (leaf1[2] & (1 << 20)) != 0;
    const bool has_pclmul = (leaf1[2] & (1 << 1))  != 0;
    const bool has_movbe  = (leaf1[2] & (1 << 22)) != 0;
    const bool has_avx2   = (leaf7[1] & (1 << 5))  != 0;

    struct VecCase {
        const char* name;
        std::vector<std::uint8_t> code;
        std::uint64_t flag_mask;
        bool enabled;
    };

    const VecCase vec_cases[] = {
        // SSSE3
        { "phaddw_xmm",    { 0x66, 0x0F, 0x38, 0x01, 0xC1 }, 0ULL, has_ssse3 },
        { "phsubd_xmm",    { 0x66, 0x0F, 0x38, 0x06, 0xC1 }, 0ULL, has_ssse3 },
        { "pmaddubsw_xmm", { 0x66, 0x0F, 0x38, 0x04, 0xC1 }, 0ULL, has_ssse3 },
        { "psignd_xmm",    { 0x66, 0x0F, 0x38, 0x0A, 0xC1 }, 0ULL, has_ssse3 },
        { "pabsd_xmm",     { 0x66, 0x0F, 0x38, 0x1E, 0xC1 }, 0ULL, has_ssse3 },
        // SSE4.1 / SSE4.2
        { "ptest_xmm",     { 0x66, 0x0F, 0x38, 0x17, 0xC1 }, kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF, has_sse41 },
        { "pmovsxbd_xmm",  { 0x66, 0x0F, 0x38, 0x21, 0xC1 }, 0ULL, has_sse41 },
        { "pmovzxwd_xmm",  { 0x66, 0x0F, 0x38, 0x33, 0xC1 }, 0ULL, has_sse41 },
        { "pmulld_xmm",    { 0x66, 0x0F, 0x38, 0x40, 0xC1 }, 0ULL, has_sse41 },
        { "pminsd_xmm",    { 0x66, 0x0F, 0x38, 0x39, 0xC1 }, 0ULL, has_sse41 },
        { "pmaxud_xmm",    { 0x66, 0x0F, 0x38, 0x3F, 0xC1 }, 0ULL, has_sse41 },
        { "pcmpeqq_xmm",   { 0x66, 0x0F, 0x38, 0x29, 0xC1 }, 0ULL, has_sse41 },
        { "pcmpgtq_xmm",   { 0x66, 0x0F, 0x38, 0x37, 0xC1 }, 0ULL, has_sse42 },
        { "blendps_xmm",   { 0x66, 0x0F, 0x3A, 0x0C, 0xC1, 0x05 }, 0ULL, has_sse41 },
        { "pclmulqdq_xmm", { 0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x11 }, 0ULL, has_pclmul },
        // AVX2 (256-bit)
        { "vpsllvd_ymm",     { 0xC4, 0xE2, 0x75, 0x47, 0xC2 }, 0ULL, has_avx2 },
        { "vpsrlvq_ymm",     { 0xC4, 0xE2, 0xF5, 0x45, 0xC2 }, 0ULL, has_avx2 },
        { "vpsravd_ymm",     { 0xC4, 0xE2, 0x75, 0x46, 0xC2 }, 0ULL, has_avx2 },
        { "vpbroadcastd_ymm",{ 0xC4, 0xE2, 0x7D, 0x58, 0xC1 }, 0ULL, has_avx2 },
        { "vpermd_ymm",      { 0xC4, 0xE2, 0x75, 0x36, 0xC2 }, 0ULL, has_avx2 },
        { "vpermq_ymm",      { 0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B }, 0ULL, has_avx2 },
        { "vpblendd_ymm",    { 0xC4, 0xE3, 0x75, 0x02, 0xC2, 0xAA }, 0ULL, has_avx2 },
        { "vinserti128_ymm", { 0xC4, 0xE3, 0x75, 0x38, 0xC2, 0x01 }, 0ULL, has_avx2 },
        { "vextracti128_xmm",{ 0xC4, 0xE3, 0x7D, 0x39, 0xC8, 0x01 }, 0ULL, has_avx2 },
        { "vperm2i128_ymm",  { 0xC4, 0xE3, 0x75, 0x46, 0xC2, 0x21 }, 0ULL, has_avx2 },
        { "mpsadbw_xmm",     { 0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x01 }, 0ULL, has_sse41 },
    };

    const std::uint64_t pat[] = {
        0ULL, 0xFFFFFFFFFFFFFFFFULL, 0x800000007FFFFFFFULL,
        0x0102030405060708ULL, 0xFFFE800100000005ULL, 0x123456789ABCDEF0ULL,
    };

    for (const auto& vc : vec_cases) {
        if (!vc.enabled || !tctx.should_run_case(vc.name)) continue;
        std::vector<std::uint8_t> code_ret = vc.code;
        code_ret.push_back(0xC3);
        for (std::size_t i = 0; i < 6; ++i) {
            for (std::size_t j = 0; j < 6; ++j) {
                cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
                c.xmm[0].low = pat[i];       c.xmm[0].high = pat[(i + 1) % 6];
                c.ymm_upper[0].low = pat[(i + 2) % 6]; c.ymm_upper[0].high = pat[(i + 3) % 6];
                c.xmm[1].low = pat[j];       c.xmm[1].high = pat[(j + 1) % 6];
                c.ymm_upper[1].low = pat[(j + 2) % 6]; c.ymm_upper[1].high = pat[(j + 3) % 6];
                c.xmm[2].low = pat[(i + j) % 6]; c.xmm[2].high = pat[(i + j + 2) % 6];
                c.ymm_upper[2].low = pat[(i + j + 4) % 6]; c.ymm_upper[2].high = pat[(i + j + 5) % 6];
                std::string err;
                if (!oracle.verify_snippet(code_ret, c, vc.flag_mask, 0, nullptr, 0, false, err)) {
                    if (!tctx.record_fail(vc.name, err)) return false;
                }
                else {
                    tctx.record_pass();
                }
            }
        }
    }

    // CRC32 (r64, r64 / r32, r8)
    if (has_sse42 && tctx.should_run_case("crc32_r64_and_r8")) {
        const std::vector<std::uint8_t> code_crc64 = { 0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC1, 0xC3 }; // crc32 rax, rcx
        const std::vector<std::uint8_t> code_crc8  = { 0xF2, 0x0F, 0x38, 0xF0, 0xC1, 0xC3 };       // crc32 eax, cl
        for (std::uint64_t a : pat) {
            for (std::uint64_t b : pat) {
                cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
                c.regs[0] = a; c.regs[1] = b;
                std::string err;
                if (!oracle.verify_snippet(code_crc64, c, 0, 0, nullptr, 0, false, err)) {
                    if (!tctx.record_fail("crc32_r64", err)) return false;
                } else tctx.record_pass();
                if (!oracle.verify_snippet(code_crc8, c, 0, 0, nullptr, 0, false, err)) {
                    if (!tctx.record_fail("crc32_r8", err)) return false;
                } else tctx.record_pass();
            }
        }
    }

    // MOVBE load & store (64-bit)
    if (has_movbe && tctx.should_run_case("movbe_load_store_64")) {
        // movbe rax, [rdx]; movbe [rdx+8], rax; ret
        const std::vector<std::uint8_t> code_mb = {
            0x48, 0x0F, 0x38, 0xF0, 0x02,
            0x48, 0x0F, 0x38, 0xF1, 0x42, 0x08,
            0xC3
        };
        const std::uint8_t init_mem[16] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0,0,0,0,0,0,0,0 };
        cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
        c.regs[2] = 0; // offset 0 in data buffer
        std::string err;
        if (!oracle.verify_snippet(code_mb, c, 0, (1u << 2), init_mem, sizeof(init_mem), false, err)) {
            if (!tctx.record_fail("movbe_load_store_64", err)) return false;
        } else tctx.record_pass();
    }

    // x87 FPU arithmetic + FSQRT pipeline vs real silicon:
    // fild qword ptr [rdx]; fld1; faddp; fsqrt; fild [rdx+8]; fmulp; fchs; fistp [rdx+16]; ret
    if (tctx.should_run_case("x87_arith_stack_silicon")) {
        const std::vector<std::uint8_t> code_x87 = {
            0xDF, 0x2A,             // fild qword ptr [rdx] (48)
            0xD9, 0xE8,             // fld1
            0xDE, 0xC1,             // faddp st(1), st(0) -> 49.0
            0xD9, 0xFA,             // fsqrt -> 7.0
            0xDF, 0x6A, 0x08,       // fild qword ptr [rdx+8] (-7)
            0xDE, 0xC9,             // fmulp st(1), st(0) -> -49.0
            0xD9, 0xE0,             // fchs -> 49.0
            0xDF, 0x7A, 0x10,       // fistp qword ptr [rdx+16]
            0xC3
        };
        std::int64_t vals_mem[3] = { 48, -7, 0 };
        cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
        c.regs[2] = 0;
        std::string err;
        if (!oracle.verify_snippet(code_x87, c, 0, (1u << 2), reinterpret_cast<const std::uint8_t*>(vals_mem), sizeof(vals_mem), false, err)) {
            if (!tctx.record_fail("x87_arith_stack_silicon", err)) return false;
        } else tctx.record_pass();
    }

    // AVX2 VPGATHERDD real-silicon differential test
    if (has_avx2 && tctx.should_run_case("vpgatherdd_ymm_silicon")) {
        // vpgatherdd ymm0, dword ptr [rdx + ymm2*4], ymm1; ret
        const std::vector<std::uint8_t> code_gather = { 0xC4, 0xE2, 0x75, 0x90, 0x04, 0x92, 0xC3 };
        std::uint32_t table[16] = {};
        for (std::uint32_t i = 0; i < 16; ++i) table[i] = 0x10000000u + i * 0x1111u;
        cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
        c.regs[2] = 0; // rdx = base of data
        const std::uint32_t mask[8] = { 0x80000000u, 0u, 0x80000000u, 0x80000000u, 0u, 0x80000000u, 0x80000000u, 0u };
        const std::uint32_t idxs[8] = { 3, 99, 7, 0, 99, 15, 2, 99 };
        std::memcpy(&c.xmm[1], &mask[0], 16); std::memcpy(&c.ymm_upper[1], &mask[4], 16);
        std::memcpy(&c.xmm[2], &idxs[0], 16); std::memcpy(&c.ymm_upper[2], &idxs[4], 16);
        std::string err;
        if (!oracle.verify_snippet(code_gather, c, 0, (1u << 2), reinterpret_cast<const std::uint8_t*>(table), sizeof(table), false, err)) {
            if (!tctx.record_fail("vpgatherdd_ymm_silicon", err)) return false;
        } else tctx.record_pass();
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
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = run_bmi_adx_fma3_silicon_differential(ctx, oracle) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = run_sse_ext_avx2_x87_silicon_differential(ctx, oracle) && ok;

    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
