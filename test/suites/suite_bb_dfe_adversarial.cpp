#include "../core/oracle.hpp"

namespace cpueaxh_test_v2 {

namespace {

// Emit helpers for adversarial multi-instruction block synthesis.
// RDX (reg 2) is pinned as the sandboxed 512-byte DataBase pointer;
// RSP (reg 4) is the sandboxed Stack pointer;
// R15 (reg 15) is reserved for bounded loop counters.
// Available general scratch regs: RAX(0), RCX(1), RBX(3), RBP(5), RSI(6),
// RDI(7), R8(8), R9(9), R10(10), R11(11), R12(12), R13(13), R14(14).
constexpr std::array<std::uint8_t, 13> kScratchRegs = {
    0, 1, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14
};

inline void emit_rex(std::vector<std::uint8_t>& out, bool w, std::uint8_t reg, std::uint8_t rm, std::uint8_t idx = 0) {
    std::uint8_t rex = 0x40;
    if (w)        rex |= 0x08;
    if (reg >= 8) rex |= 0x04;
    if (idx >= 8) rex |= 0x02;
    if (rm  >= 8) rex |= 0x01;
    if (w || rex != 0x40) {
        out.push_back(rex);
    }
}

// Synthesize one adversarial straight-line or loop program designed to stress
// BasicBlock compilation, DFE partial-flag liveness (AF/CF/OF/PF/SF/ZF), SIB
// addressing, 32/64-bit mixing, and PUSHFQ flag observation.
std::vector<std::uint8_t> build_adversarial_program(SplitMix64& rng, bool with_loop) {
    std::vector<std::uint8_t> code;
    code.reserve(256);

    std::size_t loop_top = 0;
    if (with_loop) {
        // mov r15d, 3..7 -> 41 BF imm32
        const std::uint32_t iters = 3 + rng.next_u32(5);
        code.push_back(0x41);
        code.push_back(0xBF);
        code.push_back(static_cast<std::uint8_t>(iters));
        code.push_back(0);
        code.push_back(0);
        code.push_back(0);
        loop_top = code.size();
    }

    const std::size_t num_ops = 14 + rng.next_u32(14);
    for (std::size_t step = 0; step < num_ops; ++step) {
        const std::uint8_t r_dst = kScratchRegs[rng.next_u32(static_cast<std::uint32_t>(kScratchRegs.size()))];
        const std::uint8_t r_src = kScratchRegs[rng.next_u32(static_cast<std::uint32_t>(kScratchRegs.size()))];
        const bool is64 = (rng.next_u32(2) != 0);
        const std::uint32_t kind = rng.next_u32(15);

        switch (kind) {
        case 0: // ADD / SUB / XOR / AND / OR / CMP reg, reg
        {
            static constexpr std::uint8_t kAluOpc[] = { 0x01, 0x29, 0x31, 0x21, 0x09, 0x39 };
            const std::uint8_t opc = kAluOpc[rng.next_u32(6)];
            emit_rex(code, is64, r_src, r_dst);
            code.push_back(opc);
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_src & 7) << 3) | (r_dst & 7)));
            break;
        }
        case 1: // ADD / SUB / XOR / AND / OR / CMP reg, imm8 (0x83)
        {
            static constexpr std::uint8_t kSub[] = { 0, 5, 6, 4, 1, 7 };
            const std::uint8_t sub = kSub[rng.next_u32(6)];
            const std::uint8_t imm = static_cast<std::uint8_t>(rng.next() & 0xFF);
            emit_rex(code, is64, 0, r_dst);
            code.push_back(0x83);
            code.push_back(static_cast<std::uint8_t>(0xC0 | (sub << 3) | (r_dst & 7)));
            code.push_back(imm);
            break;
        }
        case 2: // ADC / SBB reg, reg (reads live CF!)
        {
            const std::uint8_t opc = rng.next_u32(2) ? 0x11 : 0x19;
            emit_rex(code, is64, r_src, r_dst);
            code.push_back(opc);
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_src & 7) << 3) | (r_dst & 7)));
            break;
        }
        case 3: // INC / DEC reg (writes AF/OF/SF/ZF/PF, preserves CF!)
        {
            const std::uint8_t sub = rng.next_u32(2) ? 0 : 1;
            emit_rex(code, is64, 0, r_dst);
            code.push_back(0xFF);
            code.push_back(static_cast<std::uint8_t>(0xC0 | (sub << 3) | (r_dst & 7)));
            break;
        }
        case 4: // TEST reg, reg
        {
            emit_rex(code, is64, r_src, r_dst);
            code.push_back(0x85);
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_src & 7) << 3) | (r_dst & 7)));
            break;
        }
        case 5: // Anti-DFE TRAP: PUSHFQ; POP r_dst; AND r_dst, kArithFlagsMask!
                // Forces ALL 6 arithmetic flags (including AF!) into a GPR mid-block!
        {
            code.push_back(0x9C); // pushfq
            if (r_dst >= 8) code.push_back(0x41);
            code.push_back(static_cast<std::uint8_t>(0x58 + (r_dst & 7))); // pop r_dst
            // and r_dst, 0x8D5 (CF|PF|AF|ZF|SF|OF)
            emit_rex(code, true, 0, r_dst);
            code.push_back(0x81);
            code.push_back(static_cast<std::uint8_t>(0xE0 | (r_dst & 7)));
            code.push_back(0xD5);
            code.push_back(0x08);
            code.push_back(0x00);
            code.push_back(0x00);
            break;
        }
        case 6: // CMOVcc reg, reg (reads live flags without branching!)
        {
            const std::uint8_t cond = static_cast<std::uint8_t>(rng.next_u32(16));
            emit_rex(code, is64, r_dst, r_src);
            code.push_back(0x0F);
            code.push_back(static_cast<std::uint8_t>(0x40 + cond));
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_dst & 7) << 3) | (r_src & 7)));
            break;
        }
        case 7: // LEA r64, [r_src + r_dst*scale + disp8] (SIB!)
        {
            const std::uint8_t scale = static_cast<std::uint8_t>(rng.next_u32(4));
            const std::uint8_t disp8 = static_cast<std::uint8_t>(rng.next() & 0xFF);
            emit_rex(code, true, r_dst, r_src, r_dst);
            code.push_back(0x8D);
            code.push_back(static_cast<std::uint8_t>(0x44 | ((r_dst & 7) << 3))); // mod=01, rm=100 (SIB)
            code.push_back(static_cast<std::uint8_t>((scale << 6) | ((r_dst & 7) << 3) | (r_src & 7)));
            code.push_back(disp8);
            break;
        }
        case 8: // Sandboxed Data Store: mov [rdx + disp8(0..120, aligned 8)], r_src
        {
            const std::uint8_t off = static_cast<std::uint8_t>((rng.next_u32(16)) * 8);
            emit_rex(code, is64, r_src, 2);
            code.push_back(0x89);
            code.push_back(static_cast<std::uint8_t>(0x42 | ((r_src & 7) << 3))); // [rdx + disp8]
            code.push_back(off);
            break;
        }
        case 9: // Sandboxed Data Load: mov r_dst, [rdx + disp8(0..120, aligned 8)]
        {
            const std::uint8_t off = static_cast<std::uint8_t>((rng.next_u32(16)) * 8);
            emit_rex(code, is64, r_dst, 2);
            code.push_back(0x8B);
            code.push_back(static_cast<std::uint8_t>(0x42 | ((r_dst & 7) << 3)));
            code.push_back(off);
            break;
        }
        case 10: // Sandboxed Stack SIB Store + Load: mov [rsp - 0x20], r_src; mov r_dst, [rsp - 0x20]
        {
            const std::uint8_t disp = static_cast<std::uint8_t>(0xE0); // -32 (safe redzone above saved_stack0..2!)
            emit_rex(code, true, r_src, 4);
            code.push_back(0x89);
            code.push_back(static_cast<std::uint8_t>(0x44 | ((r_src & 7) << 3)));
            code.push_back(0x24);
            code.push_back(disp);

            emit_rex(code, true, r_dst, 4);
            code.push_back(0x8B);
            code.push_back(static_cast<std::uint8_t>(0x44 | ((r_dst & 7) << 3)));
            code.push_back(0x24);
            code.push_back(disp);
            break;
        }
        case 11: // SHL / SHR / SAR reg, 1 (0xD1) OR multi-bit C1 imm8 followed by flag-killing XOR (DFE _NF!)
        {
            static constexpr std::uint8_t kShiftSub[] = { 4, 5, 7 };
            const std::uint8_t sub = kShiftSub[rng.next_u32(3)];
            if (rng.next_u32(2) == 0) {
                emit_rex(code, is64, 0, r_dst);
                code.push_back(0xD1);
                code.push_back(static_cast<std::uint8_t>(0xC0 | (sub << 3) | (r_dst & 7)));
            }
            else {
                const std::uint8_t cnt = static_cast<std::uint8_t>(2 + rng.next_u32(is64 ? 62 : 30));
                emit_rex(code, is64, 0, r_dst);
                code.push_back(0xC1);
                code.push_back(static_cast<std::uint8_t>(0xC0 | (sub << 3) | (r_dst & 7)));
                code.push_back(cnt);
                // Immediately overwrite SDM-undefined multi-bit OF via XOR r_dst, r_src (triggers DFE _NF on C1!)
                emit_rex(code, is64, r_src, r_dst);
                code.push_back(0x31);
                code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_src & 7) << 3) | (r_dst & 7)));
            }
            break;
        }
        case 12: // NOT r64/r32 (F7 /2) OR MOVZX r32/r64, byte/word ptr [rdx + off]
        {
            if (rng.next_u32(2) == 0) {
                emit_rex(code, is64, 0, r_dst);
                code.push_back(0xF7);
                code.push_back(static_cast<std::uint8_t>(0xD0 | (r_dst & 7)));
            }
            else {
                const std::uint8_t off = static_cast<std::uint8_t>(rng.next_u32(120));
                const std::uint8_t opc2 = rng.next_u32(2) ? 0xB6 : 0xB7;
                emit_rex(code, is64, r_dst, 2);
                code.push_back(0x0F);
                code.push_back(opc2);
                code.push_back(static_cast<std::uint8_t>(0x42 | ((r_dst & 7) << 3)));
                code.push_back(off);
            }
            break;
        }
        case 13: // IMUL r64/r32, r64/r32 (0F AF) followed by XOR to exercise both full-flag and DFE _NF!
        {
            emit_rex(code, is64, r_dst, r_src);
            code.push_back(0x0F);
            code.push_back(0xAF);
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_dst & 7) << 3) | (r_src & 7)));
            // Overwrite SDM-undefined SF/ZF/AF/PF after IMUL via XOR so PUSHFQ stays 100% SDM-defined!
            emit_rex(code, is64, r_src, r_dst);
            code.push_back(0x31);
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_src & 7) << 3) | (r_dst & 7)));
            break;
        }
        default: // Forward short conditional branch skipping 1 harmless XOR
        {
            const std::uint8_t cond = static_cast<std::uint8_t>(rng.next_u32(16));
            code.push_back(static_cast<std::uint8_t>(0x70 + cond));
            code.push_back(0x03); // skip 3-byte `48 31 C0` (or `4D 31 C0`)
            emit_rex(code, true, r_src, r_dst);
            code.push_back(0x31);
            code.push_back(static_cast<std::uint8_t>(0xC0 | ((r_src & 7) << 3) | (r_dst & 7)));
            break;
        }
        }
    }

    if (with_loop) {
        // dec r15d -> 41 FF CF (3 bytes)
        code.push_back(0x41);
        code.push_back(0xFF);
        code.push_back(0xCF);
        // jnz loop_top (near rel32: 0F 85 rel32 so distance never overflows rel8!)
        code.push_back(0x0F);
        code.push_back(0x85);
        const std::int32_t rel = static_cast<std::int32_t>(loop_top) - static_cast<std::int32_t>(code.size() + 4);
        code.push_back(static_cast<std::uint8_t>(rel & 0xFF));
        code.push_back(static_cast<std::uint8_t>((rel >> 8) & 0xFF));
        code.push_back(static_cast<std::uint8_t>((rel >> 16) & 0xFF));
        code.push_back(static_cast<std::uint8_t>((rel >> 24) & 0xFF));
    }

    code.push_back(0xC3); // RET
    return code;
}

// 1) 3-way adversarial program fuzzer (Native CPU vs Single-Step vs BasicBlock+DFE).
bool test_three_way_adversarial_programs(TestContext& tctx, DifferentialOracle& oracle) {
    if (!tctx.should_run_case("bb_dfe_3way_fuzz")) return true;

    const std::uint64_t base_seed = tctx.opts().has_seed ? tctx.opts().seed_override : 0x20261222ACE00001ULL;
    const std::size_t total_progs = tctx.opts().fuzz_programs;
    const auto& bvals = boundary_integers64();

    for (std::size_t p = 0; p < total_progs; ++p) {
        SplitMix64 rng(base_seed ^ ((p + 1) * 0xBF58476D1CE4E5B9ULL));
        const bool with_loop = (p % 2 == 1);
        std::vector<std::uint8_t> prog = build_adversarial_program(rng, with_loop);

        cpueaxh_x86_context init = oracle.make_clean_context((p & 1) ? kFlagsAllSet : kFlagsAllClear);
        for (int r = 0; r < 16; ++r) {
            init.regs[r] = bvals[rng.next_u32(static_cast<std::uint32_t>(bvals.size()))] ^ (rng.next() & 0xFFULL);
        }
        init.regs[2] = 0; // RDX = DataBase + 0

        std::uint8_t init_data[128];
        for (std::size_t k = 0; k < sizeof(init_data); ++k) {
            init_data[k] = static_cast<std::uint8_t>(rng.next() & 0xFF);
        }

        std::string err;
        // reg_is_data_ptr_mask = (1 << 2) for RDX; three_way_single_step = true!
        if (!oracle.verify_snippet(prog, init, kArithFlagsMask, (1u << 2), init_data, sizeof(init_data), true, err)) {
            std::ostringstream cname;
            cname << "bb_dfe_3way_fuzz_prog_" << p << "_seed_" << (base_seed + p);
            if (!tctx.record_fail(cname.str(), err)) return false;
        }
        else {
            tctx.record_pass();
        }
    }
    return true;
}

// 2) Mid-block `count` & `until` truncation flag-precision torture:
//    Verifies that stopping inside a cached BasicBlock NEVER exposes stale DFE flags!
bool test_mid_block_truncation_flag_precision(TestContext& tctx) {
    if (!tctx.should_run_case("bb_dfe_mid_block_truncation")) return true;

    // 10-instruction block where adjacent ops overwrite different subsets of flags:
    //  0: 48 83 C0 0F  add rax, 15       (sets AF if low nibble >= 1)
    //  4: 48 31 D8     xor rax, rbx      (clears CF/OF, preserves AF!)
    //  7: 48 FF C0     inc rax           (updates AF, preserves CF!)
    // 10: 48 29 C8     sub rax, rcx      (updates all 6)
    // 13: 48 21 D0     and rax, rdx      (clears CF/OF, preserves AF!)
    // 16: 48 09 D8     or  rax, rbx      (clears CF/OF, preserves AF!)
    // 19: 83 C0 01     add eax, 1        (32-bit add)
    // 22: 31 D8        xor eax, ebx      (32-bit xor)
    // 24: 48 83 E8 03  sub rax, 3
    // 28: C3           ret
    const std::uint8_t code[] = {
        0x48, 0x83, 0xC0, 0x0F,
        0x48, 0x31, 0xD8,
        0x48, 0xFF, 0xC0,
        0x48, 0x29, 0xC8,
        0x48, 0x21, 0xD0,
        0x48, 0x09, 0xD8,
        0x83, 0xC0, 0x01,
        0x31, 0xD8,
        0x48, 0x83, 0xE8, 0x03,
        0xC3
    };
    const std::uint64_t offsets[] = { 0, 4, 7, 10, 13, 16, 19, 22, 24, 28 };

    cpueaxh_engine* bb_eng = nullptr;
    cpueaxh_engine* ss_eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &bb_eng);
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &ss_eng);
    cpueaxh_set_memory_mode(bb_eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_set_memory_mode(ss_eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_mem_map(bb_eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(bb_eng, 0x200000, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
    cpueaxh_mem_map(ss_eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(ss_eng, 0x200000, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
    cpueaxh_mem_write(bb_eng, 0x100000, code, sizeof(code));
    cpueaxh_mem_write(ss_eng, 0x100000, code, sizeof(code));

    cpueaxh_x86_context init{};
    cpueaxh_context_read(bb_eng, &init);
    init.regs[0] = 0x123456789ABCDEF1ULL;
    init.regs[1] = 0x000000001111111FLL;
    init.regs[2] = 0xFFFFFFFF0F0F0F0FULL;
    init.regs[3] = 0x0102030405060708ULL;
    init.regs[4] = 0x201000ULL;
    init.rflags  = kFlagsAllSet;

    // Warm up BasicBlockCache on bb_eng first!
    cpueaxh_context_write(bb_eng, &init);
    cpueaxh_emu_start_function(bb_eng, 0x100000, 0, 100);

    // Test every `count = 1..9` AND every `until = 0x100000 + offsets[1..9]`!
    for (std::size_t k = 1; k <= 9; ++k) {
        // Reference: single-step k times
        cpueaxh_context_write(ss_eng, &init);
        for (std::size_t s = 0; s < k; ++s) {
            cpueaxh_emu_start(ss_eng, s == 0 ? 0x100000 : 0, 0, 0, 1);
        }
        cpueaxh_x86_context ref{};
        cpueaxh_context_read(ss_eng, &ref);

        // (a) Truncate by `count = k` on warmed BasicBlock engine
        cpueaxh_context_write(bb_eng, &init);
        cpueaxh_emu_start(bb_eng, 0x100000, 0, 0, k);
        cpueaxh_x86_context got_cnt{};
        cpueaxh_context_read(bb_eng, &got_cnt);

        // (b) Truncate by `until = 0x100000 + offsets[k]` on warmed BasicBlock engine
        cpueaxh_context_write(bb_eng, &init);
        cpueaxh_emu_start(bb_eng, 0x100000, 0x100000 + offsets[k], 0, 0);
        cpueaxh_x86_context got_until{};
        cpueaxh_context_read(bb_eng, &got_until);

        bool ok = (got_cnt.regs[0] == ref.regs[0] &&
                   got_cnt.rip == ref.rip &&
                   (got_cnt.rflags & kArithFlagsMask) == (ref.rflags & kArithFlagsMask) &&
                   got_until.regs[0] == ref.regs[0] &&
                   got_until.rip == ref.rip &&
                   (got_until.rflags & kArithFlagsMask) == (ref.rflags & kArithFlagsMask));
        if (!tctx.check(ok, "bb_dfe_mid_block_stop_k" + std::to_string(k),
                        "cnt_rf=" + to_hex64(got_cnt.rflags) + " until_rf=" + to_hex64(got_until.rflags) + " ref_rf=" + to_hex64(ref.rflags))) {
            cpueaxh_close(bb_eng);
            cpueaxh_close(ss_eng);
            return false;
        }
    }

    // 3) Mid-block #PF after DFE-candidate ALU ops: RFLAGS at #PF point MUST match single-step!
    const std::uint8_t fault_block[] = {
        0x48, 0x83, 0xC0, 0x0F, // add rax, 15 (sets AF=1 when low nibble=1)
        0x48, 0x31, 0xD8,       // xor rax, rbx (clears CF/OF, preserves AF=1!)
        0x48, 0x8B, 0x0E        // mov rcx, [rsi] -> #PF on unmapped RSI!
    };
    cpueaxh_mem_write(bb_eng, 0x100100, fault_block, sizeof(fault_block));
    cpueaxh_mem_write(ss_eng, 0x100100, fault_block, sizeof(fault_block));
    init.regs[6] = 0x999000ULL; // unmapped RSI
    init.rflags  = kFlagsAllClear;

    cpueaxh_context_write(bb_eng, &init);
    cpueaxh_emu_start(bb_eng, 0x100100, 0, 0, 0); // compiles & runs BB -> hits #PF at op 2!
    cpueaxh_x86_context bb_pf{};
    cpueaxh_context_read(bb_eng, &bb_pf);

    // Run a second time on already-cached BB!
    cpueaxh_context_write(bb_eng, &init);
    cpueaxh_exception_clear(bb_eng);
    cpueaxh_emu_start(bb_eng, 0x100100, 0, 0, 0);
    cpueaxh_context_read(bb_eng, &bb_pf);

    cpueaxh_context_write(ss_eng, &init);
    for (int s = 0; s < 3; ++s) {
        cpueaxh_emu_start(ss_eng, s == 0 ? 0x100100 : 0, 0, 0, 1);
    }
    cpueaxh_x86_context ss_pf{};
    cpueaxh_context_read(ss_eng, &ss_pf);

    cpueaxh_close(bb_eng);
    cpueaxh_close(ss_eng);

    bool pf_match = (bb_pf.regs[0] == ss_pf.regs[0] &&
                     bb_pf.rip == 0x100107ULL &&
                     (bb_pf.rflags & kArithFlagsMask) == (ss_pf.rflags & kArithFlagsMask));
    return tctx.check(pf_match, "bb_dfe_mid_block_pf_exact_rflags",
                      "bb_rf=" + to_hex64(bb_pf.rflags) + " ss_rf=" + to_hex64(ss_pf.rflags));
}

} // namespace

bool run_suite_bb_dfe_adversarial(TestContext& ctx) {
    ctx.begin_suite("bb_dfe_adversarial");
    DifferentialOracle oracle;
    if (!oracle.ready()) {
        ctx.record_fail("oracle_init", "DifferentialOracle allocation failed");
        ctx.end_suite();
        return false;
    }

    bool ok = true;
    ok = test_mid_block_truncation_flag_precision(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_three_way_adversarial_programs(ctx, oracle) && ok;
    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
