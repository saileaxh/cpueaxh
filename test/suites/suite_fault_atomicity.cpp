#include "../core/oracle.hpp"

namespace cpueaxh_test_v2 {

namespace {

bool contexts_equal_ignoring_exc(const cpueaxh_x86_context& a,
                                 const cpueaxh_x86_context& b,
                                 std::string& diff)
{
    for (std::size_t r = 0; r < 16; ++r) {
        if (a.regs[r] != b.regs[r]) {
            diff = std::string("GPR ") + gpr_name(r) + " before=" + to_hex64(a.regs[r]) + " after=" + to_hex64(b.regs[r]);
            return false;
        }
    }
    if (a.rip != b.rip) {
        diff = "RIP before=" + to_hex64(a.rip) + " after=" + to_hex64(b.rip);
        return false;
    }
    if (a.rflags != b.rflags) {
        diff = "RFLAGS before=" + to_hex64(a.rflags) + " after=" + to_hex64(b.rflags);
        return false;
    }
    for (std::size_t x = 0; x < 16; ++x) {
        if (a.xmm[x].low != b.xmm[x].low || a.xmm[x].high != b.xmm[x].high ||
            a.ymm_upper[x].low != b.ymm_upper[x].low || a.ymm_upper[x].high != b.ymm_upper[x].high) {
            diff = "YMM" + std::to_string(x) + " clobbered on fault";
            return false;
        }
    }
    return true;
}

// 1) Straddling write / RMW / stack fault atomicity across [RW page][RO page].
bool test_straddling_fault_rollback_atomicity(TestContext& tctx) {
    constexpr std::uint64_t kCode = 0x100000ULL;
    constexpr std::uint64_t kRw   = 0x200000ULL;
    constexpr std::uint64_t kRo   = 0x201000ULL;
    // Unmapped at 0x202000!

    struct FaultCase {
        const char*               name;
        std::vector<std::uint8_t> code;
        std::uint64_t             rdx_init;
        std::uint64_t             rsp_init;
        std::uint64_t             expected_cr2;
    };

    const FaultCase cases[] = {
        // 8-byte store straddling RW..RO (4B in RW at 0x200FFC, 4B in RO at 0x201000)
        { "fault_atomic_mov64_store_straddle_ro", { 0x48, 0x89, 0x02 }, 0x200FFCULL, 0x200800ULL, 0x201000ULL },
        // 8-byte RMW ADD [rdx], rax straddling RW..RO
        { "fault_atomic_add64_rmw_straddle_ro",   { 0x48, 0x01, 0x02 }, 0x200FFCULL, 0x200800ULL, 0x201000ULL },
        // XADD [rdx], rax straddling RW..RO (must NOT modify RAX or RW bytes!)
        { "fault_atomic_xadd64_straddle_ro",      { 0x48, 0x0F, 0xC1, 0x02 }, 0x200FFCULL, 0x200800ULL, 0x201000ULL },
        // CMPXCHG [rdx], rbx (with RAX matching initial 4B) straddling RW..RO
        { "fault_atomic_cmpxchg64_straddle_ro",   { 0x48, 0x0F, 0xB1, 0x1A }, 0x200FFCULL, 0x200800ULL, 0x201000ULL },
        // 16-byte MOVUPS [rdx], xmm0 straddling RW..RO
        { "fault_atomic_movups_store_straddle_ro",{ 0x0F, 0x11, 0x02 }, 0x200FF8ULL, 0x200800ULL, 0x201000ULL },
        // PUSH rax where RSP = 0x201004 -> new RSP = 0x200FFC (straddles RW..RO): RSP must stay 0x201004!
        { "fault_atomic_push64_straddle_ro",      { 0x50 },             0x200800ULL, 0x201004ULL, 0x201000ULL },
        // CALL rel32 where RSP = 0x201004 -> new RSP = 0x200FFC: RSP & RIP must NOT change!
        { "fault_atomic_call_rel32_straddle_ro",  { 0xE8, 0x10, 0x00, 0x00, 0x00 }, 0x200800ULL, 0x201004ULL, 0x201000ULL },
        // POP rax where RSP = 0x201FFC -> straddles RO..Unmapped(0x202000): RAX & RSP must NOT change!
        { "fault_atomic_pop64_straddle_unmapped", { 0x58 },             0x200800ULL, 0x201FFCULL, 0x202000ULL },
        // RET where RSP = 0x201FFC -> straddles RO..Unmapped(0x202000): RSP & RIP must NOT change!
        { "fault_atomic_ret_straddle_unmapped",   { 0xC3 },             0x200800ULL, 0x201FFCULL, 0x202000ULL },
    };

    for (const auto& fc : cases) {
        if (!tctx.should_run_case(fc.name)) continue;

        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, kRw,   0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        cpueaxh_mem_map(eng, kRo,   0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

        // Stamp sentinel bytes at the end of RW and start of RO, then lock RO to read-only.
        const std::uint64_t rw_sentinel = 0xDEADBEEFCAFEBABEULL;
        const std::uint64_t ro_sentinel = 0x0123456789ABCDEFULL;
        cpueaxh_mem_write(eng, kRw + 0xFF8, &rw_sentinel, 8);
        cpueaxh_mem_write(eng, kRo,         &ro_sentinel, 8);
        cpueaxh_mem_write(eng, kRo + 0xFF8, &ro_sentinel, 8);
        cpueaxh_mem_protect(eng, kRo, 0x1000, CPUEAXH_PROT_READ);
        cpueaxh_mem_write(eng, kCode, fc.code.data(), fc.code.size());

        cpueaxh_x86_context before{};
        cpueaxh_context_read(eng, &before);
        before.rip     = kCode;
        before.rflags  = kFlagsAllClear | kFlagCF | kFlagZF;
        before.regs[0] = 0x8877665544332211ULL; // RAX
        before.regs[2] = fc.rdx_init;           // RDX
        before.regs[3] = 0x99AABBCCDDEEFF00ULL; // RBX
        before.regs[4] = fc.rsp_init;           // RSP
        before.xmm[0].low  = 0xAAAAAAAAAAAAAAAAULL;
        before.xmm[0].high = 0xBBBBBBBBBBBBBBBBULL;
        cpueaxh_context_write(eng, &before);
        cpueaxh_context_read(eng, &before);

        // Run TWICE (once cold, once warm in InstCache/BasicBlockCache) to verify both paths!
        for (int pass = 0; pass < 2; ++pass) {
            cpueaxh_context_write(eng, &before);
            cpueaxh_exception_clear(eng);

            cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + fc.code.size(), 0, 1);
            std::uint32_t exc = cpueaxh_code_exception(eng);
            std::uint64_t cr2 = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR2, &cr2);

            cpueaxh_x86_context after{};
            cpueaxh_context_read(eng, &after);
            std::uint64_t rw_after = 0;
            cpueaxh_mem_read(eng, kRw + 0xFF8, &rw_after, 8);

            std::string ctx_diff;
            bool ctx_clean = contexts_equal_ignoring_exc(before, after, ctx_diff);
            bool mem_clean = (rw_after == rw_sentinel);
            bool pf_ok     = (err != CPUEAXH_ERR_OK && exc == CPUEAXH_EXCEPTION_PF && cr2 == fc.expected_cr2);

            if (!(pf_ok && ctx_clean && mem_clean)) {
                std::ostringstream d;
                d << "pass=" << pass << " err=" << err << " exc=" << to_hex32(exc)
                  << " cr2=" << to_hex64(cr2) << " (exp " << to_hex64(fc.expected_cr2) << ")"
                  << " mem_after=" << to_hex64(rw_after) << " diff=" << ctx_diff;
                cpueaxh_close(eng);
                if (!tctx.record_fail(fc.name, d.str())) return false;
                eng = nullptr;
                break;
            }
        }
        if (eng) {
            tctx.record_pass();
            cpueaxh_close(eng);
        }
    }
    return true;
}

// 2) REP STOSB partial progress commit on mid-loop #PF.
bool test_rep_partial_progress_on_pf(TestContext& tctx) {
    if (!tctx.should_run_case("fault_rep_stosb_partial_progress")) return true;

    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
    cpueaxh_mem_map(eng, 0x201000, 0x1000, CPUEAXH_PROT_READ); // RO page!

    // F3 AA -> rep stosb
    const std::uint8_t code[] = { 0xF3, 0xAA };
    cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
    std::uint64_t rax = 0x5A, rcx = 16, rdi = 0x200FF8; // 8 bytes fit in RW, 9th byte hits RO 0x201000
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);

    cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100002, 0, 1);
    std::uint32_t exc = cpueaxh_code_exception(eng);
    std::uint64_t out_rcx = 0, out_rdi = 0, out_rip = 0, out_cr2 = 0, written8 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &out_rcx);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RDI, &out_rdi);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &out_rip);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR2, &out_cr2);
    cpueaxh_mem_read(eng, 0x200FF8, &written8, 8);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_WRITE_PROT &&
               exc == CPUEAXH_EXCEPTION_PF &&
               out_cr2 == 0x201000ULL &&
               out_rcx == 8 &&
               out_rdi == 0x201000ULL &&
               out_rip == 0x100000ULL &&
               written8 == 0x5A5A5A5A5A5A5A5AULL);
    std::ostringstream d;
    d << "err=" << err << " exc=" << to_hex32(exc) << " rcx=" << out_rcx
      << " rdi=" << to_hex64(out_rdi) << " rip=" << to_hex64(out_rip)
      << " mem=" << to_hex64(written8);
    return tctx.check(ok, "fault_rep_stosb_partial_progress", d.str());
}

// 3) Real Hardware VEH Fault Differential (#DE div-by-0, #DE signed overflow,
//    non-canonical #GP vs #SS, unaligned MOVAPS #GP).
bool test_native_veh_fault_differential(TestContext& tctx) {
    ScopedNativeVeh veh_guard;

    std::uint8_t* native_code = static_cast<std::uint8_t*>(
        ::VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    std::uint8_t* native_stack = static_cast<std::uint8_t*>(
        ::VirtualAlloc(nullptr, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));

    struct VehFaultCase {
        const char*               name;
        std::vector<std::uint8_t> code;
        std::uint64_t             rax;
        std::uint64_t             rdx;
        std::uint64_t             rcx;
        std::uint64_t             rbp;
        std::uint32_t             expected_guest_exc;
    };

    const VehFaultCase cases[] = {
        // DIV rcx with rcx = 0 -> #DE
        { "veh_div64_zero_de",
          { 0x48, 0xF7, 0xF1, 0xC3 }, 100ULL, 0ULL, 0ULL, 0ULL, CPUEAXH_EXCEPTION_DE },
        // IDIV rcx with RDX:RAX = INT64_MIN (0xFFFFFFFFFFFFFFFF:0x8000000000000000) / -1 -> #DE overflow!
        { "veh_idiv64_intmin_neg1_de",
          { 0x48, 0xF7, 0xF9, 0xC3 }, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0ULL, CPUEAXH_EXCEPTION_DE },
        // Non-canonical load via RDX (DS segment) -> #GP(0)
        { "veh_noncanonical_ds_gp0",
          { 0x48, 0x8B, 0x02, 0xC3 }, 0ULL, 0x0001000000000000ULL, 0ULL, 0ULL, CPUEAXH_EXCEPTION_GP },
        // Non-canonical load via RBP (SS segment!) -> architecturally #SS(0)!
        { "veh_noncanonical_rbp_ss0",
          { 0x48, 0x8B, 0x45, 0x00, 0xC3 }, 0ULL, 0ULL, 0ULL, 0x0001000000000000ULL, CPUEAXH_EXCEPTION_SS },
        // Unaligned MOVAPS [rdx], xmm0 (rdx = 0x200004) -> #GP(0)
        { "veh_movaps_unaligned_gp0",
          { 0x0F, 0x28, 0x02, 0xC3 }, 0ULL, 0x200004ULL, 0ULL, 0ULL, CPUEAXH_EXCEPTION_GP },
    };

    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
    cpueaxh_mem_map(eng, 0x300000, 0x4000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    bool all_ok = true;
    for (const auto& vc : cases) {
        if (!tctx.should_run_case(vc.name)) continue;

        // 1) Confirm real hardware faults too!
        std::memset(native_code, 0xCC, 64);
        std::memcpy(native_code, vc.code.data(), vc.code.size());
        cpueaxh_x86_context nctx{};
        cpueaxh_context_read(eng, &nctx);
        nctx.regs[0] = vc.rax;
        nctx.regs[1] = vc.rcx;
        nctx.regs[2] = (vc.rdx == 0x200004ULL) ? (reinterpret_cast<std::uint64_t>(native_stack) + 0x1004ULL) : vc.rdx;
        nctx.regs[4] = reinterpret_cast<std::uint64_t>(native_stack) + 0x3000ULL;
        nctx.regs[5] = vc.rbp;
        nctx.rip     = reinterpret_cast<std::uint64_t>(native_code);
        nctx.mxcsr   = 0x1F80u;

        NativeFaultRecord nfault{};
        bool native_completed = run_native_captured(&nctx, native_code, vc.code.size(), &nfault);

        // 2) Run on cpueaxh (twice: cold + warm cache!)
        for (int pass = 0; pass < 2; ++pass) {
            cpueaxh_exception_clear(eng);
            cpueaxh_mem_write(eng, 0x100000, vc.code.data(), vc.code.size());
            std::uint64_t rsp = 0x303000ULL;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &vc.rax);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &vc.rcx);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &vc.rdx);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBP, &vc.rbp);

            cpueaxh_err gerr = cpueaxh_emu_start(eng, 0x100000, 0x100000 + vc.code.size(), 0, 1);
            std::uint32_t gexc = cpueaxh_code_exception(eng);

            bool ok = (!native_completed && nfault.faulted &&
                       gerr != CPUEAXH_ERR_OK &&
                       gexc == vc.expected_guest_exc);
            if (!ok) {
                std::ostringstream d;
                d << "pass=" << pass << " native_faulted=" << nfault.faulted
                  << " win_code=" << to_hex32(nfault.win_code)
                  << " guest_err=" << gerr << " guest_exc=" << to_hex32(gexc)
                  << " (expected " << to_hex32(vc.expected_guest_exc) << ")";
                all_ok = false;
                if (!tctx.record_fail(vc.name, d.str())) {
                    cpueaxh_close(eng);
                    ::VirtualFree(native_code, 0, MEM_RELEASE);
                    ::VirtualFree(native_stack, 0, MEM_RELEASE);
                    return false;
                }
                break;
            }
            if (pass == 1) {
                tctx.record_pass();
            }
        }
    }

    cpueaxh_close(eng);
    ::VirtualFree(native_code, 0, MEM_RELEASE);
    ::VirtualFree(native_stack, 0, MEM_RELEASE);
    return all_ok;
}

} // namespace

bool run_suite_fault_atomicity(TestContext& ctx) {
    ctx.begin_suite("fault_atomicity");
    bool ok = true;
    ok = test_straddling_fault_rollback_atomicity(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_rep_partial_progress_on_pf(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_native_veh_fault_differential(ctx) && ok;
    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
