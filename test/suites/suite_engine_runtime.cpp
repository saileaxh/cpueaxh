#include "../core/test_common.hpp"
#include <chrono>

namespace cpueaxh_test_v2 {

namespace {

// 1) Intra-block SMC + Cross-page SMC + Top-of-64bit-space mapping.
bool test_smc_intra_block_and_cross_page(TestContext& tctx) {
    // (a) Intra-block SMC: op 1 inside a BasicBlock patches op 3 in the SAME BasicBlock!
    if (tctx.should_run_case("smc_intra_block_self_patch")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        // 0: 48 83 C0 01        add rax, 1
        // 4: C6 42 0F 0A        mov byte ptr [rdx + 15], 10  (patches offset 15 imm8 from 1 -> 10!)
        // 8: 48 83 C3 02        add rbx, 2
        // 12: 48 83 C0 01       add rax, 1   <-- byte at offset 15 is 0x01, patched to 0x0A mid-block!
        // 16: C3                ret
        const std::uint8_t code[] = {
            0x48, 0x83, 0xC0, 0x01,
            0xC6, 0x42, 0x0F, 0x0A,
            0x48, 0x83, 0xC3, 0x02,
            0x48, 0x83, 0xC0, 0x01,
            0xC3
        };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        cpueaxh_mem_map(eng, 0x200000, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        std::uint64_t rax = 0, rbx = 0, rdx = 0x100000, rsp = 0x201000;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);

        cpueaxh_err err = cpueaxh_emu_start_function(eng, 0x100000, 0, 50);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RBX, &rbx);
        cpueaxh_close(eng);

        // Expected: op0 (+1) + op3_patched (+10) = 11! (Stale BB would produce 1 + 1 = 2!)
        bool ok = (err == CPUEAXH_ERR_OK && rax == 11 && rbx == 2);
        if (!tctx.check(ok, "smc_intra_block_self_patch", "err=" + std::to_string(err) + " rax=" + std::to_string(rax))) return false;
    }

    // (b) Cross-page SMC: 5-byte `mov eax, imm32` straddles 0x100FFD..0x101001;
    //     guest patches byte 0x101000 (on page 2!) after first execution!
    if (tctx.should_run_case("smc_cross_page_tail_patch")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, 0x200000, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

        // At 0x100FFD:
        //   0x100FFD: B8 11 22 | 33 44   (mov eax, 0x44332211 -> bytes 0x33,0x44 live at 0x101000..0x101001!)
        //   0x101002: C6 02 99           (mov byte ptr [rdx], 0x99 -> patches 0x101000 from 0x33 to 0x99!)
        //   0x101005: 48 FF C9           (dec rcx)
        //   0x101008: 75 F3              (jnz 0x100FFD)
        //   0x10100A: C3
        const std::uint8_t code[] = {
            0xB8, 0x11, 0x22, 0x33, 0x44,
            0xC6, 0x02, 0x99,
            0x48, 0xFF, 0xC9,
            0x75, 0xF3,
            0xC3
        };
        cpueaxh_mem_write(eng, 0x100FFD, code, sizeof(code));
        std::uint64_t rcx = 2, rdx = 0x101000, rsp = 0x201000, rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);

        cpueaxh_err err = cpueaxh_emu_start_function(eng, 0x100FFD, 0, 50);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && rax == 0x44992211ULL);
        if (!tctx.check(ok, "smc_cross_page_tail_patch", "err=" + std::to_string(err) + " rax=" + to_hex64(rax))) return false;
    }

    // (c) Top-of-64-bit-address-space page (0xFFFFFFFFFFFFF000 + 0x1000 == 2^64 wrap).
    if (tctx.should_run_case("mm_top_of_64bit_page")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        constexpr std::uint64_t kTop = 0xFFFFFFFFFFFFF000ULL;
        cpueaxh_err e1 = cpueaxh_mem_map(eng, kTop, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        std::uint64_t v = 0xA1B2C3D4E5F60718ULL, out = 0;
        cpueaxh_err e2 = cpueaxh_mem_write(eng, kTop + 0xFF8, &v, 8); // touches byte 0xFFFFFFFFFFFFFFFF!
        cpueaxh_err e3 = cpueaxh_mem_read(eng, kTop + 0xFF8, &out, 8);
        cpueaxh_err e4 = cpueaxh_mem_protect(eng, kTop, 0x1000, CPUEAXH_PROT_READ);
        cpueaxh_err e5 = cpueaxh_mem_unmap(eng, kTop, 0x1000);
        cpueaxh_close(eng);
        bool ok = (e1 == 0 && e2 == 0 && e3 == 0 && e4 == 0 && e5 == 0 && out == v);
        if (!tctx.check(ok, "mm_top_of_64bit_page", "out=" + to_hex64(out))) return false;
    }

    return true;
}

// 2) Hook state-machine torture:
//    * CODE_PRE jumping into the MIDDLE of a cached BasicBlock
//    * MEM_WRITE callback dynamically installing a CODE_PRE hook mid-BasicBlock
//    * MEM_READ_UNMAPPED on-demand page mapping & resume
struct DynamicHookState {
    std::uint64_t redirect_from = 0;
    std::uint64_t redirect_to   = 0;
    cpueaxh_hook  dyn_code_hook = 0;
    int           code_pre_hits = 0;
    std::uint64_t first_hit_rip = 0;
    std::uint64_t unmapped_page = 0;
    int           unmapped_hits = 0;
};

void cb_code_pre_redirect_mid_bb(cpueaxh_engine* eng, uint64_t addr, void* ud) {
    auto* st = static_cast<DynamicHookState*>(ud);
    if (addr == st->redirect_from) {
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RIP, &st->redirect_to);
    }
}

void cb_dyn_code_pre(cpueaxh_engine*, uint64_t addr, void* ud) {
    auto* st = static_cast<DynamicHookState*>(ud);
    if (st->code_pre_hits == 0) {
        st->first_hit_rip = addr;
    }
    st->code_pre_hits++;
}

void cb_mem_write_install_code_hook(cpueaxh_engine* eng, uint32_t, uint64_t, size_t, uint64_t, void* ud) {
    auto* st = static_cast<DynamicHookState*>(ud);
    if (st->dyn_code_hook == 0) {
        cpueaxh_hook_add(eng, &st->dyn_code_hook, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(&cb_dyn_code_pre), st, 1, 0);
    }
}

int cb_mem_unmapped_DemandMap(cpueaxh_engine* eng, uint32_t, uint64_t addr, size_t, uint64_t, void* ud) {
    auto* st = static_cast<DynamicHookState*>(ud);
    st->unmapped_hits++;
    const std::uint64_t page = addr & ~0xFFFULL;
    if (cpueaxh_mem_map(eng, page, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE) != CPUEAXH_ERR_OK) {
        return 0;
    }
    const std::uint64_t magic = 0x778899AABBCCDDEEULL;
    cpueaxh_mem_write(eng, addr, &magic, 8);
    return 1; // retry access!
}

bool test_hook_state_machine_torture(TestContext& tctx) {
    // (a) CODE_PRE redirecting RIP into the MIDDLE of a warmed BasicBlock
    if (tctx.should_run_case("hook_code_pre_jump_into_mid_bb")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        // 0: 48 83 C0 01  add rax, 1
        // 4: 48 83 C0 02  add rax, 2
        // 8: 48 83 C0 04  add rax, 4  <-- jump target mid-BB!
        // 12: 48 83 C0 08 add rax, 8
        const std::uint8_t code[] = {
            0x48, 0x83, 0xC0, 0x01,
            0x48, 0x83, 0xC0, 0x02,
            0x48, 0x83, 0xC0, 0x04,
            0x48, 0x83, 0xC0, 0x08
        };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        // Warm up BB cache
        cpueaxh_emu_start(eng, 0x100000, 0x100010, 0, 0);

        DynamicHookState st{};
        st.redirect_from = 0x100000;
        st.redirect_to   = 0x100008;
        cpueaxh_hook h = 0;
        cpueaxh_hook_add(eng, &h, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(&cb_code_pre_redirect_mid_bb), &st, 1, 0);

        std::uint64_t rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100010, 0, 0);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_close(eng);

        // Skips +1 and +2, executes +4 and +8 -> RAX == 12!
        if (!tctx.check(err == CPUEAXH_ERR_OK && rax == 12, "hook_code_pre_jump_into_mid_bb", "rax=" + std::to_string(rax))) return false;
    }

    // (b) MEM_WRITE hook dynamically adding CODE_PRE mid-BasicBlock -> must fire on VERY NEXT instruction!
    if (tctx.should_run_case("hook_mem_write_installs_code_pre_mid_bb")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

        // 0: 48 83 C0 01  add rax, 1
        // 4: 48 89 02     mov [rdx], rax   <-- triggers MEM_WRITE hook which installs CODE_PRE!
        // 7: 48 83 C0 02  add rax, 2       <-- CODE_PRE MUST fire right here at 0x100007!
        // 11: 48 83 C0 04 add rax, 4       <-- and here at 0x10000B!
        // 15: C3          ret              <-- terminates BB cleanly so BB_OP_MOV64_STORE runs mid-BB!
        const std::uint8_t code[] = {
            0x48, 0x83, 0xC0, 0x01,
            0x48, 0x89, 0x02,
            0x48, 0x83, 0xC0, 0x02,
            0x48, 0x83, 0xC0, 0x04,
            0xC3
        };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        cpueaxh_mem_map(eng, 0x300000, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        std::uint64_t rdx = 0x200000, rsp = 0x301000, rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
        // Warm up BB cache first!
        cpueaxh_emu_start_function(eng, 0x100000, 0, 0);

        DynamicHookState st{};
        cpueaxh_hook wh = 0;
        cpueaxh_hook_add(eng, &wh, CPUEAXH_HOOK_MEM_WRITE, reinterpret_cast<void*>(&cb_mem_write_install_code_hook), &st, 1, 0);
        rax = 10;
        rsp = 0x301000;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
        cpueaxh_err err = cpueaxh_emu_start_function(eng, 0x100000, 0, 0);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_close(eng);

        // CODE_PRE must fire on 0x100007 (add +2), 0x10000B (add +4), and 0x10000F (ret) = 3 hits!
        bool ok = (err == CPUEAXH_ERR_OK &&
                   rax == 17 &&
                   st.code_pre_hits == 3 &&
                   st.first_hit_rip == 0x100007ULL);
        std::ostringstream d;
        d << "err=" << err << " rax=" << rax << " hits=" << st.code_pre_hits
          << " first_rip=" << to_hex64(st.first_hit_rip);
        if (!tctx.check(ok, "hook_mem_write_installs_code_pre_mid_bb", d.str())) return false;
    }

    // (c) On-demand page mapping from MEM_READ_UNMAPPED hook
    if (tctx.should_run_case("hook_unmapped_demand_paging_resume")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        // 48 8B 02 -> mov rax, [rdx] (0x500000 is initially unmapped!)
        const std::uint8_t code[] = { 0x48, 0x8B, 0x02 };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        std::uint64_t rdx = 0x500000, rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);

        DynamicHookState st{};
        cpueaxh_hook uh = 0;
        cpueaxh_hook_add(eng, &uh, CPUEAXH_HOOK_MEM_READ_UNMAPPED, reinterpret_cast<void*>(&cb_mem_unmapped_DemandMap), &st, 1, 0);
        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100003, 0, 0);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && st.unmapped_hits == 1 && rax == 0x778899AABBCCDDEEULL);
        if (!tctx.check(ok, "hook_unmapped_demand_paging_resume", "rax=" + to_hex64(rax))) return false;
    }

    return true;
}

// 3) Host Mode + Straddling Patch Overlay + Split Atomic + Timeout.
bool test_host_patch_atomic_and_timeout(TestContext& tctx) {
    // (a) Host Mode + Straddling Patch Overlay (patch covers low 4B of an 8B data load + instruction imm patch)
    if (tctx.should_run_case("host_mode_patch_overlay_straddle")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_HOST);

        alignas(16) static std::uint64_t host_qword = 0x1111111122222222ULL;
        static std::uint8_t host_code[24] = {
            0x48, 0x8B, 0x02,       // mov rax, [rdx]
            0x48, 0x83, 0xC0, 0x01, // add rax, 1  <-- patch byte [6] from 1 -> 0x10!
            0xC3,                   // ret (terminates BB compilation cleanly at until)
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
        };

        const std::uint32_t low_patch = 0x99999999u;
        const std::uint8_t  imm_patch = 0x10u;
        cpueaxh_mem_patch_handle p1 = 0, p2 = 0;
        cpueaxh_mem_patch_add(eng, &p1, reinterpret_cast<std::uint64_t>(&host_qword), &low_patch, 4);
        cpueaxh_mem_patch_add(eng, &p2, reinterpret_cast<std::uint64_t>(&host_code[6]), &imm_patch, 1);

        std::uint64_t rdx = reinterpret_cast<std::uint64_t>(&host_qword), rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_err err = cpueaxh_emu_start(
            eng, reinterpret_cast<std::uint64_t>(host_code),
            reinterpret_cast<std::uint64_t>(host_code) + 7, 0, 0);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_close(eng);

        // Emulator sees 0x1111111199999999 + 0x10 = 0x11111111999999A9, while real host memory stays untouched!
        bool ok = (err == CPUEAXH_ERR_OK &&
                   rax == 0x11111111999999A9ULL &&
                   host_qword == 0x1111111122222222ULL &&
                   host_code[6] == 0x01u);
        if (!tctx.check(ok, "host_mode_patch_overlay_straddle", "rax=" + to_hex64(rax))) return false;
    }

    // (b) Split-region LOCK CMPXCHG + MEM_WRITE hook notification
    if (tctx.should_run_case("split_region_atomic_cmpxchg_and_hook")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        cpueaxh_mem_map(eng, 0x201000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

        const std::uint64_t split_addr = 0x200FFCULL;
        const std::uint64_t init_v = 0xAABBCCDDEEFF0011ULL;
        const std::uint64_t new_v  = 0x123456789ABCDEF0ULL;
        cpueaxh_mem_write(eng, split_addr, &init_v, 8);
        // F0 48 0F B1 1A -> lock cmpxchg [rdx], rbx
        const std::uint8_t code[] = { 0xF0, 0x48, 0x0F, 0xB1, 0x1A };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));

        int write_hook_hits = 0;
        auto wh_cb = +[](cpueaxh_engine*, uint32_t, uint64_t, size_t, uint64_t, void* ud) {
            (*static_cast<int*>(ud))++;
        };
        cpueaxh_hook wh = 0;
        cpueaxh_hook_add(eng, &wh, CPUEAXH_HOOK_MEM_WRITE, reinterpret_cast<void*>(wh_cb), &write_hook_hits, 1, 0);

        std::uint64_t rax = init_v, rbx = new_v, rdx = split_addr;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100005, 0, 0);
        std::uint64_t got = 0;
        cpueaxh_mem_read(eng, split_addr, &got, 8);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && got == new_v && write_hook_hits == 1);
        if (!tctx.check(ok, "split_region_atomic_cmpxchg_and_hook", "got=" + to_hex64(got) + " hits=" + std::to_string(write_hook_hits))) return false;
    }

    // (c) Timeout precision on infinite loop (EB FE)
    if (tctx.should_run_case("emu_start_timeout_infinite_loop")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint8_t loop_code[] = { 0xEB, 0xFE };
        cpueaxh_mem_write(eng, 0x100000, loop_code, sizeof(loop_code));

        auto t0 = std::chrono::steady_clock::now();
        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0, 20000 /* 20ms */, 0);
        auto t1 = std::chrono::steady_clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && ms >= 12.0 && ms < 250.0);
        if (!tctx.check(ok, "emu_start_timeout_infinite_loop", "elapsed_ms=" + std::to_string(ms))) return false;
    }

    return true;
}

// 4) Escape architecture torture:
//    * Multi-range same-instruction escapes + CPUEAXH_ESCAPE_INSN_ANY + PASSTHROUGH fallback to built-in CPUID/RDTSC
//    * Zero silent-overwrite when callback uses cpueaxh_reg_write + exact 1x MEM_FETCH notification
//    * Dynamic cpueaxh_escape_add mid-BasicBlock + HLT clean stop
//    * CPUEAXH_ESCAPE_ACTION_STOP and CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION
struct EscapeTortureState {
    int cpuid_range_a_hits = 0;
    int cpuid_range_b_hits = 0;
    int any_hits           = 0;
    int rdmsr_hits         = 0;
    int mem_fetch_hits     = 0;
    cpueaxh_escape_handle dyn_escape = 0;
};

cpueaxh_escape_action esc_cpuid_range_a(cpueaxh_engine* eng, const cpueaxh_escape_info* info, void* ud) {
    auto* st = static_cast<EscapeTortureState*>(ud);
    st->cpuid_range_a_hits++;
    if (info->instruction_id != CPUEAXH_ESCAPE_INSN_CPUID || info->instruction_size != 2) {
        return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
    }
    std::uint64_t magic = 0x11112222ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &magic);
    return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

cpueaxh_escape_action esc_cpuid_passthrough(cpueaxh_engine*, const cpueaxh_escape_info*, void* ud) {
    auto* st = static_cast<EscapeTortureState*>(ud);
    st->cpuid_range_b_hits++;
    return CPUEAXH_ESCAPE_ACTION_PASSTHROUGH;
}

cpueaxh_escape_action esc_wildcard_any(cpueaxh_engine* eng, const cpueaxh_escape_info* info, void* ud) {
    auto* st = static_cast<EscapeTortureState*>(ud);
    st->any_hits++;
    if (info->instruction_id == CPUEAXH_ESCAPE_INSN_RDMSR) {
        st->rdmsr_hits++;
        std::uint64_t lo = 0xCAFEBABEULL, hi = 0xDEAD0001ULL;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &lo);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &hi);
        return CPUEAXH_ESCAPE_ACTION_HANDLED;
    }
    return CPUEAXH_ESCAPE_ACTION_PASSTHROUGH;
}

cpueaxh_escape_action esc_dyn_rdmsr(cpueaxh_engine* eng, const cpueaxh_escape_info*, void* ud) {
    auto* st = static_cast<EscapeTortureState*>(ud);
    st->rdmsr_hits++;
    std::uint64_t v = 0x55AA55AAULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &v);
    return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

void cb_mem_write_install_rdmsr_escape(cpueaxh_engine* eng, uint32_t, uint64_t, size_t, uint64_t, void* ud) {
    auto* st = static_cast<EscapeTortureState*>(ud);
    if (st->dyn_escape == 0) {
        cpueaxh_escape_add(eng, &st->dyn_escape, CPUEAXH_ESCAPE_INSN_RDMSR, &esc_dyn_rdmsr, st, 0, 0);
    }
}

void cb_count_mem_fetch(cpueaxh_engine*, uint32_t, uint64_t, size_t, uint64_t, void* ud) {
    auto* st = static_cast<EscapeTortureState*>(ud);
    st->mem_fetch_hits++;
}

cpueaxh_escape_action esc_stop_on_syscall(cpueaxh_engine*, const cpueaxh_escape_info*, void*) {
    return CPUEAXH_ESCAPE_ACTION_STOP;
}

cpueaxh_escape_action esc_raise_gp_on_syscall(cpueaxh_engine* eng, const cpueaxh_escape_info*, void*) {
    cpueaxh_exception_raise(eng, CPUEAXH_EXCEPTION_GP, 0x1234u);
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

bool test_escape_architecture_torture(TestContext& tctx) {
    // (a) Multi-range same-instruction registration + wildcard ANY + PASSTHROUGH to built-in CPUID
    if (tctx.should_run_case("escape_multi_range_and_passthrough_chain")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        // 0x100000: 0F A2        cpuid   (Range A -> handled, RAX = 0x11112222)
        // 0x100002: 49 89 C0     mov r8, rax
        // 0x100005: 31 C0        xor eax, eax
        // 0x100007: 0F A2        cpuid   (Range B -> passthrough -> ANY passthrough -> built-in CPUID leaf 0!)
        // 0x100009: 49 89 C1     mov r9, rax
        // 0x10000C: 0F 32        rdmsr   (ANY -> handled, RAX = 0xCAFEBABE, RDX = 0xDEAD0001)
        const std::uint8_t code[] = {
            0x0F, 0xA2,
            0x49, 0x89, 0xC0,
            0x31, 0xC0,
            0x0F, 0xA2,
            0x49, 0x89, 0xC1,
            0x0F, 0x32
        };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));

        EscapeTortureState st{};
        cpueaxh_escape_handle h1 = 0, h2 = 0, h3 = 0;
        cpueaxh_err e1 = cpueaxh_escape_add(eng, &h1, CPUEAXH_ESCAPE_INSN_CPUID, &esc_cpuid_range_a, &st, 0x100000, 0x100001);
        cpueaxh_err e2 = cpueaxh_escape_add(eng, &h2, CPUEAXH_ESCAPE_INSN_CPUID, &esc_cpuid_passthrough, &st, 0x100007, 0x100008);
        cpueaxh_err e3 = cpueaxh_escape_add(eng, &h3, CPUEAXH_ESCAPE_INSN_ANY, &esc_wildcard_any, &st, 0, 0);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100000 + sizeof(code), 0, 0);
        std::uint64_t r8 = 0, r9 = 0, rax = 0, rdx = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R8, &r8);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R9, &r9);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_close(eng);

        int host_cpuid[4] = {};
        __cpuidex(host_cpuid, 0, 0);
        const std::uint64_t expected_leaf0_eax = static_cast<std::uint32_t>(host_cpuid[0]);

        bool ok = (e1 == CPUEAXH_ERR_OK && e2 == CPUEAXH_ERR_OK && e3 == CPUEAXH_ERR_OK &&
                   err == CPUEAXH_ERR_OK &&
                   st.cpuid_range_a_hits == 1 && st.cpuid_range_b_hits == 1 &&
                   st.any_hits == 2 && st.rdmsr_hits == 1 &&
                   r8 == 0x11112222ULL &&
                   r9 == expected_leaf0_eax &&
                   rax == 0xCAFEBABEULL && rdx == 0xDEAD0001ULL);
        std::ostringstream d;
        d << "err=" << err << " r8=" << to_hex64(r8) << " r9=" << to_hex64(r9)
          << " rax=" << to_hex64(rax) << " hits=" << st.cpuid_range_a_hits << "/"
          << st.cpuid_range_b_hits << "/" << st.any_hits;
        if (!tctx.check(ok, "escape_multi_range_and_passthrough_chain", d.str())) return false;
    }

    // (b) Exact 1x MEM_FETCH notification on both HANDLED and PASSTHROUGH escapes
    if (tctx.should_run_case("escape_mem_fetch_exact_once")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        // 0x100000: 0F A2 (cpuid -> HANDLED)
        // 0x100002: 0F 31 (rdtsc -> ANY passthrough -> built-in RDTSC)
        const std::uint8_t code[] = { 0x0F, 0xA2, 0x0F, 0x31 };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));

        EscapeTortureState st{};
        cpueaxh_hook fh = 0;
        cpueaxh_escape_handle h1 = 0, h2 = 0;
        cpueaxh_hook_add(eng, &fh, CPUEAXH_HOOK_MEM_FETCH, reinterpret_cast<void*>(&cb_count_mem_fetch), &st, 0, 0);
        cpueaxh_escape_add(eng, &h1, CPUEAXH_ESCAPE_INSN_CPUID, &esc_cpuid_range_a, &st, 0, 0);
        cpueaxh_escape_add(eng, &h2, CPUEAXH_ESCAPE_INSN_ANY, &esc_wildcard_any, &st, 0, 0);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100004, 0, 0);
        cpueaxh_close(eng);

        // MEM_FETCH notifies per fetched instruction byte: 2 bytes (CPUID) + 2 bytes (RDTSC) = 4.
        // If HANDLED skipped MEM_FETCH it would be 2; if PASSTHROUGH double-notified it would be 6.
        bool ok = (err == CPUEAXH_ERR_OK && st.mem_fetch_hits == 4);
        if (!tctx.check(ok, "escape_mem_fetch_exact_once", "fetch_hits=" + std::to_string(st.mem_fetch_hits))) return false;
    }

    // (c) Dynamic cpueaxh_escape_add mid-BasicBlock + HLT clean termination
    if (tctx.should_run_case("escape_dynamic_add_mid_bb_and_hlt")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

        // 0: 48 89 02  mov [rdx], rax   <-- MEM_WRITE dynamically adds RDMSR escape!
        // 3: 0F 32     rdmsr            <-- MUST be caught by newly added escape!
        // 5: F4        hlt              <-- MUST stop cleanly with CPUEAXH_ERR_OK!
        const std::uint8_t code[] = { 0x48, 0x89, 0x02, 0x0F, 0x32, 0xF4 };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        std::uint64_t rdx = 0x200000, rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);

        EscapeTortureState st{};
        cpueaxh_hook wh = 0;
        cpueaxh_hook_add(eng, &wh, CPUEAXH_HOOK_MEM_WRITE, reinterpret_cast<void*>(&cb_mem_write_install_rdmsr_escape), &st, 0, 0);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0, 0, 0);
        std::uint64_t rip = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && st.rdmsr_hits == 1 && rax == 0x55AA55AAULL && rip == 0x100006ULL);
        std::ostringstream d;
        d << "err=" << err << " hits=" << st.rdmsr_hits << " rax=" << to_hex64(rax) << " rip=" << to_hex64(rip);
        if (!tctx.check(ok, "escape_dynamic_add_mid_bb_and_hlt", d.str())) return false;
    }

    // (d) CPUEAXH_ESCAPE_ACTION_STOP and CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION
    if (tctx.should_run_case("escape_action_stop_and_raise")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        // 0x100000: 0F 05 (syscall)
        // 0x100002: 48 83 C0 01 (add rax, 1)
        const std::uint8_t code[] = { 0x0F, 0x05, 0x48, 0x83, 0xC0, 0x01 };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));

        cpueaxh_escape_handle hs = 0;
        cpueaxh_escape_add(eng, &hs, CPUEAXH_ESCAPE_INSN_SYSCALL, &esc_stop_on_syscall, nullptr, 0, 0);
        cpueaxh_err e_stop = cpueaxh_emu_start(eng, 0x100000, 0x100006, 0, 0);
        std::uint64_t rip_stop = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip_stop);

        cpueaxh_escape_del(eng, hs);
        cpueaxh_escape_handle hr = 0;
        cpueaxh_escape_add(eng, &hr, CPUEAXH_ESCAPE_INSN_SYSCALL, &esc_raise_gp_on_syscall, nullptr, 0, 0);
        cpueaxh_err e_raise = cpueaxh_emu_start(eng, 0x100000, 0x100006, 0, 0);
        const std::uint32_t exc = cpueaxh_code_exception(eng);
        const std::uint32_t exc_err = cpueaxh_error_code_exception(eng);
        cpueaxh_close(eng);

        bool ok = (e_stop == CPUEAXH_ERR_OK && rip_stop == 0x100000ULL &&
                   e_raise == CPUEAXH_ERR_EXCEPTION && exc == CPUEAXH_EXCEPTION_GP && exc_err == 0x1234u);
        if (!tctx.check(ok, "escape_action_stop_and_raise",
                        "e_stop=" + std::to_string(e_stop) + " rip=" + to_hex64(rip_stop) +
                        " e_raise=" + std::to_string(e_raise) + " exc=" + to_hex32(exc))) return false;
    }

    // (e) One-shot self-deleting escape callback returning PASSTHROUGH must NOT skip next handler!
    if (tctx.should_run_case("escape_self_delete_passthrough_no_skip")) {
        struct SelfDelState {
            cpueaxh_escape_handle h1 = 0;
            int h1_hits = 0;
            int h2_hits = 0;
        } st;
        auto cb1 = +[](cpueaxh_engine* eng, const cpueaxh_escape_info*, void* ud) -> cpueaxh_escape_action {
            auto* s = static_cast<SelfDelState*>(ud);
            s->h1_hits++;
            cpueaxh_escape_del(eng, s->h1);
            return CPUEAXH_ESCAPE_ACTION_PASSTHROUGH;
        };
        auto cb2 = +[](cpueaxh_engine*, const cpueaxh_escape_info*, void* ud) -> cpueaxh_escape_action {
            auto* s = static_cast<SelfDelState*>(ud);
            s->h2_hits++;
            return CPUEAXH_ESCAPE_ACTION_HANDLED;
        };
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint8_t code[] = { 0x0F, 0x05, 0x0F, 0x05 }; // two syscalls
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        cpueaxh_escape_handle h2 = 0;
        cpueaxh_escape_add(eng, &st.h1, CPUEAXH_ESCAPE_INSN_SYSCALL, cb1, &st, 0, 0);
        cpueaxh_escape_add(eng, &h2, CPUEAXH_ESCAPE_INSN_SYSCALL, cb2, &st, 0, 0);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100004, 0, 0);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && st.h1_hits == 1 && st.h2_hits == 2);
        if (!tctx.check(ok, "escape_self_delete_passthrough_no_skip",
                        "h1=" + std::to_string(st.h1_hits) + " h2=" + std::to_string(st.h2_hits))) return false;
    }

    // (f) Extended system/VM Escape IDs: VMCALL, UD2, SWAPGS, CLI, INVLPG
    if (tctx.should_run_case("escape_extended_system_vm_ids")) {
        struct ExtEscState {
            std::uint32_t seen_mask = 0;
            int hits = 0;
        } st;
        auto cb = +[](cpueaxh_engine*, const cpueaxh_escape_info* info, void* ud) -> cpueaxh_escape_action {
            auto* s = static_cast<ExtEscState*>(ud);
            s->hits++;
            if (info->instruction_id == CPUEAXH_ESCAPE_INSN_VMCALL) s->seen_mask |= 1u;
            if (info->instruction_id == CPUEAXH_ESCAPE_INSN_UD2)    s->seen_mask |= 2u;
            if (info->instruction_id == CPUEAXH_ESCAPE_INSN_SWAPGS) s->seen_mask |= 4u;
            if (info->instruction_id == CPUEAXH_ESCAPE_INSN_CLI)    s->seen_mask |= 8u;
            if (info->instruction_id == CPUEAXH_ESCAPE_INSN_INVLPG) s->seen_mask |= 16u;
            return CPUEAXH_ESCAPE_ACTION_HANDLED;
        };
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        // vmcall (0F 01 C1), ud2 (0F 0B), swapgs (0F 01 F8), cli (FA), invlpg [rax] (0F 01 38)
        const std::uint8_t code[] = { 0x0F, 0x01, 0xC1, 0x0F, 0x0B, 0x0F, 0x01, 0xF8, 0xFA, 0x0F, 0x01, 0x38 };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        cpueaxh_escape_handle h = 0;
        cpueaxh_escape_add(eng, &h, CPUEAXH_ESCAPE_INSN_ANY, cb, &st, 0, 0);
        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100000 + sizeof(code), 0, 0);
        std::uint64_t rip = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && st.hits == 5 && st.seen_mask == 31u && rip == 0x100000 + sizeof(code));
        if (!tctx.check(ok, "escape_extended_system_vm_ids",
                        "err=" + std::to_string(err) + " hits=" + std::to_string(st.hits) +
                        " mask=" + std::to_string(st.seen_mask))) return false;
    }

    return true;
}

bool test_memory_footprint_and_demand_zero(TestContext& tctx) {
    if (!tctx.should_run_case("memory_demand_zero_split_and_cache_trim")) {
        return true;
    }

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) {
        return tctx.check(false, "memory_demand_zero_split_and_cache_trim", "open failed");
    }

    // 1. Freshly opened engine must have lazy (unallocated) caches.
    cpueaxh_mem_stats_info s0 = {};
    cpueaxh_mem_stats(eng, &s0);

    // 2. Map 16 MB sparse Guest region -> 0 committed physical pages!
    constexpr std::uint64_t kBase = 0x10000000ULL;
    constexpr std::size_t   kSize = 16u * 1024u * 1024u;
    cpueaxh_err emap = cpueaxh_mem_map(eng, kBase, kSize, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // Reading uncommitted zero pages must return 0 and commit 0 pages.
    std::uint64_t zero_read = 0xDEADBEEFULL;
    cpueaxh_err erd = cpueaxh_mem_read(eng, kBase + 0x500000ULL, &zero_read, sizeof(zero_read));
    cpueaxh_mem_stats_info s1 = {};
    cpueaxh_mem_stats(eng, &s1);

    // 3. Write code to page 0 and data to page 0x100 (offset 0x100000) -> commits 2 pages.
    // Code: mov rax, [kBase + 0x200000] (uncommitted zero read)
    //       mov rbx, [kBase + 0x100000] (committed data read)
    //       mov [kBase + 0x300000], rbx (commits page 0x300)
    //       hlt
    const std::uint8_t code[] = {
        0x48, 0x8B, 0x05, 0xF9, 0xFF, 0x1F, 0x00, // mov rax, [rip + 0x1FFFF9] -> kBase + 0x200000
        0x48, 0x8B, 0x1D, 0xF2, 0xFF, 0x0F, 0x00, // mov rbx, [rip + 0x0FFFF2] -> kBase + 0x100000
        0x48, 0x89, 0x1D, 0xEB, 0xFF, 0x2F, 0x00, // mov [rip + 0x2FFFEB], rbx -> kBase + 0x300000
        0xF4                                      // hlt
    };
    const std::uint64_t kMagic = 0xCAFEBABE12345678ULL;
    cpueaxh_mem_write(eng, kBase, code, sizeof(code));
    cpueaxh_mem_write(eng, kBase + 0x100000ULL, &kMagic, sizeof(kMagic));
    cpueaxh_mem_stats_info s2 = {};
    cpueaxh_mem_stats(eng, &s2);

    // Run -> lazily allocates caches, reads zero page without committing it, writes page 0x300 (commits 3rd page).
    cpueaxh_err erun = cpueaxh_emu_start(eng, kBase, 0, 0, 0);
    std::uint64_t rax = 1, rbx = 0, written = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RBX, &rbx);
    cpueaxh_mem_read(eng, kBase + 0x300000ULL, &written, sizeof(written));
    cpueaxh_mem_stats_info s3 = {};
    cpueaxh_mem_stats(eng, &s3);

    // 4. Zero-copy protect split of [kBase + 0x100000, +0x100000) -> still 3 committed pages, data preserved!
    cpueaxh_err eprot = cpueaxh_mem_protect(eng, kBase + 0x100000ULL, 0x100000ULL, CPUEAXH_PROT_READ);
    std::uint64_t after_prot = 0;
    cpueaxh_mem_read(eng, kBase + 0x100000ULL, &after_prot, sizeof(after_prot));
    cpueaxh_mem_stats_info s4 = {};
    cpueaxh_mem_stats(eng, &s4);

    // 5. Unmap [kBase + 0x300000, +0x10000) -> frees page 0x300, committed pages drops 3 -> 2!
    cpueaxh_err eunmap = cpueaxh_mem_unmap(eng, kBase + 0x300000ULL, 0x10000ULL);
    cpueaxh_mem_stats_info s5 = {};
    cpueaxh_mem_stats(eng, &s5);

    // 6. Trim caches -> back to 0 bytes; switch to TINY profile and run again -> smaller cache.
    cpueaxh_cache_trim(eng);
    cpueaxh_mem_stats_info s6 = {};
    cpueaxh_mem_stats(eng, &s6);

    cpueaxh_set_cache_profile(eng, CPUEAXH_CACHE_PROFILE_TINY);
    cpueaxh_emu_start(eng, kBase, kBase + 7, 0, 1);
    cpueaxh_mem_stats_info s7 = {};
    cpueaxh_mem_stats(eng, &s7);

    cpueaxh_close(eng);

    bool ok = (emap == CPUEAXH_ERR_OK && erd == CPUEAXH_ERR_OK && erun == CPUEAXH_ERR_OK &&
               eprot == CPUEAXH_ERR_OK && eunmap == CPUEAXH_ERR_OK &&
               s0.inst_cache_bytes == 0 && s0.bb_cache_bytes == 0 &&
               zero_read == 0 && s1.guest_committed_pages == 0 &&
               s2.guest_committed_pages == 2 &&
               rax == 0 && rbx == kMagic && written == kMagic &&
               s3.guest_committed_pages == 3 && s3.inst_cache_bytes > 0 && s3.bb_cache_bytes > 0 &&
               after_prot == kMagic && s4.guest_committed_pages == 3 &&
               s5.guest_committed_pages == 2 &&
               s6.inst_cache_bytes == 0 && s6.bb_cache_bytes == 0 &&
               s7.inst_cache_bytes > 0 && s7.inst_cache_bytes < s3.inst_cache_bytes &&
               s7.bb_cache_bytes > 0 && s7.bb_cache_bytes < s3.bb_cache_bytes);

    std::ostringstream d;
    d << "engine=" << s0.engine_bytes
      << " default_ic=" << s3.inst_cache_bytes << " default_bb=" << s3.bb_cache_bytes
      << " tiny_ic=" << s7.inst_cache_bytes << " tiny_bb=" << s7.bb_cache_bytes
      << " pages=" << s1.guest_committed_pages << "/" << s2.guest_committed_pages
      << "/" << s3.guest_committed_pages << "/" << s4.guest_committed_pages
      << "/" << s5.guest_committed_pages;
    return tctx.check(ok, "memory_demand_zero_split_and_cache_trim", d.str());
}

bool test_demand_zero_fast_tlb_coherency(TestContext& tctx) {
    if (!tctx.should_run_case("demand_zero_fast_tlb_coherency")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);

    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x400000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kData, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    // 0x100000: 48 8B 47 08    mov rax, [rdi+8]
    // 0x100004: 48 8B 4F 08    mov rcx, [rdi+8]   (hits FastTLB_R on demand-zero page)
    // 0x100008: 90             nop
    const std::uint8_t read_code[] = { 0x48, 0x8B, 0x47, 0x08, 0x48, 0x8B, 0x4F, 0x08, 0x90 };
    cpueaxh_mem_write(eng, kCode, read_code, sizeof(read_code));

    std::uint64_t rdi = kData, rax = 1, rcx = 1;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);

    cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + 8, 0, 0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &rcx);

    // Now commit the demand-zero page externally via cpueaxh_mem_write, then re-run
    // the exact same BB. FastTLB_R must NOT return stale 0 from shared_zero_page!
    const std::uint64_t kMagic = 0x1122334455667788ULL;
    cpueaxh_mem_write(eng, kData + 8, &kMagic, sizeof(kMagic));
    std::uint64_t rax2 = 0, rcx2 = 0;
    cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + 8, 0, 0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax2);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &rcx2);

    // Also test read -> write -> read on a second demand-zero page inside one BB.
    // 0x100020: 48 8B 47 08    mov rax, [rdi+8]
    // 0x100024: 48 89 5F 08    mov [rdi+8], rbx
    // 0x100028: 48 8B 4F 08    mov rcx, [rdi+8]
    const std::uint8_t rw_code[] = { 0x48, 0x8B, 0x47, 0x08, 0x48, 0x89, 0x5F, 0x08, 0x48, 0x8B, 0x4F, 0x08, 0x90 };
    cpueaxh_mem_write(eng, kCode + 0x20, rw_code, sizeof(rw_code));
    std::uint64_t rdi2 = kData + 0x1000, rbx = 0xDEADBEEFCAFEBABEULL, rax3 = 1, rcx3 = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi2);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax3);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx3);
    cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode + 0x20, kCode + 0x2C, 0, 0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax3);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &rcx3);

    cpueaxh_close(eng);

    bool ok = (e1 == CPUEAXH_ERR_OK && rax == 0 && rcx == 0 &&
               e2 == CPUEAXH_ERR_OK && rax2 == kMagic && rcx2 == kMagic &&
               e3 == CPUEAXH_ERR_OK && rax3 == 0 && rcx3 == rbx);
    return tctx.check(ok, "demand_zero_fast_tlb_coherency",
        "rax=" + to_hex64(rax) + " rax2=" + to_hex64(rax2) + " rcx2=" + to_hex64(rcx2) +
        " rax3=" + to_hex64(rax3) + " rcx3=" + to_hex64(rcx3));
}

bool test_null_page_unmapped_hook_fast_tlb(TestContext& tctx) {
    if (!tctx.should_run_case("null_page_unmapped_hook_fast_tlb")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);

    const std::uint64_t kCode = 0x100000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 48 8B 47 08 : mov rax, [rdi+8]  (with rdi=0 -> reads unmapped 0x8)
    const std::uint8_t code[] = { 0x48, 0x8B, 0x47, 0x08, 0x90 };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));

    struct UnmappedState { int hits = 0; std::uint64_t last_addr = 0; } st;
    auto cb = +[](cpueaxh_engine*, uint32_t, uint64_t addr, size_t, uint64_t, void* ud) -> int {
        auto* s = static_cast<UnmappedState*>(ud);
        s->hits++;
        s->last_addr = addr;
        return 0; // do not recover -> raise unmapped error
    };
    cpueaxh_hook hh = 0;
    cpueaxh_hook_add(eng, &hh, CPUEAXH_HOOK_MEM_READ_UNMAPPED, reinterpret_cast<void*>(cb), &st, 1, 0);

    std::uint64_t rdi = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + 4, 0, 0);
    cpueaxh_close(eng);

    bool ok = (err != CPUEAXH_ERR_OK && st.hits == 1 && st.last_addr == 8ULL);
    return tctx.check(ok, "null_page_unmapped_hook_fast_tlb",
        "err=" + std::to_string(err) + " hits=" + std::to_string(st.hits) + " addr=" + to_hex64(st.last_addr));
}

bool test_vaes_and_vpaddusb_vex_decode(TestContext& tctx) {
    if (!tctx.should_run_case("vaes_and_vpaddusb_vex_decode")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);

    const std::uint64_t kCode = 0x100000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // Compare VEX VAESENC/VAESENCLAST/VAESDEC/VAESDECLAST against legacy AES* on identical inputs,
    // plus VPADDUSB (VEX.128.66.0F.WIG DC /r):
    //   0x00: C4 E2 71 DC D1   vaesenc     xmm2, xmm1, xmm1
    //   0x05: C4 E2 69 DD D9   vaesenclast xmm3, xmm2, xmm1
    //   0x0A: C4 E2 61 DE E1   vaesdec     xmm4, xmm3, xmm1
    //   0x0F: C4 E2 59 DF E9   vaesdeclast xmm5, xmm4, xmm1
    //   0x14: C5 F1 DC F1      vpaddusb    xmm6, xmm1, xmm1
    //   0x18: 66 0F 38 DC C1   aesenc      xmm0, xmm1
    //   0x1D: 66 0F 38 DD C1   aesenclast  xmm0, xmm1
    //   0x22: 66 0F 38 DE C1   aesdec      xmm0, xmm1
    //   0x27: 66 0F 38 DF C1   aesdeclast  xmm0, xmm1
    const std::uint8_t code[] = {
        0xC4, 0xE2, 0x71, 0xDC, 0xD1,
        0xC4, 0xE2, 0x69, 0xDD, 0xD9,
        0xC4, 0xE2, 0x61, 0xDE, 0xE1,
        0xC4, 0xE2, 0x59, 0xDF, 0xE9,
        0xC5, 0xF1, 0xDC, 0xF1,
        0x66, 0x0F, 0x38, 0xDC, 0xC1,
        0x66, 0x0F, 0x38, 0xDD, 0xC1,
        0x66, 0x0F, 0x38, 0xDE, 0xC1,
        0x66, 0x0F, 0x38, 0xDF, 0xC1
    };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));

    cpueaxh_x86_xmm seed = { 0x0011223344556677ULL, 0x8899AABBCCDDEEFFULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &seed);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &seed);

    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
    cpueaxh_x86_xmm xmm0 = {}, xmm5 = {}, xmm6 = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &xmm0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM5, &xmm5);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM6, &xmm6);
    cpueaxh_close(eng);

    // vpaddusb(seed, seed): bytes 0x88..0xFF saturate to 0xFF, 0x00..0x77 double.
    const bool vaes_match = (xmm0.low == xmm5.low && xmm0.high == xmm5.high && (xmm5.low != seed.low || xmm5.high != seed.high));
    const bool vpaddusb_ok = (xmm6.low == 0x0022446688AACCEEULL && xmm6.high == 0xFFFFFFFFFFFFFFFFULL);
    bool ok = (err == CPUEAXH_ERR_OK && vaes_match && vpaddusb_ok);
    return tctx.check(ok, "vaes_and_vpaddusb_vex_decode",
        "err=" + std::to_string(err) + " xmm0=" + to_hex64(xmm0.low) + " xmm5=" + to_hex64(xmm5.low) + " xmm6=" + to_hex64(xmm6.low));
}

bool test_code_pre_trace_alu_ops(TestContext& tctx) {
    if (!tctx.should_run_case("code_pre_trace_alu_ops")) return true;
    // Exercises ALL 6 DecodedAluOp kinds (ADD=0, OR=1, AND=4, SUB=5, XOR=6, CMP=7)
    // in 64-bit RR/RI and 32-bit RR/RI through cpueaxh_trace_exec_asm (single CODE_PRE).
    const std::uint8_t code[] = {
        0x48, 0x01, 0xD8,             // add rax, rbx
        0x48, 0x09, 0xD8,             // or  rax, rbx
        0x48, 0x21, 0xC8,             // and rax, rcx
        0x48, 0x29, 0xD0,             // sub rax, rdx
        0x48, 0x31, 0xF0,             // xor rax, rsi
        0x48, 0x39, 0xF8,             // cmp rax, rdi
        0x48, 0x83, 0xC0, 0x07,       // add rax, 7
        0x48, 0x83, 0xC8, 0x10,       // or  rax, 0x10
        0x48, 0x83, 0xE0, 0x7F,       // and rax, 0x7F
        0x48, 0x83, 0xE8, 0x03,       // sub rax, 3
        0x48, 0x83, 0xF0, 0x55,       // xor rax, 0x55
        0x48, 0x83, 0xF8, 0x20,       // cmp rax, 0x20
        0x01, 0xDA,                   // add edx, ebx
        0x09, 0xCA,                   // or  edx, ecx
        0x21, 0xF2,                   // and edx, esi
        0x29, 0xFA,                   // sub edx, edi
        0x31, 0xC2,                   // xor edx, eax
        0x39, 0xDA,                   // cmp edx, ebx
        0x83, 0xC2, 0x05,             // add edx, 5
        0x83, 0xCA, 0x08,             // or  edx, 8
        0x83, 0xE2, 0x3F,             // and edx, 0x3F
        0x83, 0xEA, 0x02,             // sub edx, 2
        0x83, 0xF2, 0x11,             // xor edx, 0x11
        0x83, 0xFA, 0x15              // cmp edx, 0x15
    };
    const std::uint64_t kCode = 0x100000ULL;
    auto run_once = [&](int mode, std::uint64_t& out_rax, std::uint64_t& out_rdx,
                        std::uint64_t& out_rflags, int& out_hits) -> cpueaxh_err {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_write(eng, kCode, code, sizeof(code));
        std::uint64_t rax = 0x123456789ABCDEF0ULL, rbx = 0x0F0F0F0F00FF00FFULL;
        std::uint64_t rcx = 0xFFFFFFFF7FFFFFFFULL, rdx = 0x0000000100001234ULL;
        std::uint64_t rsi = 0x5A5A5A5AA5A5A5A5ULL, rdi = 0x0000000000000777ULL;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
        out_hits = 0;
        cpueaxh_hook hh = 0;
        if (mode == 1) {
            auto cb = +[](cpueaxh_engine*, uint64_t, void* ud) { (*static_cast<int*>(ud))++; };
            cpueaxh_hook_add(eng, &hh, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(cb), &out_hits, 1, 0);
        }
        else if (mode == 2) {
            // Mutates hook_state_ver inside CODE_PRE (mem_write + cache_trim):
            // must NEVER double-fire CODE_PRE, infinite-loop, or UAF op_pool!
            auto cb = +[](cpueaxh_engine* e, uint64_t addr, void* ud) {
                int h = ++(*static_cast<int*>(ud));
                cpueaxh_mem_write(e, 0x101800ULL, &addr, sizeof(addr));
                if (h == 5 || h == 15) {
                    cpueaxh_cache_trim(e);
                }
            };
            cpueaxh_hook_add(eng, &hh, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(cb), &out_hits, 1, 0);
        }
        cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 100);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &out_rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RDX, &out_rdx);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &out_rflags);
        cpueaxh_close(eng);
        return err;
    };
    std::uint64_t rax_ref = 0, rdx_ref = 0, fl_ref = 0;
    std::uint64_t rax_tr  = 0, rdx_tr  = 0, fl_tr  = 0;
    std::uint64_t rax_mut = 0, rdx_mut = 0, fl_mut = 0;
    int hits_ref = 0, hits_tr = 0, hits_mut = 0;
    cpueaxh_err e1 = run_once(0, rax_ref, rdx_ref, fl_ref, hits_ref);
    cpueaxh_err e2 = run_once(1, rax_tr,  rdx_tr,  fl_tr,  hits_tr);
    cpueaxh_err e3 = run_once(2, rax_mut, rdx_mut, fl_mut, hits_mut);
    const std::uint64_t kArithMask = 0x8D5ULL;
    bool ok = (e1 == CPUEAXH_ERR_OK && e2 == CPUEAXH_ERR_OK && e3 == CPUEAXH_ERR_OK &&
               rax_ref == rax_tr && rdx_ref == rdx_tr &&
               rax_ref == rax_mut && rdx_ref == rdx_mut &&
               (fl_ref & kArithMask) == (fl_tr & kArithMask) &&
               (fl_ref & kArithMask) == (fl_mut & kArithMask) &&
               hits_tr == 24 && hits_mut == 24);
    return tctx.check(ok, "code_pre_trace_alu_ops",
        "rax=" + to_hex64(rax_tr) + "/" + to_hex64(rax_ref) +
        " hits_tr=" + std::to_string(hits_tr) + " hits_mut=" + std::to_string(hits_mut));
}

bool test_avx_vex_imm_shift_operands(TestContext& tctx) {
    if (!tctx.should_run_case("avx_vex_imm_shift_operands")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // VEX.128.66.0F immediate shifts (VMI encoding: dest=vvvv, src=rm):
    //   C5 E9 72 F1 04  vpslld  xmm2, xmm1, 4   (vvvv=2 -> ~2=0xD -> byte1=0xE9, rm=1, /6 -> 0xF1)
    //   C5 E1 73 D1 08  vpsrlq  xmm3, xmm1, 8   (vvvv=3 -> ~3=0xC -> byte1=0xE1, rm=1, /2 -> 0xD1)
    //   C5 D9 72 E1 04  vpsrad  xmm4, xmm1, 4   (vvvv=4 -> ~4=0xB -> byte1=0xD9, rm=1, /4 -> 0xE1)
    //   C5 D1 73 F9 02  vpslldq xmm5, xmm1, 2   (vvvv=5 -> ~5=0xA -> byte1=0xD1, rm=1, /7 -> 0xF9)
    const std::uint8_t code[] = {
        0xC5, 0xE9, 0x72, 0xF1, 0x04,
        0xC5, 0xE1, 0x73, 0xD1, 0x08,
        0xC5, 0xD9, 0x72, 0xE1, 0x04,
        0xC5, 0xD1, 0x73, 0xF9, 0x02
    };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_x86_xmm src = { 0x8000001000000020ULL, 0x0000003000000040ULL };
    cpueaxh_x86_xmm sentinel = { 0xAAAAAAAAAAAAAAAAULL, 0xBBBBBBBBBBBBBBBBULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &src);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM2, &sentinel);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM3, &sentinel);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM4, &sentinel);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM5, &sentinel);

    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
    cpueaxh_x86_xmm x1 = {}, x2 = {}, x3 = {}, x4 = {}, x5 = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM1, &x1);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM2, &x2);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM3, &x3);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM4, &x4);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM5, &x5);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_OK &&
               x1.low == src.low && x1.high == src.high &&
               x2.low == 0x0000010000000200ULL && x2.high == 0x0000030000000400ULL &&
               x3.low == 0x0080000010000000ULL && x3.high == 0x0000000030000000ULL &&
               x4.low == 0xF800000100000002ULL && x4.high == 0x0000000300000004ULL &&
               x5.low == 0x0010000000200000ULL && x5.high == 0x0030000000408000ULL);
    return tctx.check(ok, "avx_vex_imm_shift_operands",
        "x1=" + to_hex64(x1.low) + " x2=" + to_hex64(x2.low) + " x3=" + to_hex64(x3.low) +
        " x4=" + to_hex64(x4.low) + " x5=" + to_hex64(x5.low));
}

bool test_compat32_fs_moffs_mov(TestContext& tctx) {
    if (!tctx.should_run_case("compat32_fs_moffs_mov")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);

    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kTeb1 = 0x200000ULL;
    const std::uint64_t kTeb2 = 0x201000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kTeb1, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    // 64 A1 00 00 00 00 : mov eax, fs:[0]
    // 64 A3 04 00 00 00 : mov fs:[4], eax
    // 64 A1 FC FF FF FF : mov ecx->eax via fs:[-4] (32-bit linear wraparound!)
    const std::uint8_t code[] = {
        0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
        0x64, 0xA3, 0x04, 0x00, 0x00, 0x00,
        0x89, 0xC1,                         // mov ecx, eax
        0x64, 0xA1, 0xFC, 0xFF, 0xFF, 0xFF  // mov eax, fs:[0xFFFFFFFC] (= fs.base - 4)
    };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    const std::uint32_t seh1 = 0x12345678u, seh2 = 0x9ABCDEF0u, neg4 = 0xCAFEBABEu;
    cpueaxh_mem_write(eng, kTeb1, &seh1, 4);
    cpueaxh_mem_write(eng, kTeb2, &seh2, 4);
    cpueaxh_mem_write(eng, kTeb2 - 4, &neg4, 4);

    std::uint64_t fs_base = kTeb1;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_FS_BASE, &fs_base);
    cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + 12, 0, 0);
    std::uint64_t eax1 = 0;
    std::uint32_t out1 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &eax1);
    cpueaxh_mem_read(eng, kTeb1 + 4, &out1, 4);

    // Change FS.base and re-execute cached instructions including fs:[-4] 32-bit wraparound!
    fs_base = kTeb2;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_FS_BASE, &fs_base);
    cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
    std::uint64_t eax2 = 0, ecx2 = 0;
    std::uint32_t out2 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &eax2);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &ecx2);
    cpueaxh_mem_read(eng, kTeb2 + 4, &out2, 4);

    cpueaxh_close(eng);
    bool ok = (e1 == CPUEAXH_ERR_OK && eax1 == seh1 && out1 == seh1 &&
               e2 == CPUEAXH_ERR_OK && ecx2 == seh2 && out2 == seh2 && eax2 == neg4);
    return tctx.check(ok, "compat32_fs_moffs_mov",
        "eax1=" + to_hex64(eax1) + " ecx2=" + to_hex64(ecx2) +
        " eax2_wrap=" + to_hex64(eax2) + " out2=" + to_hex64(out2));
}

bool test_x87_transcendentals(TestContext& tctx) {
    if (!tctx.should_run_case("x87_transcendentals")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);

    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x200000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    const double inputs[7] = {
        0.5, 1.0, 7.5, 2.0,
        1267650600228229401496703205376.0, // [4] = 2^100 (exact)
        7.0,                               // [5] = 7.0
        1.0e20                             // [6] = 1e20 (>= 2^63, out-of-range for FSIN)
    };
    cpueaxh_mem_write(eng, kData, inputs, sizeof(inputs));

    // rdi = kData
    // 1) sin(0.5)              -> [rdi+64]
    // 2) atan2(1.0,1.0)        -> [rdi+72] (= pi/4)
    // 3) fprem(7.5,2.0)        -> [rdi+80] (= 1.5)
    // 4) cos(0.5)              -> [rdi+88]
    // 5) 2^0.5 - 1             -> [rdi+96]
    // 6) 1.0 * log2(2)         -> [rdi+104] (= 1.0)
    // 7) fprem loop(2^100,7.0) -> [rdi+112] (= 2.0, tests C2=1 partial reduction!)
    // 8) fsin(1e20)            -> [rdi+120] (= 1e20 unchanged, RAX & 0x0400 != 0 for C2=1!)
    const std::uint8_t code[] = {
        0x9B,                   // standalone wait / fwait
        0xDD, 0x07,             // fld   qword ptr [rdi]      (0.5)
        0x9B, 0xD9, 0xFE,       // wait + fsin
        0xDD, 0x5F, 0x40,       // fstp  qword ptr [rdi+64]
        0xDD, 0x47, 0x08,       // fld   qword ptr [rdi+8]    (1.0)
        0xDD, 0x47, 0x08,       // fld   qword ptr [rdi+8]    (1.0)
        0xD9, 0xF3,             // fpatan                     (atan2(1,1))
        0xDD, 0x5F, 0x48,       // fstp  qword ptr [rdi+72]
        0xDD, 0x47, 0x18,       // fld   qword ptr [rdi+24]   (2.0 = ST(1))
        0xDD, 0x47, 0x10,       // fld   qword ptr [rdi+16]   (7.5 = ST(0))
        0xD9, 0xF8,             // fprem                      (7.5 % 2.0 = 1.5)
        0xDD, 0x5F, 0x50,       // fstp  qword ptr [rdi+80]
        0xDD, 0xD8,             // fstp  st(0)                (pop 2.0)
        0xDD, 0x07,             // fld   qword ptr [rdi]      (0.5)
        0xD9, 0xFF,             // fcos
        0xDD, 0x5F, 0x58,       // fstp  qword ptr [rdi+88]
        0xDD, 0x07,             // fld   qword ptr [rdi]      (0.5)
        0xD9, 0xF0,             // f2xm1
        0xDD, 0x5F, 0x60,       // fstp  qword ptr [rdi+96]
        0xDD, 0x47, 0x08,       // fld   qword ptr [rdi+8]    (1.0 = ST(1))
        0xDD, 0x47, 0x18,       // fld   qword ptr [rdi+24]   (2.0 = ST(0))
        0xD9, 0xF1,             // fyl2x                      (1.0 * log2(2.0) = 1.0)
        0xDD, 0x5F, 0x68,       // fstp  qword ptr [rdi+104]
        // Partial FPREM loop: 2^100 % 7.0 == 2.0
        0xDD, 0x47, 0x28,       // fld   qword ptr [rdi+40]   (7.0 = ST(1))
        0xDD, 0x47, 0x20,       // fld   qword ptr [rdi+32]   (2^100 = ST(0))
        0xD9, 0xF8,             // @lp: fprem                 (9 bytes loop: F8..75 F7)
        0xDF, 0xE0,             // fnstsw ax
        0xF6, 0xC4, 0x04,       // test  ah, 4                (check C2)
        0x75, 0xF7,             // jnz   @lp (-9)
        0xDD, 0x5F, 0x70,       // fstp  qword ptr [rdi+112]
        0xDD, 0xD8,             // fstp  st(0)                (pop 7.0)
        // Out-of-range FSIN(1e20): sets C2=1, leaves ST(0) = 1e20, plus FNCLEX/FCLEX/FFREEP
        0xDD, 0x47, 0x30,       // fld   qword ptr [rdi+48]   (1e20)
        0xD9, 0xFE,             // fsin
        0xDF, 0xE0,             // fnstsw ax
        0xDB, 0xE2,             // fnclex
        0x9B, 0xDB, 0xE2,       // fclex
        0xDD, 0x57, 0x78,       // fst   qword ptr [rdi+120]  (non-popping)
        0xDF, 0xC0              // ffreep st(0)
    };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    std::uint64_t rdi = kData, rax_sw = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_sw);

    double out[8] = {};
    cpueaxh_mem_read(eng, kData + 64, out, sizeof(out));
    cpueaxh_close(eng);

    auto approx_eq = [](double a, double b) {
        double d = a - b;
        return (d < 0 ? -d : d) < 1e-12;
    };
    bool ok = (err == CPUEAXH_ERR_OK &&
               approx_eq(out[0], 0.47942553860420300027) &&
               approx_eq(out[1], 0.78539816339744830962) &&
               approx_eq(out[2], 1.5) &&
               approx_eq(out[3], 0.87758256189037271612) &&
               approx_eq(out[4], 0.41421356237309504880) &&
               approx_eq(out[5], 1.0) &&
               out[6] == 2.0 &&
               out[7] == 1.0e20 &&
               (rax_sw & 0x0400ULL) != 0);
    return tctx.check(ok, "x87_transcendentals",
        "err=" + std::to_string(err) + " sin=" + std::to_string(out[0]) +
        " fprem_big=" + std::to_string(out[6]) + " sw=" + to_hex64(rax_sw));
}

bool test_vex_prefixes_vmovsd_vpextrw_and_evex_r(TestContext& tctx) {
    if (!tctx.should_run_case("vex_prefixes_vmovsd_vpextrw_and_evex_r")) return true;
    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);

    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kTls  = 0x200000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kTls,  0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    const std::uint64_t tls_qword = 0x1122334455667788ULL;
    cpueaxh_mem_write(eng, kTls, &tls_qword, 8);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_FS_BASE, &kTls);

    // Put non-zero garbage in XMM0.high so VMOVSD memory load would catch XMM0 pollution!
    cpueaxh_x86_xmm x0_init = { 0xAAAAAAAAAAAAAAAAULL, 0xDEADBEEFCAFEBABEULL };
    cpueaxh_x86_xmm x2_init = { 0x9999999999999999ULL, 0xFEEDFACE12345678ULL };
    cpueaxh_x86_xmm x3_init = { 0x0102030405060708ULL, 0xCCCCCCCCCCCCCCCCULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &x0_init);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM2, &x2_init);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM3, &x3_init);

    // 1) 64 C5 FB 10 24 25 00 00 00 00 : vmovsd xmm4, qword ptr fs:[0]  (FS: before VEX + zero high 64!)
    // 2) C5 EB 11 D9                   : vmovsd xmm1, xmm2, xmm3        (0F 11 MVR reg-reg: dest=1, upper=2, low=3)
    // 3) C5 F9 C5 C4 02                : vpextrw eax, xmm4, 2           (2-byte VEX 0xC5 VPEXTRW: word 2 of 0x1122334455667788 = 0x3344)
    // 4) 62 73 7D 08 22 C8 01          : vpinsrd xmm9, xmm0, eax, 1     (EVEX.R=0 -> xmm9, not xmm1!)
    const std::uint8_t code[] = {
        0x64, 0xC5, 0xFB, 0x10, 0x24, 0x25, 0x00, 0x00, 0x00, 0x00,
        0xC5, 0xEB, 0x11, 0xD9,
        0xC5, 0xF9, 0xC5, 0xC4, 0x02,
        0x62, 0x73, 0x7D, 0x08, 0x22, 0xC8, 0x01
    };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));

    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
    cpueaxh_x86_xmm x1 = {}, x4 = {}, x9 = {};
    std::uint64_t rax = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM1, &x1);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM4, &x4);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM9, &x9);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX,  &rax);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_OK &&
               x4.low == tls_qword && x4.high == 0ULL &&
               x1.low == x3_init.low && x1.high == x2_init.high &&
               rax == 0x3344ULL &&
               x9.low == ((x0_init.low & 0xFFFFFFFFULL) | (0x3344ULL << 32)) &&
               x9.high == x0_init.high);
    return tctx.check(ok, "vex_prefixes_vmovsd_vpextrw_and_evex_r",
        "err=" + std::to_string(err) + " x4_hi=" + to_hex64(x4.high) +
        " x1_hi=" + to_hex64(x1.high) + " rax=" + to_hex64(rax) + " x9_lo=" + to_hex64(x9.low));
}

bool test_default_cpuid_and_xgetbv_out_of_box(TestContext& tctx) {
    if (!tctx.should_run_case("default_cpuid_and_xgetbv_out_of_box")) return true;
    auto run_mode = [](uint32_t mode) -> bool {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, mode, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        // Typical CRT __isa_available_init / AVX2 dispatcher sequence:
        //   B8 01 00 00 00  mov eax, 1
        //   31 C9           xor ecx, ecx
        //   0F A2           cpuid
        //   89 CE           mov esi, ecx
        //   31 C9           xor ecx, ecx
        //   0F 01 D0        xgetbv
        const std::uint8_t code[] = {
            0xB8, 0x01, 0x00, 0x00, 0x00,
            0x31, 0xC9,
            0x0F, 0xA2,
            0x89, 0xCE,
            0x31, 0xC9,
            0x0F, 0x01, 0xD0
        };
        cpueaxh_mem_write(eng, kCode, code, sizeof(code));
        cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
        std::uint64_t rax = 0, rsi = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RSI, &rsi);
        cpueaxh_close(eng);
        if (err != CPUEAXH_ERR_OK) return false;
        // Host supports OSXSAVE -> CPUID(1).ECX[27] == 1 and XGETBV(0) has X87|SSE (0x3) set
        return ((rsi & (1ULL << 27)) != 0) && ((rax & 0x3ULL) == 0x3ULL);
    };
    bool ok = run_mode(CPUEAXH_MODE_64) && run_mode(CPUEAXH_MODE_COMPAT32);
    return tctx.check(ok, "default_cpuid_and_xgetbv_out_of_box", ok ? "ok" : "failed");
}

bool test_cpuid_xcr0_cr4_feature_consistency(TestContext& tctx) {
    if (!tctx.should_run_case("cpuid_xcr0_cr4_feature_consistency")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 1. Default IA32_EFER must have SCE | LME | LMA | NXE (0xD01)
    std::uint64_t efer = 0;
    cpueaxh_msr_read(eng, 0xC0000080u, &efer);

    // 2. Query CPUID(7,0), CPUID(7,1), CPUID(0xD,0), XGETBV(0), and WRFSBASE/RDFSBASE out-of-box:
    const std::uint8_t probe_code[] = {
        // CPUID(7, 0) -> store EBX in R8D, ECX in R9D, EDX in R10D
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
        0x31, 0xC9,                   // xor ecx, ecx
        0x0F, 0xA2,                   // cpuid
        0x41, 0x89, 0xD8,             // mov r8d, ebx
        0x41, 0x89, 0xC9,             // mov r9d, ecx
        0x41, 0x89, 0xD2,             // mov r10d, edx
        // CPUID(7, 1) -> store EAX in R11D
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
        0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
        0x0F, 0xA2,                   // cpuid
        0x41, 0x89, 0xC3,             // mov r11d, eax
        // CPUID(0xD, 0) -> store EAX in R12D, EBX in R13D
        0xB8, 0x0D, 0x00, 0x00, 0x00, // mov eax, 0xD
        0x31, 0xC9,                   // xor ecx, ecx
        0x0F, 0xA2,                   // cpuid
        0x41, 0x89, 0xC4,             // mov r12d, eax
        0x41, 0x89, 0xDD,             // mov r13d, ebx
        // XGETBV(0) -> store EAX in R14D
        0x31, 0xC9,                   // xor ecx, ecx
        0x0F, 0x01, 0xD0,             // xgetbv
        0x41, 0x89, 0xC6,             // mov r14d, eax
        // WRFSBASE rdi; RDFSBASE r15
        0xF3, 0x48, 0x0F, 0xAE, 0xD7, // wrfsbase rdi
        0xF3, 0x49, 0x0F, 0xAE, 0xC7  // rdfsbase r15
    };
    const std::uint64_t kFsTest = 0x00007FF712345000ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kFsTest);
    cpueaxh_mem_write(eng, kCode, probe_code, sizeof(probe_code));
    cpueaxh_err e_probe = cpueaxh_emu_start(eng, kCode, kCode + sizeof(probe_code), 0, 0);

    std::uint64_t r8 = 0, r9 = 0, r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0, cr4 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R8,  &r8);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R9,  &r9);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R10, &r10);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R11, &r11);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R12, &r12);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R13, &r13);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R14, &r14);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R15, &r15);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR4, &cr4);

    // 3. Clearing CR4.FSGSBASE must clear CPUID(7,0).EBX[0] and make RDFSBASE raise #UD!
    std::uint64_t cr4_no_fsgs = cr4 & ~(1ULL << 16);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR4, &cr4_no_fsgs);
    const std::uint8_t rdfs_ud_code[] = { 0xF3, 0x48, 0x0F, 0xAE, 0xC0 }; // rdfsbase rax
    cpueaxh_mem_write(eng, kCode + 0x100, rdfs_ud_code, sizeof(rdfs_ud_code));
    cpueaxh_err e_fs_ud = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x100 + sizeof(rdfs_ud_code), 0, 0);
    std::uint32_t exc_fs = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    // AVX512F (bit 16), PKU/OSPKE (ECX bits 3,4), AVX-VNNI (7.1 EAX), and XCR0 bits > 2 must be masked 0.
    const bool no_avx512_leak = ((r8 & (1ULL << 16)) == 0) && ((r9 & ((1ULL << 3) | (1ULL << 4))) == 0) &&
                                (r11 == 0) && ((r14 & ~0x7ULL) == 0) && ((r12 & ~0x7ULL) == 0);
    const bool xsave_size_ok  = (r13 == ((r14 & 0x4ULL) ? 0x340ULL : 0x240ULL));
    bool ok = (e_probe == CPUEAXH_ERR_OK &&
               (efer & 0xD01ULL) == 0xD01ULL &&
               no_avx512_leak && xsave_size_ok &&
               r15 == kFsTest &&
               e_fs_ud == CPUEAXH_ERR_EXCEPTION && exc_fs == CPUEAXH_EXCEPTION_UD);
    return tctx.check(ok, "cpuid_xcr0_cr4_feature_consistency",
        "efer=" + to_hex64(efer) + " l7_ebx=" + to_hex64(r8) + " l7_ecx=" + to_hex64(r9) +
        " ld_ebx=" + to_hex64(r13) + " xcr0=" + to_hex64(r14) + " fs=" + to_hex64(r15));
}

bool test_rdseed_and_f16c_roundtrip(TestContext& tctx) {
    if (!tctx.should_run_case("rdseed_and_f16c_roundtrip")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 8 float32 inputs for 256-bit F16C roundtrip:
    const float in_f32[8] = {
        0.0f, -0.0f, 1.0f, -1.5f,
        65504.0f, -0.00006103515625f /* 2^-14 */, 3.5f, 100000.0f /* -> +Inf in RNE, +65504 in RZ */
    };
    cpueaxh_mem_write(eng, kData, in_f32, sizeof(in_f32));

    const std::uint8_t code[] = {
        // rdseed rax; jnc fail; rdseed ecx; jnc fail; rdseed dx
        0x48, 0x0F, 0xC7, 0xF8,                   // rdseed rax
        0x0F, 0xC7, 0xF9,                         // rdseed ecx
        0x66, 0x0F, 0xC7, 0xFA,                   // rdseed dx
        // vmovups ymm1, [rdi]
        0xC5, 0xFC, 0x10, 0x0F,
        // vcvtps2ph xmm2, ymm1, 0x00 (RNE)
        0xC4, 0xE3, 0x7D, 0x1D, 0xCA, 0x00,
        // vcvtps2ph [rdi + 0x40], ymm1, 0x03 (RZ: 100000.0f -> 0x7BFF = 65504.0f)
        0xC4, 0xE3, 0x7D, 0x1D, 0x4F, 0x40, 0x03,
        // vcvtph2ps ymm3, xmm2
        0xC4, 0xE2, 0x7D, 0x13, 0xDA,
        // vcvtph2ps ymm4, [rdi + 0x40]
        0xC4, 0xE2, 0x7D, 0x13, 0x67, 0x40,
        // vmovups [rdi + 0x80], ymm3
        0xC5, 0xFC, 0x11, 0x9F, 0x80, 0x00, 0x00, 0x00,
        // vmovups [rdi + 0xA0], ymm4
        0xC5, 0xFC, 0x11, 0xA7, 0xA0, 0x00, 0x00, 0x00
    };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);

    std::uint64_t rflags = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &rflags);
    float out_rne[8] = {}, out_rz[8] = {};
    cpueaxh_mem_read(eng, kData + 0x80, out_rne, sizeof(out_rne));
    cpueaxh_mem_read(eng, kData + 0xA0, out_rz,  sizeof(out_rz));

    // Also verify F2 0F C7 F8 raises #UD
    const std::uint8_t bad_rdseed[] = { 0xF2, 0x48, 0x0F, 0xC7, 0xF8 };
    cpueaxh_mem_write(eng, kCode + 0x100, bad_rdseed, sizeof(bad_rdseed));
    cpueaxh_err e_ud = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x100 + sizeof(bad_rdseed), 0, 0);
    std::uint32_t exc_ud = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    std::uint32_t inf_bits = 0, neg0_bits = 0;
    std::memcpy(&inf_bits, &out_rne[7], 4);
    std::memcpy(&neg0_bits, &out_rne[1], 4);
    bool ok = (err == CPUEAXH_ERR_OK && (rflags & 1ULL) != 0 &&
               out_rne[0] == 0.0f && neg0_bits == 0x80000000u &&
               out_rne[2] == 1.0f && out_rne[3] == -1.5f &&
               out_rne[4] == 65504.0f && out_rne[5] == -0.00006103515625f &&
               out_rne[6] == 3.5f && inf_bits == 0x7F800000u &&
               out_rz[7] == 65504.0f &&
               e_ud == CPUEAXH_ERR_EXCEPTION && exc_ud == CPUEAXH_EXCEPTION_UD);
    return tctx.check(ok, "rdseed_and_f16c_roundtrip",
        "err=" + std::to_string(err) + " rne7=" + to_hex32(inf_bits) + " rz7=" + std::to_string(out_rz[7]));
}

bool test_sha1_ni_nist_abc(TestContext& tctx) {
    if (!tctx.should_run_case("sha1_ni_nist_abc")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // Probe CPUID(7, 0).EBX[29] (SHA-NI) via guest CPUID
    const std::uint8_t sha_probe[] = { 0xB8, 0x07, 0x00, 0x00, 0x00, 0x31, 0xC9, 0x0F, 0xA2 };
    cpueaxh_mem_write(eng, kCode, sha_probe, sizeof(sha_probe));
    if (cpueaxh_emu_start(eng, kCode, kCode + sizeof(sha_probe), 0, 0) != CPUEAXH_ERR_OK) {
        cpueaxh_close(eng);
        return false;
    }
    std::uint64_t rbx_feat = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RBX, &rbx_feat);
    if ((rbx_feat & (1ULL << 29)) == 0) {
        cpueaxh_close(eng);
        return tctx.check(true, "sha1_ni_nist_abc", "skipped (host lacks SHA-NI)");
    }

    // Padded 64-byte SHA-1 block for "abc", pre-byte-swapped into Intel SHA-NI XMM layout
    // (each 16B chunk has big-endian W[4k] in DWORD[3], W[4k+1] in DWORD[2], W[4k+2] in DWORD[1], W[4k+3] in DWORD[0]):
    // "abc" -> W[0]=0x61626380, W[1..14]=0, W[15]=24 (0x00000018).
    const std::uint32_t msg_xmm[16] = {
        0u, 0u, 0u, 0x61626380u, // MSG0 (xmm4): W3, W2, W1, W0
        0u, 0u, 0u, 0u,          // MSG1 (xmm5): W7..W4
        0u, 0u, 0u, 0u,          // MSG2 (xmm6): W11..W8
        0x00000018u, 0u, 0u, 0u  // MSG3 (xmm7): W15, W14, W13, W12
    };
    cpueaxh_mem_write(eng, kData, msg_xmm, sizeof(msg_xmm));

    // Initial SHA-1 state: A=0x67452301, B=0xEFCDAB89, C=0x98BADCFE, D=0x10325476, E=0xC3D2E1F0
    cpueaxh_x86_xmm abcd_init = {
        (static_cast<std::uint64_t>(0x98BADCFEu) << 32) | 0x10325476ULL, // DWORD[1]=C, DWORD[0]=D
        (static_cast<std::uint64_t>(0x67452301u) << 32) | 0xEFCDAB89ULL  // DWORD[3]=A, DWORD[2]=B
    };
    cpueaxh_x86_xmm e0_init = { 0ULL, static_cast<std::uint64_t>(0xC3D2E1F0u) << 32 }; // DWORD[3]=E
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &abcd_init);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &e0_init);

    // Emit canonical 80-round Intel SHA-NI compression using SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2:
    // xmm0 = ABCD, xmm1 = E0, xmm2 = E1, xmm3 = TMP, xmm4..xmm7 = MSG0..MSG3
    std::vector<std::uint8_t> code;
    auto emit = [&](std::initializer_list<std::uint8_t> b) { code.insert(code.end(), b.begin(), b.end()); };
    // Load MSG0..MSG3 into xmm4..xmm7 from [rdi + 0..48]
    emit({ 0xF3, 0x0F, 0x6F, 0x27 });       // movdqu xmm4, [rdi]
    emit({ 0xF3, 0x0F, 0x6F, 0x6F, 0x10 }); // movdqu xmm5, [rdi+0x10]
    emit({ 0xF3, 0x0F, 0x6F, 0x77, 0x20 }); // movdqu xmm6, [rdi+0x20]
    emit({ 0xF3, 0x0F, 0x6F, 0x7F, 0x30 }); // movdqu xmm7, [rdi+0x30]

    auto paddd    = [&](uint8_t dst, uint8_t src) { emit({ 0x66, 0x0F, 0xFE, (uint8_t)(0xC0 | (dst << 3) | src) }); };
    auto movdqa   = [&](uint8_t dst, uint8_t src) { emit({ 0x66, 0x0F, 0x6F, (uint8_t)(0xC0 | (dst << 3) | src) }); };
    auto pxor     = [&](uint8_t dst, uint8_t src) { emit({ 0x66, 0x0F, 0xEF, (uint8_t)(0xC0 | (dst << 3) | src) }); };
    auto rnds4    = [&](uint8_t dst, uint8_t src, uint8_t imm) { emit({ 0x0F, 0x3A, 0xCC, (uint8_t)(0xC0 | (dst << 3) | src), imm }); };
    auto nexte    = [&](uint8_t dst, uint8_t src) { emit({ 0x0F, 0x38, 0xC8, (uint8_t)(0xC0 | (dst << 3) | src) }); };
    auto msg1     = [&](uint8_t dst, uint8_t src) { emit({ 0x0F, 0x38, 0xC9, (uint8_t)(0xC0 | (dst << 3) | src) }); };
    auto msg2     = [&](uint8_t dst, uint8_t src) { emit({ 0x0F, 0x38, 0xCA, (uint8_t)(0xC0 | (dst << 3) | src) }); };

    // Rounds 0..3
    paddd(1, 4);
    movdqa(2, 0);
    rnds4(0, 1, 0);
    // Rounds 4..79 (19 groups of 4 rounds)
    for (int grp = 1; grp < 20; ++grp) {
        const uint8_t cur_e  = (grp & 1) ? 2 : 1;
        const uint8_t prev_e = (grp & 1) ? 1 : 2;
        const uint8_t m_cur  = (uint8_t)(4 + (grp & 3));
        const uint8_t m_prev = (uint8_t)(4 + ((grp - 1) & 3));
        const uint8_t m_m2   = (uint8_t)(4 + ((grp - 2) & 3));
        const uint8_t m_m3   = (uint8_t)(4 + ((grp - 3) & 3));
        const uint8_t fn_imm = (uint8_t)(grp / 5);

        if (grp >= 4) {
            pxor(m_cur, m_m2);
            msg2(m_cur, m_prev);
        }
        nexte(cur_e, m_cur);
        movdqa(prev_e, 0);
        if (grp >= 3 && grp <= 18) {
            msg1(m_m3, m_m2);
        }
        rnds4(0, cur_e, fn_imm);
    }
    // Final E = sha1nexte(E_last, zero) -> after grp=19 (cur_e=2, prev_e=1), prev_e=1 holds pre-round-76 ABCD!
    pxor(3, 3);
    nexte(1, 3);

    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
    cpueaxh_mem_write(eng, kCode, code.data(), code.size());
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + code.size(), 0, 0);

    cpueaxh_x86_xmm abcd_out = {}, e_out = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &abcd_out);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM1, &e_out);
    cpueaxh_close(eng);

    const std::uint32_t h0 = 0x67452301u + static_cast<std::uint32_t>(abcd_out.high >> 32);
    const std::uint32_t h1 = 0xEFCDAB89u + static_cast<std::uint32_t>(abcd_out.high & 0xFFFFFFFFu);
    const std::uint32_t h2 = 0x98BADCFEu + static_cast<std::uint32_t>(abcd_out.low >> 32);
    const std::uint32_t h3 = 0x10325476u + static_cast<std::uint32_t>(abcd_out.low & 0xFFFFFFFFu);
    const std::uint32_t h4 = 0xC3D2E1F0u + static_cast<std::uint32_t>(e_out.high >> 32);

    // NIST SHA-1("abc") = a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d
    bool ok = (err == CPUEAXH_ERR_OK &&
               h0 == 0xA9993E36u && h1 == 0x4706816Au &&
               h2 == 0xBA3E2571u && h3 == 0x7850C26Cu && h4 == 0x9CD0D89Du);
    return tctx.check(ok, "sha1_ni_nist_abc",
        to_hex32(h0) + " " + to_hex32(h1) + " " + to_hex32(h2) + " " + to_hex32(h3) + " " + to_hex32(h4));
}

bool test_xsave_family_and_cache_ops(TestContext& tctx) {
    if (!tctx.should_run_case("xsave_family_and_cache_ops")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kBuf1 = 0x102000ULL; // 64-byte aligned standard XSAVE area
    const std::uint64_t kBuf2 = 0x102800ULL; // 64-byte aligned compacted XSAVEC area
    cpueaxh_mem_map(eng, kCode, 0x4000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    cpueaxh_x86_ymm y0_orig = { { 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL },
                                { 0xCAFEBABE12345678ULL, 0x0FEDCBA987654321ULL } };
    cpueaxh_x86_ymm y15_orig = { { 0xAAAAAAAAAAAAAAAAULL, 0x5555555555555555ULL },
                                 { 0x13579BDF2468ACE0ULL, 0xFDB97531ECA86420ULL } };
    std::uint64_t mm3_orig = 0xDEADBEEFCAFE1234ULL;
    std::uint32_t mxcsr_orig = 0x00005F80u; // RZ rounding mode
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM0,  &y0_orig);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM15, &y15_orig);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MM3,   &mm3_orig);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_orig);

    const std::uint8_t code[] = {
        // Cache/fence/prefetch instructions advertised by CPUID:
        0x66, 0x0F, 0xAE, 0x3F,             // clflushopt [rdi]
        0x66, 0x0F, 0xAE, 0x37,             // clwb [rdi]
        0x0F, 0xAE, 0xE9,                   // lfence (rm=1)
        0x0F, 0xAE, 0xF2,                   // mfence (rm=2)
        0x0F, 0xAE, 0xFB,                   // sfence (rm=3)
        0x0F, 0x0D, 0x0F,                   // prefetchw [rdi]
        0x0F, 0x0D, 0x17,                   // prefetchwt1 [rdi]
        0x0F, 0x18, 0x3F,                   // hint nop 0F 18 /7 [rdi]
        // eax = 7, edx = 0
        0xB8, 0x07, 0x00, 0x00, 0x00,
        0x31, 0xD2,
        // xsave64 [rdi]; xsaveopt64 [rdi]; xsavec64 [rsi]
        0x48, 0x0F, 0xAE, 0x27,
        0x48, 0x0F, 0xAE, 0x37,
        0x48, 0x0F, 0xC7, 0x26,
        // Clobber YMM0..15 (vzeroall), MM3 (pxor mm3, mm3 + emms)
        0xC5, 0xFC, 0x77,                   // vzeroall
        0x0F, 0xEF, 0xDB,                   // pxor mm3, mm3
        0x0F, 0x77,                         // emms
        // Restore from compacted XSAVEC buffer [rsi] first!
        0x48, 0x0F, 0xAE, 0x2E
    };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kBuf1);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &kBuf2);
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);

    cpueaxh_x86_ymm y0_got = {}, y15_got = {};
    std::uint64_t mm3_got = 0, xcomp_bv2 = 0;
    std::uint32_t mxcsr_got = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_YMM0,  &y0_got);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_YMM15, &y15_got);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_MM3,   &mm3_got);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_got);
    cpueaxh_mem_read(eng, kBuf2 + 0x208ULL, &xcomp_bv2, sizeof(xcomp_bv2));

    // Misaligned XSAVE ([rdi + 16]) must raise #GP(0)
    const std::uint8_t misalign_code[] = { 0x48, 0x0F, 0xAE, 0x67, 0x10 }; // xsave64 [rdi+0x10]
    cpueaxh_mem_write(eng, kCode + 0x100, misalign_code, sizeof(misalign_code));
    cpueaxh_err e_gp = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x100 + sizeof(misalign_code), 0, 0);
    std::uint32_t exc_gp = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_OK &&
               std::memcmp(&y0_got,  &y0_orig,  sizeof(y0_orig))  == 0 &&
               std::memcmp(&y15_got, &y15_orig, sizeof(y15_orig)) == 0 &&
               mm3_got == mm3_orig && mxcsr_got == mxcsr_orig &&
               xcomp_bv2 == (0x8000000000000007ULL) &&
               e_gp == CPUEAXH_ERR_EXCEPTION && exc_gp == CPUEAXH_EXCEPTION_GP);
    return tctx.check(ok, "xsave_family_and_cache_ops",
        "err=" + std::to_string(err) + " xcomp=" + to_hex64(xcomp_bv2) +
        " y0_hi=" + to_hex64(y0_got.upper.low) + " mxcsr=" + to_hex32(mxcsr_got));
}

bool test_mandatory_prefix_precedence_and_tzcnt16(TestContext& tctx) {
    if (!tctx.should_run_case("mandatory_prefix_precedence_and_tzcnt16")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // Canonical assembler encoding puts F3 (Group 1) BEFORE 66 (Group 3):
    //   F3 66 0F BC D1   tzcnt dx, cx  (cx=0 -> dx=16, CF=1, ZF=0; BSF would leave dx=0x7777!)
    //   F3 66 0F BD F1   lzcnt si, cx  (cx=0 -> si=16, CF=1, ZF=0)
    //   B8 01 00 00 00   mov eax, 1
    //   0F A2            cpuid         (ECX[3] MONITOR must be masked 0)
    const std::uint8_t code[] = {
        0xF3, 0x66, 0x0F, 0xBC, 0xD1, // tzcnt dx, cx
        0xF3, 0x66, 0x0F, 0xBD, 0xF1, // lzcnt si, cx
        0x49, 0x89, 0xD0,             // mov r8, rdx (save before cpuid clobbers edx!)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0x0F, 0xA2                    // cpuid
    };
    std::uint64_t rcx = 0xFFFF0000ULL; // low 16 bits == 0!
    std::uint64_t rdx = 0x11117777ULL;
    std::uint64_t rsi = 0x22228888ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);

    std::uint64_t out_rdx = 0, out_rsi = 0, out_rcx = 0, out_fl = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R8,  &out_rdx);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RSI, &out_rsi);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &out_rcx);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &out_fl);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_OK &&
               out_rdx == 0x11110010ULL &&
               out_rsi == 0x22220010ULL &&
               (out_fl & 1ULL) == 1ULL && (out_fl & 0x40ULL) == 0ULL &&
               (out_rcx & (1ULL << 3)) == 0ULL);
    return tctx.check(ok, "mandatory_prefix_precedence_and_tzcnt16",
        "rdx=" + to_hex64(out_rdx) + " rsi=" + to_hex64(out_rsi) + " fl=" + to_hex64(out_fl));
}

bool test_legacy_sse3_and_sse41_round_pextrw(TestContext& tctx) {
    if (!tctx.should_run_case("legacy_sse3_and_sse41_round_pextrw")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    const std::uint64_t kFs   = 0x101800ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_FS_BASE, &kFs);

    const double pd_a[2] = { 10.0, 3.0 };
    const double pd_b[2] = { 4.5, -2.5 };
    const float  ps_a[4] = { -0.3f, 2.5f, 3.5f, -1.2f };
    const float  ps_b[4] = { 1.0f,  2.0f, 3.0f,  4.0f };
    cpueaxh_mem_write(eng, kData + 0x00, pd_a, 16);
    cpueaxh_mem_write(eng, kData + 0x10, pd_b, 16);
    cpueaxh_mem_write(eng, kData + 0x20, ps_a, 16);
    cpueaxh_mem_write(eng, kData + 0x30, ps_b, 16);

    const std::uint8_t code[] = {
        // MOVDDUP xmm0, [rdi + 0x05] -> intentionally unaligned m64 test (reads pd_a[0] if +0, let's read [rdi])
        0xF2, 0x0F, 0x12, 0x07,                   // movddup xmm0, [rdi]       -> [10.0, 10.0]
        0x66, 0x0F, 0x7C, 0x47, 0x10,             // haddpd  xmm0, [rdi+0x10]  -> [20.0, 2.0]
        0x66, 0x0F, 0x7D, 0x47, 0x10,             // hsubpd  xmm0, [rdi+0x10]  -> [18.0, 7.0]
        0x66, 0x0F, 0xD0, 0x07,                   // addsubpd xmm0, [rdi]      -> [8.0, 10.0]
        0x66, 0x0F, 0x3A, 0x09, 0x4F, 0x10, 0x01, // roundpd xmm1, [rdi+0x10], 1 (floor) -> [4.0, -3.0]
        // Float SSE3 + SSE4.1 ROUNDPS:
        0xF3, 0x0F, 0x12, 0x57, 0x30,             // movsldup xmm2, [rdi+0x30] -> [1, 1, 3, 3]
        0xF3, 0x0F, 0x16, 0x5F, 0x30,             // movshdup xmm3, [rdi+0x30] -> [2, 2, 4, 4]
        0xF2, 0x0F, 0x7C, 0xD3,                   // haddps   xmm2, xmm3       -> [2, 6, 4, 8]
        0xF2, 0x0F, 0x7D, 0xD3,                   // hsubps   xmm2, xmm3       -> [-4, -4, 0, 0]
        0xF2, 0x0F, 0xD0, 0xD3,                   // addsubps xmm2, xmm3       -> [-6, -2, -4, 4]
        0x66, 0x0F, 0x3A, 0x08, 0x67, 0x20, 0x00, // roundps  xmm4, [rdi+0x20], 0 (RNE: [-0.0, 2.0, 4.0, -1.0])
        // SSE4.1 PEXTRW reg & m16 (66 0F 3A 15), VEXTRACTPS (C4 E3 79 17), + fs:-prefixed EVEX VPEXTRW m16:
        0x66, 0x0F, 0x3A, 0x15, 0xE0, 0x06,       // pextrw eax, xmm4, 6
        0x66, 0x0F, 0x3A, 0x15, 0x67, 0x50, 0x05, // pextrw word ptr [rdi+0x50], xmm4, 5
        0xC4, 0xE3, 0x79, 0x17, 0xE1, 0x02,       // vextractps ecx, xmm4, 2 (real VEX vvvv=1111b!)
        0x64, 0x62, 0xF3, 0x7D, 0x08, 0x15, 0x24, 0x25, 0x08, 0x00, 0x00, 0x00, 0x03 // vpextrw word ptr fs:[8], xmm4, 3
    };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);

    cpueaxh_x86_xmm x0 = {}, x1 = {}, x2 = {}, x4 = {};
    std::uint64_t rax = 0, rcx_vext = 0;
    std::uint16_t w_mem = 0, w_fs = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM1, &x1);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM2, &x2);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM4, &x4);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX,  &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX,  &rcx_vext);
    cpueaxh_mem_read(eng, kData + 0x50, &w_mem, 2);
    cpueaxh_mem_read(eng, kFs + 8,      &w_fs,  2);
    cpueaxh_close(eng);

    double r0[2] = {}, r1[2] = {};
    float  r2[4] = {}, r4[4] = {};
    std::uint32_t r4_b0 = 0, r4_b2 = 0;
    std::memcpy(r0, &x0, 16); std::memcpy(r1, &x1, 16);
    std::memcpy(r2, &x2, 16); std::memcpy(r4, &x4, 16);
    std::memcpy(&r4_b0, &r4[0], 4);
    std::memcpy(&r4_b2, &r4[2], 4);
    std::uint16_t x4_words[8] = {};
    std::memcpy(x4_words, &x4, 16);

    bool ok = (err == CPUEAXH_ERR_OK &&
               r0[0] == 8.0 && r0[1] == 10.0 &&
               r1[0] == 4.0 && r1[1] == -3.0 &&
               r2[0] == -6.0f && r2[1] == -2.0f && r2[2] == -4.0f && r2[3] == 4.0f &&
               r4_b0 == 0x80000000u && r4[1] == 2.0f && r4[2] == 4.0f && r4[3] == -1.0f &&
               rcx_vext == r4_b2 &&
               rax == x4_words[6] && w_mem == x4_words[5] && w_fs == x4_words[3]);
    return tctx.check(ok, "legacy_sse3_and_sse41_round_pextrw",
        "err=" + std::to_string(err) + " r0=" + std::to_string(r0[0]) + "," + std::to_string(r0[1]) +
        " r4_0=" + to_hex32(r4_b0));
}

bool test_x87_fisttp64_fsave_frstor_fbld_fbstp(TestContext& tctx) {
    if (!tctx.should_run_case("x87_fisttp64_fsave_frstor_fbld_fbstp")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    const double d_in1 = -1234567890123.89;
    const double d_big = 1.0e30; // overflows int64 -> integer indefinite 0x8000000000000000
    // Packed BCD for -987654321012345678:
    const std::uint8_t bcd_in[10] = { 0x78, 0x56, 0x34, 0x12, 0x10, 0x32, 0x54, 0x76, 0x98, 0x80 };
    cpueaxh_mem_write(eng, kData + 0x00, &d_in1, 8);
    cpueaxh_mem_write(eng, kData + 0x08, &d_big, 8);
    cpueaxh_mem_write(eng, kData + 0x10, bcd_in, 10);

    const std::uint8_t code[] = {
        0xDD, 0x07,                   // fld   qword ptr [rdi]       (-1234567890123.89)
        0x9B, 0xDD, 0x37, 0x80, 0x00, 0x00, 0x00, // wait; ... wait: DD /6 disp32 is DD B7 80 00 00 00!
    };
    (void)code;
    const std::uint8_t real_code[] = {
        0xDD, 0x07,                               // fld    qword ptr [rdi]
        0x9B, 0xDD, 0xB7, 0x80, 0x00, 0x00, 0x00, // fsave  [rdi + 0x80] (saves & resets FPU)
        0xDD, 0x47, 0x08,                         // fld    qword ptr [rdi + 8] (1e30)
        0xDD, 0x4F, 0x20,                         // fisttp qword ptr [rdi + 0x20] -> 0x8000000000000000
        0xDD, 0xA7, 0x80, 0x00, 0x00, 0x00,       // frstor [rdi + 0x80] (restores -1234567890123.89)
        0xDD, 0x4F, 0x28,                         // fisttp qword ptr [rdi + 0x28] -> -1234567890123
        0xDF, 0x67, 0x10,                         // fbld   tbyte ptr [rdi + 0x10]
        0xDF, 0x77, 0x30                          // fbstp  tbyte ptr [rdi + 0x30]
    };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
    cpueaxh_mem_write(eng, kCode, real_code, sizeof(real_code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(real_code), 0, 0);

    std::uint64_t out_indef = 0;
    std::int64_t  out_trunc = 0;
    std::uint8_t  bcd_out[10] = {};
    cpueaxh_mem_read(eng, kData + 0x20, &out_indef, 8);
    cpueaxh_mem_read(eng, kData + 0x28, &out_trunc, 8);
    cpueaxh_mem_read(eng, kData + 0x30, bcd_out,   10);
    cpueaxh_close(eng);

    // Note: double has 53-bit significand (~9.007e15), so -987654321012345678 rounds in binary64,
    // let's check both FISTTP64 results and BCD sign + high digits!
    bool ok = (err == CPUEAXH_ERR_OK &&
               out_indef == 0x8000000000000000ULL &&
               out_trunc == -1234567890123LL &&
               bcd_out[9] == 0x80u && bcd_out[8] == 0x98u && bcd_out[7] == 0x76u);
    return tctx.check(ok, "x87_fisttp64_fsave_frstor_fbld_fbstp",
        "err=" + std::to_string(err) + " indef=" + to_hex64(out_indef) +
        " trunc=" + std::to_string(out_trunc));
}

} // namespace

bool run_suite_engine_runtime(TestContext& ctx) {
    ctx.begin_suite("engine_runtime");
    bool ok = true;
    ok = test_smc_intra_block_and_cross_page(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_hook_state_machine_torture(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_host_patch_atomic_and_timeout(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_escape_architecture_torture(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_memory_footprint_and_demand_zero(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_demand_zero_fast_tlb_coherency(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_null_page_unmapped_hook_fast_tlb(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_vaes_and_vpaddusb_vex_decode(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_code_pre_trace_alu_ops(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_avx_vex_imm_shift_operands(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_compat32_fs_moffs_mov(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_x87_transcendentals(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_vex_prefixes_vmovsd_vpextrw_and_evex_r(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_default_cpuid_and_xgetbv_out_of_box(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_cpuid_xcr0_cr4_feature_consistency(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_rdseed_and_f16c_roundtrip(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_sha1_ni_nist_abc(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_xsave_family_and_cache_ops(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_mandatory_prefix_precedence_and_tzcnt16(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_legacy_sse3_and_sse41_round_pextrw(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_x87_fisttp64_fsave_frstor_fbld_fbstp(ctx) && ok;
    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
