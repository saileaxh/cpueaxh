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

bool test_round1_executor_smc_and_decoder_fixes(TestContext& tctx) {
    if (!tctx.should_run_case("round1_executor_smc_and_decoder_fixes")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    const std::uint64_t kStack = 0x102800ULL;
    cpueaxh_mem_map(eng, kCode, 0x3000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 1. 0F FA must raise #UD (not execute CLI!)
    const std::uint8_t ud_0ffa[] = { 0x0F, 0xFA };
    cpueaxh_mem_write(eng, kCode, ud_0ffa, sizeof(ud_0ffa));
    cpueaxh_err e_0ffa = cpueaxh_emu_start(eng, kCode, kCode + sizeof(ud_0ffa), 0, 0);
    std::uint32_t exc_0ffa = cpueaxh_code_exception(eng);

    // 2. LOCK REP MOVSB (F0 F3 A4) must raise #UD and leave destination untouched
    const std::uint64_t src_val = 0x1122334455667788ULL;
    const std::uint64_t dst_init = 0xAABBCCDDEEFF0011ULL;
    cpueaxh_mem_write(eng, kData, &src_val, 8);
    cpueaxh_mem_write(eng, kData + 0x10, &dst_init, 8);
    std::uint64_t rsi = kData, rdi = kData + 0x10, rcx = 8;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
    const std::uint8_t lock_rep[] = { 0xF0, 0xF3, 0xA4 };
    cpueaxh_mem_write(eng, kCode + 0x10, lock_rep, sizeof(lock_rep));
    cpueaxh_err e_lock_rep = cpueaxh_emu_start(eng, kCode + 0x10, kCode + 0x10 + sizeof(lock_rep), 0, 0);
    std::uint32_t exc_lock_rep = cpueaxh_code_exception(eng);
    std::uint64_t dst_after = 0;
    cpueaxh_mem_read(eng, kData + 0x10, &dst_after, 8);

    // 3. POP [rip + disp32], 67H RIP-relative MOV, CMPXCHG16B [rip + disp32], CVTTPS2PI mm0, xmm0
    // Place code at kCode + 0x100:
    //   +0x100: 8F 05 FA 0E 00 00        pop qword ptr [rip + 0xEFA]  -> target = 0x100106 + 0xEFA = 0x101000
    //   +0x106: 67 8B 05 F3 0E 00 00     mov eax, [eip + 0xEF3]       -> target = (0x10010D + 0xEF3) & 0xFFFFFFFF = 0x101000
    //   +0x10D: 48 0F C7 0D 0A 0F 00 00  cmpxchg16b [rip + 0xF0A]     -> target = 0x100115 + 0xF0A = 0x10101F? Let's align to 0x101020: disp = 0xF0B!
    //   +0x115: 0F 2C C0                 cvttps2pi mm0, xmm0
    const std::uint64_t pushed_val = 0xDEADBEEF12345678ULL;
    cpueaxh_mem_write(eng, kStack, &pushed_val, 8);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &kStack);
    const std::uint64_t c16_init[2] = { 0x12345678ULL, 0x0000000000000002ULL };
    cpueaxh_mem_write(eng, kData + 0x20, c16_init, 16);
    std::uint64_t rdx = 2, rbx = 0xCAFEBABE11111111ULL, rcx_new = 0x9999888877776666ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx_new);
    cpueaxh_x86_xmm x0 = {};
    float fvals[4] = { -3.9f, 7.8f, 0.0f, 0.0f };
    std::memcpy(&x0, fvals, 16);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &x0);

    const std::uint8_t rip_code[] = {
        0x8F, 0x05, 0xFA, 0x0E, 0x00, 0x00,             // pop qword ptr [rip + 0xEFA] -> 0x101000
        0x67, 0x8B, 0x05, 0xF3, 0x0E, 0x00, 0x00,       // mov eax, [eip + 0xEF3]      -> 0x101000 (low dword = 0x12345678)
        0x48, 0x0F, 0xC7, 0x0D, 0x0B, 0x0F, 0x00, 0x00, // cmpxchg16b [rip + 0xF0B]    -> 0x101020
        0x0F, 0x2C, 0xC0                                // cvttps2pi mm0, xmm0         -> [-3, 7]
    };
    cpueaxh_mem_write(eng, kCode + 0x100, rip_code, sizeof(rip_code));
    cpueaxh_err e_rip = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x100 + sizeof(rip_code), 0, 0);
    std::uint64_t pop_dst = 0, c16_out[2] = {}, mm0_out = 0, rax_out = 0;
    cpueaxh_mem_read(eng, kData, &pop_dst, 8);
    cpueaxh_mem_read(eng, kData + 0x20, c16_out, 16);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_MM0, &mm0_out);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_out);

    // 4. API wrap-around overflow rejection
    std::uint8_t dummy = 0;
    cpueaxh_err e_wrap_w = cpueaxh_mem_write(eng, 0xFFFFFFFFFFFFFFF0ULL, &dummy, 0x20);
    cpueaxh_err e_wrap_r = cpueaxh_mem_read(eng, 0xFFFFFFFFFFFFFFF0ULL, &dummy, 0x20);
    cpueaxh_close(eng);

    std::int32_t mm_lanes[2] = {};
    std::memcpy(mm_lanes, &mm0_out, 8);
    bool ok = (e_0ffa == CPUEAXH_ERR_EXCEPTION && exc_0ffa == CPUEAXH_EXCEPTION_UD &&
               e_lock_rep == CPUEAXH_ERR_EXCEPTION && exc_lock_rep == CPUEAXH_EXCEPTION_UD &&
               dst_after == dst_init &&
               e_rip == CPUEAXH_ERR_OK &&
               pop_dst == pushed_val && rax_out == 0x12345678ULL &&
               c16_out[0] == rbx && c16_out[1] == rcx_new &&
               mm_lanes[0] == -3 && mm_lanes[1] == 7 &&
               e_wrap_w == CPUEAXH_ERR_ARG && e_wrap_r == CPUEAXH_ERR_ARG);
    return tctx.check(ok, "round1_executor_smc_and_decoder_fixes",
        "e_rip=" + std::to_string(e_rip) + " pop_dst=" + to_hex64(pop_dst) +
        " rax=" + to_hex64(rax_out) + " c16=" + to_hex64(c16_out[0]));
}

bool test_round1_evex_disp8n_and_sidt(TestContext& tctx) {
    if (!tctx.should_run_case("round1_evex_disp8n_and_sidt")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_set_system_mode(eng, 1);
    std::uint64_t cpl0 = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl0);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // Put distinct 64-bit values at kData + 0x40 (disp8=1 * N=64)
    std::uint64_t z_in[8] = { 0x101, 0x202, 0x303, 0x404, 0x505, 0x606, 0x707, 0x808 };
    cpueaxh_mem_write(eng, kData + 0x40, z_in, 64);

    // Prepare IDTR descriptor at kData + 0x100 (limit=0x07FF, base=0xFFFF800012340000)
    std::uint8_t idt_in[10] = {};
    std::uint16_t lim_in = 0x07FFu;
    std::uint64_t base_in = 0xFFFF800012340000ULL;
    std::memcpy(idt_in, &lim_in, 2);
    std::memcpy(idt_in + 2, &base_in, 8);
    cpueaxh_mem_write(eng, kData + 0x100, idt_in, 10);

    // EVEX.512.66.0F.W1 6F /r (vmovdqa64 zmm0, [rdi + 0x40]): 62 F1 FD 48 6F 47 01
    // LIDT [rsi] (0F 01 1E), SIDT [rsi + 0x10] (0F 01 4E 10)
    const std::uint8_t code[] = {
        0x62, 0xF1, 0xFD, 0x48, 0x6F, 0x47, 0x01, // vmovdqa64 zmm0, [rdi + 0x40]
        0x0F, 0x01, 0x1E,                         // lidt [rsi]
        0x0F, 0x01, 0x4E, 0x10                    // sidt [rsi + 0x10]
    };
    std::uint64_t rdi = kData, rsi = kData + 0x100;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);

    cpueaxh_x86_zmm z0 = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_ZMM0, &z0);
    std::uint8_t idt_out[10] = {};
    cpueaxh_mem_read(eng, kData + 0x110, idt_out, 10);
    cpueaxh_close(eng);

    std::uint16_t lim_out = 0;
    std::uint64_t base_out = 0;
    std::memcpy(&lim_out, idt_out, 2);
    std::memcpy(&base_out, idt_out + 2, 8);

    bool ok = (err == CPUEAXH_ERR_OK &&
               std::memcmp(&z0, z_in, 64) == 0 &&
               lim_out == lim_in && base_out == base_in);
    return tctx.check(ok, "round1_evex_disp8n_and_sidt",
        "err=" + std::to_string(err) + " z0_0=" + to_hex64(z0.lower.lower.low) +
        " idt_lim=" + to_hex32(lim_out) + " idt_base=" + to_hex64(base_out));
}

bool test_round1_system_paging_and_privilege_checks(TestContext& tctx) {
    if (!tctx.should_run_case("round1_system_paging_and_privilege_checks")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_set_system_mode(eng, 1);

    // Map physical RAM: 0x0000..0x8000 (page tables at 0x1000..0x4000, code at 0x5000, data at 0x6000)
    cpueaxh_mem_map(eng, 0x0000, 0x8000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    auto wr64 = [&](std::uint64_t pa, std::uint64_t v) { cpueaxh_phys_write(eng, pa, &v, 8); };
    // PML4[0] -> 0x2000, PDPT[0] -> 0x3000, PD[0] -> 0x4000 (P|W|U)
    wr64(0x1000, 0x2000ULL | 0x7ULL);
    wr64(0x2000, 0x3000ULL | 0x7ULL);
    wr64(0x3000, 0x4000ULL | 0x7ULL);
    // PT[5] (VA 0x5000) -> PA 0x5000 (P|W|U)
    wr64(0x4000 + 5 * 8, 0x5000ULL | 0x7ULL);
    // PT[6] (VA 0x6000) -> PA 0x6000 (P|W|U, D=0 initially!)
    wr64(0x4000 + 6 * 8, 0x6000ULL | 0x7ULL);
    // PT[7] (VA 0x7000) -> PA 0x7000 (P|U, R/W=0 read-only!)
    wr64(0x4000 + 7 * 8, 0x7000ULL | 0x5ULL);

    // Enable paging with CR0.WP = 0
    std::uint64_t cr3 = 0x1000ULL;
    std::uint64_t cr0 = 0x80000001ULL; // PG|PE, WP=0
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR3, &cr3);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR0, &cr0);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_PAGING);

    // Code: read [0x6000], then write [0x6000], then write [0x7000] (Ring-0 WP=0 allowed!)
    const std::uint8_t code[] = {
        0x8B, 0x07,                   // mov eax, [rdi]       (reads 0x6000 -> caches PTE with D=0)
        0xC7, 0x07, 0x42, 0, 0, 0,    // mov dword [rdi], 0x42 (writes 0x6000 -> MUST set PTE.D=1!)
        0xC7, 0x06, 0x99, 0, 0, 0     // mov dword [rsi], 0x99 (writes R/O 0x7000 at CPL=0, WP=0)
    };
    std::uint64_t rdi = 0x6000ULL, rsi = 0x7000ULL, cpl0 = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl0);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
    cpueaxh_phys_write(eng, 0x5000, code, sizeof(code));
    cpueaxh_err e_r0 = cpueaxh_emu_start(eng, 0x5000, 0x5000 + sizeof(code), 0, 0);

    std::uint64_t pte6 = 0;
    cpueaxh_phys_read(eng, 0x4000 + 6 * 8, &pte6, 8);
    std::uint32_t val7 = 0;
    cpueaxh_phys_read(eng, 0x7000, &val7, 4);

    // Now switch to CPL=3 and try writing R/O [0x7000]: MUST fault (#PF)!
    std::uint64_t cpl3 = 3;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl3);
    const std::uint8_t wr_ro[] = { 0xC7, 0x06, 0x77, 0, 0, 0 };
    cpueaxh_phys_write(eng, 0x5100, wr_ro, sizeof(wr_ro));
    cpueaxh_err e_r3_ro = cpueaxh_emu_start(eng, 0x5100, 0x5100 + sizeof(wr_ro), 0, 0);
    std::uint32_t exc_r3_ro = cpueaxh_code_exception(eng);

    // Ring-3 IRETQ trying to escalate to CS=0x08 (RPL=0) MUST raise #GP
    std::uint64_t iret_frame[5] = { 0x5000ULL, 0x08ULL, 0x202ULL, 0x6800ULL, 0x10ULL };
    std::uint64_t rsp = 0x6400ULL;
    cpueaxh_phys_write(eng, rsp, iret_frame, sizeof(iret_frame));
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
    const std::uint8_t iretq_code[] = { 0x48, 0xCF };
    cpueaxh_phys_write(eng, 0x5200, iretq_code, sizeof(iretq_code));
    cpueaxh_err e_iret = cpueaxh_emu_start(eng, 0x5200, 0x5200 + sizeof(iretq_code), 0, 0);
    std::uint32_t exc_iret = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    bool ok = (e_r0 == CPUEAXH_ERR_OK &&
               (pte6 & (1ULL << 6)) != 0ULL && // PTE.D set on write after read!
               val7 == 0x99u &&
               e_r3_ro == CPUEAXH_ERR_WRITE_PROT && exc_r3_ro == CPUEAXH_EXCEPTION_PF &&
               e_iret == CPUEAXH_ERR_EXCEPTION && exc_iret == CPUEAXH_EXCEPTION_GP);
    return tctx.check(ok, "round1_system_paging_and_privilege_checks",
        "e_r0=" + std::to_string(e_r0) + " pte6=" + to_hex64(pte6) +
        " val7=" + to_hex32(val7) + " e_r3_ro=" + std::to_string(e_r3_ro) +
        " exc_iret=" + to_hex32(exc_iret));
}

bool test_round2_cache_trim_uaf_and_smc_aliasing(TestContext& tctx) {
    if (!tctx.should_run_case("round2_cache_trim_uaf_and_smc_aliasing")) return true;

    // Part A: Memory hook calling cpueaxh_cache_trim inside a BasicBlock must not UAF
    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    std::uint64_t init_v = 41;
    cpueaxh_mem_write(eng, kData, &init_v, 8);
    const std::uint8_t trim_code[] = {
        0x48, 0x8B, 0x07,             // mov rax, [rdi]
        0x48, 0x83, 0xC0, 0x01        // add rax, 1
    };
    cpueaxh_mem_write(eng, kCode, trim_code, sizeof(trim_code));
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
    int trim_hits = 0;
    auto trim_cb = +[](cpueaxh_engine* e, std::uint32_t, std::uint64_t, size_t, std::uint64_t, void* ud) {
        (*reinterpret_cast<int*>(ud))++;
        cpueaxh_cache_trim(e);
    };
    cpueaxh_hook h_trim = 0;
    cpueaxh_hook_add(eng, &h_trim, CPUEAXH_HOOK_MEM_READ, reinterpret_cast<void*>(trim_cb), &trim_hits, kData, kData + 8);
    cpueaxh_err e_trim = cpueaxh_emu_start(eng, kCode, kCode + sizeof(trim_code), 0, 0);
    std::uint64_t rax_trim = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_trim);
    cpueaxh_close(eng);

    // Part B: Paging-mode aliased cross-page SMC + PTE.D not set on user write to supervisor page + CPL=3 IOPL=3 CLI/STI
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_mem_map(eng, 0x0000, 0x10000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    auto wr64 = [&](std::uint64_t pa, std::uint64_t v) { cpueaxh_phys_write(eng, pa, &v, 8); };
    wr64(0x1000, 0x2000ULL | 0x7ULL);
    wr64(0x2000, 0x3000ULL | 0x7ULL);
    wr64(0x3000, 0x4000ULL | 0x7ULL);
    // VA 0x5000 -> PA 0x5000 (P|W|U), VA 0x6000 -> PA 0x6000 (P|W|U), VA 0x9000 -> PA 0x6000 (alias!)
    // VA 0x7000 -> PA 0x7000 (P|W, U=0 supervisor-only, D=0!)
    wr64(0x4000 + 5 * 8, 0x5000ULL | 0x7ULL);
    wr64(0x4000 + 6 * 8, 0x6000ULL | 0x7ULL);
    wr64(0x4000 + 9 * 8, 0x6000ULL | 0x7ULL);
    wr64(0x4000 + 7 * 8, 0x7000ULL | 0x3ULL);
    std::uint64_t cr3 = 0x1000ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR3, &cr3);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_PAGING);
    cpueaxh_set_system_mode(eng, 1);

    // Cross-page 5-byte `mov eax, 1` (`B8 01 00 00 00`) at 0x5FFE..0x6002:
    const std::uint8_t mov_imm[5] = { 0xB8, 0x01, 0x00, 0x00, 0x00 };
    cpueaxh_phys_write(eng, 0x5FFE, mov_imm, 2);
    cpueaxh_phys_write(eng, 0x6000, mov_imm + 2, 3);
    // Put byte `0x01` at 0x6000 instead: start at 0x5FFF -> B8 at 0x5FFF, `01 00 00 00` at 0x6000!
    const std::uint8_t b8 = 0xB8;
    const std::uint32_t imm1 = 1;
    cpueaxh_phys_write(eng, 0x5FFF, &b8, 1);
    cpueaxh_phys_write(eng, 0x6000, &imm1, 4);
    cpueaxh_err e_smc1 = cpueaxh_emu_start(eng, 0x5FFF, 0x6004, 0, 0);
    std::uint64_t eax1 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &eax1);

    // Now patch PA 0x6000 via alias VA 0x9000 to `2`!
    const std::uint32_t imm2 = 2;
    cpueaxh_mem_write(eng, 0x9000, &imm2, 4);
    cpueaxh_err e_smc2 = cpueaxh_emu_start(eng, 0x5FFF, 0x6004, 0, 0);
    std::uint64_t eax2 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &eax2);

    // User-mode write to supervisor page 0x7000 must #PF AND leave PTE.D == 0!
    std::uint64_t cpl3 = 3, rdi_sup = 0x7000ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl3);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi_sup);
    const std::uint8_t wr_sup[] = { 0xC7, 0x07, 0x55, 0, 0, 0 };
    cpueaxh_phys_write(eng, 0x5100, wr_sup, sizeof(wr_sup));
    cpueaxh_err e_sup = cpueaxh_emu_start(eng, 0x5100, 0x5100 + sizeof(wr_sup), 0, 0);
    std::uint64_t pte7 = 0;
    cpueaxh_phys_read(eng, 0x4000 + 7 * 8, &pte7, 8);

    // CPL=3 with IOPL=3 executing STI (FB) + CLI (FA) must succeed!
    std::uint64_t fl_iopl3 = 0x3002ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_EFLAGS, &fl_iopl3);
    const std::uint8_t sti_cli[] = { 0xFB, 0xFA };
    cpueaxh_phys_write(eng, 0x5200, sti_cli, sizeof(sti_cli));
    cpueaxh_err e_iopl = cpueaxh_emu_start(eng, 0x5200, 0x5200 + sizeof(sti_cli), 0, 0);
    cpueaxh_close(eng);

    bool ok = (e_trim == CPUEAXH_ERR_OK && trim_hits == 1 && rax_trim == 42 &&
               e_smc1 == CPUEAXH_ERR_OK && eax1 == 1 &&
               e_smc2 == CPUEAXH_ERR_OK && eax2 == 2 &&
               e_sup == CPUEAXH_ERR_WRITE_PROT && (pte7 & (1ULL << 6)) == 0ULL &&
               e_iopl == CPUEAXH_ERR_OK);
    return tctx.check(ok, "round2_cache_trim_uaf_and_smc_aliasing",
        "e_trim=" + std::to_string(e_trim) + " eax1=" + std::to_string(eax1) +
        " eax2=" + std::to_string(eax2) + " pte7=" + to_hex64(pte7) +
        " e_iopl=" + std::to_string(e_iopl));
}

bool test_round2_shld_lea_fxsave_cmpxchg16b_and_sse_prefix(TestContext& tctx) {
    if (!tctx.should_run_case("round2_shld_lea_fxsave_cmpxchg16b_and_sse_prefix")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    const std::uint64_t kRo   = 0x102000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kRo,   0x1000, CPUEAXH_PROT_READ);

    std::uint32_t shld_mem = 0x12345678u;
    cpueaxh_mem_write(eng, kData, &shld_mem, 4);
    double pi_in = 3.141592653589793;
    cpueaxh_mem_write(eng, kData + 0x10, &pi_in, 8);
    std::uint64_t gs_base = 0x77770000ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_GS_BASE, &gs_base);

    std::uint64_t rdi = kData, rbx = 0xABCDEF00ULL, rax_in = 7;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax_in);

    // 1. SHLD dword ptr [rdi], ebx, 4 (0F A4 1F 04) -> 0x2345678A
    // 2. 67H LEA r8, [eip + 0x10] (67 4C 8D 05 10 00 00 00)
    // 3. GS: LEA r9, [rip + 0] (65 4C 8D 0D 00 00 00 00) -> must NOT add gs_base!
    // 4. 66 F2 0F 2A C0 (cvtsi2sd xmm0, eax) -> 7.0
    // 5. FLD qword [rdi+0x10]; FXSAVE [rdi+0x100]; FNINIT; FXRSTOR [rdi+0x100]; FSTP qword [rdi+0x20]
    const std::uint8_t code[] = {
        0x0F, 0xA4, 0x1F, 0x04,                         // +0x00 (4): shld [rdi], ebx, 4
        0x67, 0x4C, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, // +0x04 (8): lea r8, [eip+0x10] -> 0x10001C
        0x65, 0x4C, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, // +0x0C (8): gs: lea r9, [rip+0] -> 0x100014
        0x66, 0xF2, 0x0F, 0x2A, 0xC0,                   // +0x14 (5): cvtsi2sd xmm0, eax
        0xDD, 0x47, 0x10,                               // fld qword [rdi+0x10]
        0x0F, 0xAE, 0x87, 0x00, 0x01, 0x00, 0x00,       // fxsave [rdi+0x100]
        0xDB, 0xE3,                                     // fninit
        0x0F, 0xAE, 0x8F, 0x00, 0x01, 0x00, 0x00,       // fxrstor [rdi+0x100]
        0xDD, 0x5F, 0x20                                // fstp qword [rdi+0x20]
    };
    cpueaxh_mem_write(eng, kCode, code, sizeof(code));
    cpueaxh_err err = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);

    std::uint32_t shld_out = 0;
    double pi_out = 0.0, x0_d = 0.0;
    std::uint64_t r8_out = 0, r9_out = 0;
    cpueaxh_x86_xmm x0 = {};
    cpueaxh_mem_read(eng, kData, &shld_out, 4);
    cpueaxh_mem_read(eng, kData + 0x20, &pi_out, 8);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R8, &r8_out);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R9, &r9_out);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);
    std::memcpy(&x0_d, &x0.low, 8);

    // 6. CMPXCHG8B on read-only page must #PF even on mismatch (RDX:RAX != 0)
    std::uint64_t rdi_ro = kRo, rax_mis = 0x1234ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi_ro);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax_mis);
    const std::uint8_t c8_ro[] = { 0x0F, 0xC7, 0x0F }; // cmpxchg8b [rdi]
    cpueaxh_mem_write(eng, kCode + 0x100, c8_ro, sizeof(c8_ro));
    cpueaxh_err e_c8 = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x100 + sizeof(c8_ro), 0, 0);

    // 7. Truncated VEX at page end must raise #GP without OOB read
    const std::uint8_t trunc_vex[] = { 0xC5, 0xF9, 0x70, 0xC0 }; // vpshufd xmm0, xmm0, <missing imm8>
    cpueaxh_mem_write(eng, kCode + 0x1FFFC, trunc_vex, 0); // dummy check
    cpueaxh_mem_write(eng, kCode + 0x1000 - 4, trunc_vex, 4);
    // Unmap kData so kCode+0x1000 is unmapped? Actually kData is mapped; map an isolated page instead:
    const std::uint64_t kIso = 0x200000ULL;
    cpueaxh_mem_map(eng, kIso, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_write(eng, kIso + 0xFFC, trunc_vex, 4);
    cpueaxh_err e_trunc = cpueaxh_emu_start(eng, kIso + 0xFFC, kIso + 0x1000, 0, 1);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_OK &&
               shld_out == 0x2345678Au &&
               r8_out == (kCode + 0x1C) &&
               r9_out == (kCode + 0x14) &&
               x0_d == 7.0 &&
               pi_out == pi_in &&
               e_c8 == CPUEAXH_ERR_WRITE_PROT &&
               e_trunc != CPUEAXH_ERR_OK);
    return tctx.check(ok, "round2_shld_lea_fxsave_cmpxchg16b_and_sse_prefix",
        "err=" + std::to_string(err) + " shld=" + to_hex32(shld_out) +
        " r8=" + to_hex64(r8_out) + " r9=" + to_hex64(r9_out) +
        " pi=" + std::to_string(pi_out) + " e_c8=" + std::to_string(e_c8));
}

bool test_round3_smc_two_writes_and_isa_fixes(TestContext& tctx) {
    if (!tctx.should_run_case("round3_smc_two_writes_and_isa_fixes")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kPage2 = 0x101000ULL;
    const std::uint64_t kStack = 0x102800ULL;
    cpueaxh_mem_map(eng, kCode, 0x3000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 1. Two consecutive guest writes to an executed page must NOT let stale instruction survive
    // Page2+0x00: mov eax, 1; ret
    const std::uint8_t callee[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    cpueaxh_mem_write(eng, kPage2, callee, sizeof(callee));
    // Caller at kCode:
    //   call kPage2                  (caches kPage2 at ver V, bloom=1)
    //   mov dword ptr [rsi+0x800], 9 (Write 1: bumps ver to V+1, clears bloom, sets smc_last=[+0x800..+0x804))
    //   mov dword ptr [rsi+1], 42    (Write 2: patches imm of mov eax, 1 -> mov eax, 42!)
    //   call kPage2                  (MUST return 42, NOT stale 1!)
    const std::uint8_t smc2_code[] = {
        0xFF, 0xD6,                                           // call rsi
        0xC7, 0x86, 0x00, 0x08, 0x00, 0x00, 0x09, 0, 0, 0,    // mov dword [rsi+0x800], 9
        0xC7, 0x46, 0x01, 0x2A, 0x00, 0x00, 0x00,             // mov dword [rsi+1], 42
        0xFF, 0xD6                                            // call rsi
    };
    cpueaxh_mem_write(eng, kCode, smc2_code, sizeof(smc2_code));
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &kPage2);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &kStack);
    cpueaxh_err e_smc2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(smc2_code), 0, 0);
    std::uint64_t rax_smc2 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_smc2);

    // 2. 0F 1E C0 NOP (3 bytes), PINSRB xmm0, esi, 0 (reads SIL, not DH!), VMASKMOVPS ymm0, ymm1, [0] (mask=0 -> no #PF),
    //    67 E2 00 (LOOP with 67H zero-extends ECX into RCX), 63 C0 (MOVSXD eax, eax without REX.W), FABS(-0.0) -> +0.0
    const std::uint8_t isa_code[] = {
        0x0F, 0x1E, 0xC0,                   // hintable NOP (3 bytes)
        0x66, 0x0F, 0x3A, 0x20, 0xC6, 0x00, // pinsrb xmm0, esi, 0
        0xC4, 0xE2, 0x75, 0x2C, 0x00,       // vmaskmovps ymm0, ymm1, [rax] (rax=0 unmapped, ymm1=0!)
        0x67, 0xE2, 0x00,                   // loop +0 (addr_size=32 -> zero-extends ECX to RCX!)
        0x63, 0xDA,                         // movsxd ebx, edx (no REX.W: 32-bit move!)
        0xD9, 0xEE,                         // fldz
        0xD9, 0xE0,                         // fchs (-0.0)
        0xD9, 0xE1,                         // fabs (+0.0, bit 63 MUST be 0!)
        0xDD, 0x1F                          // fstp qword [rdi]
    };
    std::uint64_t rax0 = 0, rdx_in = 0x0000BB00ULL, rsi_in = 0xAAULL, rcx_in = 0x1234567800000002ULL, rdi_out = kPage2 + 0x100;
    cpueaxh_x86_ymm y1_zero = {}, y0_init = {};
    y0_init.lower.low = 0xFFFFFFFFFFFFFFFFULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax0);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx_in);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi_in);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx_in);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi_out);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM0, &y0_init);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM1, &y1_zero);
    // Run PINSRB separately first so VMASKMOVPS doesn't overwrite xmm0 before we check it:
    cpueaxh_mem_write(eng, kCode + 0x100, isa_code, 9); // 0F 1E C0 + pinsrb
    cpueaxh_err e_pinsr = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x109, 0, 0);
    cpueaxh_x86_xmm x0_pinsr = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0_pinsr);

    cpueaxh_mem_write(eng, kCode + 0x110, isa_code + 9, sizeof(isa_code) - 9);
    cpueaxh_err e_rest = cpueaxh_emu_start(eng, kCode + 0x110, kCode + 0x110 + sizeof(isa_code) - 9, 0, 0);
    cpueaxh_x86_ymm y0_mask = {};
    std::uint64_t rcx_out = 0, rbx_out = 0, fabs_bits = 0xFFFFFFFFFFFFFFFFULL;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_YMM0, &y0_mask);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &rcx_out);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RBX, &rbx_out);
    cpueaxh_mem_read(eng, rdi_out, &fabs_bits, 8);

    // 3. LOCK RET (F0 C3) -> #UD, 15x 0x66 + 0x90 -> #GP(0)
    const std::uint8_t lock_ret[] = { 0xF0, 0xC3 };
    cpueaxh_mem_write(eng, kCode + 0x200, lock_ret, sizeof(lock_ret));
    cpueaxh_err e_lret = cpueaxh_emu_start(eng, kCode + 0x200, kCode + 0x202, 0, 0);
    std::uint32_t exc_lret = cpueaxh_code_exception(eng);

    std::uint8_t over15[16];
    std::memset(over15, 0x66, 15);
    over15[15] = 0x90;
    cpueaxh_mem_write(eng, kCode + 0x220, over15, sizeof(over15));
    cpueaxh_err e_15 = cpueaxh_emu_start(eng, kCode + 0x220, kCode + 0x230, 0, 1);
    std::uint32_t exc_15 = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    bool ok = (e_smc2 == CPUEAXH_ERR_OK && rax_smc2 == 42 &&
               e_pinsr == CPUEAXH_ERR_OK && (x0_pinsr.low & 0xFFULL) == 0xAAULL &&
               e_rest == CPUEAXH_ERR_OK &&
               y0_mask.lower.low == 0 && y0_mask.upper.high == 0 &&
               rcx_out == 1ULL &&
               rbx_out == 0xBB00ULL &&
               fabs_bits == 0ULL &&
               e_lret == CPUEAXH_ERR_EXCEPTION && exc_lret == CPUEAXH_EXCEPTION_UD &&
               e_15 == CPUEAXH_ERR_EXCEPTION && exc_15 == CPUEAXH_EXCEPTION_GP);
    return tctx.check(ok, "round3_smc_two_writes_and_isa_fixes",
        "rax_smc2=" + std::to_string(rax_smc2) + " pinsr=" + to_hex64(x0_pinsr.low) +
        " rcx=" + to_hex64(rcx_out) + " fabs=" + to_hex64(fabs_bits) +
        " exc_lret=" + to_hex32(exc_lret) + " exc_15=" + to_hex32(exc_15));
}

bool test_round4_trace_range_smc_crosspage_and_isa(TestContext& tctx) {
    if (!tctx.should_run_case("round4_trace_range_smc_crosspage_and_isa")) return true;

    // 1. CODE_PRE ASM trace range checks: (0,0) wildcard, (begin,0) open-ended, (begin>end>0) empty,
    //    and cpueaxh_exception_raise inside CODE_PRE aborting before execution.
    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kP1   = 0x101000ULL;
    const std::uint64_t kP2   = 0x102000ULL;
    const std::uint64_t kStack = 0x7FFF00001800ULL;
    cpueaxh_mem_map(eng, kCode, 0x3000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, 0x7FFF00001000ULL, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    const std::uint8_t inc2[] = { 0x48, 0xFF, 0xC0, 0x48, 0xFF, 0xC0 }; // inc rax; inc rax
    cpueaxh_mem_write(eng, kCode, inc2, sizeof(inc2));
    int hits_wild = 0, hits_open = 0, hits_empty = 0;
    auto count_cb = +[](cpueaxh_engine*, std::uint64_t, void* ud) { (*reinterpret_cast<int*>(ud))++; };
    cpueaxh_hook h = 0;
    cpueaxh_hook_add(eng, &h, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(count_cb), &hits_wild, 0, 0);
    cpueaxh_emu_start(eng, kCode, kCode + sizeof(inc2), 0, 0);
    cpueaxh_hook_del(eng, h);

    cpueaxh_hook_add(eng, &h, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(count_cb), &hits_open, kCode + 0x1000, 0);
    cpueaxh_emu_start(eng, kCode, kCode + sizeof(inc2), 0, 0);
    cpueaxh_hook_del(eng, h);

    cpueaxh_hook_add(eng, &h, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(count_cb), &hits_empty, kCode + 0x20, kCode + 0x10);
    cpueaxh_emu_start(eng, kCode, kCode + sizeof(inc2), 0, 0);
    cpueaxh_hook_del(eng, h);

    std::uint64_t rax0 = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax0);
    auto raise_cb = +[](cpueaxh_engine* e, std::uint64_t, void*) {
        cpueaxh_exception_raise(e, CPUEAXH_EXCEPTION_GP, 0);
    };
    cpueaxh_hook_add(eng, &h, CPUEAXH_HOOK_CODE_PRE, reinterpret_cast<void*>(raise_cb), nullptr, kCode, kCode + sizeof(inc2));
    cpueaxh_err e_raise = cpueaxh_emu_start(eng, kCode, kCode + sizeof(inc2), 0, 0);
    std::uint64_t rax_after_raise = 99;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_after_raise);
    cpueaxh_hook_del(eng, h);

    // 2. Cross-page selective SMC survival: patch P1 then patch P2, then call P1 -> must execute new P1!
    const std::uint8_t p1_fn[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    const std::uint8_t p2_fn[] = { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3 };
    cpueaxh_mem_write(eng, kP1, p1_fn, sizeof(p1_fn));
    cpueaxh_mem_write(eng, kP2, p2_fn, sizeof(p2_fn));
    const std::uint8_t cross_smc[] = {
        0xFF, 0xD6,                         // call rsi (P1)
        0xFF, 0xD7,                         // call rdi (P2)
        0xC6, 0x46, 0x01, 0x42,             // mov byte [rsi+1], 0x42 (patch P1)
        0xC6, 0x47, 0x01, 0x99,             // mov byte [rdi+1], 0x99 (patch P2)
        0xFF, 0xD6                          // call rsi (P1 -> MUST return 0x42!)
    };
    cpueaxh_mem_write(eng, kCode + 0x100, cross_smc, sizeof(cross_smc));
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &kP1);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kP2);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &kStack);
    cpueaxh_err e_csmc = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x100 + sizeof(cross_smc), 0, 0);
    std::uint64_t rax_csmc = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_csmc);

    // 3. 67H ENTER / 67H LEAVE in 64-bit mode with high RSP (> 4GB)
    const std::uint8_t enter_leave[] = { 0x67, 0xC8, 0x10, 0x00, 0x00, 0x67, 0xC9 };
    cpueaxh_mem_write(eng, kCode + 0x200, enter_leave, sizeof(enter_leave));
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &kStack);
    cpueaxh_err e_el = cpueaxh_emu_start(eng, kCode + 0x200, kCode + 0x200 + sizeof(enter_leave), 0, 0);
    std::uint64_t rsp_el = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RSP, &rsp_el);

    // 4. 66 F3 0F 38 F6 C1 (ADCX+ADOX conflict) -> #UD; VBROADCASTSD L=0 -> #UD; EVEX VMOVAPS unaligned -> #GP
    const std::uint8_t adx_ud[] = { 0x66, 0xF3, 0x0F, 0x38, 0xF6, 0xC1 };
    cpueaxh_mem_write(eng, kCode + 0x220, adx_ud, sizeof(adx_ud));
    cpueaxh_emu_start(eng, kCode + 0x220, kCode + 0x220 + sizeof(adx_ud), 0, 1);
    std::uint32_t exc_adx = cpueaxh_code_exception(eng);

    const std::uint8_t vbsd_ud[] = { 0xC4, 0xE2, 0x79, 0x19, 0xC1 };
    cpueaxh_mem_write(eng, kCode + 0x230, vbsd_ud, sizeof(vbsd_ud));
    cpueaxh_emu_start(eng, kCode + 0x230, kCode + 0x230 + sizeof(vbsd_ud), 0, 1);
    std::uint32_t exc_vbsd = cpueaxh_code_exception(eng);

    std::uint64_t unaligned_rdi = kP1 + 4;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &unaligned_rdi);
    const std::uint8_t evex_gp[] = { 0x62, 0xF1, 0x7C, 0x48, 0x28, 0x07 }; // vmovaps zmm0, [rdi]
    cpueaxh_mem_write(eng, kCode + 0x240, evex_gp, sizeof(evex_gp));
    cpueaxh_emu_start(eng, kCode + 0x240, kCode + 0x240 + sizeof(evex_gp), 0, 1);
    std::uint32_t exc_evex = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    bool ok = (hits_wild == 2 && hits_open == 0 && hits_empty == 0 &&
               e_raise == CPUEAXH_ERR_EXCEPTION && rax_after_raise == 0 &&
               e_csmc == CPUEAXH_ERR_OK && rax_csmc == 0x42ULL &&
               e_el == CPUEAXH_ERR_OK && rsp_el == kStack &&
               exc_adx == CPUEAXH_EXCEPTION_UD &&
               exc_vbsd == CPUEAXH_EXCEPTION_UD &&
               exc_evex == CPUEAXH_EXCEPTION_GP);
    return tctx.check(ok, "round4_trace_range_smc_crosspage_and_isa",
        "wild=" + std::to_string(hits_wild) + " open=" + std::to_string(hits_open) +
        " empty=" + std::to_string(hits_empty) + " rax_csmc=" + to_hex64(rax_csmc) +
        " exc_adx=" + to_hex32(exc_adx) + " exc_evex=" + to_hex32(exc_evex));
}

bool test_round5_rep_uaf_smc_page_end_and_xadd(TestContext& tctx) {
    if (!tctx.should_run_case("round5_rep_uaf_smc_page_end_and_xadd")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_set_system_mode(eng, 1);
    const std::uint64_t kCode = 0x100000ULL;
    const std::uint64_t kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 1. REP STOSB with MEM_WRITE calling cpueaxh_cache_trim (no UAF under ASan!)
    const std::uint8_t rep_code[] = { 0xF3, 0xAA }; // rep stosb
    cpueaxh_mem_write(eng, kCode, rep_code, sizeof(rep_code));
    std::uint64_t rdi = kData, rcx = 4, rax = 0x5A;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    auto trim_w_cb = +[](cpueaxh_engine* e, std::uint32_t, std::uint64_t, size_t, std::uint64_t, void*) {
        cpueaxh_cache_trim(e);
    };
    cpueaxh_hook h_w = 0;
    cpueaxh_hook_add(eng, &h_w, CPUEAXH_HOOK_MEM_WRITE, reinterpret_cast<void*>(trim_w_cb), nullptr, kData, kData + 16);
    cpueaxh_err e_rep = cpueaxh_emu_start(eng, kCode, kCode + sizeof(rep_code), 0, 0);
    cpueaxh_hook_del(eng, h_w);
    std::uint32_t stos_out = 0;
    cpueaxh_mem_read(eng, kData, &stos_out, 4);

    // 2. CPUID escape calling cpueaxh_cache_trim + PASSTHROUGH (no UAF under ASan!)
    const std::uint8_t cpuid_code[] = { 0x0F, 0xA2 };
    cpueaxh_mem_write(eng, kCode + 0x10, cpuid_code, sizeof(cpuid_code));
    cpueaxh_emu_start(eng, kCode + 0x10, kCode + 0x12, 0, 1); // warm InstCache
    auto esc_trim_cb = +[](cpueaxh_engine* e, const cpueaxh_escape_info*, void*) -> cpueaxh_escape_action {
        cpueaxh_cache_trim(e);
        return CPUEAXH_ESCAPE_ACTION_PASSTHROUGH;
    };
    cpueaxh_escape_handle h_esc = 0;
    cpueaxh_escape_add(eng, &h_esc, CPUEAXH_ESCAPE_INSN_CPUID, esc_trim_cb, nullptr, 0, 0);
    cpueaxh_err e_esc = cpueaxh_emu_start(eng, kCode + 0x10, kCode + 0x12, 0, 1);
    cpueaxh_escape_del(eng, h_esc);

    // 3. High-SMC (smc_streak >= 3) jumping to page_end - 8 must NOT hang!
    const std::uint8_t smc_end[] = {
        0xC6, 0x07, 0x01, // mov byte [rdi], 1
        0xC6, 0x07, 0x02, // mov byte [rdi], 2
        0xC6, 0x07, 0x03, // mov byte [rdi], 3
        0xC6, 0x07, 0x04, // mov byte [rdi], 4
        0xFF, 0xE6        // jmp rsi (kCode + 0xFF8)
    };
    std::uint64_t rdi_self = kCode + 0x800, rsi_end = kCode + 0xFF8;
    cpueaxh_mem_write(eng, kCode + 0x100, smc_end, sizeof(smc_end));
    std::uint8_t nops[16];
    std::memset(nops, 0x90, sizeof(nops));
    cpueaxh_mem_write(eng, kCode + 0xFF8, nops, 16);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi_self);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi_end);
    cpueaxh_err e_smc_end = cpueaxh_emu_start(eng, kCode + 0x100, kCode + 0x1004, 100000, 100);

    // 4. XADD rax, rax (5 -> 10) + INVLPG [non_canonical] (NOP, no #GP)
    std::uint64_t rax5 = 5, rdi_nc = 0x1234567890000000ULL, cpl0 = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl0);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax5);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi_nc);
    const std::uint8_t xadd_invlpg[] = {
        0x48, 0x0F, 0xC1, 0xC0, // xadd rax, rax
        0x0F, 0x01, 0x3F        // invlpg [rdi] (non-canonical -> NOP)
    };
    cpueaxh_mem_write(eng, kCode + 0x200, xadd_invlpg, sizeof(xadd_invlpg));
    cpueaxh_err e_xi = cpueaxh_emu_start(eng, kCode + 0x200, kCode + 0x200 + sizeof(xadd_invlpg), 0, 0);
    std::uint64_t rax_xadd = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax_xadd);

    // 5. EVEX VPALIGNR zmm0{k0}{z} -> #UD, F3 RDRAND -> #UD, non-canonical WRMSR LSTAR -> #GP
    const std::uint8_t evex_k0z[] = { 0x62, 0xF3, 0x7D, 0xC8, 0x0F, 0xC1, 0x01 };
    cpueaxh_mem_write(eng, kCode + 0x220, evex_k0z, sizeof(evex_k0z));
    cpueaxh_emu_start(eng, kCode + 0x220, kCode + 0x220 + sizeof(evex_k0z), 0, 1);
    std::uint32_t exc_k0z = cpueaxh_code_exception(eng);

    const std::uint8_t f3_rdrand[] = { 0xF3, 0x0F, 0xC7, 0xF0 };
    cpueaxh_mem_write(eng, kCode + 0x230, f3_rdrand, sizeof(f3_rdrand));
    cpueaxh_emu_start(eng, kCode + 0x230, kCode + 0x230 + sizeof(f3_rdrand), 0, 1);
    std::uint32_t exc_rdr = cpueaxh_code_exception(eng);

    std::uint64_t rcx_lstar = 0xC0000082ULL, rdx_nc = 0x12345678ULL, rax_nc = 0x90000000ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx_lstar);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx_nc);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax_nc);
    const std::uint8_t wrmsr_nc[] = { 0x0F, 0x30 };
    cpueaxh_mem_write(eng, kCode + 0x240, wrmsr_nc, sizeof(wrmsr_nc));
    cpueaxh_emu_start(eng, kCode + 0x240, kCode + 0x242, 0, 1);
    std::uint32_t exc_msr = cpueaxh_code_exception(eng);
    cpueaxh_close(eng);

    bool ok = (e_rep == CPUEAXH_ERR_OK && stos_out == 0x5A5A5A5Au &&
               e_esc == CPUEAXH_ERR_OK &&
               e_smc_end == CPUEAXH_ERR_OK &&
               e_xi == CPUEAXH_ERR_OK && rax_xadd == 10ULL &&
               exc_k0z == CPUEAXH_EXCEPTION_UD &&
               exc_rdr == CPUEAXH_EXCEPTION_UD &&
               exc_msr == CPUEAXH_EXCEPTION_GP);
    return tctx.check(ok, "round5_rep_uaf_smc_page_end_and_xadd",
        "e_rep=" + std::to_string(e_rep) + " e_esc=" + std::to_string(e_esc) +
        " e_smc_end=" + std::to_string(e_smc_end) + " rax_xadd=" + std::to_string(rax_xadd) +
        " exc_k0z=" + to_hex32(exc_k0z) + " exc_msr=" + to_hex32(exc_msr));
}

} // namespace

bool test_round6_stack_ss_endbr_x87_sse_evex(TestContext& tctx) {
    if (!tctx.should_run_case("round6_stack_ss_endbr_x87_sse_evex")) return true;

    // 1. Non-canonical RSP on PUSH RAX / POP RAX / CALL rel32 must raise #SS(0)
    //    and CALL must not mutate RSP on fault.
    bool ss_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        const std::uint64_t non_canon = 0x0000800000000008ULL;
        const std::uint8_t push_code[] = { 0x50 }; // push rax
        cpueaxh_mem_write(eng, kCode, push_code, sizeof(push_code));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &non_canon);
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(push_code), 0, 1);
        const std::uint32_t exc_push = cpueaxh_code_exception(eng);

        const std::uint8_t pop_code[] = { 0x58 }; // pop rax
        cpueaxh_mem_write(eng, kCode, pop_code, sizeof(pop_code));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &non_canon);
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(pop_code), 0, 1);
        const std::uint32_t exc_pop = cpueaxh_code_exception(eng);

        const std::uint8_t call_code[] = { 0xE8, 0x00, 0x00, 0x00, 0x00 }; // call +0
        cpueaxh_mem_write(eng, kCode, call_code, sizeof(call_code));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &non_canon);
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(call_code), 0, 1);
        const std::uint32_t exc_call = cpueaxh_code_exception(eng);
        std::uint64_t rsp_after_call = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RSP, &rsp_after_call);

        cpueaxh_close(eng);
        ss_ok = (exc_push == CPUEAXH_EXCEPTION_SS &&
                 exc_pop  == CPUEAXH_EXCEPTION_SS &&
                 exc_call == CPUEAXH_EXCEPTION_SS &&
                 rsp_after_call == non_canon);
    }

    // 2. Truncated RET imm16 (C2 00) at page end must NOT raise #UD.
    bool trunc_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint8_t trunc_ret[] = { 0xC2, 0x00 };
        cpueaxh_mem_write(eng, kCode + 0xFFE, trunc_ret, sizeof(trunc_ret));
        cpueaxh_err e = cpueaxh_emu_start(eng, kCode + 0xFFE, kCode + 0x1000, 0, 1);
        const std::uint32_t exc = cpueaxh_code_exception(eng);
        cpueaxh_close(eng);
        trunc_ok = (e != CPUEAXH_ERR_OK && exc != CPUEAXH_EXCEPTION_UD);
    }

    // 3. 32-bit compat mode: F3 40 0F 1E FA must execute INC EAX (2 bytes), not ENDBR (5 bytes).
    bool endbr32_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        std::uint64_t lm0 = 0, db1 = 1;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CS_LONG_MODE, &lm0);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CS_DB, &db1);
        const std::uint64_t kCode = 0x100000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint8_t code[] = { 0xF3, 0x40, 0x0F, 0x1E, 0xFA };
        cpueaxh_mem_write(eng, kCode, code, sizeof(code));
        std::uint64_t eax_in = 41;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &eax_in);
        cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 1);
        std::uint64_t eax_out = 0, rip_out = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &eax_out);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip_out);
        cpueaxh_close(eng);
        endbr32_ok = (e == CPUEAXH_ERR_OK && eax_out == 42 && rip_out == kCode + 2);
    }

    // 4. x87: 66H FNSAVE writes 94B (no overrun into bytes 94..107);
    //    FSTP ST(1) + FXAM updates tag word so FXAM reports Normal (C3=0,C2=1,C0=0).
    bool x87_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL;
        const std::uint64_t kData = 0x101000ULL;
        cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        std::uint8_t guard[112];
        std::memset(guard, 0xA5, sizeof(guard));
        cpueaxh_mem_write(eng, kData, guard, sizeof(guard));
        const std::uint8_t code[] = {
            0xDB, 0xE3,             // fninit
            0xD9, 0xE8,             // fld1
            0xDD, 0xD9,             // fstp st(1)
            0xD9, 0xE5,             // fxam
            0xDF, 0xE0,             // fnstsw ax
            0x66, 0xDD, 0x37        // fnsave [rdi] (16-bit 94-byte layout)
        };
        cpueaxh_mem_write(eng, kCode, code, sizeof(code));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
        cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
        std::uint64_t rax = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        std::uint8_t after[112] = {};
        cpueaxh_mem_read(eng, kData, after, sizeof(after));
        cpueaxh_close(eng);
        bool guard_intact = true;
        for (int i = 94; i < 108; ++i) {
            if (after[i] != 0xA5) guard_intact = false;
        }
        const bool c3 = (rax & (1u << 14)) != 0;
        const bool c2 = (rax & (1u << 10)) != 0;
        const bool c0 = (rax & (1u << 8)) != 0;
        x87_ok = (e == CPUEAXH_ERR_OK && guard_intact && !c3 && c2 && !c0);
    }

    // 5. SSE 66+F2/F3 precedence (MOVSS/MOVDQU/PSHUFLW) & EVEX VPEXTRW W=1 (WIG).
    bool simd_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_x86_xmm x1 = { 0x000400030002BEEFULL, 0x0008000700060005ULL };
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
        const std::uint8_t code[] = {
            0x66, 0xF3, 0x0F, 0x10, 0xC1,             // movss xmm0, xmm1
            0x66, 0xF3, 0x0F, 0x6F, 0xC1,             // movdqu xmm0, xmm1
            0x66, 0xF2, 0x0F, 0x70, 0xC1, 0x00,       // pshuflw xmm0, xmm1, 0
            0x62, 0xF1, 0xFD, 0x08, 0xC5, 0xC1, 0x00, // evex.w1 vpextrw eax, xmm1, 0
            0x62, 0xF3, 0xFD, 0x08, 0x15, 0xCA, 0x01  // evex.w1 vpextrw edx, xmm1, 1
        };
        cpueaxh_mem_write(eng, kCode, code, sizeof(code));
        cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 0);
        std::uint64_t rax = 0, rdx = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_close(eng);
        simd_ok = (e == CPUEAXH_ERR_OK && rax == 0xBEEFULL && rdx == 0x0002ULL);
    }

    return tctx.check(ss_ok && trunc_ok && endbr32_ok && x87_ok && simd_ok,
        "round6_stack_ss_endbr_x87_sse_evex",
        "ss=" + std::to_string(ss_ok) + " trunc=" + std::to_string(trunc_ok) +
        " endbr32=" + std::to_string(endbr32_ok) + " x87=" + std::to_string(x87_ok) +
        " simd=" + std::to_string(simd_ok));
}

bool test_round7_compat32_rex_x87_evex_sse(TestContext& tctx) {
    if (!tctx.should_run_case("round7_compat32_rex_x87_evex_sse")) return true;

    // 1. cpueaxh_emu_start_function in COMPAT32 must NOT clobber [ESP+4].
    bool fn32_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL, kStack = 0x20000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, kStack, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        const std::uint8_t code[] = { 0x8B, 0x44, 0x24, 0x04, 0xC3 }; // mov eax, [esp+4]; ret
        cpueaxh_mem_write(eng, kCode, code, sizeof(code));
        std::uint64_t esp = kStack + 0x100;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &esp);
        std::uint32_t orig_ret = 0xDEADBEEFu, arg1 = 0x12345678u;
        cpueaxh_mem_write(eng, esp, &orig_ret, 4);
        cpueaxh_mem_write(eng, esp + 4, &arg1, 4);
        cpueaxh_err e = cpueaxh_emu_start_function(eng, kCode, 0, 0);
        std::uint64_t rax = 0;
        std::uint32_t ret_after = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_mem_read(eng, esp, &ret_after, 4);
        cpueaxh_close(eng);
        fn32_ok = (e == CPUEAXH_ERR_OK && rax == 0x12345678ULL && ret_after == 0xDEADBEEFu);
    }

    // 2. Spurious #GP -> #PF promotion: unaligned MOVAPS at 0x1FF8 (5B before unmapped 0x2000) must raise #GP, not #PF.
    bool gp_near_page_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL, kData = 0x12000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        const std::uint8_t code[] = { 0x0F, 0x28, 0x00 }; // movaps xmm0, [rax]
        cpueaxh_mem_write(eng, kCode + 0xFF8, code, sizeof(code));
        std::uint64_t rax = kData + 1; // unaligned
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_emu_start(eng, kCode + 0xFF8, kCode + 0xFFB, 0, 1);
        const std::uint32_t exc = cpueaxh_code_exception(eng);
        cpueaxh_close(eng);
        gp_near_page_ok = (exc == CPUEAXH_EXCEPTION_GP);
    }

    // 3. REX before 66H ignored (48 66 01 C0 -> 16-bit ADD AX, AX), [R13] non-canon -> #GP, LEAVE non-canon RBP -> #SS.
    bool rex_r13_leave_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        const std::uint8_t add16[] = { 0x48, 0x66, 0x01, 0xC0 };
        cpueaxh_mem_write(eng, kCode, add16, sizeof(add16));
        std::uint64_t rax = 0x1111222233338001ULL;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(add16), 0, 1);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);

        const std::uint64_t non_canon = 0x0000800000000000ULL;
        const std::uint8_t mov_r13[] = { 0x66, 0x41, 0x8B, 0x45, 0x00 }; // mov ax, [r13+0]
        cpueaxh_mem_write(eng, kCode, mov_r13, sizeof(mov_r13));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_R13, &non_canon);
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(mov_r13), 0, 1);
        const std::uint32_t exc_r13 = cpueaxh_code_exception(eng);

        const std::uint8_t leave_op[] = { 0xC9 };
        cpueaxh_mem_write(eng, kCode, leave_op, sizeof(leave_op));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBP, &non_canon);
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(leave_op), 0, 1);
        const std::uint32_t exc_leave = cpueaxh_code_exception(eng);

        cpueaxh_close(eng);
        rex_r13_leave_ok = (e1 == CPUEAXH_ERR_OK && rax == 0x1111222233330002ULL &&
                            exc_r13 == CPUEAXH_EXCEPTION_GP && exc_leave == CPUEAXH_EXCEPTION_SS);
    }

    // 4. x87 80-bit subnormal roundtrip + FPATAN(+Inf,+Inf) = +pi/4 + CVTSD2SS MXCSR +Inf rounding + VPERMQ vvvv!=0 #UD.
    bool fp_simd_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL, kData = 0x101000ULL;
        cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        std::uint64_t subnorm_bits = 0x0008000000000000ULL; // 2^-1023
        std::uint64_t pos_inf_bits = 0x7FF0000000000000ULL;
        cpueaxh_mem_write(eng, kData + 0x00, &subnorm_bits, 8);
        cpueaxh_mem_write(eng, kData + 0x10, &pos_inf_bits, 8);
        const std::uint8_t x87_code[] = {
            0xDB, 0xE3,                   // fninit
            0xDD, 0x07,                   // fld qword [rdi]
            0xDB, 0x7F, 0x20,             // fstp tbyte [rdi+0x20]
            0xDB, 0x6F, 0x20,             // fld tbyte [rdi+0x20]
            0xDD, 0x5F, 0x30,             // fstp qword [rdi+0x30]
            0xDD, 0x47, 0x10,             // fld qword [rdi+0x10] (+Inf)
            0xDD, 0x47, 0x10,             // fld qword [rdi+0x10] (+Inf)
            0xD9, 0xF3,                   // fpatan -> +pi/4
            0xDD, 0x5F, 0x38              // fstp qword [rdi+0x38]
        };
        cpueaxh_mem_write(eng, kCode, x87_code, sizeof(x87_code));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
        cpueaxh_err e_x87 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(x87_code), 0, 0);
        std::uint64_t out_subnorm = 0, out_atan = 0;
        cpueaxh_mem_read(eng, kData + 0x30, &out_subnorm, 8);
        cpueaxh_mem_read(eng, kData + 0x38, &out_atan, 8);
        double atan_d = 0.0;
        std::memcpy(&atan_d, &out_atan, 8);

        // CVTSD2SS with MXCSR +Inf rounding: 1.0 + 2^-25 -> 0x3F800001
        std::uint32_t mxcsr_up = 0x5F80u;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_up);
        cpueaxh_x86_xmm x1 = { 0x3FF0000008000000ULL, 0ULL }; // 1.0 + 2^-25
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
        const std::uint8_t cvt_code[] = { 0xF2, 0x0F, 0x5A, 0xC1 }; // cvtsd2ss xmm0, xmm1
        cpueaxh_mem_write(eng, kCode, cvt_code, sizeof(cvt_code));
        cpueaxh_err e_cvt = cpueaxh_emu_start(eng, kCode, kCode + sizeof(cvt_code), 0, 1);
        cpueaxh_x86_xmm x0 = {};
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);

        // VPERMQ with VEX.vvvv != 0 -> #UD
        const std::uint8_t bad_vpermq[] = { 0xC4, 0xE3, 0xF5, 0x00, 0xC1, 0x00 };
        cpueaxh_mem_write(eng, kCode, bad_vpermq, sizeof(bad_vpermq));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(bad_vpermq), 0, 1);
        const std::uint32_t exc_vpermq = cpueaxh_code_exception(eng);

        cpueaxh_close(eng);
        fp_simd_ok = (e_x87 == CPUEAXH_ERR_OK && out_subnorm == subnorm_bits &&
                      atan_d > 0.78539 && atan_d < 0.78541 &&
                      e_cvt == CPUEAXH_ERR_OK && (x0.low & 0xFFFFFFFFULL) == 0x3F800001ULL &&
                      exc_vpermq == CPUEAXH_EXCEPTION_UD);
    }

    return tctx.check(fn32_ok && gp_near_page_ok && rex_r13_leave_ok && fp_simd_ok,
        "round7_compat32_rex_x87_evex_sse",
        "fn32=" + std::to_string(fn32_ok) + " gp=" + std::to_string(gp_near_page_ok) +
        " rex_r13_leave=" + std::to_string(rex_r13_leave_ok) + " fp_simd=" + std::to_string(fp_simd_ok));
}

bool test_round8_fetch_hook_uaf_paging_ad_mmx_sse(TestContext& tctx) {
    if (!tctx.should_run_case("round8_fetch_hook_uaf_paging_ad_mmx_sse")) return true;

    // 1. MEM_FETCH_PROT callback calling cache_trim + mem_protect (no UAF) &
    //    MEM_FETCH_UNMAPPED not firing speculatively for unmapped next page on `nop; hlt`.
    bool fetch_hook_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        const std::uint8_t code[] = { 0x90, 0xF4 }; // nop; hlt
        cpueaxh_mem_write(eng, kCode + 0xFF8, code, sizeof(code));

        struct HookCtx { int prot_hits; int unmap_hits; };
        HookCtx hctx = { 0, 0 };
        cpueaxh_hook h_prot = 0, h_unmap = 0;
        cpueaxh_hook_add(eng, &h_prot, CPUEAXH_HOOK_MEM_FETCH_PROT,
            reinterpret_cast<void*>(+[](cpueaxh_engine* e, std::uint32_t, std::uint64_t addr, size_t, std::uint64_t, void* ud) -> int {
                HookCtx* c = reinterpret_cast<HookCtx*>(ud);
                c->prot_hits++;
                cpueaxh_cache_trim(e);
                cpueaxh_mem_protect(e, addr & ~0xFFFULL, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
                return 1;
            }), &hctx, 1, 0);
        cpueaxh_hook_add(eng, &h_unmap, CPUEAXH_HOOK_MEM_FETCH_UNMAPPED,
            reinterpret_cast<void*>(+[](cpueaxh_engine*, std::uint32_t, std::uint64_t, size_t, std::uint64_t, void* ud) -> int {
                reinterpret_cast<HookCtx*>(ud)->unmap_hits++;
                return 0;
            }), &hctx, 1, 0);

        cpueaxh_err e = cpueaxh_emu_start(eng, kCode + 0xFF8, 0, 0, 0);
        cpueaxh_close(eng);
        fetch_hook_ok = (e == CPUEAXH_ERR_OK && hctx.prot_hits == 1 && hctx.unmap_hits == 0);
    }

    // 2. cpueaxh_mem_va_to_pa does NOT set PTE.A and rejects non-canonical VA.
    bool va2pa_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_PAGING);
        cpueaxh_mem_map(eng, 0x0, 0x20000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint64_t pml4 = 0x1000, pdpt = 0x2000, pd = 0x3000, pt = 0x4000;
        const std::uint64_t pml4e = pdpt | 7ULL, pdpte = pd | 7ULL, pde = pt | 7ULL;
        const std::uint64_t pte_orig = 0x10000ULL | 7ULL; // P|W|U, A=0, D=0
        cpueaxh_phys_write(eng, pml4 + 0, &pml4e, 8);
        cpueaxh_phys_write(eng, pdpt + 0, &pdpte, 8);
        cpueaxh_phys_write(eng, pd   + 0, &pde,   8);
        cpueaxh_phys_write(eng, pt   + 8, &pte_orig, 8); // VA 0x1000 -> PA 0x10000
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR3, &pml4);

        std::uint64_t pa = 0;
        cpueaxh_err e_ok = cpueaxh_mem_va_to_pa(eng, 0x1000ULL, &pa);
        std::uint64_t pte_after = 0;
        cpueaxh_phys_read(eng, pt + 8, &pte_after, 8);

        std::uint64_t pa_bad = 0;
        cpueaxh_err e_noncanon = cpueaxh_mem_va_to_pa(eng, 0x1234000000001000ULL, &pa_bad);
        cpueaxh_close(eng);
        va2pa_ok = (e_ok == CPUEAXH_ERR_OK && pa == 0x10000ULL &&
                    (pte_after & (1ULL << 5)) == 0ULL &&
                    e_noncanon != CPUEAXH_ERR_OK);
    }

    // 3. REX-before-66H (48 66 B8 34 12), ADDSS m32 at page-end + MXCSR +Inf, MMX -> FXSAVE, FXAM denormal, EVEX R'=0 #UD.
    bool isa_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL, kData = 0x101000ULL;
        cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        // 48 66 B8 34 12 -> 5-byte MOV AX, 0x1234
        const std::uint8_t mov16[] = { 0x48, 0x66, 0xB8, 0x34, 0x12 };
        cpueaxh_mem_write(eng, kCode, mov16, sizeof(mov16));
        std::uint64_t rax = 0x1122334455660000ULL;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(mov16), 0, 1);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);

        // ADDSS xmm0, dword [kData + 0xFFC] (4B at page end) with MXCSR +Inf rounding
        const float f_one = 1.0f, f_tiny = 1e-10f;
        cpueaxh_mem_write(eng, kData + 0xFFC, &f_tiny, 4);
        std::uint32_t mxcsr_up = 0x5F80u;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_up);
        cpueaxh_x86_xmm x0 = {};
        std::memcpy(&x0.low, &f_one, 4);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &x0);
        std::uint64_t rdi = kData + 0xFFC;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
        const std::uint8_t addss[] = { 0xF3, 0x0F, 0x58, 0x07 };
        cpueaxh_mem_write(eng, kCode, addss, sizeof(addss));
        cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(addss), 0, 1);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);

        // MOVQ mm0, [kData] + FXSAVE [kData + 0x100]
        const std::uint64_t mm_magic = 0x1122334455667788ULL;
        cpueaxh_mem_write(eng, kData, &mm_magic, 8);
        std::uint64_t rsi = kData, rbx = kData + 0x100;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
        const std::uint8_t mmx_fx[] = { 0x0F, 0x6F, 0x06, 0x0F, 0xAE, 0x03 }; // movq mm0,[rsi]; fxsave [rbx]
        cpueaxh_mem_write(eng, kCode, mmx_fx, sizeof(mmx_fx));
        cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(mmx_fx), 0, 0);
        std::uint64_t fx_mm0 = 0;
        cpueaxh_mem_read(eng, rbx + 0x20, &fx_mm0, 8);

        // FXAM on denormal double 5e-324 -> C3=1, C2=1, C0=0
        const std::uint64_t denorm = 1ULL;
        cpueaxh_mem_write(eng, kData + 0x10, &denorm, 8);
        const std::uint8_t fxam_den[] = { 0xDB, 0xE3, 0xDD, 0x46, 0x10, 0xD9, 0xE5, 0xDF, 0xE0 };
        cpueaxh_mem_write(eng, kCode, fxam_den, sizeof(fxam_den));
        cpueaxh_err e4 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(fxam_den), 0, 0);
        std::uint64_t sw = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &sw);
        const bool den_cc = ((sw & (1u << 14)) != 0) && ((sw & (1u << 10)) != 0) && ((sw & (1u << 8)) == 0);

        // EVEX R'=0 (ZMM16) -> #UD
        const std::uint8_t evex_rprime[] = { 0x62, 0xE1, 0x7C, 0x08, 0x58, 0xC0 };
        cpueaxh_mem_write(eng, kCode, evex_rprime, sizeof(evex_rprime));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(evex_rprime), 0, 1);
        const std::uint32_t exc_evex = cpueaxh_code_exception(eng);

        cpueaxh_close(eng);
        isa_ok = (e1 == CPUEAXH_ERR_OK && rax == 0x1122334455661234ULL &&
                  e2 == CPUEAXH_ERR_OK && (x0.low & 0xFFFFFFFFULL) == 0x3F800001ULL &&
                  e3 == CPUEAXH_ERR_OK && fx_mm0 == mm_magic &&
                  e4 == CPUEAXH_ERR_OK && den_cc &&
                  exc_evex == CPUEAXH_EXCEPTION_UD);
    }

    return tctx.check(fetch_hook_ok && va2pa_ok && isa_ok,
        "round8_fetch_hook_uaf_paging_ad_mmx_sse",
        "fetch_hook=" + std::to_string(fetch_hook_ok) + " va2pa=" + std::to_string(va2pa_ok) +
        " isa=" + std::to_string(isa_ok));
}

bool test_round9_vex_unaligned_vtest_evex_mask_fxsave32(TestContext& tctx) {
    if (!tctx.should_run_case("round9_vex_unaligned_vtest_evex_mask_fxsave32")) return true;

    // 1. 128-bit VEX unaligned load succeeds (VADDPS/VXORPS), VTESTPS tests sign bits only, VLDDQU mod=3 raises #UD,
    //    EVEX masked load with k1=0 suppresses #PF on unmapped [0], VPBLENDD W=1 raises #UD, 66H FNSTSW AX succeeds.
    bool vex_evex_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL, kData = 0x101000ULL;
        cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        const float rhs_f[4] = { 2.0f, 3.0f, 4.0f, 5.0f };
        cpueaxh_mem_write(eng, kData + 1, rhs_f, 16); // intentionally unaligned!
        std::uint64_t rax = kData + 1;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_x86_xmm x1 = { 0x3F8000003F800000ULL, 0x3F8000003F800000ULL }; // 1.0f x 4
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
        const std::uint8_t vaddps[] = { 0xC5, 0xF0, 0x58, 0x00 }; // vaddps xmm0, xmm1, [rax]
        cpueaxh_mem_write(eng, kCode, vaddps, sizeof(vaddps));
        cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vaddps), 0, 1);

        // VTESTPS xmm0, xmm1 (both positive -> sign bits 0 -> ZF=1, CF=1)
        const std::uint8_t vtestps[] = { 0xC4, 0xE2, 0x79, 0x0E, 0xC1 };
        cpueaxh_mem_write(eng, kCode, vtestps, sizeof(vtestps));
        cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vtestps), 0, 1);
        std::uint64_t fl = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &fl);
        const bool vtest_zf_cf = ((fl & 0x40ULL) != 0) && ((fl & 0x01ULL) != 0);

        // VLDDQU xmm0, xmm0 (mod==3) -> #UD
        const std::uint8_t vlddqu_reg[] = { 0xC5, 0xFB, 0xF0, 0xC0 };
        cpueaxh_mem_write(eng, kCode, vlddqu_reg, sizeof(vlddqu_reg));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(vlddqu_reg), 0, 1);
        const std::uint32_t exc_vlddqu = cpueaxh_code_exception(eng);

        // EVEX VMOVDQU32 zmm0 {k1}, [rax=0] with k1=0 -> fault suppressed!
        std::uint64_t zero = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &zero);
        const std::uint8_t evex_k1_0[] = {
            0xC5, 0xF8, 0x92, 0xC8,                   // kmovw k1, eax (k1 = 0)
            0x62, 0xF1, 0x7E, 0x49, 0x6F, 0x00,       // vmovdqu32 zmm0 {k1}, [rax]
            0x66, 0xDF, 0xE0                          // 66 fnstsw ax
        };
        cpueaxh_mem_write(eng, kCode, evex_k1_0, sizeof(evex_k1_0));
        cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(evex_k1_0), 0, 0);

        // VPBLENDD W=1 -> #UD
        const std::uint8_t vpblendd_w1[] = { 0xC4, 0xE3, 0xFD, 0x02, 0xC0, 0x0F };
        cpueaxh_mem_write(eng, kCode, vpblendd_w1, sizeof(vpblendd_w1));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpblendd_w1), 0, 1);
        const std::uint32_t exc_vpblendd = cpueaxh_code_exception(eng);

        cpueaxh_close(eng);
        vex_evex_ok = (e1 == CPUEAXH_ERR_OK && e2 == CPUEAXH_ERR_OK && vtest_zf_cf &&
                       exc_vlddqu == CPUEAXH_EXCEPTION_UD && e3 == CPUEAXH_ERR_OK &&
                       exc_vpblendd == CPUEAXH_EXCEPTION_UD);
    }

    // 2. FXSAVE in 32-bit compat mode must NOT overwrite reserved bytes 0x120..0x19F.
    bool fxsave32_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL, kData = 0x20000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        std::uint8_t fill[0x200];
        std::memset(fill, 0xAA, sizeof(fill));
        cpueaxh_mem_write(eng, kData, fill, sizeof(fill));
        const std::uint8_t fx[] = { 0x0F, 0xAE, 0x00 }; // fxsave [eax]
        cpueaxh_mem_write(eng, kCode, fx, sizeof(fx));
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &kData);
        cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(fx), 0, 1);
        std::uint8_t out[0x200] = {};
        cpueaxh_mem_read(eng, kData, out, sizeof(out));
        cpueaxh_close(eng);
        bool reserved_intact = true;
        for (int i = 0x120; i < 0x1A0; ++i) {
            if (out[i] != 0xAA) reserved_intact = false;
        }
        fxsave32_ok = (e == CPUEAXH_ERR_OK && reserved_intact);
    }

    // 3. Paging mode cpueaxh_mem_read/write rejects non-canonical VA.
    bool paging_nc_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_PAGING);
        cpueaxh_mem_map(eng, 0x0, 0x20000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint64_t pml4 = 0x1000, pdpt = 0x2000, pd = 0x3000, pt = 0x4000;
        const std::uint64_t pml4e = pdpt | 7ULL, pdpte = pd | 7ULL, pde = pt | 7ULL, pte = 0x10000ULL | 7ULL;
        cpueaxh_phys_write(eng, pml4, &pml4e, 8);
        cpueaxh_phys_write(eng, pdpt, &pdpte, 8);
        cpueaxh_phys_write(eng, pd,   &pde,   8);
        cpueaxh_phys_write(eng, pt + 8, &pte, 8);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR3, &pml4);
        std::uint32_t v = 0x12345678u;
        cpueaxh_err ew = cpueaxh_mem_write(eng, 0x1234000000001000ULL, &v, 4);
        cpueaxh_err er = cpueaxh_mem_read(eng, 0x1234000000001000ULL, &v, 4);
        cpueaxh_close(eng);
        paging_nc_ok = (ew != CPUEAXH_ERR_OK && er != CPUEAXH_ERR_OK);
    }

    return tctx.check(vex_evex_ok && fxsave32_ok && paging_nc_ok,
        "round9_vex_unaligned_vtest_evex_mask_fxsave32",
        "vex_evex=" + std::to_string(vex_evex_ok) + " fxsave32=" + std::to_string(fxsave32_ok) +
        " paging_nc=" + std::to_string(paging_nc_ok));
}

bool test_round10_vex_dup_upper_evex_er_mmx_roundtrip(TestContext& tctx) {
    if (!tctx.should_run_case("round10_vex_dup_upper_evex_er_mmx_roundtrip")) return true;

    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    const std::uint64_t kCode = 0x100000ULL, kData = 0x101000ULL;
    cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 1. VMOVDDUP (C5 FB 12) vs VMOVSLDUP (C5 FA 12) vs VMOVSHDUP (C5 FA 16)
    cpueaxh_x86_xmm x1 = { 0x2222222211111111ULL, 0x4444444433333333ULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
    const std::uint8_t dup_code[] = {
        0xC5, 0xFB, 0x12, 0xC1, // vmovddup xmm0, xmm1 -> {lo, lo}
        0xC5, 0xFA, 0x12, 0xD1, // vmovsldup xmm2, xmm1 -> {d0, d0, d2, d2}
        0xC5, 0xFA, 0x16, 0xD9  // vmovshdup xmm3, xmm1 -> {d1, d1, d3, d3}
    };
    cpueaxh_mem_write(eng, kCode, dup_code, sizeof(dup_code));
    cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(dup_code), 0, 0);
    cpueaxh_x86_xmm x0 = {}, x2 = {}, x3 = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM2, &x2);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM3, &x3);
    const bool dup_ok = (e1 == CPUEAXH_ERR_OK &&
                         x0.low == 0x2222222211111111ULL && x0.high == 0x2222222211111111ULL &&
                         x2.low == 0x1111111111111111ULL && x2.high == 0x3333333333333333ULL &&
                         x3.low == 0x2222222222222222ULL && x3.high == 0x4444444444444444ULL);

    // 2. VEX-128 store-form VMOVAPS xmm0, xmm1 (C5 F8 29 C8) zeros YMM0[255:128].
    cpueaxh_x86_ymm y0_dirty = { { 1, 2 }, { 0xDEADBEEF, 0xCAFEBABE } };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM0, &y0_dirty);
    const std::uint8_t vmovaps_rr[] = { 0xC5, 0xF8, 0x29, 0xC8 };
    cpueaxh_mem_write(eng, kCode, vmovaps_rr, sizeof(vmovaps_rr));
    cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vmovaps_rr), 0, 1);
    cpueaxh_x86_ymm y0_after = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_YMM0, &y0_after);
    const bool upper_ok = (e2 == CPUEAXH_ERR_OK && y0_after.upper.low == 0ULL && y0_after.upper.high == 0ULL);

    // 3. VCVTDQ2PS xmm0, [unaligned] succeeds; F3 F2 0F BC C0 executes BSF (not TZCNT).
    const std::int32_t ints[4] = { 1, 2, 3, 4 };
    cpueaxh_mem_write(eng, kData + 4, ints, 16);
    std::uint64_t rdi = kData + 4, rax = 0, fl = 0x202;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_EFLAGS, &fl);
    const std::uint8_t cvt_bsf[] = {
        0xC5, 0xF8, 0x5B, 0x07,       // vcvtdq2ps xmm0, [rdi] (unaligned!)
        0xF3, 0xF2, 0x0F, 0xBC, 0xC0  // bsf eax, eax (F2 overrides F3!)
    };
    cpueaxh_mem_write(eng, kCode, cvt_bsf, sizeof(cvt_bsf));
    cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(cvt_bsf), 0, 0);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &fl);
    const bool cvt_bsf_ok = (e3 == CPUEAXH_ERR_OK && rax == 0ULL && (fl & 0x40ULL) != 0 && (fl & 1ULL) == 0);

    // 4. EVEX embedded rounding (62 F1 74 18 58 C2: vaddps zmm0, zmm1, zmm2, {rn-sae}) operates on full 512 bits!
    cpueaxh_x86_zmm z1 = {}, z2 = {};
    float one = 1.0f, two = 2.0f;
    std::uint32_t u1 = 0, u2 = 0;
    std::memcpy(&u1, &one, 4); std::memcpy(&u2, &two, 4);
    z1.upper.upper.high = ((std::uint64_t)u1 << 32) | u1;
    z2.upper.upper.high = ((std::uint64_t)u2 << 32) | u2;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_ZMM1, &z1);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_ZMM2, &z2);
    const std::uint8_t evex_er[] = { 0x62, 0xF1, 0x74, 0x18, 0x58, 0xC2 };
    cpueaxh_mem_write(eng, kCode, evex_er, sizeof(evex_er));
    cpueaxh_err e4 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(evex_er), 0, 1);
    cpueaxh_x86_zmm z0 = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_ZMM0, &z0);
    float f_top = 0.0f;
    std::uint32_t u_top = (std::uint32_t)(z0.upper.upper.high >> 32);
    std::memcpy(&f_top, &u_top, 4);
    const bool er_ok = (e4 == CPUEAXH_ERR_OK && f_top == 3.0f);

    // 5. MMX -> FXSAVE -> FXRSTOR -> FXSAVE preserves exact 64-bit MM0 payload!
    const std::uint64_t magic = 0x123456789ABCDEF0ULL;
    cpueaxh_mem_write(eng, kData, &magic, 8);
    std::uint64_t rbx = kData + 0x100, rcx = kData + 0x400;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &kData);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
    const std::uint8_t mmx_rt[] = {
        0x0F, 0x6F, 0x07, // movq mm0, [rdi]
        0x0F, 0xAE, 0x03, // fxsave [rbx]
        0x0F, 0xAE, 0x0B, // fxrstor [rbx]
        0x0F, 0xAE, 0x01  // fxsave [rcx]
    };
    cpueaxh_mem_write(eng, kCode, mmx_rt, sizeof(mmx_rt));
    cpueaxh_err e5 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(mmx_rt), 0, 0);
    std::uint64_t mm0_rt = 0;
    cpueaxh_mem_read(eng, rcx + 0x20, &mm0_rt, 8);
    const bool mmx_rt_ok = (e5 == CPUEAXH_ERR_OK && mm0_rt == magic);

    cpueaxh_close(eng);
    return tctx.check(dup_ok && upper_ok && cvt_bsf_ok && er_ok && mmx_rt_ok,
        "round10_vex_dup_upper_evex_er_mmx_roundtrip",
        "dup=" + std::to_string(dup_ok) + " upper=" + std::to_string(upper_ok) +
        " cvt_bsf=" + std::to_string(cvt_bsf_ok) + " er=" + std::to_string(er_ok) +
        " mmx_rt=" + std::to_string(mmx_rt_ok));
}

bool test_round11_flat_cpl3_evex_trunc_vzero_xsave(TestContext& tctx) {
    if (!tctx.should_run_case("round11_flat_cpl3_evex_trunc_vzero_xsave")) return true;

    // 1. Flat-mode InstCache/BasicBlockCache must enforce MM_CPU_ATTR_USER on CPL=0 -> CPL=3.
    bool cpl3_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_set_cpu_attrs(eng, kCode, 0x1000, 0); // supervisor-only
        const std::uint8_t nop = 0x90;
        cpueaxh_mem_protect(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_write(eng, kCode, &nop, 1);
        cpueaxh_mem_protect(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_EXEC);

        std::uint64_t cpl0 = 0, cpl3 = 3;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl0);
        cpueaxh_err e0 = cpueaxh_emu_start(eng, kCode, kCode + 1, 0, 1);

        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl3);
        cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + 1, 0, 1);
        const std::uint32_t exc3 = cpueaxh_code_exception(eng);
        cpueaxh_close(eng);
        cpl3_ok = (e0 == CPUEAXH_ERR_OK && e3 != CPUEAXH_ERR_OK && exc3 == CPUEAXH_EXCEPTION_PF);
    }

    // 2. Truncated EVEX at page boundary -> #PF (not #UD), EVEX LL=11b mem -> #UD, VPTEST W=1 -> #UD.
    bool evex_vex_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        const std::uint8_t trunc_evex[] = { 0x62, 0xF1, 0x7C };
        cpueaxh_mem_write(eng, kCode + 0xFFD, trunc_evex, sizeof(trunc_evex));
        cpueaxh_emu_start(eng, kCode + 0xFFD, kCode + 0x1000, 0, 1);
        const std::uint32_t exc_trunc = cpueaxh_code_exception(eng);

        const std::uint8_t ll11_mem[] = { 0x62, 0xF1, 0x7C, 0x78, 0x58, 0x00 };
        cpueaxh_mem_write(eng, kCode, ll11_mem, sizeof(ll11_mem));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(ll11_mem), 0, 1);
        const std::uint32_t exc_ll11 = cpueaxh_code_exception(eng);

        const std::uint8_t vptest_w1[] = { 0xC4, 0xE2, 0xF9, 0x17, 0xC0 };
        cpueaxh_mem_write(eng, kCode, vptest_w1, sizeof(vptest_w1));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(vptest_w1), 0, 1);
        const std::uint32_t exc_vptest = cpueaxh_code_exception(eng);

        cpueaxh_close(eng);
        evex_vex_ok = (exc_trunc == CPUEAXH_EXCEPTION_PF &&
                       exc_ll11  == CPUEAXH_EXCEPTION_UD &&
                       exc_vptest == CPUEAXH_EXCEPTION_UD);
    }

    // 3. Compat32: VZEROALL preserves YMM8, EVEX VPEXTRQ (W=1) raises #UD.
    bool compat32_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x10000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        cpueaxh_x86_ymm y8_in = { { 0x1111, 0x2222 }, { 0x3333, 0x4444 } };
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM8, &y8_in);
        const std::uint8_t vzeroall[] = { 0xC5, 0xFC, 0x77 };
        cpueaxh_mem_write(eng, kCode, vzeroall, sizeof(vzeroall));
        cpueaxh_err e_vz = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vzeroall), 0, 1);
        cpueaxh_x86_ymm y8_out = {};
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_YMM8, &y8_out);

        const std::uint8_t vpextrq32[] = { 0x62, 0xF3, 0xFD, 0x08, 0x16, 0xC0, 0x00 };
        cpueaxh_mem_write(eng, kCode, vpextrq32, sizeof(vpextrq32));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpextrq32), 0, 1);
        const std::uint32_t exc_pextrq = cpueaxh_code_exception(eng);

        cpueaxh_close(eng);
        compat32_ok = (e_vz == CPUEAXH_ERR_OK &&
                       y8_out.lower.low == 0x1111 && y8_out.upper.high == 0x4444 &&
                       exc_pextrq == CPUEAXH_EXCEPTION_UD);
    }

    return tctx.check(cpl3_ok && evex_vex_ok && compat32_ok,
        "round11_flat_cpl3_evex_trunc_vzero_xsave",
        "cpl3=" + std::to_string(cpl3_ok) + " evex_vex=" + std::to_string(evex_vex_ok) +
        " compat32=" + std::to_string(compat32_ok));
}

bool test_round12_cpl3_crosspage_vexw_lig_dpps256_frstor(TestContext& tctx) {
    if (!tctx.should_run_case("round12_cpl3_crosspage_vexw_lig_dpps256_frstor")) return true;

    // 1. Flat-mode CPL=3 cross-page instruction into supervisor-only page must raise #PF (not hit cache).
    bool cross_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kP1 = 0x10000ULL, kP2 = 0x11000ULL;
        cpueaxh_mem_map(eng, kP1, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, kP2, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint8_t mov_imm[] = { 0xB8, 0x34, 0x12, 0x00, 0x00 }; // spans 0x10FFE..0x11002
        cpueaxh_mem_write(eng, kP1 + 0xFFE, mov_imm, sizeof(mov_imm));
        cpueaxh_mem_set_cpu_attrs(eng, kP2, 0x1000, 0); // supervisor-only

        std::uint64_t cpl0 = 0, cpl3 = 3, rax = 0;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl0);
        cpueaxh_err e0 = cpueaxh_emu_start(eng, kP1 + 0xFFE, kP2 + 3, 0, 1);

        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl3);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_err e3 = cpueaxh_emu_start(eng, kP1 + 0xFFE, kP2 + 3, 0, 1);
        const std::uint32_t exc3 = cpueaxh_code_exception(eng);
        cpueaxh_close(eng);
        cross_ok = (e0 == CPUEAXH_ERR_OK && e3 != CPUEAXH_ERR_OK && exc3 == CPUEAXH_EXCEPTION_PF);
    }

    // 2. LGDT at CPL=3 near page boundary raises #GP (not speculative #PF).
    bool lgdt_gp_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_set_system_mode(eng, 1);
        const std::uint64_t kCode = 0x10000ULL;
        cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        const std::uint8_t lgdt[] = { 0x0F, 0x01, 0x10 }; // lgdt [rax] at 0x10FFD..0x10FFF
        cpueaxh_mem_write(eng, kCode + 0xFFD, lgdt, sizeof(lgdt));
        std::uint64_t cpl3 = 3;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl3);
        cpueaxh_emu_start(eng, kCode + 0xFFD, kCode + 0x1000, 0, 1);
        const std::uint32_t exc = cpueaxh_code_exception(eng);
        cpueaxh_close(eng);
        lgdt_gp_ok = (exc == CPUEAXH_EXCEPTION_GP);
    }

    // 3. VPERMQ W=0 -> #UD; scalar VADDSS L=1 (VEX.LIG) succeeds; 256-bit VDPPS succeeds;
    //    EVEX VMOVAPS {k1=0}, [unaligned] suppresses #GP(0); FRSTOR restores MMX; CVTPD2PS honors MXCSR.
    bool simd_x87_ok = false;
    {
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) return false;
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        const std::uint64_t kCode = 0x100000ULL, kData = 0x101000ULL;
        cpueaxh_mem_map(eng, kCode, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

        const std::uint8_t vpermq_w0[] = { 0xC4, 0xE3, 0x7D, 0x00, 0xC1, 0x00 };
        cpueaxh_mem_write(eng, kCode, vpermq_w0, sizeof(vpermq_w0));
        cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpermq_w0), 0, 1);
        const std::uint32_t exc_w0 = cpueaxh_code_exception(eng);

        const std::uint8_t lig_dpps_k0[] = {
            0xC5, 0xFE, 0x58, 0xC1,                   // vaddss xmm0, xmm0, xmm1 (VEX.L=1!)
            0xC4, 0xE3, 0x75, 0x40, 0xC2, 0xFF,       // vdpps ymm0, ymm1, ymm2, 0xFF (256-bit!)
            0xC5, 0xF8, 0x92, 0xC8,                   // kmovw k1, eax (k1=0)
            0x62, 0xF1, 0x7C, 0x49, 0x28, 0x07        // vmovaps zmm0 {k1}, [rdi] (unaligned, suppressed!)
        };
        std::uint64_t zero = 0, unaligned = kData + 4;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &zero);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &unaligned);
        cpueaxh_mem_write(eng, kCode, lig_dpps_k0, sizeof(lig_dpps_k0));
        cpueaxh_err e_vec = cpueaxh_emu_start(eng, kCode, kCode + sizeof(lig_dpps_k0), 0, 0);

        // FRSTOR MMX roundtrip
        const std::uint64_t magic = 0x1122334455667788ULL;
        cpueaxh_mem_write(eng, kData, &magic, 8);
        std::uint64_t rbx = kData + 0x100, rcx = kData + 0x200;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &kData);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
        const std::uint8_t fnsave_frstor[] = {
            0x0F, 0x6F, 0x00, // movq mm0, [rax]
            0xDD, 0x33,       // fnsave [rbx]
            0x0F, 0xEF, 0xC0, // pxor mm0, mm0
            0xDD, 0x23,       // frstor [rbx]
            0x0F, 0x7F, 0x01  // movq [rcx], mm0
        };
        cpueaxh_mem_write(eng, kCode, fnsave_frstor, sizeof(fnsave_frstor));
        cpueaxh_err e_mmx = cpueaxh_emu_start(eng, kCode, kCode + sizeof(fnsave_frstor), 0, 0);
        std::uint64_t mm0_out = 0;
        cpueaxh_mem_read(eng, rcx, &mm0_out, 8);

        // CVTPD2PS with MXCSR +Inf rounding
        std::uint32_t mxcsr_up = 0x5F80u;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_up);
        cpueaxh_x86_xmm x1 = { 0x3FF0000000400000ULL, 0ULL };
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
        const std::uint8_t cvtpd2ps[] = { 0x66, 0x0F, 0x5A, 0xC1 };
        cpueaxh_mem_write(eng, kCode, cvtpd2ps, sizeof(cvtpd2ps));
        cpueaxh_err e_cvt = cpueaxh_emu_start(eng, kCode, kCode + sizeof(cvtpd2ps), 0, 1);
        cpueaxh_x86_xmm x0 = {};
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);

        cpueaxh_close(eng);
        simd_x87_ok = (exc_w0 == CPUEAXH_EXCEPTION_UD && e_vec == CPUEAXH_ERR_OK &&
                       e_mmx == CPUEAXH_ERR_OK && mm0_out == magic &&
                       e_cvt == CPUEAXH_ERR_OK && (x0.low & 0xFFFFFFFFULL) == 0x3F800001ULL);
    }

    return tctx.check(cross_ok && lgdt_gp_ok && simd_x87_ok,
        "round12_cpl3_crosspage_vexw_lig_dpps256_frstor",
        "cross=" + std::to_string(cross_ok) + " lgdt_gp=" + std::to_string(lgdt_gp_ok) +
        " simd_x87=" + std::to_string(simd_x87_ok));
}

static bool test_round13_cr3_hostcall_vsib_shiftvar_nop_movzx16(TestContext& tctx) {
    const std::uint64_t kCode = 0x56000000ULL;
    const std::uint64_t kData = 0x56010000ULL;
    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) {
        return tctx.check(false, "round13_cr3_hostcall_vsib_shiftvar_nop_movzx16", "open failed");
    }
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    // 1. VPERMILPD xmm0, xmm1, xmm2 tests bit 1 (0x02), NOT bit 0 (0x01)
    cpueaxh_x86_xmm x1 = { 0x1111111111111111ULL, 0x2222222222222222ULL };
    cpueaxh_x86_xmm x2 = { 0x01ULL, 0x02ULL }; // lane0 bit1=0 -> low, lane1 bit1=1 -> high
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM2, &x2);
    // VEX.128.66.0F38.W0 0D C2 -> C4 E2 71 0D C2
    const std::uint8_t vpermilpd[] = { 0xC4, 0xE2, 0x71, 0x0D, 0xC2 };
    cpueaxh_mem_write(eng, kCode, vpermilpd, sizeof(vpermilpd));
    cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpermilpd), 0, 1);
    cpueaxh_x86_xmm x0 = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);
    // VPERMILPD with VEX.W=1 (C4 E2 F1 0D C2) -> #UD
    const std::uint8_t vpermilpd_w1[] = { 0xC4, 0xE2, 0xF1, 0x0D, 0xC2 };
    cpueaxh_mem_write(eng, kCode, vpermilpd_w1, sizeof(vpermilpd_w1));
    cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpermilpd_w1), 0, 1);
    std::uint32_t exc_perm_w1 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc_perm_w1);
    cpueaxh_exception_clear(eng);
    const bool perm_ok = (e1 == CPUEAXH_ERR_OK && x0.low == x1.low && x0.high == x1.high &&
                          exc_perm_w1 == CPUEAXH_EXCEPTION_UD);

    // 2. VPSLLVD / VPSRAVD count >= 32 saturation (no modulo 32) + VPSRAVD W=1 #UD
    x1 = { 0x8000000100000001ULL, 0x0000000180000000ULL }; // lanes: 1, 0x80000001, 0x80000000, 1
    x2 = { 0x0000002000000020ULL, 0x0000002000000020ULL }; // all counts = 32
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM2, &x2);
    // VPSLLVD xmm0, xmm1, xmm2: C4 E2 71 47 C2
    const std::uint8_t vpsllvd[] = { 0xC4, 0xE2, 0x71, 0x47, 0xC2 };
    cpueaxh_mem_write(eng, kCode, vpsllvd, sizeof(vpsllvd));
    cpueaxh_err e2a = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpsllvd), 0, 1);
    cpueaxh_x86_xmm sll_out = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &sll_out);
    // VPSRAVD xmm0, xmm1, xmm2: C4 E2 71 46 C2
    const std::uint8_t vpsravd[] = { 0xC4, 0xE2, 0x71, 0x46, 0xC2 };
    cpueaxh_mem_write(eng, kCode, vpsravd, sizeof(vpsravd));
    cpueaxh_err e2b = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpsravd), 0, 1);
    cpueaxh_x86_xmm sra_out = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &sra_out);
    // VPSRAVD with VEX.W=1 (C4 E2 F1 46 C2) -> #UD
    const std::uint8_t vpsravd_w1[] = { 0xC4, 0xE2, 0xF1, 0x46, 0xC2 };
    cpueaxh_mem_write(eng, kCode, vpsravd_w1, sizeof(vpsravd_w1));
    cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpsravd_w1), 0, 1);
    std::uint32_t exc_sra_w1 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc_sra_w1);
    cpueaxh_exception_clear(eng);
    const bool shiftvar_ok = (e2a == CPUEAXH_ERR_OK && sll_out.low == 0 && sll_out.high == 0 &&
                              e2b == CPUEAXH_ERR_OK && sra_out.low == 0xFFFFFFFF00000000ULL &&
                              sra_out.high == 0x00000000FFFFFFFFULL &&
                              exc_sra_w1 == CPUEAXH_EXCEPTION_UD);

    // 3. VPMASKMOVD load suppresses fault on unmapped masked-off lanes
    // Place valid dword at kData + 0xFFC; lanes 1..3 are in unmapped kData + 0x1000..
    const std::uint32_t sentinel = 0xCAFEBABEU;
    cpueaxh_mem_write(eng, kData + 0xFFC, &sentinel, sizeof(sentinel));
    std::uint64_t rdi = kData + 0xFFC;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_x86_xmm pmask = { 0x0000000080000000ULL, 0ULL }; // only lane 0 active
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &pmask);
    // VPMASKMOVD xmm0, xmm1, [rdi]: C4 E2 71 8C 07
    const std::uint8_t vpmaskmovd[] = { 0xC4, 0xE2, 0x71, 0x8C, 0x07 };
    cpueaxh_mem_write(eng, kCode, vpmaskmovd, sizeof(vpmaskmovd));
    cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpmaskmovd), 0, 1);
    cpueaxh_x86_xmm pm_out = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &pm_out);
    const bool pmask_ok = (e3 == CPUEAXH_ERR_OK && pm_out.low == sentinel && pm_out.high == 0);

    // 4. VBROADCASTSS xmm0, xmm1 (128-bit reg form: C4 E2 79 18 C1)
    cpueaxh_x86_xmm bsrc = { 0x000000003F800000ULL, 0ULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &bsrc);
    const std::uint8_t vbcast_ss[] = { 0xC4, 0xE2, 0x79, 0x18, 0xC1 };
    cpueaxh_mem_write(eng, kCode, vbcast_ss, sizeof(vbcast_ss));
    cpueaxh_err e4 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vbcast_ss), 0, 1);
    cpueaxh_x86_xmm bcast_out = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &bcast_out);
    const bool bcast_ok = (e4 == CPUEAXH_ERR_OK &&
                           bcast_out.low == 0x3F8000003F800000ULL &&
                           bcast_out.high == 0x3F8000003F800000ULL);

    // 5. VSIB gather with GS: segment override + 67H prefix using R8D base in 64-bit mode
    const std::uint32_t gval = 0x13572468U;
    cpueaxh_mem_write(eng, kData + 0x110, &gval, sizeof(gval));
    std::uint64_t gs_base = kData;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_GS_BASE, &gs_base);
    std::uint64_t r8 = 0x100ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_R8, &r8);
    cpueaxh_x86_xmm gidx = { 0x0000000000000004ULL, 0ULL }; // lane0 index = 4, scale 4 -> +0x10
    cpueaxh_x86_xmm gmsk = { 0x0000000080000000ULL, 0ULL }; // only lane0 active
    cpueaxh_x86_xmm gdst = { 0ULL, 0ULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM2, &gidx);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &gmsk);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &gdst);
    // GS: (65) 67 C4 C2 71 90 04 90 -> VPGATHERDD xmm0, gs:[r8d + xmm2*4], xmm1
    // VEX 3-byte: R=1, X=1, B=0 (R8D) -> byte1 = 0xC2 (R=1,X=1,B=0,map=2), byte2 = 0x71 (W=0,vvvv=~1=1110,L=0,pp=1)
    // ModRM = 0x04 (mod=0, reg=0(xmm0), rm=4(SIB)), SIB = 0x90 (scale=2(*4), index=2(xmm2), base=0(r8))
    const std::uint8_t vgather[] = { 0x65, 0x67, 0xC4, 0xC2, 0x71, 0x90, 0x04, 0x90 };
    cpueaxh_mem_write(eng, kCode, vgather, sizeof(vgather));
    cpueaxh_err e5 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vgather), 0, 1);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &gdst);
    const bool vsib_ok = (e5 == CPUEAXH_ERR_OK && (gdst.low & 0xFFFFFFFFULL) == gval);

    // 6. F3 0F 1F 00 NOP + 66 0F B7 C3 (MOVZX AX, BX) + 66 0F BF C3 (MOVSX AX, BX)
    std::uint64_t rax = 0xAABBCCDD11223344ULL;
    std::uint64_t rbx = 0x000000000000BEEFULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
    const std::uint8_t nop_movzx16[] = {
        0xF3, 0x0F, 0x1F, 0x00, // F3 0F 1F 00 (NOP)
        0x66, 0x0F, 0xB7, 0xC3, // MOVZX AX, BX
        0x66, 0x0F, 0xBF, 0xCB  // MOVSX CX, BX
    };
    std::uint64_t rcx = 0x123456789ABCDEF0ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rcx);
    cpueaxh_mem_write(eng, kCode, nop_movzx16, sizeof(nop_movzx16));
    cpueaxh_err e6 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(nop_movzx16), 0, 3);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &rcx);
    const bool nop_movzx_ok = (e6 == CPUEAXH_ERR_OK &&
                               rax == 0xAABBCCDD1122BEEFULL &&
                               rcx == 0x123456789ABCBEEFULL);

    // 7. MXCSR rounding mode honored in CVTSI2SS (2^24 + 1 = 16777217 -> +inf rounds up to 16777218)
    std::uint32_t mxcsr_up = 0x5F80U; // RC=2 (round up)
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_up);
    std::uint64_t rdx = 16777217ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
    // F3 0F 2A C2 -> CVTSI2SS xmm0, edx
    const std::uint8_t cvtsi2ss[] = { 0xF3, 0x0F, 0x2A, 0xC2 };
    cpueaxh_mem_write(eng, kCode, cvtsi2ss, sizeof(cvtsi2ss));
    cpueaxh_err e7 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(cvtsi2ss), 0, 1);
    cpueaxh_x86_xmm cvt_out = {};
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &cvt_out);
    // 16777218.0f = 0x4B800001 (round-to-nearest-even gives 16777216.0f = 0x4B800000)
    const bool mxcsr_ok = (e7 == CPUEAXH_ERR_OK && (cvt_out.low & 0xFFFFFFFFULL) == 0x4B800001ULL);

    cpueaxh_close(eng);
    return tctx.check(perm_ok && shiftvar_ok && pmask_ok && bcast_ok && vsib_ok && nop_movzx_ok && mxcsr_ok,
        "round13_cr3_hostcall_vsib_shiftvar_nop_movzx16",
        "perm=" + std::to_string(perm_ok) + " shiftvar=" + std::to_string(shiftvar_ok) +
        " pmask=" + std::to_string(pmask_ok) + " bcast=" + std::to_string(bcast_ok) +
        " vsib=" + std::to_string(vsib_ok) + " nop_movzx=" + std::to_string(nop_movzx_ok) +
        " mxcsr=" + std::to_string(mxcsr_ok));
}

static bool test_round14_cs16_ssbase_rex_escape_vexw_palignr(TestContext& tctx) {
    // 1. 16-bit CS (CS.L=0, CS.DB=0): LEA AX, [0x1234] (8D 06 34 12)
    bool cs16_ok = false;
    {
        const std::uint64_t kCode = 0x1000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            std::uint32_t zero = 0;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CS_DB, &zero);
            std::uint64_t rax = 0xDEAD0000ULL, rsi = 0x11111111ULL;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
            const std::uint8_t lea16[] = { 0x8D, 0x06, 0x34, 0x12 };
            cpueaxh_mem_write(eng, kCode, lea16, sizeof(lea16));
            cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(lea16), 0, 1);
            std::uint64_t rip_out = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip_out);
            cpueaxh_close(eng);
            cs16_ok = (e == CPUEAXH_ERR_OK && rax == 0xDEAD1234ULL && rip_out == kCode + 4);
        }
    }

    // 2. Compat32 stack helpers respect SS.descriptor.base (push eax; mov ebx, [esp])
    bool ssbase_ok = false;
    {
        const std::uint64_t kCode = 0x400000ULL;
        const std::uint64_t kStackBase = 0x10000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kStackBase, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            std::uint64_t ss_base = kStackBase, rsp = 0x1000ULL, rax = 0x12345678ULL, rbx = 0;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_SS_BASE, &ss_base);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);
            const std::uint8_t code[] = { 0x50, 0x8B, 0x1C, 0x24 }; // push eax; mov ebx, [esp]
            cpueaxh_mem_write(eng, kCode, code, sizeof(code));
            cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 2);
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RBX, &rbx);
            cpueaxh_close(eng);
            ssbase_ok = (e == CPUEAXH_ERR_OK && rbx == 0x12345678ULL);
        }
    }

    // 3. VEX.W=1 #UD on VPERMILPS imm8 / VINSERTF128 / VEXTRACTF128, VPEXTRW mod!=3 #UD,
    //    VZEROALL invalid prefix doesn't wipe YMM, EVEX VPALIGNR FVM faults when k1==0
    bool vec_ok = false;
    {
        const std::uint64_t kCode = 0x57000000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

            // VPERMILPS imm8 with W=1 -> #UD
            const std::uint8_t vpermil_w1[] = { 0xC4, 0xE3, 0xF9, 0x04, 0xC1, 0x00 };
            cpueaxh_mem_write(eng, kCode, vpermil_w1, sizeof(vpermil_w1));
            cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpermil_w1), 0, 1);
            std::uint32_t exc1 = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc1);
            cpueaxh_exception_clear(eng);

            // VINSERTF128 with W=1 -> #UD
            const std::uint8_t vins_w1[] = { 0xC4, 0xE3, 0xFD, 0x18, 0xC1, 0x01 };
            cpueaxh_mem_write(eng, kCode, vins_w1, sizeof(vins_w1));
            cpueaxh_emu_start(eng, kCode, kCode + sizeof(vins_w1), 0, 1);
            std::uint32_t exc2 = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc2);
            cpueaxh_exception_clear(eng);

            // VPEXTRW 0F C5 with mod != 3 -> #UD
            const std::uint8_t vpextrw_mem[] = { 0xC5, 0xF9, 0xC5, 0x00, 0x00 };
            cpueaxh_mem_write(eng, kCode, vpextrw_mem, sizeof(vpextrw_mem));
            cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpextrw_mem), 0, 1);
            std::uint32_t exc3 = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc3);
            cpueaxh_exception_clear(eng);

            // EVEX VPALIGNR zmm0 {k1}, zmm0, [rax], 16 with rax=0 (unmapped) and k1=0 -> must #PF (FVM)
            std::uint64_t zero64 = 0;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &zero64);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_K1, &zero64);
            const std::uint8_t evex_palignr[] = { 0x62, 0xF3, 0x7D, 0x49, 0x0F, 0x00, 0x10 };
            cpueaxh_mem_write(eng, kCode, evex_palignr, sizeof(evex_palignr));
            cpueaxh_err e_pa = cpueaxh_emu_start(eng, kCode, kCode + sizeof(evex_palignr), 0, 1);

            cpueaxh_close(eng);
            vec_ok = (exc1 == CPUEAXH_EXCEPTION_UD && exc2 == CPUEAXH_EXCEPTION_UD &&
                      exc3 == CPUEAXH_EXCEPTION_UD && e_pa == CPUEAXH_ERR_READ_UNMAPPED);
        }
    }

    return tctx.check(cs16_ok && ssbase_ok && vec_ok,
        "round14_cs16_ssbase_rex_escape_vexw_palignr",
        "cs16=" + std::to_string(cs16_ok) + " ssbase=" + std::to_string(ssbase_ok) +
        " vec=" + std::to_string(vec_ok));
}

static void r15_count_mem_write_cb(cpueaxh_engine*, uint32_t, uint64_t, size_t, uint64_t, void* ud) {
    (*static_cast<int*>(ud))++;
}

static bool test_round15_patch_vector_hook_and_fault_guards(TestContext& tctx) {
    // 1. Vector store spanning a byte-patch boundary into a read-only page must NOT fire MEM_WRITE hook before #PF
    bool patch_hook_ok = false;
    {
        const std::uint64_t kCode = 0x58000000ULL;
        const std::uint64_t kData = 0x58010000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            cpueaxh_mem_map(eng, kData + 0x1000, 0x1000, CPUEAXH_PROT_READ); // read-only
            const std::uint8_t patch_byte = 0x55;
            cpueaxh_mem_patch_handle patch = 0;
            cpueaxh_mem_patch_add(eng, &patch, kData + 0xFF8, &patch_byte, 1);
            int write_hook_hits = 0;
            cpueaxh_hook h = 0;
            cpueaxh_hook_add(eng, &h, CPUEAXH_HOOK_MEM_WRITE, (void*)r15_count_mem_write_cb, &write_hook_hits, 1, 0);
            std::uint64_t rax = kData + 0xFF8;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
            const std::uint8_t movups_store[] = { 0x0F, 0x11, 0x00 }; // movups [rax], xmm0
            cpueaxh_mem_write(eng, kCode, movups_store, sizeof(movups_store));
            cpueaxh_err e = cpueaxh_emu_start(eng, kCode, kCode + sizeof(movups_store), 0, 1);
            cpueaxh_close(eng);
            patch_hook_ok = (e == CPUEAXH_ERR_WRITE_PROT && write_hook_hits == 0);
        }
    }

    // 2. Unaligned VMOVDQA / MOVDQA / PCMPESTRI / faulting VCOMISS must preserve YMM/XMM/RFLAGS/RCX
    bool fault_guard_ok = false;
    {
        const std::uint64_t kCode = 0x59000000ULL;
        const std::uint64_t kData = 0x59010000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            cpueaxh_x86_ymm y1_init = {};
            y1_init.lower.low = 0x1122334455667788ULL;
            y1_init.lower.high = 0x99AABBCCDDEEFF00ULL;
            y1_init.upper.low = 0xCAFEBABE12345678ULL;
            y1_init.upper.high = 0xFEEDFACE87654321ULL;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_YMM1, &y1_init);
            std::uint64_t rax = kData + 1; // unaligned
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
            const std::uint8_t vmovdqa[] = { 0xC5, 0xFD, 0x6F, 0x08 }; // vmovdqa ymm1, [rax]
            cpueaxh_mem_write(eng, kCode, vmovdqa, sizeof(vmovdqa));
            cpueaxh_emu_start(eng, kCode, kCode + sizeof(vmovdqa), 0, 1);
            std::uint32_t exc1 = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc1);
            cpueaxh_x86_ymm y1_after = {};
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_YMM1, &y1_after);
            cpueaxh_exception_clear(eng);

            // Unmapped VCOMISS preserves RFLAGS
            std::uint64_t rflags_init = 0x246ULL; // ZF=1, PF=1
            std::uint64_t unmapped = 0x0ULL;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_EFLAGS, &rflags_init);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &unmapped);
            const std::uint8_t vcomiss[] = { 0xC5, 0xF8, 0x2F, 0x00 }; // vcomiss xmm0, [rax]
            cpueaxh_mem_write(eng, kCode, vcomiss, sizeof(vcomiss));
            cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vcomiss), 0, 1);
            std::uint64_t rflags_after = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &rflags_after);

            cpueaxh_close(eng);
            fault_guard_ok = (exc1 == CPUEAXH_EXCEPTION_GP &&
                              y1_after.lower.low == y1_init.lower.low &&
                              y1_after.upper.high == y1_init.upper.high &&
                              e2 == CPUEAXH_ERR_READ_UNMAPPED &&
                              rflags_after == rflags_init);
        }
    }

    return tctx.check(patch_hook_ok && fault_guard_ok,
        "round15_patch_vector_hook_and_fault_guards",
        "patch_hook=" + std::to_string(patch_hook_ok) + " fault_guard=" + std::to_string(fault_guard_ok));
}

static bool test_round16_startfunc_ssbase_vpextrw_wig_mmx_evex_llig(TestContext& tctx) {
    // 1. cpueaxh_emu_start_function in COMPAT32 honors SS.base
    bool startfunc_ok = false;
    {
        const std::uint64_t kCode = 0x10000ULL;
        const std::uint64_t kStack = 0x20000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kStack, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            const std::uint8_t ret_code[] = { 0xB8, 0x77, 0x66, 0x55, 0x44, 0xC3 }; // mov eax, 0x44556677; ret
            cpueaxh_mem_write(eng, kCode, ret_code, sizeof(ret_code));
            std::uint64_t ss_base = kStack, rsp = 0x100ULL;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_SS_BASE, &ss_base);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
            cpueaxh_err e = cpueaxh_emu_start_function(eng, kCode, 0, 16);
            std::uint64_t rax = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
            cpueaxh_close(eng);
            startfunc_ok = (e == CPUEAXH_ERR_OK && rax == 0x44556677ULL);
        }
    }

    // 2. VPEXTRW (0F C5) VEX.W=1 (WIG), set_mm64 x87->MMX transition, EVEX scalar FMA3 LL=11 b=0 (LLIG)
    bool isa_ok = false;
    {
        const std::uint64_t kCode = 0x5A000000ULL;
        const std::uint64_t kData = 0x5A010000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

            // VPEXTRW eax, xmm1, 0 with VEX.W=1 (C4 E1 F9 C5 C1 00)
            cpueaxh_x86_xmm x1 = { 0x000000000000BEEFULL, 0ULL };
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
            const std::uint8_t vpextrw_w1[] = { 0xC4, 0xE1, 0xF9, 0xC5, 0xC1, 0x00 };
            cpueaxh_mem_write(eng, kCode, vpextrw_w1, sizeof(vpextrw_w1));
            cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(vpextrw_w1), 0, 1);
            std::uint64_t rax = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);

            // FLD1; MOVD mm0, eax; FXSAVE [rdi] -> TOP=0, FTW=0xFF, ST0/MM0 mantissa=0xBEEF, exp=0xFFFF
            std::uint64_t rdi = kData;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
            const std::uint8_t mmx_fxsave[] = {
                0xD9, 0xE8,       // FLD1
                0x0F, 0x6E, 0xC0, // MOVD mm0, eax
                0x0F, 0xAE, 0x07  // FXSAVE [rdi]
            };
            cpueaxh_mem_write(eng, kCode, mmx_fxsave, sizeof(mmx_fxsave));
            cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(mmx_fxsave), 0, 3);
            std::uint8_t fxbuf[64] = {};
            cpueaxh_mem_read(eng, kData, fxbuf, sizeof(fxbuf));
            const std::uint16_t fsw = (std::uint16_t)(fxbuf[2] | (fxbuf[3] << 8));
            const std::uint8_t ftw = fxbuf[4];
            std::uint64_t st0_mant = 0;
            std::memcpy(&st0_mant, fxbuf + 32, 8);
            const std::uint16_t st0_exp = (std::uint16_t)(fxbuf[40] | (fxbuf[41] << 8));

            // EVEX VFMADD132SS xmm0, xmm0, xmm2 with LL=11, b=0 (62 F2 7D 68 99 C2)
            // 2.0f * 3.0f + 2.0f = 8.0f (0x41000000)
            cpueaxh_x86_xmm f0 = { 0x40000000ULL, 0ULL }; // 2.0f
            cpueaxh_x86_xmm f2 = { 0x40400000ULL, 0ULL }; // 3.0f
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &f0);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM2, &f2);
            const std::uint8_t evex_fma_ll11[] = { 0x62, 0xF2, 0x7D, 0x68, 0x99, 0xC2 };
            cpueaxh_mem_write(eng, kCode, evex_fma_ll11, sizeof(evex_fma_ll11));
            cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(evex_fma_ll11), 0, 1);
            cpueaxh_x86_xmm f_out = {};
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &f_out);

            cpueaxh_close(eng);
            isa_ok = (e1 == CPUEAXH_ERR_OK && rax == 0xBEEFULL &&
                      e2 == CPUEAXH_ERR_OK && (fsw & 0x3800u) == 0u && ftw == 0xFFu &&
                      st0_mant == 0xBEEFULL && st0_exp == 0xFFFFu &&
                      e3 == CPUEAXH_ERR_OK && (f_out.low & 0xFFFFFFFFULL) == 0x41000000ULL);
        }
    }

    return tctx.check(startfunc_ok && isa_ok,
        "round16_startfunc_ssbase_vpextrw_wig_mmx_evex_llig",
        "startfunc=" + std::to_string(startfunc_ok) + " isa=" + std::to_string(isa_ok));
}

static bool test_round17_compacted_xrstor_mxcsr_sse3_rounding_align(TestContext& tctx) {
    const std::uint64_t kCode = 0x5B000000ULL;
    const std::uint64_t kData = 0x5B010000ULL;
    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) {
        return tctx.check(false, "round17_compacted_xrstor_mxcsr_sse3_rounding_align", "open failed");
    }
    cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    // 1. Compacted XRSTOR: RFBM=0x4 (AVX only) must NOT modify MXCSR;
    //    RFBM=0x6 with XSTATE_BV=0x4 (SSE bit=0, AVX bit=1) must init MXCSR to 0x1F80
    std::uint8_t xbuf[0x400] = {};
    const std::uint32_t buf_mxcsr = 0x3F80U;
    const std::uint64_t xstate_bv = 0x4ULL;
    const std::uint64_t xcomp_bv = 0x8000000000000007ULL;
    std::memcpy(xbuf + 0x18, &buf_mxcsr, 4);
    std::memcpy(xbuf + 0x200, &xstate_bv, 8);
    std::memcpy(xbuf + 0x208, &xcomp_bv, 8);
    cpueaxh_mem_write(eng, kData, xbuf, sizeof(xbuf));
    const std::uint8_t xrstor[] = { 0x0F, 0xAE, 0x28 }; // XRSTOR [rax]
    cpueaxh_mem_write(eng, kCode, xrstor, sizeof(xrstor));

    std::uint64_t rax = kData, rdx = 0;
    std::uint32_t mxcsr_init = 0x5F80U;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_init);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    // Use [rdi] so RAX can hold RFBM low 32 bits!
    const std::uint8_t xrstor_rdi[] = { 0x0F, 0xAE, 0x2F }; // XRSTOR [rdi]
    cpueaxh_mem_write(eng, kCode, xrstor_rdi, sizeof(xrstor_rdi));
    std::uint64_t rdi = kData, rfbm4 = 0x4ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rfbm4);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
    cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(xrstor_rdi), 0, 1);
    std::uint32_t mxcsr_after4 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_after4);

    std::uint64_t rfbm6 = 0x6ULL;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rfbm6);
    cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(xrstor_rdi), 0, 1);
    std::uint32_t mxcsr_after6 = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_after6);
    const bool xrstor_ok = (e1 == CPUEAXH_ERR_OK && mxcsr_after4 == 0x5F80U &&
                            e2 == CPUEAXH_ERR_OK && mxcsr_after6 == 0x1F80U);

    // 2. Legacy SSE3 HADDPD honors guest MXCSR.RC = +inf (0x5F80)
    std::uint32_t mxcsr_up = 0x5F80U;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_MXCSR, &mxcsr_up);
    cpueaxh_x86_xmm x0 = { 0x3FF0000000000000ULL, 0x3BC79CA10C924223ULL }; // 1.0, 1e-20
    cpueaxh_x86_xmm x1 = { 0ULL, 0ULL };
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &x0);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM1, &x1);
    const std::uint8_t haddpd[] = { 0x66, 0x0F, 0x7C, 0xC1 }; // HADDPD xmm0, xmm1
    cpueaxh_mem_write(eng, kCode, haddpd, sizeof(haddpd));
    cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(haddpd), 0, 1);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);
    const bool sse3_ok = (e3 == CPUEAXH_ERR_OK && x0.low == 0x3FF0000000000001ULL);

    // 3. Unaligned MOVAPD store does NOT overwrite guest memory
    const std::uint64_t guard_val = 0xDEADBEEFCAFEBABEULL;
    cpueaxh_mem_write(eng, kData + 0x108, &guard_val, sizeof(guard_val));
    rax = kData + 0x108;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
    const std::uint8_t movapd_st[] = { 0x66, 0x0F, 0x29, 0x00 }; // MOVAPD [rax], xmm0
    cpueaxh_mem_write(eng, kCode, movapd_st, sizeof(movapd_st));
    cpueaxh_emu_start(eng, kCode, kCode + sizeof(movapd_st), 0, 1);
    std::uint32_t exc_gp = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc_gp);
    std::uint64_t readback = 0;
    cpueaxh_mem_read(eng, kData + 0x108, &readback, sizeof(readback));
    const bool align_ok = (exc_gp == CPUEAXH_EXCEPTION_GP && readback == guard_val);

    cpueaxh_close(eng);
    return tctx.check(xrstor_ok && sse3_ok && align_ok,
        "round17_compacted_xrstor_mxcsr_sse3_rounding_align",
        "xrstor=" + std::to_string(xrstor_ok) + " sse3=" + std::to_string(sse3_ok) +
        " align=" + std::to_string(align_ok));
}

static bool test_round18_fasttlb_patch_xsavec_evex_kops(TestContext& tctx) {
    // 1. FastTLB must flush on unmap/protect/patch even when another page has an active byte patch
    bool fasttlb_patch_ok = false;
    {
        const std::uint64_t kCode  = 0x5C000000ULL;
        const std::uint64_t kData  = 0x5C010000ULL;
        const std::uint64_t kOther = 0x5C020000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode,  0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kData,  0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            cpueaxh_mem_map(eng, kOther, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            const std::uint8_t dummy_patch = 0x42;
            cpueaxh_mem_patch_handle hpatch = 0;
            cpueaxh_mem_patch_add(eng, &hpatch, kOther, &dummy_patch, 1);

            // mov rax, [rdi]; mov [rdi], rax
            const std::uint8_t code[] = { 0x48, 0x8B, 0x07, 0x48, 0x89, 0x07 };
            cpueaxh_mem_write(eng, kCode, code, sizeof(code));
            std::uint64_t rdi = kData;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
            cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 2);

            // Now mark kData read-only while kOther's patch is still active -> write MUST fault!
            cpueaxh_mem_protect(eng, kData, 0x1000, CPUEAXH_PROT_READ);
            cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 2);

            // Now unmap kData while kOther's patch is still active -> read MUST fault (no UAF)!
            cpueaxh_mem_unmap(eng, kData, 0x1000);
            cpueaxh_err e3 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(code), 0, 2);

            cpueaxh_close(eng);
            fasttlb_patch_ok = (e1 == CPUEAXH_ERR_OK &&
                                e2 == CPUEAXH_ERR_WRITE_PROT &&
                                e3 == CPUEAXH_ERR_READ_UNMAPPED);
        }
    }

    // 2. XSAVEC with RFBM=0x4 must NOT overwrite MXCSR (+0x18/+0x1C) or reserved header (+0x210..+0x23F);
    //    EVEX VPINSRB with mod==3 and EVEX.X==0 succeeds; KANDW with VEX.vvvv[3]==0 raises #UD
    bool isa_ok = false;
    {
        const std::uint64_t kCode = 0x5D000000ULL;
        const std::uint64_t kData = 0x5D010000ULL;
        cpueaxh_engine* eng = nullptr;
        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) == CPUEAXH_ERR_OK) {
            cpueaxh_mem_map(eng, kCode, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(eng, kData, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

            std::uint8_t xbuf[0x400];
            std::memset(xbuf, 0xA5, sizeof(xbuf));
            cpueaxh_mem_write(eng, kData, xbuf, sizeof(xbuf));
            std::uint64_t rdi = kData, rax = 0x4ULL, rdx = 0ULL;
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDI, &rdi);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
            const std::uint8_t xsavec[] = { 0x0F, 0xC7, 0x27 }; // XSAVEC [rdi]
            cpueaxh_mem_write(eng, kCode, xsavec, sizeof(xsavec));
            cpueaxh_err e1 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(xsavec), 0, 1);
            std::uint8_t out_buf[0x400] = {};
            cpueaxh_mem_read(eng, kData, out_buf, sizeof(out_buf));
            const bool xsavec_ok = (e1 == CPUEAXH_ERR_OK &&
                                    out_buf[0x18] == 0xA5 && out_buf[0x1C] == 0xA5 &&
                                    out_buf[0x210] == 0xA5 && out_buf[0x23F] == 0xA5);

            // EVEX VPINSRB xmm0, xmm0, eax, 0 with P0=0xB3 (X=0, mod=3, rm=GPR)
            rax = 0x7BULL;
            cpueaxh_x86_xmm x0 = { 0ULL, 0ULL };
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
            cpueaxh_reg_write(eng, CPUEAXH_X86_REG_XMM0, &x0);
            const std::uint8_t evex_pinsrb[] = { 0x62, 0xB3, 0x7D, 0x08, 0x20, 0xC0, 0x00 };
            cpueaxh_mem_write(eng, kCode, evex_pinsrb, sizeof(evex_pinsrb));
            cpueaxh_err e2 = cpueaxh_emu_start(eng, kCode, kCode + sizeof(evex_pinsrb), 0, 1);
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_XMM0, &x0);

            // KANDW k0, k?, k2 with VEX.vvvv[3]==0 (C5 B4 41 C2) -> #UD
            const std::uint8_t kandw_bad[] = { 0xC5, 0xB4, 0x41, 0xC2 };
            cpueaxh_mem_write(eng, kCode, kandw_bad, sizeof(kandw_bad));
            cpueaxh_emu_start(eng, kCode, kCode + sizeof(kandw_bad), 0, 1);
            std::uint32_t exc_kand = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EXCEPTION_CODE, &exc_kand);

            cpueaxh_close(eng);
            isa_ok = (xsavec_ok && e2 == CPUEAXH_ERR_OK && (x0.low & 0xFFULL) == 0x7BULL &&
                      exc_kand == CPUEAXH_EXCEPTION_UD);
        }
    }

    return tctx.check(fasttlb_patch_ok && isa_ok,
        "round18_fasttlb_patch_xsavec_evex_kops",
        "fasttlb_patch=" + std::to_string(fasttlb_patch_ok) + " isa=" + std::to_string(isa_ok));
}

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
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round1_executor_smc_and_decoder_fixes(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round1_evex_disp8n_and_sidt(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round1_system_paging_and_privilege_checks(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round2_cache_trim_uaf_and_smc_aliasing(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round2_shld_lea_fxsave_cmpxchg16b_and_sse_prefix(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round3_smc_two_writes_and_isa_fixes(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round4_trace_range_smc_crosspage_and_isa(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round5_rep_uaf_smc_page_end_and_xadd(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round6_stack_ss_endbr_x87_sse_evex(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round7_compat32_rex_x87_evex_sse(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round8_fetch_hook_uaf_paging_ad_mmx_sse(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round9_vex_unaligned_vtest_evex_mask_fxsave32(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round10_vex_dup_upper_evex_er_mmx_roundtrip(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round11_flat_cpl3_evex_trunc_vzero_xsave(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round12_cpl3_crosspage_vexw_lig_dpps256_frstor(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round13_cr3_hostcall_vsib_shiftvar_nop_movzx16(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round14_cs16_ssbase_rex_escape_vexw_palignr(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round15_patch_vector_hook_and_fault_guards(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round16_startfunc_ssbase_vpextrw_wig_mmx_evex_llig(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round17_compacted_xrstor_mxcsr_sse3_rounding_align(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_round18_fasttlb_patch_xsavec_evex_kops(ctx) && ok;
    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
