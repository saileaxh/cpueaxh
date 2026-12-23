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
    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
