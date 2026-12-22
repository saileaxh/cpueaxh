#include "../core/oracle.hpp"

namespace cpueaxh_test_v2 {

namespace {

// 1) 15-byte max instruction length vs 16-byte #GP(0) redline.
bool test_instruction_length_15_vs_16(TestContext& tctx, DifferentialOracle& oracle) {
    if (tctx.should_run_case("inst_len_15_valid")) {
        // Base instruction: add rax, 0x11223344 -> 48 05 44 33 22 11 (6 bytes).
        // Prepend 9 valid segment/REX prefixes (total = 15 bytes) + RET (0xC3).
        std::vector<std::uint8_t> code15 = {
            0x2E, 0x3E, 0x26, 0x36, 0x2E, 0x3E, 0x26, 0x36, 0x40, // 9 prefixes
            0x48, 0x05, 0x44, 0x33, 0x22, 0x11,                   // 6-byte add rax, imm32 -> 15 bytes!
            0xC3
        };
        cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
        c.regs[0] = 0x1000ULL;
        std::string err;
        if (!oracle.verify_snippet(code15, c, kArithFlagsMask, 0, nullptr, 0, true, err)) {
            if (!tctx.record_fail("inst_len_15_valid", err)) return false;
        }
        else {
            tctx.record_pass();
        }
    }

    if (tctx.should_run_case("inst_len_16_raises_gp0")) {
        // 10 prefixes + 6-byte instruction = 16 bytes -> architecturally #GP(0)!
        const std::uint8_t code16[] = {
            0x2E, 0x3E, 0x26, 0x36, 0x2E, 0x3E, 0x26, 0x36, 0x2E, 0x40,
            0x48, 0x05, 0x44, 0x33, 0x22, 0x11
        };
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_write(eng, 0x100000, code16, sizeof(code16));
        std::uint64_t rax = 0x7777ULL;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100000 + sizeof(code16), 0, 1);
        std::uint32_t exc = cpueaxh_code_exception(eng);
        std::uint32_t ec  = cpueaxh_error_code_exception(eng);
        std::uint64_t out_rax = 0, out_rip = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &out_rax);
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &out_rip);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_EXCEPTION &&
                   exc == CPUEAXH_EXCEPTION_GP &&
                   ec == 0 &&
                   out_rax == 0x7777ULL &&
                   out_rip == 0x100000ULL);
        std::ostringstream d;
        d << "err=" << err << " exc=" << to_hex32(exc) << " ec=" << ec
          << " rax=" << to_hex64(out_rax) << " rip=" << to_hex64(out_rip);
        if (!tctx.check(ok, "inst_len_16_raises_gp0", d.str())) return false;
    }

    return true;
}

// 2) Cross-4KB-page instruction fetch matrix: [RX][RX], [RX][RW-no-exec], [RX][Unmapped].
bool test_cross_page_fetch_matrix(TestContext& tctx) {
    // 7-byte instruction: mov qword ptr [rdx], 0x11223344 -> 48 C7 02 44 33 22 11
    // followed by 1-byte RET (0xC3) on page 2.
    const std::uint8_t inst7[] = { 0x48, 0xC7, 0x02, 0x44, 0x33, 0x22, 0x11, 0xC3 };
    constexpr std::uint64_t kPage1 = 0x400000ULL;
    constexpr std::uint64_t kPage2 = 0x401000ULL;
    constexpr std::uint64_t kData  = 0x500000ULL;
    constexpr std::uint64_t kStack = 0x600000ULL;

    for (std::size_t split = 1; split <= 6; ++split) {
        const std::uint64_t start_rip = kPage2 - split;

        // (a) [RX][RX] -> must execute cleanly across page boundary!
        {
            std::string cname = "cross_page_rx_rx_split" + std::to_string(split);
            if (tctx.should_run_case(cname)) {
                cpueaxh_engine* eng = nullptr;
                cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
                cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
                cpueaxh_mem_map(eng, kPage1, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
                cpueaxh_mem_map(eng, kPage2, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
                cpueaxh_mem_map(eng, kData,  0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
                cpueaxh_mem_map(eng, kStack, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
                cpueaxh_mem_write(eng, start_rip, inst7, sizeof(inst7));

                std::uint64_t rdx = kData, rsp = kStack + 0x1000;
                cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
                cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);

                cpueaxh_err err = cpueaxh_emu_start_function(eng, start_rip, 0, 10);
                std::uint64_t written = 0;
                cpueaxh_mem_read(eng, kData, &written, 8);
                cpueaxh_close(eng);

                bool ok = (err == CPUEAXH_ERR_OK && written == 0x11223344ULL);
                if (!tctx.check(ok, cname, "err=" + std::to_string(err) + " mem=" + to_hex64(written))) return false;
            }
        }

        // (b) [RX][RW (NX)] -> must raise #PF at kPage2 with I/D bit (0x10) | P bit (0x01) = 0x11!
        {
            std::string cname = "cross_page_rx_nx_split" + std::to_string(split);
            if (tctx.should_run_case(cname)) {
                cpueaxh_engine* eng = nullptr;
                cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
                cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
                cpueaxh_mem_map(eng, kPage1, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
                cpueaxh_mem_map(eng, kPage2, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
                cpueaxh_mem_map(eng, kData,  0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
                cpueaxh_mem_write(eng, start_rip, inst7, sizeof(inst7));
                // Remove EXEC on page 2 (already RW only)
                std::uint64_t rdx = kData;
                cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);

                cpueaxh_err err = cpueaxh_emu_start(eng, start_rip, start_rip + 7, 0, 1);
                std::uint32_t exc = cpueaxh_code_exception(eng);
                std::uint32_t ec  = cpueaxh_error_code_exception(eng);
                std::uint64_t cr2 = 0, rip = 0, mem = 0;
                cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR2, &cr2);
                cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip);
                cpueaxh_mem_read(eng, kData, &mem, 8);
                cpueaxh_close(eng);

                bool ok = (err == CPUEAXH_ERR_FETCH_PROT &&
                           exc == CPUEAXH_EXCEPTION_PF &&
                           cr2 == kPage2 &&
                           (ec & 0x11u) == 0x11u &&
                           rip == start_rip &&
                           mem == 0);
                std::ostringstream d;
                d << "err=" << err << " exc=" << to_hex32(exc) << " ec=0x" << std::hex << ec
                  << " cr2=" << to_hex64(cr2) << " rip=" << to_hex64(rip);
                if (!tctx.check(ok, cname, d.str())) return false;
            }
        }

        // (c) [RX][Unmapped] -> must raise #PF at kPage2 with I/D=1, P=0!
        {
            std::string cname = "cross_page_rx_unmapped_split" + std::to_string(split);
            if (tctx.should_run_case(cname)) {
                cpueaxh_engine* eng = nullptr;
                cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
                cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
                cpueaxh_mem_map(eng, kPage1, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
                cpueaxh_mem_map(eng, kData,  0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
                cpueaxh_mem_write(eng, start_rip, inst7, split);
                std::uint64_t rdx = kData;
                cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);

                cpueaxh_err err = cpueaxh_emu_start(eng, start_rip, start_rip + 7, 0, 1);
                std::uint32_t exc = cpueaxh_code_exception(eng);
                std::uint32_t ec  = cpueaxh_error_code_exception(eng);
                std::uint64_t cr2 = 0, rip = 0, mem = 0;
                cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR2, &cr2);
                cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &rip);
                cpueaxh_mem_read(eng, kData, &mem, 8);
                cpueaxh_close(eng);

                bool ok = (err == CPUEAXH_ERR_FETCH_UNMAPPED &&
                           exc == CPUEAXH_EXCEPTION_PF &&
                           cr2 == kPage2 &&
                           (ec & 0x11u) == 0x10u &&
                           rip == start_rip &&
                           mem == 0);
                std::ostringstream d;
                d << "err=" << err << " exc=" << to_hex32(exc) << " ec=0x" << std::hex << ec
                  << " cr2=" << to_hex64(cr2) << " rip=" << to_hex64(rip);
                if (!tctx.check(ok, cname, d.str())) return false;
            }
        }
    }
    return true;
}

// 3) SIB traps (REX.X turning index=4 into R12, mod=00 base=5 disp32, 0x67 32-bit wrap).
bool test_sib_and_addr32_traps(TestContext& tctx, DifferentialOracle& oracle) {
    // SIB trap 1: lea rax, [r12*4 + 0x1234] -> 4A 8D 04 A5 34 12 00 00
    // Without REX.X (48 8D 04 A5 34 12 00 00), index=100 means NO INDEX -> rax = 0x1234!
    // With REX.X    (4A 8D 04 A5 34 12 00 00), index=1100 means R12*4    -> rax = r12*4 + 0x1234!
    if (tctx.should_run_case("sib_no_base_index4_vs_r12")) {
        cpueaxh_x86_context c = oracle.make_clean_context(kFlagsAllClear);
        c.regs[12] = 0x10000ULL; // R12
        std::string err;
        std::vector<std::uint8_t> no_rex_x = { 0x48, 0x8D, 0x04, 0xA5, 0x34, 0x12, 0x00, 0x00, 0xC3 };
        std::vector<std::uint8_t> with_rex_x = { 0x4A, 0x8D, 0x04, 0xA5, 0x34, 0x12, 0x00, 0x00, 0xC3 };
        if (!oracle.verify_snippet(no_rex_x, c, 0, 0, nullptr, 0, true, err)) {
            if (!tctx.record_fail("sib_no_base_index4_no_rexx", err)) return false;
        }
        else {
            tctx.record_pass();
        }
        if (!oracle.verify_snippet(with_rex_x, c, 0, 0, nullptr, 0, true, err)) {
            if (!tctx.record_fail("sib_no_base_index4_with_rexx", err)) return false;
        }
        else {
            tctx.record_pass();
        }
    }

    // 0x67 32-bit address override wraparound:
    // mov rax, [edx + 0x200010] where RDX = 0x77777777FFFF0000ULL -> (uint32_t)(0xFFFF0000 + 0x210010) = 0x00200010!
    if (tctx.should_run_case("addr32_prefix67_wraparound")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        std::uint64_t expected = 0xCAFEBABE12345678ULL;
        cpueaxh_mem_write(eng, 0x200010, &expected, 8);

        // 67 48 8B 82 10 00 21 00 -> mov rax, qword ptr [edx + 0x00210010]
        const std::uint8_t code[] = { 0x67, 0x48, 0x8B, 0x82, 0x10, 0x00, 0x21, 0x00 };
        cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
        std::uint64_t rdx = 0x77777777FFFF0000ULL;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100000 + sizeof(code), 0, 1);
        std::uint64_t rax = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_close(eng);

        bool ok = (err == CPUEAXH_ERR_OK && rax == expected);
        if (!tctx.check(ok, "addr32_prefix67_wraparound", "err=" + std::to_string(err) + " rax=" + to_hex64(rax))) return false;
    }

    return true;
}

// 4) Illegal LOCK prefix matrix -> every single case MUST raise #UD!
bool test_illegal_lock_prefix_matrix(TestContext& tctx) {
    struct IllegalLock {
        const char*               name;
        std::vector<std::uint8_t> bytes;
    };
    const IllegalLock cases[] = {
        { "lock_add_reg_reg",   { 0xF0, 0x48, 0x01, 0xD8 } }, // LOCK ADD RAX, RBX (mod=11)
        { "lock_sub_reg_imm",   { 0xF0, 0x48, 0x83, 0xE8, 0x01 } }, // LOCK SUB RAX, 1 (mod=11)
        { "lock_xchg_reg_reg",  { 0xF0, 0x48, 0x87, 0xC3 } }, // LOCK XCHG RAX, RBX (mod=11)
        { "lock_cmpxchg_reg",   { 0xF0, 0x48, 0x0F, 0xB1, 0xD8 } }, // LOCK CMPXCHG RAX, RBX (mod=11)
        { "lock_mov_mem_reg",   { 0xF0, 0x48, 0x89, 0x02 } }, // LOCK MOV [RDX], RAX
        { "lock_cmp_mem_reg",   { 0xF0, 0x48, 0x39, 0x02 } }, // LOCK CMP [RDX], RAX
        { "lock_test_mem_reg",  { 0xF0, 0x48, 0x85, 0x02 } }, // LOCK TEST [RDX], RAX
        { "lock_lea_mem",       { 0xF0, 0x48, 0x8D, 0x02 } }, // LOCK LEA RAX, [RDX]
        { "lock_shl_mem",       { 0xF0, 0x48, 0xD1, 0x22 } }, // LOCK SHL QWORD PTR [RDX], 1
        { "lock_shld_mem",      { 0xF0, 0x48, 0x0F, 0xA4, 0x02, 0x01 } }, // LOCK SHLD [RDX], RAX, 1
    };

    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
    cpueaxh_mem_map(eng, 0x200000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);

    for (const auto& c : cases) {
        if (!tctx.should_run_case(c.name)) continue;
        cpueaxh_exception_clear(eng);
        cpueaxh_mem_write(eng, 0x100000, c.bytes.data(), c.bytes.size());
        std::uint64_t rdx = 0x200000, rax = 0x1234, rbx = 0x5678;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rdx);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rbx);

        cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100000 + c.bytes.size(), 0, 1);
        std::uint32_t exc = cpueaxh_code_exception(eng);
        bool ok = (err == CPUEAXH_ERR_EXCEPTION && exc == CPUEAXH_EXCEPTION_UD);
        if (!tctx.check(ok, c.name, "err=" + std::to_string(err) + " exc=" + to_hex32(exc))) {
            cpueaxh_close(eng);
            return false;
        }
    }

    cpueaxh_close(eng);
    return true;
}

// 5) Compat32 mode REX gating: 0x40..0x4F must execute as 1-byte INC/DEC!
bool test_compat32_rex_gating(TestContext& tctx) {
    if (!tctx.should_run_case("compat32_0x40_0x4F_are_inc_dec")) return true;

    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_COMPAT32, &eng);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
    cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // 40          -> inc eax  (10 -> 11)
    // 43          -> inc ebx  (20 -> 21)
    // 48          -> dec eax  (11 -> 10)
    // 0F AF C3    -> imul eax, ebx (10 * 21 = 210)
    // Note: if 0x48 were mistakenly swallowed as REX.W before 0F AF C3,
    // EAX would remain 11 (11 * 21 = 231) instead of decrementing to 10!
    const std::uint8_t code[] = { 0x40, 0x43, 0x48, 0x0F, 0xAF, 0xC3 };
    cpueaxh_mem_write(eng, 0x100000, code, sizeof(code));
    std::uint64_t eax = 10, ebx = 20;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &eax);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &ebx);

    cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100000 + sizeof(code), 0, 0);
    std::uint64_t out_eax = 0, out_ebx = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &out_eax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RBX, &out_ebx);
    cpueaxh_close(eng);

    bool ok = (err == CPUEAXH_ERR_OK && out_eax == 210 && out_ebx == 21);
    std::ostringstream d;
    d << "err=" << err << " eax=" << out_eax << " ebx=" << out_ebx << " (expected 210, 21)";
    return tctx.check(ok, "compat32_0x40_0x4F_are_inc_dec", d.str());
}

// 6) Page-end speculative prefetch boundary & LOCK on escape opcodes:
//    * 1-byte RET (0xC3) / HLT (0xF4) at 0x400FFF before unmapped 0x401000 MUST NOT raise false #PF!
//    * 2-byte INT 0x80 (CD 80) truncated at 0x400FFF before unmapped 0x401000 MUST raise #PF(CR2=0x401000), NOT #UD!
//    * LOCK + escape opcode (F0 CC, F0 F4, F0 0F A2, F0 0F 05) MUST raise #UD even with ANY escape registered!
bool test_page_end_prefetch_and_escape_lock(TestContext& tctx) {
    constexpr std::uint64_t kPage1 = 0x400000ULL;
    constexpr std::uint64_t kPage2 = 0x401000ULL;
    constexpr std::uint64_t kStack = 0x600000ULL;

    if (tctx.should_run_case("page_end_1byte_ret_and_hlt_no_false_pf")) {
        cpueaxh_engine* eng = nullptr;
        cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
        cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
        cpueaxh_mem_map(eng, kPage1, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
        cpueaxh_mem_map(eng, kStack, 0x2000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        const std::uint8_t ret_b = 0xC3;
        cpueaxh_mem_write(eng, kPage2 - 1, &ret_b, 1);
        std::uint64_t rsp = kStack + 0x1000;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
        cpueaxh_err e_ret = cpueaxh_emu_start_function(eng, kPage2 - 1, 0, 10);

        const std::uint8_t hlt_b = 0xF4;
        cpueaxh_mem_write(eng, kPage2 - 1, &hlt_b, 1);
        cpueaxh_err e_hlt = cpueaxh_emu_start(eng, kPage2 - 1, 0, 0, 10);

        const std::uint8_t cd_b = 0xCD;
        cpueaxh_mem_write(eng, kPage2 - 1, &cd_b, 1);
        cpueaxh_err e_cd = cpueaxh_emu_start(eng, kPage2 - 1, 0, 0, 1);
        std::uint32_t cd_exc = cpueaxh_code_exception(eng);
        std::uint64_t cd_cr2 = 0;
        cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR2, &cd_cr2);
        cpueaxh_close(eng);

        bool ok = (e_ret == CPUEAXH_ERR_OK &&
                   e_hlt == CPUEAXH_ERR_OK &&
                   e_cd == CPUEAXH_ERR_FETCH_UNMAPPED &&
                   cd_exc == CPUEAXH_EXCEPTION_PF &&
                   cd_cr2 == kPage2);
        if (!tctx.check(ok, "page_end_1byte_ret_and_hlt_no_false_pf",
                        "e_ret=" + std::to_string(e_ret) + " e_hlt=" + std::to_string(e_hlt) +
                        " e_cd=" + std::to_string(e_cd) + " cr2=" + to_hex64(cd_cr2))) return false;
    }

    if (tctx.should_run_case("illegal_lock_on_escape_opcodes_raises_ud")) {
        const std::vector<std::vector<std::uint8_t>> cases = {
            { 0xF0, 0xCC },       // LOCK INT3 -> #UD (NOT #BP!)
            { 0xF0, 0xF4 },       // LOCK HLT  -> #UD (NOT HALT!)
            { 0xF0, 0x0F, 0xA2 }, // LOCK CPUID -> #UD
            { 0xF0, 0x0F, 0x05 }, // LOCK SYSCALL -> #UD
        };
        auto any_cb = +[](cpueaxh_engine*, const cpueaxh_escape_info*, void* ud) -> cpueaxh_escape_action {
            (*static_cast<int*>(ud))++;
            return CPUEAXH_ESCAPE_ACTION_HANDLED;
        };
        for (std::size_t idx = 0; idx < cases.size(); ++idx) {
            cpueaxh_engine* eng = nullptr;
            cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
            cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_GUEST);
            cpueaxh_mem_map(eng, 0x100000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_write(eng, 0x100000, cases[idx].data(), cases[idx].size());
            int esc_hits = 0;
            cpueaxh_escape_handle eh = 0;
            cpueaxh_escape_add(eng, &eh, CPUEAXH_ESCAPE_INSN_ANY, any_cb, &esc_hits, 0, 0);
            cpueaxh_err err = cpueaxh_emu_start(eng, 0x100000, 0x100010, 0, 1);
            std::uint32_t exc = cpueaxh_code_exception(eng);
            cpueaxh_close(eng);
            bool ok = (err == CPUEAXH_ERR_EXCEPTION && exc == CPUEAXH_EXCEPTION_UD && esc_hits == 0);
            if (!tctx.check(ok, "illegal_lock_on_escape_opcodes_raises_ud_" + std::to_string(idx),
                            "err=" + std::to_string(err) + " exc=" + to_hex32(exc) + " hits=" + std::to_string(esc_hits))) return false;
        }
    }
    return true;
}

} // namespace

bool run_suite_decoder_limits(TestContext& ctx) {
    ctx.begin_suite("decoder_limits");
    DifferentialOracle oracle;
    if (!oracle.ready()) {
        ctx.record_fail("oracle_init", "DifferentialOracle allocation failed");
        ctx.end_suite();
        return false;
    }

    bool ok = true;
    ok = test_instruction_length_15_vs_16(ctx, oracle) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_cross_page_fetch_matrix(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_sib_and_addr32_traps(ctx, oracle) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_illegal_lock_prefix_matrix(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_compat32_rex_gating(ctx) && ok;
    if (!ok && !ctx.opts().keep_going) { ctx.end_suite(); return false; }
    ok = test_page_end_prefetch_and_escape_lock(ctx) && ok;

    ctx.end_suite();
    return ok;
}

} // namespace cpueaxh_test_v2
