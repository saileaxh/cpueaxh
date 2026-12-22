#pragma once

// example/demo/examples/linux_vm.hpp - Pure user-side VM motherboard demo built
// strictly on top of cpueaxh's public CPU + MMU C API:
//   * CPUEAXH_MEMORY_MODE_PAGING (native x86-64 4-level hardware paging via CR3)
//   * cpueaxh_set_system_mode(1) (native IDT/TSS, CRx, MSR, SWAPGS, SYSCALL/SYSRET, IRETQ)
//   * cpueaxh_irq_inject() (external timer & UART IRQ delivery)
//   * IN/OUT/CPUID Escape callbacks implementing 8250 UART (0x3F8), dual 8259 PIC,
//     and 8254 PIT (zero device code inside cpueaxh core!)
//
// Provides:
//   1. run_linux_vm_demo(): self-contained 64-bit Higher-Half Mini-Kernel self-test.
//   2. run_linux_bzimage_vm(kernel_path, initrd_path): Direct 64-bit Linux
//      vmlinux (ELF) or bzImage + initramfs interactive VM (press Ctrl+] to exit).

#include <conio.h>
#include <chrono>
#include <cstdio>
#include <deque>
#include <fstream>
#include <vector>

struct LinuxVmBoard {
    std::string uart_output;
    std::deque<uint8_t> uart_rx;
    uint8_t uart_ier = 0;
    uint8_t uart_lcr = 0;
    uint8_t uart_mcr = 0;
    uint8_t uart_scr = 0;
    uint8_t uart_dll = 0x0C;
    uint8_t uart_dlm = 0x00;
    bool    uart_thre_pending = false;

    // Minimal dual 8259 PIC state (tracks ICW2 vector base & IMR)
    uint8_t pic_master_base = 0x20;
    uint8_t pic_slave_base  = 0x28;
    uint8_t pic_master_imr  = 0x00;
    uint8_t pic_slave_imr   = 0x00;
    uint8_t pic_master_icw  = 0;
    uint8_t pic_slave_icw   = 0;

    // Minimal 8254 PIT state
    uint16_t pit_latch = 0xFFFF;
    bool     pit_hi_byte = false;

    bool echo_to_stdout = true;
    bool interactive_stdin = false;
    bool exit_requested = false;
    bool guest_halted = false;
};

static cpueaxh_escape_action linux_vm_hlt_escape(cpueaxh_engine* eng, const cpueaxh_escape_info*, void* ud) {
    auto* board = reinterpret_cast<LinuxVmBoard*>(ud);
    board->guest_halted = true;
    cpueaxh_emu_stop(eng);
    return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

static void linux_vm_poll_console_input(LinuxVmBoard* board) {
    if (!board || !board->interactive_stdin) {
        return;
    }
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD fileType = (hIn != INVALID_HANDLE_VALUE && hIn != NULL) ? GetFileType(hIn) : FILE_TYPE_UNKNOWN;
    if (fileType == FILE_TYPE_PIPE) {
        DWORD avail = 0;
        while (PeekNamedPipe(hIn, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            uint8_t ch = 0;
            DWORD nread = 0;
            if (!ReadFile(hIn, &ch, 1, &nread, NULL) || nread == 0) break;
            if (ch == 0x1D) { board->exit_requested = true; return; }
            if (ch == '\r') continue;
            board->uart_rx.push_back(ch);
        }
        return;
    }
    if (fileType == FILE_TYPE_DISK) {
        uint8_t ch = 0;
        DWORD nread = 0;
        if (board->uart_rx.empty() && ReadFile(hIn, &ch, 1, &nread, NULL) && nread == 1) {
            if (ch == 0x1D) { board->exit_requested = true; return; }
            if (ch != '\r') board->uart_rx.push_back(ch);
        }
        return;
    }
    while (_kbhit()) {
        int ch = _getch();
        if (ch == 0x1D) { // Ctrl+] exits VM cleanly
            board->exit_requested = true;
            return;
        }
        if (ch == '\r') {
            ch = '\n';
        }
        if (ch == 0 || ch == 0xE0) {
            (void)_getch(); // skip extended arrow scan code
            continue;
        }
        board->uart_rx.push_back((uint8_t)ch);
    }
}

static cpueaxh_escape_action linux_vm_io_escape(cpueaxh_engine* eng, const cpueaxh_escape_info* info, void* ud) {
    auto* board = reinterpret_cast<LinuxVmBoard*>(ud);
    uint64_t rax = 0, rdx = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RDX, &rdx);

    uint16_t port = (uint16_t)(rdx & 0xFFFFu);
    const uint8_t op = info->instruction[info->instruction_size - ((info->instruction_size >= 2 &&
        (info->instruction[info->instruction_size - 2] == 0xE4 || info->instruction[info->instruction_size - 2] == 0xE5 ||
         info->instruction[info->instruction_size - 2] == 0xE6 || info->instruction[info->instruction_size - 2] == 0xE7)) ? 2 : 1)];
    if (op == 0xE4 || op == 0xE5 || op == 0xE6 || op == 0xE7) {
        port = info->instruction[info->instruction_size - 1];
    }

    if (info->instruction_id == CPUEAXH_ESCAPE_INSN_OUT) {
        const uint8_t val = (uint8_t)(rax & 0xFFu);
        if (port == 0x3F8) {
            if (board->uart_lcr & 0x80u) {
                board->uart_dll = val;
            }
            else {
                board->uart_output.push_back((char)val);
                if (board->echo_to_stdout) {
                    std::putchar((char)val);
                    std::fflush(stdout);
                }
                if (board->uart_ier & 0x02u) {
                    board->uart_thre_pending = true;
                }
            }
        }
        else if (port == 0x3F9) {
            if (board->uart_lcr & 0x80u) {
                board->uart_dlm = val;
            }
            else {
                board->uart_ier = val;
                if (val & 0x02u) board->uart_thre_pending = true;
            }
        }
        else if (port == 0x3FB) board->uart_lcr = val;
        else if (port == 0x3FC) board->uart_mcr = val;
        else if (port == 0x3FF) board->uart_scr = val;
        else if (port == 0x20) {
            if (val & 0x10u) board->pic_master_icw = 1; // ICW1
        }
        else if (port == 0x21) {
            if (board->pic_master_icw == 1) { board->pic_master_base = val & 0xF8u; board->pic_master_icw = 2; }
            else if (board->pic_master_icw == 2) { board->pic_master_icw = 3; }
            else if (board->pic_master_icw == 3) { board->pic_master_icw = 0; }
            else { board->pic_master_imr = val; }
        }
        else if (port == 0xA0) {
            if (val & 0x10u) board->pic_slave_icw = 1;
        }
        else if (port == 0xA1) {
            if (board->pic_slave_icw == 1) { board->pic_slave_base = val & 0xF8u; board->pic_slave_icw = 2; }
            else if (board->pic_slave_icw == 2) { board->pic_slave_icw = 3; }
            else if (board->pic_slave_icw == 3) { board->pic_slave_icw = 0; }
            else { board->pic_slave_imr = val; }
        }
        else if (port == 0x43) {
            if ((val & 0xC0u) == 0 && (val & 0x30u) == 0) {
                board->pit_latch -= 1000;
                board->pit_hi_byte = false;
            }
        }
        return CPUEAXH_ESCAPE_ACTION_HANDLED;
    }

    if (info->instruction_id == CPUEAXH_ESCAPE_INSN_IN) {
        linux_vm_poll_console_input(board);
        uint8_t val = 0xFFu;
        if (port == 0x3F8) {
            if (board->uart_lcr & 0x80u) {
                val = board->uart_dll;
            }
            else if (!board->uart_rx.empty()) {
                val = board->uart_rx.front();
                board->uart_rx.pop_front();
            }
            else {
                val = 0x00u;
            }
        }
        else if (port == 0x3F9) {
            val = (board->uart_lcr & 0x80u) ? board->uart_dlm : board->uart_ier;
        }
        else if (port == 0x3FA) { // IIR
            if (!board->uart_rx.empty() && (board->uart_ier & 0x01u)) {
                val = 0x04u; // Received Data Available
            }
            else if (board->uart_thre_pending && (board->uart_ier & 0x02u)) {
                val = 0x02u; // THR Empty
                board->uart_thre_pending = false;
            }
            else {
                val = 0x01u; // No interrupt pending
            }
        }
        else if (port == 0x3FB) val = board->uart_lcr;
        else if (port == 0x3FC) val = board->uart_mcr;
        else if (port == 0x3FD) val = (uint8_t)(0x60u | (board->uart_rx.empty() ? 0u : 1u)); // LSR
        else if (port == 0x3FE) val = 0xB0u; // MSR: DCD | DSR | CTS
        else if (port == 0x3FF) val = board->uart_scr;
        else if (port == 0x20 || port == 0xA0) val = 0x00u;
        else if (port == 0x21) val = board->pic_master_imr;
        else if (port == 0xA1) val = board->pic_slave_imr;
        else if (port == 0x40) {
            val = board->pit_hi_byte ? (uint8_t)(board->pit_latch >> 8) : (uint8_t)(board->pit_latch & 0xFFu);
            board->pit_hi_byte = !board->pit_hi_byte;
            board->pit_latch -= 137;
        }
        else if (port == 0x61) val = 0x20u; // PIT channel 2 output high
        else if (port == 0x71) val = 0x00u; // CMOS/RTC
        rax = (rax & ~0xFFULL) | (uint64_t)val;
        cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &rax);
        return CPUEAXH_ESCAPE_ACTION_HANDLED;
    }

    return CPUEAXH_ESCAPE_ACTION_PASSTHROUGH;
}

static cpueaxh_escape_action linux_vm_cpuid_escape(cpueaxh_engine* eng, const cpueaxh_escape_info*, void*) {
    uint64_t rax = 0, rcx = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RAX, &rax);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RCX, &rcx);
    const uint32_t leaf = (uint32_t)rax;
    uint32_t a = 0, b = 0, c = 0, d = 0;
    if (leaf == 0) {
        a = 0x0Du; // max basic leaf
        b = 0x756E6547u; // "Genu"
        d = 0x49656E69u; // "ineI"
        c = 0x6C65746Eu; // "ntel"
    }
    else if (leaf == 1) {
        a = 0x00000663u; // Family 6, Model 6
        b = 0x00010800u; // CLFLUSH=64B
        c = (1u << 0) | (1u << 9) | (1u << 19) | (1u << 20) | (1u << 23); // SSE3/SSSE3/SSE4.1/4.2/POPCNT
        // FPU | PSE | TSC | MSR | PAE | CX8 | SEP | CMOV | PGE | CLFSH | FXSR | SSE | SSE2 (no APIC bit 9!)
        d = (1u << 0) | (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 8) |
            (1u << 11) | (1u << 13) | (1u << 15) | (1u << 19) | (1u << 24) | (1u << 25) | (1u << 26);
    }
    else if (leaf == 0x80000000u) {
        a = 0x80000008u;
    }
    else if (leaf == 0x80000001u) {
        // SYSCALL (11) | NX (20) | Page1GB (26) | RDTSCP (27) | LM (29)
        d = (1u << 11) | (1u << 20) | (1u << 26) | (1u << 27) | (1u << 29);
        c = (1u << 0); // LAHF_LM
    }
    else if (leaf == 0x80000008u) {
        a = 0x00003028u; // 40-bit phys, 48-bit linear
    }
    uint64_t ra = a, rb = b, rc = c, rd = d;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RAX, &ra);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RBX, &rb);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RCX, &rc);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RDX, &rd);
    return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

static void linux_vm_write_idt_gate64(cpueaxh_engine* eng, uint64_t idt_phys, uint8_t vec, uint64_t handler_va, uint16_t cs_sel, uint8_t ist) {
    const uint64_t lo = (handler_va & 0xFFFFULL) |
                        ((uint64_t)cs_sel << 16) |
                        ((uint64_t)(ist & 7u) << 32) |
                        (0x8EULL << 40) |
                        (((handler_va >> 16) & 0xFFFFULL) << 48);
    const uint64_t hi = (handler_va >> 32) & 0xFFFFFFFFULL;
    cpueaxh_phys_write(eng, idt_phys + (uint64_t)vec * 16ULL, &lo, 8);
    cpueaxh_phys_write(eng, idt_phys + (uint64_t)vec * 16ULL + 8ULL, &hi, 8);
}

static bool run_linux_vm_self_test(std::string* out_uart, bool echo) {
    cpueaxh_engine* eng = nullptr;
    if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng) != CPUEAXH_ERR_OK) {
        return false;
    }

    cpueaxh_mem_map(eng, 0x00000000ULL, 16u * 1024u * 1024u,
                    CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    const uint64_t kP = 1ULL, kW = 2ULL, kU = 4ULL;
    auto wr64 = [&](uint64_t pa, uint64_t v) { cpueaxh_phys_write(eng, pa, &v, 8); };

    wr64(0x1000 + 0 * 8, 0x2000ULL | kP | kW | kU);
    wr64(0x2000 + 0 * 8, 0x3000ULL | kP | kW | kU);
    wr64(0x3000 + 2 * 8, 0x4000ULL | kP | kW | kU);
    wr64(0x4000 + 0 * 8, 0x100000ULL | kP | kW | kU);
    wr64(0x4000 + 1 * 8, 0x101000ULL | kP | kW | kU);

    wr64(0x1000 + 511 * 8, 0x5000ULL | kP | kW);
    wr64(0x5000 + 510 * 8, 0x6000ULL | kP | kW);
    wr64(0x6000 + 0 * 8,   0x7000ULL | kP | kW);
    wr64(0x7000 + 0 * 8,   0x200000ULL | kP | kW);
    wr64(0x7000 + 1 * 8,   0x008000ULL | kP | kW);
    wr64(0x7000 + 2 * 8,   0x009000ULL | kP | kW);
    wr64(0x7000 + 3 * 8,   0x00A000ULL | kP | kW);
    wr64(0x7000 + 4 * 8,   0x00B000ULL | kP | kW);

    const uint64_t tss_va = 0xFFFFFFFF80003000ULL;
    const uint64_t tss_lo = (0x67ULL) | ((tss_va & 0xFFFFFFULL) << 16) |
                            (0x89ULL << 40) | (((tss_va >> 24) & 0xFFULL) << 56);
    const uint64_t tss_hi = (tss_va >> 32) & 0xFFFFFFFFULL;
    wr64(0x8000 + 0x30, tss_lo);
    wr64(0x8000 + 0x38, tss_hi);
    wr64(0xA000 + 4, 0xFFFFFFFF80004FF0ULL);

    linux_vm_write_idt_gate64(eng, 0x9000, 14, 0xFFFFFFFF80000100ULL, 0x08, 0);
    linux_vm_write_idt_gate64(eng, 0x9000, 32, 0xFFFFFFFF80000140ULL, 0x08, 0);

    const uint8_t kern_entry[] = {
        0x0F, 0x01, 0x15, 0xF9, 0x01, 0x00, 0x00,
        0x0F, 0x01, 0x1D, 0x02, 0x02, 0x00, 0x00,
        0xB8, 0x30, 0x00, 0x00, 0x00,
        0x0F, 0x00, 0xD8,
        0x48, 0xC7, 0xC1, 0x00, 0x00, 0x40, 0x00,
        0x49, 0xC7, 0xC3, 0x02, 0x02, 0x00, 0x00,
        0x48, 0xC7, 0xC4, 0x00, 0x1F, 0x40, 0x00,
        0x48, 0x0F, 0x07
    };
    cpueaxh_phys_write(eng, 0x200000, kern_entry, sizeof(kern_entry));

    uint16_t gdt_lim = 0x3F;
    uint64_t gdt_va  = 0xFFFFFFFF80001000ULL;
    cpueaxh_phys_write(eng, 0x200200, &gdt_lim, 2);
    cpueaxh_phys_write(eng, 0x200202, &gdt_va, 8);
    uint16_t idt_lim = 0x0FFF;
    uint64_t idt_va  = 0xFFFFFFFF80002000ULL;
    cpueaxh_phys_write(eng, 0x200210, &idt_lim, 2);
    cpueaxh_phys_write(eng, 0x200212, &idt_va, 8);

    const uint8_t syscall_handler[] = {
        0x0F, 0x01, 0xF8,
        0x48, 0x83, 0xF8, 0x3C,
        0x75, 0x01,
        0xF4,
        0x66, 0xBA, 0xF8, 0x03,
        0x40, 0x88, 0xF8,
        0xEE,
        0x0F, 0x01, 0xF8,
        0x48, 0x0F, 0x07
    };
    cpueaxh_phys_write(eng, 0x200080, syscall_handler, sizeof(syscall_handler));

    const uint8_t pf_handler[] = {
        0x48, 0x83, 0xC4, 0x08,
        0x41, 0x0F, 0x20, 0xD4,
        0x48, 0x83, 0x04, 0x24, 0x02,
        0x48, 0xCF
    };
    cpueaxh_phys_write(eng, 0x200100, pf_handler, sizeof(pf_handler));

    const uint8_t irq_handler[] = {
        0x49, 0xFF, 0xC5,
        0x48, 0xCF
    };
    cpueaxh_phys_write(eng, 0x200140, irq_handler, sizeof(irq_handler));

    const char msg[] = "Hello from cpueaxh Paging+Ring3+IDT+UART VM!\n";
    cpueaxh_phys_write(eng, 0x100100, msg, sizeof(msg));

    const uint8_t user_code[] = {
        0x48, 0xC7, 0xC6, 0x00, 0x01, 0x40, 0x00,
        0x0F, 0xB6, 0x3E,
        0x85, 0xFF,
        0x74, 0x0E,
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05,
        0x48, 0xFF, 0xC6,
        0xEB, 0xEB,
        0x48, 0xC7, 0xC3, 0x00, 0x20, 0x40, 0x00,
        0x8B, 0x03,
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };
    cpueaxh_phys_write(eng, 0x100000, user_code, sizeof(user_code));

    uint64_t cr0 = 0x80050033ULL, cr3 = 0x1000ULL, rsp = 0xFFFFFFFF80004F00ULL, cpl = 0;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR0, &cr0);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR3, &cr3);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_PAGING);
    cpueaxh_set_system_mode(eng, 1);

    cpueaxh_msr_write(eng, 0xC0000081u, (0x0018ULL << 48) | (0x0008ULL << 32));
    cpueaxh_msr_write(eng, 0xC0000082u, 0xFFFFFFFF80000080ULL);
    cpueaxh_msr_write(eng, 0xC0000084u, 0x200ULL);
    cpueaxh_msr_write(eng, 0xC0000102u, 0xFFFFFFFF80004000ULL);

    LinuxVmBoard board;
    board.echo_to_stdout = echo;
    cpueaxh_escape_handle h_in = 0, h_out = 0;
    cpueaxh_escape_add(eng, &h_in,  CPUEAXH_ESCAPE_INSN_IN,  linux_vm_io_escape, &board, 0, 0);
    cpueaxh_escape_add(eng, &h_out, CPUEAXH_ESCAPE_INSN_OUT, linux_vm_io_escape, &board, 0, 0);

    cpueaxh_err e1 = cpueaxh_emu_start(eng, 0xFFFFFFFF80000000ULL, 0, 0, 40);
    cpueaxh_irq_inject(eng, 32);
    cpueaxh_err e2 = cpueaxh_emu_start(eng, 0, 0, 0, 10000);

    uint64_t r12 = 0, r13 = 0, pa_check = 0;
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R12, &r12);
    cpueaxh_reg_read(eng, CPUEAXH_X86_REG_R13, &r13);
    cpueaxh_err epa = cpueaxh_mem_va_to_pa(eng, 0xFFFFFFFF80000000ULL, &pa_check);
    cpueaxh_close(eng);

    if (out_uart) *out_uart = board.uart_output;
    return (e1 == CPUEAXH_ERR_OK && e2 == CPUEAXH_ERR_OK && epa == CPUEAXH_ERR_OK &&
            pa_check == 0x200000ULL && r12 == 0x402000ULL && r13 == 1ULL &&
            board.uart_output == msg);
}

// Direct 64-bit Linux vmlinux (ELF) or bzImage + initramfs interactive VM.
static void run_linux_bzimage_vm(const char* kernel_path, const char* initrd_path) {
    std::ifstream kf(kernel_path, std::ios::binary);
    if (!kf) {
        std::cerr << "[linux_vm] Failed to open kernel: " << kernel_path << "\n";
        return;
    }
    std::vector<uint8_t> kernel((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
    if (kernel.size() < 0x400) {
        std::cerr << "[linux_vm] Invalid kernel image size\n";
        return;
    }

    cpueaxh_engine* eng = nullptr;
    cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &eng);
    const uint64_t kRamSize = 128ULL * 1024ULL * 1024ULL;
    cpueaxh_mem_map(eng, 0, (size_t)kRamSize, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);

    // Identity-map 0..1GB via 2MB huge pages (PML4 @ 0x1000, PDPT @ 0x2000, PD @ 0x3000)
    const uint64_t pml4e = 0x2000ULL | 3ULL;
    const uint64_t pdpte = 0x3000ULL | 3ULL;
    cpueaxh_phys_write(eng, 0x1000, &pml4e, 8);
    cpueaxh_phys_write(eng, 0x2000, &pdpte, 8);
    for (uint64_t i = 0; i < 512; ++i) {
        const uint64_t pde = (i << 21) | 0x83ULL; // P | W | PS (2MB)
        cpueaxh_phys_write(eng, 0x3000 + i * 8, &pde, 8);
    }

    uint64_t entry_rip = 0;
    std::vector<uint8_t> zp(4096, 0);

    const bool is_elf = (kernel[0] == 0x7F && kernel[1] == 'E' && kernel[2] == 'L' && kernel[3] == 'F');
    if (is_elf) {
        // Load 64-bit ELF vmlinux PT_LOAD segments directly into Guest Physical RAM!
        uint64_t e_entry = 0, e_phoff = 0;
        uint16_t e_phentsize = 0, e_phnum = 0;
        std::memcpy(&e_entry,     kernel.data() + 24, 8);
        std::memcpy(&e_phoff,     kernel.data() + 32, 8);
        std::memcpy(&e_phentsize, kernel.data() + 54, 2);
        std::memcpy(&e_phnum,     kernel.data() + 56, 2);
        for (uint16_t i = 0; i < e_phnum; ++i) {
            const size_t off = (size_t)e_phoff + (size_t)i * (size_t)e_phentsize;
            if (off + 56 > kernel.size()) break;
            uint32_t p_type = 0;
            uint64_t p_offset = 0, p_paddr = 0, p_filesz = 0;
            std::memcpy(&p_type,   kernel.data() + off + 0,  4);
            std::memcpy(&p_offset, kernel.data() + off + 8,  8);
            std::memcpy(&p_paddr,  kernel.data() + off + 24, 8);
            std::memcpy(&p_filesz, kernel.data() + off + 32, 8);
            if (p_type == 1u && p_filesz > 0 && p_offset + p_filesz <= kernel.size()) {
                cpueaxh_phys_write(eng, p_paddr, kernel.data() + p_offset, (size_t)p_filesz);
            }
        }
        entry_rip = e_entry;
        // Map higher-half kernel alias 0xFFFFFFFF80000000..+1GB -> phys 0..1GB too
        const uint64_t pml4_hi = 0x4000ULL | 3ULL;
        const uint64_t pdpt_hi = 0x3000ULL | 3ULL;
        cpueaxh_phys_write(eng, 0x1000 + 511 * 8, &pml4_hi, 8);
        cpueaxh_phys_write(eng, 0x4000 + 510 * 8, &pdpt_hi, 8);
    }
    else {
        const uint8_t setup_sects = kernel[0x1F1] ? kernel[0x1F1] : 4;
        const size_t payload_off = ((size_t)setup_sects + 1u) * 512u;
        if (payload_off >= kernel.size()) {
            std::cerr << "[linux_vm] Truncated bzImage\n";
            cpueaxh_close(eng);
            return;
        }
        const uint64_t kKernelLoad = 0x100000ULL;
        cpueaxh_phys_write(eng, kKernelLoad, kernel.data() + payload_off, kernel.size() - payload_off);
        const size_t hdr_copy = (payload_off < 0x290) ? payload_off : 0x290;
        if (hdr_copy > 0x1F1) {
            std::memcpy(zp.data() + 0x1F1, kernel.data() + 0x1F1, hdr_copy - 0x1F1);
        }
        entry_rip = kKernelLoad + 0x200ULL;
    }

    // Linux boot_params (zero page) at 0x7000 + cmdline at 0x20000
    zp[0x210] = 0xFF;  // type_of_loader
    zp[0x211] |= 0x80; // CAN_USE_HEAP
    const uint16_t boot_flag = 0xAA55u;
    const uint32_t hdr_sig   = 0x53726448u; // "HdrS"
    const uint16_t proto_ver = 0x020Fu;
    std::memcpy(zp.data() + 0x1FE, &boot_flag, 2);
    std::memcpy(zp.data() + 0x202, &hdr_sig, 4);
    std::memcpy(zp.data() + 0x206, &proto_ver, 2);

    const uint32_t cmdline_addr = 0x20000u;
    std::memcpy(zp.data() + 0x228, &cmdline_addr, 4);
    const char* cmdline = "console=ttyS0 earlyprintk=serial,ttyS0,115200 nokaslr nosmp noapic rdinit=/init";
    cpueaxh_phys_write(eng, cmdline_addr, cmdline, std::strlen(cmdline) + 1);

    if (initrd_path && initrd_path[0] != '\0') {
        std::ifstream rf(initrd_path, std::ios::binary);
        if (rf) {
            std::vector<uint8_t> initrd((std::istreambuf_iterator<char>(rf)), std::istreambuf_iterator<char>());
            const uint32_t rd_addr = 0x04000000u; // 64 MB
            const uint32_t rd_size = (uint32_t)initrd.size();
            cpueaxh_phys_write(eng, rd_addr, initrd.data(), initrd.size());
            std::memcpy(zp.data() + 0x218, &rd_addr, 4);
            std::memcpy(zp.data() + 0x21C, &rd_size, 4);
        }
    }

    // E820 RAM map: 2 standard entries (low 639KB + 1MB..128MB usable RAM)
    zp[0x1E8] = 2;
    auto write_e820 = [&](size_t idx, uint64_t addr, uint64_t sz, uint32_t type) {
        const size_t base = 0x2D0 + idx * 20;
        std::memcpy(zp.data() + base + 0,  &addr, 8);
        std::memcpy(zp.data() + base + 8,  &sz,   8);
        std::memcpy(zp.data() + base + 16, &type, 4);
    };
    write_e820(0, 0x00000000ULL, 0x0009FC00ULL, 1u);
    write_e820(1, 0x00100000ULL, kRamSize - 0x00100000ULL, 1u);
    cpueaxh_phys_write(eng, 0x7000, zp.data(), zp.size());

    // Initial flat 64-bit GDT at 0x6000
    uint64_t gdt_cs64 = 0x00AF9A000000FFFFULL;
    uint64_t gdt_ds64 = 0x00CF92000000FFFFULL;
    cpueaxh_phys_write(eng, 0x6010, &gdt_cs64, 8);
    cpueaxh_phys_write(eng, 0x6018, &gdt_ds64, 8);

    uint64_t cr0 = 0x80050033ULL, cr3 = 0x1000ULL, cr4 = 0x00000620ULL; // PAE | OSFXSR | OSXMMEXCPT
    uint64_t rsi = 0x7000ULL, rsp = 0x90000ULL, cpl = 0, rflags = 0x2ULL;
    uint64_t gdtr_base = 0x6000ULL;
    uint16_t gdtr_lim = 0x27u;
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR0, &cr0);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR3, &cr3);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CR4, &cr4);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSI, &rsi);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_RSP, &rsp);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_CPL, &cpl);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_EFLAGS, &rflags);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_GDTR_BASE, &gdtr_base);
    cpueaxh_reg_write(eng, CPUEAXH_X86_REG_GDTR_LIMIT, &gdtr_lim);
    cpueaxh_set_memory_mode(eng, CPUEAXH_MEMORY_MODE_PAGING);
    cpueaxh_set_system_mode(eng, 1);

    LinuxVmBoard board;
    board.echo_to_stdout = true;
    board.interactive_stdin = true;
    cpueaxh_escape_handle h_in = 0, h_out = 0, h_cpuid = 0, h_hlt = 0;
    cpueaxh_escape_add(eng, &h_in,    CPUEAXH_ESCAPE_INSN_IN,    linux_vm_io_escape,    &board, 0, 0);
    cpueaxh_escape_add(eng, &h_out,   CPUEAXH_ESCAPE_INSN_OUT,   linux_vm_io_escape,    &board, 0, 0);
    cpueaxh_escape_add(eng, &h_cpuid, CPUEAXH_ESCAPE_INSN_CPUID, linux_vm_cpuid_escape, &board, 0, 0);
    cpueaxh_escape_add(eng, &h_hlt,   CPUEAXH_ESCAPE_INSN_HLT,   linux_vm_hlt_escape,   &board, 0, 0);

    std::cout << "[linux_vm] Booting " << kernel_path << " @ 0x" << std::hex << entry_rip << std::dec
              << " (Press Ctrl+] to exit)" << std::endl;

    uint64_t cur_rip = entry_rip;
    auto last_tick = std::chrono::steady_clock::now();
    for (uint64_t slice = 0; !board.exit_requested; ++slice) {
        board.guest_halted = false;
        cpueaxh_err err = cpueaxh_emu_start(eng, cur_rip, 0, 0, 500000);
        cur_rip = 0; // continue from current RIP on next slice
        if (err != CPUEAXH_ERR_OK) {
            uint64_t fail_rip = 0, fail_cr2 = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_RIP, &fail_rip);
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_CR2, &fail_cr2);
            uint8_t insn[16] = {};
            cpueaxh_mem_read(eng, fail_rip, insn, sizeof(insn));
            std::printf("\n[linux_vm] VM halted: err=%d exc=0x%X err_code=0x%X rip=0x%llX cr2=0x%llX bytes=",
                        (int)err, cpueaxh_code_exception(eng), cpueaxh_error_code_exception(eng),
                        (unsigned long long)fail_rip, (unsigned long long)fail_cr2);
            for (int b = 0; b < 12; ++b) std::printf("%02X ", insn[b]);
            std::printf("\n");
            break;
        }

        linux_vm_poll_console_input(&board);
        if (board.exit_requested) break;

        // Deliver UART IRQ4 when RX data or THRE is pending and unmasked
        if (((!board.uart_rx.empty() && (board.uart_ier & 1u)) ||
             (board.uart_thre_pending && (board.uart_ier & 2u))) &&
            (board.pic_master_imr & (1u << 4)) == 0) {
            cpueaxh_irq_inject(eng, (uint8_t)(board.pic_master_base + 4u));
            continue;
        }

        // If guest executed HLT with IF=1 and no immediate UART IRQ, yield host CPU
        // cleanly until either console input arrives or the next 10ms PIT tick fires.
        if (board.guest_halted) {
            uint64_t rfl = 0;
            cpueaxh_reg_read(eng, CPUEAXH_X86_REG_EFLAGS, &rfl);
            if (rfl & 0x200ULL) {
                while (!board.exit_requested) {
                    auto now_chk = std::chrono::steady_clock::now();
                    if (std::chrono::duration_cast<std::chrono::milliseconds>(now_chk - last_tick).count() >= 10) {
                        break;
                    }
                    linux_vm_poll_console_input(&board);
                    if (!board.uart_rx.empty() || board.exit_requested) {
                        break;
                    }
                    Sleep(1);
                }
                if (board.exit_requested) break;
                if ((!board.uart_rx.empty() && (board.uart_ier & 1u)) &&
                    (board.pic_master_imr & (1u << 4)) == 0) {
                    cpueaxh_irq_inject(eng, (uint8_t)(board.pic_master_base + 4u));
                    continue;
                }
            }
        }

        // Deliver 100 Hz PIT Timer IRQ0
        auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_tick).count() >= 10) {
            last_tick = now;
            if ((board.pic_master_imr & 1u) == 0) {
                cpueaxh_irq_inject(eng, board.pic_master_base);
            }
        }
    }

    cpueaxh_close(eng);
}

static void run_linux_vm_demo() {
    std::string uart;
    const bool ok = run_linux_vm_self_test(&uart, true);
    std::cout << "[linux_vm] Paging + Ring0/Ring3 + IDT/#PF + Timer IRQ + UART self-test: "
              << (ok ? "PASS" : "FAIL") << "\n";
}
