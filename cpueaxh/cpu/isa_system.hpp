// cpu/isa_system.hpp - Opt-in x86-64 System-Mode CPU capabilities:
//   * Native privileged instructions (MOV CRx, RDMSR/WRMSR, LGDT/LIDT/LLDT/LTR,
//     SWAPGS, CLI/STI, INVLPG, SYSCALL, SYSRET, IRETQ)
//   * Architectural 64-bit IDT + TSS (RSP0/IST) exception & external IRQ delivery
//
// Strictly pure CPU architecture (zero devices, zero OS-specific code).
// Gated by CPU_CONTEXT::system_mode_enabled (default false) so existing flat
// Guest/Host mode callers and tests keep 100% identical behavior.

#pragma once

// Architectural MSR addresses
#define CPU_MSR_IA32_APIC_BASE      0x0000001Bu
#define CPU_MSR_IA32_EFER           0xC0000080u
#define CPU_MSR_IA32_STAR           0xC0000081u
#define CPU_MSR_IA32_LSTAR          0xC0000082u
#define CPU_MSR_IA32_CSTAR          0xC0000083u
#define CPU_MSR_IA32_FMASK          0xC0000084u
#define CPU_MSR_IA32_FS_BASE        0xC0000100u
#define CPU_MSR_IA32_GS_BASE        0xC0000101u
#define CPU_MSR_IA32_KERNEL_GS_BASE 0xC0000102u

inline void cpu_sync_paging_from_ctx(CPU_CONTEXT* ctx) {
    if (!ctx || !ctx->mem_mgr || !ctx->mem_mgr->paging_enabled) {
        return;
    }
    const bool nxe = (ctx->msr_efer & (1ULL << 11)) != 0;
    const bool wp  = (ctx->control_regs[REG_CR0] & (1ULL << 16)) != 0;
    const bool pge = (ctx->control_regs[REG_CR4] & (1ULL << 7)) != 0;
    mm_set_paging_state(ctx->mem_mgr, true, ctx->control_regs[REG_CR3], nxe, wp, pge);
}

inline uint8_t cpu_exception_to_x86_vector(uint32_t code, bool* out_has_error_code) {
    *out_has_error_code = false;
    switch (code) {
    case CPU_EXCEPTION_DE: return 0;
    case CPU_EXCEPTION_DB: return 1;
    case CPU_EXCEPTION_BP: return 3;
    case CPU_EXCEPTION_OF: return 4;
    case CPU_EXCEPTION_UD: return 6;
    case CPU_EXCEPTION_NM: return 7;
    case CPU_EXCEPTION_NP: *out_has_error_code = true; return 11;
    case CPU_EXCEPTION_SS: *out_has_error_code = true; return 12;
    case CPU_EXCEPTION_GP: *out_has_error_code = true; return 13;
    case CPU_EXCEPTION_PF: *out_has_error_code = true; return 14;
    case CPU_EXCEPTION_MF: return 16;
    case CPU_EXCEPTION_AC: *out_has_error_code = true; return 17;
    default: return 0xFF;
    }
}

// Deliver a 64-bit x86-64 exception or external IRQ vector through IDTR + TSS.
// Returns true if delivered into Guest ISR; false if IDT/stack faulted (double fault).
inline bool cpu_deliver_idt_vector(CPU_CONTEXT* ctx, uint8_t vector, bool has_error_code, uint32_t error_code) {
    if (!ctx || !ctx->system_mode_enabled) {
        return false;
    }
    const uint64_t gate_offset = (uint64_t)vector * 16ULL;
    if (gate_offset + 15ULL > (uint64_t)ctx->idtr_limit) {
        return false;
    }

    const uint64_t old_rip    = ctx->rip;
    const uint64_t old_rflags = ctx->rflags;
    const uint64_t old_rsp    = ctx->regs[REG_RSP];
    const uint16_t old_cs     = ctx->cs.selector;
    const uint16_t old_ss     = ctx->ss.selector;
    const uint8_t  old_cpl    = ctx->cpl;

    // Clear pending exception while reading IDT & pushing kernel frame; save
    // it so if IDT delivery fails cleanly (e.g. non-present gate) we don't lose it.
    const CPU_EXCEPTION_STATE saved_exc = ctx->exception;
    cpu_clear_exception(ctx);
    ctx->cpl = 0; // IDT & TSS reads always happen at supervisor privilege

    const uint64_t gate_addr = ctx->idtr_base + gate_offset;
    const uint64_t lo = read_memory_qword(ctx, gate_addr);
    const uint64_t hi = read_memory_qword(ctx, gate_addr + 8);
    if (cpu_has_exception(ctx)) {
        ctx->cpl = old_cpl;
        return false;
    }

    const uint8_t attr = (uint8_t)((lo >> 40) & 0xFFu);
    const uint8_t gate_type = attr & 0x0Fu;
    if ((attr & 0x80u) == 0 || (attr & 0x10u) != 0 ||
        (gate_type != 0x0Eu && gate_type != 0x0Fu)) { // Present 64-bit Interrupt/Trap gate
        ctx->cpl = old_cpl;
        ctx->exception = saved_exc;
        return false;
    }
    const uint8_t ist = (uint8_t)((lo >> 32) & 0x07u);
    const uint16_t target_cs = (uint16_t)((lo >> 16) & 0xFFFFu);
    const uint64_t handler_rip = (lo & 0xFFFFULL) |
                                 (((lo >> 48) & 0xFFFFULL) << 16) |
                                 ((hi & 0xFFFFFFFFULL) << 32);
    if (!cpu_is_canonical_address(handler_rip)) {
        ctx->cpl = old_cpl;
        ctx->exception = saved_exc;
        return false;
    }

    uint64_t new_rsp = old_rsp;
    if (ist != 0 && ctx->tr_base != 0) {
        new_rsp = read_memory_qword(ctx, ctx->tr_base + 36ULL + (uint64_t)(ist - 1u) * 8ULL);
    }
    else if (old_cpl != 0 && ctx->tr_base != 0) {
        new_rsp = read_memory_qword(ctx, ctx->tr_base + 4ULL); // TSS64.RSP0
    }
    if (cpu_has_exception(ctx)) {
        ctx->cpl = old_cpl;
        return false;
    }

    // 64-bit interrupt frame: align RSP down to 16-byte boundary, then push SS, RSP, RFLAGS, CS, RIP [, ErrCode]
    new_rsp &= ~0xFULL;
    auto push64 = [&](uint64_t v) -> bool {
        new_rsp -= 8;
        write_memory_qword(ctx, new_rsp, v);
        return !cpu_has_exception(ctx);
    };
    if (!push64((uint64_t)old_ss) ||
        !push64(old_rsp) ||
        !push64(old_rflags) ||
        !push64((uint64_t)old_cs) ||
        !push64(old_rip) ||
        (has_error_code && !push64((uint64_t)error_code))) {
        ctx->cpl = old_cpl;
        return false;
    }

    ctx->regs[REG_RSP] = new_rsp;
    ctx->cs.selector = target_cs;
    ctx->cs.descriptor.long_mode = true;
    ctx->cs.descriptor.db = false;
    ctx->ss.selector = 0;
    ctx->cpl = 0;
    if (gate_type == 0x0Eu) { // 64-bit Interrupt Gate clears IF
        ctx->rflags &= ~RFLAGS_IF;
    }
    ctx->rflags &= ~(1ULL << 8); // clear TF
    ctx->rip = handler_rip;
    ctx->cached_mode_key_valid = 0;
    return true;
}

bool cpu_try_deliver_pending_irq(CPU_CONTEXT* ctx) {
    if (!ctx || !ctx->system_mode_enabled || !ctx->pending_irq_valid) {
        return false;
    }
    if ((ctx->rflags & RFLAGS_IF) == 0) {
        return false;
    }
    const uint8_t vec = ctx->pending_irq_vector;
    ctx->pending_irq_valid = 0;
    return cpu_deliver_idt_vector(ctx, vec, false, 0);
}

// --- Native System Instructions (executed when system_mode_enabled == 1) ---

inline void execute_system_mov_crx(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 3 > code_size || code[offset] != 0x0F ||
        (code[offset + 1] != 0x20 && code[offset + 1] != 0x22)) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op2 = code[offset + 1];
    const uint8_t modrm = code[offset + 2];
    const int cr = isa_reg_index(ctx, modrm);
    const int rm = isa_rm_index(ctx, modrm);
    const int w = cpu_is_64bit_code(ctx) ? 64 : 32;
    ctx->last_inst_size = (int)(offset + 3);
    if (cr != 0 && cr != 2 && cr != 3 && cr != 4 && cr != 8) {
        raise_ud_ctx(ctx);
        return;
    }
    if (ctx->cpl != 0) {
        raise_gp_ctx(ctx, 0);
        return;
    }
    if (op2 == 0x20) {
        isa_write_reg(ctx, rm, w, ctx->control_regs[cr]);
    }
    else {
        ctx->control_regs[cr] = isa_read_reg(ctx, rm, w);
        if (cr == REG_CR3 || cr == REG_CR0 || cr == REG_CR4) {
            cpu_sync_paging_from_ctx(ctx);
            if (cr == REG_CR3 && ctx->mem_mgr && ctx->mem_mgr->paging_enabled) {
                mm_flush_tlb(ctx->mem_mgr, true);
            }
        }
    }
}

inline void execute_system_mov_drx(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 3 > code_size || code[offset] != 0x0F ||
        (code[offset + 1] != 0x21 && code[offset + 1] != 0x23)) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op2 = code[offset + 1];
    const uint8_t modrm = code[offset + 2];
    const int dr = isa_reg_index(ctx, modrm);
    const int rm = isa_rm_index(ctx, modrm);
    const int w = cpu_is_64bit_code(ctx) ? 64 : 32;
    ctx->last_inst_size = (int)(offset + 3);
    if (dr >= 8) { raise_ud_ctx(ctx); return; }
    if (ctx->cpl != 0) { raise_gp_ctx(ctx, 0); return; }
    if (op2 == 0x21) isa_write_reg(ctx, rm, w, ctx->debug_regs[dr]);
    else             ctx->debug_regs[dr] = isa_read_reg(ctx, rm, w);
}

inline void execute_system_rdmsr_wrmsr(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 2 > code_size || code[offset] != 0x0F ||
        (code[offset + 1] != 0x30 && code[offset + 1] != 0x32)) {
        raise_ud_ctx(ctx);
        return;
    }
    const bool is_wr = (code[offset + 1] == 0x30);
    ctx->last_inst_size = (int)(offset + 2);
    if (ctx->cpl != 0) { raise_gp_ctx(ctx, 0); return; }

    const uint32_t msr = (uint32_t)ctx->regs[REG_RCX];
    if (!is_wr) {
        uint64_t val = 0;
        switch (msr) {
        case CPU_MSR_IA32_APIC_BASE:      val = ctx->msr_apic_base; break;
        case CPU_MSR_IA32_EFER:           val = ctx->msr_efer; break;
        case CPU_MSR_IA32_STAR:           val = ctx->msr_star; break;
        case CPU_MSR_IA32_LSTAR:          val = ctx->msr_lstar; break;
        case CPU_MSR_IA32_CSTAR:          val = ctx->msr_cstar; break;
        case CPU_MSR_IA32_FMASK:          val = ctx->msr_fmask; break;
        case CPU_MSR_IA32_FS_BASE:        val = ctx->fs.descriptor.base; break;
        case CPU_MSR_IA32_GS_BASE:        val = ctx->gs.descriptor.base; break;
        case CPU_MSR_IA32_KERNEL_GS_BASE: val = ctx->msr_kernel_gs_base; break;
        default: val = 0; break;
        }
        ctx->regs[REG_RAX] = (uint32_t)val;
        ctx->regs[REG_RDX] = (uint32_t)(val >> 32);
    }
    else {
        const uint64_t val = ((uint64_t)(uint32_t)ctx->regs[REG_RDX] << 32) | (uint32_t)ctx->regs[REG_RAX];
        switch (msr) {
        case CPU_MSR_IA32_APIC_BASE:      ctx->msr_apic_base = val; break;
        case CPU_MSR_IA32_EFER:           ctx->msr_efer = val; cpu_sync_paging_from_ctx(ctx); break;
        case CPU_MSR_IA32_STAR:           ctx->msr_star = val; break;
        case CPU_MSR_IA32_LSTAR:
            if (!cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
            ctx->msr_lstar = val; break;
        case CPU_MSR_IA32_CSTAR:
            if (!cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
            ctx->msr_cstar = val; break;
        case CPU_MSR_IA32_FMASK:          ctx->msr_fmask = val; break;
        case CPU_MSR_IA32_FS_BASE:
            if (!cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
            ctx->fs.descriptor.base = val; break;
        case CPU_MSR_IA32_GS_BASE:
            if (!cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
            ctx->gs.descriptor.base = val; break;
        case CPU_MSR_IA32_KERNEL_GS_BASE:
            if (!cpu_is_canonical_address(val)) { raise_gp_ctx(ctx, 0); return; }
            ctx->msr_kernel_gs_base = val; break;
        default: break;
        }
    }
}

inline void execute_system_cli_sti(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset >= code_size) { raise_ud_ctx(ctx); return; }
    const uint8_t opc = code[offset++];
    if (opc != 0xFA && opc != 0xFB) { raise_ud_ctx(ctx); return; }
    ctx->last_inst_size = (int)offset;
    const uint8_t iopl = (uint8_t)((ctx->rflags >> 12) & 3u);
    if (ctx->cpl > iopl) { raise_gp_ctx(ctx, 0); return; }
    set_flag(ctx, RFLAGS_IF, opc == 0xFB);
}

inline void execute_system_0f00_0f01(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 2 > code_size || code[offset] != 0x0F) { raise_ud_ctx(ctx); return; }
    const uint8_t op2 = code[offset + 1];
    offset += 2;
    DecodedInstruction inst = {};
    inst.opcode = op2;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;

    const uint8_t mod = (inst.modrm >> 6) & 3u;
    const uint8_t reg = (inst.modrm >> 3) & 7u;

    if (op2 == 0x01 && inst.modrm == 0xF8) { // SWAPGS: 64-bit mode check (#UD) precedes CPL check (#GP)
        ctx->last_inst_size = (int)offset;
        if (!cpu_is_64bit_code(ctx)) { raise_ud_ctx(ctx); return; }
        if (ctx->cpl != 0) { raise_gp_ctx(ctx, 0); return; }
        uint64_t tmp = ctx->gs.descriptor.base;
        ctx->gs.descriptor.base = ctx->msr_kernel_gs_base;
        ctx->msr_kernel_gs_base = tmp;
        return;
    }
    if (op2 == 0x01 && mod != 3 && reg == 7) { // INVLPG m: non-canonical is a NOP (no #GP)
        ctx->last_inst_size = (int)offset;
        if (ctx->cpl != 0) { raise_gp_ctx(ctx, 0); return; }
        uint64_t addr = get_effective_offset(ctx, inst.modrm, &inst.sib, &inst.displacement, inst.address_size, (int)offset);
        const int def_seg = cpu_default_segment_for_memory_operand(ctx, inst.modrm, inst.has_sib, inst.sib, inst.address_size);
        const int seg_idx = cpu_effective_segment_override_or_default(ctx, def_seg);
        addr += cpu_segment_base_for_addressing(ctx, seg_idx);
        if (!ctx->cs.descriptor.long_mode) {
            addr &= 0xFFFFFFFFULL;
        }
        else if (!cpu_is_canonical_address(addr)) {
            return;
        }
        mm_flush_tlb_page(ctx->mem_mgr, addr);
        return;
    }

    if (!((op2 == 0x01 && mod != 3 && (reg == 2 || reg == 3)) ||
          (op2 == 0x00 && (reg == 2 || reg == 3)))) {
        raise_ud_ctx(ctx);
        return;
    }
    ctx->last_inst_size = (int)offset;
    if (ctx->cpl != 0) { raise_gp_ctx(ctx, 0); return; }
    isa_finalize_ea(ctx, &inst, offset);
    if (cpu_has_exception(ctx)) return;

    if (op2 == 0x01 && mod != 3 && (reg == 2 || reg == 3)) { // LGDT / LIDT
        const uint16_t lim = read_memory_word(ctx, inst.mem_address);
        const uint64_t base = cpu_is_64bit_code(ctx)
            ? read_memory_qword(ctx, inst.mem_address + 2)
            : (uint64_t)read_memory_dword(ctx, inst.mem_address + 2);
        if (cpu_has_exception(ctx)) return;
        if (cpu_is_64bit_code(ctx) && !cpu_is_canonical_address(base)) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        if (reg == 2) { ctx->gdtr_limit = lim; ctx->gdtr_base = base; }
        else          { ctx->idtr_limit = lim; ctx->idtr_base = base; }
        return;
    }
    if (op2 == 0x00 && (reg == 2 || reg == 3)) { // LLDT / LTR
        const uint16_t sel = (uint16_t)isa_read_rm(ctx, inst.modrm, inst.mem_address, 16);
        if (cpu_has_exception(ctx)) return;
        if (reg == 2) {
            if ((sel & 0xFFFCu) == 0u) {
                ctx->ldtr_selector = 0;
                ctx->ldtr_base = 0;
                ctx->ldtr_limit = 0;
                return;
            }
            if ((sel & 4u) != 0u) { raise_gp_ctx(ctx, sel & 0xFFFCu); return; }
            const uint64_t desc_off = (uint64_t)(sel & 0xFFF8u);
            if (desc_off + 15ULL > (uint64_t)ctx->gdtr_limit) { raise_gp_ctx(ctx, sel & 0xFFFCu); return; }
            const uint64_t lo = read_memory_qword(ctx, ctx->gdtr_base + desc_off);
            const uint64_t hi = read_memory_qword(ctx, ctx->gdtr_base + desc_off + 8);
            if (cpu_has_exception(ctx)) return;
            const bool is_sys = ((lo >> 44) & 1ULL) == 0;
            const uint8_t dtype = (uint8_t)((lo >> 40) & 0xFULL);
            const bool present = ((lo >> 47) & 1ULL) != 0;
            if (!is_sys || dtype != 0x2u) { raise_gp_ctx(ctx, sel & 0xFFFCu); return; }
            if (!present) { raise_np_ctx(ctx, sel & 0xFFFCu); return; }
            const uint64_t base = ((lo >> 16) & 0xFFFFFFULL) |
                                  (((lo >> 56) & 0xFFULL) << 24) |
                                  ((hi & 0xFFFFFFFFULL) << 32);
            if (cpu_is_64bit_code(ctx) && !cpu_is_canonical_address(base)) {
                raise_gp_ctx(ctx, sel & 0xFFFCu);
                return;
            }
            ctx->ldtr_selector = sel;
            ctx->ldtr_base = base;
            ctx->ldtr_limit = (uint16_t)(lo & 0xFFFFULL);
        }
        else {
            if ((sel & 0xFFFCu) == 0u) { raise_gp_ctx(ctx, 0); return; }
            if ((sel & 4u) != 0u) { raise_gp_ctx(ctx, sel & 0xFFFCu); return; }
            const uint64_t desc_off = (uint64_t)(sel & 0xFFF8u);
            if (desc_off + 15ULL > (uint64_t)ctx->gdtr_limit) { raise_gp_ctx(ctx, sel & 0xFFFCu); return; }
            const uint64_t lo = read_memory_qword(ctx, ctx->gdtr_base + desc_off);
            const uint64_t hi = read_memory_qword(ctx, ctx->gdtr_base + desc_off + 8);
            if (cpu_has_exception(ctx)) return;
            const bool is_sys = ((lo >> 44) & 1ULL) == 0;
            const uint8_t dtype = (uint8_t)((lo >> 40) & 0xFULL);
            const bool present = ((lo >> 47) & 1ULL) != 0;
            if (!is_sys || (dtype != 0x9u && dtype != 0xBu)) { raise_gp_ctx(ctx, sel & 0xFFFCu); return; }
            if (!present) { raise_np_ctx(ctx, sel & 0xFFFCu); return; }
            const uint64_t base = ((lo >> 16) & 0xFFFFFFULL) |
                                  (((lo >> 56) & 0xFFULL) << 24) |
                                  ((hi & 0xFFFFFFFFULL) << 32);
            if (cpu_is_64bit_code(ctx) && !cpu_is_canonical_address(base)) {
                raise_gp_ctx(ctx, sel & 0xFFFCu);
                return;
            }
            ctx->tr_selector = sel;
            ctx->tr_base = base;
            uint32_t raw_lim = (uint32_t)((lo & 0xFFFFULL) | (((lo >> 48) & 0xFULL) << 16));
            if ((lo & (1ULL << 55)) != 0) raw_lim = (raw_lim << 12) | 0xFFFu;
            ctx->tr_limit = raw_lim;
        }
        return;
    }
    raise_ud_ctx(ctx);
}

inline void execute_system_syscall_sysret(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset + 2 > code_size || code[offset] != 0x0F ||
        (code[offset + 1] != 0x05 && code[offset + 1] != 0x07)) {
        raise_ud_ctx(ctx);
        return;
    }
    if ((ctx->msr_efer & 1ULL) == 0ULL) { raise_ud_ctx(ctx); return; }
    const bool is_sysret = (code[offset + 1] == 0x07);
    const uint64_t next_rip = ctx->rip + (uint64_t)(offset + 2);
    ctx->last_inst_size = (int)(offset + 2);

    if (!is_sysret) { // SYSCALL (Ring 3 -> Ring 0)
        const bool from_long = ctx->cs.descriptor.long_mode;
        ctx->regs[REG_RCX] = next_rip;
        ctx->regs[REG_R11] = ctx->rflags;
        ctx->rflags = (ctx->rflags & ~ctx->msr_fmask) | 2ULL;
        ctx->cs.selector = (uint16_t)((ctx->msr_star >> 32) & 0xFFFCu);
        ctx->ss.selector = (uint16_t)(ctx->cs.selector + 8u);
        ctx->cs.descriptor.long_mode = true;
        ctx->cs.descriptor.db = false;
        ctx->cpl = 0;
        ctx->rip = from_long ? ctx->msr_lstar : ctx->msr_cstar;
        ctx->cached_mode_key_valid = 0;
    }
    else { // SYSRET (Ring 0 -> Ring 3)
        if (!cpu_is_64bit_code(ctx)) { raise_ud_ctx(ctx); return; }
        if (ctx->cpl != 0) { raise_gp_ctx(ctx, 0); return; }
        const uint64_t target_rip = ctx->rex_w ? ctx->regs[REG_RCX] : (uint64_t)(uint32_t)ctx->regs[REG_RCX];
        if (ctx->rex_w && !cpu_is_canonical_address(target_rip)) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        const uint16_t base_sel = (uint16_t)((ctx->msr_star >> 48) & 0xFFFFu);
        ctx->cs.selector = (uint16_t)((ctx->rex_w ? (base_sel + 16u) : base_sel) | 3u);
        ctx->ss.selector = (uint16_t)((base_sel + 8u) | 3u);
        ctx->cs.descriptor.long_mode = ctx->rex_w;
        ctx->cs.descriptor.db = !ctx->rex_w;
        if (!ctx->rex_w) {
            ctx->ss.descriptor.db = true;
        }
        ctx->cpl = 3;
        ctx->rflags = (ctx->regs[REG_R11] & 0x00000000003C7FD7ULL) | 2ULL;
        ctx->rip = target_rip;
        ctx->cached_mode_key_valid = 0;
    }
}

inline void execute_system_iret(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    if (!ctx->system_mode_enabled) { raise_ud_ctx(ctx); return; }
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || offset >= code_size || code[offset] != 0xCF) { raise_ud_ctx(ctx); return; }
    ctx->last_inst_size = (int)(offset + 1);

    const bool in_64bit = cpu_is_64bit_code(ctx);
    const int def_op_bytes = cpu_default_operand_size(ctx) / 8;
    const int op_bytes = (in_64bit && ctx->rex_w)
        ? 8
        : (ctx->operand_size_override ? (def_op_bytes == 2 ? 4 : 2) : def_op_bytes);
    const int stack_addr_size = get_stack_addr_size(ctx);
    const uint64_t sp = (stack_addr_size == 64) ? ctx->regs[REG_RSP]
        : ((stack_addr_size == 32) ? (uint64_t)(uint32_t)ctx->regs[REG_RSP] : (uint64_t)(uint16_t)ctx->regs[REG_RSP]);

    auto read_slot = [&](size_t slot_index) -> uint64_t {
        const uint64_t slot_off = cpu_stack_pointer_add(stack_addr_size, sp, (size_t)op_bytes * slot_index);
        const uint64_t addr = cpu_stack_linear_address(ctx, slot_off, stack_addr_size);
        if (stack_addr_size == 64 && !cpu_validate_stack_range(ctx, addr, (size_t)op_bytes)) return 0;
        if (op_bytes == 8) return read_memory_qword(ctx, addr);
        if (op_bytes == 4) return (uint64_t)read_memory_dword(ctx, addr);
        return (uint64_t)read_memory_word(ctx, addr);
    };

    const uint64_t new_rip    = read_slot(0u);
    const uint64_t new_cs     = read_slot(1u);
    const uint64_t new_rflags = read_slot(2u);
    if (cpu_has_exception(ctx)) return;

    if ((new_cs & 0xFFFCu) == 0u) {
        raise_gp_ctx(ctx, 0);
        return;
    }
    const uint8_t new_rpl = (uint8_t)(new_cs & 3u);
    if (new_rpl < ctx->cpl) {
        raise_gp_ctx(ctx, (uint32_t)(new_cs & 0xFFFCu));
        return;
    }

    const bool pops_rsp_ss = in_64bit || (new_rpl > ctx->cpl);
    uint64_t new_rsp = cpu_stack_pointer_add(stack_addr_size, sp, (size_t)op_bytes * 3u);
    uint64_t new_ss = ctx->ss.selector;
    if (pops_rsp_ss) {
        new_rsp = read_slot(3u);
        new_ss  = read_slot(4u);
        if (cpu_has_exception(ctx)) return;
        if (new_rpl == 3u && (new_ss & 0xFFFCu) == 0u) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        if ((new_ss & 3u) != new_rpl) {
            raise_gp_ctx(ctx, (uint32_t)(new_ss & 0xFFFCu));
            return;
        }
    }

    bool target_long_mode = in_64bit;
    bool target_db = !in_64bit;
    const uint8_t saved_cpl = ctx->cpl;
    if (ctx->gdtr_limit != 0 && (new_cs & 4u) == 0u) {
        const uint64_t desc_off = (uint64_t)(new_cs & 0xFFF8u);
        if (desc_off + 7ULL <= (uint64_t)ctx->gdtr_limit) {
            ctx->cpl = 0;
            const uint64_t cs_desc_raw = read_memory_qword(ctx, ctx->gdtr_base + desc_off);
            ctx->cpl = saved_cpl;
            if (cpu_has_exception(ctx)) return;
            target_long_mode = ((cs_desc_raw >> 53) & 1ULL) != 0;
            target_db = ((cs_desc_raw >> 54) & 1ULL) != 0;
            if (target_long_mode && target_db) {
                raise_gp_ctx(ctx, (uint32_t)(new_cs & 0xFFFCu));
                return;
            }
        }
    }
    if (target_long_mode && !cpu_is_canonical_address(new_rip)) {
        raise_gp_ctx(ctx, 0);
        return;
    }

    bool target_ss_db = ctx->ss.descriptor.db;
    if (pops_rsp_ss) {
        target_ss_db = !target_long_mode;
        if ((new_ss & 0xFFFCu) != 0u && ctx->gdtr_limit != 0 && (new_ss & 4u) == 0u) {
            const uint64_t ss_off = (uint64_t)(new_ss & 0xFFF8u);
            if (ss_off + 7ULL <= (uint64_t)ctx->gdtr_limit) {
                ctx->cpl = 0;
                const uint64_t ss_desc_raw = read_memory_qword(ctx, ctx->gdtr_base + ss_off);
                ctx->cpl = saved_cpl;
                if (cpu_has_exception(ctx)) return;
                target_ss_db = ((ss_desc_raw >> 54) & 1ULL) != 0;
            }
        }
    }

    uint64_t flags_mask = 0x0000000000244DD5ULL; // user-modifiable flags
    const uint8_t iopl = (uint8_t)((ctx->rflags >> 12) & 3u);
    if (ctx->cpl == 0) flags_mask |= 0x00000000001B3200ULL; // IOPL | IF | NT | RF | VM | VIF | VIP
    else if (ctx->cpl <= iopl) flags_mask |= RFLAGS_IF;
    if (op_bytes == 2) flags_mask &= 0xFFFFULL;

    ctx->rip = target_long_mode ? new_rip : (new_rip & 0xFFFFFFFFULL);
    ctx->cs.selector = (uint16_t)new_cs;
    if (pops_rsp_ss) {
        ctx->ss.selector = (uint16_t)new_ss;
        ctx->ss.descriptor.db = target_ss_db;
        ctx->regs[REG_RSP] = (op_bytes == 8) ? new_rsp : ((op_bytes == 4) ? (uint64_t)(uint32_t)new_rsp : ((ctx->regs[REG_RSP] & ~0xFFFFULL) | (new_rsp & 0xFFFFULL)));
    }
    else {
        cpu_set_stack_pointer_value(ctx, stack_addr_size, new_rsp);
    }
    ctx->rflags = (ctx->rflags & ~flags_mask) | (new_rflags & flags_mask) | 2ULL;
    ctx->cpl = new_rpl;
    ctx->cs.descriptor.long_mode = target_long_mode;
    ctx->cs.descriptor.db = target_db;
    ctx->cached_mode_key_valid = 0;
}
