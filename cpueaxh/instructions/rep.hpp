// instrusments/rep.hpp - REP/REPNE prefix implementation

uint8_t decode_rep_prefix(CPU_CONTEXT* ctx, const uint8_t* code, size_t code_size, size_t* prefix_len) {
    size_t offset = 0;
    uint8_t rep_prefix = 0;

    while (offset < code_size) {
        uint8_t prefix = code[offset];
        if (prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E ||
            prefix == 0x64 || prefix == 0x65 ||
            prefix == 0x66 || prefix == 0x67 ||
            prefix == 0xF0 ||
            cpu_try_apply_rex_prefix(ctx, prefix)) {
            offset++;
        }
        else if (prefix == 0xF2 || prefix == 0xF3) {
            rep_prefix = prefix;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else {
            break;
        }
    }

    if (prefix_len) {
        *prefix_len = offset;
    }
    return rep_prefix;
}

bool is_rep_string_opcode(uint8_t opcode) {
    return opcode == 0xA4 || opcode == 0xA5 ||
           opcode == 0xA6 || opcode == 0xA7 ||
           opcode == 0xAA || opcode == 0xAB ||
           opcode == 0xAC || opcode == 0xAD ||
           opcode == 0xAE || opcode == 0xAF;
}

uint64_t get_rep_count(CPU_CONTEXT* ctx, int address_size) {
    switch (address_size) {
    case 16: return get_reg16(ctx, REG_RCX);
    case 32: return get_reg32(ctx, REG_RCX);
    case 64: return get_reg64(ctx, REG_RCX);
    default: raise_ud_ctx(ctx); return 0;
    }
}

void set_rep_count(CPU_CONTEXT* ctx, int address_size, uint64_t value) {
    switch (address_size) {
    case 16:
        set_reg16(ctx, REG_RCX, (uint16_t)value);
        break;
    case 32:
        set_reg32(ctx, REG_RCX, (uint32_t)value);
        break;
    case 64:
        set_reg64(ctx, REG_RCX, value);
        break;
    default:
        raise_ud_ctx(ctx);
    }
}

DecodedInstruction decode_rep_target(CPU_CONTEXT* ctx, uint8_t opcode, uint8_t* code, size_t code_size) {
    switch (opcode) {
    case 0xA4:
    case 0xA5:
        return decode_movs_instruction(ctx, code, code_size);
    case 0xA6:
    case 0xA7:
        return decode_cmps_instruction(ctx, code, code_size);
    case 0xAA:
    case 0xAB:
        return decode_stos_instruction(ctx, code, code_size);
    case 0xAC:
    case 0xAD:
        return decode_lods_instruction(ctx, code, code_size);
    case 0xAE:
    case 0xAF:
        return decode_scas_instruction(ctx, code, code_size);
    default:
        raise_ud_ctx(ctx);
        return DecodedInstruction{};
    }
}

void execute_rep_iteration(CPU_CONTEXT* ctx, uint8_t opcode, uint8_t* code, size_t code_size) {
    switch (opcode) {
    case 0xA4:
    case 0xA5:
        execute_movs(ctx, code, code_size);
        break;
    case 0xA6:
    case 0xA7:
        execute_cmps(ctx, code, code_size);
        break;
    case 0xAA:
    case 0xAB:
        execute_stos(ctx, code, code_size);
        break;
    case 0xAC:
    case 0xAD:
        execute_lods(ctx, code, code_size);
        break;
    case 0xAE:
    case 0xAF:
        execute_scas(ctx, code, code_size);
        break;
    default:
        raise_ud_ctx(ctx);
    }
}

inline DecodedInstruction decode_rep_for_fast(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t prefix_len = 0;
    cpu_reset_prefix_state(ctx);
    uint8_t rep_prefix = decode_rep_prefix(ctx, code, code_size, &prefix_len);
    if (rep_prefix != 0xF2 && rep_prefix != 0xF3) {
        raise_ud_ctx(ctx);
        return DecodedInstruction{};
    }
    if (prefix_len >= code_size) {
        raise_gp_ctx(ctx, 0);
        return DecodedInstruction{};
    }
    uint8_t opcode = code[prefix_len];
    if (!is_rep_string_opcode(opcode)) {
        raise_ud_ctx(ctx);
        return DecodedInstruction{};
    }
    DecodedInstruction inst = decode_rep_target(ctx, opcode, code, code_size);
    inst.opcode = opcode;
    inst.mandatory_prefix = rep_prefix;
    return inst;
}

inline void execute_rep_iteration_with_decoded(CPU_CONTEXT* ctx, uint8_t opcode, const DecodedInstruction* inst_ptr) {
    switch (opcode) {
    case 0xA4:
    case 0xA5:
        execute_movs_with_decoded(ctx, inst_ptr);
        break;
    case 0xA6:
    case 0xA7:
        execute_cmps_with_decoded(ctx, inst_ptr);
        break;
    case 0xAA:
    case 0xAB:
        execute_stos_with_decoded(ctx, inst_ptr);
        break;
    case 0xAC:
    case 0xAD:
        execute_lods_with_decoded(ctx, inst_ptr);
        break;
    case 0xAE:
    case 0xAF:
        execute_scas_with_decoded(ctx, inst_ptr);
        break;
    default:
        raise_ud_ctx(ctx);
    }
}

// Page-bulk fast path for forward 64-bit REP MOVS (0xA4/0xA5) and REP STOS
// (0xAA/0xAB) when no memory hooks or byte-patch overlays are active.
// Chunks strictly within 4KB page boundaries and rejects overlapping forward
// MOVS (dest > src && dest - src < chunk_bytes) so RLE/LZ77 pattern copies
// and mid-copy #PF faults remain 100% architecturally exact.
inline void cpu_try_execute_rep_bulk64(
    CPU_CONTEXT* ctx,
    uint8_t opcode,
    const DecodedInstruction& inst,
    uint64_t* io_count)
{
    uint64_t count = *io_count;
    if (count < 4u ||
        (opcode != 0xA4 && opcode != 0xA5 && opcode != 0xAA && opcode != 0xAB) ||
        (ctx->rflags & RFLAGS_DF) != 0 ||
        inst.address_size != 64 ||
        !cpu_is_64bit_code(ctx) ||
        (ctx->active_hook_mask & CPU_MEM_CALLBACK_HOOKS_MASK) != 0 ||
        !ctx->mem_mgr || ctx->mem_mgr->patch_count != 0) {
        return;
    }

    const uint64_t elem_size = (uint64_t)(inst.operand_size >> 3);
    if (elem_size != 1u && elem_size != 2u && elem_size != 4u && elem_size != 8u) {
        return;
    }

    if (opcode == 0xAA || opcode == 0xAB) { // REP STOS
        const uint64_t es_base = stos_segment_base(ctx);
        const uint64_t acc_val = read_stos_accumulator(ctx, inst.operand_size);
        uint64_t rdi = ctx->regs[REG_RDI];

        while (count >= 4u) {
            const uint64_t dest_addr = es_base + rdi;
            const uint64_t dst_rem_bytes = CPUEAXH_PAGE_SIZE - (dest_addr & (CPUEAXH_PAGE_SIZE - 1));
            const uint64_t elems_in_page = dst_rem_bytes / elem_size;
            if (elems_in_page == 0) {
                execute_stos_with_decoded(ctx, &inst);
                if (cpu_has_exception(ctx)) {
                    *io_count = count;
                    return;
                }
                count--;
                ctx->regs[REG_RCX] = count;
                rdi = ctx->regs[REG_RDI];
                continue;
            }
            if (!cpu_is_canonical_address(dest_addr)) {
                break;
            }
            uint8_t* dst_host = NULL;
            if (cpu_resolve_memory_access(ctx, dest_addr, MM_PROT_WRITE, &dst_host, dest_addr, (size_t)elem_size, acc_val) != MM_ACCESS_OK) {
                cpu_clear_exception(ctx);
                break;
            }
            const uint64_t chunk_elems = (count < elems_in_page) ? count : elems_in_page;
            const size_t chunk_bytes = (size_t)(chunk_elems * elem_size);
            if (elem_size == 1u) {
                CPUEAXH_MEMSET(dst_host, (uint8_t)acc_val, chunk_bytes);
            }
            else if (acc_val == 0) {
                CPUEAXH_MEMSET(dst_host, 0, chunk_bytes);
            }
            else if (elem_size == 2u) {
                const uint16_t v = (uint16_t)acc_val;
                for (uint64_t k = 0; k < chunk_elems; ++k) CPUEAXH_MEMCPY(dst_host + k * 2u, &v, 2u);
            }
            else if (elem_size == 4u) {
                const uint32_t v = (uint32_t)acc_val;
                for (uint64_t k = 0; k < chunk_elems; ++k) CPUEAXH_MEMCPY(dst_host + k * 4u, &v, 4u);
            }
            else {
                for (uint64_t k = 0; k < chunk_elems; ++k) CPUEAXH_MEMCPY(dst_host + k * 8u, &acc_val, 8u);
            }
            mm_notify_guest_write(ctx->mem_mgr, dest_addr, chunk_bytes);
            rdi += (uint64_t)chunk_bytes;
            count -= chunk_elems;
            ctx->regs[REG_RDI] = rdi;
            ctx->regs[REG_RCX] = count;
        }
        *io_count = count;
        return;
    }

    // REP MOVS
    const int src_seg = (int)inst.immediate;
    const uint64_t src_base = movs_segment_base(ctx, src_seg);
    const uint64_t dst_base = movs_segment_base(ctx, SEG_ES);
    uint64_t rsi = ctx->regs[REG_RSI];
    uint64_t rdi = ctx->regs[REG_RDI];

    while (count >= 4u) {
        const uint64_t src_addr = src_base + rsi;
        const uint64_t dst_addr = dst_base + rdi;
        const uint64_t src_elems = (CPUEAXH_PAGE_SIZE - (src_addr & (CPUEAXH_PAGE_SIZE - 1))) / elem_size;
        const uint64_t dst_elems = (CPUEAXH_PAGE_SIZE - (dst_addr & (CPUEAXH_PAGE_SIZE - 1))) / elem_size;
        uint64_t chunk_elems = (src_elems < dst_elems) ? src_elems : dst_elems;
        if (chunk_elems == 0) {
            execute_movs_with_decoded(ctx, &inst);
            if (cpu_has_exception(ctx)) {
                *io_count = count;
                return;
            }
            count--;
            ctx->regs[REG_RCX] = count;
            rsi = ctx->regs[REG_RSI];
            rdi = ctx->regs[REG_RDI];
            continue;
        }
        if (count < chunk_elems) {
            chunk_elems = count;
        }
        const uint64_t chunk_bytes64 = chunk_elems * elem_size;
        // Reject forward overlapping RLE copies (0 < dst - src < chunk_bytes)
        if (dst_addr > src_addr && (dst_addr - src_addr) < chunk_bytes64) {
            break;
        }
        if (!cpu_is_canonical_address(src_addr) || !cpu_is_canonical_address(dst_addr)) {
            break;
        }
        uint8_t* src_host = NULL;
        uint8_t* dst_host = NULL;
        if (cpu_resolve_memory_access(ctx, src_addr, MM_PROT_READ, &src_host, src_addr, (size_t)elem_size, 0) != MM_ACCESS_OK) {
            cpu_clear_exception(ctx);
            break;
        }
        if (cpu_resolve_memory_access(ctx, dst_addr, MM_PROT_WRITE, &dst_host, dst_addr, (size_t)elem_size, 0) != MM_ACCESS_OK) {
            cpu_clear_exception(ctx);
            break;
        }
        const size_t chunk_bytes = (size_t)chunk_bytes64;
        // Also reject physical-alias forward RLE overlap (e.g. paging aliases).
        if (dst_host > src_host && (size_t)(dst_host - src_host) < chunk_bytes) {
            break;
        }
        // Use memmove because backward-overlapping (dst < src) REP MOVS is valid
        // x86 and would be UB under memcpy (e.g. glibc AVX2 backward copy).
        CPUEAXH_MEMMOVE(dst_host, src_host, chunk_bytes);
        mm_notify_guest_write(ctx->mem_mgr, dst_addr, chunk_bytes);
        rsi += chunk_bytes64;
        rdi += chunk_bytes64;
        count -= chunk_elems;
        ctx->regs[REG_RSI] = rsi;
        ctx->regs[REG_RDI] = rdi;
        ctx->regs[REG_RCX] = count;
    }
    *io_count = count;
}

void execute_rep(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t prefix_len = 0;
    cpu_reset_prefix_state(ctx);
    uint8_t rep_prefix = decode_rep_prefix(ctx, code, code_size, &prefix_len);
    if (cpu_has_exception(ctx)) {
        return;
    }
    if (rep_prefix != 0xF2 && rep_prefix != 0xF3) {
        raise_ud_ctx(ctx);
        return;
    }

    if (prefix_len >= code_size) {
        raise_gp_ctx(ctx, 0);
        return;
    }

    uint8_t opcode = code[prefix_len];
    if (!is_rep_string_opcode(opcode)) {
        raise_ud_ctx(ctx);
        return;
    }

    DecodedInstruction inst = decode_rep_target(ctx, opcode, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    uint64_t count = get_rep_count(ctx, inst.address_size);
    if (count == 0) {
        return;
    }

    cpu_try_execute_rep_bulk64(ctx, opcode, inst, &count);
    if (cpu_has_exception(ctx) || count == 0) {
        return;
    }

    bool conditional_scan = (opcode == 0xA6 || opcode == 0xA7 || opcode == 0xAE || opcode == 0xAF);

    while (count != 0) {
        execute_rep_iteration_with_decoded(ctx, opcode, &inst);
        if (cpu_has_exception(ctx)) {
            return;
        }

        count--;
        set_rep_count(ctx, inst.address_size, count);
        if (count == 0) {
            break;
        }

        if (conditional_scan) {
            bool zf = (ctx->rflags & RFLAGS_ZF) != 0;
            if (rep_prefix == 0xF3) {
                if (!zf) {
                    break;
                }
            }
            else {
                if (zf) {
                    break;
                }
            }
        }
    }
}

inline void execute_rep_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;

    const DecodedInstruction& inst = dec->cached;
    const uint8_t opcode = (uint8_t)inst.opcode;
    const uint8_t rep_prefix = inst.mandatory_prefix;
    if (rep_prefix != 0xF2 && rep_prefix != 0xF3) {
        raise_ud_ctx(ctx);
        return;
    }

    uint64_t count = get_rep_count(ctx, inst.address_size);
    if (count == 0) {
        return;
    }

    cpu_try_execute_rep_bulk64(ctx, opcode, inst, &count);
    if (cpu_has_exception(ctx) || count == 0) {
        return;
    }

    const bool conditional_scan = (opcode == 0xA6 || opcode == 0xA7 || opcode == 0xAE || opcode == 0xAF);

    while (count != 0) {
        execute_rep_iteration_with_decoded(ctx, opcode, &inst);
        if (cpu_has_exception(ctx)) {
            return;
        }

        count--;
        set_rep_count(ctx, inst.address_size, count);
        if (count == 0) {
            break;
        }

        if (conditional_scan) {
            const bool zf = (ctx->rflags & RFLAGS_ZF) != 0;
            if (rep_prefix == 0xF3) {
                if (!zf) {
                    break;
                }
            }
            else {
                if (zf) {
                    break;
                }
            }
        }
    }
}
