// instrusments/cpuid.hpp - CPUID instruction implementation

struct CPUID_CACHE_ENTRY {
    bool valid;
    uint32_t leaf;
    uint32_t subleaf;
    int values[4];
};

static CPUID_CACHE_ENTRY g_cpuid_cache[64] = {};

static void copy_cpuid_values(int dst[4], const int src[4]) {
    for (int index = 0; index < 4; index++) {
        dst[index] = src[index];
    }
}

static void cpu_query_cpuid(int out[4], uint32_t leaf, uint32_t subleaf) {
    for (int index = 0; index < (int)(sizeof(g_cpuid_cache) / sizeof(g_cpuid_cache[0])); index++) {
        if (!g_cpuid_cache[index].valid) {
            continue;
        }
        if (g_cpuid_cache[index].leaf == leaf && g_cpuid_cache[index].subleaf == subleaf) {
            copy_cpuid_values(out, g_cpuid_cache[index].values);
            return;
        }
    }

    int values[4] = {};
    cpueaxh_host_cpuidex(values, (int)leaf, (int)subleaf);

    for (int index = 0; index < (int)(sizeof(g_cpuid_cache) / sizeof(g_cpuid_cache[0])); index++) {
        if (g_cpuid_cache[index].valid) {
            continue;
        }
        g_cpuid_cache[index].valid = true;
        g_cpuid_cache[index].leaf = leaf;
        g_cpuid_cache[index].subleaf = subleaf;
        copy_cpuid_values(g_cpuid_cache[index].values, values);
        break;
    }

    copy_cpuid_values(out, values);
}

DecodedInstruction decode_cpuid_instruction(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = {};
    size_t offset = 0;
    bool has_lock_prefix = false;

    ctx->rex_present = false;
    ctx->rex_w = false;
    ctx->rex_r = false;
    ctx->rex_x = false;
    ctx->rex_b = false;
    ctx->operand_size_override = false;
    ctx->address_size_override = false;

    while (offset < code_size) {
        uint8_t prefix = code[offset];
        if (prefix == 0x66) {
            ctx->operand_size_override = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (prefix == 0x67) {
            ctx->address_size_override = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (cpu_try_apply_rex_prefix(ctx, prefix)) {
            offset++;
        }
        else if (prefix == 0xF0) {
            has_lock_prefix = true;
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else if (prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E ||
                 prefix == 0x64 || prefix == 0x65 || prefix == 0xF2 || prefix == 0xF3) {
            cpu_clear_rex_prefix(ctx); offset++;
        }
        else {
            break;
        }
    }

    if (offset + 2 > code_size) {
        raise_gp_ctx(ctx, 0);
return inst;
    }

    if (code[offset++] != 0x0F) {
        raise_ud_ctx(ctx);
    }

    inst.opcode = code[offset++];
    if (inst.opcode != 0xA2) {
        raise_ud_ctx(ctx);
    }

    if (has_lock_prefix) {
        raise_ud_ctx(ctx);
    }

    inst.inst_size = (int)offset;
    finalize_rip_relative_address(ctx, &inst, (int)offset);
    ctx->last_inst_size = (int)offset;
    return inst;
}

inline uint64_t cpu_guest_supported_xcr0() {
    int leaf1[4] = {};
    cpu_query_cpuid(leaf1, 1, 0);
    if ((leaf1[2] & ((1 << 26) | (1 << 27))) != ((1 << 26) | (1 << 27))) {
        return 0x3ULL;
    }
    return cpueaxh_host_xgetbv(0) & 0x7ULL;
}

inline void execute_cpuid_with_decoded(CPU_CONTEXT* ctx, const DecodedInstruction* /*inst_ptr*/) {
    int cpu_info[4] = {};
    const uint32_t leaf = get_reg32(ctx, REG_RAX);
    const uint32_t subleaf = get_reg32(ctx, REG_RCX);
    cpu_query_cpuid(cpu_info, leaf, subleaf);

    if (leaf == 1u) {
        // Hide MONITOR/MWAIT (bit 3), VMX (bit 5), and SMX (bit 6); mirror CR4.OSXSAVE into ECX[27].
        cpu_info[2] &= ~((1 << 3) | (1 << 5) | (1 << 6));
        if ((cpu_info[2] & (1 << 26)) != 0 && (ctx->control_regs[REG_CR4] & (1ULL << 18)) != 0) {
            cpu_info[2] |= (1 << 27);
        }
        else {
            cpu_info[2] &= ~(1 << 27);
        }
    }
    else if (leaf == 7u) {
        if (subleaf == 0u) {
            // Expose only extensions fully implemented in cpueaxh so guest CRT/libc/crypto
            // auto-dispatchers never branch into unimplemented AVX-512 ZMM16..31, AVX-VNNI,
            // AMX, PKU/OSPKE, TSX, GFNI, or CET-SS instructions.
            const uint32_t kLeaf7EbxMask =
                (1u << 0)  | // FSGSBASE
                (1u << 3)  | // BMI1
                (1u << 5)  | // AVX2
                (1u << 7)  | // SMEP
                (1u << 8)  | // BMI2
                (1u << 9)  | // ERMS
                (1u << 13) | // FPU CS/DS deprecated
                (1u << 18) | // RDSEED
                (1u << 19) | // ADX
                (1u << 23) | // CLFLUSHOPT
                (1u << 24) | // CLWB
                (1u << 29);  // SHA (SHA-1 & SHA-256)
            const uint32_t kLeaf7EcxMask =
                (1u << 0)  | // PREFETCHWT1
                (1u << 9)  | // VAES (128/256-bit VEX)
                (1u << 10) | // VPCLMULQDQ (128/256-bit VEX)
                (1u << 22);  // RDPID
            const uint32_t kLeaf7EdxMask =
                (1u << 4)  | // FSRM
                (1u << 20);  // CET_IBT (ENDBR32/ENDBR64)
            cpu_info[0] = 0; // max subleaf = 0 (hides 7.1 AVX-VNNI / AVX10 / AMX-FP16 / SHA512)
            cpu_info[1] = (int)((uint32_t)cpu_info[1] & kLeaf7EbxMask);
            if ((ctx->control_regs[REG_CR4] & (1ULL << 16)) == 0) {
                cpu_info[1] &= ~(1 << 0);
            }
            cpu_info[2] = (int)((uint32_t)cpu_info[2] & kLeaf7EcxMask);
            cpu_info[3] = (int)((uint32_t)cpu_info[3] & kLeaf7EdxMask);
        }
        else {
            cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
        }
    }
    else if (leaf == 0x0Du) {
        const uint64_t supp_xcr0 = cpu_guest_supported_xcr0();
        const bool osxsave = (ctx->control_regs[REG_CR4] & (1ULL << 18)) != 0;
        const int active_bytes = (osxsave && (supp_xcr0 & 0x4ULL) != 0) ? 0x340 : 0x240;
        const int max_bytes    = ((supp_xcr0 & 0x4ULL) != 0) ? 0x340 : 0x240;
        if (subleaf == 0u) {
            cpu_info[0] = (int)(supp_xcr0 & 0x7ULL);
            cpu_info[1] = active_bytes;
            cpu_info[2] = max_bytes;
            cpu_info[3] = 0;
        }
        else if (subleaf == 1u) {
            // Expose XSAVEOPT (bit 0), XSAVEC (bit 1), XGETBV_ECX1 (bit 2); hide XSAVES/XFD.
            cpu_info[0] &= 0x7;
            cpu_info[1] = ((cpu_info[0] & 0x2) != 0) ? active_bytes : 0;
            cpu_info[2] = 0;
            cpu_info[3] = 0;
        }
        else if (subleaf == 2u && (supp_xcr0 & 0x4ULL) != 0) {
            cpu_info[0] = 0x100; // YMM_Hi128 size = 256B
            cpu_info[1] = 0x240; // YMM_Hi128 standard offset = 576B
            cpu_info[2] = 0;
            cpu_info[3] = 0;
        }
        else {
            cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
        }
    }
    else if (leaf == 0x1Du || leaf == 0x1Eu || leaf == 0x24u) {
        // Hide AMX Tile/TMUL and AVX10 leaves
        cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
    }
    else if (leaf == 0x80000001u) {
        // Keep LAHF_LM (0), ABM/LZCNT (5), 3DNOWPREFETCH/PREFETCHW (8); hide AMD SSE4a/XOP/FMA4/TBM/SVM.
        const uint32_t kExt1EcxMask = (1u << 0) | (1u << 5) | (1u << 8);
        cpu_info[2] = (int)((uint32_t)cpu_info[2] & kExt1EcxMask);
        cpu_info[3] = (int)((uint32_t)cpu_info[3] & ~0xC0000000u); // hide 3DNow!
    }

    set_reg32(ctx, REG_RAX, (uint32_t)cpu_info[0]);
    set_reg32(ctx, REG_RBX, (uint32_t)cpu_info[1]);
    set_reg32(ctx, REG_RCX, (uint32_t)cpu_info[2]);
    set_reg32(ctx, REG_RDX, (uint32_t)cpu_info[3]);
}

void execute_cpuid(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    DecodedInstruction inst = decode_cpuid_instruction(ctx, code, code_size);
    if (cpu_has_exception(ctx)) {
        return;
    }
    execute_cpuid_with_decoded(ctx, &inst);
}

inline void execute_cpuid_fast(CPU_CONTEXT* ctx, const DecodedInst* dec) {
    decoded_inst_apply_prefix(ctx, dec);
    ctx->last_inst_size = dec->length;
    execute_cpuid_with_decoded(ctx, &dec->cached);
}
