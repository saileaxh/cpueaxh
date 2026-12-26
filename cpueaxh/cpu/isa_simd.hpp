// cpu/isa_simd.hpp - Unified Lane-Parameterized Vector Kernel Engine for
// VEX FMA3 (128/256-bit) and EVEX AVX-512 (128/256/512-bit with opmask k1..k7,
// {z} zeroing-masking, and {1toN} broadcast).
//
// Zero CRT math dependencies, zero host SIMD register clobbering, 100% shared
// between user-mode (cpueaxh) and Windows kernel-mode (kcpueaxh).

#pragma once

// Included from cpueaxh_internal.hpp after def.h, memory.hpp, helper.hpp,
// and isa_scalar.hpp.

// ============================================================================
// 1. Unified 128/256/512-bit Vector Register & Memory Helpers
// ============================================================================

inline void isa_vec_read_reg(const CPU_CONTEXT* ctx, int reg, int bits, uint8_t out[64]) {
    const int r = reg & 15;
    CPUEAXH_MEMCPY(out + 0, &ctx->xmm[r], 16);
    if (bits >= 256) {
        CPUEAXH_MEMCPY(out + 16, &ctx->ymm_upper[r], 16);
    }
    if (bits >= 512) {
        CPUEAXH_MEMCPY(out + 32, &ctx->zmm_upper[r].lower, 16);
        CPUEAXH_MEMCPY(out + 48, &ctx->zmm_upper[r].upper, 16);
    }
}

inline void isa_vec_write_reg(CPU_CONTEXT* ctx, int reg, int bits, const uint8_t in[64], bool zero_upper) {
    const int r = reg & 15;
    CPUEAXH_MEMCPY(&ctx->xmm[r], in + 0, 16);
    if (bits >= 256) {
        CPUEAXH_MEMCPY(&ctx->ymm_upper[r], in + 16, 16);
    }
    else if (zero_upper) {
        ctx->ymm_upper[r].low = 0;
        ctx->ymm_upper[r].high = 0;
    }
    if (bits >= 512) {
        CPUEAXH_MEMCPY(&ctx->zmm_upper[r].lower, in + 32, 16);
        CPUEAXH_MEMCPY(&ctx->zmm_upper[r].upper, in + 48, 16);
    }
    else if (zero_upper) {
        ctx->zmm_upper[r].lower.low = 0;
        ctx->zmm_upper[r].lower.high = 0;
        ctx->zmm_upper[r].upper.low = 0;
        ctx->zmm_upper[r].upper.high = 0;
    }
}

inline bool isa_vec_read_mem(CPU_CONTEXT* ctx, uint64_t addr, size_t bytes, uint8_t out[64]) {
    for (size_t i = 0; i < bytes; i += 8) {
        const size_t rem = bytes - i;
        if (rem >= 8) {
            const uint64_t q = read_memory_qword(ctx, addr + i);
            if (cpu_has_exception(ctx)) return false;
            CPUEAXH_MEMCPY(out + i, &q, 8);
        }
        else if (rem >= 4) {
            const uint32_t d = read_memory_dword(ctx, addr + i);
            if (cpu_has_exception(ctx)) return false;
            CPUEAXH_MEMCPY(out + i, &d, 4);
        }
        else {
            for (size_t b = 0; b < rem; ++b) {
                out[i + b] = read_memory_byte(ctx, addr + i + b);
                if (cpu_has_exception(ctx)) return false;
            }
        }
    }
    return true;
}

inline bool isa_vec_masked_read_mem(CPU_CONTEXT* ctx, uint64_t addr, size_t elem, size_t lanes, uint64_t opmask, bool broadcast, uint8_t out[64]) {
    const uint64_t full_mask = (lanes >= 64u) ? 0xFFFFFFFFFFFFFFFFULL : ((1ULL << lanes) - 1ULL);
    const uint64_t eff_mask = opmask & full_mask;
    if (eff_mask == 0ULL) {
        return true;
    }
    if (broadcast) {
        uint8_t scalar[8] = {};
        if (!isa_vec_read_mem(ctx, addr, elem, scalar)) return false;
        for (size_t i = 0; i < lanes; ++i) {
            CPUEAXH_MEMCPY(out + i * elem, scalar, elem);
        }
        return true;
    }
    if (eff_mask == full_mask) {
        return isa_vec_read_mem(ctx, addr, lanes * elem, out);
    }
    for (size_t i = 0; i < lanes; ++i) {
        if ((eff_mask >> i) & 1ULL) {
            if (!isa_vec_read_mem(ctx, addr + i * elem, elem, out + i * elem)) return false;
        }
    }
    return true;
}

inline bool isa_vec_write_mem(CPU_CONTEXT* ctx, uint64_t addr, size_t bytes, const uint8_t in[64]) {
    if (bytes == 0) return true;
    uint64_t hook_val = 0;
    const size_t copy_n = bytes < 8 ? bytes : 8;
    CPUEAXH_MEMCPY(&hook_val, in, copy_n);
    cpu_write_linear_bytes(ctx, addr, in, bytes, hook_val);
    return !cpu_has_exception(ctx);
}

inline bool isa_vec_masked_write_mem(CPU_CONTEXT* ctx, uint64_t base_addr, size_t elem, size_t lanes, uint64_t active_mask, const uint8_t src_buf[64]) {
    bool elem_mask[16] = {};
    uint64_t elem_vals[16] = {};
    uint8_t* byte_ptrs[64] = {};
    bool any_active = false;
    for (size_t i = 0; i < lanes; ++i) {
        if ((active_mask >> i) & 1ULL) {
            elem_mask[i] = true;
            CPUEAXH_MEMCPY(&elem_vals[i], src_buf + i * elem, elem);
            any_active = true;
        }
    }
    if (!any_active) return true;
    if (!cpu_resolve_masked_write_element_ptrs(ctx, base_addr, elem_mask, elem_vals, lanes, elem, byte_ptrs)) {
        return false;
    }
    const uint64_t pre_tlb = ctx->mem_mgr ? ctx->mem_mgr->tlb_generation : 0ULL;
    if (cpu_has_hook_type(ctx, CPUEAXH_HOOK_MEM_WRITE)) {
        for (size_t i = 0; i < lanes; ++i) {
            if (elem_mask[i]) {
                cpu_notify_memory_hook(ctx, CPUEAXH_HOOK_MEM_WRITE, base_addr + (uint64_t)(i * elem), elem, elem_vals[i]);
                if (cpu_has_exception(ctx)) return false;
            }
        }
        if (ctx->mem_mgr && ctx->mem_mgr->tlb_generation != pre_tlb) {
            if (!cpu_resolve_masked_write_element_ptrs(ctx, base_addr, elem_mask, elem_vals, lanes, elem, byte_ptrs)) {
                return false;
            }
        }
    }
    for (size_t i = 0; i < lanes; ++i) {
        if (!elem_mask[i]) continue;
        const uint8_t* src_p = src_buf + i * elem;
        for (size_t b = 0; b < elem; ++b) {
            *byte_ptrs[i * elem + b] = src_p[b];
        }
        if (ctx->mem_mgr) {
            mm_notify_guest_write(ctx->mem_mgr, base_addr + (uint64_t)(i * elem), elem);
        }
    }
    return true;
}

// ============================================================================
// 2. Kernel-Safe IEEE-754 FMA Helpers (Zero CRT Dependencies)
// ============================================================================

inline float isa_fma_f32(float a, float b, float c) {
    // IEEE-754 binary64 has 53-bit significand (> 2*24 + 1 = 49), so computing
    // (double)a * (double)b + (double)c and rounding once to float is exact
    // for all finite single-precision inputs without calling CRT fmaf().
    return (float)((double)a * (double)b + (double)c);
}

inline double isa_fma_f64(double a, double b, double c) {
    // Dekker split two-product for kernel-safe double FMA without CRT fma().
    // Falls back to standard IEEE (a * b + c) if inputs or split overflow.
    const double prod = a * b;
    if (!(prod == prod) || prod - prod != 0.0 || !(c == c) || c - c != 0.0) {
        return prod + c;
    }
    const double kSplit = 134217729.0; // 2^27 + 1
    const double pa = kSplit * a;
    const double a_hi = pa - (pa - a);
    const double a_lo = a - a_hi;
    const double pb = kSplit * b;
    const double b_hi = pb - (pb - b);
    const double b_lo = b - b_hi;
    const double err = ((a_hi * b_hi - prod) + a_hi * b_lo + a_lo * b_hi) + a_lo * b_lo;
    if (!(err == err) || err - err != 0.0) {
        return prod + c;
    }
    const double s = prod + c;
    const double v = s - prod;
    const double e = (prod - (s - v)) + (c - v);
    if (!(e == e) || e - e != 0.0) {
        return s;
    }
    return s + (e + err);
}

template <typename T>
inline T isa_fma_lane(T a, T b, T c);

template <>
inline float isa_fma_lane<float>(float a, float b, float c) {
    return isa_fma_f32(a, b, c);
}

template <>
inline double isa_fma_lane<double>(double a, double b, double c) {
    return isa_fma_f64(a, b, c);
}

// ============================================================================
// 3. Generic Lane-Parameterized Binary & Ternary Vector Templates
// ============================================================================

template <typename LaneT, typename Fn>
inline void isa_exec_vec_binary_lane(CPU_CONTEXT* ctx,
                                     int dst_reg,
                                     int src1_reg,
                                     uint8_t modrm,
                                     uint64_t mem_addr,
                                     int bits,
                                     uint64_t opmask,
                                     bool zeroing,
                                     bool broadcast,
                                     bool zero_upper,
                                     Fn fn) {
    const size_t bytes = (size_t)(bits / 8);
    const size_t lanes = bytes / sizeof(LaneT);

    uint8_t s1[64] = {};
    uint8_t s2[64] = {};
    uint8_t old_dst[64] = {};
    uint8_t res[64] = {};

    isa_vec_read_reg(ctx, src1_reg, bits, s1);
    if (!zeroing && opmask != 0xFFFFFFFFFFFFFFFFULL) {
        isa_vec_read_reg(ctx, dst_reg, bits, old_dst);
    }

    if (((modrm >> 6) & 0x03u) == 3u) {
        isa_vec_read_reg(ctx, isa_rm_index(ctx, modrm), bits, s2);
    }
    else {
        if (!isa_vec_masked_read_mem(ctx, mem_addr, sizeof(LaneT), lanes, opmask, broadcast, s2)) return;
    }

    for (size_t i = 0; i < lanes; ++i) {
        const bool active = ((opmask >> i) & 1ULL) != 0;
        LaneT out_lane = {};
        if (active) {
            LaneT a = {}, b = {};
            CPUEAXH_MEMCPY(&a, s1 + i * sizeof(LaneT), sizeof(LaneT));
            CPUEAXH_MEMCPY(&b, s2 + i * sizeof(LaneT), sizeof(LaneT));
            out_lane = fn(a, b, i);
        }
        else if (!zeroing) {
            CPUEAXH_MEMCPY(&out_lane, old_dst + i * sizeof(LaneT), sizeof(LaneT));
        }
        CPUEAXH_MEMCPY(res + i * sizeof(LaneT), &out_lane, sizeof(LaneT));
    }

    isa_vec_write_reg(ctx, dst_reg, bits, res, zero_upper);
}

enum IsaFmaKind : uint8_t {
    ISA_FMA_MADD    = 0, //  a * b + c
    ISA_FMA_MSUB    = 1, //  a * b - c
    ISA_FMA_NMADD   = 2, // -a * b + c
    ISA_FMA_NMSUB   = 3, // -a * b - c
    ISA_FMA_MADDSUB = 4, // odd: +c, even: -c
    ISA_FMA_MSUBADD = 5, // odd: -c, even: +c
};

enum IsaFmaOrder : uint8_t {
    ISA_FMA_132 = 0, // a = op1(dst), b = op3(rm),  c = op2(vvvv)
    ISA_FMA_213 = 1, // a = op2(vvvv), b = op1(dst), c = op3(rm)
    ISA_FMA_231 = 2, // a = op2(vvvv), b = op3(rm),  c = op1(dst)
};

template <typename LaneT>
inline LaneT isa_eval_fma_lane(IsaFmaKind kind, LaneT a, LaneT b, LaneT c, size_t lane_idx) {
    switch (kind) {
    case ISA_FMA_MADD:    return isa_fma_lane<LaneT>(a, b, c);
    case ISA_FMA_MSUB:    return isa_fma_lane<LaneT>(a, b, -c);
    case ISA_FMA_NMADD:   return isa_fma_lane<LaneT>(-a, b, c);
    case ISA_FMA_NMSUB:   return isa_fma_lane<LaneT>(-a, b, -c);
    case ISA_FMA_MADDSUB: return isa_fma_lane<LaneT>(a, b, (lane_idx & 1u) ? c : -c);
    case ISA_FMA_MSUBADD: return isa_fma_lane<LaneT>(a, b, (lane_idx & 1u) ? -c : c);
    default:              return c;
    }
}

template <typename LaneT>
inline void isa_exec_fma_packed(CPU_CONTEXT* ctx,
                                int dst_reg,
                                int vvvv_reg,
                                uint8_t modrm,
                                uint64_t mem_addr,
                                int bits,
                                IsaFmaKind kind,
                                IsaFmaOrder order,
                                uint64_t opmask,
                                bool zeroing,
                                bool broadcast) {
    const size_t bytes = (size_t)(bits / 8);
    const size_t lanes = bytes / sizeof(LaneT);

    uint8_t op1[64] = {};
    uint8_t op2[64] = {};
    uint8_t op3[64] = {};
    uint8_t res[64] = {};

    isa_vec_read_reg(ctx, dst_reg, bits, op1);
    isa_vec_read_reg(ctx, vvvv_reg, bits, op2);

    if (((modrm >> 6) & 0x03u) == 3u) {
        isa_vec_read_reg(ctx, isa_rm_index(ctx, modrm), bits, op3);
    }
    else {
        if (!isa_vec_masked_read_mem(ctx, mem_addr, sizeof(LaneT), lanes, opmask, broadcast, op3)) return;
    }

    unsigned int old_rm = _MM_GET_ROUNDING_MODE();
    unsigned int new_rm = _MM_ROUND_NEAREST;
    switch ((ctx->mxcsr >> 13) & 0x03u) {
    case 1u: new_rm = _MM_ROUND_DOWN; break;
    case 2u: new_rm = _MM_ROUND_UP; break;
    case 3u: new_rm = _MM_ROUND_TOWARD_ZERO; break;
    default: new_rm = _MM_ROUND_NEAREST; break;
    }
    _MM_SET_ROUNDING_MODE(new_rm);

    for (size_t i = 0; i < lanes; ++i) {
        const bool active = ((opmask >> i) & 1ULL) != 0;
        LaneT out_lane = {};
        if (active) {
            LaneT v1 = {}, v2 = {}, v3 = {};
            CPUEAXH_MEMCPY(&v1, op1 + i * sizeof(LaneT), sizeof(LaneT));
            CPUEAXH_MEMCPY(&v2, op2 + i * sizeof(LaneT), sizeof(LaneT));
            CPUEAXH_MEMCPY(&v3, op3 + i * sizeof(LaneT), sizeof(LaneT));
            LaneT a = (order == ISA_FMA_132) ? v1 : v2;
            LaneT b = (order == ISA_FMA_213) ? v1 : v3;
            LaneT c = (order == ISA_FMA_132) ? v2 : (order == ISA_FMA_213) ? v3 : v1;
            out_lane = isa_eval_fma_lane<LaneT>(kind, a, b, c, i);
        }
        else if (!zeroing) {
            CPUEAXH_MEMCPY(&out_lane, op1 + i * sizeof(LaneT), sizeof(LaneT));
        }
        CPUEAXH_MEMCPY(res + i * sizeof(LaneT), &out_lane, sizeof(LaneT));
    }

    _MM_SET_ROUNDING_MODE(old_rm);
    isa_vec_write_reg(ctx, dst_reg, bits, res, true);
}

template <typename LaneT>
inline void isa_exec_fma_scalar(CPU_CONTEXT* ctx,
                                int dst_reg,
                                int vvvv_reg,
                                uint8_t modrm,
                                uint64_t mem_addr,
                                IsaFmaKind kind,
                                IsaFmaOrder order,
                                uint64_t opmask,
                                bool zeroing) {
    uint8_t op1[64] = {};
    uint8_t op2[64] = {};
    isa_vec_read_reg(ctx, dst_reg, 128, op1);
    isa_vec_read_reg(ctx, vvvv_reg, 128, op2);

    LaneT v3 = {};
    if (((modrm >> 6) & 0x03u) == 3u) {
        uint8_t tmp[64] = {};
        isa_vec_read_reg(ctx, isa_rm_index(ctx, modrm), 128, tmp);
        CPUEAXH_MEMCPY(&v3, tmp, sizeof(LaneT));
    }
    else if (opmask & 1ULL) {
        if (!isa_vec_read_mem(ctx, mem_addr, sizeof(LaneT), reinterpret_cast<uint8_t*>(&v3))) return;
    }

    LaneT v1 = {}, v2 = {};
    CPUEAXH_MEMCPY(&v1, op1, sizeof(LaneT));
    CPUEAXH_MEMCPY(&v2, op2, sizeof(LaneT));

    unsigned int old_rm = _MM_GET_ROUNDING_MODE();
    unsigned int new_rm = _MM_ROUND_NEAREST;
    switch ((ctx->mxcsr >> 13) & 0x03u) {
    case 1u: new_rm = _MM_ROUND_DOWN; break;
    case 2u: new_rm = _MM_ROUND_UP; break;
    case 3u: new_rm = _MM_ROUND_TOWARD_ZERO; break;
    default: new_rm = _MM_ROUND_NEAREST; break;
    }
    _MM_SET_ROUNDING_MODE(new_rm);

    LaneT out_lane = {};
    if (opmask & 1ULL) {
        LaneT a = (order == ISA_FMA_132) ? v1 : v2;
        LaneT b = (order == ISA_FMA_213) ? v1 : v3;
        LaneT c = (order == ISA_FMA_132) ? v2 : (order == ISA_FMA_213) ? v3 : v1;
        out_lane = isa_eval_fma_lane<LaneT>(kind, a, b, c, 0);
    }
    else if (!zeroing) {
        out_lane = v1;
    }
    _MM_SET_ROUNDING_MODE(old_rm);
    CPUEAXH_MEMCPY(op1, &out_lane, sizeof(LaneT));
    isa_vec_write_reg(ctx, dst_reg, 128, op1, true);
}

inline bool isa_decode_fma_opcode(uint8_t opc, IsaFmaKind* out_kind, IsaFmaOrder* out_order, bool* out_scalar) {
    *out_scalar = false;
    switch (opc) {
    case 0x96: *out_kind = ISA_FMA_MADDSUB; *out_order = ISA_FMA_132; return true;
    case 0x97: *out_kind = ISA_FMA_MSUBADD; *out_order = ISA_FMA_132; return true;
    case 0x98: *out_kind = ISA_FMA_MADD;    *out_order = ISA_FMA_132; return true;
    case 0x99: *out_kind = ISA_FMA_MADD;    *out_order = ISA_FMA_132; *out_scalar = true; return true;
    case 0x9A: *out_kind = ISA_FMA_MSUB;    *out_order = ISA_FMA_132; return true;
    case 0x9B: *out_kind = ISA_FMA_MSUB;    *out_order = ISA_FMA_132; *out_scalar = true; return true;
    case 0x9C: *out_kind = ISA_FMA_NMADD;   *out_order = ISA_FMA_132; return true;
    case 0x9D: *out_kind = ISA_FMA_NMADD;   *out_order = ISA_FMA_132; *out_scalar = true; return true;
    case 0x9E: *out_kind = ISA_FMA_NMSUB;   *out_order = ISA_FMA_132; return true;
    case 0x9F: *out_kind = ISA_FMA_NMSUB;   *out_order = ISA_FMA_132; *out_scalar = true; return true;

    case 0xA6: *out_kind = ISA_FMA_MADDSUB; *out_order = ISA_FMA_213; return true;
    case 0xA7: *out_kind = ISA_FMA_MSUBADD; *out_order = ISA_FMA_213; return true;
    case 0xA8: *out_kind = ISA_FMA_MADD;    *out_order = ISA_FMA_213; return true;
    case 0xA9: *out_kind = ISA_FMA_MADD;    *out_order = ISA_FMA_213; *out_scalar = true; return true;
    case 0xAA: *out_kind = ISA_FMA_MSUB;    *out_order = ISA_FMA_213; return true;
    case 0xAB: *out_kind = ISA_FMA_MSUB;    *out_order = ISA_FMA_213; *out_scalar = true; return true;
    case 0xAC: *out_kind = ISA_FMA_NMADD;   *out_order = ISA_FMA_213; return true;
    case 0xAD: *out_kind = ISA_FMA_NMADD;   *out_order = ISA_FMA_213; *out_scalar = true; return true;
    case 0xAE: *out_kind = ISA_FMA_NMSUB;   *out_order = ISA_FMA_213; return true;
    case 0xAF: *out_kind = ISA_FMA_NMSUB;   *out_order = ISA_FMA_213; *out_scalar = true; return true;

    case 0xB6: *out_kind = ISA_FMA_MADDSUB; *out_order = ISA_FMA_231; return true;
    case 0xB7: *out_kind = ISA_FMA_MSUBADD; *out_order = ISA_FMA_231; return true;
    case 0xB8: *out_kind = ISA_FMA_MADD;    *out_order = ISA_FMA_231; return true;
    case 0xB9: *out_kind = ISA_FMA_MADD;    *out_order = ISA_FMA_231; *out_scalar = true; return true;
    case 0xBA: *out_kind = ISA_FMA_MSUB;    *out_order = ISA_FMA_231; return true;
    case 0xBB: *out_kind = ISA_FMA_MSUB;    *out_order = ISA_FMA_231; *out_scalar = true; return true;
    case 0xBC: *out_kind = ISA_FMA_NMADD;   *out_order = ISA_FMA_231; return true;
    case 0xBD: *out_kind = ISA_FMA_NMADD;   *out_order = ISA_FMA_231; *out_scalar = true; return true;
    case 0xBE: *out_kind = ISA_FMA_NMSUB;   *out_order = ISA_FMA_231; return true;
    case 0xBF: *out_kind = ISA_FMA_NMSUB;   *out_order = ISA_FMA_231; *out_scalar = true; return true;
    default: return false;
    }
}

// ============================================================================
// 4. VEX FMA3 Dispatcher (C4 0F38 66 96..BF)
// ============================================================================

inline bool try_execute_vex_fma3(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t pfx_off = 0;
    int seg_ov = -1;
    bool addr_ov = false;
    cpu_scan_vex_pre_prefixes(code, code_size, &pfx_off, &seg_ov, &addr_ov);
    if (code_size < pfx_off + 5 || !cpu_is_vex_or_evex_at(ctx, code, code_size, pfx_off, 0xC4)) {
        return false;
    }
    const uint8_t b1 = code[pfx_off + 1];
    const uint8_t b2 = code[pfx_off + 2];
    const uint8_t map = b1 & 0x1Fu;
    const uint8_t pp  = b2 & 0x03u;
    const uint8_t opc = code[pfx_off + 3];
    if (map != 2u || pp != 1u) {
        return false;
    }

    IsaFmaKind kind = ISA_FMA_MADD;
    IsaFmaOrder order = ISA_FMA_132;
    bool is_scalar = false;
    if (!isa_decode_fma_opcode(opc, &kind, &order, &is_scalar)) {
        return false;
    }
    if (seg_ov >= 0) {
        ctx->segment_override = seg_ov;
    }

    const bool is64 = cpu_is_64bit_code(ctx);
    const bool W = (b2 & 0x80u) != 0;
    const bool L = (b2 & 0x04u) != 0;
    const int bits = L ? 256 : 128;
    const int raw_vvvv = (int)((~(b2 >> 3)) & 0x0Fu);
    if (!is64 && (raw_vvvv & 0x08) != 0) {
        raise_ud_ctx(ctx);
        return true;
    }
    const int vvvv = is64 ? raw_vvvv : (raw_vvvv & 0x07);

    ctx->rex_present = true;
    ctx->rex_w = W;
    ctx->rex_r = is64 && ((b1 & 0x80u) == 0);
    ctx->rex_x = is64 && ((b1 & 0x40u) == 0);
    ctx->rex_b = is64 && ((b1 & 0x20u) == 0);
    ctx->operand_size_override = false;
    ctx->address_size_override = addr_ov;

    DecodedInstruction inst = {};
    inst.opcode = opc;
    inst.address_size = cpu_decode_default_address_size(ctx);
    size_t offset = pfx_off + 4;
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
    isa_finalize_ea(ctx, &inst, offset);

    const int dst_reg = isa_reg_index(ctx, inst.modrm);
    if (is_scalar) {
        if (W) isa_exec_fma_scalar<double>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, kind, order, 0xFFFFFFFFFFFFFFFFULL, false);
        else   isa_exec_fma_scalar<float> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, kind, order, 0xFFFFFFFFFFFFFFFFULL, false);
    }
    else {
        if (W) isa_exec_fma_packed<double>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, kind, order, 0xFFFFFFFFFFFFFFFFULL, false, false);
        else   isa_exec_fma_packed<float> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, kind, order, 0xFFFFFFFFFFFFFFFFULL, false, false);
    }
    return true;
}

// ============================================================================
// 5. EVEX AVX-512 Core Vector Dispatcher (128 / 256 / 512-bit + Opmask + {z})
// ============================================================================

inline bool is_evex_core_simd_instruction(const uint8_t* code, size_t code_size) {
    if (code_size < 6 || code[0] != 0x62) {
        return false;
    }
    const uint8_t p0 = code[1];
    const uint8_t p1 = code[2];
    const uint8_t p2 = code[3];
    const uint8_t opc = code[4];
    const uint8_t map = p0 & 0x03u;
    const uint8_t pp  = p1 & 0x03u;
    if ((p0 & 0x0Cu) != 0) return false; // EVEX.P0[3:2] must be 00b
    if ((p1 & 0x04u) == 0) return false; // EVEX fixed bit must be 1
    bool is_scalar_fma = false;
    if (map == 2u && pp == 1u) {
        IsaFmaKind fk; IsaFmaOrder fo; bool sc = false;
        if (isa_decode_fma_opcode(opc, &fk, &fo, &sc) && sc) {
            is_scalar_fma = true;
        }
    }
    if ((p2 & 0x60u) == 0x60u && (p2 & 0x10u) == 0 && !is_scalar_fma) return false; // LL=11 reserved unless EVEX.b=1 or EVEX.LLIG scalar FMA3

    if (map == 1u) { // 0F
        if (pp == 0u || pp == 1u) {
            if (opc == 0x10 || opc == 0x11 || opc == 0x28 || opc == 0x29 ||
                opc == 0x58 || opc == 0x59 || opc == 0x5C || opc == 0x5D ||
                opc == 0x5E || opc == 0x5F) {
                return true;
            }
        }
        if (pp == 1u) {
            if (opc == 0x64 || opc == 0x65 || opc == 0x66 ||
                opc == 0x6F || opc == 0x74 || opc == 0x75 || opc == 0x76 || opc == 0x7F ||
                opc == 0xD4 || opc == 0xDB ||
                opc == 0xEB || opc == 0xEF || opc == 0xF8 || opc == 0xF9 ||
                opc == 0xFA || opc == 0xFB || opc == 0xFC || opc == 0xFD || opc == 0xFE) {
                return true;
            }
        }
        if (pp == 2u && (opc == 0x6F || opc == 0x7F)) { // VMOVDQU32/64
            return true;
        }
    }
    else if (map == 2u && pp == 1u) { // 0F38 66: EVEX FMA3, VPCMPEQQ/GTQ, VPCOMPRESS/VPEXPAND
        if (opc == 0x29 || opc == 0x37 || opc == 0x89 || opc == 0x8B) {
            return true;
        }
        IsaFmaKind k; IsaFmaOrder o; bool sc;
        if (isa_decode_fma_opcode(opc, &k, &o, &sc)) {
            return true;
        }
    }
    else if (map == 3u && pp == 1u && (opc == 0x1E || opc == 0x1F || opc == 0x3E || opc == 0x3F)) {
        // VPCMPD/Q/UD/UQ (1F/1E), VPCMPB/W/UB/UW (3F/3E)
        return true;
    }
    return false;
}

inline void execute_evex_core_simd(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t pfx_off = 0;
    int seg_ov = -1;
    bool addr_ov = false;
    cpu_scan_vex_pre_prefixes(code, code_size, &pfx_off, &seg_ov, &addr_ov);
    if (code_size < pfx_off + 6 || !cpu_is_vex_or_evex_at(ctx, code, code_size, pfx_off, 0x62)) {
        raise_ud_ctx(ctx);
        return;
    }
    if (seg_ov >= 0) {
        ctx->segment_override = seg_ov;
    }
    const uint8_t p0  = code[pfx_off + 1];
    const uint8_t p1  = code[pfx_off + 2];
    const uint8_t p2  = code[pfx_off + 3];
    const uint8_t opc = code[pfx_off + 4];
    const uint8_t map = p0 & 0x03u;
    const uint8_t pp  = p1 & 0x03u;
    const bool    W   = (p1 & 0x80u) != 0;
    const int     ll  = (p2 >> 5) & 0x03;
    const bool    bcast_bit = (p2 & 0x10u) != 0;
    bool is_scalar_fma_op = false;
    if (map == 2u && pp == 1u) {
        IsaFmaKind fk; IsaFmaOrder fo; bool sc = false;
        if (isa_decode_fma_opcode(opc, &fk, &fo, &sc) && sc) {
            is_scalar_fma_op = true;
        }
    }
    if (ll == 3 && !bcast_bit && !is_scalar_fma_op) {
        raise_ud_ctx(ctx);
        return;
    }
    int           bits = (ll == 0) ? 128 : (ll == 1) ? 256 : 512;
    const bool    is64 = cpu_is_64bit_code(ctx);
    const int     raw_vvvv = (int)((~(p1 >> 3)) & 0x0Fu);
    if (!is64 && (raw_vvvv & 0x08) != 0) {
        raise_ud_ctx(ctx);
        return;
    }
    const int     vvvv = is64 ? raw_vvvv : (raw_vvvv & 0x07);
    const int     k_idx = (int)(p2 & 0x07u);
    const bool    zeroing = (p2 & 0x80u) != 0;
    const bool    bcast   = (p2 & 0x10u) != 0;
    const bool is_opmask_cmp = (map == 3u && (opc == 0x1E || opc == 0x1F || opc == 0x3E || opc == 0x3F)) ||
                               (map == 1u && pp == 1u && (opc == 0x64 || opc == 0x65 || opc == 0x66 || opc == 0x74 || opc == 0x75 || opc == 0x76)) ||
                               (map == 2u && pp == 1u && (opc == 0x29 || opc == 0x37));
    if (zeroing && (k_idx == 0 || is_opmask_cmp)) {
        raise_ud_ctx(ctx);
        return;
    }
    const bool is_bw_no_bcast = (map == 3u && (opc == 0x3E || opc == 0x3F)) ||
                                (map == 1u && pp == 1u && (opc == 0x64 || opc == 0x65 || opc == 0x74 || opc == 0x75 ||
                                                           opc == 0xFC || opc == 0xFD || opc == 0xF8 || opc == 0xF9));
    if (bcast && is_bw_no_bcast) {
        raise_ud_ctx(ctx);
        return;
    }
    if ((p0 & 0x0Cu) != 0 || (p2 & 0x08u) == 0 || (is64 && (p0 & 0x10u) == 0)) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint64_t opmask = (k_idx == 0) ? 0xFFFFFFFFFFFFFFFFULL : ctx->opmask[k_idx];

    ctx->rex_present = true;
    ctx->rex_w = W;
    ctx->rex_r = is64 && ((p0 & 0x80u) == 0);
    ctx->rex_x = is64 && ((p0 & 0x40u) == 0);
    ctx->rex_b = is64 && ((p0 & 0x20u) == 0);
    ctx->operand_size_override = false;
    ctx->address_size_override = addr_ov;

    DecodedInstruction inst = {};
    inst.opcode = opc;
    inst.address_size = cpu_decode_default_address_size(ctx);
    size_t offset = pfx_off + 5;
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    const uint8_t evex_mod = (inst.modrm >> 6) & 0x03u;
    if (ll == 3 && evex_mod != 3u && !is_scalar_fma_op) {
        raise_ud_ctx(ctx);
        return;
    }
    if (is64 && evex_mod == 3u && (p0 & 0x40u) == 0) {
        raise_ud_ctx(ctx);
        return;
    }
    // Note: EVEX disp8*N scaling for compressed disp8 (mod=1):
    if (((inst.modrm >> 6) & 0x03u) == 1u) {
        const int elem_bytes = W ? 8 : 4;
        bool is_scalar_fma = false;
        if (map == 2u && pp == 1u) {
            IsaFmaKind fk; IsaFmaOrder fo;
            if (isa_decode_fma_opcode(opc, &fk, &fo, &is_scalar_fma) && !is_scalar_fma) {
                is_scalar_fma = false;
            }
        }
        const bool is_tuple1_elem = bcast || is_scalar_fma || (map == 2u && (opc == 0x89 || opc == 0x8B));
        const int scale = is_tuple1_elem ? elem_bytes : (bits / 8);
        inst.displacement = (int32_t)((int8_t)inst.displacement) * scale;
    }
    isa_finalize_ea(ctx, &inst, offset);

    const int dst_reg = isa_reg_index(ctx, inst.modrm);

    // EVEX VPCMP* -> opmask k0..k7 (map 3: 1E/1F/3E/3F; map 1: 64/65/66/74/75/76; map 2: 29/37)
    if (map == 3u && (opc == 0x1E || opc == 0x1F || opc == 0x3E || opc == 0x3F)) {
        if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; }
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return;
        isa_finalize_ea(ctx, &inst, offset);
        const uint8_t imm = (uint8_t)inst.immediate & 7u;
        const bool is_unsigned = (opc == 0x1E || opc == 0x3E);
        const size_t elem = (opc == 0x3E || opc == 0x3F) ? (W ? 2u : 1u) : (W ? 8u : 4u);
        const size_t bytes = (size_t)(bits / 8);
        const size_t lanes = bytes / elem;
        uint8_t s1[64] = {}, s2[64] = {};
        isa_vec_read_reg(ctx, vvvv, bits, s1);
        if (((inst.modrm >> 6) & 0x03u) == 3u) isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), bits, s2);
        else if (!isa_vec_masked_read_mem(ctx, inst.mem_address, elem, lanes, opmask, bcast && elem >= 4u, s2)) return;

        uint64_t km = 0;
        for (size_t i = 0; i < lanes; ++i) {
            if (((opmask >> i) & 1ULL) == 0) continue;
            uint64_t ua = 0, ub = 0;
            CPUEAXH_MEMCPY(&ua, s1 + i * elem, elem);
            CPUEAXH_MEMCPY(&ub, s2 + i * elem, elem);
            int64_t sa = (elem == 1) ? (int8_t)ua : (elem == 2) ? (int16_t)ua : (elem == 4) ? (int32_t)ua : (int64_t)ua;
            int64_t sb = (elem == 1) ? (int8_t)ub : (elem == 2) ? (int16_t)ub : (elem == 4) ? (int32_t)ub : (int64_t)ub;
            bool res = false;
            switch (imm) {
            case 0: res = (ua == ub); break;
            case 1: res = is_unsigned ? (ua < ub)  : (sa < sb);  break;
            case 2: res = is_unsigned ? (ua <= ub) : (sa <= sb); break;
            case 3: res = false; break;
            case 4: res = (ua != ub); break;
            case 5: res = is_unsigned ? (ua >= ub) : (sa >= sb); break;
            case 6: res = is_unsigned ? (ua > ub)  : (sa > sb);  break;
            case 7: res = true; break;
            }
            if (res) km |= (1ULL << i);
        }
        ctx->opmask[dst_reg & 7] = km;
        return;
    }

    if ((map == 1u && pp == 1u && (opc == 0x64 || opc == 0x65 || opc == 0x66 || opc == 0x74 || opc == 0x75 || opc == 0x76)) ||
        (map == 2u && pp == 1u && (opc == 0x29 || opc == 0x37))) {
        if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; }
        const bool is_gt = (opc == 0x64 || opc == 0x65 || opc == 0x66 || opc == 0x37);
        const size_t elem = (opc == 0x64 || opc == 0x74) ? 1u
                          : (opc == 0x65 || opc == 0x75) ? 2u
                          : (opc == 0x66 || opc == 0x76) ? 4u : 8u;
        if ((elem == 4u && W) || (elem == 8u && !W)) { raise_ud_ctx(ctx); return; }
        const size_t bytes = (size_t)(bits / 8);
        const size_t lanes = bytes / elem;
        uint8_t s1[64] = {}, s2[64] = {};
        isa_vec_read_reg(ctx, vvvv, bits, s1);
        if (((inst.modrm >> 6) & 0x03u) == 3u) isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), bits, s2);
        else if (!isa_vec_masked_read_mem(ctx, inst.mem_address, elem, lanes, opmask, bcast && elem >= 4u, s2)) return;

        uint64_t km = 0;
        for (size_t i = 0; i < lanes; ++i) {
            if (((opmask >> i) & 1ULL) == 0) continue;
            uint64_t ua = 0, ub = 0;
            CPUEAXH_MEMCPY(&ua, s1 + i * elem, elem);
            CPUEAXH_MEMCPY(&ub, s2 + i * elem, elem);
            int64_t sa = (elem == 1) ? (int8_t)ua : (elem == 2) ? (int16_t)ua : (elem == 4) ? (int32_t)ua : (int64_t)ua;
            int64_t sb = (elem == 1) ? (int8_t)ub : (elem == 2) ? (int16_t)ub : (elem == 4) ? (int32_t)ub : (int64_t)ub;
            if (is_gt ? (sa > sb) : (ua == ub)) km |= (1ULL << i);
        }
        ctx->opmask[dst_reg & 7] = km;
        return;
    }

    // EVEX VPEXPANDD/Q (0F38 66 89) & VPCOMPRESSD/Q (0F38 66 8B)
    if (map == 2u && pp == 1u && (opc == 0x89 || opc == 0x8B)) {
        if (vvvv != 0 || bcast) { raise_ud_ctx(ctx); return; }
        const size_t elem = W ? 8u : 4u;
        const size_t bytes = (size_t)(bits / 8);
        const size_t lanes = bytes / elem;
        const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;
        uint8_t src_buf[64] = {}, res_buf[64] = {};
        if (opc == 0x89) { // VPEXPANDD/Q dst, src/mem
            if (!zeroing) isa_vec_read_reg(ctx, dst_reg, bits, res_buf);
            if (!is_mem) isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), bits, src_buf);
            size_t k = 0;
            for (size_t i = 0; i < lanes; ++i) {
                if ((opmask >> i) & 1ULL) {
                    if (is_mem) {
                        if (!isa_vec_read_mem(ctx, inst.mem_address + k * elem, elem, res_buf + i * elem)) return;
                    }
                    else {
                        CPUEAXH_MEMCPY(res_buf + i * elem, src_buf + k * elem, elem);
                    }
                    ++k;
                }
            }
            isa_vec_write_reg(ctx, dst_reg, bits, res_buf, true);
        }
        else { // VPCOMPRESSD/Q dst/mem, src
            if (is_mem && zeroing) { raise_ud_ctx(ctx); return; }
            isa_vec_read_reg(ctx, dst_reg, bits, src_buf);
            if (!is_mem && !zeroing) isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), bits, res_buf);
            size_t k = 0;
            for (size_t i = 0; i < lanes; ++i) {
                if ((opmask >> i) & 1ULL) {
                    CPUEAXH_MEMCPY(res_buf + k * elem, src_buf + i * elem, elem);
                    ++k;
                }
            }
            if (is_mem) {
                if (k > 0) isa_vec_write_mem(ctx, inst.mem_address, k * elem, res_buf);
            }
            else {
                isa_vec_write_reg(ctx, isa_rm_index(ctx, inst.modrm), bits, res_buf, true);
            }
        }
        return;
    }

    // EVEX FMA3 (map 2, pp=1)
    if (map == 2u && pp == 1u) {
        IsaFmaKind kind = ISA_FMA_MADD;
        IsaFmaOrder order = ISA_FMA_132;
        bool is_scalar = false;
        if (isa_decode_fma_opcode(opc, &kind, &order, &is_scalar)) {
            const bool is_reg = ((inst.modrm >> 6) & 0x03u) == 3u;
            if (is_scalar && !is_reg && bcast) {
                raise_ud_ctx(ctx);
                return;
            }
            const bool er = is_reg && bcast;
            const int fma_bits = er ? 512 : bits;
            const uint32_t saved_mxcsr = ctx->mxcsr;
            if (er) {
                ctx->mxcsr = (ctx->mxcsr & ~(3u << 13)) | ((uint32_t)ll << 13);
            }
            if (is_scalar) {
                if (W) isa_exec_fma_scalar<double>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, kind, order, opmask, zeroing);
                else   isa_exec_fma_scalar<float> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, kind, order, opmask, zeroing);
            }
            else {
                if (W) isa_exec_fma_packed<double>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, fma_bits, kind, order, opmask, zeroing, !is_reg && bcast);
                else   isa_exec_fma_packed<float> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, fma_bits, kind, order, opmask, zeroing, !is_reg && bcast);
            }
            if (er) {
                ctx->mxcsr = saved_mxcsr;
            }
            return;
        }
    }

    // EVEX Moves: VMOVUPS/PD (10/11), VMOVAPS/PD (28/29), VMOVDQA32/64 (66 6F/7F), VMOVDQU32/64 (F3 6F/7F)
    const bool is_fp_packed_opc = (opc == 0x10 || opc == 0x11 || opc == 0x28 || opc == 0x29 ||
                                   opc == 0x58 || opc == 0x59 || opc == 0x5C || opc == 0x5D ||
                                   opc == 0x5E || opc == 0x5F);
    if (map == 1u && is_fp_packed_opc) {
        if (!((pp == 0u && !W) || (pp == 1u && W))) {
            raise_ud_ctx(ctx);
            return;
        }
    }
    if (opc == 0x10 || opc == 0x28 || opc == 0x6F) {
        if (vvvv != 0 || bcast) { raise_ud_ctx(ctx); return; }
        const size_t elem = W ? 8u : 4u;
        const size_t lanes = (size_t)(bits / 8) / elem;
        const uint64_t full_mask = (lanes >= 64u) ? 0xFFFFFFFFFFFFFFFFULL : ((1ULL << lanes) - 1ULL);
        const bool is_aligned_op = (opc == 0x28) || (opc == 0x6F && pp == 1u);
        if (is_aligned_op && ((inst.modrm >> 6) & 0x03u) != 3u &&
            (opmask & full_mask) != 0ULL &&
            (inst.mem_address & ((uint64_t)(bits / 8) - 1ULL)) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, dst_reg, inst.modrm, inst.mem_address, bits, opmask, zeroing, false, true, [](uint64_t, uint64_t b, size_t) { return b; });
        else   isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, dst_reg, inst.modrm, inst.mem_address, bits, opmask, zeroing, false, true, [](uint32_t, uint32_t b, size_t) { return b; });
        return;
    }
    if (opc == 0x11 || opc == 0x29 || opc == 0x7F) {
        if (vvvv != 0 || bcast) { raise_ud_ctx(ctx); return; }
        uint8_t src_buf[64] = {};
        isa_vec_read_reg(ctx, dst_reg, bits, src_buf);
        if (((inst.modrm >> 6) & 0x03u) == 3u) {
            const int rm_reg = isa_rm_index(ctx, inst.modrm);
            if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, rm_reg, dst_reg, (uint8_t)(0xC0u | (dst_reg & 7)), 0, bits, opmask, zeroing, false, true, [](uint64_t a, uint64_t, size_t) { return a; });
            else   isa_exec_vec_binary_lane<uint32_t>(ctx, rm_reg, dst_reg, (uint8_t)(0xC0u | (dst_reg & 7)), 0, bits, opmask, zeroing, false, true, [](uint32_t a, uint32_t, size_t) { return a; });
        }
        else {
            if (zeroing) { raise_ud_ctx(ctx); return; }
            const size_t elem = W ? 8u : 4u;
            const size_t lanes = (size_t)(bits / 8) / elem;
            const uint64_t full_mask = (lanes >= 64u) ? 0xFFFFFFFFFFFFFFFFULL : ((1ULL << lanes) - 1ULL);
            const bool is_aligned_op = (opc == 0x29) || (opc == 0x7F && pp == 1u);
            if (is_aligned_op && (opmask & full_mask) != 0ULL &&
                (inst.mem_address & ((uint64_t)(bits / 8) - 1ULL)) != 0ULL) {
                raise_gp_ctx(ctx, 0);
                return;
            }
            isa_vec_masked_write_mem(ctx, inst.mem_address, elem, lanes, opmask, src_buf);
        }
        return;
    }

    // EVEX Packed FP Arithmetic (58 ADD, 59 MUL, 5C SUB, 5D MIN, 5E DIV, 5F MAX)
    auto dispatch_fp = [&](auto op_f32, auto op_f64) {
        const bool is_reg = ((inst.modrm >> 6) & 0x03u) == 3u;
        const bool er = is_reg && bcast;
        const int fp_bits = er ? 512 : bits;
        const unsigned int old_rm = _MM_GET_ROUNDING_MODE();
        const uint32_t rc = er ? (uint32_t)ll : ((ctx->mxcsr >> 13) & 3u);
        unsigned int new_rm = _MM_ROUND_NEAREST;
        switch (rc) {
        case 1u: new_rm = _MM_ROUND_DOWN; break;
        case 2u: new_rm = _MM_ROUND_UP; break;
        case 3u: new_rm = _MM_ROUND_TOWARD_ZERO; break;
        default: new_rm = _MM_ROUND_NEAREST; break;
        }
        _MM_SET_ROUNDING_MODE(new_rm);
        if (W) isa_exec_vec_binary_lane<double>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, fp_bits, opmask, zeroing, !is_reg && bcast, true, op_f64);
        else   isa_exec_vec_binary_lane<float> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, fp_bits, opmask, zeroing, !is_reg && bcast, true, op_f32);
        _MM_SET_ROUNDING_MODE(old_rm);
    };
    switch (opc) {
    case 0x58: dispatch_fp([](float a, float b, size_t) { return a + b; }, [](double a, double b, size_t) { return a + b; }); return;
    case 0x59: dispatch_fp([](float a, float b, size_t) { return a * b; }, [](double a, double b, size_t) { return a * b; }); return;
    case 0x5C: dispatch_fp([](float a, float b, size_t) { return a - b; }, [](double a, double b, size_t) { return a - b; }); return;
    case 0x5D: dispatch_fp([](float a, float b, size_t) { return (a < b) ? a : b; }, [](double a, double b, size_t) { return (a < b) ? a : b; }); return;
    case 0x5E: dispatch_fp([](float a, float b, size_t) { return a / b; }, [](double a, double b, size_t) { return a / b; }); return;
    case 0x5F: dispatch_fp([](float a, float b, size_t) { return (a > b) ? a : b; }, [](double a, double b, size_t) { return (a > b) ? a : b; }); return;

    // EVEX Packed Integer Add/Sub/Bitwise
    case 0xFC: if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint8_t> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, false, true, [](uint8_t  a, uint8_t  b, size_t) { return (uint8_t)(a + b);  }); return;
    case 0xFD: if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint16_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, false, true, [](uint16_t a, uint16_t b, size_t) { return (uint16_t)(a + b); }); return;
    case 0xFE: if (W || (bcast && ((inst.modrm >> 6) & 0x03u) == 3u)) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint32_t a, uint32_t b, size_t) { return a + b; }); return;
    case 0xD4: if (!W || (bcast && ((inst.modrm >> 6) & 0x03u) == 3u)) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint64_t a, uint64_t b, size_t) { return a + b; }); return;
    case 0xF8: if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint8_t> (ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, false, true, [](uint8_t  a, uint8_t  b, size_t) { return (uint8_t)(a - b);  }); return;
    case 0xF9: if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint16_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, false, true, [](uint16_t a, uint16_t b, size_t) { return (uint16_t)(a - b); }); return;
    case 0xFA: if (W || (bcast && ((inst.modrm >> 6) & 0x03u) == 3u)) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint32_t a, uint32_t b, size_t) { return a - b; }); return;
    case 0xFB: if (!W || (bcast && ((inst.modrm >> 6) & 0x03u) == 3u)) { raise_ud_ctx(ctx); return; } isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint64_t a, uint64_t b, size_t) { return a - b; }); return;
    case 0xDB:
        if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; }
        if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint64_t a, uint64_t b, size_t) { return a & b; });
        else   isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint32_t a, uint32_t b, size_t) { return a & b; });
        return;
    case 0xEB:
        if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; }
        if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint64_t a, uint64_t b, size_t) { return a | b; });
        else   isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint32_t a, uint32_t b, size_t) { return a | b; });
        return;
    case 0xEF:
        if (bcast && ((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return; }
        if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint64_t a, uint64_t b, size_t) { return a ^ b; });
        else   isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, opmask, zeroing, bcast, true, [](uint32_t a, uint32_t b, size_t) { return a ^ b; });
        return;
    default:
        raise_ud_ctx(ctx);
        return;
    }
}

// ============================================================================
// 6. VEX AVX2 Extensions (Var-Shift, Broadcast, Permute, VPBLENDD, VPCLMULQDQ)
//    & AVX-512 Opmask K-Register Instructions (KMOV/KAND/KOR/KXOR/KNOT/KSHIFT)
// ============================================================================

inline bool try_execute_vex_avx2_and_kops(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t pfx_off = 0;
    int seg_ov = -1;
    bool addr_ov = false;
    cpu_scan_vex_pre_prefixes(code, code_size, &pfx_off, &seg_ov, &addr_ov);
    if (code_size < pfx_off + 4) {
        return false;
    }
    const bool is_c4 = cpu_is_vex_or_evex_at(ctx, code, code_size, pfx_off, 0xC4);
    const bool is_c5 = !is_c4 && cpu_is_vex_or_evex_at(ctx, code, code_size, pfx_off, 0xC5);
    if (!is_c4 && !is_c5) {
        return false;
    }
    if (is_c4 && code_size < pfx_off + 5) {
        return false;
    }
    const bool is64 = cpu_is_64bit_code(ctx);
    const uint8_t map = is_c4 ? (code[pfx_off + 1] & 0x1Fu) : 1u;
    const uint8_t b_ctrl = is_c4 ? code[pfx_off + 2] : code[pfx_off + 1];
    const uint8_t pp  = b_ctrl & 0x03u;
    const bool    L   = (b_ctrl & 0x04u) != 0;
    const bool    W   = is_c4 && ((b_ctrl & 0x80u) != 0);
    const int     raw_vvvv = (int)((~(b_ctrl >> 3)) & 0x0Fu);
    if (!is64 && (raw_vvvv & 0x08) != 0) {
        raise_ud_ctx(ctx);
        return true;
    }
    const int     vvvv = is64 ? raw_vvvv : (raw_vvvv & 0x07);
    const uint8_t opc = is_c4 ? code[pfx_off + 3] : code[pfx_off + 2];
    size_t offset = pfx_off + (is_c4 ? 4u : 3u);

    auto setup_vex_rex = [&]() {
        if (seg_ov >= 0) {
            ctx->segment_override = seg_ov;
        }
        ctx->rex_present = true;
        ctx->rex_w = W;
        ctx->rex_r = is64 && ((code[pfx_off + 1] & 0x80u) == 0);
        ctx->rex_x = is64 && is_c4 && ((code[pfx_off + 1] & 0x40u) == 0);
        ctx->rex_b = is64 && is_c4 && ((code[pfx_off + 1] & 0x20u) == 0);
        ctx->operand_size_override = false;
        ctx->address_size_override = addr_ov;
    };

    // --- AVX-512 Opmask K-Register Instructions (map 1: 41/42/44/45/46/47/90/91/92/93, map 3: 30..33) ---
    if (map == 1u && (opc == 0x41 || opc == 0x42 || opc == 0x44 || opc == 0x45 || opc == 0x46 || opc == 0x47 ||
                      opc == 0x90 || opc == 0x91 || opc == 0x92 || opc == 0x93)) {
        // K-ops have L=0 for 90..93/44, L=1 for 41/42/45/46/47; W/pp select width (B=8, W=16, D=32, Q=64).
        const bool is_kmov = (opc >= 0x90 && opc <= 0x93);
        const bool is_knot = (opc == 0x44);
        if ((is_kmov && L) || (is_knot && L)) return false;
        if (!is_kmov && !is_knot && !L) return false;
        if ((is_kmov || is_knot) && vvvv != 0) { raise_ud_ctx(ctx); return true; }

        int kw = 16;
        if (is_kmov && (opc == 0x92 || opc == 0x93)) {
            if (pp == 0u && !W) kw = 16;      // KMOVW k, r32 / r32, k
            else if (pp == 1u && !W) kw = 8;  // KMOVB
            else if (pp == 3u && !W) kw = 32; // KMOVD
            else if (pp == 3u && W)  kw = 64; // KMOVQ
            else return false;
        }
        else {
            if (pp == 0u && !W) kw = 16;      // W
            else if (pp == 1u && !W) kw = 8;  // B
            else if (pp == 1u && W)  kw = 32; // D
            else if (pp == 0u && W)  kw = 64; // Q
            else return false;
        }

        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        const uint64_t kmask = isa_width_mask(kw);
        const int kd = isa_reg_index(ctx, inst.modrm) & 7;
        const int km = isa_rm_index(ctx, inst.modrm) & 7;
        const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;

        if (opc == 0x90) { // KMOV k, k/m
            uint64_t v = is_mem ? isa_read_rm(ctx, inst.modrm, inst.mem_address, kw) : ctx->opmask[km];
            if (cpu_has_exception(ctx)) return true;
            ctx->opmask[kd] = v & kmask;
        }
        else if (opc == 0x91) { // KMOV m, k
            if (!is_mem) { raise_ud_ctx(ctx); return true; }
            isa_write_rm(ctx, inst.modrm, inst.mem_address, kw, ctx->opmask[kd] & kmask);
        }
        else if (opc == 0x92) { // KMOV k, r32/64
            if (is_mem || (kw == 64 && !is64)) { raise_ud_ctx(ctx); return true; }
            const uint64_t v = isa_read_reg(ctx, isa_rm_index(ctx, inst.modrm), (kw == 64) ? 64 : 32);
            ctx->opmask[kd] = v & kmask;
        }
        else if (opc == 0x93) { // KMOV r32/64, k
            if (is_mem || (kw == 64 && !is64)) { raise_ud_ctx(ctx); return true; }
            isa_write_reg(ctx, isa_reg_index(ctx, inst.modrm), (kw == 64) ? 64 : 32, ctx->opmask[km] & kmask);
        }
        else if (opc == 0x44) { // KNOT
            if (is_mem) { raise_ud_ctx(ctx); return true; }
            ctx->opmask[kd] = (~ctx->opmask[km]) & kmask;
        }
        else {
            if (is_mem || (vvvv & 8) != 0) { raise_ud_ctx(ctx); return true; }
            const uint64_t a = ctx->opmask[vvvv & 7] & kmask;
            const uint64_t b = ctx->opmask[km] & kmask;
            uint64_t res = 0;
            if (opc == 0x41)      res = a & b;        // KAND
            else if (opc == 0x42) res = (~a) & b;     // KANDN
            else if (opc == 0x45) res = a | b;        // KOR
            else if (opc == 0x46) res = ~(a ^ b);     // KXNOR
            else if (opc == 0x47) res = a ^ b;        // KXOR
            ctx->opmask[kd] = res & kmask;
        }
        return true;
    }

    if (is_c4 && map == 3u && pp == 1u && !L && (opc == 0x30 || opc == 0x31 || opc == 0x32 || opc == 0x33)) {
        if (vvvv != 0) { raise_ud_ctx(ctx); return true; }
        // KSHIFTRB/W (30), KSHIFTRD/Q (31), KSHIFTLB/W (32), KSHIFTLD/Q (33)
        const int kw = (opc == 0x30 || opc == 0x32) ? (W ? 16 : 8) : (W ? 64 : 32);
        const bool is_left = (opc == 0x32 || opc == 0x33);
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return true;
        if (((inst.modrm >> 6) & 0x03u) != 3u) { raise_ud_ctx(ctx); return true; }
        isa_finalize_ea(ctx, &inst, offset);

        const uint8_t cnt = (uint8_t)inst.immediate;
        const uint64_t kmask = isa_width_mask(kw);
        const uint64_t src = ctx->opmask[isa_rm_index(ctx, inst.modrm) & 7] & kmask;
        const uint64_t res = (cnt >= (uint8_t)kw) ? 0ULL : (is_left ? ((src << cnt) & kmask) : (src >> cnt));
        ctx->opmask[isa_reg_index(ctx, inst.modrm) & 7] = res;
        return true;
    }

    // --- AVX2 Variable Shifts (C4 0F38 66 45/46/47) ---
    if (is_c4 && map == 2u && pp == 1u && (opc == 0x45 || opc == 0x46 || opc == 0x47)) {
        const int bits = L ? 256 : 128;
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);
        const int dst_reg = isa_reg_index(ctx, inst.modrm);

        if (opc == 0x45) { // VPSRLVD / VPSRLVQ
            if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, 0xFFFFFFFFFFFFFFFFULL, false, false, true, [](uint64_t a, uint64_t b, size_t) { return (b >= 64u) ? 0ULL : (a >> b); });
            else   isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, 0xFFFFFFFFFFFFFFFFULL, false, false, true, [](uint32_t a, uint32_t b, size_t) { return (b >= 32u) ? 0u   : (a >> b); });
        }
        else if (opc == 0x46) { // VPSRAVD
            if (W) { raise_ud_ctx(ctx); return true; }
            isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, 0xFFFFFFFFFFFFFFFFULL, false, false, true,
                [](uint32_t a, uint32_t b, size_t) {
                    const int32_t sa = (int32_t)a;
                    return (uint32_t)((b >= 32u) ? (sa >> 31) : (sa >> b));
                });
        }
        else { // VPSLLVD / VPSLLVQ
            if (W) isa_exec_vec_binary_lane<uint64_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, 0xFFFFFFFFFFFFFFFFULL, false, false, true, [](uint64_t a, uint64_t b, size_t) { return (b >= 64u) ? 0ULL : (a << b); });
            else   isa_exec_vec_binary_lane<uint32_t>(ctx, dst_reg, vvvv, inst.modrm, inst.mem_address, bits, 0xFFFFFFFFFFFFFFFFULL, false, false, true, [](uint32_t a, uint32_t b, size_t) { return (b >= 32u) ? 0u   : (a << b); });
        }
        return true;
    }

    // --- AVX2 Broadcasts (C4 0F38 66: 18/19/1A/58/59/5A/78/79) ---
    if (is_c4 && map == 2u && pp == 1u && !W &&
        (opc == 0x18 || opc == 0x19 || opc == 0x1A || opc == 0x58 || opc == 0x59 || opc == 0x5A || opc == 0x78 || opc == 0x79)) {
        const int bits = L ? 256 : 128;
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        const size_t elem = (opc == 0x78) ? 1u : (opc == 0x79) ? 2u
                          : (opc == 0x18 || opc == 0x58) ? 4u
                          : (opc == 0x19 || opc == 0x59) ? 8u : 16u;
        const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;
        if (vvvv != 0) { raise_ud_ctx(ctx); return true; }
        if ((opc == 0x1A || opc == 0x5A) && (!L || !is_mem)) { raise_ud_ctx(ctx); return true; }
        if (opc == 0x19 && !L) { raise_ud_ctx(ctx); return true; }

        uint8_t src[64] = {};
        uint8_t res[64] = {};
        if (is_mem) {
            if (!isa_vec_read_mem(ctx, inst.mem_address, elem, src)) return true;
        }
        else {
            isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, src);
        }
        const size_t total = (size_t)(bits / 8);
        for (size_t off = 0; off < total; off += elem) {
            CPUEAXH_MEMCPY(res + off, src, elem);
        }
        isa_vec_write_reg(ctx, isa_reg_index(ctx, inst.modrm), bits, res, true);
        return true;
    }

    // --- AVX2 Cross-Lane Permutes (VPERMD 36, VPERMPS 16) ---
    if (is_c4 && map == 2u && pp == 1u && !W && L && (opc == 0x16 || opc == 0x36)) {
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        uint8_t idx_buf[64] = {};
        uint8_t src_buf[64] = {};
        uint8_t res_buf[64] = {};
        isa_vec_read_reg(ctx, vvvv, 256, idx_buf);
        if (((inst.modrm >> 6) & 0x03u) == 3u) isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 256, src_buf);
        else if (!isa_vec_read_mem(ctx, inst.mem_address, 32, src_buf)) return true;

        for (size_t i = 0; i < 8; ++i) {
            uint32_t idx = 0;
            CPUEAXH_MEMCPY(&idx, idx_buf + i * 4, 4);
            CPUEAXH_MEMCPY(res_buf + i * 4, src_buf + (idx & 7u) * 4, 4);
        }
        isa_vec_write_reg(ctx, isa_reg_index(ctx, inst.modrm), 256, res_buf, true);
        return true;
    }

    // --- AVX2 VPERMQ (0F3A 00), VPERMPD (0F3A 01), VPBLENDD (0F3A 02), VPCLMULQDQ (0F3A 44) ---
    if (is_c4 && map == 3u && pp == 1u && (opc == 0x00 || opc == 0x01 || opc == 0x02 || opc == 0x44)) {
        const int bits = L ? 256 : 128;
        if ((opc == 0x00 || opc == 0x01) && (!L || !W)) return false;
        if (opc == 0x02 && W) { raise_ud_ctx(ctx); return true; }
        if ((opc == 0x00 || opc == 0x01) && vvvv != 0) { raise_ud_ctx(ctx); return true; }
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        const uint8_t imm = (uint8_t)inst.immediate;
        const size_t bytes = (size_t)(bits / 8);
        uint8_t s1[64] = {};
        uint8_t s2[64] = {};
        uint8_t res[64] = {};
        isa_vec_read_reg(ctx, vvvv, bits, s1);
        if (((inst.modrm >> 6) & 0x03u) == 3u) isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), bits, s2);
        else if (!isa_vec_read_mem(ctx, inst.mem_address, bytes, s2)) return true;

        if (opc == 0x00 || opc == 0x01) { // VPERMQ / VPERMPD
            for (size_t i = 0; i < 4; ++i) {
                const size_t sel = (size_t)((imm >> (2 * i)) & 3u);
                CPUEAXH_MEMCPY(res + i * 8, s2 + sel * 8, 8);
            }
        }
        else if (opc == 0x02) { // VPBLENDD
            const size_t lanes = bytes / 4u;
            for (size_t i = 0; i < lanes; ++i) {
                CPUEAXH_MEMCPY(res + i * 4, ((imm >> i) & 1u) ? (s2 + i * 4) : (s1 + i * 4), 4);
            }
        }
        else { // VPCLMULQDQ (per 128-bit lane)
            const size_t n128 = bytes / 16u;
            for (size_t lane = 0; lane < n128; ++lane) {
                uint64_t a = 0, b = 0;
                CPUEAXH_MEMCPY(&a, s1 + lane * 16 + ((imm & 0x01u) ? 8 : 0), 8);
                CPUEAXH_MEMCPY(&b, s2 + lane * 16 + ((imm & 0x10u) ? 8 : 0), 8);
                uint64_t lo = 0, hi = 0;
                for (int i = 0; i < 64; ++i) {
                    if ((b >> i) & 1ULL) {
                        lo ^= (a << i);
                        if (i > 0) hi ^= (a >> (64 - i));
                    }
                }
                CPUEAXH_MEMCPY(res + lane * 16 + 0, &lo, 8);
                CPUEAXH_MEMCPY(res + lane * 16 + 8, &hi, 8);
            }
        }
        isa_vec_write_reg(ctx, isa_reg_index(ctx, inst.modrm), bits, res, true);
        return true;
    }

    // --- AVX2 Lane Ops: VINSERTF128/I128 (18/38), VEXTRACTF128/I128 (19/39), VPERM2F128/I128 (06/46) ---
    if (is_c4 && map == 3u && pp == 1u && !W && L &&
        (opc == 0x18 || opc == 0x19 || opc == 0x38 || opc == 0x39 || opc == 0x06 || opc == 0x46)) {
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        const uint8_t imm = (uint8_t)inst.immediate;
        const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;
        const int reg = isa_reg_index(ctx, inst.modrm);

        if (opc == 0x18 || opc == 0x38) { // VINSERTF128 / VINSERTI128
            uint8_t res[64] = {}, lane128[64] = {};
            isa_vec_read_reg(ctx, vvvv, 256, res);
            if (is_mem) { if (!isa_vec_read_mem(ctx, inst.mem_address, 16, lane128)) return true; }
            else isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, lane128);
            CPUEAXH_MEMCPY(res + ((imm & 1u) ? 16 : 0), lane128, 16);
            isa_vec_write_reg(ctx, reg, 256, res, true);
        }
        else if (opc == 0x19 || opc == 0x39) { // VEXTRACTF128 / VEXTRACTI128
            if (vvvv != 0) { raise_ud_ctx(ctx); return true; }
            uint8_t src[64] = {};
            isa_vec_read_reg(ctx, reg, 256, src);
            const uint8_t* chosen = src + ((imm & 1u) ? 16 : 0);
            if (is_mem) { if (!isa_vec_write_mem(ctx, inst.mem_address, 16, chosen)) return true; }
            else {
                uint8_t out128[64] = {};
                CPUEAXH_MEMCPY(out128, chosen, 16);
                isa_vec_write_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, out128, true);
            }
        }
        else { // VPERM2F128 (06) / VPERM2I128 (46)
            uint8_t s1[64] = {}, s2[64] = {}, res[64] = {};
            isa_vec_read_reg(ctx, vvvv, 256, s1);
            if (is_mem) { if (!isa_vec_read_mem(ctx, inst.mem_address, 32, s2)) return true; }
            else isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 256, s2);
            for (int half = 0; half < 2; ++half) {
                const uint8_t ctl = (half == 0) ? (imm & 0x0Fu) : ((imm >> 4) & 0x0Fu);
                if (ctl & 0x08u) {
                    CPUEAXH_MEMSET(res + half * 16, 0, 16);
                }
                else {
                    const uint8_t* p = ((ctl & 2u) ? s2 : s1) + ((ctl & 1u) ? 16 : 0);
                    CPUEAXH_MEMCPY(res + half * 16, p, 16);
                }
            }
            isa_vec_write_reg(ctx, reg, 256, res, true);
        }
        return true;
    }

    // --- AVX2 VPMASKMOVD/Q (C4 0F38 66 8C load, 8E store) ---
    if (is_c4 && map == 2u && pp == 1u && (opc == 0x8C || opc == 0x8E)) {
        const int bits = L ? 256 : 128;
        const size_t elem = W ? 8u : 4u;
        const size_t lanes = (size_t)(bits / 8) / elem;
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        if (((inst.modrm >> 6) & 0x03u) == 3u) { raise_ud_ctx(ctx); return true; }
        isa_finalize_ea(ctx, &inst, offset);

        uint8_t mask_buf[64] = {}, reg_buf[64] = {};
        isa_vec_read_reg(ctx, vvvv, bits, mask_buf);
        const int reg = isa_reg_index(ctx, inst.modrm);
        if (opc == 0x8C) { // load
            for (size_t i = 0; i < lanes; ++i) {
                const bool active = (mask_buf[i * elem + elem - 1] & 0x80u) != 0;
                if (active) {
                    if (!isa_vec_read_mem(ctx, inst.mem_address + i * elem, elem, reg_buf + i * elem)) return true;
                }
            }
            isa_vec_write_reg(ctx, reg, bits, reg_buf, true);
        }
        else { // store
            isa_vec_read_reg(ctx, reg, bits, reg_buf);
            uint64_t active_mask = 0;
            for (size_t i = 0; i < lanes; ++i) {
                if ((mask_buf[i * elem + elem - 1] & 0x80u) != 0) {
                    active_mask |= (1ULL << i);
                }
            }
            isa_vec_masked_write_mem(ctx, inst.mem_address, elem, lanes, active_mask, reg_buf);
        }
        return true;
    }

    // --- AVX2 Gather (VPGATHERDD/DQ/QD/QQ 90/91, VGATHERDPS/DPD/QPS/QPD 92/93) ---
    if (is_c4 && map == 2u && pp == 1u && (opc >= 0x90 && opc <= 0x93)) {
        const int bits = L ? 256 : 128;
        const bool idx_is_64 = (opc == 0x91 || opc == 0x93);
        const size_t data_elem = W ? 8u : 4u;
        const size_t idx_elem  = idx_is_64 ? 8u : 4u;
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        if (((inst.modrm >> 6) & 0x03u) == 3u || !inst.has_sib) { raise_ud_ctx(ctx); return true; }
        inst.inst_size = (int)offset;
        ctx->last_inst_size = (int)offset;

        const int dst_reg  = isa_reg_index(ctx, inst.modrm);
        const int mask_reg = vvvv;
        const int idx_reg  = (int)((inst.sib >> 3) & 7u) | (ctx->rex_x ? 8 : 0);
        if (dst_reg == mask_reg || dst_reg == idx_reg || mask_reg == idx_reg) {
            raise_ud_ctx(ctx);
            return true;
        }

        const uint8_t mod = (inst.modrm >> 6) & 3u;
        const int base_idx = (int)(inst.sib & 7u) | (ctx->rex_b ? 8 : 0);
        uint64_t base_addr = (mod == 0 && (inst.sib & 7u) == 5u) ? 0ULL : isa_read_reg(ctx, base_idx, inst.address_size);
        base_addr += (uint64_t)(int64_t)inst.displacement;
        const uint32_t scale = (inst.sib >> 6) & 3u;
        const int default_seg = cpu_default_segment_for_memory_operand(ctx, inst.modrm, true, inst.sib, inst.address_size);
        const int seg_index = cpu_effective_segment_override_or_default(ctx, default_seg);
        const uint64_t seg_base = cpu_segment_base_for_addressing(ctx, seg_index);

        const size_t data_lanes = (size_t)(bits / 8) / data_elem;
        const size_t idx_lanes  = (size_t)(bits / 8) / idx_elem;
        const size_t count = (data_lanes < idx_lanes) ? data_lanes : idx_lanes;

        uint8_t dst_buf[64] = {}, mask_buf[64] = {}, idx_buf[64] = {};
        isa_vec_read_reg(ctx, dst_reg, bits, dst_buf);
        isa_vec_read_reg(ctx, mask_reg, bits, mask_buf);
        isa_vec_read_reg(ctx, idx_reg, (idx_is_64 && !W && bits == 256) ? 256 : bits, idx_buf);

        for (size_t i = 0; i < count; ++i) {
            const bool active = (mask_buf[i * data_elem + data_elem - 1] & 0x80u) != 0;
            if (active) {
                int64_t idx_val = 0;
                if (idx_is_64) { CPUEAXH_MEMCPY(&idx_val, idx_buf + i * 8, 8); }
                else           { int32_t t = 0; CPUEAXH_MEMCPY(&t, idx_buf + i * 4, 4); idx_val = t; }
                uint64_t ea = base_addr + ((uint64_t)idx_val << scale);
                if (inst.address_size == 32) {
                    ea &= 0xFFFFFFFFULL;
                }
                ea += seg_base;
                if (!ctx->cs.descriptor.long_mode) {
                    ea &= 0xFFFFFFFFULL;
                }
                if (!cpu_validate_linear_address(ctx, ea, seg_index)) {
                    return true;
                }
                if (!isa_vec_read_mem(ctx, ea, data_elem, dst_buf + i * data_elem)) return true;
                CPUEAXH_MEMSET(mask_buf + i * data_elem, 0, data_elem);
            }
        }
        // Zero upper lanes when data_lanes > count (e.g., VPGATHERQD 256-bit -> 4 dwords in low 128)
        if (data_lanes > count) {
            CPUEAXH_MEMSET(dst_buf + count * data_elem, 0, (data_lanes - count) * data_elem);
        }
        // Per Intel SDM, the entire mask register is zeroed on completion (including inactive lanes).
        CPUEAXH_MEMSET(mask_buf, 0, (size_t)(bits / 8));
        isa_vec_write_reg(ctx, dst_reg, bits, dst_buf, true);
        isa_vec_write_reg(ctx, mask_reg, bits, mask_buf, true);
        return true;
    }

    // --- F16C: VCVTPH2PS (VEX.128/256.66.0F38.W0 13 /r) ---
    if (is_c4 && map == 2u && pp == 1u && opc == 0x13) {
        if (W || vvvv != 0) {
            raise_ud_ctx(ctx);
            return true;
        }
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        const size_t lanes = L ? 8u : 4u;
        const int dst_bits = L ? 256 : 128;
        uint8_t src_buf[64] = {};
        uint8_t dst_buf[64] = {};
        if (((inst.modrm >> 6) & 0x03u) == 3u) {
            isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, src_buf);
        }
        else {
            if (!isa_vec_read_mem(ctx, inst.mem_address, lanes * 2u, src_buf)) return true;
        }
        for (size_t i = 0; i < lanes; ++i) {
            uint16_t h = 0;
            CPUEAXH_MEMCPY(&h, src_buf + i * 2u, 2u);
            const uint32_t sign = ((uint32_t)(h >> 15)) << 31;
            const uint32_t exp  = (h >> 10) & 0x1Fu;
            uint32_t mant       = h & 0x3FFu;
            uint32_t f32 = 0;
            if (exp == 0u) {
                if (mant == 0u) {
                    f32 = sign;
                }
                else {
                    int32_t e = -14;
                    while ((mant & 0x400u) == 0u) {
                        mant <<= 1;
                        --e;
                    }
                    mant &= 0x3FFu;
                    f32 = sign | ((uint32_t)(e + 127) << 23) | (mant << 13);
                }
            }
            else if (exp == 31u) {
                f32 = (mant == 0u) ? (sign | 0x7F800000u) : (sign | 0x7FC00000u | (mant << 13));
            }
            else {
                f32 = sign | ((exp + 112u) << 23) | (mant << 13);
            }
            CPUEAXH_MEMCPY(dst_buf + i * 4u, &f32, 4u);
        }
        isa_vec_write_reg(ctx, isa_reg_index(ctx, inst.modrm), dst_bits, dst_buf, true);
        return true;
    }

    // --- F16C: VCVTPS2PH (VEX.128/256.66.0F3A.W0 1D /r ib) ---
    if (is_c4 && map == 3u && pp == 1u && opc == 0x1D) {
        if (W || vvvv != 0) {
            raise_ud_ctx(ctx);
            return true;
        }
        setup_vex_rex();
        DecodedInstruction inst = {};
        inst.opcode = opc;
        inst.address_size = cpu_decode_default_address_size(ctx);
        if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return true;
        if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return true;
        isa_finalize_ea(ctx, &inst, offset);

        const uint8_t imm = (uint8_t)inst.immediate;
        const uint32_t rc = (imm & 0x04u) ? ((ctx->mxcsr >> 13) & 3u) : (uint32_t)(imm & 3u);
        const size_t lanes = L ? 8u : 4u;
        const int src_bits = L ? 256 : 128;
        uint8_t src_buf[64] = {};
        uint8_t dst_buf[64] = {};
        isa_vec_read_reg(ctx, isa_reg_index(ctx, inst.modrm), src_bits, src_buf);

        for (size_t i = 0; i < lanes; ++i) {
            uint32_t f = 0;
            CPUEAXH_MEMCPY(&f, src_buf + i * 4u, 4u);
            const uint16_t sign = (uint16_t)((f >> 16) & 0x8000u);
            const uint32_t exp  = (f >> 23) & 0xFFu;
            const uint32_t mant = f & 0x7FFFFFu;
            uint16_t h = 0;
            if (exp == 0xFFu) {
                h = (mant == 0u) ? (uint16_t)(sign | 0x7C00u)
                                 : (uint16_t)(sign | 0x7E00u | (uint16_t)(mant >> 13));
            }
            else if (exp == 0u && mant == 0u) {
                h = sign;
            }
            else {
                const uint32_t sig = (exp == 0u) ? mant : (0x800000u | mant);
                const int32_t e = (exp == 0u) ? -126 : ((int32_t)exp - 127);
                const int32_t h_exp = e + 15;
                if (h_exp >= 31) {
                    if (rc == 0u)      h = (uint16_t)(sign | 0x7C00u);
                    else if (rc == 3u) h = (uint16_t)(sign | 0x7BFFu);
                    else if (rc == 1u) h = (sign != 0u) ? (uint16_t)0xFC00u : (uint16_t)0x7BFFu;
                    else               h = (sign == 0u) ? (uint16_t)0x7C00u : (uint16_t)0xFBFFu;
                }
                else if (h_exp >= 1) {
                    const uint32_t q   = (sig >> 13) & 0x3FFu;
                    const uint32_t rem = sig & 0x1FFFu;
                    bool inc = false;
                    if (rc == 0u)      inc = (rem > 0x1000u) || (rem == 0x1000u && (q & 1u) != 0u);
                    else if (rc == 1u) inc = (rem != 0u && sign != 0u);
                    else if (rc == 2u) inc = (rem != 0u && sign == 0u);
                    const uint32_t res = (((uint32_t)h_exp << 10) | q) + (inc ? 1u : 0u);
                    h = (uint16_t)(sign | (uint16_t)res);
                }
                else {
                    const int32_t shift = 14 - h_exp;
                    if (shift <= 24) {
                        const uint32_t q    = sig >> shift;
                        const uint32_t half = 1u << (shift - 1);
                        const uint32_t rem  = sig & ((1u << shift) - 1u);
                        bool inc = false;
                        if (rc == 0u)      inc = (rem > half) || (rem == half && (q & 1u) != 0u);
                        else if (rc == 1u) inc = (rem != 0u && sign != 0u);
                        else if (rc == 2u) inc = (rem != 0u && sign == 0u);
                        h = (uint16_t)(sign | (uint16_t)(q + (inc ? 1u : 0u)));
                    }
                    else {
                        if (rc == 1u && sign != 0u && sig != 0u)      h = (uint16_t)(sign | 1u);
                        else if (rc == 2u && sign == 0u && sig != 0u) h = (uint16_t)(sign | 1u);
                        else                                          h = sign;
                    }
                }
            }
            CPUEAXH_MEMCPY(dst_buf + i * 2u, &h, 2u);
        }

        if (((inst.modrm >> 6) & 0x03u) == 3u) {
            isa_vec_write_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, dst_buf, true);
        }
        else {
            if (!isa_vec_write_mem(ctx, inst.mem_address, lanes * 2u, dst_buf)) return true;
        }
        return true;
    }

    return false;
}
