// cpu/isa_sse_ext.hpp - Unified SSSE3, SSE4.1, SSE4.2, PCLMULQDQ, CRC32 & MOVBE
// instruction engine built on top of isa_scalar.hpp / isa_simd.hpp.
//
// Zero external dependencies, zero host SIMD clobbering, 100% user/kernel safe.

#pragma once

// ============================================================================
// 1. Saturation & Bit Helpers
// ============================================================================

inline int16_t isa_sat_i16(int32_t v) {
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return (int16_t)v;
}

inline uint16_t isa_sat_u16(int32_t v) {
    if (v < 0) return 0;
    if (v > 65535) return 65535;
    return (uint16_t)v;
}

inline uint32_t isa_crc32c_byte(uint32_t crc, uint8_t data) {
    crc ^= (uint32_t)data;
    for (int bit = 0; bit < 8; ++bit) {
        crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
    }
    return crc;
}

inline uint64_t isa_bswap_val(uint64_t v, int width) {
    if (width == 16) {
        return ((v & 0x00FFULL) << 8) | ((v & 0xFF00ULL) >> 8);
    }
    if (width == 32) {
        const uint32_t x = (uint32_t)v;
        return (uint32_t)(((x & 0x000000FFu) << 24) | ((x & 0x0000FF00u) << 8) |
                          ((x & 0x00FF0000u) >> 8)  | ((x & 0xFF000000u) >> 24));
    }
    return ((v & 0x00000000000000FFULL) << 56) | ((v & 0x000000000000FF00ULL) << 40) |
           ((v & 0x0000000000FF0000ULL) << 24) | ((v & 0x00000000FF000000ULL) << 8)  |
           ((v & 0x000000FF00000000ULL) >> 8)  | ((v & 0x0000FF0000000000ULL) >> 24) |
           ((v & 0x00FF000000000000ULL) >> 40) | ((v & 0xFF00000000000000ULL) >> 56);
}

// ============================================================================
// 2. CRC32 (F2 0F 38 F0/F1) & MOVBE (0F 38 F0/F1)
// ============================================================================

inline void execute_crc32_movbe(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    bool has_f2 = false;
    bool has_f3 = false;
    const bool allow_rex = cpu_allows_rex_prefix(ctx);

    ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false;
    ctx->operand_size_override = ctx->address_size_override = false;
    while (offset < code_size) {
        const uint8_t p = code[offset];
        if (p == 0x66) { ctx->operand_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0x67) { ctx->address_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF2) { has_f2 = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF3) { has_f3 = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF0) { has_lock = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (allow_rex && p >= 0x40 && p <= 0x4F) {
            ctx->rex_present = true;
            ctx->rex_w = ((p >> 3) & 1) != 0;
            ctx->rex_r = ((p >> 2) & 1) != 0;
            ctx->rex_x = ((p >> 1) & 1) != 0;
            ctx->rex_b = (p & 1) != 0;
            offset++;
        }
        else if (p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E || p == 0x64 || p == 0x65) { ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else break;
    }

    if (has_lock || has_f3 || offset + 3 > code_size ||
        code[offset] != 0x0F || code[offset + 1] != 0x38) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op3 = code[offset + 2];
    if (op3 != 0xF0 && op3 != 0xF1) {
        raise_ud_ctx(ctx);
        return;
    }
    offset += 3;

    DecodedInstruction inst = {};
    inst.opcode = op3;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int reg = isa_reg_index(ctx, inst.modrm);

    if (has_f2) {
        // CRC32 r32/64, r/m8/16/32/64
        const int src_w = (op3 == 0xF0) ? 8 : cpu_decode_default_operand_size(ctx);
        const int dst_w = ctx->rex_w ? 64 : 32;
        if (op3 == 0xF1 && ctx->rex_w && ctx->operand_size_override) {
            // REX.W overrides 66 -> 64-bit source & dest
        }
        const uint64_t src_val = isa_read_rm(ctx, inst.modrm, inst.mem_address, src_w);
        if (cpu_has_exception(ctx)) return;
        uint32_t crc = (uint32_t)isa_read_reg(ctx, reg, 32);
        const int nbytes = src_w / 8;
        for (int i = 0; i < nbytes; ++i) {
            crc = isa_crc32c_byte(crc, (uint8_t)((src_val >> (i * 8)) & 0xFFu));
        }
        isa_write_reg(ctx, reg, dst_w, (uint64_t)crc);
        return;
    }

    // MOVBE: memory operand required (mod == 3 is #UD!)
    if (((inst.modrm >> 6) & 0x03u) == 3u) {
        raise_ud_ctx(ctx);
        return;
    }
    const int w = cpu_decode_default_operand_size(ctx);
    if (op3 == 0xF0) {
        const uint64_t v = isa_read_rm(ctx, inst.modrm, inst.mem_address, w);
        if (cpu_has_exception(ctx)) return;
        isa_write_reg(ctx, reg, w, isa_bswap_val(v, w));
    }
    else {
        const uint64_t v = isa_read_reg(ctx, reg, w);
        isa_write_rm(ctx, inst.modrm, inst.mem_address, w, isa_bswap_val(v, w));
    }
}

// ============================================================================
// 3. SSSE3 / SSE4.1 / SSE4.2 (66 0F 38 xx)
// ============================================================================

inline bool is_sse_0f38_ext_opcode(uint8_t op3) {
    switch (op3) {
    case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x07:
    case 0x08: case 0x09: case 0x0A: case 0x0B:
    case 0x10: case 0x14: case 0x15: case 0x17:
    case 0x1C: case 0x1D: case 0x1E:
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25:
    case 0x28: case 0x29: case 0x2A: case 0x2B:
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:
    case 0x37: case 0x38: case 0x39: case 0x3A: case 0x3B:
    case 0x3C: case 0x3D: case 0x3E: case 0x3F:
    case 0x40: case 0x41:
        return true;
    default:
        return false;
    }
}

inline void execute_sse_0f38_ext(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || !ctx->operand_size_override || offset + 3 > code_size ||
        code[offset] != 0x0F || code[offset + 1] != 0x38) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op3 = code[offset + 2];
    offset += 3;

    DecodedInstruction inst = {};
    inst.opcode = op3;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int dst_reg = isa_reg_index(ctx, inst.modrm);
    const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;

    // Determine source read size for PMOVSX/PMOVZX (sub-128-bit memory reads!)
    size_t mem_bytes = 16;
    if (op3 == 0x20 || op3 == 0x23 || op3 == 0x25 || op3 == 0x30 || op3 == 0x33 || op3 == 0x35) mem_bytes = 8;
    else if (op3 == 0x21 || op3 == 0x24 || op3 == 0x31 || op3 == 0x34) mem_bytes = 4;
    else if (op3 == 0x22 || op3 == 0x32) mem_bytes = 2;

    if (op3 == 0x2A && !is_mem) { // MOVNTDQA requires memory source
        raise_ud_ctx(ctx);
        return;
    }

    uint8_t d[64] = {};
    uint8_t s[64] = {};
    uint8_t r[64] = {};
    isa_vec_read_reg(ctx, dst_reg, 128, d);
    if (is_mem) {
        if (mem_bytes == 16 && (inst.mem_address & 0x0FULL) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        if (!isa_vec_read_mem(ctx, inst.mem_address, mem_bytes, s)) return;
    }
    else {
        isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, s);
    }

    auto rd_i8  = [](const uint8_t* p, size_t i) -> int8_t   { return (int8_t)p[i]; };
    auto rd_u8  = [](const uint8_t* p, size_t i) -> uint8_t  { return p[i]; };
    auto rd_i16 = [](const uint8_t* p, size_t i) -> int16_t  { int16_t  v; CPUEAXH_MEMCPY(&v, p + i * 2, 2); return v; };
    auto rd_u16 = [](const uint8_t* p, size_t i) -> uint16_t { uint16_t v; CPUEAXH_MEMCPY(&v, p + i * 2, 2); return v; };
    auto rd_i32 = [](const uint8_t* p, size_t i) -> int32_t  { int32_t  v; CPUEAXH_MEMCPY(&v, p + i * 4, 4); return v; };
    auto rd_u32 = [](const uint8_t* p, size_t i) -> uint32_t { uint32_t v; CPUEAXH_MEMCPY(&v, p + i * 4, 4); return v; };
    auto rd_i64 = [](const uint8_t* p, size_t i) -> int64_t  { int64_t  v; CPUEAXH_MEMCPY(&v, p + i * 8, 8); return v; };
    auto rd_u64 = [](const uint8_t* p, size_t i) -> uint64_t { uint64_t v; CPUEAXH_MEMCPY(&v, p + i * 8, 8); return v; };
    auto wr_i16 = [](uint8_t* p, size_t i, int16_t  v) { CPUEAXH_MEMCPY(p + i * 2, &v, 2); };
    auto wr_u16 = [](uint8_t* p, size_t i, uint16_t v) { CPUEAXH_MEMCPY(p + i * 2, &v, 2); };
    auto wr_i32 = [](uint8_t* p, size_t i, int32_t  v) { CPUEAXH_MEMCPY(p + i * 4, &v, 4); };
    auto wr_u32 = [](uint8_t* p, size_t i, uint32_t v) { CPUEAXH_MEMCPY(p + i * 4, &v, 4); };
    auto wr_i64 = [](uint8_t* p, size_t i, int64_t  v) { CPUEAXH_MEMCPY(p + i * 8, &v, 8); };
    auto wr_u64 = [](uint8_t* p, size_t i, uint64_t v) { CPUEAXH_MEMCPY(p + i * 8, &v, 8); };

    switch (op3) {
    case 0x01: // PHADDW
        for (size_t i = 0; i < 4; ++i) {
            wr_i16(r, i,     (int16_t)(rd_i16(d, 2 * i) + rd_i16(d, 2 * i + 1)));
            wr_i16(r, i + 4, (int16_t)(rd_i16(s, 2 * i) + rd_i16(s, 2 * i + 1)));
        }
        break;
    case 0x02: // PHADDD
        for (size_t i = 0; i < 2; ++i) {
            wr_i32(r, i,     (int32_t)((uint32_t)rd_i32(d, 2 * i) + (uint32_t)rd_i32(d, 2 * i + 1)));
            wr_i32(r, i + 2, (int32_t)((uint32_t)rd_i32(s, 2 * i) + (uint32_t)rd_i32(s, 2 * i + 1)));
        }
        break;
    case 0x03: // PHADDSW
        for (size_t i = 0; i < 4; ++i) {
            wr_i16(r, i,     isa_sat_i16((int32_t)rd_i16(d, 2 * i) + (int32_t)rd_i16(d, 2 * i + 1)));
            wr_i16(r, i + 4, isa_sat_i16((int32_t)rd_i16(s, 2 * i) + (int32_t)rd_i16(s, 2 * i + 1)));
        }
        break;
    case 0x04: // PMADDUBSW
        for (size_t i = 0; i < 8; ++i) {
            int32_t prod = (int32_t)rd_u8(d, 2 * i) * (int32_t)rd_i8(s, 2 * i) +
                           (int32_t)rd_u8(d, 2 * i + 1) * (int32_t)rd_i8(s, 2 * i + 1);
            wr_i16(r, i, isa_sat_i16(prod));
        }
        break;
    case 0x05: // PHSUBW
        for (size_t i = 0; i < 4; ++i) {
            wr_i16(r, i,     (int16_t)(rd_i16(d, 2 * i) - rd_i16(d, 2 * i + 1)));
            wr_i16(r, i + 4, (int16_t)(rd_i16(s, 2 * i) - rd_i16(s, 2 * i + 1)));
        }
        break;
    case 0x06: // PHSUBD
        for (size_t i = 0; i < 2; ++i) {
            wr_i32(r, i,     (int32_t)((uint32_t)rd_i32(d, 2 * i) - (uint32_t)rd_i32(d, 2 * i + 1)));
            wr_i32(r, i + 2, (int32_t)((uint32_t)rd_i32(s, 2 * i) - (uint32_t)rd_i32(s, 2 * i + 1)));
        }
        break;
    case 0x07: // PHSUBSW
        for (size_t i = 0; i < 4; ++i) {
            wr_i16(r, i,     isa_sat_i16((int32_t)rd_i16(d, 2 * i) - (int32_t)rd_i16(d, 2 * i + 1)));
            wr_i16(r, i + 4, isa_sat_i16((int32_t)rd_i16(s, 2 * i) - (int32_t)rd_i16(s, 2 * i + 1)));
        }
        break;
    case 0x08: // PSIGNB
        for (size_t i = 0; i < 16; ++i) {
            int8_t sv = rd_i8(s, i), dv = rd_i8(d, i);
            r[i] = (sv < 0) ? (uint8_t)(0 - (uint8_t)dv) : (sv == 0) ? 0u : (uint8_t)dv;
        }
        break;
    case 0x09: // PSIGNW
        for (size_t i = 0; i < 8; ++i) {
            int16_t sv = rd_i16(s, i), dv = rd_i16(d, i);
            wr_u16(r, i, (sv < 0) ? (uint16_t)(0 - (uint16_t)dv) : (sv == 0) ? 0u : (uint16_t)dv);
        }
        break;
    case 0x0A: // PSIGND
        for (size_t i = 0; i < 4; ++i) {
            int32_t sv = rd_i32(s, i), dv = rd_i32(d, i);
            wr_u32(r, i, (sv < 0) ? (uint32_t)(0 - (uint32_t)dv) : (sv == 0) ? 0u : (uint32_t)dv);
        }
        break;
    case 0x0B: // PMULHRSW
        for (size_t i = 0; i < 8; ++i) {
            int32_t t = (((int32_t)rd_i16(d, i) * (int32_t)rd_i16(s, i)) >> 14) + 1;
            wr_i16(r, i, (int16_t)(t >> 1));
        }
        break;
    case 0x10: { // PBLENDVB (implicit XMM0)
        uint8_t m[64] = {};
        isa_vec_read_reg(ctx, 0, 128, m);
        for (size_t i = 0; i < 16; ++i) r[i] = (m[i] & 0x80u) ? s[i] : d[i];
        break;
    }
    case 0x14: { // BLENDVPS (implicit XMM0)
        uint8_t m[64] = {};
        isa_vec_read_reg(ctx, 0, 128, m);
        for (size_t i = 0; i < 4; ++i) wr_u32(r, i, (rd_u32(m, i) & 0x80000000u) ? rd_u32(s, i) : rd_u32(d, i));
        break;
    }
    case 0x15: { // BLENDVPD (implicit XMM0)
        uint8_t m[64] = {};
        isa_vec_read_reg(ctx, 0, 128, m);
        for (size_t i = 0; i < 2; ++i) wr_u64(r, i, (rd_u64(m, i) & 0x8000000000000000ULL) ? rd_u64(s, i) : rd_u64(d, i));
        break;
    }
    case 0x17: { // PTEST
        const uint64_t d0 = rd_u64(d, 0), d1 = rd_u64(d, 1);
        const uint64_t s0 = rd_u64(s, 0), s1 = rd_u64(s, 1);
        set_flag(ctx, RFLAGS_ZF, ((d0 & s0) | (d1 & s1)) == 0);
        set_flag(ctx, RFLAGS_CF, (((~d0) & s0) | ((~d1) & s1)) == 0);
        set_flag(ctx, RFLAGS_OF, false);
        set_flag(ctx, RFLAGS_SF, false);
        set_flag(ctx, RFLAGS_AF, false);
        set_flag(ctx, RFLAGS_PF, false);
        return; // does not modify destination
    }
    case 0x1C: // PABSB
        for (size_t i = 0; i < 16; ++i) { int8_t v = rd_i8(s, i); r[i] = (v < 0) ? (uint8_t)(0 - (uint8_t)v) : (uint8_t)v; }
        break;
    case 0x1D: // PABSW
        for (size_t i = 0; i < 8; ++i) { int16_t v = rd_i16(s, i); wr_u16(r, i, (v < 0) ? (uint16_t)(0 - (uint16_t)v) : (uint16_t)v); }
        break;
    case 0x1E: // PABSD
        for (size_t i = 0; i < 4; ++i) { int32_t v = rd_i32(s, i); wr_u32(r, i, (v < 0) ? (uint32_t)(0 - (uint32_t)v) : (uint32_t)v); }
        break;
    case 0x20: for (size_t i = 0; i < 8; ++i) wr_i16(r, i, (int16_t)rd_i8(s, i));  break; // PMOVSXBW
    case 0x21: for (size_t i = 0; i < 4; ++i) wr_i32(r, i, (int32_t)rd_i8(s, i));  break; // PMOVSXBD
    case 0x22: for (size_t i = 0; i < 2; ++i) wr_i64(r, i, (int64_t)rd_i8(s, i));  break; // PMOVSXBQ
    case 0x23: for (size_t i = 0; i < 4; ++i) wr_i32(r, i, (int32_t)rd_i16(s, i)); break; // PMOVSXWD
    case 0x24: for (size_t i = 0; i < 2; ++i) wr_i64(r, i, (int64_t)rd_i16(s, i)); break; // PMOVSXWQ
    case 0x25: for (size_t i = 0; i < 2; ++i) wr_i64(r, i, (int64_t)rd_i32(s, i)); break; // PMOVSXDQ
    case 0x30: for (size_t i = 0; i < 8; ++i) wr_u16(r, i, (uint16_t)rd_u8(s, i));  break; // PMOVZXBW
    case 0x31: for (size_t i = 0; i < 4; ++i) wr_u32(r, i, (uint32_t)rd_u8(s, i));  break; // PMOVZXBD
    case 0x32: for (size_t i = 0; i < 2; ++i) wr_u64(r, i, (uint64_t)rd_u8(s, i));  break; // PMOVZXBQ
    case 0x33: for (size_t i = 0; i < 4; ++i) wr_u32(r, i, (uint32_t)rd_u16(s, i)); break; // PMOVZXWD
    case 0x34: for (size_t i = 0; i < 2; ++i) wr_u64(r, i, (uint64_t)rd_u16(s, i)); break; // PMOVZXWQ
    case 0x35: for (size_t i = 0; i < 2; ++i) wr_u64(r, i, (uint64_t)rd_u32(s, i)); break; // PMOVZXDQ
    case 0x28: // PMULDQ
        wr_i64(r, 0, (int64_t)rd_i32(d, 0) * (int64_t)rd_i32(s, 0));
        wr_i64(r, 1, (int64_t)rd_i32(d, 2) * (int64_t)rd_i32(s, 2));
        break;
    case 0x29: // PCMPEQQ
        wr_u64(r, 0, (rd_u64(d, 0) == rd_u64(s, 0)) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL);
        wr_u64(r, 1, (rd_u64(d, 1) == rd_u64(s, 1)) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL);
        break;
    case 0x2A: // MOVNTDQA
        CPUEAXH_MEMCPY(r, s, 16);
        break;
    case 0x2B: // PACKUSDW
        for (size_t i = 0; i < 4; ++i) {
            wr_u16(r, i,     isa_sat_u16(rd_i32(d, i)));
            wr_u16(r, i + 4, isa_sat_u16(rd_i32(s, i)));
        }
        break;
    case 0x37: // PCMPGTQ
        wr_u64(r, 0, (rd_i64(d, 0) > rd_i64(s, 0)) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL);
        wr_u64(r, 1, (rd_i64(d, 1) > rd_i64(s, 1)) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL);
        break;
    case 0x38: for (size_t i = 0; i < 16; ++i) r[i] = (uint8_t)(rd_i8(d, i) < rd_i8(s, i) ? rd_i8(d, i) : rd_i8(s, i)); break; // PMINSB
    case 0x39: for (size_t i = 0; i < 4;  ++i) wr_i32(r, i, rd_i32(d, i) < rd_i32(s, i) ? rd_i32(d, i) : rd_i32(s, i)); break; // PMINSD
    case 0x3A: for (size_t i = 0; i < 8;  ++i) wr_u16(r, i, rd_u16(d, i) < rd_u16(s, i) ? rd_u16(d, i) : rd_u16(s, i)); break; // PMINUW
    case 0x3B: for (size_t i = 0; i < 4;  ++i) wr_u32(r, i, rd_u32(d, i) < rd_u32(s, i) ? rd_u32(d, i) : rd_u32(s, i)); break; // PMINUD
    case 0x3C: for (size_t i = 0; i < 16; ++i) r[i] = (uint8_t)(rd_i8(d, i) > rd_i8(s, i) ? rd_i8(d, i) : rd_i8(s, i)); break; // PMAXSB
    case 0x3D: for (size_t i = 0; i < 4;  ++i) wr_i32(r, i, rd_i32(d, i) > rd_i32(s, i) ? rd_i32(d, i) : rd_i32(s, i)); break; // PMAXSD
    case 0x3E: for (size_t i = 0; i < 8;  ++i) wr_u16(r, i, rd_u16(d, i) > rd_u16(s, i) ? rd_u16(d, i) : rd_u16(s, i)); break; // PMAXUW
    case 0x3F: for (size_t i = 0; i < 4;  ++i) wr_u32(r, i, rd_u32(d, i) > rd_u32(s, i) ? rd_u32(d, i) : rd_u32(s, i)); break; // PMAXUD
    case 0x40: // PMULLD
        for (size_t i = 0; i < 4; ++i) wr_u32(r, i, rd_u32(d, i) * rd_u32(s, i));
        break;
    case 0x41: { // PHMINPOSUW
        uint16_t min_v = rd_u16(s, 0);
        uint16_t min_i = 0;
        for (uint16_t i = 1; i < 8; ++i) {
            const uint16_t v = rd_u16(s, i);
            if (v < min_v) { min_v = v; min_i = i; }
        }
        wr_u16(r, 0, min_v);
        wr_u16(r, 1, min_i);
        break;
    }
    default:
        raise_ud_ctx(ctx);
        return;
    }

    isa_vec_write_reg(ctx, dst_reg, 128, r, false);
}

// ============================================================================
// 4. SSE4.1 & PCLMULQDQ (66 0F 3A xx imm8)
// ============================================================================

inline bool is_sse_0f3a_ext_opcode(uint8_t op3) {
    return op3 == 0x08 || op3 == 0x09 || op3 == 0x0C || op3 == 0x0D ||
           op3 == 0x17 || op3 == 0x21 || op3 == 0x40 || op3 == 0x41 ||
           op3 == 0x42 || op3 == 0x44;
}

inline double isa_round_f64_lane(double x, uint32_t rc) {
    uint64_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &x, 8);
    const uint64_t sign = bits & 0x8000000000000000ULL;
    const uint32_t exp  = (uint32_t)((bits >> 52) & 0x7FFu);
    if (exp == 0x7FFu || (bits & 0x7FFFFFFFFFFFFFFFULL) == 0ULL || exp >= 1023u + 52u) {
        return x;
    }
    const int64_t ti = (int64_t)x;
    const double t = (double)ti;
    const double diff = x - t;
    double r = t;
    if (rc == 1u) {
        if (diff < 0.0) r = t - 1.0;
    }
    else if (rc == 2u) {
        if (diff > 0.0) r = t + 1.0;
    }
    else if (rc == 0u) {
        const double ad = (diff < 0.0) ? -diff : diff;
        if (ad > 0.5 || (ad == 0.5 && (ti & 1LL) != 0)) {
            r = (sign != 0ULL) ? (t - 1.0) : (t + 1.0);
        }
    }
    if (r == 0.0) {
        double z = 0.0;
        CPUEAXH_MEMCPY(&z, &sign, 8);
        return z;
    }
    return r;
}

inline float isa_round_f32_lane(float x, uint32_t rc) {
    uint32_t bits = 0;
    CPUEAXH_MEMCPY(&bits, &x, 4);
    const uint32_t sign = bits & 0x80000000u;
    const uint32_t exp  = (bits >> 23) & 0xFFu;
    if (exp == 0xFFu || (bits & 0x7FFFFFFFu) == 0u || exp >= 127u + 23u) {
        return x;
    }
    const double r64 = isa_round_f64_lane((double)x, rc);
    float r = (float)r64;
    if (r == 0.0f) {
        CPUEAXH_MEMCPY(&r, &sign, 4);
    }
    return r;
}

inline void execute_sse_0f3a_ext(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    cpu_decode_legacy_prefixes(ctx, code, code_size, &offset, &has_lock);
    if (has_lock || !ctx->operand_size_override || offset + 3 > code_size ||
        code[offset] != 0x0F || code[offset + 1] != 0x3A) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op3 = code[offset + 2];
    offset += 3;

    DecodedInstruction inst = {};
    inst.opcode = op3;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    if (!isa_parse_imm(ctx, code, code_size, &offset, 1, false, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int dst_reg = isa_reg_index(ctx, inst.modrm);
    const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;
    const uint8_t imm = (uint8_t)inst.immediate;

    uint8_t d[64] = {};
    uint8_t s[64] = {};
    uint8_t r[64] = {};
    isa_vec_read_reg(ctx, dst_reg, 128, d);
    const size_t read_bytes = (op3 == 0x21 && is_mem) ? 4u : 16u;
    if (is_mem && op3 != 0x17) {
        if (read_bytes == 16u && (inst.mem_address & 0xFULL) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        if (!isa_vec_read_mem(ctx, inst.mem_address, read_bytes, s)) return;
    }
    else if (!is_mem) {
        isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, s);
    }

    if (op3 == 0x08) { // ROUNDPS
        const uint32_t rc = (imm & 0x04u) ? ((ctx->mxcsr >> 13) & 3u) : (uint32_t)(imm & 3u);
        for (size_t i = 0; i < 4; ++i) {
            float v = 0.0f;
            CPUEAXH_MEMCPY(&v, s + i * 4, 4);
            v = isa_round_f32_lane(v, rc);
            CPUEAXH_MEMCPY(r + i * 4, &v, 4);
        }
    }
    else if (op3 == 0x09) { // ROUNDPD
        const uint32_t rc = (imm & 0x04u) ? ((ctx->mxcsr >> 13) & 3u) : (uint32_t)(imm & 3u);
        for (size_t i = 0; i < 2; ++i) {
            double v = 0.0;
            CPUEAXH_MEMCPY(&v, s + i * 8, 8);
            v = isa_round_f64_lane(v, rc);
            CPUEAXH_MEMCPY(r + i * 8, &v, 8);
        }
    }
    else if (op3 == 0x0C) { // BLENDPS
        for (size_t i = 0; i < 4; ++i) CPUEAXH_MEMCPY(r + i * 4, ((imm >> i) & 1u) ? (s + i * 4) : (d + i * 4), 4);
    }
    else if (op3 == 0x0D) { // BLENDPD
        for (size_t i = 0; i < 2; ++i) CPUEAXH_MEMCPY(r + i * 8, ((imm >> i) & 1u) ? (s + i * 8) : (d + i * 8), 8);
    }
    else if (op3 == 0x21) { // INSERTPS
        CPUEAXH_MEMCPY(r, d, 16);
        const size_t src_idx = is_mem ? 0u : (size_t)((imm >> 6) & 3u);
        const size_t dst_idx = (size_t)((imm >> 4) & 3u);
        CPUEAXH_MEMCPY(r + dst_idx * 4, s + src_idx * 4, 4);
        for (size_t i = 0; i < 4; ++i) {
            if ((imm >> i) & 1u) {
                const uint32_t z = 0;
                CPUEAXH_MEMCPY(r + i * 4, &z, 4);
            }
        }
    }
    else if (op3 == 0x40) { // DPPS
        CpuMxcsrRoundingGuard mxcsr_guard(ctx);
        float sum = 0.0f;
        for (size_t i = 0; i < 4; ++i) {
            if ((imm >> (4 + i)) & 1u) {
                float a = 0, b = 0;
                CPUEAXH_MEMCPY(&a, d + i * 4, 4);
                CPUEAXH_MEMCPY(&b, s + i * 4, 4);
                sum += a * b;
            }
        }
        for (size_t i = 0; i < 4; ++i) {
            const float v = ((imm >> i) & 1u) ? sum : 0.0f;
            CPUEAXH_MEMCPY(r + i * 4, &v, 4);
        }
    }
    else if (op3 == 0x41) { // DPPD
        CpuMxcsrRoundingGuard mxcsr_guard(ctx);
        double sum = 0.0;
        for (size_t i = 0; i < 2; ++i) {
            if ((imm >> (4 + i)) & 1u) {
                double a = 0, b = 0;
                CPUEAXH_MEMCPY(&a, d + i * 8, 8);
                CPUEAXH_MEMCPY(&b, s + i * 8, 8);
                sum += a * b;
            }
        }
        for (size_t i = 0; i < 2; ++i) {
            const double v = ((imm >> i) & 1u) ? sum : 0.0;
            CPUEAXH_MEMCPY(r + i * 8, &v, 8);
        }
    }
    else if (op3 == 0x17) { // EXTRACTPS r/m32, xmm, imm8
        const size_t idx = (size_t)(imm & 3u);
        uint32_t lane = 0;
        CPUEAXH_MEMCPY(&lane, d + idx * 4, 4);
        isa_write_rm(ctx, inst.modrm, inst.mem_address, 32, (uint64_t)lane);
        return;
    }
    else if (op3 == 0x42) { // MPSADBW
        const size_t src_off = (size_t)((imm & 3u) * 4u);
        const size_t dst_off = (size_t)(((imm >> 2) & 1u) * 4u);
        for (size_t i = 0; i < 8; ++i) {
            uint16_t sum = 0;
            for (size_t k = 0; k < 4; ++k) {
                int diff = (int)d[dst_off + i + k] - (int)s[src_off + k];
                sum = (uint16_t)(sum + (uint16_t)(diff < 0 ? -diff : diff));
            }
            CPUEAXH_MEMCPY(r + i * 2, &sum, 2);
        }
    }
    else if (op3 == 0x44) { // PCLMULQDQ (carry-less 64x64 -> 128)
        uint64_t a = 0, b = 0;
        CPUEAXH_MEMCPY(&a, d + ((imm & 0x01u) ? 8 : 0), 8);
        CPUEAXH_MEMCPY(&b, s + ((imm & 0x10u) ? 8 : 0), 8);
        uint64_t lo = 0, hi = 0;
        for (int i = 0; i < 64; ++i) {
            if ((b >> i) & 1ULL) {
                lo ^= (a << i);
                if (i > 0) hi ^= (a >> (64 - i));
            }
        }
        CPUEAXH_MEMCPY(r + 0, &lo, 8);
        CPUEAXH_MEMCPY(r + 8, &hi, 8);
    }
    else {
        raise_ud_ctx(ctx);
        return;
    }

    isa_vec_write_reg(ctx, dst_reg, 128, r, false);
}

// ============================================================================
// 5. Core MMX & EMMS (NP 0F 77 EMMS, NP 0F 6F/7F MOVQ, NP 0F DB/DF/EB/EF)
// ============================================================================

inline void execute_mmx_core(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    bool has_rep = false;
    const bool allow_rex = cpu_allows_rex_prefix(ctx);

    ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false;
    ctx->operand_size_override = ctx->address_size_override = false;
    while (offset < code_size) {
        const uint8_t p = code[offset];
        if (p == 0x66) { ctx->operand_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0x67) { ctx->address_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF2 || p == 0xF3) { has_rep = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF0) { has_lock = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (allow_rex && p >= 0x40 && p <= 0x4F) {
            ctx->rex_present = true;
            ctx->rex_w = ((p >> 3) & 1) != 0;
            ctx->rex_r = ((p >> 2) & 1) != 0;
            ctx->rex_x = ((p >> 1) & 1) != 0;
            ctx->rex_b = (p & 1) != 0;
            offset++;
        }
        else if (p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E || p == 0x64 || p == 0x65) { ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else break;
    }

    if (has_lock || has_rep || ctx->operand_size_override || offset + 2 > code_size || code[offset] != 0x0F) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op2 = code[offset + 1];
    offset += 2;

    if (op2 == 0x77) { // EMMS
        ctx->last_inst_size = (int)offset;
        ctx->x87_tag_word = 0xFFFFu;
        ctx->x87_mmx_active = 0;
        return;
    }

    DecodedInstruction inst = {};
    inst.opcode = op2;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int mm_reg = (inst.modrm >> 3) & 0x07;
    const int mm_rm  = inst.modrm & 0x07;
    const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;

    if (op2 == 0x7F) { // MOVQ mm/m64, mm
        const uint64_t val = ctx->mm[mm_reg];
        if (is_mem) {
            write_memory_qword(ctx, inst.mem_address, val);
            if (cpu_has_exception(ctx)) return;
        }
        else {
            ctx->mm[mm_rm] = val;
        }
        ctx->x87_tag_word = 0u;
        ctx->x87_status_word &= (uint16_t)~(7u << 11);
        ctx->x87_mmx_active = 1;
        return;
    }

    const uint64_t src = is_mem ? read_memory_qword(ctx, inst.mem_address) : ctx->mm[mm_rm];
    if (cpu_has_exception(ctx)) return;

    switch (op2) {
    case 0x6F: ctx->mm[mm_reg] = src; break;                       // MOVQ mm, mm/m64
    case 0xDB: ctx->mm[mm_reg] = ctx->mm[mm_reg] & src; break;     // PAND
    case 0xDF: ctx->mm[mm_reg] = (~ctx->mm[mm_reg]) & src; break;  // PANDN
    case 0xEB: ctx->mm[mm_reg] = ctx->mm[mm_reg] | src; break;     // POR
    case 0xEF: ctx->mm[mm_reg] = ctx->mm[mm_reg] ^ src; break;     // PXOR
    default: raise_ud_ctx(ctx); return;
    }
    ctx->x87_tag_word = 0u;
    ctx->x87_status_word &= (uint16_t)~(7u << 11);
    ctx->x87_mmx_active = 1;
}

// ============================================================================
// 6. Legacy Non-VEX SSE3 Vector Ops:
//    MOVDDUP (F2 0F 12), MOVSLDUP (F3 0F 12), MOVSHDUP (F3 0F 16),
//    HADDPD/PS (66/F2 0F 7C), HSUBPD/PS (66/F2 0F 7D), ADDSUBPD/PS (66/F2 0F D0)
// ============================================================================

inline void execute_sse3_legacy(CPU_CONTEXT* ctx, uint8_t* code, size_t code_size) {
    size_t offset = 0;
    bool has_lock = false;
    const bool allow_rex = cpu_allows_rex_prefix(ctx);

    ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false;
    ctx->operand_size_override = ctx->address_size_override = false;
    while (offset < code_size) {
        const uint8_t p = code[offset];
        if (p == 0x66) { ctx->operand_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0x67) { ctx->address_size_override = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (p == 0xF0) { has_lock = true; ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else if (allow_rex && p >= 0x40 && p <= 0x4F) {
            ctx->rex_present = true;
            ctx->rex_w = ((p >> 3) & 1) != 0;
            ctx->rex_r = ((p >> 2) & 1) != 0;
            ctx->rex_x = ((p >> 1) & 1) != 0;
            ctx->rex_b = (p & 1) != 0;
            offset++;
        }
        else if (p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E ||
                 p == 0x64 || p == 0x65 || p == 0xF2 || p == 0xF3) { ctx->rex_present = ctx->rex_w = ctx->rex_r = ctx->rex_x = ctx->rex_b = false; offset++; }
        else break;
    }

    const uint8_t mp = peek_mandatory_prefix(code, (int)offset);
    if (has_lock || offset + 2 > code_size || code[offset] != 0x0F) {
        raise_ud_ctx(ctx);
        return;
    }
    const uint8_t op2 = code[offset + 1];
    offset += 2;

    DecodedInstruction inst = {};
    inst.opcode = op2;
    inst.address_size = cpu_decode_default_address_size(ctx);
    if (!isa_parse_modrm_disp(ctx, code, code_size, &offset, &inst)) return;
    isa_finalize_ea(ctx, &inst, offset);

    const int dst_reg = isa_reg_index(ctx, inst.modrm);
    const bool is_mem = ((inst.modrm >> 6) & 0x03u) != 3u;

    if (op2 == 0x12 && mp == 0xF2) { // MOVDDUP xmm1, xmm2/m64
        uint64_t q0 = 0;
        if (is_mem) {
            q0 = read_memory_qword(ctx, inst.mem_address);
            if (cpu_has_exception(ctx)) return;
        }
        else {
            uint8_t s[64] = {};
            isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, s);
            CPUEAXH_MEMCPY(&q0, s, 8);
        }
        uint8_t r[64] = {};
        CPUEAXH_MEMCPY(r + 0, &q0, 8);
        CPUEAXH_MEMCPY(r + 8, &q0, 8);
        isa_vec_write_reg(ctx, dst_reg, 128, r, false);
        return;
    }

    // All remaining SSE3 ops take xmm2/m128 (16-byte aligned in legacy non-VEX mode)
    uint8_t d[64] = {}, s[64] = {}, r[64] = {};
    isa_vec_read_reg(ctx, dst_reg, 128, d);
    if (is_mem) {
        if ((inst.mem_address & 0xFULL) != 0ULL) {
            raise_gp_ctx(ctx, 0);
            return;
        }
        if (!isa_vec_read_mem(ctx, inst.mem_address, 16, s)) return;
    }
    else {
        isa_vec_read_reg(ctx, isa_rm_index(ctx, inst.modrm), 128, s);
    }

    if ((op2 == 0x12 || op2 == 0x16) && mp == 0xF3) { // MOVSLDUP / MOVSHDUP
        const size_t odd = (op2 == 0x16) ? 4u : 0u;
        CPUEAXH_MEMCPY(r + 0,  s + 0 + odd, 4);
        CPUEAXH_MEMCPY(r + 4,  s + 0 + odd, 4);
        CPUEAXH_MEMCPY(r + 8,  s + 8 + odd, 4);
        CPUEAXH_MEMCPY(r + 12, s + 8 + odd, 4);
        isa_vec_write_reg(ctx, dst_reg, 128, r, false);
        return;
    }

    if ((op2 == 0x7C || op2 == 0x7D || op2 == 0xD0) && mp == 0x66) { // HADDPD / HSUBPD / ADDSUBPD
        CpuMxcsrRoundingGuard mxcsr_guard(ctx);
        double d0 = 0, d1 = 0, s0 = 0, s1 = 0, r0 = 0, r1 = 0;
        CPUEAXH_MEMCPY(&d0, d + 0, 8); CPUEAXH_MEMCPY(&d1, d + 8, 8);
        CPUEAXH_MEMCPY(&s0, s + 0, 8); CPUEAXH_MEMCPY(&s1, s + 8, 8);
        if (op2 == 0x7C)      { r0 = d0 + d1; r1 = s0 + s1; }
        else if (op2 == 0x7D) { r0 = d0 - d1; r1 = s0 - s1; }
        else                  { r0 = d0 - s0; r1 = d1 + s1; }
        CPUEAXH_MEMCPY(r + 0, &r0, 8); CPUEAXH_MEMCPY(r + 8, &r1, 8);
        isa_vec_write_reg(ctx, dst_reg, 128, r, false);
        return;
    }

    if ((op2 == 0x7C || op2 == 0x7D || op2 == 0xD0) && mp == 0xF2) { // HADDPS / HSUBPS / ADDSUBPS
        CpuMxcsrRoundingGuard mxcsr_guard(ctx);
        float df[4] = {}, sf[4] = {}, rf[4] = {};
        CPUEAXH_MEMCPY(df, d, 16);
        CPUEAXH_MEMCPY(sf, s, 16);
        if (op2 == 0x7C) {
            rf[0] = df[0] + df[1]; rf[1] = df[2] + df[3];
            rf[2] = sf[0] + sf[1]; rf[3] = sf[2] + sf[3];
        }
        else if (op2 == 0x7D) {
            rf[0] = df[0] - df[1]; rf[1] = df[2] - df[3];
            rf[2] = sf[0] - sf[1]; rf[3] = sf[2] - sf[3];
        }
        else {
            rf[0] = df[0] - sf[0]; rf[1] = df[1] + sf[1];
            rf[2] = df[2] - sf[2]; rf[3] = df[3] + sf[3];
        }
        CPUEAXH_MEMCPY(r, rf, 16);
        isa_vec_write_reg(ctx, dst_reg, 128, r, false);
        return;
    }

    raise_ud_ctx(ctx);
}
