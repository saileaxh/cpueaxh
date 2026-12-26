// cpu/unified_decode.hpp - Single authoritative legacy prefix & operand/address
// size frontend decoder shared across instruction decoders.
//
// Enforces architectural long-mode REX gating (0x40..0x4F are only REX prefixes
// when cpu_allows_rex_prefix(ctx) is true, never in 32-bit compatibility mode)
// and eliminates duplicated prefix loops across instructions/*.hpp.

#pragma once

#include "def.h"

inline void cpu_decode_legacy_prefixes(CPU_CONTEXT* ctx,
                                       const uint8_t* code,
                                       size_t code_size,
                                       size_t* io_offset,
                                       bool* out_has_lock)
{
    ctx->rex_present = false;
    ctx->rex_w = false;
    ctx->rex_r = false;
    ctx->rex_x = false;
    ctx->rex_b = false;
    ctx->operand_size_override = false;
    ctx->address_size_override = false;

    bool has_lock = false;
    size_t offset = io_offset ? *io_offset : 0;
    const bool allow_rex = cpu_allows_rex_prefix(ctx);

    auto clear_rex = [&]() {
        ctx->rex_present = false;
        ctx->rex_w = false;
        ctx->rex_r = false;
        ctx->rex_x = false;
        ctx->rex_b = false;
    };

    while (offset < code_size) {
        const uint8_t prefix = code[offset];
        if (prefix == 0x66) {
            ctx->operand_size_override = true;
            clear_rex();
            offset++;
        }
        else if (prefix == 0x67) {
            ctx->address_size_override = true;
            clear_rex();
            offset++;
        }
        else if (allow_rex && prefix >= 0x40 && prefix <= 0x4F) {
            ctx->rex_present = true;
            ctx->rex_w = ((prefix >> 3) & 1) != 0;
            ctx->rex_r = ((prefix >> 2) & 1) != 0;
            ctx->rex_x = ((prefix >> 1) & 1) != 0;
            ctx->rex_b = (prefix & 1) != 0;
            offset++;
        }
        else if (prefix == 0xF0) {
            has_lock = true;
            clear_rex();
            offset++;
        }
        else if (prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E ||
                 prefix == 0x64 || prefix == 0x65 || prefix == 0xF2 || prefix == 0xF3) {
            clear_rex();
            offset++;
        }
        else {
            break;
        }
    }

    if (io_offset) {
        *io_offset = offset;
    }
    if (out_has_lock) {
        *out_has_lock = has_lock;
    }
}

inline int cpu_decode_default_operand_size(const CPU_CONTEXT* ctx) {
    if (cpu_is_64bit_code(ctx) && ctx->rex_w) {
        return 64;
    }
    const int def_size = cpu_default_operand_size(ctx);
    if (ctx->operand_size_override) {
        return (def_size == 16) ? 32 : 16;
    }
    return def_size;
}

inline int cpu_decode_default_address_size(const CPU_CONTEXT* ctx) {
    const int def_size = cpu_default_address_size(ctx);
    if (ctx->address_size_override) {
        return (def_size == 64) ? 32 : ((def_size == 32) ? 16 : 32);
    }
    return def_size;
}
