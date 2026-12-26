// cpu/dispatch_helpers.hpp - Stateless instruction-byte inspection helpers
// shared by the decoder and the executor.
//
// These previously lived as static functions inside executor.hpp; they were
// hoisted here so both the legacy (per-step) decode path in the executor and
// the new cache-aware decoder can share them.

#pragma once

#include "../cpueaxh_platform.hpp"
#include "def.h"

#define MAX_INST_FETCH 15

inline uint16_t peek_opcode(const CPU_CONTEXT* ctx, const uint8_t* buf, int len, int* prefix_len) {
    int i = 0;
    while (i < len) {
        uint8_t b = buf[i];
        if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
            b == 0x64 || b == 0x65 ||
            b == 0x66 || b == 0x67 ||
            b == 0xF0 || b == 0xF2 || b == 0xF3) {
            i++; continue;
        }
        if (cpu_allows_rex_prefix(ctx) && b >= 0x40 && b <= 0x4F) { i++; continue; }
        break;
    }
    *prefix_len = i;
    if (i >= len) return 0xFFFF;
    uint8_t opc = buf[i];
    if (opc == 0x0F && i + 1 < len)
        return (uint16_t)(0x0F00 | buf[i + 1]);
    return opc;
}

inline uint8_t peek_repeat_prefix(const uint8_t* buf, int prefix_len) {
    uint8_t repeat_prefix = 0;
    for (int i = 0; i < prefix_len; i++) {
        if (buf[i] == 0xF2 || buf[i] == 0xF3) {
            repeat_prefix = buf[i];
        }
    }
    return repeat_prefix;
}

inline uint8_t peek_mandatory_prefix(const uint8_t* buf, int prefix_len) {
    // Per Intel SDM Vol. 2A 2.1.1, Group 1 F2H/F3H prefixes always take
    // precedence over Group 3 66H as a mandatory SIMD/scalar prefix regardless
    // of prefix byte order (e.g. F3 66 0F BC is 16-bit TZCNT, not BSF).
    // Between F2H and F3H, the last one preceding the opcode wins.
    uint8_t rep_prefix = 0;
    bool has_66 = false;
    for (int i = 0; i < prefix_len; i++) {
        if (buf[i] == 0xF2 || buf[i] == 0xF3) {
            rep_prefix = buf[i];
        }
        else if (buf[i] == 0x66) {
            has_66 = true;
        }
    }
    return rep_prefix ? rep_prefix : (has_66 ? 0x66 : 0x00);
}

inline int peek_segment_override(const uint8_t* buf, int prefix_len) {
    int segment_override = -1;
    for (int i = 0; i < prefix_len; i++) {
        int decoded_segment = cpu_decode_segment_override(buf[i]);
        if (decoded_segment >= 0) {
            segment_override = decoded_segment;
        }
    }
    return segment_override;
}

inline bool is_branch_opcode(uint16_t opc) {
    if (opc >= 0x0F80 && opc <= 0x0F8F) return true;
    if (opc > 0x00FF) return false;
    switch (opc & 0xFF) {
    case 0x70: case 0x71: case 0x72: case 0x73:
    case 0x74: case 0x75: case 0x76: case 0x77:
    case 0x78: case 0x79: case 0x7A: case 0x7B:
    case 0x7C: case 0x7D: case 0x7E: case 0x7F:
    case 0xE0: case 0xE1: case 0xE2: case 0xE3:
    case 0xEB: case 0xE9: case 0xEA:
    case 0xE8: case 0x9A:
    case 0xC2: case 0xC3: case 0xCA: case 0xCB:
    case 0xCF:
    case 0xFF:
        return true;
    default:
        return false;
    }
}

inline uint8_t peek_modrm_reg_field(const uint8_t* buf, int fetched, int prefix_len, int opc_offset) {
    int pos = prefix_len + opc_offset;
    return (pos < fetched) ? (uint8_t)((buf[pos] >> 3) & 0x07) : 0xFF;
}

// Returns the ModRM mod field (high 2 bits) at the given offset past the
// opcode, or 0xFF when the buffer is too short. Used by the decoder to tell
// register-form encodings (mod == 0b11) from memory operands.
inline uint8_t peek_modrm_mod_field(const uint8_t* buf, int fetched, int prefix_len, int opc_offset) {
    int pos = prefix_len + opc_offset;
    return (pos < fetched) ? (uint8_t)((buf[pos] >> 6) & 0x03) : 0xFF;
}

inline int decode_near_ret_operand_size(CPU_CONTEXT* ctx, const uint8_t* buf, int fetched, int* prefix_len_out, bool* has_lock_out = NULL) {
    int prefix_len = 0;
    bool operand_size_override = false;
    bool has_lock = false;
    while (prefix_len < fetched) {
        const uint8_t prefix = buf[prefix_len];
        if (prefix == 0x66) {
            operand_size_override = true;
            prefix_len++;
            continue;
        }
        if (prefix == 0xF0) {
            has_lock = true;
            prefix_len++;
            continue;
        }
        if (prefix == 0x67 || prefix == 0xF2 || prefix == 0xF3 ||
            prefix == 0x26 || prefix == 0x2E || prefix == 0x36 || prefix == 0x3E ||
            prefix == 0x64 || prefix == 0x65) {
            prefix_len++;
            continue;
        }
        if (cpu_allows_rex_prefix(ctx) && prefix >= 0x40 && prefix <= 0x4F) {
            prefix_len++;
            continue;
        }
        break;
    }

    if (prefix_len_out) {
        *prefix_len_out = prefix_len;
    }
    if (has_lock_out) {
        *has_lock_out = has_lock;
    }
    if (cpu_is_64bit_code(ctx)) {
        return operand_size_override ? 16 : 64;
    }
    return operand_size_override ? 16 : 32;
}

inline void cpu_scan_vex_pre_prefixes(const uint8_t* code,
                                      size_t code_size,
                                      size_t* out_vex_off,
                                      int* out_seg_override = NULL,
                                      bool* out_addr_override = NULL) {
    size_t i = 0;
    int seg = -1;
    bool addr_ov = false;
    while (i < code_size) {
        const uint8_t b = code[i];
        const int s = cpu_decode_segment_override(b);
        if (s >= 0) {
            seg = s;
            ++i;
            continue;
        }
        if (b == 0x67) {
            addr_ov = true;
            ++i;
            continue;
        }
        break;
    }
    if (out_vex_off) *out_vex_off = i;
    if (out_seg_override) *out_seg_override = seg;
    if (out_addr_override) *out_addr_override = addr_ov;
}

inline bool cpu_is_vex_or_evex_at(const CPU_CONTEXT* ctx,
                                  const uint8_t* code,
                                  size_t code_size,
                                  size_t pos,
                                  uint8_t expected_lead) {
    if (!code || pos >= code_size || code[pos] != expected_lead) {
        return false;
    }
    if (ctx && !ctx->cs.descriptor.long_mode) {
        if (pos + 1 >= code_size || (code[pos + 1] & 0xC0u) != 0xC0u) {
            return false;
        }
    }
    return true;
}

inline bool cpu_step_may_touch_vector_state(const uint8_t* buf, int fetched, int prefix_len, uint16_t opc, uint8_t mandatory_prefix) {
    if (fetched <= 0 || !buf) {
        return false;
    }

    size_t vex_pos = 0;
    cpu_scan_vex_pre_prefixes(buf, (size_t)fetched, &vex_pos);
    if (vex_pos < (size_t)fetched && (buf[vex_pos] == 0xC5 || buf[vex_pos] == 0xC4 || buf[vex_pos] == 0x62)) {
        return true;
    }

    if (opc <= 0x00FF) {
        return false;
    }

    if ((opc >= 0x0F40 && opc <= 0x0F4F) ||
        (opc >= 0x0F80 && opc <= 0x0F8F) ||
        (opc >= 0x0F90 && opc <= 0x0F9F) ||
        opc == 0x0FA0 || opc == 0x0FA1 || opc == 0x0FA2 || opc == 0x0FA8 || opc == 0x0FA9 ||
        opc == 0x0FAF ||
        opc == 0x0FB0 || opc == 0x0FB1 || opc == 0x0FB6 || opc == 0x0FB7 || opc == 0x0FBC || opc == 0x0FBD || opc == 0x0FBE || opc == 0x0FBF ||
        opc == 0x0FA3 || opc == 0x0FAB || opc == 0x0FB3 || opc == 0x0FBB || opc == 0x0FBA ||
        opc == 0x0FC0 || opc == 0x0FC1 ||
        (opc >= 0x0FC8 && opc <= 0x0FCF) ||
        opc == 0x0F00 || opc == 0x0F01 || opc == 0x0F05 || opc == 0x0F20 || opc == 0x0F22 || opc == 0x0F31 || opc == 0x0F34 || opc == 0x0F1F) {
        return false;
    }

    if (opc == 0x0FC7 || opc == 0x0F1E) {
        return false;
    }

    if ((opc == 0x0F0D || opc == 0x0F18) ||
        (opc == 0x0F2B && mandatory_prefix == 0x00)) {
        return opc == 0x0F2B;
    }

    return true;
}
