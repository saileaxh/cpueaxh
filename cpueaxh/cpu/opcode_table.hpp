// cpu/opcode_table.hpp - Table-driven O(1) opcode & ModRM group dispatch tables
// for x86-64 scalar instructions, replacing ad-hoc if/else chains in decoder.hpp.

#pragma once

#include "decoded.hpp"
#include "isa_scalar.hpp"

// Group 1 (0x80 / 0x81 / 0x82 / 0x83): indexed by ModRM.reg (0..7)
inline DecodedExecuteFn cpu_opcode_group1_handler(uint8_t reg) {
    static const DecodedExecuteFn k_group1[8] = {
        execute_add,
        execute_or,
        execute_adc,
        execute_sbb,
        execute_and,
        execute_sub,
        execute_xor,
        execute_cmp,
    };
    return (reg < 8u) ? k_group1[reg] : NULL;
}

// Group 2 (0xC0 / 0xC1 / 0xD0 / 0xD1 / 0xD2 / 0xD3): indexed by ModRM.reg (0..7)
inline DecodedExecuteFn cpu_opcode_group2_handler(uint8_t reg) {
    static const DecodedExecuteFn k_group2[8] = {
        execute_rol,
        execute_ror,
        execute_rcl,
        execute_rcr,
        execute_shl,
        execute_shr,
        execute_shl, // undocumented SAL/SHL alias (/6)
        execute_sar,
    };
    return (reg < 8u) ? k_group2[reg] : NULL;
}

// Direct 1-byte ALU/Control/Stack opcode table (0x00..0xFF).
// Returns NULL for opcodes that require ModRM group inspection or special handling.
inline DecodedExecuteFn cpu_opcode_1byte_direct_handler(uint8_t opc) {
    switch (opc & 0xF8u) {
    case 0x00u: return (opc <= 0x05u) ? execute_add : NULL;
    case 0x08u: return (opc <= 0x0Du) ? execute_or  : NULL;
    case 0x10u: return (opc <= 0x15u) ? execute_adc : NULL;
    case 0x18u: return (opc <= 0x1Du) ? execute_sbb : NULL;
    case 0x20u: return (opc <= 0x25u) ? execute_and : NULL;
    case 0x28u: return (opc <= 0x2Du) ? execute_sub : NULL;
    case 0x30u: return (opc <= 0x35u) ? execute_xor : NULL;
    case 0x38u: return (opc <= 0x3Du) ? execute_cmp : NULL;
    case 0x50u: return execute_push;
    case 0x58u: return execute_pop;
    case 0x70u:
    case 0x78u: return execute_jcc;
    default: break;
    }
    if (opc == 0x84u || opc == 0x85u || opc == 0xA8u || opc == 0xA9u) {
        return execute_test;
    }
    return NULL;
}
