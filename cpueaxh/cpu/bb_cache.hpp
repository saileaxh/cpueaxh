// cpu/bb_cache.hpp - Pure-interpreter Basic Block cache with intra-block
// Dead-Flag Elimination (DFE) and direct block chaining.
//
// Design constraints:
//   * Zero executable memory / shellcode allocation (safe under Windows HVCI
//     and kernel-mode drivers).
//   * Zero STL / exceptions / RTTI; allocates solely via CPUEAXH_ALLOC_ZEROED
//     so user-mode and kernel-mode (kcpueaxh) share the exact same code.
//   * Fully compatible with both Guest mode and Host mode (including byte
//     patch overlays, SMC self-modifying code, and Escape callbacks).

#pragma once

#include "../cpueaxh_platform.hpp"
#include "../memory/manager.hpp"
#include "def.h"
#include "decoded.hpp"
#include "inst_cache.hpp"

#define CPU_BB_CACHE_BITS 10u
#define CPU_BB_CACHE_SIZE (1u << CPU_BB_CACHE_BITS)
#define CPU_BB_CACHE_MASK (CPU_BB_CACHE_SIZE - 1u)
#define CPU_BB_MAX_OPS    24u

enum BBOpKind : uint8_t {
    BB_OP_NONE = 0,

    // Flag-free 64-bit ALU micro-ops (produced by Dead-Flag Elimination).
    BB_OP_ADD64_RR_NF,
    BB_OP_SUB64_RR_NF,
    BB_OP_XOR64_RR_NF,
    BB_OP_AND64_RR_NF,
    BB_OP_OR64_RR_NF,
    BB_OP_ADD64_RI_NF,
    BB_OP_SUB64_RI_NF,
    BB_OP_XOR64_RI_NF,
    BB_OP_AND64_RI_NF,
    BB_OP_OR64_RI_NF,
    BB_OP_ALU64_LOAD_NF,

    // Flag-free 32-bit ALU micro-ops (produced by Dead-Flag Elimination).
    BB_OP_ADD32_RR_NF,
    BB_OP_SUB32_RR_NF,
    BB_OP_XOR32_RR_NF,
    BB_OP_AND32_RR_NF,
    BB_OP_OR32_RR_NF,
    BB_OP_ADD32_RI_NF,
    BB_OP_SUB32_RI_NF,
    BB_OP_XOR32_RI_NF,
    BB_OP_AND32_RI_NF,
    BB_OP_OR32_RI_NF,

    // Flag-free INC / DEC / constant SHIFT micro-ops (produced by DFE).
    BB_OP_INC64_R_NF,
    BB_OP_DEC64_R_NF,
    BB_OP_INC32_R_NF,
    BB_OP_DEC32_R_NF,
    BB_OP_SHL64_RI_NF,
    BB_OP_SHR64_RI_NF,
    BB_OP_SAR64_RI_NF,
    BB_OP_SHL32_RI_NF,
    BB_OP_SHR32_RI_NF,
    BB_OP_SAR32_RI_NF,
    BB_OP_IMUL64_RR_NF,
    BB_OP_IMUL32_RR_NF,

    // Full-flag 64-bit / 32-bit ALU, INC/DEC, SHIFT, IMUL & TEST micro-ops.
    BB_OP_ALU64_RR,
    BB_OP_ALU64_RI,
    BB_OP_ALU32_RR,
    BB_OP_ALU32_RI,
    BB_OP_INC64_R,
    BB_OP_DEC64_R,
    BB_OP_INC32_R,
    BB_OP_DEC32_R,
    BB_OP_SHIFT64_RI,
    BB_OP_SHIFT32_RI,
    BB_OP_IMUL64_RR,
    BB_OP_IMUL32_RR,
    BB_OP_TEST64_RR,
    BB_OP_TEST32_RR,
    BB_OP_ALU64_LOAD,

    // Data movement, bit-ops & stack micro-ops (never modify RFLAGS).
    BB_OP_MOV64_RR,
    BB_OP_MOV32_RR,
    BB_OP_MOV32_RI,
    BB_OP_MOV64_RI32,
    BB_OP_MOVSXD_RR,
    BB_OP_MOVZX8_RR,
    BB_OP_MOVZX16_RR,
    BB_OP_NOT64_R,
    BB_OP_NOT32_R,
    BB_OP_CMOVCC64_RR,
    BB_OP_CMOVCC32_RR,
    BB_OP_LEA64_DISP,
    BB_OP_LEA64_SIB,
    BB_OP_LEA64_RIP,
    BB_OP_MOV64_LOAD,
    BB_OP_MOV64_LOAD_SIB,
    BB_OP_MOV64_LOAD_RIP,
    BB_OP_MOV64_STORE,
    BB_OP_MOV64_STORE_SIB,
    BB_OP_MOV64_STORE_RIP,
    BB_OP_MOV32_LOAD,
    BB_OP_MOV32_LOAD_RIP,
    BB_OP_MOV32_STORE,
    BB_OP_MOV32_STORE_RIP,
    BB_OP_MOVZX8_LOAD,
    BB_OP_MOVZX8_LOAD_SIB,
    BB_OP_MOVZX16_LOAD,
    BB_OP_MOVZX16_LOAD_SIB,
    BB_OP_PUSH_R64,
    BB_OP_POP_R64,

    // Block-terminating control-flow micro-ops (always at ops[count - 1]).
    BB_OP_JCC_LONG,
    BB_OP_JMP_LONG,
    BB_OP_JMP_R64,
    BB_OP_CALL_REL32,
    BB_OP_CALL_R64,
    BB_OP_RET_NEAR64,

    // Macro-op fused compare/test/dec + conditional branch superinstructions.
    BB_OP_CMP64_RR_JCC,
    BB_OP_CMP64_RI_JCC,
    BB_OP_CMP32_RR_JCC,
    BB_OP_CMP32_RI_JCC,
    BB_OP_TEST64_RR_JCC,
    BB_OP_TEST32_RR_JCC,
    BB_OP_DEC64_R_JCC,
    BB_OP_DEC32_R_JCC,

    // General fallback to cached DecodedInst (SIMD, complex ALU, etc.).
    BB_OP_FALLBACK,

    // Zero-overhead direct-threaded block terminator sentinel (appended at ops[count]).
    BB_OP_END_BLOCK,
    BB_OP_KIND_COUNT
};

enum BBOpFlags : uint8_t {
    BB_OP_FLAG_MAY_FAULT   = 1u << 0,
    BB_OP_FLAG_MAY_WRITE   = 1u << 1, // May write memory (check SMC version after op).
    BB_OP_FLAG_IS_BRANCH   = 1u << 2,
};

// 6-bit architectural arithmetic flag mask for intra-block DFE.
#define BB_FL_CF  0x01u
#define BB_FL_PF  0x02u
#define BB_FL_AF  0x04u
#define BB_FL_ZF  0x08u
#define BB_FL_SF  0x10u
#define BB_FL_OF  0x20u
#define BB_FL_ALL 0x3Fu

struct BBMicroOp {
    uint8_t  kind;
    uint8_t  u_op;        // DecodedAluOp or Jcc condition (0..15)
    uint8_t  u_dst;       // dst / base GPR (0..15)
    uint8_t  u_src;       // src / base GPR (0..15)
    int32_t  imm32;       // signed disp32 / imm32 / CMP imm32
    uint16_t rip_off;     // offset from BasicBlock::start_rip
    uint8_t  length;      // encoded instruction length
    uint8_t  op_flags;    // BBOpFlags bitset
    union {
        struct {
            uint16_t ic_slot_idx; // InstCache slot index for BB_OP_FALLBACK (validated by tag/ver)
            uint8_t  sib_index;   // SIB index GPR (0..15) or 0xFF when no index
            uint8_t  sib_scale;   // SIB scale shift (0..3)
        };
        int32_t branch_rel32;     // Fused JCC signed rel32 target displacement
    };
};
static_assert(sizeof(BBMicroOp) == 16, "BBMicroOp must remain 16 bytes for ASM direct threading");

// Compact BasicBlock header (48 bytes). Variable-length micro-ops are packed
// tightly into BasicBlockCache::op_pool starting at `op_offset` (followed by a
// trailing BB_OP_END_BLOCK sentinel).
struct BasicBlock {
    uint64_t     start_rip;
    uint64_t     end_rip;               // exclusive upper RIP bound of covered straight-line code
    uint64_t     phys_tag;              // physical code tag (== start_rip in flat mode)
    uint64_t     version;               // page code_version snapshot for phys_tag
    uint32_t     op_offset;             // start index into BasicBlockCache::op_pool
    uint16_t     next_idx;              // chained fallthrough / not-taken BB slot
    uint16_t     target_idx;            // chained taken-branch BB slot
    uint8_t      mode_bits;             // InstCacheModeKey::bits snapshot
    uint8_t      count;                 // number of micro-ops (excluding trailing sentinel)
    uint8_t      all_known_not_escape;  // 1 if every op in block is KNOWN_NOT_ESCAPE
    uint8_t      ends_with_branch;      // 1 if ops[count - 1] updates RIP itself
    uint8_t      has_next;
    uint8_t      has_target;
    uint8_t      inst_count;            // architectural guest x86 instructions in block (>= count)
    uint8_t      reserved0;
};

struct BasicBlockCache {
    BasicBlock* slots;
    BBMicroOp*  op_pool;
    uint32_t    slot_count;
    uint32_t    slot_mask;
    uint32_t    op_pool_used;
    uint32_t    op_pool_capacity;
};

inline uint32_t cpu_bb_cache_index(const BasicBlockCache* cache, uint64_t rip) {
    const uint64_t mixed = rip ^ (rip >> 11) ^ (rip >> 23);
    return (uint32_t)(mixed & cache->slot_mask);
}

inline bool cpu_bb_cache_init(BasicBlockCache* cache, uint32_t slot_bits = CPU_BB_CACHE_BITS) {
    if (!cache) {
        return false;
    }
    if (slot_bits < 6u) {
        slot_bits = 6u;
    }
    else if (slot_bits > 14u) {
        slot_bits = 14u;
    }
    const uint32_t count = 1u << slot_bits;
    const uint32_t op_cap = count * 6u; // avg ~6 ops per real x86-64 basic block
    cache->slots = reinterpret_cast<BasicBlock*>(
        CPUEAXH_ALLOC(sizeof(BasicBlock) * count));
    if (!cache->slots) {
        cache->op_pool = NULL;
        cache->slot_count = 0;
        cache->slot_mask = 0;
        cache->op_pool_used = 0;
        cache->op_pool_capacity = 0;
        return false;
    }
    cache->op_pool = reinterpret_cast<BBMicroOp*>(
        CPUEAXH_ALLOC(sizeof(BBMicroOp) * op_cap));
    if (!cache->op_pool) {
        CPUEAXH_FREE(cache->slots);
        cache->slots = NULL;
        cache->slot_count = 0;
        cache->slot_mask = 0;
        cache->op_pool_used = 0;
        cache->op_pool_capacity = 0;
        return false;
    }
    for (uint32_t i = 0; i < count; ++i) {
        cache->slots[i].count = 0;
    }
    cache->slot_count = count;
    cache->slot_mask = count - 1u;
    cache->op_pool_used = 0;
    cache->op_pool_capacity = op_cap;
    return true;
}

inline void cpu_bb_cache_destroy(BasicBlockCache* cache) {
    if (!cache) {
        return;
    }
    if (cache->op_pool) {
        CPUEAXH_FREE(cache->op_pool);
        cache->op_pool = NULL;
    }
    if (cache->slots) {
        CPUEAXH_FREE(cache->slots);
        cache->slots = NULL;
    }
    cache->slot_count = 0;
    cache->slot_mask = 0;
    cache->op_pool_used = 0;
    cache->op_pool_capacity = 0;
}

inline void cpu_bb_cache_flush(BasicBlockCache* cache) {
    if (!cache || !cache->slots || cache->slot_count == 0) {
        return;
    }
    CPUEAXH_MEMSET(cache->slots, 0, sizeof(BasicBlock) * cache->slot_count);
    cache->op_pool_used = 0;
}

// Allocate `count` contiguous micro-ops from the block arena. If the arena is
// full, reset the block table and arena in O(1) amortized time so no stale
// `op_offset` can ever dangle.
inline BBMicroOp* cpu_bb_arena_alloc(BasicBlockCache* cache, uint8_t count, uint32_t* out_offset) {
    if (!cache || !cache->op_pool || count == 0 || count > cache->op_pool_capacity) {
        return NULL;
    }
    if (cache->op_pool_used + count > cache->op_pool_capacity) {
        CPUEAXH_MEMSET(cache->slots, 0, sizeof(BasicBlock) * cache->slot_count);
        cache->op_pool_used = 0;
    }
    const uint32_t off = cache->op_pool_used;
    cache->op_pool_used += count;
    *out_offset = off;
    return &cache->op_pool[off];
}

// Intra-block Dead-Flag Elimination (DFE).
// Walks the compiled block backwards from the exit (where all flags are
// conservatively assumed live) and downgrades ALU ops whose written flags are
// provably overwritten before any possible reader or faulting instruction.
inline void cpu_bb_run_dfe(BasicBlock* bb, BBMicroOp* ops) {
    uint8_t live = BB_FL_ALL;
    for (int i = (int)bb->count - 1; i >= 0; --i) {
        BBMicroOp* op = &ops[i];
        const bool may_fault = (op->op_flags & BB_OP_FLAG_MAY_FAULT) != 0;

        if (op->kind == BB_OP_ALU64_RR || op->kind == BB_OP_ALU64_RI) {
            const uint8_t u = op->u_op;
            if (u == DECODED_ALU_ADD || u == DECODED_ALU_SUB) {
                if (live == 0) {
                    if (op->kind == BB_OP_ALU64_RR) {
                        op->kind = (u == DECODED_ALU_ADD) ? BB_OP_ADD64_RR_NF : BB_OP_SUB64_RR_NF;
                    }
                    else {
                        op->kind = (u == DECODED_ALU_ADD) ? BB_OP_ADD64_RI_NF : BB_OP_SUB64_RI_NF;
                    }
                }
                live = may_fault ? BB_FL_ALL : 0;
            }
            else if (u == DECODED_ALU_CMP) {
                live = may_fault ? BB_FL_ALL : 0;
            }
            else if (u == DECODED_ALU_XOR || u == DECODED_ALU_AND || u == DECODED_ALU_OR) {
                if (live == 0) {
                    if (op->kind == BB_OP_ALU64_RR) {
                        op->kind = (u == DECODED_ALU_XOR) ? BB_OP_XOR64_RR_NF
                                 : (u == DECODED_ALU_AND) ? BB_OP_AND64_RR_NF
                                                          : BB_OP_OR64_RR_NF;
                    }
                    else {
                        op->kind = (u == DECODED_ALU_XOR) ? BB_OP_XOR64_RI_NF
                                 : (u == DECODED_ALU_AND) ? BB_OP_AND64_RI_NF
                                                          : BB_OP_OR64_RI_NF;
                    }
                }
                live = may_fault ? BB_FL_ALL : 0;
            }
            else {
                live = BB_FL_ALL;
            }
        }
        else if (op->kind == BB_OP_ALU32_RR || op->kind == BB_OP_ALU32_RI) {
            const uint8_t u = op->u_op;
            if (u == DECODED_ALU_ADD || u == DECODED_ALU_SUB) {
                if (live == 0) {
                    if (op->kind == BB_OP_ALU32_RR) {
                        op->kind = (u == DECODED_ALU_ADD) ? BB_OP_ADD32_RR_NF : BB_OP_SUB32_RR_NF;
                    }
                    else {
                        op->kind = (u == DECODED_ALU_ADD) ? BB_OP_ADD32_RI_NF : BB_OP_SUB32_RI_NF;
                    }
                }
                live = may_fault ? BB_FL_ALL : 0;
            }
            else if (u == DECODED_ALU_CMP) {
                live = may_fault ? BB_FL_ALL : 0;
            }
            else if (u == DECODED_ALU_XOR || u == DECODED_ALU_AND || u == DECODED_ALU_OR) {
                if (live == 0) {
                    if (op->kind == BB_OP_ALU32_RR) {
                        op->kind = (u == DECODED_ALU_XOR) ? BB_OP_XOR32_RR_NF
                                 : (u == DECODED_ALU_AND) ? BB_OP_AND32_RR_NF
                                                          : BB_OP_OR32_RR_NF;
                    }
                    else {
                        op->kind = (u == DECODED_ALU_XOR) ? BB_OP_XOR32_RI_NF
                                 : (u == DECODED_ALU_AND) ? BB_OP_AND32_RI_NF
                                                          : BB_OP_OR32_RI_NF;
                    }
                }
                live = may_fault ? BB_FL_ALL : 0;
            }
            else {
                live = BB_FL_ALL;
            }
        }
        else if (op->kind == BB_OP_TEST64_RR || op->kind == BB_OP_TEST32_RR ||
                 op->kind == BB_OP_CMP64_RR_JCC || op->kind == BB_OP_CMP64_RI_JCC ||
                 op->kind == BB_OP_CMP32_RR_JCC || op->kind == BB_OP_CMP32_RI_JCC ||
                 op->kind == BB_OP_TEST64_RR_JCC || op->kind == BB_OP_TEST32_RR_JCC) {
            live = (op->kind == BB_OP_TEST64_RR || op->kind == BB_OP_TEST32_RR)
                ? (may_fault ? BB_FL_ALL : 0)
                : 0;
        }
        else if (op->kind == BB_OP_INC64_R || op->kind == BB_OP_DEC64_R ||
                 op->kind == BB_OP_INC32_R || op->kind == BB_OP_DEC32_R ||
                 op->kind == BB_OP_DEC64_R_JCC || op->kind == BB_OP_DEC32_R_JCC) {
            // INC/DEC write OF|SF|ZF|AF|PF and preserve CF.
            if ((live & (uint8_t)~BB_FL_CF) == 0) {
                switch (op->kind) {
                case BB_OP_INC64_R: op->kind = BB_OP_INC64_R_NF; break;
                case BB_OP_DEC64_R: op->kind = BB_OP_DEC64_R_NF; break;
                case BB_OP_INC32_R: op->kind = BB_OP_INC32_R_NF; break;
                case BB_OP_DEC32_R: op->kind = BB_OP_DEC32_R_NF; break;
                default: break;
                }
            }
            const bool is_fused_dec = (op->kind == BB_OP_DEC64_R_JCC || op->kind == BB_OP_DEC32_R_JCC);
            live = (!is_fused_dec && may_fault) ? BB_FL_ALL : (uint8_t)(live & BB_FL_CF);
        }
        else if (op->kind == BB_OP_SHIFT64_RI || op->kind == BB_OP_SHIFT32_RI) {
            // Constant shifts (count >= 1) overwrite CF|PF|ZF|SF (and OF when count == 1).
            if (live == 0) {
                if (op->kind == BB_OP_SHIFT64_RI) {
                    op->kind = (op->u_op == 0) ? BB_OP_SHL64_RI_NF
                             : (op->u_op == 1) ? BB_OP_SHR64_RI_NF
                                               : BB_OP_SAR64_RI_NF;
                }
                else {
                    op->kind = (op->u_op == 0) ? BB_OP_SHL32_RI_NF
                             : (op->u_op == 1) ? BB_OP_SHR32_RI_NF
                                               : BB_OP_SAR32_RI_NF;
                }
            }
            const uint8_t killed = (op->u_src == 1)
                ? (uint8_t)BB_FL_ALL
                : (uint8_t)(BB_FL_CF | BB_FL_PF | BB_FL_AF | BB_FL_ZF | BB_FL_SF);
            live = may_fault ? BB_FL_ALL : (uint8_t)(live & (uint8_t)~killed);
        }
        else if (op->kind == BB_OP_ALU64_LOAD) {
            // Load may fault before writing flags: preceding ops must keep
            // full flags live, but this op itself can skip flag synthesis if
            // its written flags are dead after it completes.
            const uint8_t u = op->u_op;
            if ((u == DECODED_ALU_ADD || u == DECODED_ALU_SUB ||
                 u == DECODED_ALU_XOR || u == DECODED_ALU_AND || u == DECODED_ALU_OR) &&
                live == 0) {
                op->kind = BB_OP_ALU64_LOAD_NF;
            }
            live = BB_FL_ALL;
        }
        else if (op->kind == BB_OP_IMUL64_RR || op->kind == BB_OP_IMUL32_RR) {
            if ((live & (uint8_t)(BB_FL_CF | BB_FL_OF)) == 0) {
                op->kind = (op->kind == BB_OP_IMUL64_RR) ? BB_OP_IMUL64_RR_NF : BB_OP_IMUL32_RR_NF;
            }
            live = may_fault ? BB_FL_ALL : (uint8_t)(live & (uint8_t)~(BB_FL_CF | BB_FL_OF));
        }
        else if (op->kind == BB_OP_MOV64_RR || op->kind == BB_OP_MOV32_RR ||
                 op->kind == BB_OP_MOV32_RI || op->kind == BB_OP_MOV64_RI32 ||
                 op->kind == BB_OP_MOVSXD_RR ||
                 op->kind == BB_OP_MOVZX8_RR || op->kind == BB_OP_MOVZX16_RR ||
                 op->kind == BB_OP_NOT64_R || op->kind == BB_OP_NOT32_R ||
                 op->kind == BB_OP_LEA64_DISP || op->kind == BB_OP_LEA64_SIB ||
                 op->kind == BB_OP_LEA64_RIP ||
                 op->kind == BB_OP_JMP_LONG || op->kind == BB_OP_JMP_R64) {
            if (may_fault) {
                live = BB_FL_ALL;
            }
        }
        else {
            // Memory ops, stack ops, branches, and fallbacks may read flags or
            // fault; conservatively mark all flags live before them.
            live = BB_FL_ALL;
        }
    }
}
