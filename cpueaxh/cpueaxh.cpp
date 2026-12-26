#include "cpueaxh.hpp"
#include "cpueaxh_core.hpp"

#if defined(_WIN32) && !defined(CPUEAXH_PLATFORM_KERNEL) && !defined(_KERNEL_MODE) && !defined(_NTDDK_) && !defined(_WDM_INCLUDED_) && !defined(_NTIFS_)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

uint64_t cpueaxh_platform_now_us() {
    static LARGE_INTEGER cached_freq = {};
    if (cached_freq.QuadPart == 0) {
        LARGE_INTEGER f = {};
        if (QueryPerformanceFrequency(&f) && f.QuadPart > 0) {
            cached_freq = f;
        }
        else {
            return 0;
        }
    }
    LARGE_INTEGER counter = {};
    if (!QueryPerformanceCounter(&counter) || counter.QuadPart < 0) {
        return 0;
    }
    const uint64_t c = (uint64_t)counter.QuadPart;
    const uint64_t f = (uint64_t)cached_freq.QuadPart;
    return (c / f) * 1000000ULL + ((c % f) * 1000000ULL) / f;
}
#endif

#define CPUEAXH_MAX_HOOKS 64

#if defined(CPUEAXH_PLATFORM_KERNEL) || defined(_KERNEL_MODE) || defined(_NTDDK_) || defined(_WDM_INCLUDED_) || defined(_NTIFS_)
extern "C" int _fltused = 0;
#endif

#if defined(_MSC_VER) && defined(_M_X64)
extern "C" cpueaxh_err cpueaxh_host_call_asm(cpueaxh_x86_context* context, cpueaxh_cb_host_bridge_t bridge, void* bridge_block);
#endif

// Keep host_bridge.asm hardcoded offsets in lockstep with cpueaxh_x86_context.
static_assert(offsetof(cpueaxh_x86_context, regs) == 0, "host_bridge.asm CTX_RAX offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, rip) == 128, "host_bridge.asm CTX_RIP offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, rflags) == 136, "host_bridge.asm CTX_RFLAGS offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, xmm) == 144, "host_bridge.asm CTX_XMM0 offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, ymm_upper) == 400, "host_bridge.asm CTX_YMM_UPPER0 offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, mxcsr) == 1296, "host_bridge.asm CTX_MXCSR offset mismatch");

struct CPUEAXH_HOST_BRIDGE_BLOCK {
    uint64_t host_rsp;
    uint64_t context_ptr;
    uint64_t guest_rsp;
    uint64_t saved_stack0;
    uint64_t saved_stack1;
    uint64_t saved_stack2;
    uint64_t saved_rax;
    uint64_t has_avx;
};

static_assert(offsetof(CPUEAXH_HOST_BRIDGE_BLOCK, has_avx) == 56, "host_bridge.asm BLOCK_HAS_AVX offset mismatch");

struct CPUEAXH_HOOK_ENTRY {
    bool used;
    cpueaxh_hook handle;
    uint32_t type;
    cpueaxh_cb_hookcode_t code_callback;
    cpueaxh_cb_hookmem_t mem_callback;
    cpueaxh_cb_hookmem_invalid_t invalid_mem_callback;
    void* user_data;
    uint64_t begin;
    uint64_t end;
};

struct CPUEAXH_ESCAPE_ENTRY {
    cpueaxh_hook handle;
    cpueaxh_escape_insn_id instruction_id;
    cpueaxh_cb_escape_t callback;
    void* user_data;
    uint64_t begin;
    uint64_t end;
};

struct cpueaxh_engine {
    MEMORY_MANAGER memory_manager;
    CPU_CONTEXT context;
    InstCache inst_cache;
    BasicBlockCache bb_cache;
    CPUEAXH_HOOK_ENTRY hooks[CPUEAXH_MAX_HOOKS];
    uint16_t hook_type_counts[CPUEAXH_HOOK_MEM_FETCH_PROT + 1];
    uint64_t escape_active_mask;
    uint16_t escape_any_count;
    CPUEAXH_ESCAPE_ENTRY* escapes;
    size_t escape_count;
    size_t escape_capacity;
    CPUEAXH_HOST_BRIDGE_BLOCK* active_bridge_block;
    cpueaxh_hook next_hook;
    uint32_t memory_mode;
    uint32_t cache_profile;
    uint32_t hook_state_ver;
    int stop_requested;
    uint8_t host_has_avx;
    cpueaxh_err last_error;
};

static void cpueaxh_release_caches(cpueaxh_engine* engine) {
    if (!engine) {
        return;
    }
    cpu_bb_cache_destroy(&engine->bb_cache);
    cpu_inst_cache_destroy(&engine->inst_cache);
    engine->context.bb_cache = NULL;
    engine->context.inst_cache = NULL;
}

static void cpueaxh_ensure_caches(cpueaxh_engine* engine) {
    if (!engine || engine->cache_profile == CPUEAXH_CACHE_PROFILE_NONE) {
        return;
    }
    uint32_t ic_bits = CPU_INST_CACHE_BITS;
    uint32_t bb_bits = CPU_BB_CACHE_BITS;
    switch (engine->cache_profile) {
    case CPUEAXH_CACHE_PROFILE_TINY:
        ic_bits = 9u;  // 512 slots
        bb_bits = 8u;  // 256 slots + 1536 ops
        break;
    case CPUEAXH_CACHE_PROFILE_PERF:
        ic_bits = 12u; // 4096 slots
        bb_bits = 11u; // 2048 slots + 12288 ops
        break;
    case CPUEAXH_CACHE_PROFILE_DEFAULT:
    default:
        ic_bits = CPU_INST_CACHE_BITS; // 2048 slots
        bb_bits = CPU_BB_CACHE_BITS;   // 1024 slots + 6144 ops
        break;
    }
    if (!engine->inst_cache.slots) {
        if (cpu_inst_cache_init(&engine->inst_cache, ic_bits)) {
            engine->context.inst_cache = &engine->inst_cache;
        }
    }
    if (engine->inst_cache.slots && !engine->bb_cache.slots) {
        if (cpu_bb_cache_init(&engine->bb_cache, bb_bits)) {
            engine->context.bb_cache = &engine->bb_cache;
        }
    }
}

static void cpueaxh_copy_segment_out(cpueaxh_x86_segment* out_segment, const SegmentRegister* in_segment) {
    out_segment->selector = in_segment->selector;
    out_segment->reserved0 = 0;
    out_segment->descriptor.base = in_segment->descriptor.base;
    out_segment->descriptor.limit = in_segment->descriptor.limit;
    out_segment->descriptor.type = in_segment->descriptor.type;
    out_segment->descriptor.dpl = in_segment->descriptor.dpl;
    out_segment->descriptor.present = in_segment->descriptor.present ? 1u : 0u;
    out_segment->descriptor.granularity = in_segment->descriptor.granularity ? 1u : 0u;
    out_segment->descriptor.db = in_segment->descriptor.db ? 1u : 0u;
    out_segment->descriptor.long_mode = in_segment->descriptor.long_mode ? 1u : 0u;
}

static void cpueaxh_copy_segment_in(SegmentRegister* out_segment, const cpueaxh_x86_segment* in_segment) {
    out_segment->selector = in_segment->selector;
    out_segment->descriptor.base = in_segment->descriptor.base;
    out_segment->descriptor.limit = in_segment->descriptor.limit;
    out_segment->descriptor.type = in_segment->descriptor.type;
    out_segment->descriptor.dpl = in_segment->descriptor.dpl;
    out_segment->descriptor.present = in_segment->descriptor.present != 0;
    out_segment->descriptor.granularity = in_segment->descriptor.granularity != 0;
    out_segment->descriptor.db = in_segment->descriptor.db != 0;
    out_segment->descriptor.long_mode = in_segment->descriptor.long_mode != 0;
}

static void cpueaxh_copy_xmm_out(cpueaxh_x86_xmm* out_xmm, const XMMRegister* in_xmm) {
    out_xmm->low = in_xmm->low;
    out_xmm->high = in_xmm->high;
}

static void cpueaxh_copy_xmm_in(XMMRegister* out_xmm, const cpueaxh_x86_xmm* in_xmm) {
    out_xmm->low = in_xmm->low;
    out_xmm->high = in_xmm->high;
}

static void cpueaxh_copy_ymm_out(cpueaxh_x86_ymm* out_ymm, const XMMRegister* lower, const XMMRegister* upper) {
    cpueaxh_copy_xmm_out(&out_ymm->lower, lower);
    cpueaxh_copy_xmm_out(&out_ymm->upper, upper);
}

static void cpueaxh_copy_ymm_in(XMMRegister* out_lower, XMMRegister* out_upper, const cpueaxh_x86_ymm* in_ymm) {
    cpueaxh_copy_xmm_in(out_lower, &in_ymm->lower);
    cpueaxh_copy_xmm_in(out_upper, &in_ymm->upper);
}

static void cpueaxh_copy_zmm_out(cpueaxh_x86_zmm* out_zmm, const XMMRegister* lower0, const XMMRegister* lower1, const ZMMUpperRegister* upper) {
    cpueaxh_copy_ymm_out(&out_zmm->lower, lower0, lower1);
    cpueaxh_copy_ymm_out(&out_zmm->upper, &upper->lower, &upper->upper);
}

static void cpueaxh_copy_zmm_in(XMMRegister* out_lower0, XMMRegister* out_lower1, ZMMUpperRegister* out_upper, const cpueaxh_x86_zmm* in_zmm) {
    cpueaxh_copy_ymm_in(out_lower0, out_lower1, &in_zmm->lower);
    cpueaxh_copy_ymm_in(&out_upper->lower, &out_upper->upper, &in_zmm->upper);
}

static SegmentRegister* cpueaxh_select_segment(CPU_CONTEXT* context, int regid) {
    switch (regid) {
    case CPUEAXH_X86_REG_ES_SELECTOR:
    case CPUEAXH_X86_REG_ES_BASE:
    case CPUEAXH_X86_REG_ES_LIMIT:
    case CPUEAXH_X86_REG_ES_TYPE:
    case CPUEAXH_X86_REG_ES_DPL:
    case CPUEAXH_X86_REG_ES_PRESENT:
    case CPUEAXH_X86_REG_ES_GRANULARITY:
    case CPUEAXH_X86_REG_ES_DB:
    case CPUEAXH_X86_REG_ES_LONG_MODE:
        return &context->es;
    case CPUEAXH_X86_REG_CS_SELECTOR:
    case CPUEAXH_X86_REG_CS_BASE:
    case CPUEAXH_X86_REG_CS_LIMIT:
    case CPUEAXH_X86_REG_CS_TYPE:
    case CPUEAXH_X86_REG_CS_DPL:
    case CPUEAXH_X86_REG_CS_PRESENT:
    case CPUEAXH_X86_REG_CS_GRANULARITY:
    case CPUEAXH_X86_REG_CS_DB:
    case CPUEAXH_X86_REG_CS_LONG_MODE:
        return &context->cs;
    case CPUEAXH_X86_REG_SS_SELECTOR:
    case CPUEAXH_X86_REG_SS_BASE:
    case CPUEAXH_X86_REG_SS_LIMIT:
    case CPUEAXH_X86_REG_SS_TYPE:
    case CPUEAXH_X86_REG_SS_DPL:
    case CPUEAXH_X86_REG_SS_PRESENT:
    case CPUEAXH_X86_REG_SS_GRANULARITY:
    case CPUEAXH_X86_REG_SS_DB:
    case CPUEAXH_X86_REG_SS_LONG_MODE:
        return &context->ss;
    case CPUEAXH_X86_REG_DS_SELECTOR:
    case CPUEAXH_X86_REG_DS_BASE:
    case CPUEAXH_X86_REG_DS_LIMIT:
    case CPUEAXH_X86_REG_DS_TYPE:
    case CPUEAXH_X86_REG_DS_DPL:
    case CPUEAXH_X86_REG_DS_PRESENT:
    case CPUEAXH_X86_REG_DS_GRANULARITY:
    case CPUEAXH_X86_REG_DS_DB:
    case CPUEAXH_X86_REG_DS_LONG_MODE:
        return &context->ds;
    case CPUEAXH_X86_REG_FS_SELECTOR:
    case CPUEAXH_X86_REG_FS_BASE:
    case CPUEAXH_X86_REG_FS_LIMIT:
    case CPUEAXH_X86_REG_FS_TYPE:
    case CPUEAXH_X86_REG_FS_DPL:
    case CPUEAXH_X86_REG_FS_PRESENT:
    case CPUEAXH_X86_REG_FS_GRANULARITY:
    case CPUEAXH_X86_REG_FS_DB:
    case CPUEAXH_X86_REG_FS_LONG_MODE:
        return &context->fs;
    case CPUEAXH_X86_REG_GS_SELECTOR:
    case CPUEAXH_X86_REG_GS_BASE:
    case CPUEAXH_X86_REG_GS_LIMIT:
    case CPUEAXH_X86_REG_GS_TYPE:
    case CPUEAXH_X86_REG_GS_DPL:
    case CPUEAXH_X86_REG_GS_PRESENT:
    case CPUEAXH_X86_REG_GS_GRANULARITY:
    case CPUEAXH_X86_REG_GS_DB:
    case CPUEAXH_X86_REG_GS_LONG_MODE:
        return &context->gs;
    default:
        return NULL;
    }
}

static const SegmentRegister* cpueaxh_select_segment(const CPU_CONTEXT* context, int regid) {
    return cpueaxh_select_segment(const_cast<CPU_CONTEXT*>(context), regid);
}

enum CPUEAXH_SEGMENT_FIELD_KIND {
    CPUEAXH_SEGMENT_FIELD_SELECTOR,
    CPUEAXH_SEGMENT_FIELD_BASE,
    CPUEAXH_SEGMENT_FIELD_LIMIT,
    CPUEAXH_SEGMENT_FIELD_TYPE,
    CPUEAXH_SEGMENT_FIELD_DPL,
    CPUEAXH_SEGMENT_FIELD_PRESENT,
    CPUEAXH_SEGMENT_FIELD_GRANULARITY,
    CPUEAXH_SEGMENT_FIELD_DB,
    CPUEAXH_SEGMENT_FIELD_LONG_MODE,
    CPUEAXH_SEGMENT_FIELD_NONE
};

static CPUEAXH_SEGMENT_FIELD_KIND cpueaxh_segment_field_kind_from_regid(int regid) {
    switch (regid) {
    case CPUEAXH_X86_REG_ES_SELECTOR:
    case CPUEAXH_X86_REG_CS_SELECTOR:
    case CPUEAXH_X86_REG_SS_SELECTOR:
    case CPUEAXH_X86_REG_DS_SELECTOR:
    case CPUEAXH_X86_REG_FS_SELECTOR:
    case CPUEAXH_X86_REG_GS_SELECTOR:
        return CPUEAXH_SEGMENT_FIELD_SELECTOR;
    case CPUEAXH_X86_REG_ES_BASE:
    case CPUEAXH_X86_REG_CS_BASE:
    case CPUEAXH_X86_REG_SS_BASE:
    case CPUEAXH_X86_REG_DS_BASE:
    case CPUEAXH_X86_REG_FS_BASE:
    case CPUEAXH_X86_REG_GS_BASE:
        return CPUEAXH_SEGMENT_FIELD_BASE;
    case CPUEAXH_X86_REG_ES_LIMIT:
    case CPUEAXH_X86_REG_CS_LIMIT:
    case CPUEAXH_X86_REG_SS_LIMIT:
    case CPUEAXH_X86_REG_DS_LIMIT:
    case CPUEAXH_X86_REG_FS_LIMIT:
    case CPUEAXH_X86_REG_GS_LIMIT:
        return CPUEAXH_SEGMENT_FIELD_LIMIT;
    case CPUEAXH_X86_REG_ES_TYPE:
    case CPUEAXH_X86_REG_CS_TYPE:
    case CPUEAXH_X86_REG_SS_TYPE:
    case CPUEAXH_X86_REG_DS_TYPE:
    case CPUEAXH_X86_REG_FS_TYPE:
    case CPUEAXH_X86_REG_GS_TYPE:
        return CPUEAXH_SEGMENT_FIELD_TYPE;
    case CPUEAXH_X86_REG_ES_DPL:
    case CPUEAXH_X86_REG_CS_DPL:
    case CPUEAXH_X86_REG_SS_DPL:
    case CPUEAXH_X86_REG_DS_DPL:
    case CPUEAXH_X86_REG_FS_DPL:
    case CPUEAXH_X86_REG_GS_DPL:
        return CPUEAXH_SEGMENT_FIELD_DPL;
    case CPUEAXH_X86_REG_ES_PRESENT:
    case CPUEAXH_X86_REG_CS_PRESENT:
    case CPUEAXH_X86_REG_SS_PRESENT:
    case CPUEAXH_X86_REG_DS_PRESENT:
    case CPUEAXH_X86_REG_FS_PRESENT:
    case CPUEAXH_X86_REG_GS_PRESENT:
        return CPUEAXH_SEGMENT_FIELD_PRESENT;
    case CPUEAXH_X86_REG_ES_GRANULARITY:
    case CPUEAXH_X86_REG_CS_GRANULARITY:
    case CPUEAXH_X86_REG_SS_GRANULARITY:
    case CPUEAXH_X86_REG_DS_GRANULARITY:
    case CPUEAXH_X86_REG_FS_GRANULARITY:
    case CPUEAXH_X86_REG_GS_GRANULARITY:
        return CPUEAXH_SEGMENT_FIELD_GRANULARITY;
    case CPUEAXH_X86_REG_ES_DB:
    case CPUEAXH_X86_REG_CS_DB:
    case CPUEAXH_X86_REG_SS_DB:
    case CPUEAXH_X86_REG_DS_DB:
    case CPUEAXH_X86_REG_FS_DB:
    case CPUEAXH_X86_REG_GS_DB:
        return CPUEAXH_SEGMENT_FIELD_DB;
    case CPUEAXH_X86_REG_ES_LONG_MODE:
    case CPUEAXH_X86_REG_CS_LONG_MODE:
    case CPUEAXH_X86_REG_SS_LONG_MODE:
    case CPUEAXH_X86_REG_DS_LONG_MODE:
    case CPUEAXH_X86_REG_FS_LONG_MODE:
    case CPUEAXH_X86_REG_GS_LONG_MODE:
        return CPUEAXH_SEGMENT_FIELD_LONG_MODE;
    default:
        return CPUEAXH_SEGMENT_FIELD_NONE;
    }
}

static void cpueaxh_context_out(cpueaxh_x86_context* out_context, const CPU_CONTEXT* in_context) {
    CPUEAXH_MEMCPY(out_context->regs, in_context->regs, sizeof(out_context->regs));
    CPUEAXH_MEMCPY(out_context->xmm, in_context->xmm, sizeof(out_context->xmm));
    CPUEAXH_MEMCPY(out_context->ymm_upper, in_context->ymm_upper, sizeof(out_context->ymm_upper));
    CPUEAXH_MEMCPY(out_context->zmm_upper, in_context->zmm_upper, sizeof(out_context->zmm_upper));
    CPUEAXH_MEMCPY(out_context->opmask, in_context->opmask, sizeof(out_context->opmask));
    CPUEAXH_MEMCPY(out_context->mm, in_context->mm, sizeof(out_context->mm));
    out_context->rip = in_context->rip;
    out_context->rflags = in_context->rflags;
    out_context->mxcsr = in_context->mxcsr;
    out_context->reserved0 = 0;
    cpueaxh_copy_segment_out(&out_context->es, &in_context->es);
    cpueaxh_copy_segment_out(&out_context->cs, &in_context->cs);
    cpueaxh_copy_segment_out(&out_context->ss, &in_context->ss);
    cpueaxh_copy_segment_out(&out_context->ds, &in_context->ds);
    cpueaxh_copy_segment_out(&out_context->fs, &in_context->fs);
    cpueaxh_copy_segment_out(&out_context->gs, &in_context->gs);
    out_context->gdtr_base = in_context->gdtr_base;
    out_context->gdtr_limit = in_context->gdtr_limit;
    out_context->reserved1 = 0;
    out_context->ldtr_base = in_context->ldtr_base;
    out_context->ldtr_limit = in_context->ldtr_limit;
    out_context->reserved2 = 0;
    out_context->cpl = in_context->cpl;
    CPUEAXH_MEMSET(out_context->reserved3, 0, sizeof(out_context->reserved3));
    out_context->code_exception = in_context->exception.code;
    out_context->error_code_exception = in_context->exception.error_code;
    out_context->internal_bridge_block = 0;
    CPUEAXH_MEMCPY(out_context->control_regs, in_context->control_regs, sizeof(out_context->control_regs));
    out_context->processor_id = in_context->processor_id;
    out_context->reserved4 = 0;
}

static void cpueaxh_context_in(CPU_CONTEXT* out_context, const cpueaxh_x86_context* in_context) {
    CPUEAXH_MEMCPY(out_context->regs, in_context->regs, sizeof(out_context->regs));
    CPUEAXH_MEMCPY(out_context->xmm, in_context->xmm, sizeof(out_context->xmm));
    CPUEAXH_MEMCPY(out_context->ymm_upper, in_context->ymm_upper, sizeof(out_context->ymm_upper));
    CPUEAXH_MEMCPY(out_context->zmm_upper, in_context->zmm_upper, sizeof(out_context->zmm_upper));
    CPUEAXH_MEMCPY(out_context->opmask, in_context->opmask, sizeof(out_context->opmask));
    CPUEAXH_MEMCPY(out_context->mm, in_context->mm, sizeof(out_context->mm));
    out_context->rip = in_context->rip;
    out_context->rflags = in_context->rflags;
    out_context->mxcsr = in_context->mxcsr;
    cpueaxh_copy_segment_in(&out_context->es, &in_context->es);
    cpueaxh_copy_segment_in(&out_context->cs, &in_context->cs);
    cpueaxh_copy_segment_in(&out_context->ss, &in_context->ss);
    cpueaxh_copy_segment_in(&out_context->ds, &in_context->ds);
    cpueaxh_copy_segment_in(&out_context->fs, &in_context->fs);
    cpueaxh_copy_segment_in(&out_context->gs, &in_context->gs);
    out_context->long_mode_active = true;
    // We just rewrote both long_mode_active and cs.descriptor (via
    // cpueaxh_copy_segment_in above); invalidate the mode-key cache so the
    // next cpu_step recomputes from the new public-API context.
    out_context->cached_mode_key_valid = 0;
    out_context->gdtr_base = in_context->gdtr_base;
    out_context->gdtr_limit = in_context->gdtr_limit;
    out_context->ldtr_base = in_context->ldtr_base;
    out_context->ldtr_limit = in_context->ldtr_limit;
    out_context->cpl = (uint8_t)(in_context->cpl & 0x3u);
    out_context->exception.code = in_context->code_exception;
    out_context->exception.error_code = in_context->error_code_exception;
    CPUEAXH_MEMCPY(out_context->control_regs, in_context->control_regs, sizeof(out_context->control_regs));
    out_context->processor_id = in_context->processor_id;
    if (out_context->mem_mgr && out_context->mem_mgr->paging_enabled) {
        mm_set_paging_state(out_context->mem_mgr, true,
                            out_context->control_regs[REG_CR3],
                            (out_context->msr_efer & (1ULL << 11)) != 0,
                            (out_context->control_regs[REG_CR0] & (1ULL << 16)) != 0,
                            (out_context->control_regs[REG_CR4] & (1ULL << 7)) != 0);
        mm_flush_tlb(out_context->mem_mgr, true);
    }
}

static int cpueaxh_control_reg_index_from_regid(int regid) {
    switch (regid) {
    case CPUEAXH_X86_REG_CR0:
        return 0;
    case CPUEAXH_X86_REG_CR1:
        return 1;
    case CPUEAXH_X86_REG_CR2:
        return 2;
    case CPUEAXH_X86_REG_CR3:
        return 3;
    case CPUEAXH_X86_REG_CR4:
        return 4;
    case CPUEAXH_X86_REG_CR5:
        return 5;
    case CPUEAXH_X86_REG_CR6:
        return 6;
    case CPUEAXH_X86_REG_CR7:
        return 7;
    case CPUEAXH_X86_REG_CR8:
        return 8;
    case CPUEAXH_X86_REG_CR9:
        return 9;
    case CPUEAXH_X86_REG_CR10:
        return 10;
    case CPUEAXH_X86_REG_CR11:
        return 11;
    case CPUEAXH_X86_REG_CR12:
        return 12;
    case CPUEAXH_X86_REG_CR13:
        return 13;
    case CPUEAXH_X86_REG_CR14:
        return 14;
    case CPUEAXH_X86_REG_CR15:
        return 15;
    default:
        return -1;
    }
}

static bool cpueaxh_range_contains(uint64_t begin, uint64_t end, uint64_t address) {
    if (begin == 0 && end == 0) {
        return true;
    }
    if (end == 0) {
        return address >= begin;
    }
    return address >= begin && address <= end;
}

static bool cpueaxh_is_supported_hook_type(uint32_t type) {
    return type == CPUEAXH_HOOK_CODE_PRE || type == CPUEAXH_HOOK_CODE_POST ||
        type == CPUEAXH_HOOK_MEM_READ || type == CPUEAXH_HOOK_MEM_WRITE || type == CPUEAXH_HOOK_MEM_FETCH ||
        type == CPUEAXH_HOOK_MEM_READ_UNMAPPED || type == CPUEAXH_HOOK_MEM_WRITE_UNMAPPED || type == CPUEAXH_HOOK_MEM_FETCH_UNMAPPED ||
        type == CPUEAXH_HOOK_MEM_READ_PROT || type == CPUEAXH_HOOK_MEM_WRITE_PROT || type == CPUEAXH_HOOK_MEM_FETCH_PROT;
}

static bool cpueaxh_is_code_hook_type(uint32_t type) {
    return type == CPUEAXH_HOOK_CODE_PRE || type == CPUEAXH_HOOK_CODE_POST;
}

static bool cpueaxh_is_invalid_memory_hook_type(uint32_t type) {
    return type == CPUEAXH_HOOK_MEM_READ_UNMAPPED || type == CPUEAXH_HOOK_MEM_WRITE_UNMAPPED || type == CPUEAXH_HOOK_MEM_FETCH_UNMAPPED ||
        type == CPUEAXH_HOOK_MEM_READ_PROT || type == CPUEAXH_HOOK_MEM_WRITE_PROT || type == CPUEAXH_HOOK_MEM_FETCH_PROT;
}

static bool cpueaxh_is_hook_type_index_valid(uint32_t type) {
    return type <= CPUEAXH_HOOK_MEM_FETCH_PROT;
}

static bool cpueaxh_is_escape_id_valid(cpueaxh_escape_insn_id instruction_id) {
    return instruction_id == CPUEAXH_ESCAPE_INSN_ANY ||
        (instruction_id > CPUEAXH_ESCAPE_INSN_NONE && instruction_id <= CPUEAXH_ESCAPE_INSN_MAX);
}

static void cpueaxh_rebuild_escape_index(cpueaxh_engine* engine) {
    if (!engine) {
        return;
    }

    uint64_t mask = 0;
    uint16_t any_count = 0;
    for (size_t index = 0; index < engine->escape_count; index++) {
        const cpueaxh_escape_insn_id instruction_id = engine->escapes[index].instruction_id;
        if (instruction_id == CPUEAXH_ESCAPE_INSN_ANY) {
            any_count++;
        }
        else if (instruction_id > CPUEAXH_ESCAPE_INSN_NONE && instruction_id <= CPUEAXH_ESCAPE_INSN_MAX) {
            mask |= (1ULL << instruction_id);
        }
    }
    const uint64_t new_ctx_escape_mask = (any_count != 0) ? ~0ULL : mask;
    const uint64_t old_ctx_escape_mask = engine->context.active_escape_mask;
    engine->escape_active_mask = mask;
    engine->escape_any_count = any_count;
    engine->context.active_escape_mask = new_ctx_escape_mask;
    if ((new_ctx_escape_mask & ~old_ctx_escape_mask) != 0) {
        // Newly registered escape ID: invalidate compiled BBs that may have
        // inlined that opcode when no escape hook was registered for it.
        mm_bump_code_version(&engine->memory_manager);
    }
    if (engine->escape_count != 0) {
        engine->context.active_hook_mask |= CPU_ACTIVE_ESCAPE_BIT;
    }
    else {
        engine->context.active_hook_mask &= ~CPU_ACTIVE_ESCAPE_BIT;
    }
    engine->hook_state_ver++;
}

static inline bool cpueaxh_has_escape_for_id(const cpueaxh_engine* engine, uint32_t instruction_id) {
    if (!engine || instruction_id == CPUEAXH_ESCAPE_INSN_NONE || instruction_id > CPUEAXH_ESCAPE_INSN_MAX) {
        return false;
    }
    return engine->escape_any_count != 0 || ((engine->escape_active_mask & (1ULL << instruction_id)) != 0);
}

static void cpueaxh_adjust_hook_type_count(cpueaxh_engine* engine, uint32_t type, int delta) {
    if (!engine || !cpueaxh_is_hook_type_index_valid(type) || delta == 0) {
        return;
    }

    uint16_t& count = engine->hook_type_counts[type];
    if (delta > 0) {
        count = (uint16_t)(count + (uint16_t)delta);
    }
    else {
        const uint16_t amount = (uint16_t)(-delta);
        count = count > amount ? (uint16_t)(count - amount) : 0;
    }
    if (count != 0) {
        engine->context.active_hook_mask |= (1u << type);
    }
    else {
        engine->context.active_hook_mask &= ~(1u << type);
    }
    engine->hook_state_ver++;
}

void cpu_notify_memory_hook(CPU_CONTEXT* ctx, uint32_t type, uint64_t address, size_t size, uint64_t value) {
    if (!cpu_has_hook_type(ctx, type)) {
        return;
    }

    cpueaxh_engine* engine = ctx->owner_engine;
    for (int index = 0; index < CPUEAXH_MAX_HOOKS; index++) {
        CPUEAXH_HOOK_ENTRY* hook = &engine->hooks[index];
        if (!hook->used || hook->type != type || !hook->mem_callback) {
            continue;
        }

        if (!cpueaxh_range_contains(hook->begin, hook->end, address)) {
            continue;
        }

        hook->mem_callback(engine, type, address, size, value, hook->user_data);
    }
}

bool cpu_notify_invalid_memory_hook(CPU_CONTEXT* ctx, uint32_t type, uint64_t address, size_t size, uint64_t value) {
    if (!cpu_has_hook_type(ctx, type)) {
        return false;
    }

    bool handled = false;
    cpueaxh_engine* engine = ctx->owner_engine;
    for (int index = 0; index < CPUEAXH_MAX_HOOKS; index++) {
        CPUEAXH_HOOK_ENTRY* hook = &engine->hooks[index];
        if (!hook->used || hook->type != type || !hook->invalid_mem_callback) {
            continue;
        }

        if (!cpueaxh_range_contains(hook->begin, hook->end, address)) {
            continue;
        }

        if (hook->invalid_mem_callback(engine, type, address, size, value, hook->user_data) != 0) {
            handled = true;
        }
    }

    return handled;
}

static cpueaxh_err cpueaxh_ensure_escape_capacity(cpueaxh_engine* engine, size_t required_count) {
    if (!engine) {
        return CPUEAXH_ERR_ARG;
    }
    if (required_count <= engine->escape_capacity) {
        return CPUEAXH_ERR_OK;
    }

    size_t new_capacity = engine->escape_capacity == 0 ? 8 : engine->escape_capacity;
    while (new_capacity < required_count) {
        new_capacity *= 2;
    }

    CPUEAXH_ESCAPE_ENTRY* new_entries = reinterpret_cast<CPUEAXH_ESCAPE_ENTRY*>(
        CPUEAXH_ALLOC_ZEROED(new_capacity * sizeof(CPUEAXH_ESCAPE_ENTRY)));
    if (!new_entries) {
        return CPUEAXH_ERR_NOMEM;
    }

    if (engine->escapes && engine->escape_count != 0) {
        CPUEAXH_MEMCPY(new_entries, engine->escapes, engine->escape_count * sizeof(CPUEAXH_ESCAPE_ENTRY));
        CPUEAXH_FREE(engine->escapes);
    }

    engine->escapes = new_entries;
    engine->escape_capacity = new_capacity;
    return CPUEAXH_ERR_OK;
}

static cpueaxh_err cpueaxh_validate_engine(cpueaxh_engine* engine) {
    return engine ? CPUEAXH_ERR_OK : CPUEAXH_ERR_ARG;
}

static cpueaxh_err cpueaxh_apply_memory_mode(cpueaxh_engine* engine, uint32_t memory_mode) {
    if (!engine) {
        return CPUEAXH_ERR_ARG;
    }

    if (memory_mode != CPUEAXH_MEMORY_MODE_GUEST &&
        memory_mode != CPUEAXH_MEMORY_MODE_HOST &&
        memory_mode != CPUEAXH_MEMORY_MODE_PAGING) {
        return CPUEAXH_ERR_MODE;
    }

    engine->memory_mode = memory_mode;
    mm_set_host_passthrough(
        &engine->memory_manager,
        MM_PROT_READ | MM_PROT_WRITE | MM_PROT_EXEC,
        memory_mode == CPUEAXH_MEMORY_MODE_HOST);
    const bool enable_paging = (memory_mode == CPUEAXH_MEMORY_MODE_PAGING);
    const bool nxe = (engine->context.msr_efer & (1ULL << 11)) != 0;
    const bool wp  = (engine->context.control_regs[REG_CR0] & (1ULL << 16)) != 0;
    const bool pge = (engine->context.control_regs[REG_CR4] & (1ULL << 7)) != 0;
    mm_set_paging_state(&engine->memory_manager, enable_paging, engine->context.control_regs[REG_CR3], nxe, wp, pge);
    return CPUEAXH_ERR_OK;
}

static cpueaxh_err cpueaxh_translate_access_error(MM_ACCESS_STATUS status, uint32_t perm) {
    if (status == MM_ACCESS_PROT) {
        switch (perm) {
        case MM_PROT_WRITE:
            return CPUEAXH_ERR_WRITE_PROT;
        case MM_PROT_EXEC:
            return CPUEAXH_ERR_FETCH_PROT;
        case MM_PROT_READ:
        default:
            return CPUEAXH_ERR_READ_PROT;
        }
    }

    switch (perm) {
    case MM_PROT_WRITE:
        return CPUEAXH_ERR_WRITE_UNMAPPED;
    case MM_PROT_EXEC:
        return CPUEAXH_ERR_FETCH_UNMAPPED;
    case MM_PROT_READ:
    default:
        return CPUEAXH_ERR_READ_UNMAPPED;
    }
}

static cpueaxh_err cpueaxh_mem_write_raw(cpueaxh_engine* engine, uint64_t address, const void* bytes, size_t size) {
    const uint8_t* source = reinterpret_cast<const uint8_t*>(bytes);
    for (size_t index = 0; index < size; index++) {
        MM_ACCESS_STATUS status = mm_write_byte_checked(&engine->memory_manager, address + index, source[index], NULL, true);
        if (status != MM_ACCESS_OK) {
            return cpueaxh_translate_access_error(status, MM_PROT_WRITE);
        }
    }
    return CPUEAXH_ERR_OK;
}

static cpueaxh_err cpueaxh_mem_read_raw(cpueaxh_engine* engine, uint64_t address, void* bytes, size_t size) {
    uint8_t* target = reinterpret_cast<uint8_t*>(bytes);
    for (size_t index = 0; index < size; index++) {
        MM_ACCESS_STATUS status = mm_read_byte_checked(&engine->memory_manager, address + index, &target[index], MM_PROT_READ);
        if (status != MM_ACCESS_OK) {
            return cpueaxh_translate_access_error(status, MM_PROT_READ);
        }
    }
    return CPUEAXH_ERR_OK;
}

static cpueaxh_err cpueaxh_translate_patch_error(MM_PATCH_STATUS status) {
    switch (status) {
    case MM_PATCH_OK:
        return CPUEAXH_ERR_OK;
    case MM_PATCH_ARG:
        return CPUEAXH_ERR_ARG;
    case MM_PATCH_NOMEM:
        return CPUEAXH_ERR_NOMEM;
    case MM_PATCH_CONFLICT:
    case MM_PATCH_NOT_FOUND:
    default:
        return CPUEAXH_ERR_PATCH;
    }
}

static cpueaxh_err cpueaxh_reg_read_raw(const CPU_CONTEXT* context, int regid, void* value) {
    if (!value) {
        return CPUEAXH_ERR_ARG;
    }

    if (regid >= CPUEAXH_X86_REG_RAX && regid <= CPUEAXH_X86_REG_R15) {
        *reinterpret_cast<uint64_t*>(value) = context->regs[regid];
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_XMM0 && regid <= CPUEAXH_X86_REG_XMM15) {
        cpueaxh_copy_xmm_out(reinterpret_cast<cpueaxh_x86_xmm*>(value), &context->xmm[regid - CPUEAXH_X86_REG_XMM0]);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_YMM0 && regid <= CPUEAXH_X86_REG_YMM15) {
        cpueaxh_x86_ymm* output = reinterpret_cast<cpueaxh_x86_ymm*>(value);
        const int ymm_index = regid - CPUEAXH_X86_REG_YMM0;
        cpueaxh_copy_ymm_out(output, &context->xmm[ymm_index], &context->ymm_upper[ymm_index]);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_ZMM0 && regid <= CPUEAXH_X86_REG_ZMM15) {
        cpueaxh_x86_zmm* output = reinterpret_cast<cpueaxh_x86_zmm*>(value);
        const int zmm_index = regid - CPUEAXH_X86_REG_ZMM0;
        cpueaxh_copy_zmm_out(output, &context->xmm[zmm_index], &context->ymm_upper[zmm_index], &context->zmm_upper[zmm_index]);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_K0 && regid <= CPUEAXH_X86_REG_K7) {
        *reinterpret_cast<uint64_t*>(value) = context->opmask[regid - CPUEAXH_X86_REG_K0];
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_MM0 && regid <= CPUEAXH_X86_REG_MM7) {
        *reinterpret_cast<uint64_t*>(value) = context->mm[regid - CPUEAXH_X86_REG_MM0];
        return CPUEAXH_ERR_OK;
    }

    const int control_reg_index = cpueaxh_control_reg_index_from_regid(regid);
    if (control_reg_index >= 0) {
        *reinterpret_cast<uint64_t*>(value) = context->control_regs[control_reg_index];
        return CPUEAXH_ERR_OK;
    }

    switch (regid) {
    case CPUEAXH_X86_REG_RIP:
        *reinterpret_cast<uint64_t*>(value) = context->rip;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_EFLAGS:
        *reinterpret_cast<uint64_t*>(value) = context->rflags;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_CPL:
        *reinterpret_cast<uint64_t*>(value) = context->cpl;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_MXCSR:
        *reinterpret_cast<uint32_t*>(value) = context->mxcsr;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_GDTR_BASE:
        *reinterpret_cast<uint64_t*>(value) = context->gdtr_base;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_GDTR_LIMIT:
        *reinterpret_cast<uint16_t*>(value) = context->gdtr_limit;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_LDTR_BASE:
        *reinterpret_cast<uint64_t*>(value) = context->ldtr_base;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_LDTR_LIMIT:
        *reinterpret_cast<uint16_t*>(value) = context->ldtr_limit;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_EXCEPTION_CODE:
        *reinterpret_cast<uint32_t*>(value) = context->exception.code;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_EXCEPTION_ERROR_CODE:
        *reinterpret_cast<uint32_t*>(value) = context->exception.error_code;
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_PROCESSOR_ID:
        *reinterpret_cast<uint32_t*>(value) = context->processor_id;
        return CPUEAXH_ERR_OK;
    default:
        break;
    }

    const SegmentRegister* segment = cpueaxh_select_segment(context, regid);
    if (segment) {
        switch (cpueaxh_segment_field_kind_from_regid(regid)) {
        case CPUEAXH_SEGMENT_FIELD_SELECTOR:
            *reinterpret_cast<uint16_t*>(value) = segment->selector;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_BASE:
            *reinterpret_cast<uint64_t*>(value) = segment->descriptor.base;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_LIMIT:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.limit;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_TYPE:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.type;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_DPL:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.dpl;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_PRESENT:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.present ? 1u : 0u;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_GRANULARITY:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.granularity ? 1u : 0u;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_DB:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.db ? 1u : 0u;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_LONG_MODE:
            *reinterpret_cast<uint32_t*>(value) = segment->descriptor.long_mode ? 1u : 0u;
            return CPUEAXH_ERR_OK;
        default:
            break;
        }
    }

    return CPUEAXH_ERR_ARG;
}

static cpueaxh_err cpueaxh_reg_write_raw(CPU_CONTEXT* context, int regid, const void* value) {
    if (!value) {
        return CPUEAXH_ERR_ARG;
    }

    if (regid >= CPUEAXH_X86_REG_RAX && regid <= CPUEAXH_X86_REG_R15) {
        context->regs[regid] = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_XMM0 && regid <= CPUEAXH_X86_REG_XMM15) {
        cpueaxh_copy_xmm_in(&context->xmm[regid - CPUEAXH_X86_REG_XMM0], reinterpret_cast<const cpueaxh_x86_xmm*>(value));
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_YMM0 && regid <= CPUEAXH_X86_REG_YMM15) {
        const cpueaxh_x86_ymm* input = reinterpret_cast<const cpueaxh_x86_ymm*>(value);
        const int ymm_index = regid - CPUEAXH_X86_REG_YMM0;
        cpueaxh_copy_ymm_in(&context->xmm[ymm_index], &context->ymm_upper[ymm_index], input);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_ZMM0 && regid <= CPUEAXH_X86_REG_ZMM15) {
        const cpueaxh_x86_zmm* input = reinterpret_cast<const cpueaxh_x86_zmm*>(value);
        const int zmm_index = regid - CPUEAXH_X86_REG_ZMM0;
        cpueaxh_copy_zmm_in(&context->xmm[zmm_index], &context->ymm_upper[zmm_index], &context->zmm_upper[zmm_index], input);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_K0 && regid <= CPUEAXH_X86_REG_K7) {
        context->opmask[regid - CPUEAXH_X86_REG_K0] = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    }
    if (regid >= CPUEAXH_X86_REG_MM0 && regid <= CPUEAXH_X86_REG_MM7) {
        context->mm[regid - CPUEAXH_X86_REG_MM0] = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    }

    const int control_reg_index = cpueaxh_control_reg_index_from_regid(regid);
    if (control_reg_index >= 0) {
        context->control_regs[control_reg_index] = *reinterpret_cast<const uint64_t*>(value);
        if (context->mem_mgr && context->mem_mgr->paging_enabled &&
            (control_reg_index == REG_CR3 || control_reg_index == REG_CR0 || control_reg_index == REG_CR4)) {
            const bool nxe = (context->msr_efer & (1ULL << 11)) != 0;
            const bool wp  = (context->control_regs[REG_CR0] & (1ULL << 16)) != 0;
            const bool pge = (context->control_regs[REG_CR4] & (1ULL << 7)) != 0;
            mm_set_paging_state(context->mem_mgr, true, context->control_regs[REG_CR3], nxe, wp, pge);
            if (control_reg_index == REG_CR3) {
                mm_flush_tlb(context->mem_mgr, true);
            }
        }
        return CPUEAXH_ERR_OK;
    }

    switch (regid) {
    case CPUEAXH_X86_REG_RIP:
        context->rip = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_EFLAGS:
        context->rflags = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_CPL:
        context->cpl = (uint8_t)(*reinterpret_cast<const uint64_t*>(value) & 0x3u);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_MXCSR:
        context->mxcsr = *reinterpret_cast<const uint32_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_GDTR_BASE:
        context->gdtr_base = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_GDTR_LIMIT:
        context->gdtr_limit = *reinterpret_cast<const uint16_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_LDTR_BASE:
        context->ldtr_base = *reinterpret_cast<const uint64_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_LDTR_LIMIT:
        context->ldtr_limit = *reinterpret_cast<const uint16_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_EXCEPTION_CODE:
        context->exception.code = *reinterpret_cast<const uint32_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_EXCEPTION_ERROR_CODE:
        context->exception.error_code = *reinterpret_cast<const uint32_t*>(value);
        return CPUEAXH_ERR_OK;
    case CPUEAXH_X86_REG_PROCESSOR_ID:
        context->processor_id = *reinterpret_cast<const uint32_t*>(value);
        return CPUEAXH_ERR_OK;
    default:
        break;
    }

    SegmentRegister* segment = cpueaxh_select_segment(context, regid);
    if (segment) {
        switch (cpueaxh_segment_field_kind_from_regid(regid)) {
        case CPUEAXH_SEGMENT_FIELD_SELECTOR:
            segment->selector = *reinterpret_cast<const uint16_t*>(value);
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_BASE:
            segment->descriptor.base = *reinterpret_cast<const uint64_t*>(value);
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_LIMIT:
            segment->descriptor.limit = *reinterpret_cast<const uint32_t*>(value);
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_TYPE:
            segment->descriptor.type = (uint8_t)(*reinterpret_cast<const uint32_t*>(value) & 0x1Fu);
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_DPL:
            segment->descriptor.dpl = (uint8_t)(*reinterpret_cast<const uint32_t*>(value) & 0x3u);
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_PRESENT:
            segment->descriptor.present = (*reinterpret_cast<const uint32_t*>(value) & 0x1u) != 0;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_GRANULARITY:
            segment->descriptor.granularity = (*reinterpret_cast<const uint32_t*>(value) & 0x1u) != 0;
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_DB:
            segment->descriptor.db = (*reinterpret_cast<const uint32_t*>(value) & 0x1u) != 0;
            if (segment == &context->cs) {
                context->cached_mode_key_valid = 0;
            }
            return CPUEAXH_ERR_OK;
        case CPUEAXH_SEGMENT_FIELD_LONG_MODE:
            segment->descriptor.long_mode = (*reinterpret_cast<const uint32_t*>(value) & 0x1u) != 0;
            if (segment == &context->cs) {
                context->cached_mode_key_valid = 0;
            }
            return CPUEAXH_ERR_OK;
        default:
            break;
        }
    }

    return CPUEAXH_ERR_ARG;
}

static void cpueaxh_dispatch_code_hooks(cpueaxh_engine* engine, uint32_t type, uint64_t address) {
    if (!engine || !cpueaxh_is_hook_type_index_valid(type) || engine->hook_type_counts[type] == 0) {
        return;
    }

    uint16_t remaining = engine->hook_type_counts[type];
    for (int index = 0; index < CPUEAXH_MAX_HOOKS && remaining != 0; index++) {
        CPUEAXH_HOOK_ENTRY* hook = &engine->hooks[index];
        if (!hook->used || hook->type != type) {
            continue;
        }
        remaining--;
        if (!hook->code_callback) {
            continue;
        }
        if (!cpueaxh_range_contains(hook->begin, hook->end, address)) {
            continue;
        }
        hook->code_callback(engine, address, hook->user_data);
    }
}

static bool cpueaxh_try_dispatch_escape(cpueaxh_engine* engine, uint64_t address, const DecodedInst* decoded, cpueaxh_err* out_error, bool* out_fetch_notified) {
    if (!engine || !decoded || !out_error) {
        return false;
    }
    if (out_fetch_notified) {
        *out_fetch_notified = false;
    }

    const uint32_t instruction_id = decoded->escape_insn_id;
    if (!cpueaxh_has_escape_for_id(engine, instruction_id)) {
        return false;
    }

    const uint32_t instruction_size = decoded->escape_length;
    if (instruction_size == 0) {
        return false;
    }

    cpueaxh_escape_info info = {};
    info.instruction_id = instruction_id;
    info.instruction_size = instruction_size;
    info.address = address;
    info.instruction = decoded->bytes;

    bool fetch_notified = false;
    for (size_t index = 0; index < engine->escape_count; ) {
        const CPUEAXH_ESCAPE_ENTRY entry = engine->escapes[index];
        if (!entry.callback ||
            (entry.instruction_id != instruction_id && entry.instruction_id != CPUEAXH_ESCAPE_INSN_ANY) ||
            !cpueaxh_range_contains(entry.begin, entry.end, address)) {
            ++index;
            continue;
        }

        if (!fetch_notified) {
            cpu_notify_decoded_fetch(&engine->context, address, decoded);
            fetch_notified = true;
            if (out_fetch_notified) {
                *out_fetch_notified = true;
            }
        }

        const uint64_t rip_before = engine->context.rip;
        const cpueaxh_escape_action action = entry.callback(engine, &info, entry.user_data);

        if (action == CPUEAXH_ESCAPE_ACTION_PASSTHROUGH) {
            // Advance index only if this entry wasn't deleted by its own callback!
            if (index < engine->escape_count && engine->escapes[index].handle == entry.handle) {
                ++index;
            }
            continue;
        }

        if (action == CPUEAXH_ESCAPE_ACTION_HANDLED) {
            engine->context.last_inst_size = (int)instruction_size;
            if (cpu_has_exception(&engine->context)) {
                *out_error = CPUEAXH_ERR_EXCEPTION;
            }
            else {
                if (engine->context.rip == rip_before) {
                    engine->context.rip = rip_before + (uint64_t)instruction_size;
                }
                *out_error = CPUEAXH_ERR_OK;
            }
            return true;
        }

        if (action == CPUEAXH_ESCAPE_ACTION_STOP) {
            engine->context.last_inst_size = (int)instruction_size;
            engine->stop_requested = 1;
            *out_error = CPUEAXH_ERR_OK;
            return true;
        }

        if (action == CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION) {
            if (!cpu_has_exception(&engine->context)) {
                if (instruction_id == CPUEAXH_ESCAPE_INSN_INT3) {
                    cpu_raise_exception(&engine->context, CPU_EXCEPTION_BP, 0);
                }
                else {
                    cpu_raise_exception(&engine->context, CPU_EXCEPTION_UD, 0);
                }
            }
            *out_error = CPUEAXH_ERR_EXCEPTION;
            return true;
        }

        // Unknown action value: fail closed as argument error.
        *out_error = CPUEAXH_ERR_ARG;
        return true;
    }

    return false;
}

static cpueaxh_err cpueaxh_translate_step_error(cpueaxh_engine* engine, int status) {
    switch (status) {
    case CPU_STEP_OK:
    case CPU_STEP_HALT:
        return CPUEAXH_ERR_OK;
    case CPU_STEP_FETCH_ERR:
        return CPUEAXH_ERR_FETCH_UNMAPPED;
    case CPU_STEP_UD:
        return CPUEAXH_ERR_EXCEPTION;
    case CPU_STEP_EXCEPTION:
        if (engine->context.exception.code == CPU_EXCEPTION_PF) {
            const uint32_t error_code = engine->context.exception.error_code;
            const bool protection_violation = (error_code & 0x1u) != 0;
            const bool write_access = (error_code & 0x2u) != 0;
            const bool exec_access = (error_code & 0x10u) != 0;

            if (exec_access) {
                return protection_violation ? CPUEAXH_ERR_FETCH_PROT : CPUEAXH_ERR_FETCH_UNMAPPED;
            }
            if (write_access) {
                return protection_violation ? CPUEAXH_ERR_WRITE_PROT : CPUEAXH_ERR_WRITE_UNMAPPED;
            }
            return protection_violation ? CPUEAXH_ERR_READ_PROT : CPUEAXH_ERR_READ_UNMAPPED;
        }
        return CPUEAXH_ERR_EXCEPTION;
    default:
        return CPUEAXH_ERR_EXCEPTION;
    }
}

static bool cpueaxh_host_supports_avx();

extern "C" cpueaxh_err cpueaxh_open(uint32_t arch, uint32_t mode, cpueaxh_engine** out_engine) {
    if (!out_engine) {
        return CPUEAXH_ERR_ARG;
    }
    if (arch != CPUEAXH_ARCH_X86) {
        *out_engine = NULL;
        return CPUEAXH_ERR_ARCH;
    }
    if (mode != CPUEAXH_MODE_64 && mode != CPUEAXH_MODE_COMPAT32) {
        *out_engine = NULL;
        return CPUEAXH_ERR_MODE;
    }

    cpueaxh_engine* engine = (cpueaxh_engine*)CPUEAXH_ALLOC_ZEROED(sizeof(cpueaxh_engine));
    if (!engine) {
        *out_engine = NULL;
        return CPUEAXH_ERR_NOMEM;
    }

    mm_init(&engine->memory_manager);
    // Caches are allocated lazily on the first cpueaxh_emu_start so idle or
    // short-lived engines only occupy ~36 KB until execution begins.
    init_cpu_context(&engine->context, &engine->memory_manager, mode == CPUEAXH_MODE_COMPAT32);
    engine->context.owner_engine = engine;
    engine->context.inst_cache = NULL;
    engine->context.bb_cache = NULL;
    engine->next_hook = 1;
    engine->memory_mode = CPUEAXH_MEMORY_MODE_GUEST;
    engine->cache_profile = CPUEAXH_CACHE_PROFILE_DEFAULT;
    engine->host_has_avx = cpueaxh_host_supports_avx() ? 1u : 0u;
    cpueaxh_apply_memory_mode(engine, CPUEAXH_MEMORY_MODE_GUEST);
    engine->last_error = CPUEAXH_ERR_OK;
    *out_engine = engine;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_set_cache_profile(cpueaxh_engine* engine, uint32_t profile) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    if (profile > CPUEAXH_CACHE_PROFILE_NONE) {
        return CPUEAXH_ERR_ARG;
    }
    if (engine->cache_profile != profile) {
        cpueaxh_release_caches(engine);
        engine->cache_profile = profile;
        engine->hook_state_ver++;
    }
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_cache_trim(cpueaxh_engine* engine) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    cpueaxh_release_caches(engine);
    engine->hook_state_ver++;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_mem_stats(const cpueaxh_engine* engine, cpueaxh_mem_stats_info* out_stats) {
    cpueaxh_err error = cpueaxh_validate_engine(const_cast<cpueaxh_engine*>(engine));
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    if (!out_stats) {
        return CPUEAXH_ERR_ARG;
    }
    out_stats->engine_bytes = sizeof(cpueaxh_engine);
    out_stats->inst_cache_bytes = engine->inst_cache.slots
        ? (size_t)engine->inst_cache.slot_count * sizeof(InstCacheEntry) : 0;
    out_stats->bb_cache_bytes = (engine->bb_cache.slots && engine->bb_cache.op_pool)
        ? ((size_t)engine->bb_cache.slot_count * sizeof(BasicBlock) +
           (size_t)engine->bb_cache.op_pool_capacity * sizeof(BBMicroOp)) : 0;
    out_stats->guest_committed_pages = engine->memory_manager.committed_page_count;
    out_stats->guest_mapped_regions = engine->memory_manager.region_count;
    out_stats->patch_count = engine->memory_manager.patch_count;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_set_system_mode(cpueaxh_engine* engine, int enabled) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    engine->context.system_mode_enabled = enabled ? 1u : 0u;
    engine->hook_state_ver++;
    mm_bump_code_version(&engine->memory_manager);
    if (enabled && engine->context.msr_apic_base == 0) {
        engine->context.msr_apic_base = 0xFEE00900ULL;
        engine->context.msr_efer |= 0xD01ULL; // SCE | LME | LMA | NXE
        if (engine->memory_manager.paging_enabled) {
            mm_set_paging_state(&engine->memory_manager, true, engine->context.control_regs[REG_CR3],
                                (engine->context.msr_efer & (1ULL << 11)) != 0,
                                (engine->context.control_regs[REG_CR0] & (1ULL << 16)) != 0,
                                (engine->context.control_regs[REG_CR4] & (1ULL << 7)) != 0);
        }
    }
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_irq_inject(cpueaxh_engine* engine, uint8_t vector) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    engine->context.pending_irq_vector = vector;
    engine->context.pending_irq_valid = 1u;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_phys_read(cpueaxh_engine* engine, uint64_t phys_address, void* bytes, size_t size) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || (!bytes && size != 0) || mm_range_overflows(phys_address, (uint64_t)size)) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    uint8_t* dst = reinterpret_cast<uint8_t*>(bytes);
    size_t done = 0;
    while (done < size) {
        MM_ACCESS_INFO info = {};
        if (!mm_query_physical(&engine->memory_manager, phys_address + done, &info, false) || !info.mapped || !info.ptr) {
            return CPUEAXH_ERR_READ_UNMAPPED;
        }
        const size_t page_rem = (size_t)(CPUEAXH_PAGE_SIZE - ((phys_address + done) & (CPUEAXH_PAGE_SIZE - 1)));
        const size_t chunk = (size - done < page_rem) ? (size - done) : page_rem;
        CPUEAXH_MEMCPY(dst + done, info.ptr, chunk);
        done += chunk;
    }
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_phys_write(cpueaxh_engine* engine, uint64_t phys_address, const void* bytes, size_t size) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || (!bytes && size != 0) || mm_range_overflows(phys_address, (uint64_t)size)) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    const uint8_t* src = reinterpret_cast<const uint8_t*>(bytes);
    size_t done = 0;
    while (done < size) {
        MM_ACCESS_INFO info = {};
        if (!mm_query_physical(&engine->memory_manager, phys_address + done, &info, true) || !info.mapped || !info.ptr) {
            if (done != 0) {
                mm_invalidate_cache(&engine->memory_manager);
                engine->hook_state_ver++;
            }
            return CPUEAXH_ERR_WRITE_UNMAPPED;
        }
        if ((info.perms & MM_PROT_WRITE) == 0) {
            if (done != 0) {
                mm_invalidate_cache(&engine->memory_manager);
                engine->hook_state_ver++;
            }
            return CPUEAXH_ERR_WRITE_PROT;
        }
        const size_t page_rem = (size_t)(CPUEAXH_PAGE_SIZE - ((phys_address + done) & (CPUEAXH_PAGE_SIZE - 1)));
        const size_t chunk = (size - done < page_rem) ? (size - done) : page_rem;
        CPUEAXH_MEMCPY(info.ptr, src + done, chunk);
        done += chunk;
    }
    if (size != 0) {
        mm_invalidate_cache(&engine->memory_manager);
        engine->hook_state_ver++;
    }
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_mem_va_to_pa(cpueaxh_engine* engine, uint64_t va, uint64_t* out_pa) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || !out_pa) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    if (!engine->memory_manager.paging_enabled) {
        *out_pa = va;
        return CPUEAXH_ERR_OK;
    }
    if (cpu_uses_canonical_addresses(&engine->context) && !cpu_is_canonical_address(va)) {
        return CPUEAXH_ERR_READ_UNMAPPED;
    }
    uint64_t pa = 0;
    uint32_t perms = 0;
    uint32_t attrs = 0;
    if (!mm_walk_page_tables(&engine->memory_manager, va, false, &pa, &perms, &attrs, NULL, false, NULL, false)) {
        return CPUEAXH_ERR_READ_UNMAPPED;
    }
    *out_pa = pa;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_msr_read(const cpueaxh_engine* engine, uint32_t msr, uint64_t* out_value) {
    cpueaxh_err error = cpueaxh_validate_engine(const_cast<cpueaxh_engine*>(engine));
    if (error != CPUEAXH_ERR_OK || !out_value) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    const CPU_CONTEXT* ctx = &engine->context;
    switch (msr) {
    case 0x0000001Bu: *out_value = ctx->msr_apic_base; return CPUEAXH_ERR_OK;
    case 0xC0000080u: *out_value = ctx->msr_efer; return CPUEAXH_ERR_OK;
    case 0xC0000081u: *out_value = ctx->msr_star; return CPUEAXH_ERR_OK;
    case 0xC0000082u: *out_value = ctx->msr_lstar; return CPUEAXH_ERR_OK;
    case 0xC0000083u: *out_value = ctx->msr_cstar; return CPUEAXH_ERR_OK;
    case 0xC0000084u: *out_value = ctx->msr_fmask; return CPUEAXH_ERR_OK;
    case 0xC0000100u: *out_value = ctx->fs.descriptor.base; return CPUEAXH_ERR_OK;
    case 0xC0000101u: *out_value = ctx->gs.descriptor.base; return CPUEAXH_ERR_OK;
    case 0xC0000102u: *out_value = ctx->msr_kernel_gs_base; return CPUEAXH_ERR_OK;
    default: *out_value = 0; return CPUEAXH_ERR_OK;
    }
}

extern "C" cpueaxh_err cpueaxh_msr_write(cpueaxh_engine* engine, uint32_t msr, uint64_t value) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    CPU_CONTEXT* ctx = &engine->context;
    engine->hook_state_ver++;
    switch (msr) {
    case 0x0000001Bu: ctx->msr_apic_base = value; return CPUEAXH_ERR_OK;
    case 0xC0000080u:
        ctx->msr_efer = value;
        if (engine->memory_manager.paging_enabled) {
            mm_set_paging_state(&engine->memory_manager, true, ctx->control_regs[REG_CR3],
                                (value & (1ULL << 11)) != 0,
                                (ctx->control_regs[REG_CR0] & (1ULL << 16)) != 0,
                                (ctx->control_regs[REG_CR4] & (1ULL << 7)) != 0);
        }
        return CPUEAXH_ERR_OK;
    case 0xC0000081u: ctx->msr_star = value; return CPUEAXH_ERR_OK;
    case 0xC0000082u: ctx->msr_lstar = value; return CPUEAXH_ERR_OK;
    case 0xC0000083u: ctx->msr_cstar = value; return CPUEAXH_ERR_OK;
    case 0xC0000084u: ctx->msr_fmask = value; return CPUEAXH_ERR_OK;
    case 0xC0000100u: ctx->fs.descriptor.base = value; return CPUEAXH_ERR_OK;
    case 0xC0000101u: ctx->gs.descriptor.base = value; return CPUEAXH_ERR_OK;
    case 0xC0000102u: ctx->msr_kernel_gs_base = value; return CPUEAXH_ERR_OK;
    default: return CPUEAXH_ERR_OK;
    }
}

extern "C" void cpueaxh_close(cpueaxh_engine* engine) {
    if (!engine) {
        return;
    }
    cpu_bb_cache_destroy(&engine->bb_cache);
    cpu_inst_cache_destroy(&engine->inst_cache);
    mm_destroy(&engine->memory_manager);
    CPUEAXH_FREE(engine->escapes);
    CPUEAXH_FREE(engine);
}

#if defined(CPUEAXH_INST_CACHE_STATS)
// Bench-only helpers: only compiled when the host build defines
// CPUEAXH_INST_CACHE_STATS so the production binary stays free of any extra
// symbols. They let an external benchmark toggle the cache and read the
// hit/miss counters without exposing the internal structures.
extern "C" InstCache* cpueaxh_bench_get_inst_cache(cpueaxh_engine* engine) {
    if (!engine) return NULL;
    return engine->context.inst_cache;
}

extern "C" void cpueaxh_bench_set_inst_cache(cpueaxh_engine* engine, InstCache* cache) {
    if (!engine) return;
    engine->context.inst_cache = cache;
}

extern "C" void cpueaxh_bench_get_cache_stats(cpueaxh_engine* engine, uint64_t* hits, uint64_t* misses) {
    if (!engine || !engine->inst_cache.slots) {
        if (hits)   *hits = 0;
        if (misses) *misses = 0;
        return;
    }
    if (hits)   *hits   = engine->inst_cache.hits;
    if (misses) *misses = engine->inst_cache.misses;
}

extern "C" void cpueaxh_bench_reset_cache_stats(cpueaxh_engine* engine) {
    if (!engine) return;
    engine->inst_cache.hits = 0;
    engine->inst_cache.misses = 0;
}

extern "C" void cpueaxh_bench_flush_cache(cpueaxh_engine* engine) {
    if (!engine) return;
    cpu_inst_cache_flush(&engine->inst_cache);
}
#endif

extern "C" cpueaxh_err cpueaxh_set_memory_mode(cpueaxh_engine* engine, uint32_t memory_mode) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    engine->hook_state_ver++;
    return cpueaxh_apply_memory_mode(engine, memory_mode);
}

extern "C" cpueaxh_err cpueaxh_mem_map(cpueaxh_engine* engine, uint64_t address, size_t size, uint32_t perms) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || size == 0) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }

    if (!mm_is_page_aligned(address) || !mm_is_page_aligned((uint64_t)size) ||
        mm_range_overflows(address, (uint64_t)size) || !mm_is_valid_perms(perms)) {
        return CPUEAXH_ERR_ARG;
    }

    if (!mm_map_internal(&engine->memory_manager, address, (uint64_t)size, perms)) {
        return CPUEAXH_ERR_MAP;
    }
    engine->hook_state_ver++;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_mem_map_ptr(cpueaxh_engine* engine, uint64_t address, size_t size, uint32_t perms, void* host_ptr) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || size == 0 || !host_ptr) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }

    if (!mm_is_page_aligned(address) || !mm_is_page_aligned((uint64_t)size) ||
        mm_range_overflows(address, (uint64_t)size) || !mm_is_valid_perms(perms)) {
        return CPUEAXH_ERR_ARG;
    }

    if (!mm_map_host(&engine->memory_manager, address, (uint64_t)size, perms, host_ptr)) {
        return CPUEAXH_ERR_MAP;
    }
    engine->hook_state_ver++;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_mem_unmap(cpueaxh_engine* engine, uint64_t address, size_t size) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    if (size == 0) {
        return CPUEAXH_ERR_OK;
    }
    if (!mm_is_page_aligned(address) || !mm_is_page_aligned((uint64_t)size) || mm_range_overflows(address, (uint64_t)size)) {
        return CPUEAXH_ERR_ARG;
    }
    if (!mm_check_range_mapped(&engine->memory_manager, address, (uint64_t)size)) {
        return CPUEAXH_ERR_MAP;
    }

    engine->hook_state_ver++;
    return mm_unmap(&engine->memory_manager, address, (uint64_t)size) ? CPUEAXH_ERR_OK : CPUEAXH_ERR_MAP;
}

extern "C" cpueaxh_err cpueaxh_mem_protect(cpueaxh_engine* engine, uint64_t address, size_t size, uint32_t perms) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    if (size == 0) {
        return CPUEAXH_ERR_OK;
    }
    if (!mm_is_page_aligned(address) || !mm_is_page_aligned((uint64_t)size) ||
        mm_range_overflows(address, (uint64_t)size) || !mm_is_valid_perms(perms)) {
        return CPUEAXH_ERR_ARG;
    }
    if (!mm_check_range_mapped(&engine->memory_manager, address, (uint64_t)size)) {
        return CPUEAXH_ERR_MAP;
    }

    engine->hook_state_ver++;
    return mm_protect(&engine->memory_manager, address, (uint64_t)size, perms) ? CPUEAXH_ERR_OK : CPUEAXH_ERR_MAP;
}

extern "C" cpueaxh_err cpueaxh_mem_set_cpu_attrs(cpueaxh_engine* engine, uint64_t address, size_t size, uint32_t attrs) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    if (size == 0) {
        return CPUEAXH_ERR_OK;
    }
    if (!mm_is_page_aligned(address) || !mm_is_page_aligned((uint64_t)size) ||
        mm_range_overflows(address, (uint64_t)size) || !mm_is_valid_cpu_attrs(attrs)) {
        return CPUEAXH_ERR_ARG;
    }
    if (!mm_check_range_mapped(&engine->memory_manager, address, (uint64_t)size)) {
        return CPUEAXH_ERR_MAP;
    }

    engine->hook_state_ver++;
    return mm_set_cpu_attrs(&engine->memory_manager, address, (uint64_t)size, attrs) ? CPUEAXH_ERR_OK : CPUEAXH_ERR_MAP;
}

extern "C" cpueaxh_err cpueaxh_mem_regions(const cpueaxh_engine* engine, cpueaxh_mem_region** regions, uint32_t* count) {
    if (!regions || !count) {
        return CPUEAXH_ERR_ARG;
    }

    *regions = NULL;
    *count = 0;

    if (!engine) {
        return CPUEAXH_ERR_ARG;
    }

    const size_t region_count = engine->memory_manager.region_count;
    if (region_count == 0) {
        return CPUEAXH_ERR_OK;
    }

    if (region_count > 0xFFFFFFFFu) {
        return CPUEAXH_ERR_NOMEM;
    }

    cpueaxh_mem_region* result = reinterpret_cast<cpueaxh_mem_region*>(
        CPUEAXH_ALLOC_ZEROED(region_count * sizeof(cpueaxh_mem_region)));
    if (!result) {
        return CPUEAXH_ERR_NOMEM;
    }

    for (size_t i = 0; i < region_count; i++) {
        const MEMORY_REGION* source = &engine->memory_manager.regions[i];
        result[i].begin = source->base;
        result[i].end = source->base + source->size - 1;
        result[i].perms = source->perms;
        result[i].cpu_attrs = source->cpu_attrs;
    }

    *regions = result;
    *count = (uint32_t)region_count;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_mem_write(cpueaxh_engine* engine, uint64_t address, const void* bytes, size_t size) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || (!bytes && size != 0) || mm_range_overflows(address, (uint64_t)size)) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    cpueaxh_err result = cpueaxh_mem_write_raw(engine, address, bytes, size);
    // Externally-driven writes can target executable regions (e.g. loading a
    // code section). Bump per-page code version(s) for small writes or global
    // epoch for multi-page writes so stale decoded entries are invalidated
    // without needlessly flushing unrelated code pages.
    if (size != 0) {
        mm_notify_external_write(&engine->memory_manager, address, size);
        engine->hook_state_ver++;
    }
    return result;
}

extern "C" cpueaxh_err cpueaxh_mem_read(cpueaxh_engine* engine, uint64_t address, void* bytes, size_t size) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || (!bytes && size != 0) || mm_range_overflows(address, (uint64_t)size)) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    return cpueaxh_mem_read_raw(engine, address, bytes, size);
}

extern "C" cpueaxh_err cpueaxh_mem_patch_add(cpueaxh_engine* engine, cpueaxh_mem_patch_handle* out_patch, uint64_t address, const void* bytes, size_t size) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || !out_patch || (!bytes && size != 0)) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    if (engine->memory_mode != CPUEAXH_MEMORY_MODE_HOST) {
        return CPUEAXH_ERR_MODE;
    }

    engine->hook_state_ver++;
    return cpueaxh_translate_patch_error(mm_add_patch(&engine->memory_manager, out_patch, address, bytes, (uint64_t)size));
}

extern "C" cpueaxh_err cpueaxh_mem_patch_del(cpueaxh_engine* engine, cpueaxh_mem_patch_handle patch) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    engine->hook_state_ver++;
    return cpueaxh_translate_patch_error(mm_del_patch(&engine->memory_manager, patch));
}

extern "C" cpueaxh_err cpueaxh_reg_write(cpueaxh_engine* engine, int regid, const void* value) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    if (regid == CPUEAXH_X86_REG_CPL || regid >= CPUEAXH_X86_REG_CR0) {
        engine->hook_state_ver++;
    }
    return cpueaxh_reg_write_raw(&engine->context, regid, value);
}

extern "C" cpueaxh_err cpueaxh_reg_read(cpueaxh_engine* engine, int regid, void* value) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    return cpueaxh_reg_read_raw(&engine->context, regid, value);
}

extern "C" cpueaxh_err cpueaxh_context_write(cpueaxh_engine* engine, const cpueaxh_x86_context* context) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    if (!context) {
        return CPUEAXH_ERR_ARG;
    }

    engine->hook_state_ver++;
    cpueaxh_context_in(&engine->context, context);
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_context_read(const cpueaxh_engine* engine, cpueaxh_x86_context* context) {
    cpueaxh_err error = cpueaxh_validate_engine(const_cast<cpueaxh_engine*>(engine));
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    if (!context) {
        return CPUEAXH_ERR_ARG;
    }

    cpueaxh_context_out(context, &engine->context);
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_set_processor_id(cpueaxh_engine* engine, uint32_t processor_id) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    engine->context.processor_id = processor_id;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_emu_start(cpueaxh_engine* engine, uint64_t begin, uint64_t until, uint64_t timeout, size_t count) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    uint64_t deadline_us = 0;
    if (timeout != 0) {
        const uint64_t now_us = cpueaxh_platform_now_us();
        if (now_us != 0) {
            deadline_us = (now_us + timeout < now_us) ? (uint64_t)-1 : (now_us + timeout);
        }
    }

    if (begin != 0) {
        engine->context.rip = begin;
    }

    cpueaxh_ensure_caches(engine);
    engine->stop_requested = 0;
    cpu_clear_exception(&engine->context);
    CPUEAXH_HOST_BRIDGE_BLOCK host_bridge_block = {};
    CPUEAXH_HOST_BRIDGE_BLOCK* const prev_bridge_block = engine->active_bridge_block;
    engine->active_bridge_block = &host_bridge_block;
    cpueaxh_err result = CPUEAXH_ERR_OK;
    bool has_any_hook = false;
    for (uint32_t hook_type = CPUEAXH_HOOK_CODE_PRE; hook_type <= CPUEAXH_HOOK_MEM_FETCH_PROT; hook_type++) {
        if (engine->hook_type_counts[hook_type] != 0) {
            has_any_hook = true;
            break;
        }
    }
    // Re-read CODE_PRE / CODE_POST / escape counts dynamically inside the loop
    // so hooks or escapes added/removed from callbacks take effect immediately.
    size_t executed = 0;
    size_t next_timeout_check = 4096;
    if (!has_any_hook && engine->escape_count == 0) {
        int status = cpu_run_bb_loop(&engine->context, until, count, &engine->stop_requested, false, &executed, deadline_us);
        if (status == CPU_STEP_HALT) {
            engine->last_error = CPUEAXH_ERR_OK;
            goto cpueaxh_emu_start_finish;
        }
        if ((status == CPU_STEP_EXCEPTION || status == CPU_STEP_UD) &&
            cpu_try_deliver_exception_via_idt(&engine->context)) {
            // Delivered architecturally into Guest IDT handler; continue in loop below.
        }
        else if (status != CPU_STEP_OK) {
            error = cpueaxh_translate_step_error(engine, status);
            engine->last_error = error;
            result = error;
            goto cpueaxh_emu_start_finish;
        }
        if ((count != 0 && executed >= count) ||
            (until != 0 && engine->context.rip == until) ||
            engine->stop_requested ||
            (deadline_us != 0 && cpueaxh_platform_now_us() >= deadline_us)) {
            engine->last_error = CPUEAXH_ERR_OK;
            goto cpueaxh_emu_start_finish;
        }
        // Otherwise a callback dynamically installed a hook or escape; fall
        // through seamlessly into the dynamic hook/escape loop below.
    }

    for (;;) {
        if (count != 0 && executed >= count) {
            break;
        }
        if (deadline_us != 0 && executed >= next_timeout_check) {
            if (cpueaxh_platform_now_us() >= deadline_us) {
                break;
            }
            next_timeout_check = executed + 4096;
        }
        if (until != 0 && engine->context.rip == until) {
            break;
        }
        if (engine->stop_requested) {
            break;
        }

        // When no CODE_PRE / CODE_POST / MEM_FETCH hooks are active (e.g. only
        // escapes or data memory hooks are registered), run directly in the
        // BasicBlock + DFE loop until we hit a potential escape or a hook change.
        if (engine->hook_type_counts[CPUEAXH_HOOK_CODE_PRE] == 0 &&
            engine->hook_type_counts[CPUEAXH_HOOK_CODE_POST] == 0 &&
            engine->hook_type_counts[CPUEAXH_HOOK_MEM_FETCH] == 0) {
            const bool need_not_escape = (engine->escape_count != 0);
            int burst_status = cpu_run_bb_loop(&engine->context, until, count, &engine->stop_requested, need_not_escape, &executed, deadline_us);
            if (burst_status == CPU_STEP_HALT) {
                engine->last_error = CPUEAXH_ERR_OK;
                goto cpueaxh_emu_start_finish;
            }
            if ((burst_status == CPU_STEP_EXCEPTION || burst_status == CPU_STEP_UD) &&
                cpu_try_deliver_exception_via_idt(&engine->context)) {
                continue;
            }
            if (burst_status != CPU_STEP_OK) {
                error = cpueaxh_translate_step_error(engine, burst_status);
                engine->last_error = error;
                result = error;
                goto cpueaxh_emu_start_finish;
            }
            if ((count != 0 && executed >= count) ||
                (until != 0 && engine->context.rip == until) ||
                engine->stop_requested ||
                (deadline_us != 0 && cpueaxh_platform_now_us() >= deadline_us)) {
                break;
            }
        }

        uint64_t address = engine->context.rip;

        // Dedicated ASM traced BasicBlock loop when a single CODE_PRE hook is
        // active (and no CODE_POST / MEM_FETCH / escapes). Keeps zero overhead
        // on the unhooked BB fast path while accelerating hooked tracing 2-3x.
        if (engine->hook_type_counts[CPUEAXH_HOOK_CODE_PRE] == 1 &&
            engine->hook_type_counts[CPUEAXH_HOOK_CODE_POST] == 0 &&
            engine->hook_type_counts[CPUEAXH_HOOK_MEM_FETCH] == 0 &&
            engine->hook_type_counts[CPUEAXH_HOOK_MEM_FETCH_UNMAPPED] == 0 &&
            engine->hook_type_counts[CPUEAXH_HOOK_MEM_FETCH_PROT] == 0 &&
            engine->escape_count == 0) {
            CPUEAXH_HOOK_ENTRY* single_hook = NULL;
            for (int hi = 0; hi < CPUEAXH_MAX_HOOKS; hi++) {
                if (engine->hooks[hi].used &&
                    engine->hooks[hi].type == CPUEAXH_HOOK_CODE_PRE &&
                    engine->hooks[hi].code_callback) {
                    single_hook = &engine->hooks[hi];
                    break;
                }
            }
            if (single_hook) {
                const uint32_t init_ver = engine->hook_state_ver;
                int trace_status = cpu_run_code_pre_bb_loop(
                    &engine->context,
                    engine,
                    reinterpret_cast<void*>(single_hook->code_callback),
                    single_hook->user_data,
                    single_hook->begin,
                    single_hook->end,
                    &engine->hook_state_ver,
                    init_ver,
                    until,
                    count,
                    &engine->stop_requested,
                    &executed,
                    deadline_us);
                if (trace_status == CPU_STEP_POST_CODE_PRE) {
                    if (engine->stop_requested) {
                        break;
                    }
                    if (cpu_has_exception(&engine->context)) {
                        if (cpu_try_deliver_exception_via_idt(&engine->context)) {
                            continue;
                        }
                        error = cpueaxh_translate_step_error(engine, CPU_STEP_EXCEPTION);
                        engine->last_error = error;
                        result = error;
                        goto cpueaxh_emu_start_finish;
                    }
                    address = engine->context.rip;
                    if (until != 0 && address == until) {
                        break;
                    }
                    goto cpueaxh_post_code_pre;
                }
                if (trace_status == CPU_STEP_HALT) {
                    engine->last_error = CPUEAXH_ERR_OK;
                    goto cpueaxh_emu_start_finish;
                }
                if ((trace_status == CPU_STEP_EXCEPTION || trace_status == CPU_STEP_UD) &&
                    cpu_try_deliver_exception_via_idt(&engine->context)) {
                    continue;
                }
                if (trace_status != CPU_STEP_OK) {
                    error = cpueaxh_translate_step_error(engine, trace_status);
                    engine->last_error = error;
                    result = error;
                    goto cpueaxh_emu_start_finish;
                }
                if ((count != 0 && executed >= count) ||
                    (until != 0 && engine->context.rip == until) ||
                    engine->stop_requested ||
                    (deadline_us != 0 && cpueaxh_platform_now_us() >= deadline_us)) {
                    break;
                }
                if (engine->hook_state_ver != init_ver) {
                    continue;
                }
            }
        }

        if (engine->context.pending_irq_valid) {
            if (cpu_try_deliver_pending_irq(&engine->context)) {
                continue;
            }
            if (cpu_has_exception(&engine->context)) {
                if (cpu_try_deliver_exception_via_idt(&engine->context)) {
                    continue;
                }
                error = cpueaxh_translate_step_error(engine, CPU_STEP_EXCEPTION);
                engine->last_error = error;
                result = error;
                goto cpueaxh_emu_start_finish;
            }
        }

        address = engine->context.rip;
        if (engine->hook_type_counts[CPUEAXH_HOOK_CODE_PRE] != 0) {
            cpueaxh_dispatch_code_hooks(engine, CPUEAXH_HOOK_CODE_PRE, address);
            if (engine->stop_requested) {
                break;
            }
            // Refresh address in case CODE_PRE modified RIP.
            address = engine->context.rip;
            if (until != 0 && address == until) {
                break;
            }
        }

cpueaxh_post_code_pre:

        // Resolve the cached (or freshly decoded) instruction once. Both the
        // escape dispatcher and the core executor consume this single DecodedInst.
        DecodedInst local_decoded;
        int resolve_status = CPU_STEP_OK;
        CPU_EXCEPTION_STATE spec_pf = { CPU_EXCEPTION_NONE, 0 };
        uint64_t spec_cr2 = 0;
        DecodedInst* decoded = cpu_resolve_decoded_at(&engine->context, address, &local_decoded, &resolve_status, &spec_pf, &spec_cr2);
        if (!decoded) {
            if ((resolve_status == CPU_STEP_EXCEPTION || resolve_status == CPU_STEP_UD) &&
                cpu_try_deliver_exception_via_idt(&engine->context)) {
                continue;
            }
            error = cpueaxh_translate_step_error(engine, resolve_status);
            engine->last_error = error;
            result = error;
            goto cpueaxh_emu_start_finish;
        }

        if (decoded != &local_decoded &&
            (engine->escape_count != 0 || engine->hook_type_counts[CPUEAXH_HOOK_MEM_FETCH] != 0)) {
            local_decoded = *decoded;
            decoded = &local_decoded;
        }

        bool fetch_notified = false;
        if (engine->escape_count != 0 && decoded->escape_insn_id != CPUEAXH_ESCAPE_INSN_NONE) {
            if (cpueaxh_try_dispatch_escape(engine, address, decoded, &error, &fetch_notified)) {
                if (error != CPUEAXH_ERR_OK) {
                    if (error == CPUEAXH_ERR_EXCEPTION &&
                        cpu_try_deliver_exception_via_idt(&engine->context)) {
                        continue;
                    }
                    engine->last_error = error;
                    result = error;
                    goto cpueaxh_emu_start_finish;
                }
                if (engine->stop_requested) {
                    engine->last_error = CPUEAXH_ERR_OK;
                    goto cpueaxh_emu_start_finish;
                }

                executed++;
                if (engine->hook_type_counts[CPUEAXH_HOOK_CODE_POST] != 0) {
                    cpueaxh_dispatch_code_hooks(engine, CPUEAXH_HOOK_CODE_POST, address);
                }
                continue;
            }
        }

        if (spec_pf.code != CPU_EXCEPTION_NONE) {
            engine->context.last_inst_size = 0;
        }
        int status = cpu_step_resolved_decoded(&engine->context, decoded, address, fetch_notified);
        if (status == CPU_STEP_EXCEPTION && engine->context.exception.code == CPU_EXCEPTION_GP &&
            spec_pf.code != CPU_EXCEPTION_NONE &&
            !(engine->context.last_inst_size > 0 && engine->context.last_inst_size <= (int)decoded->byte_count)) {
            engine->context.exception = spec_pf;
            engine->context.control_regs[REG_CR2] = spec_cr2;
        }
        if ((status == CPU_STEP_EXCEPTION || status == CPU_STEP_UD) &&
            cpu_try_deliver_exception_via_idt(&engine->context)) {
            status = CPU_STEP_OK;
        }
        if (status == CPU_STEP_OK) {
            executed++;
            if (engine->hook_type_counts[CPUEAXH_HOOK_CODE_POST] != 0) {
                cpueaxh_dispatch_code_hooks(engine, CPUEAXH_HOOK_CODE_POST, address);
            }
            continue;
        }
        if (status == CPU_STEP_HALT) {
            if (engine->hook_type_counts[CPUEAXH_HOOK_CODE_POST] != 0) {
                cpueaxh_dispatch_code_hooks(engine, CPUEAXH_HOOK_CODE_POST, address);
            }
            engine->last_error = CPUEAXH_ERR_OK;
            goto cpueaxh_emu_start_finish;
        }

        error = cpueaxh_translate_step_error(engine, status);
        engine->last_error = error;
        result = error;
        goto cpueaxh_emu_start_finish;
    }

    engine->last_error = CPUEAXH_ERR_OK;
cpueaxh_emu_start_finish:
    engine->active_bridge_block = prev_bridge_block;
    return result;
}

extern "C" cpueaxh_err cpueaxh_emu_start_function(cpueaxh_engine* engine, uint64_t begin, uint64_t timeout, size_t count) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    uint64_t stack_address = 0;
    error = cpueaxh_reg_read_raw(&engine->context, CPUEAXH_X86_REG_RSP, &stack_address);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    const bool in_64bit = cpu_is_64bit_code(&engine->context);
    const size_t ret_slot_size = in_64bit ? sizeof(uint64_t) : (size_t)(cpu_default_operand_size(&engine->context) / 8);
    const int stack_addr_size = cpu_stack_address_size(&engine->context);
    stack_address = cpu_stack_linear_address(&engine->context, stack_address, stack_addr_size);
    if (mm_range_overflows(stack_address, ret_slot_size)) {
        return CPUEAXH_ERR_ARG;
    }

    uint64_t original_return = 0;
    error = cpueaxh_mem_read_raw(engine, stack_address, &original_return, ret_slot_size);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    const uint64_t magic_return = (ret_slot_size == 2)
        ? (CPUEAXH_EMU_RETURN_MAGIC & 0xFFFFULL)
        : (ret_slot_size == 4)
            ? (CPUEAXH_EMU_RETURN_MAGIC & 0xFFFFFFFFULL)
            : CPUEAXH_EMU_RETURN_MAGIC;
    error = cpueaxh_mem_write_raw(engine, stack_address, &magic_return, ret_slot_size);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    cpueaxh_err run_error = cpueaxh_emu_start(engine, begin, magic_return, timeout, count);

    cpueaxh_err restore_error = cpueaxh_mem_write_raw(engine, stack_address, &original_return, ret_slot_size);
    if (run_error != CPUEAXH_ERR_OK) {
        return run_error;
    }
    if (restore_error != CPUEAXH_ERR_OK) {
        return restore_error;
    }

    return CPUEAXH_ERR_OK;
}

extern "C" void cpueaxh_emu_stop(cpueaxh_engine* engine) {
    if (!engine) {
        return;
    }
    engine->stop_requested = 1;
}

extern "C" cpueaxh_err cpueaxh_exception_raise(cpueaxh_engine* engine, uint32_t code, uint32_t error_code) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    if (!cpu_is_exception_code(code)) {
        return CPUEAXH_ERR_ARG;
    }
    cpu_raise_exception(&engine->context, code, error_code);
    engine->hook_state_ver++;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_exception_clear(cpueaxh_engine* engine) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }
    cpu_clear_exception(&engine->context);
    return CPUEAXH_ERR_OK;
}

static bool cpueaxh_host_supports_avx() {
    int regs[4] = {};
    cpueaxh_host_cpuidex(regs, 1, 0);
    const int needed = (1 << 27) | (1 << 28); // OSXSAVE | AVX
    if ((regs[2] & needed) != needed) {
        return false;
    }
    const uint64_t xcr0 = cpueaxh_host_xgetbv(0);
    return (xcr0 & 0x6ULL) == 0x6ULL;
}

extern "C" cpueaxh_err cpueaxh_host_call(cpueaxh_engine* engine, cpueaxh_cb_host_bridge_t bridge) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || !bridge) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }

#if defined(_MSC_VER) && defined(_M_X64)
    CPUEAXH_HOST_BRIDGE_BLOCK local_block = {};
    CPUEAXH_HOST_BRIDGE_BLOCK* block = &local_block;
    block->has_avx = engine->host_has_avx ? 1ULL : 0ULL;

    cpueaxh_x86_context context;
    cpueaxh_context_out(&context, &engine->context);
    error = cpueaxh_host_call_asm(&context, bridge, block);
    if (error == CPUEAXH_ERR_OK) {
        cpueaxh_context_in(&engine->context, &context);
    }
    return error;
#else
    return CPUEAXH_ERR_MODE;
#endif
}

extern "C" cpueaxh_err cpueaxh_hook_add(cpueaxh_engine* engine, cpueaxh_hook* out_hook, uint32_t type, void* callback, void* user_data, uint64_t begin, uint64_t end) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || !out_hook || !callback) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }
    if (!cpueaxh_is_supported_hook_type(type)) {
        return CPUEAXH_ERR_HOOK;
    }

    for (int index = 0; index < CPUEAXH_MAX_HOOKS; index++) {
        if (engine->hooks[index].used) {
            continue;
        }

        engine->hooks[index].used = true;
        engine->hooks[index].handle = engine->next_hook++;
        engine->hooks[index].type = type;
        engine->hooks[index].code_callback = 0;
        engine->hooks[index].mem_callback = 0;
        engine->hooks[index].invalid_mem_callback = 0;
        if (cpueaxh_is_code_hook_type(type)) {
            engine->hooks[index].code_callback = (cpueaxh_cb_hookcode_t)callback;
        }
        else if (cpueaxh_is_invalid_memory_hook_type(type)) {
            engine->hooks[index].invalid_mem_callback = (cpueaxh_cb_hookmem_invalid_t)callback;
        }
        else {
            engine->hooks[index].mem_callback = (cpueaxh_cb_hookmem_t)callback;
        }
        engine->hooks[index].user_data = user_data;
        engine->hooks[index].begin = begin;
        engine->hooks[index].end = end;
        cpueaxh_adjust_hook_type_count(engine, type, 1);
        *out_hook = engine->hooks[index].handle;
        return CPUEAXH_ERR_OK;
    }

    return CPUEAXH_ERR_HOOK;
}

extern "C" cpueaxh_err cpueaxh_hook_add_address(cpueaxh_engine* engine, cpueaxh_hook* out_hook, uint32_t type, void* callback, void* user_data, uint64_t address) {
    return cpueaxh_hook_add(engine, out_hook, type, callback, user_data, address, address);
}

extern "C" cpueaxh_err cpueaxh_hook_del(cpueaxh_engine* engine, cpueaxh_hook hook) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    for (int index = 0; index < CPUEAXH_MAX_HOOKS; index++) {
        if (engine->hooks[index].used && engine->hooks[index].handle == hook) {
            cpueaxh_adjust_hook_type_count(engine, engine->hooks[index].type, -1);
            CPUEAXH_MEMSET(&engine->hooks[index], 0, sizeof(engine->hooks[index]));
            return CPUEAXH_ERR_OK;
        }
    }

    for (size_t index = 0; index < engine->escape_count; index++) {
        if (engine->escapes[index].handle == hook) {
            if (index + 1 < engine->escape_count) {
                CPUEAXH_MEMMOVE(
                    &engine->escapes[index],
                    &engine->escapes[index + 1],
                    (engine->escape_count - index - 1) * sizeof(engine->escapes[index]));
            }
            engine->escape_count--;
            if (engine->escape_count < engine->escape_capacity) {
                CPUEAXH_MEMSET(&engine->escapes[engine->escape_count], 0, sizeof(engine->escapes[engine->escape_count]));
            }
            cpueaxh_rebuild_escape_index(engine);
            return CPUEAXH_ERR_OK;
        }
    }

    return CPUEAXH_ERR_HOOK;
}

extern "C" cpueaxh_err cpueaxh_escape_add(cpueaxh_engine* engine, cpueaxh_escape_handle* out_hook, cpueaxh_escape_insn_id instruction_id, cpueaxh_cb_escape_t callback, void* user_data, uint64_t begin, uint64_t end) {
    cpueaxh_err error = cpueaxh_validate_engine(engine);
    if (error != CPUEAXH_ERR_OK || !out_hook || !callback || !cpueaxh_is_escape_id_valid(instruction_id)) {
        return error != CPUEAXH_ERR_OK ? error : CPUEAXH_ERR_ARG;
    }

    error = cpueaxh_ensure_escape_capacity(engine, engine->escape_count + 1);
    if (error != CPUEAXH_ERR_OK) {
        return error;
    }

    CPUEAXH_ESCAPE_ENTRY* escape = &engine->escapes[engine->escape_count++];
    escape->handle = engine->next_hook++;
    escape->callback = callback;
    escape->user_data = user_data;
    escape->begin = begin;
    escape->end = end;
    escape->instruction_id = instruction_id;
    cpueaxh_rebuild_escape_index(engine);
    *out_hook = escape->handle;
    return CPUEAXH_ERR_OK;
}

extern "C" cpueaxh_err cpueaxh_escape_del(cpueaxh_engine* engine, cpueaxh_escape_handle hook) {
    return cpueaxh_hook_del(engine, hook);
}

extern "C" uint32_t cpueaxh_code_exception(const cpueaxh_engine* engine) {
    return engine ? engine->context.exception.code : CPU_EXCEPTION_NONE;
}

extern "C" uint32_t cpueaxh_error_code_exception(const cpueaxh_engine* engine) {
    return engine ? engine->context.exception.error_code : 0;
}

extern "C" void cpueaxh_free(void* ptr) {
    if (!ptr) {
        return;
    }
    CPUEAXH_FREE(ptr);
}