// cpueaxh_core.hpp - Lightweight declaration boundary between the public C ABI
// facade (cpueaxh.cpp) and the instruction-set/decoder/BasicBlock execution
// engine (cpueaxh_core.cpp).
//
// Separating these translation units keeps edits to public API, hooks, escapes,
// or memory management from recompiling 100+ instruction headers (including
// AVX/SSE) while remaining 100% compatible with both user-mode and kernel-mode
// (kcpueaxh) static library builds.

#pragma once

#include "cpueaxh_platform.hpp"
#include "cpu/def.h"
#include "memory/manager.hpp"
#include "cpu/decoded.hpp"
#include "cpu/dispatch_helpers.hpp"
#include "cpu/inst_cache.hpp"
#include "cpu/bb_cache.hpp"

#ifndef MAX_INST_FETCH
#define MAX_INST_FETCH 15
#endif

#define CPU_STEP_OK            0
#define CPU_STEP_HALT          1
#define CPU_STEP_FETCH_ERR     2
#define CPU_STEP_UD            3
#define CPU_STEP_EXCEPTION     4
#define CPU_STEP_POST_CODE_PRE 5

// Core execution engine entry points defined in cpueaxh_core.cpp.
void init_cpu_context(CPU_CONTEXT* ctx, MEMORY_MANAGER* mem_mgr, bool compat32_mode = false);
int fetch_instruction_bytes(CPU_CONTEXT* ctx, uint64_t addr, uint8_t* buf);
int cpu_step(CPU_CONTEXT* ctx);
int cpu_step_with_prefetch(CPU_CONTEXT* ctx, const uint8_t* prefetched_bytes, int prefetched_size);
int cpu_step_decoded_slot(CPU_CONTEXT* ctx, InstCacheEntry* slot);
DecodedInst* cpu_resolve_decoded_at(CPU_CONTEXT* ctx, uint64_t rip, DecodedInst* local_storage, int* out_error_status,
                                    CPU_EXCEPTION_STATE* out_spec_pf = NULL, uint64_t* out_spec_cr2 = NULL);
int cpu_step_resolved_decoded(CPU_CONTEXT* ctx, DecodedInst* decoded, uint64_t rip_pre, bool skip_fetch_notify = false);
void cpu_notify_decoded_fetch(CPU_CONTEXT* ctx, uint64_t rip, const DecodedInst* decoded);
bool cpu_try_deliver_exception_via_idt(CPU_CONTEXT* ctx);
bool cpu_try_deliver_pending_irq(CPU_CONTEXT* ctx);
int cpu_run_fast_burst(CPU_CONTEXT* ctx,
                       uint64_t until,
                       size_t max_count,
                       const int* stop_requested,
                       bool require_known_not_escape,
                       size_t* io_executed,
                       uint64_t deadline_us = 0);
int cpu_run_bb_loop(CPU_CONTEXT* ctx,
                    uint64_t until,
                    size_t max_count,
                    const int* stop_requested,
                    bool require_known_not_escape,
                    size_t* io_executed,
                    uint64_t deadline_us = 0);
int cpu_run_code_pre_bb_loop(CPU_CONTEXT* ctx,
                             void* engine,
                             void* code_pre_cb,
                             void* user_data,
                             uint64_t hook_begin,
                             uint64_t hook_end,
                             const uint32_t* p_hook_ver,
                             uint32_t init_hook_ver,
                             uint64_t until,
                             size_t max_count,
                             const int* stop_requested,
                             size_t* io_executed,
                             uint64_t deadline_us = 0);
