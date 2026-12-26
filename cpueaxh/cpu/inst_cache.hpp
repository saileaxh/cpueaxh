// cpu/inst_cache.hpp - Direct-mapped cache of pre-decoded instructions keyed
// by RIP. Cache entries are validated against a monotonic code-version counter
// maintained by the memory manager so that any change to the executable view
// of guest memory transparently invalidates stale entries.
//
// The cache itself is allocated through CPUEAXH_ALLOC_ZEROED so it works in
// both user-mode (calloc) and kernel-mode (non-paged pool) builds without any
// platform-specific code in the hot path.

#pragma once

#include "../cpueaxh_platform.hpp"
#include "../memory/manager.hpp"
#include "def.h"
#include "decoded.hpp"

// Default number of cache slots. Power of two so we can mask instead of modulo.
// 2K * sizeof(InstCacheEntry) ~= 224 KB (since BasicBlockCache sits in front of
// InstCache for hot loops, 2K slots keeps hit rates high while staying lean in
// Windows kernel NonPagedPoolNx).
#define CPU_INST_CACHE_BITS 11u
#define CPU_INST_CACHE_SIZE (1u << CPU_INST_CACHE_BITS)
#define CPU_INST_CACHE_MASK (CPU_INST_CACHE_SIZE - 1u)

// Snapshot of CPU state bits that affect how instruction bytes are decoded.
// Stored alongside each cache entry so that mode switches (e.g. transition
// between long mode and compatibility 32-bit code) automatically miss the
// cache instead of executing a stale handler.
struct InstCacheModeKey {
    uint8_t bits;
};

#define INST_CACHE_MODE_LONG_MODE_ACTIVE 0x1u
#define INST_CACHE_MODE_CS_LONG_MODE     0x2u
#define INST_CACHE_MODE_CS_DB            0x4u

// Slow path: actually compute the mode-key bits from CPU state. Pulled out
// so the inline accessor stays small enough for the compiler to fold the
// cache-hit branch into the caller (cpu_step / executor outer loop).
inline uint8_t cpu_inst_cache_compute_mode_key_bits(const CPU_CONTEXT* ctx) {
    uint8_t bits = 0;
    if (ctx->long_mode_active) {
        bits |= INST_CACHE_MODE_LONG_MODE_ACTIVE;
    }
    if (ctx->cs.descriptor.long_mode) {
        bits |= INST_CACHE_MODE_CS_LONG_MODE;
    }
    if (ctx->cs.descriptor.db) {
        bits |= INST_CACHE_MODE_CS_DB;
    }
    return bits;
}

inline InstCacheModeKey cpu_inst_cache_mode_key(CPU_CONTEXT* ctx) {
    InstCacheModeKey key = {};
    if (!ctx) {
        return key;
    }
    // The cache invariant: any path that mutates long_mode_active or
    // cs.descriptor.{long_mode,db} clears cached_mode_key_valid. So if the
    // valid flag is set, the cached bits are still authoritative for the
    // current CPU state.
    if (ctx->cached_mode_key_valid) {
        key.bits = ctx->cached_mode_key_bits;
        return key;
    }
    const uint8_t bits = cpu_inst_cache_compute_mode_key_bits(ctx);
    ctx->cached_mode_key_bits = bits;
    ctx->cached_mode_key_valid = 1;
    key.bits = bits;
    return key;
}

// Read-only overload: use when the caller cannot mutate the context (e.g.
// debugger queries). Always recomputes; never primes the cache.
inline InstCacheModeKey cpu_inst_cache_mode_key_const(const CPU_CONTEXT* ctx) {
    InstCacheModeKey key = {};
    if (!ctx) {
        return key;
    }
    key.bits = cpu_inst_cache_compute_mode_key_bits(ctx);
    return key;
}

// Mark the cached mode-key as stale. Call this from code sites that change
// long_mode_active or cs.descriptor.{long_mode,db}. Cheap (a single byte
// store) so it's safe to sprinkle near such writes; the recompute on the
// next read handles the rest.
inline void cpu_invalidate_mode_key_cache(CPU_CONTEXT* ctx) {
    if (ctx) {
        ctx->cached_mode_key_valid = 0;
    }
}

struct InstCacheEntry {
    uint64_t        tag;       // Guest virtual RIP. 0 means "empty slot".
    uint64_t        phys_tag;  // Physical code tag (== rip in flat mode; phys_rip in paging mode).
    uint64_t        version;   // Snapshot of page code version at insert.
    InstCacheModeKey mode;     // CPU mode bits captured at decode time.
    uint8_t         has_next;   // Non-zero when next_idx holds a linked fallthrough slot.
    uint8_t         has_target; // Non-zero when target_idx holds a linked branch target slot.
    uint16_t        next_idx;   // Direct-threaded fallthrough slot index.
    uint16_t        target_idx; // Direct-threaded taken-branch target slot index.
    DecodedInst     decoded;   // Pre-decoded instruction.
};

struct InstCache {
    InstCacheEntry* slots; // slot_count entries (power of two).
    uint32_t        slot_count;
    uint32_t        slot_mask;
#if defined(CPUEAXH_INST_CACHE_STATS)
    // Lightweight counters compiled in only when the host bench/instrumentation
    // requests them. Kept out of the default build so the hot lookup path stays
    // a tag/version/mode compare without any extra memory traffic.
    uint64_t        hits;
    uint64_t        misses;
#endif
};

inline uint32_t cpu_inst_cache_index(const InstCache* cache, uint64_t rip) {
    // Lightweight mixer: most call/jmp targets share low bits, so fold the
    // upper RIP bits into the index to spread aliased addresses.
    uint64_t mixed = rip ^ (rip >> 13) ^ (rip >> 27);
    return (uint32_t)(mixed & cache->slot_mask);
}

inline bool cpu_inst_cache_init(InstCache* cache, uint32_t slot_bits = CPU_INST_CACHE_BITS) {
    if (!cache) {
        return false;
    }
    if (slot_bits < 6u) {
        slot_bits = 6u;
    }
    else if (slot_bits > 15u) {
        slot_bits = 15u;
    }
    const uint32_t count = 1u << slot_bits;
    cache->slots = reinterpret_cast<InstCacheEntry*>(
        CPUEAXH_ALLOC(sizeof(InstCacheEntry) * count));
    if (!cache->slots) {
        cache->slot_count = 0;
        cache->slot_mask = 0;
        return false;
    }
    for (uint32_t i = 0; i < count; ++i) {
        cache->slots[i].tag = 0;
        cache->slots[i].version = 0;
    }
    cache->slot_count = count;
    cache->slot_mask = count - 1u;
    return true;
}

inline void cpu_inst_cache_destroy(InstCache* cache) {
    if (!cache) {
        return;
    }
    if (cache->slots) {
        CPUEAXH_FREE(cache->slots);
        cache->slots = NULL;
    }
    cache->slot_count = 0;
    cache->slot_mask = 0;
}

inline void cpu_inst_cache_flush(InstCache* cache) {
    if (!cache || !cache->slots || cache->slot_count == 0) {
        return;
    }
    CPUEAXH_MEMSET(cache->slots, 0, sizeof(InstCacheEntry) * cache->slot_count);
}

// Resolve virtual `rip` to `(phys_code_tag, page_code_version)` while verifying
// execute + U/S permissions in Paging mode. In Flat Guest/Host mode this compiles
// down to `code_tag = rip; ver = mm_get_page_code_version(mgr, rip);` with zero
// translation overhead. Returns false if `rip` is unmapped or non-executable in
// the current CR3/CPL so the caller falls into the architectural #PF/#GP path.
inline bool cpu_resolve_exec_code_tag(
    MEMORY_MANAGER* mgr,
    uint8_t cpl,
    bool check_canonical,
    uint64_t rip,
    uint64_t* out_phys_tag,
    uint64_t* out_version)
{
    if (!mgr->paging_enabled) {
        if (cpl == 3u) {
            // Cross-page instructions in the last 14 bytes may span into a
            // supervisor-only next page; force cold fetch to validate both pages.
            if ((rip & (CPUEAXH_PAGE_SIZE - 1)) > (CPUEAXH_PAGE_SIZE - 15ULL)) {
                return false;
            }
            const uint64_t page_base = rip & CPUEAXH_PAGE_MASK;
            MM_PAGE_CACHE_ENTRY* e = &mgr->page_cache[mm_cache_slot(rip)];
            if (!(e->valid && e->page_base == page_base)) {
                MM_ACCESS_INFO info = {};
                if (!mm_query(mgr, rip, &info, false) || !info.mapped) {
                    return false;
                }
                e = &mgr->page_cache[mm_cache_slot(rip)];
                if (!(e->valid && e->page_base == page_base)) {
                    return false;
                }
            }
            if ((e->perms & MM_PROT_EXEC) == 0 || (e->cpu_attrs & MM_CPU_ATTR_USER) == 0) {
                return false;
            }
        }
        *out_phys_tag = rip;
        *out_version  = mm_get_page_code_version(mgr, rip);
        return true;
    }
    if (check_canonical && ((uint64_t)((int64_t)(rip << 16) >> 16) != rip)) {
        return false;
    }
    const uint64_t page_base = rip & CPUEAXH_PAGE_MASK;
    MM_PAGE_CACHE_ENTRY* e = &mgr->page_cache[mm_cache_slot(rip)];
    if (!(e->valid && e->page_base == page_base)) {
        MM_ACCESS_INFO info = {};
        if (!mm_query(mgr, rip, &info, false) || !info.mapped) {
            return false;
        }
        e = &mgr->page_cache[mm_cache_slot(rip)];
        if (!(e->valid && e->page_base == page_base)) {
            return false;
        }
    }
    if ((e->perms & MM_PROT_EXEC) == 0 ||
        (cpl == 3u && (e->cpu_attrs & MM_CPU_ATTR_USER) == 0)) {
        return false;
    }
    uint64_t phys_tag = e->phys_page_base | (rip & (CPUEAXH_PAGE_SIZE - 1));
    uint64_t ver = mm_get_page_code_version(mgr, phys_tag);

    // If an instruction starts in the last 14 bytes of a 4KB page, it may span
    // into the next virtual page: bind the next virtual page's physical mapping
    // and its code version into (phys_tag, ver) so cross-page instructions
    // cannot alias across CR3s or miss SMC writes to an alias of PA2.
    if ((rip & (CPUEAXH_PAGE_SIZE - 1)) > (CPUEAXH_PAGE_SIZE - 15ULL)) {
        const uint64_t next_va = page_base + CPUEAXH_PAGE_SIZE;
        if (check_canonical && ((uint64_t)((int64_t)(next_va << 16) >> 16) != next_va)) {
            return false;
        }
        MM_PAGE_CACHE_ENTRY* ne = &mgr->page_cache[mm_cache_slot(next_va)];
        if (!(ne->valid && ne->page_base == next_va)) {
            MM_ACCESS_INFO ninfo = {};
            if (!mm_query(mgr, next_va, &ninfo, false) || !ninfo.mapped) {
                return false;
            }
            ne = &mgr->page_cache[mm_cache_slot(next_va)];
            if (!(ne->valid && ne->page_base == next_va)) {
                return false;
            }
        }
        if ((ne->perms & MM_PROT_EXEC) == 0 ||
            (cpl == 3u && (ne->cpu_attrs & MM_CPU_ATTR_USER) == 0)) {
            return false;
        }
        phys_tag ^= ((ne->phys_page_base >> 12) << 44) | (1ULL << 63);
        const uint64_t next_ver = mm_get_page_code_version(mgr, ne->phys_page_base);
        ver ^= (next_ver * 0x9E3779B97F4A7C15ULL) ^ (next_ver >> 17);
        mm_mark_phys_page_executed(mgr, ne->phys_page_base);
    }

    *out_phys_tag = phys_tag;
    *out_version  = ver;
    return true;
}

// Look up an entry for the given RIP. Returns the slot pointer if it holds a
// valid hit (tag, phys_tag, and version snapshot match). Returns NULL on a miss.
inline InstCacheEntry* cpu_inst_cache_lookup(
    InstCache* cache,
    MEMORY_MANAGER* mgr,
    uint8_t cpl,
    bool check_canonical,
    uint64_t rip,
    InstCacheModeKey mode)
{
    if (!cache || !cache->slots || !mgr) {
        return NULL;
    }
    uint64_t phys_tag = 0, ver = 0;
    if (!cpu_resolve_exec_code_tag(mgr, cpl, check_canonical, rip, &phys_tag, &ver)) {
        return NULL;
    }
    InstCacheEntry* slot = &cache->slots[cpu_inst_cache_index(cache, rip)];
    if (slot->tag != rip || slot->phys_tag != phys_tag || slot->mode.bits != mode.bits) {
#if defined(CPUEAXH_INST_CACHE_STATS)
        cache->misses++;
#endif
        return NULL;
    }
    if (slot->version != ver) {
        // Selective SMC survival: if exactly one single-page write bumped this
        // page's version to `ver`, and this instruction's physical byte range is
        // strictly disjoint from [smc_last_phys_start, smc_last_phys_end), the
        // decoded entry is still 100% valid -- refresh its version and avoid re-decode.
        const uint64_t len = (uint64_t)slot->decoded.length;
        const bool survived = (ver != 0 &&
            slot->version + 1ULL == ver &&
            ver == mgr->smc_last_new_ver &&
            len != 0 &&
            ((phys_tag & (1ULL << 63)) == 0) &&
            (((phys_tag ^ mgr->smc_last_phys_start) & CPUEAXH_PAGE_MASK) == 0) &&
            (((phys_tag ^ (phys_tag + len - 1ULL)) & CPUEAXH_PAGE_MASK) == 0) &&
            (phys_tag + len <= mgr->smc_last_phys_start || phys_tag >= mgr->smc_last_phys_end));
        if (!survived) {
#if defined(CPUEAXH_INST_CACHE_STATS)
            cache->misses++;
#endif
            return NULL;
        }
        slot->version = ver;
        mm_mark_phys_page_executed(mgr, phys_tag);
    }
#if defined(CPUEAXH_INST_CACHE_STATS)
    cache->hits++;
#endif
    return slot;
}

// Reserve (and return) the slot that should hold the entry for `rip`.
// Caller is expected to populate `slot->decoded`, then call
// cpu_inst_cache_commit so we stamp tag + version atomically from the
// caller's perspective.
inline InstCacheEntry* cpu_inst_cache_reserve(InstCache* cache, uint64_t rip) {
    if (!cache || !cache->slots) {
        return NULL;
    }
    return &cache->slots[cpu_inst_cache_index(cache, rip)];
}

inline void cpu_inst_cache_commit(
    InstCacheEntry* slot,
    MEMORY_MANAGER* mgr,
    uint8_t cpl,
    bool check_canonical,
    uint64_t rip,
    InstCacheModeKey mode)
{
    if (!slot || !mgr) {
        return;
    }
    uint64_t phys_tag = rip;
    uint64_t ver = mm_get_page_code_version(mgr, rip);
    (void)cpu_resolve_exec_code_tag(mgr, cpl, check_canonical, rip, &phys_tag, &ver);
    slot->tag = rip;
    slot->phys_tag = phys_tag;
    slot->version = ver;
    slot->mode = mode;
    slot->has_next = 0;
    slot->has_target = 0;
}
