// memory/manager.hpp - Virtual memory manager with page-granularity allocation

#pragma once

#include "../cpueaxh_platform.hpp"

#define CPUEAXH_PAGE_SIZE 0x1000ULL
#define CPUEAXH_PAGE_MASK (~(CPUEAXH_PAGE_SIZE - 1))
#define MM_PAGE_CACHE_SIZE 1024u

#define MM_PROT_READ  0x1u
#define MM_PROT_WRITE 0x2u
#define MM_PROT_EXEC  0x4u

#define MM_CPU_ATTR_USER 0x1u

enum MM_ACCESS_STATUS : uint32_t {
    MM_ACCESS_OK = 0,
    MM_ACCESS_UNMAPPED = 1,
    MM_ACCESS_PROT = 2,
};

struct MEMORY_REGION {
    uint64_t base;
    uint64_t size;
    // External (mm_map_host) regions store a contiguous host buffer in `data`
    // with `pages == NULL`. Internal (mm_map_internal) regions use demand-zero
    // 4KB page pointers in `pages[size >> 12]` (NULL entry = shared zero page)
    // so large sparse mappings only consume physical memory for written pages,
    // and protect/unmap splits transfer page ownership with zero memcpy.
    uint8_t* data;
    uint8_t** pages;
    uint32_t perms;
    uint32_t cpu_attrs;
    bool external;
};

struct MM_PAGE_CACHE_ENTRY {
    uint64_t page_base;
    uint64_t phys_page_base;
    uint8_t* host_page;
    uint8_t  perms;
    uint8_t  cpu_attrs;
    uint8_t  valid;
    uint8_t  is_global;
    uint8_t  reserved[4];
};

struct MM_PATCH_ENTRY {
    uint64_t handle;
    uint64_t address;
    uint64_t size;
    uint8_t* data;
};

enum MM_PATCH_STATUS : uint32_t {
    MM_PATCH_OK = 0,
    MM_PATCH_ARG = 1,
    MM_PATCH_NOMEM = 2,
    MM_PATCH_CONFLICT = 3,
    MM_PATCH_NOT_FOUND = 4,
};

struct MEMORY_MANAGER {
    MEMORY_REGION* regions;
    size_t region_count;
    size_t region_capacity;
    MM_PATCH_ENTRY* patches;
    size_t patch_count;
    size_t patch_capacity;
    uint64_t patch_min_address;
    uint64_t patch_max_address;
    uint64_t next_patch_handle;
    bool host_read_passthrough;
    bool host_write_passthrough;
    bool host_exec_passthrough;
    // Optional x86-64 4-level hardware paging MMU mode (CPUEAXH_MEMORY_MODE_PAGING).
    // When false (GUEST/HOST modes), mm_query uses flat addressing with zero overhead.
    bool paging_enabled;
    bool paging_nxe;
    bool paging_wp;
    bool paging_pge;
    uint64_t paging_cr3;
    uint64_t tlb_generation;
    MM_PAGE_CACHE_ENTRY page_cache[MM_PAGE_CACHE_SIZE];
    // 2048-bit hashed bloom filter recording which pages have had instructions
    // fetched into InstCache/BasicBlockCache since their last invalidation.
    uint64_t exec_page_bloom[32];
    uint8_t  has_exec_pages;
    // 2048-bit hashed bloom filter recording which 4KB pages contain active
    // byte-granularity Host Mode patch overlays, so unpatched pages keep full
    // L0/L1 page-cache speed even when patches exist elsewhere.
    uint64_t patch_page_bloom[32];
    // Per-page code version buckets (indexed by mm_exec_bloom_index) so SMC
    // writes only invalidate cached decodes/BBs on the modified page instead
    // of flushing the entire InstCache / BasicBlockCache.
    uint16_t page_code_version[2048];
    // Global monotonic epoch (upper 48 bits of composite page version) bumped
    // on structural memory changes (map/unmap/protect/patch/passthrough).
    uint64_t code_version;
    // Exact byte-range of the most recent single-page SMC write, allowing
    // non-overlapping InstCache entries on the same page to survive without re-decode.
    uint64_t smc_last_phys_start;
    uint64_t smc_last_phys_end;
    uint64_t smc_last_new_ver;
    // Number of 4KB internal guest pages currently committed (allocated).
    size_t committed_page_count;
};

struct MM_ACCESS_INFO {
    uint8_t* ptr;
    uint32_t perms;
    uint32_t cpu_attrs;
    bool mapped;
};

inline const uint8_t* mm_shared_zero_page() {
    static const uint8_t k_zero_page[CPUEAXH_PAGE_SIZE] = { 0 };
    return k_zero_page;
}

inline bool mm_patch_range_overlaps(uint64_t left_address, uint64_t left_size, uint64_t right_address, uint64_t right_size);
inline const MM_PATCH_ENTRY* mm_find_patch_const(const MEMORY_MANAGER* mgr, uint64_t address);
inline bool mm_query(MEMORY_MANAGER* mgr, uint64_t address, MM_ACCESS_INFO* out_info, bool for_write = false, bool is_supervisor = false);

inline bool mm_patch_bounds_may_contain(const MEMORY_MANAGER* mgr, uint64_t address) {
    return mgr && mgr->patch_count != 0 && address >= mgr->patch_min_address && address <= mgr->patch_max_address;
}

inline uint32_t mm_exec_bloom_index(uint64_t address);

inline void mm_mark_patch_pages(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size) {
    if (!mgr || size == 0) {
        return;
    }
    const uint64_t first_page = address & CPUEAXH_PAGE_MASK;
    const uint64_t last_page  = (address + size - 1) & CPUEAXH_PAGE_MASK;
    const uint64_t page_span  = ((last_page - first_page) >> 12) + 1;
    if (page_span >= 2048u) {
        CPUEAXH_MEMSET(mgr->patch_page_bloom, 0xFF, sizeof(mgr->patch_page_bloom));
        return;
    }
    for (uint64_t i = 0; i < page_span; ++i) {
        const uint32_t idx = mm_exec_bloom_index(first_page + (i << 12));
        mgr->patch_page_bloom[idx >> 6] |= (1ULL << (idx & 63u));
    }
}

inline bool mm_page_may_have_patch(const MEMORY_MANAGER* mgr, uint64_t address) {
    if (!mgr || mgr->patch_count == 0) {
        return false;
    }
    const uint32_t idx = mm_exec_bloom_index(address);
    return (mgr->patch_page_bloom[idx >> 6] & (1ULL << (idx & 63u))) != 0;
}

inline void mm_rebuild_patch_bounds(MEMORY_MANAGER* mgr) {
    if (!mgr || mgr->patch_count == 0) {
        if (mgr) {
            mgr->patch_min_address = 0;
            mgr->patch_max_address = 0;
            CPUEAXH_MEMSET(mgr->patch_page_bloom, 0, sizeof(mgr->patch_page_bloom));
        }
        return;
    }

    CPUEAXH_MEMSET(mgr->patch_page_bloom, 0, sizeof(mgr->patch_page_bloom));
    uint64_t min_address = (uint64_t)-1;
    uint64_t max_address = 0;
    for (size_t index = 0; index < mgr->patch_count; ++index) {
        const MM_PATCH_ENTRY* patch = &mgr->patches[index];
        if (patch->size == 0) {
            continue;
        }

        if (patch->address < min_address) {
            min_address = patch->address;
        }

        const uint64_t patch_end = patch->address + patch->size - 1;
        if (patch_end > max_address) {
            max_address = patch_end;
        }
        mm_mark_patch_pages(mgr, patch->address, patch->size);
    }

    mgr->patch_min_address = min_address == (uint64_t)-1 ? 0 : min_address;
    mgr->patch_max_address = max_address;
}

inline uint64_t align_up_page(uint64_t size) {
    return (size + CPUEAXH_PAGE_SIZE - 1) & CPUEAXH_PAGE_MASK;
}

inline uint64_t align_down_page(uint64_t addr) {
    return addr & CPUEAXH_PAGE_MASK;
}

inline bool mm_is_page_aligned(uint64_t value) {
    return (value & (CPUEAXH_PAGE_SIZE - 1)) == 0;
}

inline bool mm_is_valid_perms(uint32_t perms) {
    return (perms & ~(MM_PROT_READ | MM_PROT_WRITE | MM_PROT_EXEC)) == 0;
}

inline bool mm_is_valid_cpu_attrs(uint32_t attrs) {
    return (attrs & ~MM_CPU_ATTR_USER) == 0;
}

inline bool mm_range_overflows(uint64_t address, uint64_t size) {
    return size != 0 && (address + size - 1) < address;
}

inline void mm_init(MEMORY_MANAGER* mgr) {
    CPUEAXH_MEMSET(mgr, 0, sizeof(MEMORY_MANAGER));
    mgr->next_patch_handle = 1;
    mgr->code_version = 1;
    mgr->tlb_generation = 1;
}

inline uint32_t mm_exec_bloom_index(uint64_t address) {
    const uint64_t page = address >> 12;
    return (uint32_t)((page ^ (page >> 11) ^ (page >> 22)) & 2047u);
}

inline uint64_t mm_get_page_code_version(const MEMORY_MANAGER* mgr, uint64_t address) {
    const uint32_t idx = mm_exec_bloom_index(address);
    return (mgr->code_version << 16) | (uint64_t)mgr->page_code_version[idx];
}

inline void mm_bump_code_version(MEMORY_MANAGER* mgr) {
    if (!mgr) {
        return;
    }
    mgr->code_version++;
    mgr->smc_last_new_ver = 0;
    if ((mgr->code_version & 0xFFFFFFFFFFFFULL) == 0) {
        mgr->code_version = 1;
    }
    if (mgr->has_exec_pages) {
        CPUEAXH_MEMSET(mgr->exec_page_bloom, 0, sizeof(mgr->exec_page_bloom));
        mgr->has_exec_pages = 0;
    }
}

inline void mm_bump_page_code_version(MEMORY_MANAGER* mgr, uint64_t address) {
    if (!mgr) {
        return;
    }
    const uint32_t idx = mm_exec_bloom_index(address);
    mgr->page_code_version[idx]++;
    if (mgr->page_code_version[idx] == 0) {
        mm_bump_code_version(mgr);
        return;
    }
    mgr->exec_page_bloom[idx >> 6] &= ~(1ULL << (idx & 63u));
}

inline size_t mm_cache_slot(uint64_t address);
inline bool mm_walk_page_tables(MEMORY_MANAGER* mgr, uint64_t linear_addr, bool for_write,
                                uint64_t* out_phys_addr, uint32_t* out_perms,
                                uint32_t* out_cpu_attrs, bool* out_is_global = NULL,
                                bool is_supervisor = false, bool* out_cacheable_write = NULL,
                                bool update_ad = true);

inline uint64_t mm_translate_to_code_addr(MEMORY_MANAGER* mgr, uint64_t address) {
    if (!mgr || !mgr->paging_enabled) {
        return address;
    }
    const uint64_t top = address >> 47;
    if (top != 0ULL && top != 0x1FFFFULL) {
        return address;
    }
    const uint64_t page_base = address & CPUEAXH_PAGE_MASK;
    const MM_PAGE_CACHE_ENTRY* const e = &mgr->page_cache[mm_cache_slot(address)];
    if (e->valid && e->page_base == page_base) {
        return e->phys_page_base | (address & (CPUEAXH_PAGE_SIZE - 1));
    }
    uint64_t phys_addr = address;
    uint32_t perms = 0, attrs = 0;
    if (mm_walk_page_tables(mgr, address, false, &phys_addr, &perms, &attrs, NULL, false, NULL, false)) {
        return phys_addr;
    }
    return address;
}

inline void mm_mark_phys_page_executed(MEMORY_MANAGER* mgr, uint64_t phys_addr) {
    if (!mgr) {
        return;
    }
    const uint32_t idx = mm_exec_bloom_index(phys_addr);
    const uint64_t bit = (1ULL << (idx & 63u));
    if ((mgr->exec_page_bloom[idx >> 6] & bit) == 0) {
        mgr->exec_page_bloom[idx >> 6] |= bit;
        mgr->has_exec_pages = 1;
        mgr->tlb_generation++;
    }
}

inline void mm_mark_page_executed(MEMORY_MANAGER* mgr, uint64_t address) {
    if (!mgr) {
        return;
    }
    mm_mark_phys_page_executed(mgr, mm_translate_to_code_addr(mgr, address));
}

inline bool mm_is_page_executed(const MEMORY_MANAGER* mgr, uint64_t code_addr) {
    if (!mgr->has_exec_pages) {
        return false;
    }
    const uint32_t idx = mm_exec_bloom_index(code_addr);
    return (mgr->exec_page_bloom[idx >> 6] & (1ULL << (idx & 63u))) != 0;
}

inline void mm_notify_guest_write(MEMORY_MANAGER* mgr, uint64_t address, size_t size) {
    if (!mgr || !mgr->has_exec_pages || size == 0) {
        return;
    }
    const uint64_t last_address = address + (uint64_t)(size - 1);
    const bool cross_page = ((address ^ last_address) >= CPUEAXH_PAGE_SIZE);
    const uint64_t code_addr = mm_translate_to_code_addr(mgr, address);
    bool bumped_prev = false;
    if (mm_is_page_executed(mgr, code_addr)) {
        mm_bump_page_code_version(mgr, code_addr);
        if (!cross_page) {
            mgr->smc_last_phys_start = code_addr;
            mgr->smc_last_phys_end   = code_addr + (uint64_t)size;
            mgr->smc_last_new_ver    = mm_get_page_code_version(mgr, code_addr);
        }
        else {
            mgr->smc_last_new_ver = 0;
        }
    }
    else if (mgr->smc_last_new_ver != 0 && mm_get_page_code_version(mgr, code_addr) == mgr->smc_last_new_ver) {
        // A second write hit a page (or bloom bucket) before it was re-executed:
        // invalidate selective SMC survival so entries from before the first write
        // cannot falsely survive against the first write's stale range.
        mgr->smc_last_new_ver = 0;
    }
    // If write lands in the first 15 bytes of a page, a cross-page instruction
    // starting near the end of the previous page may span here even if this page
    // itself was never executed as an instruction start.
    if ((code_addr & (CPUEAXH_PAGE_SIZE - 1)) < 15u && address >= CPUEAXH_PAGE_SIZE) {
        const uint64_t prev_code_addr = mm_translate_to_code_addr(mgr, address - CPUEAXH_PAGE_SIZE);
        if (mm_is_page_executed(mgr, prev_code_addr)) {
            mm_bump_page_code_version(mgr, prev_code_addr);
            bumped_prev = true;
        }
    }
    if (cross_page) {
        const uint64_t last_code_addr = mm_translate_to_code_addr(mgr, last_address);
        if (mm_is_page_executed(mgr, last_code_addr)) {
            mm_bump_page_code_version(mgr, last_code_addr);
            mgr->smc_last_new_ver = 0;
        }
        else if (mgr->smc_last_new_ver != 0 && mm_get_page_code_version(mgr, last_code_addr) == mgr->smc_last_new_ver) {
            mgr->smc_last_new_ver = 0;
        }
        if ((last_code_addr & (CPUEAXH_PAGE_SIZE - 1)) < 15u && last_address >= CPUEAXH_PAGE_SIZE) {
            const uint64_t prev_last_code = mm_translate_to_code_addr(mgr, last_address - CPUEAXH_PAGE_SIZE);
            if (mm_is_page_executed(mgr, prev_last_code)) {
                mm_bump_page_code_version(mgr, prev_last_code);
                bumped_prev = true;
            }
        }
    }
    if (bumped_prev) {
        mgr->smc_last_new_ver = 0;
    }
}

inline void mm_notify_external_write(MEMORY_MANAGER* mgr, uint64_t address, size_t size) {
    if (!mgr || size == 0) {
        return;
    }
    mgr->smc_last_new_ver = 0;
    if (size > CPUEAXH_PAGE_SIZE) {
        mm_bump_code_version(mgr);
        return;
    }
    mm_bump_page_code_version(mgr, mm_translate_to_code_addr(mgr, address));
    if ((address & (CPUEAXH_PAGE_SIZE - 1)) < 15u && address >= CPUEAXH_PAGE_SIZE) {
        mm_bump_page_code_version(mgr, mm_translate_to_code_addr(mgr, address - CPUEAXH_PAGE_SIZE));
    }
    const uint64_t last_address = address + (uint64_t)(size - 1);
    if ((address ^ last_address) >= CPUEAXH_PAGE_SIZE) {
        mm_bump_page_code_version(mgr, mm_translate_to_code_addr(mgr, last_address));
    }
}

inline void mm_flush_tlb(MEMORY_MANAGER* mgr, bool keep_global = false) {
    if (!mgr) {
        return;
    }
    mgr->tlb_generation++;
    if (!keep_global || !mgr->paging_pge) {
        CPUEAXH_MEMSET(mgr->page_cache, 0, sizeof(mgr->page_cache));
        return;
    }
    for (size_t i = 0; i < MM_PAGE_CACHE_SIZE; ++i) {
        if (!mgr->page_cache[i].is_global) {
            mgr->page_cache[i].valid = 0;
        }
    }
}

inline void mm_invalidate_cache(MEMORY_MANAGER* mgr) {
    if (!mgr) {
        return;
    }
    mgr->tlb_generation++;
    CPUEAXH_MEMSET(mgr->page_cache, 0, sizeof(mgr->page_cache));
    mm_bump_code_version(mgr);
}

inline void mm_flush_tlb_page(MEMORY_MANAGER* mgr, uint64_t linear_addr) {
    if (!mgr) {
        return;
    }
    mgr->tlb_generation++;
    if (mgr->paging_enabled) {
        // Flush entire 256-entry page_cache so 2MB/1GB huge-page sub-entries
        // are always completely invalidated on INVLPG.
        CPUEAXH_MEMSET(mgr->page_cache, 0, sizeof(mgr->page_cache));
        return;
    }
    const uint64_t page_base = align_down_page(linear_addr);
    const size_t slot = (size_t)(((page_base >> 12) ^ ((page_base >> 12) >> 10)) & (MM_PAGE_CACHE_SIZE - 1));
    if (mgr->page_cache[slot].valid && mgr->page_cache[slot].page_base == page_base) {
        mgr->page_cache[slot].valid = 0;
    }
    mm_bump_page_code_version(mgr, linear_addr);
}

inline void mm_set_paging_state(MEMORY_MANAGER* mgr, bool enabled, uint64_t cr3, bool nxe, bool wp, bool pge = false) {
    if (!mgr) {
        return;
    }
    const bool mode_toggled = (mgr->paging_enabled != enabled);
    const bool attr_changed = mode_toggled ||
                              (mgr->paging_nxe != nxe) ||
                              (mgr->paging_wp != wp) ||
                              (mgr->paging_pge != pge);
    const bool cr3_changed  = (mgr->paging_cr3 != cr3);
    mgr->paging_enabled = enabled;
    mgr->paging_cr3 = cr3;
    mgr->paging_nxe = nxe;
    mgr->paging_wp  = wp;
    mgr->paging_pge = pge;
    if (mode_toggled) {
        mm_invalidate_cache(mgr);
    }
    else if (attr_changed) {
        mm_flush_tlb(mgr, false);
    }
    else if (cr3_changed) {
        mm_flush_tlb(mgr, true);
    }
}

inline uint32_t mm_host_passthrough_perms(const MEMORY_MANAGER* mgr) {
    uint32_t perms = 0;
    if (!mgr) {
        return 0;
    }
    if (mgr->host_read_passthrough) {
        perms |= MM_PROT_READ;
    }
    if (mgr->host_write_passthrough) {
        perms |= MM_PROT_WRITE;
    }
    if (mgr->host_exec_passthrough) {
        perms |= MM_PROT_EXEC;
    }
    return perms;
}

inline bool mm_has_host_passthrough(const MEMORY_MANAGER* mgr, uint32_t perm) {
    if (!mgr) {
        return false;
    }

    switch (perm) {
    case MM_PROT_READ:
        return mgr->host_read_passthrough;
    case MM_PROT_WRITE:
        return mgr->host_write_passthrough;
    case MM_PROT_EXEC:
        return mgr->host_exec_passthrough;
    default:
        return false;
    }
}

inline void mm_set_host_passthrough(MEMORY_MANAGER* mgr, uint32_t perms, bool enabled) {
    mgr->host_read_passthrough = enabled && ((perms & MM_PROT_READ) != 0);
    mgr->host_write_passthrough = enabled && ((perms & MM_PROT_WRITE) != 0);
    mgr->host_exec_passthrough = enabled && ((perms & MM_PROT_EXEC) != 0);
    mm_invalidate_cache(mgr);
}

inline void mm_release_region(MEMORY_MANAGER* mgr, MEMORY_REGION* region) {
    if (!region) {
        return;
    }
    if (!region->external) {
        if (region->pages) {
            const size_t page_count = (size_t)(region->size >> 12);
            for (size_t i = 0; i < page_count; ++i) {
                if (region->pages[i]) {
                    CPUEAXH_FREE(region->pages[i]);
                    if (mgr && mgr->committed_page_count > 0) {
                        mgr->committed_page_count--;
                    }
                }
            }
            CPUEAXH_FREE(region->pages);
        }
        else if (region->data) {
            CPUEAXH_FREE(region->data);
        }
    }
    CPUEAXH_MEMSET(region, 0, sizeof(*region));
}

// Release only the page-pointer table of an uncommitted split segment whose
// underlying 4KB pages are still owned by the original region.
inline void mm_abort_region_segment(MEMORY_REGION* region) {
    if (!region) {
        return;
    }
    if (!region->external && region->pages) {
        CPUEAXH_FREE(region->pages);
    }
    CPUEAXH_MEMSET(region, 0, sizeof(*region));
}

inline bool mm_reserve_region_capacity(MEMORY_MANAGER* mgr, size_t capacity) {
    if (capacity <= mgr->region_capacity) {
        return true;
    }

    size_t new_capacity = mgr->region_capacity == 0 ? 16 : mgr->region_capacity;
    while (new_capacity < capacity) {
        if (new_capacity > ((size_t)-1) / 2) {
            new_capacity = capacity;
            break;
        }
        new_capacity *= 2;
    }

    MEMORY_REGION* new_regions = reinterpret_cast<MEMORY_REGION*>(
        CPUEAXH_ALLOC_ZEROED(new_capacity * sizeof(MEMORY_REGION)));
    if (!new_regions) {
        return false;
    }

    if (mgr->regions && mgr->region_count != 0) {
        CPUEAXH_MEMCPY(new_regions, mgr->regions, mgr->region_count * sizeof(MEMORY_REGION));
        CPUEAXH_FREE(mgr->regions);
    }

    mgr->regions = new_regions;
    mgr->region_capacity = new_capacity;
    return true;
}

inline bool mm_patch_range_overlaps(uint64_t left_address, uint64_t left_size, uint64_t right_address, uint64_t right_size) {
    if (left_size == 0 || right_size == 0) {
        return false;
    }

    const uint64_t left_end = left_address + left_size - 1;
    const uint64_t right_end = right_address + right_size - 1;
    return !(left_end < right_address || right_end < left_address);
}

inline bool mm_reserve_patch_capacity(MEMORY_MANAGER* mgr, size_t capacity) {
    if (capacity <= mgr->patch_capacity) {
        return true;
    }

    size_t new_capacity = mgr->patch_capacity == 0 ? 8 : mgr->patch_capacity;
    while (new_capacity < capacity) {
        if (new_capacity > ((size_t)-1) / 2) {
            new_capacity = capacity;
            break;
        }
        new_capacity *= 2;
    }

    MM_PATCH_ENTRY* new_patches = reinterpret_cast<MM_PATCH_ENTRY*>(
        CPUEAXH_ALLOC_ZEROED(new_capacity * sizeof(MM_PATCH_ENTRY)));
    if (!new_patches) {
        return false;
    }

    if (mgr->patches && mgr->patch_count != 0) {
        CPUEAXH_MEMCPY(new_patches, mgr->patches, mgr->patch_count * sizeof(MM_PATCH_ENTRY));
        CPUEAXH_FREE(mgr->patches);
    }

    mgr->patches = new_patches;
    mgr->patch_capacity = new_capacity;
    return true;
}

inline MM_PATCH_ENTRY* mm_find_patch(MEMORY_MANAGER* mgr, uint64_t address) {
    if (!mm_patch_bounds_may_contain(mgr, address)) {
        return NULL;
    }

    for (size_t index = 0; index < mgr->patch_count; ++index) {
        MM_PATCH_ENTRY* patch = &mgr->patches[index];
        if (patch->size == 0) {
            continue;
        }

        const uint64_t patch_end = patch->address + patch->size - 1;
        if (address >= patch->address && address <= patch_end) {
            return patch;
        }
    }

    return NULL;
}

inline const MM_PATCH_ENTRY* mm_find_patch_const(const MEMORY_MANAGER* mgr, uint64_t address) {
    return mm_find_patch(const_cast<MEMORY_MANAGER*>(mgr), address);
}

inline MM_PATCH_STATUS mm_add_patch(MEMORY_MANAGER* mgr, uint64_t* out_handle, uint64_t address, const void* bytes, uint64_t size) {
    if (!mgr || !out_handle || !bytes || size == 0 || mm_range_overflows(address, size)) {
        return MM_PATCH_ARG;
    }

    for (size_t index = 0; index < mgr->patch_count; ++index) {
        const MM_PATCH_ENTRY* patch = &mgr->patches[index];
        if (mm_patch_range_overlaps(address, size, patch->address, patch->size)) {
            return MM_PATCH_CONFLICT;
        }
    }

    if (!mm_reserve_patch_capacity(mgr, mgr->patch_count + 1)) {
        return MM_PATCH_NOMEM;
    }

    uint8_t* patch_bytes = reinterpret_cast<uint8_t*>(CPUEAXH_ALLOC_ZEROED((size_t)size));
    if (!patch_bytes) {
        return MM_PATCH_NOMEM;
    }

    CPUEAXH_MEMCPY(patch_bytes, bytes, (size_t)size);

    MM_PATCH_ENTRY* patch = &mgr->patches[mgr->patch_count++];
    patch->handle = mgr->next_patch_handle++;
    patch->address = address;
    patch->size = size;
    patch->data = patch_bytes;
    const uint64_t patch_end = address + size - 1;
    if (mgr->patch_count == 1 || address < mgr->patch_min_address) {
        mgr->patch_min_address = address;
    }
    if (mgr->patch_count == 1 || patch_end > mgr->patch_max_address) {
        mgr->patch_max_address = patch_end;
    }
    mm_mark_patch_pages(mgr, address, size);
    *out_handle = patch->handle;
    mm_invalidate_cache(mgr);
    return MM_PATCH_OK;
}

inline MM_PATCH_STATUS mm_del_patch(MEMORY_MANAGER* mgr, uint64_t handle) {
    if (!mgr || handle == 0) {
        return MM_PATCH_ARG;
    }

    for (size_t index = 0; index < mgr->patch_count; ++index) {
        MM_PATCH_ENTRY* patch = &mgr->patches[index];
        if (patch->handle != handle) {
            continue;
        }

        if (patch->data) {
            CPUEAXH_FREE(patch->data);
        }

        if (index + 1 < mgr->patch_count) {
            CPUEAXH_MEMMOVE(
                &mgr->patches[index],
                &mgr->patches[index + 1],
                (mgr->patch_count - index - 1) * sizeof(MM_PATCH_ENTRY));
        }

        mgr->patch_count--;
        if (mgr->patch_count < mgr->patch_capacity) {
            CPUEAXH_MEMSET(&mgr->patches[mgr->patch_count], 0, sizeof(MM_PATCH_ENTRY));
        }
        mm_rebuild_patch_bounds(mgr);
        mm_invalidate_cache(mgr);
        return MM_PATCH_OK;
    }

    return MM_PATCH_NOT_FOUND;
}

inline size_t mm_find_insertion_index(const MEMORY_MANAGER* mgr, uint64_t base) {
    size_t left = 0;
    size_t right = mgr->region_count;
    while (left < right) {
        size_t mid = left + ((right - left) / 2);
        if (mgr->regions[mid].base < base) {
            left = mid + 1;
        }
        else {
            right = mid;
        }
    }
    return left;
}

inline size_t mm_find_region_index(const MEMORY_MANAGER* mgr, uint64_t address) {
    size_t left = 0;
    size_t right = mgr->region_count;

    while (left < right) {
        size_t mid = left + ((right - left) / 2);
        const MEMORY_REGION* region = &mgr->regions[mid];
        const uint64_t region_last = region->base + (region->size - 1);
        if (address < region->base) {
            right = mid;
        }
        else if (address > region_last) {
            left = mid + 1;
        }
        else {
            return mid;
        }
    }

    return (size_t)-1;
}

inline MEMORY_REGION* mm_find_region(MEMORY_MANAGER* mgr, uint64_t address) {
    size_t index = mm_find_region_index(mgr, address);
    return index == (size_t)-1 ? NULL : &mgr->regions[index];
}

inline const MEMORY_REGION* mm_find_region_const(const MEMORY_MANAGER* mgr, uint64_t address) {
    size_t index = mm_find_region_index(mgr, address);
    return index == (size_t)-1 ? NULL : &mgr->regions[index];
}

inline bool mm_has_overlap(MEMORY_MANAGER* mgr, uint64_t base, uint64_t size) {
    if (size == 0 || mm_range_overflows(base, size)) {
        return true;
    }

    const uint64_t last = base + (size - 1);
    size_t index = mm_find_insertion_index(mgr, base);

    if (index > 0) {
        const MEMORY_REGION* previous = &mgr->regions[index - 1];
        const uint64_t prev_last = previous->base + (previous->size - 1);
        if (prev_last >= base) {
            return true;
        }
    }

    if (index < mgr->region_count) {
        const MEMORY_REGION* current = &mgr->regions[index];
        if (current->base <= last) {
            return true;
        }
    }

    return false;
}

inline bool mm_insert_region(MEMORY_MANAGER* mgr, size_t index, const MEMORY_REGION* region) {
    if (!mm_reserve_region_capacity(mgr, mgr->region_count + 1)) {
        return false;
    }

    if (index < mgr->region_count) {
        CPUEAXH_MEMMOVE(
            &mgr->regions[index + 1],
            &mgr->regions[index],
            (mgr->region_count - index) * sizeof(MEMORY_REGION));
    }

    mgr->regions[index] = *region;
    mgr->region_count++;
    return true;
}

inline bool mm_replace_region(MEMORY_MANAGER* mgr, size_t index, const MEMORY_REGION* replacements, size_t replacement_count) {
    if (index >= mgr->region_count) {
        return false;
    }

    const size_t new_count = mgr->region_count - 1 + replacement_count;
    if (!mm_reserve_region_capacity(mgr, new_count)) {
        return false;
    }

    MEMORY_REGION original = mgr->regions[index];
    const size_t tail_count = mgr->region_count - index - 1;

    // Transfer ownership of surviving 4KB page pointers from `original` to
    // `replacements` before releasing `original`. Any pages not covered by a
    // replacement (e.g. unmapped range) remain non-NULL in `original.pages`
    // and are freed by mm_release_region below.
    if (!original.external && original.pages) {
        for (size_t i = 0; i < replacement_count; ++i) {
            const uint64_t seg_first_page = (replacements[i].base - original.base) >> 12;
            const size_t seg_page_count = (size_t)(replacements[i].size >> 12);
            CPUEAXH_MEMSET(&original.pages[seg_first_page], 0, seg_page_count * sizeof(uint8_t*));
        }
    }

    if (replacement_count > 1) {
        CPUEAXH_MEMMOVE(
            &mgr->regions[index + replacement_count],
            &mgr->regions[index + 1],
            tail_count * sizeof(MEMORY_REGION));
    }
    else if (replacement_count == 0 && tail_count != 0) {
        CPUEAXH_MEMMOVE(
            &mgr->regions[index],
            &mgr->regions[index + 1],
            tail_count * sizeof(MEMORY_REGION));
    }

    for (size_t i = 0; i < replacement_count; i++) {
        mgr->regions[index + i] = replacements[i];
    }

    mgr->region_count = new_count;
    mm_release_region(mgr, &original);
    mm_invalidate_cache(mgr);
    return true;
}

inline bool mm_check_range_mapped(const MEMORY_MANAGER* mgr, uint64_t address, uint64_t size) {
    if (size == 0) {
        return true;
    }
    if (mm_range_overflows(address, size)) {
        return false;
    }

    const uint64_t last = address + (size - 1);
    uint64_t current = address;

    for (;;) {
        size_t index = mm_find_region_index(mgr, current);
        if (index == (size_t)-1) {
            return false;
        }

        const MEMORY_REGION* region = &mgr->regions[index];
        const uint64_t region_last = region->base + (region->size - 1);
        if (region_last >= last) {
            return true;
        }
        if (region_last < current) {
            return false;
        }

        current = region_last + 1;
    }
}

inline bool mm_build_region_segment(
    const MEMORY_REGION* source,
    uint64_t segment_base,
    uint64_t segment_size,
    uint32_t perms,
    uint32_t cpu_attrs,
    MEMORY_REGION* out_region) {
    if (!source || !out_region || segment_size == 0) {
        return false;
    }

    CPUEAXH_MEMSET(out_region, 0, sizeof(*out_region));
    out_region->base = segment_base;
    out_region->size = segment_size;
    out_region->perms = perms;
    out_region->cpu_attrs = cpu_attrs;
    out_region->external = source->external;

    const uint64_t offset = segment_base - source->base;
    if (source->external) {
        out_region->data = source->data + offset;
        return true;
    }

    const size_t seg_page_count = (size_t)(segment_size >> 12);
    const size_t first_page = (size_t)(offset >> 12);
    out_region->pages = reinterpret_cast<uint8_t**>(
        CPUEAXH_ALLOC_ZEROED(seg_page_count * sizeof(uint8_t*)));
    if (!out_region->pages) {
        return false;
    }

    if (source->pages) {
        CPUEAXH_MEMCPY(out_region->pages, &source->pages[first_page], seg_page_count * sizeof(uint8_t*));
    }
    return true;
}

inline bool mm_map_internal(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size, uint32_t perms) {
    if (size == 0 || !mm_is_page_aligned(address) || !mm_is_page_aligned(size) || mm_range_overflows(address, size)) {
        return false;
    }
    if (!mm_is_valid_perms(perms) || mm_has_overlap(mgr, address, size)) {
        return false;
    }

    const uint64_t page_count64 = size >> 12;
    if (page_count64 == 0 || page_count64 > ((size_t)-1) / sizeof(uint8_t*)) {
        return false;
    }

    MEMORY_REGION region = {};
    region.base = address;
    region.size = size;
    region.perms = perms;
    region.cpu_attrs = MM_CPU_ATTR_USER;
    region.external = false;
    region.pages = reinterpret_cast<uint8_t**>(
        CPUEAXH_ALLOC_ZEROED((size_t)page_count64 * sizeof(uint8_t*)));
    if (!region.pages) {
        return false;
    }

    bool inserted = mm_insert_region(mgr, mm_find_insertion_index(mgr, address), &region);
    if (!inserted) {
        mm_release_region(mgr, &region);
        return false;
    }

    mm_invalidate_cache(mgr);
    return true;
}

inline bool mm_map_host(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size, uint32_t perms, void* host_ptr) {
    if (size == 0 || host_ptr == NULL || !mm_is_page_aligned(address) || !mm_is_page_aligned(size) || mm_range_overflows(address, size)) {
        return false;
    }
    if (!mm_is_valid_perms(perms) || mm_has_overlap(mgr, address, size)) {
        return false;
    }

    MEMORY_REGION region = {};
    region.base = address;
    region.size = size;
    region.data = reinterpret_cast<uint8_t*>(host_ptr);
    region.perms = perms;
    region.cpu_attrs = MM_CPU_ATTR_USER;
    region.external = true;

    bool inserted = mm_insert_region(mgr, mm_find_insertion_index(mgr, address), &region);
    if (!inserted) {
        return false;
    }

    mm_invalidate_cache(mgr);
    return true;
}

inline bool mm_alloc(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size) {
    return mm_map_internal(mgr, address, size, MM_PROT_READ | MM_PROT_WRITE | MM_PROT_EXEC);
}

inline bool mm_unmap(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size) {
    if (size == 0) {
        return true;
    }
    if (!mm_is_page_aligned(address) || !mm_is_page_aligned(size) || mm_range_overflows(address, size)) {
        return false;
    }
    if (!mm_check_range_mapped(mgr, address, size)) {
        return false;
    }

    const uint64_t last = address + (size - 1);
    uint64_t current = address;

    for (;;) {
        size_t index = mm_find_region_index(mgr, current);
        if (index == (size_t)-1) {
            return false;
        }

        const MEMORY_REGION original = mgr->regions[index];
        const uint64_t original_last = original.base + (original.size - 1);
        const uint64_t chunk_last = original_last < last ? original_last : last;

        MEMORY_REGION replacements[2] = {};
        size_t replacement_count = 0;

        if (original.base < current) {
            if (!mm_build_region_segment(&original, original.base, current - original.base, original.perms, original.cpu_attrs, &replacements[replacement_count++])) {
                for (size_t i = 0; i < replacement_count; i++) {
                    mm_abort_region_segment(&replacements[i]);
                }
                return false;
            }
        }

        if (chunk_last < original_last) {
            const uint64_t tail_base = chunk_last + 1;
            const uint64_t tail_size = (original_last - chunk_last);
            if (!mm_build_region_segment(&original, tail_base, tail_size, original.perms, original.cpu_attrs, &replacements[replacement_count++])) {
                for (size_t i = 0; i < replacement_count; i++) {
                    mm_abort_region_segment(&replacements[i]);
                }
                return false;
            }
        }

        if (!mm_replace_region(mgr, index, replacements, replacement_count)) {
            for (size_t i = 0; i < replacement_count; i++) {
                mm_abort_region_segment(&replacements[i]);
            }
            return false;
        }

        if (chunk_last == last) {
            break;
        }
        current = chunk_last + 1;
    }

    return true;
}

inline bool mm_protect(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size, uint32_t perms) {
    if (size == 0) {
        return true;
    }
    if (!mm_is_page_aligned(address) || !mm_is_page_aligned(size) || mm_range_overflows(address, size)) {
        return false;
    }
    if (!mm_is_valid_perms(perms) || !mm_check_range_mapped(mgr, address, size)) {
        return false;
    }

    const uint64_t last = address + (size - 1);
    uint64_t current = address;

    for (;;) {
        size_t index = mm_find_region_index(mgr, current);
        if (index == (size_t)-1) {
            return false;
        }

        const MEMORY_REGION original = mgr->regions[index];
        const uint64_t original_last = original.base + (original.size - 1);
        const uint64_t chunk_last = original_last < last ? original_last : last;

        // Fast path: whole region covered with no split - update perms in place
        // instead of allocating and copying the entire backing buffer.
        if (original.base == current && chunk_last == original_last) {
            mgr->regions[index].perms = perms;
            mm_invalidate_cache(mgr);
            if (chunk_last == last) {
                break;
            }
            current = chunk_last + 1;
            continue;
        }

        MEMORY_REGION replacements[3] = {};
        size_t replacement_count = 0;

        if (original.base < current) {
            if (!mm_build_region_segment(&original, original.base, current - original.base, original.perms, original.cpu_attrs, &replacements[replacement_count++])) {
                for (size_t i = 0; i < replacement_count; i++) {
                    mm_abort_region_segment(&replacements[i]);
                }
                return false;
            }
        }

        const uint64_t mid_size = (chunk_last - current) + 1;
        if (!mm_build_region_segment(&original, current, mid_size, perms, original.cpu_attrs, &replacements[replacement_count++])) {
            for (size_t i = 0; i < replacement_count; i++) {
                mm_abort_region_segment(&replacements[i]);
            }
            return false;
        }

        if (chunk_last < original_last) {
            const uint64_t tail_base = chunk_last + 1;
            const uint64_t tail_size = (original_last - chunk_last);
            if (!mm_build_region_segment(&original, tail_base, tail_size, original.perms, original.cpu_attrs, &replacements[replacement_count++])) {
                for (size_t i = 0; i < replacement_count; i++) {
                    mm_abort_region_segment(&replacements[i]);
                }
                return false;
            }
        }

        if (!mm_replace_region(mgr, index, replacements, replacement_count)) {
            for (size_t i = 0; i < replacement_count; i++) {
                mm_abort_region_segment(&replacements[i]);
            }
            return false;
        }

        if (chunk_last == last) {
            break;
        }
        current = chunk_last + 1;
    }

    return true;
}

inline bool mm_set_cpu_attrs(MEMORY_MANAGER* mgr, uint64_t address, uint64_t size, uint32_t cpu_attrs) {
    if (size == 0) {
        return true;
    }
    if (!mm_is_page_aligned(address) || !mm_is_page_aligned(size) || mm_range_overflows(address, size)) {
        return false;
    }
    if (!mm_is_valid_cpu_attrs(cpu_attrs) || !mm_check_range_mapped(mgr, address, size)) {
        return false;
    }

    const uint64_t last = address + (size - 1);
    uint64_t current = address;

    for (;;) {
        size_t index = mm_find_region_index(mgr, current);
        if (index == (size_t)-1) {
            return false;
        }

        const MEMORY_REGION original = mgr->regions[index];
        const uint64_t original_last = original.base + (original.size - 1);
        const uint64_t chunk_last = original_last < last ? original_last : last;

        if (original.base == current && chunk_last == original_last) {
            mgr->regions[index].cpu_attrs = cpu_attrs;
            mm_invalidate_cache(mgr);
            if (chunk_last == last) {
                break;
            }
            current = chunk_last + 1;
            continue;
        }

        MEMORY_REGION replacements[3] = {};
        size_t replacement_count = 0;

        if (original.base < current) {
            if (!mm_build_region_segment(&original, original.base, current - original.base, original.perms, original.cpu_attrs, &replacements[replacement_count++])) {
                for (size_t i = 0; i < replacement_count; i++) {
                    mm_abort_region_segment(&replacements[i]);
                }
                return false;
            }
        }

        const uint64_t mid_size = (chunk_last - current) + 1;
        if (!mm_build_region_segment(&original, current, mid_size, original.perms, cpu_attrs, &replacements[replacement_count++])) {
            for (size_t i = 0; i < replacement_count; i++) {
                mm_abort_region_segment(&replacements[i]);
            }
            return false;
        }

        if (chunk_last < original_last) {
            const uint64_t tail_base = chunk_last + 1;
            const uint64_t tail_size = (original_last - chunk_last);
            if (!mm_build_region_segment(&original, tail_base, tail_size, original.perms, original.cpu_attrs, &replacements[replacement_count++])) {
                for (size_t i = 0; i < replacement_count; i++) {
                    mm_abort_region_segment(&replacements[i]);
                }
                return false;
            }
        }

        if (!mm_replace_region(mgr, index, replacements, replacement_count)) {
            for (size_t i = 0; i < replacement_count; i++) {
                mm_abort_region_segment(&replacements[i]);
            }
            return false;
        }

        if (chunk_last == last) {
            break;
        }
        current = chunk_last + 1;
    }

    return true;
}

inline size_t mm_cache_slot(uint64_t address) {
    const uint64_t page = address >> 12;
    return (size_t)((page ^ (page >> 10)) & (MM_PAGE_CACHE_SIZE - 1));
}

inline bool mm_query_physical(MEMORY_MANAGER* mgr, uint64_t phys_address, MM_ACCESS_INFO* out_info, bool for_write) {
    if (!mgr || !out_info) {
        return false;
    }
    const uint64_t page_base = align_down_page(phys_address);
    size_t index = mm_find_region_index(mgr, phys_address);
    if (index == (size_t)-1) {
        out_info->ptr = NULL;
        out_info->perms = 0;
        out_info->cpu_attrs = 0;
        out_info->mapped = false;
        return true;
    }

    MEMORY_REGION* region = &mgr->regions[index];
    uint8_t* host_page = NULL;
    uint32_t cached_perms = region->perms;
    if (region->external) {
        host_page = region->data + (page_base - region->base);
    }
    else {
        const size_t page_idx = (size_t)((page_base - region->base) >> 12);
        host_page = region->pages[page_idx];
        if (!host_page) {
            if (for_write && (region->perms & MM_PROT_WRITE) != 0) {
                host_page = reinterpret_cast<uint8_t*>(CPUEAXH_ALLOC_ZEROED(CPUEAXH_PAGE_SIZE));
                if (!host_page) {
                    out_info->ptr = NULL;
                    out_info->perms = 0;
                    out_info->cpu_attrs = 0;
                    out_info->mapped = false;
                    return false;
                }
                region->pages[page_idx] = host_page;
                mgr->committed_page_count++;
                if (mgr->paging_enabled) {
                    mm_flush_tlb(mgr, false);
                }
                else {
                    mgr->tlb_generation++;
                    const size_t zero_slot = mm_cache_slot(page_base);
                    if (mgr->page_cache[zero_slot].valid && mgr->page_cache[zero_slot].page_base == page_base) {
                        mgr->page_cache[zero_slot].valid = 0;
                    }
                }
            }
            else {
                host_page = const_cast<uint8_t*>(mm_shared_zero_page());
                cached_perms = region->perms & ~MM_PROT_WRITE;
            }
        }
    }

    out_info->ptr = host_page + (size_t)(phys_address - page_base);
    out_info->perms = cached_perms;
    out_info->cpu_attrs = region->cpu_attrs;
    out_info->mapped = true;
    return true;
}

// Walk x86-64 4-level page tables (PML4 -> PDPT -> PD -> PT) supporting 4KB,
// 2MB, and 1GB pages, P/W/U/NX/A/D bits. Returns true if present.
inline bool mm_walk_page_tables(MEMORY_MANAGER* mgr,
                                uint64_t linear_addr,
                                bool for_write,
                                uint64_t* out_phys_addr,
                                uint32_t* out_perms,
                                uint32_t* out_cpu_attrs,
                                bool* out_is_global,
                                bool is_supervisor,
                                bool* out_cacheable_write,
                                bool update_ad) {
    if (!mgr || !out_phys_addr || !out_perms || !out_cpu_attrs) {
        return false;
    }
    const uint64_t top = linear_addr >> 47;
    if (top != 0ULL && top != 0x1FFFFULL) {
        return false;
    }
    const uint64_t kAddrMask = 0x000FFFFFFFFFF000ULL;
    const uint64_t kBitP  = 1ULL << 0;
    const uint64_t kBitW  = 1ULL << 1;
    const uint64_t kBitU  = 1ULL << 2;
    const uint64_t kBitA  = 1ULL << 5;
    const uint64_t kBitD  = 1ULL << 6;
    const uint64_t kBitPS = 1ULL << 7;
    const uint64_t kBitG  = 1ULL << 8;
    const uint64_t kBitNX = 1ULL << 63;

    uint64_t table_pa = mgr->paging_cr3 & kAddrMask;
    bool eff_w = true;
    bool eff_u = true;
    bool eff_nx = false;

    const int shifts[4] = { 39, 30, 21, 12 };
    for (int level = 0; level < 4; ++level) {
        const uint64_t entry_pa = table_pa + (((linear_addr >> shifts[level]) & 0x1FFULL) << 3);
        MM_ACCESS_INFO pte_info = {};
        if (!mm_query_physical(mgr, entry_pa, &pte_info, false) || !pte_info.mapped || !pte_info.ptr) {
            return false;
        }
        uint64_t entry = 0;
        CPUEAXH_MEMCPY(&entry, pte_info.ptr, 8);
        if ((entry & kBitP) == 0) {
            return false;
        }
        eff_w  = eff_w  && ((entry & kBitW) != 0);
        eff_u  = eff_u  && ((entry & kBitU) != 0);
        if (mgr->paging_nxe && (entry & kBitNX) != 0) {
            eff_nx = true;
        }

        const bool is_leaf = (level == 3) || ((level == 1 || level == 2) && (entry & kBitPS) != 0);
        const bool can_write = (eff_u || is_supervisor) && (eff_w || (is_supervisor && !mgr->paging_wp));
        uint64_t updated = entry;
        if (update_ad) {
            updated |= kBitA;
            if (is_leaf && for_write && can_write) {
                updated |= kBitD;
            }
            if (updated != entry) {
                MM_ACCESS_INFO pte_w = {};
                if (mm_query_physical(mgr, entry_pa, &pte_w, true) && pte_w.mapped && pte_w.ptr &&
                    (pte_w.perms & MM_PROT_WRITE) != 0) {
                    CPUEAXH_MEMCPY(pte_w.ptr, &updated, 8);
                }
            }
        }

        if (is_leaf) {
            uint64_t page_mask = 0x000FFFFFFFFFF000ULL;
            uint64_t off_mask  = 0xFFFULL;
            if (level == 1) { // 1GB page
                page_mask = 0x000FFFFFC0000000ULL;
                off_mask  = 0x3FFFFFFFULL;
            }
            else if (level == 2) { // 2MB page
                page_mask = 0x000FFFFFFFE00000ULL;
                off_mask  = 0x1FFFFFULL;
            }
            *out_phys_addr = (entry & page_mask) | (linear_addr & off_mask);
            uint32_t perms = MM_PROT_READ;
            // Only grant WRITE permission once PTE.D is set (so read-before-write
            // still re-walks to set D=1 on the first write). Never cache WRITE
            // when it was only granted via CR0.WP==0 supervisor override.
            const bool dirty_set = (updated & kBitD) != 0;
            if (can_write && dirty_set) perms |= MM_PROT_WRITE;
            if (!eff_nx) perms |= MM_PROT_EXEC;
            *out_perms = perms;
            *out_cpu_attrs = eff_u ? MM_CPU_ATTR_USER : 0u;
            if (out_is_global) {
                *out_is_global = ((entry & kBitG) != 0);
            }
            if (out_cacheable_write) {
                *out_cacheable_write = eff_w && dirty_set;
            }
            return true;
        }
        table_pa = entry & kAddrMask;
    }
    return false;
}

inline bool mm_query(MEMORY_MANAGER* mgr, uint64_t address, MM_ACCESS_INFO* out_info, bool for_write, bool is_supervisor) {
    if (!mgr || !out_info) {
        return false;
    }

    const uint64_t page_base = align_down_page(address);
    const size_t slot = mm_cache_slot(address);
    MM_PAGE_CACHE_ENTRY* cache_entry = &mgr->page_cache[slot];
    if (cache_entry->valid && cache_entry->page_base == page_base &&
        (!for_write || (cache_entry->perms & MM_PROT_WRITE) != 0)) {
        out_info->ptr = cache_entry->host_page + (size_t)(address - page_base);
        out_info->perms = cache_entry->perms;
        out_info->cpu_attrs = cache_entry->cpu_attrs;
        out_info->mapped = true;
        return true;
    }

    if (mgr->paging_enabled) {
        uint64_t phys_addr = 0;
        uint32_t pt_perms = 0;
        uint32_t pt_attrs = 0;
        bool is_global = false;
        bool cacheable_write = false;
        if (!mm_walk_page_tables(mgr, address, for_write, &phys_addr, &pt_perms, &pt_attrs, &is_global, is_supervisor, &cacheable_write)) {
            out_info->ptr = NULL;
            out_info->perms = 0;
            out_info->cpu_attrs = 0;
            out_info->mapped = false;
            return true;
        }
        const bool phys_write = for_write && ((pt_perms & MM_PROT_WRITE) != 0);
        MM_ACCESS_INFO phys_info = {};
        if (!mm_query_physical(mgr, phys_addr, &phys_info, phys_write)) {
            return false;
        }
        if (!phys_info.mapped) {
            out_info->ptr = NULL;
            out_info->perms = 0;
            out_info->cpu_attrs = 0;
            out_info->mapped = false;
            return true;
        }
        const uint32_t eff_perms = phys_info.perms & pt_perms;
        const uint32_t cached_perms = cacheable_write ? eff_perms : (eff_perms & ~MM_PROT_WRITE);
        uint8_t* const host_page = phys_info.ptr - (size_t)(phys_addr & (CPUEAXH_PAGE_SIZE - 1));
        cache_entry->valid = 1;
        cache_entry->is_global = is_global ? 1u : 0u;
        cache_entry->page_base = page_base;
        cache_entry->phys_page_base = phys_addr & CPUEAXH_PAGE_MASK;
        cache_entry->host_page = host_page;
        cache_entry->perms = (uint8_t)cached_perms;
        cache_entry->cpu_attrs = (uint8_t)pt_attrs;

        out_info->ptr = phys_info.ptr;
        out_info->perms = eff_perms;
        out_info->cpu_attrs = pt_attrs;
        out_info->mapped = true;
        return true;
    }

    MM_ACCESS_INFO phys_info = {};
    if (!mm_query_physical(mgr, address, &phys_info, for_write)) {
        return false;
    }
    if (phys_info.mapped) {
        uint8_t* const host_page = phys_info.ptr - (size_t)(address - page_base);
        cache_entry->valid = 1;
        cache_entry->is_global = 0;
        cache_entry->page_base = page_base;
        cache_entry->phys_page_base = page_base;
        cache_entry->host_page = host_page;
        cache_entry->perms = (uint8_t)phys_info.perms;
        cache_entry->cpu_attrs = (uint8_t)phys_info.cpu_attrs;
        *out_info = phys_info;
        return true;
    }

    const uint32_t host_perms = mm_host_passthrough_perms(mgr);
    if (host_perms != 0) {
        cache_entry->valid = 1;
        cache_entry->is_global = 0;
        cache_entry->page_base = page_base;
        cache_entry->phys_page_base = page_base;
        cache_entry->host_page = reinterpret_cast<uint8_t*>((uintptr_t)page_base);
        cache_entry->perms = (uint8_t)host_perms;
        cache_entry->cpu_attrs = (uint8_t)MM_CPU_ATTR_USER;

        out_info->ptr = cache_entry->host_page + (size_t)(address - page_base);
        out_info->perms = cache_entry->perms;
        out_info->cpu_attrs = cache_entry->cpu_attrs;
        out_info->mapped = true;
        return true;
    }

    out_info->ptr = NULL;
    out_info->perms = 0;
    out_info->cpu_attrs = 0;
    out_info->mapped = false;
    return true;
}

inline MM_ACCESS_STATUS mm_get_ptr_checked(MEMORY_MANAGER* mgr, uint64_t address, uint32_t perm, uint8_t** out_ptr, uint32_t* out_cpu_attrs = NULL, bool is_supervisor = false) {
    if (!out_ptr) {
        return MM_ACCESS_UNMAPPED;
    }

    MM_ACCESS_INFO info = {};
    const bool for_write = (perm & MM_PROT_WRITE) != 0;
    if (!mm_query(mgr, address, &info, for_write, is_supervisor) || !info.mapped) {
        *out_ptr = NULL;
        if (out_cpu_attrs) {
            *out_cpu_attrs = 0;
        }
        return MM_ACCESS_UNMAPPED;
    }

    if ((info.perms & perm) == 0) {
        *out_ptr = NULL;
        if (out_cpu_attrs) {
            *out_cpu_attrs = info.cpu_attrs;
        }
        return MM_ACCESS_PROT;
    }

    const MM_PATCH_ENTRY* patch = NULL;
    if (mgr->patch_count != 0 && mm_host_passthrough_perms(mgr) != 0 && mm_patch_bounds_may_contain(mgr, address)) {
        patch = mm_find_patch_const(mgr, address);
    }

    if (patch) {
        *out_ptr = patch->data + (size_t)(address - patch->address);
    }
    else {
        *out_ptr = info.ptr;
    }

    if (out_cpu_attrs) {
        *out_cpu_attrs = info.cpu_attrs;
    }
    return MM_ACCESS_OK;
}

inline MM_ACCESS_STATUS mm_read_byte_checked(MEMORY_MANAGER* mgr, uint64_t address, uint8_t* out, uint32_t perm, uint32_t* out_cpu_attrs = NULL) {
    if (!out) {
        return MM_ACCESS_UNMAPPED;
    }

    uint8_t* ptr = NULL;
    MM_ACCESS_STATUS status = mm_get_ptr_checked(mgr, address, perm, &ptr, out_cpu_attrs);
    if (status != MM_ACCESS_OK) {
        return status;
    }

    *out = *ptr;
    return MM_ACCESS_OK;
}

inline MM_ACCESS_STATUS mm_write_byte_checked(MEMORY_MANAGER* mgr, uint64_t address, uint8_t value, uint32_t* out_cpu_attrs = NULL, bool is_supervisor = false) {
    uint8_t* ptr = NULL;
    MM_ACCESS_STATUS status = mm_get_ptr_checked(mgr, address, MM_PROT_WRITE, &ptr, out_cpu_attrs, is_supervisor);
    if (status != MM_ACCESS_OK) {
        return status;
    }

    *ptr = value;
    return MM_ACCESS_OK;
}

inline uint8_t* mm_translate(MEMORY_MANAGER* mgr, uint64_t address) {
    MM_ACCESS_INFO info = {};
    if (!mm_query(mgr, address, &info, true) || !info.mapped) {
        return NULL;
    }
    return info.ptr;
}

inline const uint8_t* mm_translate_const(const MEMORY_MANAGER* mgr, uint64_t address) {
    MM_ACCESS_INFO info = {};
    if (!mm_query(const_cast<MEMORY_MANAGER*>(mgr), address, &info, false) || !info.mapped) {
        return NULL;
    }
    return info.ptr;
}

inline bool mm_read_byte_with_perm(MEMORY_MANAGER* mgr, uint64_t address, uint8_t* out, uint32_t perm) {
    return mm_read_byte_checked(mgr, address, out, perm) == MM_ACCESS_OK;
}

inline bool mm_read_byte(MEMORY_MANAGER* mgr, uint64_t address, uint8_t* out) {
    return mm_read_byte_with_perm(mgr, address, out, MM_PROT_READ);
}

inline bool mm_read_exec_byte(MEMORY_MANAGER* mgr, uint64_t address, uint8_t* out) {
    return mm_read_byte_with_perm(mgr, address, out, MM_PROT_EXEC);
}

inline bool mm_write_byte(MEMORY_MANAGER* mgr, uint64_t address, uint8_t value) {
    return mm_write_byte_checked(mgr, address, value) == MM_ACCESS_OK;
}

inline uint8_t* mm_get_ptr_with_perm(MEMORY_MANAGER* mgr, uint64_t address, uint32_t perm) {
    uint8_t* ptr = NULL;
    return mm_get_ptr_checked(mgr, address, perm, &ptr) == MM_ACCESS_OK ? ptr : NULL;
}

inline void mm_destroy(MEMORY_MANAGER* mgr) {
    if (!mgr) {
        return;
    }
    for (size_t i = 0; i < mgr->region_count; i++) {
        mm_release_region(mgr, &mgr->regions[i]);
    }
    for (size_t i = 0; i < mgr->patch_count; i++) {
        if (mgr->patches[i].data) {
            CPUEAXH_FREE(mgr->patches[i].data);
        }
    }
    if (mgr->regions) {
        CPUEAXH_FREE(mgr->regions);
    }
    if (mgr->patches) {
        CPUEAXH_FREE(mgr->patches);
    }
    CPUEAXH_MEMSET(mgr, 0, sizeof(MEMORY_MANAGER));
}
