// cpu/init.hpp - CPU initialization

void init_cpu_context(CPU_CONTEXT* ctx, MEMORY_MANAGER* mem_mgr, bool start_in_compat32 = false) {
    CPUEAXH_MEMSET(ctx, 0, sizeof(CPU_CONTEXT));
    ctx->mem_mgr = mem_mgr;
    ctx->long_mode_active = true;
    ctx->cpl = 0;
    ctx->mxcsr = 0x1F80;
    cpu_reset_x87_state(ctx);
    ctx->segment_override = -1;
    ctx->control_regs[REG_CR0] = 0x80000011ull;
    {
        uint64_t cr4 = 0x00000620ull; // PAE | OSFXSR | OSXMMEXCPT
        int leaf1[4] = {};
        cpueaxh_host_cpuidex(leaf1, 1, 0);
        if ((leaf1[2] & ((1 << 26) | (1 << 27))) == ((1 << 26) | (1 << 27))) {
            cr4 |= (1ull << 18); // OSXSAVE (so out-of-the-box XGETBV matches CPUID.OSXSAVE)
        }
        ctx->control_regs[REG_CR4] = cr4;
    }

    ctx->cs.selector = 0x08;
    ctx->cs.descriptor.base = 0;
    ctx->cs.descriptor.limit = 0xFFFFFFFF;
    ctx->cs.descriptor.type = 0x0B;
    ctx->cs.descriptor.dpl = 0;
    ctx->cs.descriptor.present = true;
    ctx->cs.descriptor.granularity = true;
    ctx->cs.descriptor.db = start_in_compat32;
    ctx->cs.descriptor.long_mode = !start_in_compat32;

    ctx->ds.selector = 0x10;
    ctx->ds.descriptor.base = 0;
    ctx->ds.descriptor.limit = 0xFFFFFFFF;
    ctx->ds.descriptor.type = 0x03;
    ctx->ds.descriptor.dpl = 0;
    ctx->ds.descriptor.present = true;
    ctx->ds.descriptor.granularity = true;
    ctx->ds.descriptor.db = true;

    ctx->es = ctx->ds;
    ctx->fs = ctx->ds;
    ctx->gs = ctx->ds;
    ctx->ss = ctx->ds;
    ctx->ss.selector = 0x18;

    // The MEMSET above already cleared cached_mode_key_valid, but we set
    // long_mode_active and cs.descriptor.{long_mode,db} after that point,
    // so leave the cache invalid here -- the first cpu_inst_cache_mode_key
    // call after init will recompute and prime it from the final state.
    ctx->cached_mode_key_valid = 0;

    // Sentinel page_tag = 1ULL (non-page-aligned) so zero-initialized slot 0
    // can never falsely match guest page 0x0 even before the first sync.
    for (size_t k = 0; k < CPU_FAST_TLB_SIZE; ++k) {
        ctx->fast_tlb_r[k].page_tag = 1ULL;
        ctx->fast_tlb_r[k].addend   = 0;
        ctx->fast_tlb_w[k].page_tag = 1ULL;
        ctx->fast_tlb_w[k].addend   = 0;
    }
    ctx->fast_tlb_gen = 0;
}
