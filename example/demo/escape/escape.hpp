// asm escape examples
extern "C" void cpueaxh_example_execute_syscall();
extern "C" void cpueaxh_example_execute_cpuid();
extern "C" void cpueaxh_example_execute_xgetbv();

cpueaxh_escape_action syscall_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    return cpueaxh_host_call(engine, cpueaxh_example_execute_syscall) == CPUEAXH_ERR_OK
        ? CPUEAXH_ESCAPE_ACTION_HANDLED
        : CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action cpuid_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    return cpueaxh_host_call(engine, cpueaxh_example_execute_cpuid) == CPUEAXH_ERR_OK
        ? CPUEAXH_ESCAPE_ACTION_HANDLED
        : CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action xgetbv_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    return cpueaxh_host_call(engine, cpueaxh_example_execute_xgetbv) == CPUEAXH_ERR_OK
        ? CPUEAXH_ESCAPE_ACTION_HANDLED
        : CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

// function escape examples (zero-copy register updates!)
cpueaxh_escape_action rdtsc_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    const unsigned __int64 tsc = __rdtsc();
    const uint64_t lo = static_cast<uint32_t>(tsc);
    const uint64_t hi = static_cast<uint32_t>(tsc >> 32);
    cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &lo);
    cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RDX, &hi);
    return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

cpueaxh_escape_action rdtscp_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    unsigned int aux = 0;
    const unsigned __int64 tsc = __rdtscp(&aux);
    const uint64_t lo = static_cast<uint32_t>(tsc);
    const uint64_t hi = static_cast<uint32_t>(tsc >> 32);
    const uint64_t rcx = aux;
    cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &lo);
    cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RDX, &hi);
    cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RCX, &rcx);
    return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

cpueaxh_escape_action rdrand_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)engine; (void)info; (void)user_data;
    // Built-in emulator implements full 16/32/64-bit RDRAND semantics;
    // returning PASSTHROUGH delegates cleanly without duplicating decode logic.
    return CPUEAXH_ESCAPE_ACTION_PASSTHROUGH;
}

// custom escape examples
cpueaxh_escape_action hlt_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_GP, 0);
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action sysenter_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)engine; (void)info; (void)user_data;
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action int_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)engine; (void)info; (void)user_data;
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action int3_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)info; (void)user_data;
    cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_UD, 0);
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action in_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)engine; (void)info; (void)user_data;
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

cpueaxh_escape_action out_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
    (void)engine; (void)info; (void)user_data;
    return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}