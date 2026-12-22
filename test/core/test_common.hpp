#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <intrin.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "cpueaxh.hpp"

extern "C" int cpueaxh_test_run_native(cpueaxh_x86_context* context, void* code, void* bridge_block);
extern "C" void cpueaxh_test_fault_recover();

namespace cpueaxh_test_v2 {

inline bool host_supports_avx_os() {
    int regs[4] = {};
    __cpuid(regs, 1);
    constexpr int kNeeded = (1 << 27) | (1 << 28); // OSXSAVE | AVX
    if ((regs[2] & kNeeded) != kNeeded) {
        return false;
    }
    return (_xgetbv(0) & 0x6ULL) == 0x6ULL;
}

inline bool host_supports_avx2() {
    if (!host_supports_avx_os()) {
        return false;
    }
    int regs[4] = {};
    __cpuidex(regs, 7, 0);
    return (regs[1] & (1 << 5)) != 0;
}

struct NativeBridgeBlock {
    std::uint64_t host_rsp     = 0;
    std::uint64_t context_ptr  = 0;
    std::uint64_t guest_rsp    = 0;
    std::uint64_t saved_stack0 = 0;
    std::uint64_t saved_stack1 = 0;
    std::uint64_t saved_stack2 = 0;
    std::uint64_t guest_rax    = 0;
    std::uint64_t guest_r10    = 0;
    std::uint64_t has_avx      = host_supports_avx_os() ? 1ULL : 0ULL;
};

static_assert(offsetof(NativeBridgeBlock, has_avx) == 64, "BLOCK_HAS_AVX offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, xmm[0]) == 144, "CTX_XMM0 offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, ymm_upper[0]) == 400, "CTX_YMM_UPPER0 offset mismatch");
static_assert(offsetof(cpueaxh_x86_context, mxcsr) == 1296, "CTX_MXCSR offset mismatch");

struct NativeFaultRecord {
    bool          faulted        = false;
    std::uint32_t win_code       = 0;
    std::uint64_t fault_rip      = 0;
    std::uint64_t access_type    = 0;
    std::uint64_t fault_address  = 0;
};

struct ActiveNativeSandbox {
    std::uint64_t      code_begin = 0;
    std::uint64_t      code_end   = 0;
    NativeBridgeBlock* block      = nullptr;
    NativeFaultRecord* record     = nullptr;
};

inline thread_local ActiveNativeSandbox g_tls_sandbox{};

inline LONG CALLBACK native_veh_handler(PEXCEPTION_POINTERS info) {
    if (!g_tls_sandbox.block || !g_tls_sandbox.record) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const std::uint64_t rip = info->ContextRecord->Rip;
    // Catch faults originating inside the native snippet OR when the snippet
    // jumped/returned to a non-canonical / unmapped target while guest stack
    // was active (host_rsp != 0).
    if ((rip >= g_tls_sandbox.code_begin && rip < g_tls_sandbox.code_end) ||
        g_tls_sandbox.block->host_rsp != 0) {
        NativeFaultRecord* rec = g_tls_sandbox.record;
        rec->faulted   = true;
        rec->win_code  = info->ExceptionRecord->ExceptionCode;
        rec->fault_rip = rip;
        if (info->ExceptionRecord->NumberParameters >= 2) {
            rec->access_type   = info->ExceptionRecord->ExceptionInformation[0];
            rec->fault_address = info->ExceptionRecord->ExceptionInformation[1];
        }
        info->ContextRecord->Rsp = g_tls_sandbox.block->host_rsp;
        info->ContextRecord->Rcx = g_tls_sandbox.block->has_avx;
        info->ContextRecord->Rip = reinterpret_cast<DWORD64>(&cpueaxh_test_fault_recover);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

class ScopedNativeVeh {
public:
    ScopedNativeVeh() {
        handle_ = ::AddVectoredExceptionHandler(1, &native_veh_handler);
    }
    ~ScopedNativeVeh() {
        if (handle_) {
            ::RemoveVectoredExceptionHandler(handle_);
        }
    }
private:
    PVOID handle_ = nullptr;
};

inline bool run_native_captured(cpueaxh_x86_context* ctx,
                                void* code_ptr,
                                std::size_t code_span,
                                NativeFaultRecord* out_fault = nullptr)
{
    NativeBridgeBlock block{};
    NativeFaultRecord local_fault{};
    g_tls_sandbox.code_begin = reinterpret_cast<std::uint64_t>(code_ptr);
    g_tls_sandbox.code_end   = g_tls_sandbox.code_begin + code_span;
    g_tls_sandbox.block      = &block;
    g_tls_sandbox.record     = &local_fault;

    const int rc = cpueaxh_test_run_native(ctx, code_ptr, &block);

    g_tls_sandbox = {};
    if (out_fault) {
        *out_fault = local_fault;
    }
    return rc == 0 && !local_fault.faulted;
}

// --- Formatting helpers ---
inline std::string to_hex64(std::uint64_t v) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
    return ss.str();
}

inline std::string to_hex32(std::uint32_t v) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::setw(8) << std::setfill('0') << v;
    return ss.str();
}

inline const char* gpr_name(std::size_t idx) {
    static const char* kNames[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    return idx < 16 ? kNames[idx] : "?";
}

// --- CLI & Reporting ---
struct TestOptions {
    std::string   suite_filter;   // empty = run all suites
    std::string   case_filter;    // substring match on case name
    std::uint64_t seed_override   = 0;
    bool          has_seed        = false;
    bool          keep_going      = false;
    bool          skip_legacy     = false;
    bool          list_suites     = false;
    std::size_t   fuzz_programs   = 500;
};

struct FailureInfo {
    std::string suite;
    std::string case_name;
    std::string detail;
};

class TestContext {
public:
    explicit TestContext(const TestOptions& opts) : opts_(opts) {}

    const TestOptions& opts() const { return opts_; }

    bool should_run_suite(const char* suite_name) const {
        if (opts_.suite_filter.empty()) {
            return true;
        }
        return std::string(suite_name).find(opts_.suite_filter) != std::string::npos;
    }

    bool should_run_case(const std::string& name) const {
        if (opts_.case_filter.empty()) {
            return true;
        }
        return name.find(opts_.case_filter) != std::string::npos;
    }

    void begin_suite(const char* name) {
        current_suite_ = name;
        suite_passed_  = 0;
        suite_failed_  = 0;
        std::cout << "[SUITE] " << name << " ..." << std::endl;
    }

    void end_suite() {
        std::cout << "[SUITE] " << current_suite_
                  << " -> PASS " << suite_passed_
                  << ", FAIL " << suite_failed_ << std::endl;
    }

    void record_pass() {
        ++suite_passed_;
        ++total_passed_;
    }

    // Returns false if caller should abort immediately (!keep_going).
    bool record_fail(const std::string& case_name, const std::string& detail) {
        ++suite_failed_;
        ++total_failed_;
        failures_.push_back({ current_suite_, case_name, detail });
        std::cerr << "  [FAIL] " << current_suite_ << "::" << case_name
                  << "\n         " << detail << std::endl;
        return opts_.keep_going;
    }

    bool check(bool cond, const std::string& case_name, const std::string& detail) {
        if (cond) {
            record_pass();
            return true;
        }
        return record_fail(case_name, detail);
    }

    bool all_passed() const { return total_failed_ == 0; }
    std::uint64_t total_passed() const { return total_passed_; }
    std::uint64_t total_failed() const { return total_failed_; }
    const std::vector<FailureInfo>& failures() const { return failures_; }

private:
    TestOptions              opts_;
    std::string              current_suite_;
    std::uint64_t            suite_passed_ = 0;
    std::uint64_t            suite_failed_ = 0;
    std::uint64_t            total_passed_ = 0;
    std::uint64_t            total_failed_ = 0;
    std::vector<FailureInfo> failures_;
};

// Suite entry declarations (each compiled in its own TU under test/suites/).
bool run_suite_isa_boundaries(TestContext& ctx);
bool run_suite_decoder_limits(TestContext& ctx);
bool run_suite_fault_atomicity(TestContext& ctx);
bool run_suite_bb_dfe_adversarial(TestContext& ctx);
bool run_suite_engine_runtime(TestContext& ctx);

} // namespace cpueaxh_test_v2
