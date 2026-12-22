#define NOMINMAX

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#include "core/test_common.hpp"
#include "demo/framework.hpp"

#pragma comment(lib, "cpueaxh.lib")

namespace {

cpueaxh_test_v2::TestOptions parse_cli(int argc, char** argv) {
    cpueaxh_test_v2::TestOptions opts;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--keep-going" || arg == "-k") {
            opts.keep_going = true;
        }
        else if (arg == "--skip-legacy") {
            opts.skip_legacy = true;
        }
        else if (arg == "--list") {
            opts.list_suites = true;
        }
        else if (arg.rfind("--suite=", 0) == 0) {
            opts.suite_filter = arg.substr(8);
        }
        else if (arg.rfind("--filter=", 0) == 0) {
            opts.case_filter = arg.substr(9);
        }
        else if (arg.rfind("--seed=", 0) == 0) {
            opts.seed_override = std::strtoull(arg.c_str() + 7, nullptr, 0);
            opts.has_seed = true;
        }
        else if (arg.rfind("--fuzz-iters=", 0) == 0) {
            opts.fuzz_programs = static_cast<std::size_t>(std::strtoull(arg.c_str() + 13, nullptr, 0));
        }
    }
    return opts;
}

} // namespace

int main(int argc, char** argv) {
    const auto opts = parse_cli(argc, argv);
    if (opts.list_suites) {
        std::cout << "Available test suites:\n"
                  << "  isa_boundaries      - Boundary value matrix, dual RFLAGS (all-0/all-1), 256-bit YMM sentinel differential\n"
                  << "  decoder_limits      - 15/16B instruction length, cross-page fetch, SIB/addr32 traps, illegal LOCK, Compat32 REX\n"
                  << "  fault_atomicity     - Straddling #PF zero-clobber rollback, REP partial progress, native VEH fault differential\n"
                  << "  bb_dfe_adversarial  - 3-way (Native vs Single-Step vs BB+DFE) anti-optimizer programs & mid-block truncation\n"
                  << "  engine_runtime      - Intra-block & cross-page SMC, Hook mid-BB redirect/install, Host+Patch, split atomic, timeout\n"
                  << "  legacy_isa          - Original 58,752 instruction differential test corpus\n";
        return 0;
    }

    cpueaxh_test_v2::TestContext ctx(opts);

    using SuiteFn = bool(*)(cpueaxh_test_v2::TestContext&);
    struct SuiteEntry {
        const char* name;
        SuiteFn     fn;
    };
    const SuiteEntry suites[] = {
        { "isa_boundaries",     &cpueaxh_test_v2::run_suite_isa_boundaries },
        { "decoder_limits",     &cpueaxh_test_v2::run_suite_decoder_limits },
        { "fault_atomicity",    &cpueaxh_test_v2::run_suite_fault_atomicity },
        { "bb_dfe_adversarial", &cpueaxh_test_v2::run_suite_bb_dfe_adversarial },
        { "engine_runtime",     &cpueaxh_test_v2::run_suite_engine_runtime },
    };

    for (const auto& s : suites) {
        if (!ctx.should_run_suite(s.name)) {
            continue;
        }
        bool ok = s.fn(ctx);
        if (!ok && !opts.keep_going) {
            std::cerr << "ABORTED after failure in suite " << s.name << std::endl;
            return 1;
        }
    }

    bool legacy_ok = true;
    if (!opts.skip_legacy && ctx.should_run_suite("legacy_isa")) {
        std::cout << "[SUITE] legacy_isa (58,752 baseline differential cases) ..." << std::endl;
        legacy_ok = cpueaxh_test::run_all_tests();
    }

    std::cout << "========================================" << std::endl;
    std::cout << "Adversarial suites: PASS " << ctx.total_passed()
              << ", FAIL " << ctx.total_failed() << std::endl;
    if (!opts.skip_legacy && ctx.should_run_suite("legacy_isa")) {
        std::cout << "Legacy ISA corpus:  " << (legacy_ok ? "PASS (58752/58752)" : "FAIL") << std::endl;
    }
    std::cout << "========================================" << std::endl;

    return (ctx.all_passed() && legacy_ok) ? 0 : 1;
}
