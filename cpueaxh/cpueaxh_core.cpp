// cpueaxh_core.cpp - Dedicated translation unit for the x86-64 instruction
// semantics, decoder, InstCache, and BasicBlock execution engine.

#include "cpueaxh_internal.hpp"

#if CPUEAXH_USE_MASM_BB_DISPATCH && (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__) && !defined(_MSC_VER)
#include "bb_dispatch_sysv.hpp"
#endif
