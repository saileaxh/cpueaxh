#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace cpueaxh_test_v2 {

// Deterministic SplitMix64 for reproducible adversarial fuzzing.
struct SplitMix64 {
    std::uint64_t state;
    explicit SplitMix64(std::uint64_t seed = 0xC0FFEE123456789ULL) : state(seed) {}

    std::uint64_t next() {
        std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    std::uint32_t next_u32(std::uint32_t bound) {
        return bound == 0 ? 0 : static_cast<std::uint32_t>(next() % bound);
    }
};

// Dual-polarity initial RFLAGS states:
//   * kFlagsAllClear: CF=PF=AF=ZF=SF=OF=DF = 0 (detects false flag sets)
//   * kFlagsAllSet:   CF=PF=AF=ZF=SF=OF   = 1 (detects missed flag clears / clobbers)
constexpr std::uint64_t kFlagCF = 1ULL << 0;
constexpr std::uint64_t kFlagPF = 1ULL << 2;
constexpr std::uint64_t kFlagAF = 1ULL << 4;
constexpr std::uint64_t kFlagZF = 1ULL << 6;
constexpr std::uint64_t kFlagSF = 1ULL << 7;
constexpr std::uint64_t kFlagDF = 1ULL << 10;
constexpr std::uint64_t kFlagOF = 1ULL << 11;

constexpr std::uint64_t kArithFlagsMask =
    kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF;
constexpr std::uint64_t kLogicFlagsMask =
    kFlagCF | kFlagPF | kFlagZF | kFlagSF | kFlagOF;

constexpr std::uint64_t kFlagsAllClear = 0x0000000000000202ULL;
constexpr std::uint64_t kFlagsAllSet   = 0x0000000000000202ULL | kArithFlagsMask;

// Integer boundary values specifically chosen to trigger:
//   * ZF=1 (zero results, additive inverses)
//   * CF=1 (unsigned wrap at 8/16/32/64-bit boundaries)
//   * OF=1 (signed INT8/16/32/64_MIN & MAX transitions)
//   * AF=1 (low-nibble 0x0F -> 0x10 carry / 0x10 -> 0x0F borrow)
//   * PF=0/1 (even vs odd lowest-byte popcount)
inline const std::vector<std::uint64_t>& boundary_integers64() {
    static const std::vector<std::uint64_t> kPool = {
        0x0000000000000000ULL,
        0x0000000000000001ULL,
        0xFFFFFFFFFFFFFFFFULL, // -1
        0x000000000000000FULL, // AF nibble max
        0x0000000000000010ULL, // AF borrow boundary
        0x000000000000007FULL, // INT8_MAX
        0x0000000000000080ULL, // INT8_MIN (8-bit)
        0x00000000000000FFULL, // UINT8_MAX
        0x0000000000007FFFULL, // INT16_MAX
        0x0000000000008000ULL, // INT16_MIN (16-bit)
        0x000000000000FFFFULL, // UINT16_MAX
        0x000000007FFFFFFFULL, // INT32_MAX
        0x0000000080000000ULL, // INT32_MIN (32-bit)
        0x00000000FFFFFFFFULL, // UINT32_MAX
        0x7FFFFFFFFFFFFFFFULL, // INT64_MAX
        0x8000000000000000ULL, // INT64_MIN
        0x5555555555555555ULL, // alternating bits
        0xAAAAAAAAAAAAAAAAULL, // alternating bits inverse
        0x0123456789ABCDEFULL,
        0xFEDCBA9876543210ULL,
    };
    return kPool;
}

// Shift / rotate counts spanning mask boundaries (0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 63, 64, 255).
inline constexpr std::array<std::uint8_t, 16> kBoundaryShiftCounts = {
    0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255
};

// IEEE-754 single-precision bit patterns (+0, -0, +1, -1, subnormal, max, +Inf, -Inf, QNaN).
inline constexpr std::array<std::uint32_t, 10> kBoundaryF32Bits = {
    0x00000000u, // +0.0f
    0x80000000u, // -0.0f
    0x3F800000u, // +1.0f
    0xBF800000u, // -1.0f
    0x00000001u, // smallest positive subnormal
    0x007FFFFFu, // largest subnormal
    0x00800000u, // smallest positive normal
    0x7F7FFFFFu, // largest finite normal
    0x7F800000u, // +Inf
    0x7FC00001u, // QNaN
};

// IEEE-754 double-precision bit patterns.
inline constexpr std::array<std::uint64_t, 10> kBoundaryF64Bits = {
    0x0000000000000000ULL, // +0.0
    0x8000000000000000ULL, // -0.0
    0x3FF0000000000000ULL, // +1.0
    0xBFF0000000000000ULL, // -1.0
    0x0000000000000001ULL, // smallest positive subnormal
    0x000FFFFFFFFFFFFFULL, // largest subnormal
    0x0010000000000000ULL, // smallest positive normal
    0x7FEFFFFFFFFFFFFFULL, // largest finite normal
    0x7FF0000000000000ULL, // +Inf
    0x7FF8000000000001ULL, // QNaN
};

// Non-zero upper-YMM sentinel patterns to catch VEX upper-128 zeroing bugs
// vs Legacy SSE upper-128 preservation bugs.
constexpr std::uint64_t kYmmSentinelLo = 0xA5A55A5AF0F00F0FULL;
constexpr std::uint64_t kYmmSentinelHi = 0xC3C33C3C96966969ULL;

} // namespace cpueaxh_test_v2
