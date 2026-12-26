#pragma once

#if defined(CPUEAXH_PLATFORM_KERNEL) || defined(_KERNEL_MODE) || defined(_NTDDK_) || defined(_WDM_INCLUDED_) || defined(_NTIFS_)

#include <ntddk.h>
#include <intrin.h>

#ifndef CPUEAXH_MEMSET
inline void* cpueaxh_platform_memset(void* dst, int value, size_t size) {
    RtlFillMemory(dst, size, (unsigned char)value);
    return dst;
}
#define CPUEAXH_MEMSET cpueaxh_platform_memset
#endif

#ifndef CPUEAXH_MEMCPY
inline void* cpueaxh_platform_memcpy(void* dst, const void* src, size_t size) {
    RtlCopyMemory(dst, src, size);
    return dst;
}
#define CPUEAXH_MEMCPY cpueaxh_platform_memcpy
#endif

#ifndef CPUEAXH_MEMMOVE
inline void* cpueaxh_platform_memmove(void* dst, const void* src, size_t size) {
    RtlMoveMemory(dst, src, size);
    return dst;
}
#define CPUEAXH_MEMMOVE cpueaxh_platform_memmove
#endif

#ifndef CPUEAXH_ALLOC
inline void* cpueaxh_platform_alloc(size_t size) {
    if (size == 0) {
        return nullptr;
    }
#if defined(CPUEAXH_KERNEL_PAGED_POOL)
#if defined(POOL_FLAG_PAGED) && defined(POOL_FLAG_UNINITIALIZED)
    return ExAllocatePool2(POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED, size, 'haxE');
#elif defined(POOL_FLAG_PAGED)
    return ExAllocatePool2(POOL_FLAG_PAGED, size, 'haxE');
#else
    return ExAllocatePoolWithTag(PagedPool, size, 'haxE');
#endif
#else
#if defined(POOL_FLAG_NON_PAGED) && defined(POOL_FLAG_UNINITIALIZED)
    return ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED, size, 'haxE');
#elif defined(POOL_FLAG_NON_PAGED)
    return ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'haxE');
#elif defined(NonPagedPoolNx)
    return ExAllocatePoolWithTag(NonPagedPoolNx, size, 'haxE');
#else
    return ExAllocatePoolWithTag(NonPagedPool, size, 'haxE');
#endif
#endif
}
#define CPUEAXH_ALLOC(size) cpueaxh_platform_alloc(size)
#endif

#ifndef CPUEAXH_ALLOC_ZEROED
inline void* cpueaxh_platform_alloc_zeroed(size_t size) {
    if (size == 0) {
        return nullptr;
    }
#if defined(CPUEAXH_KERNEL_PAGED_POOL)
#if defined(POOL_FLAG_PAGED)
    void* block = ExAllocatePool2(POOL_FLAG_PAGED, size, 'haxE');
#else
    void* block = ExAllocatePoolWithTag(PagedPool, size, 'haxE');
#endif
#else
#if defined(POOL_FLAG_NON_PAGED)
    void* block = ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'haxE');
#elif defined(NonPagedPoolNx)
    void* block = ExAllocatePoolWithTag(NonPagedPoolNx, size, 'haxE');
#else
    void* block = ExAllocatePoolWithTag(NonPagedPool, size, 'haxE');
#endif
#endif
    if (!block) {
        return nullptr;
    }
    RtlZeroMemory(block, size);
    return block;
}
#define CPUEAXH_ALLOC_ZEROED(size) cpueaxh_platform_alloc_zeroed(size)
#endif

#ifndef CPUEAXH_FREE
inline void cpueaxh_platform_free(void* ptr) {
    if (ptr) {
        ExFreePoolWithTag(ptr, 'haxE');
    }
}
#define CPUEAXH_FREE(ptr) cpueaxh_platform_free(ptr)
#endif

inline uint64_t cpueaxh_platform_now_us() {
    LARGE_INTEGER freq = {};
    LARGE_INTEGER counter = KeQueryPerformanceCounter(&freq);
    if (freq.QuadPart <= 0) {
        return 0;
    }
    const uint64_t c = (uint64_t)counter.QuadPart;
    const uint64_t f = (uint64_t)freq.QuadPart;
    return (c / f) * 1000000ULL + ((c % f) * 1000000ULL) / f;
}

#else // User-mode (Windows / Linux / macOS)

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#if defined(_MSC_VER)
#include <intrin.h>
#elif defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#include <x86intrin.h>
#endif

#if !defined(_WIN32)
#include <time.h>
#endif

#ifndef CPUEAXH_MEMSET
#define CPUEAXH_MEMSET memset
#endif

#ifndef CPUEAXH_MEMCPY
#define CPUEAXH_MEMCPY memcpy
#endif

#ifndef CPUEAXH_MEMMOVE
#define CPUEAXH_MEMMOVE memmove
#endif

#ifndef CPUEAXH_ALLOC
#define CPUEAXH_ALLOC(size) malloc((size))
#endif

#ifndef CPUEAXH_ALLOC_ZEROED
#define CPUEAXH_ALLOC_ZEROED(size) calloc(1, (size))
#endif

#ifndef CPUEAXH_FREE
#define CPUEAXH_FREE(ptr) free((ptr))
#endif

#if defined(_WIN32)
uint64_t cpueaxh_platform_now_us();
#else
inline uint64_t cpueaxh_platform_now_us() {
    struct timespec ts = {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}
#endif

#endif // Kernel vs User-mode

// ============================================================================
// Portable 128-bit integer arithmetic (MSVC / WDK / GCC / Clang)
// ============================================================================

inline uint64_t cpueaxh_umul128(uint64_t a, uint64_t b, uint64_t* out_hi) {
#if defined(_MSC_VER) && defined(_M_X64)
    return _umul128(a, b, out_hi);
#elif defined(__SIZEOF_INT128__)
    const unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    if (out_hi) *out_hi = (uint64_t)(prod >> 64);
    return (uint64_t)prod;
#else
    const uint64_t a0 = (uint32_t)a, a1 = a >> 32;
    const uint64_t b0 = (uint32_t)b, b1 = b >> 32;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    if (out_hi) *out_hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (uint32_t)p00 | (mid << 32);
#endif
}

inline int64_t cpueaxh_mul128(int64_t a, int64_t b, int64_t* out_hi) {
#if defined(_MSC_VER) && defined(_M_X64)
    __int64 hi = 0;
    const __int64 lo = _mul128((__int64)a, (__int64)b, &hi);
    if (out_hi) *out_hi = (int64_t)hi;
    return (int64_t)lo;
#elif defined(__SIZEOF_INT128__)
    const __int128 prod = (__int128)a * (__int128)b;
    if (out_hi) *out_hi = (int64_t)(prod >> 64);
    return (int64_t)prod;
#else
    const uint64_t ua = (a < 0) ? (uint64_t)(-(a + 1)) + 1ULL : (uint64_t)a;
    const uint64_t ub = (b < 0) ? (uint64_t)(-(b + 1)) + 1ULL : (uint64_t)b;
    uint64_t uhi = 0;
    uint64_t ulo = cpueaxh_umul128(ua, ub, &uhi);
    if ((a < 0) != (b < 0)) {
        ulo = ~ulo + 1ULL;
        uhi = ~uhi + (ulo == 0 ? 1ULL : 0ULL);
    }
    if (out_hi) *out_hi = (int64_t)uhi;
    return (int64_t)ulo;
#endif
}

inline uint64_t cpueaxh_udiv128_fallback(uint64_t high, uint64_t low, uint64_t divisor, uint64_t* remainder) {
    uint64_t quotient = 0;
    uint64_t rem = high;
    for (int bit = 63; bit >= 0; --bit) {
        const uint64_t carry = rem >> 63;
        rem = (rem << 1) | ((low >> bit) & 1ULL);
        if (carry || rem >= divisor) {
            rem -= divisor;
            quotient |= (1ULL << bit);
        }
    }
    if (remainder) {
        *remainder = rem;
    }
    return quotient;
}

inline uint64_t cpueaxh_udiv128(uint64_t high, uint64_t low, uint64_t divisor, uint64_t* remainder) {
#if defined(_MSC_VER) && defined(_M_X64) && !defined(CPUEAXH_PLATFORM_KERNEL) && !defined(_KERNEL_MODE)
    return _udiv128(high, low, divisor, remainder);
#else
    return cpueaxh_udiv128_fallback(high, low, divisor, remainder);
#endif
}

#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
#define CPUEAXH_TARGET_ATTR(feat) __attribute__((target(feat)))
#else
#define CPUEAXH_TARGET_ATTR(feat)
#endif

// ============================================================================
// Portable Host CPUID / RDTSC / RDTSCP / XGETBV / RDRAND helpers
// ============================================================================

inline void cpueaxh_host_cpuidex(int out[4], int leaf, int subleaf) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    __cpuidex(out, leaf, subleaf);
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    __cpuid_count((unsigned int)leaf, (unsigned int)subleaf, eax, ebx, ecx, edx);
    out[0] = (int)eax;
    out[1] = (int)ebx;
    out[2] = (int)ecx;
    out[3] = (int)edx;
#else
    (void)leaf; (void)subleaf;
    out[0] = out[1] = out[2] = out[3] = 0;
#endif
}

inline uint64_t cpueaxh_host_rdtsc() {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    return (uint64_t)__rdtsc();
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#else
    return cpueaxh_platform_now_us() * 1000ULL;
#endif
}

inline uint64_t cpueaxh_host_rdtscp(uint32_t* out_aux) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned int aux = 0;
    const uint64_t tsc = (uint64_t)__rdtscp(&aux);
    if (out_aux) *out_aux = (uint32_t)aux;
    return tsc;
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint32_t lo = 0, hi = 0, aux = 0;
    __asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux));
    if (out_aux) *out_aux = aux;
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#else
    if (out_aux) *out_aux = 0;
    return cpueaxh_platform_now_us() * 1000ULL;
#endif
}

inline uint64_t cpueaxh_host_xgetbv(uint32_t xcr_index) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    return (uint64_t)_xgetbv(xcr_index);
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" : "=a"(lo), "=d"(hi) : "c"(xcr_index));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#else
    (void)xcr_index;
    return 0ULL;
#endif
}

inline bool cpueaxh_host_rdrand64(uint64_t* out_val) {
#if defined(_MSC_VER) && defined(_M_X64)
    unsigned __int64 v = 0;
    const unsigned char ok = _rdrand64_step(&v);
    *out_val = (uint64_t)v;
    return ok != 0;
#elif (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
    uint64_t v = 0;
    unsigned char ok = 0;
    __asm__ __volatile__("rdrand %0; setc %1" : "=r"(v), "=qm"(ok));
    *out_val = v;
    return ok != 0;
#else
    *out_val = 0;
    return false;
#endif
}

inline bool cpueaxh_host_rdrand32(uint32_t* out_val) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned int v = 0;
    const unsigned char ok = _rdrand32_step(&v);
    *out_val = (uint32_t)v;
    return ok != 0;
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint32_t v = 0;
    unsigned char ok = 0;
    __asm__ __volatile__("rdrand %0; setc %1" : "=r"(v), "=qm"(ok));
    *out_val = v;
    return ok != 0;
#else
    *out_val = 0;
    return false;
#endif
}

inline bool cpueaxh_host_rdrand16(uint16_t* out_val) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned short v = 0;
    const unsigned char ok = _rdrand16_step(&v);
    *out_val = (uint16_t)v;
    return ok != 0;
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint16_t v = 0;
    unsigned char ok = 0;
    __asm__ __volatile__("rdrand %0; setc %1" : "=r"(v), "=qm"(ok));
    *out_val = v;
    return ok != 0;
#else
    *out_val = 0;
    return false;
#endif
}

inline bool cpueaxh_host_rdseed64(uint64_t* out_val) {
#if defined(_MSC_VER) && defined(_M_X64)
    unsigned __int64 v = 0;
    for (int tries = 0; tries < 16; ++tries) {
        if (_rdseed64_step(&v) != 0) {
            *out_val = (uint64_t)v;
            return true;
        }
    }
    return cpueaxh_host_rdrand64(out_val);
#elif (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
    uint64_t v = 0;
    unsigned char ok = 0;
    for (int tries = 0; tries < 16; ++tries) {
        __asm__ __volatile__("rdseed %0; setc %1" : "=r"(v), "=qm"(ok));
        if (ok != 0) {
            *out_val = v;
            return true;
        }
    }
    return cpueaxh_host_rdrand64(out_val);
#else
    *out_val = 0;
    return false;
#endif
}

inline bool cpueaxh_host_rdseed32(uint32_t* out_val) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned int v = 0;
    for (int tries = 0; tries < 16; ++tries) {
        if (_rdseed32_step(&v) != 0) {
            *out_val = (uint32_t)v;
            return true;
        }
    }
    return cpueaxh_host_rdrand32(out_val);
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint32_t v = 0;
    unsigned char ok = 0;
    for (int tries = 0; tries < 16; ++tries) {
        __asm__ __volatile__("rdseed %0; setc %1" : "=r"(v), "=qm"(ok));
        if (ok != 0) {
            *out_val = v;
            return true;
        }
    }
    return cpueaxh_host_rdrand32(out_val);
#else
    *out_val = 0;
    return false;
#endif
}

inline bool cpueaxh_host_rdseed16(uint16_t* out_val) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned short v = 0;
    for (int tries = 0; tries < 16; ++tries) {
        if (_rdseed16_step(&v) != 0) {
            *out_val = (uint16_t)v;
            return true;
        }
    }
    return cpueaxh_host_rdrand16(out_val);
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    uint16_t v = 0;
    unsigned char ok = 0;
    for (int tries = 0; tries < 16; ++tries) {
        __asm__ __volatile__("rdseed %0; setc %1" : "=r"(v), "=qm"(ok));
        if (ok != 0) {
            *out_val = v;
            return true;
        }
    }
    return cpueaxh_host_rdrand16(out_val);
#else
    *out_val = 0;
    return false;
#endif
}

// ============================================================================
// Portable Atomic CAS / XOR / BTS / BTR helpers
// ============================================================================

inline uint8_t cpueaxh_atomic_cmpxchg8(volatile void* ptr, uint8_t desired, uint8_t expected) {
#if defined(_MSC_VER)
    return (uint8_t)_InterlockedCompareExchange8((volatile char*)ptr, (char)desired, (char)expected);
#else
    uint8_t exp = expected;
    __atomic_compare_exchange_n((volatile uint8_t*)ptr, &exp, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return exp;
#endif
}

inline uint16_t cpueaxh_atomic_cmpxchg16(volatile void* ptr, uint16_t desired, uint16_t expected) {
#if defined(_MSC_VER)
    return (uint16_t)_InterlockedCompareExchange16((volatile short*)ptr, (short)desired, (short)expected);
#else
    uint16_t exp = expected;
    __atomic_compare_exchange_n((volatile uint16_t*)ptr, &exp, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return exp;
#endif
}

inline uint32_t cpueaxh_atomic_cmpxchg32(volatile void* ptr, uint32_t desired, uint32_t expected) {
#if defined(_MSC_VER)
    return (uint32_t)_InterlockedCompareExchange((volatile long*)ptr, (long)desired, (long)expected);
#else
    uint32_t exp = expected;
    __atomic_compare_exchange_n((volatile uint32_t*)ptr, &exp, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return exp;
#endif
}

inline uint64_t cpueaxh_atomic_cmpxchg64(volatile void* ptr, uint64_t desired, uint64_t expected) {
#if defined(_MSC_VER)
    return (uint64_t)_InterlockedCompareExchange64((volatile long long*)ptr, (long long)desired, (long long)expected);
#else
    uint64_t exp = expected;
    __atomic_compare_exchange_n((volatile uint64_t*)ptr, &exp, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return exp;
#endif
}

inline uint8_t cpueaxh_atomic_xor8(volatile void* ptr, uint8_t mask) {
#if defined(_MSC_VER)
    return (uint8_t)_InterlockedXor8((volatile char*)ptr, (char)mask);
#else
    return __atomic_fetch_xor((volatile uint8_t*)ptr, mask, __ATOMIC_SEQ_CST);
#endif
}

inline uint16_t cpueaxh_atomic_xor16(volatile void* ptr, uint16_t mask) {
#if defined(_MSC_VER)
    return (uint16_t)_InterlockedXor16((volatile short*)ptr, (short)mask);
#else
    return __atomic_fetch_xor((volatile uint16_t*)ptr, mask, __ATOMIC_SEQ_CST);
#endif
}

inline uint32_t cpueaxh_atomic_xor32(volatile void* ptr, uint32_t mask) {
#if defined(_MSC_VER)
    return (uint32_t)_InterlockedXor((volatile long*)ptr, (long)mask);
#else
    return __atomic_fetch_xor((volatile uint32_t*)ptr, mask, __ATOMIC_SEQ_CST);
#endif
}

inline uint64_t cpueaxh_atomic_xor64(volatile void* ptr, uint64_t mask) {
#if defined(_MSC_VER)
    return (uint64_t)_InterlockedXor64((volatile long long*)ptr, (long long)mask);
#else
    return __atomic_fetch_xor((volatile uint64_t*)ptr, mask, __ATOMIC_SEQ_CST);
#endif
}

inline bool cpueaxh_atomic_bts32(volatile void* ptr, uint32_t bit) {
#if defined(_MSC_VER)
    return _interlockedbittestandset((volatile long*)ptr, (long)bit) != 0;
#else
    const uint32_t mask = 1u << bit;
    return (__atomic_fetch_or((volatile uint32_t*)ptr, mask, __ATOMIC_SEQ_CST) & mask) != 0;
#endif
}

inline bool cpueaxh_atomic_btr32(volatile void* ptr, uint32_t bit) {
#if defined(_MSC_VER)
    return _interlockedbittestandreset((volatile long*)ptr, (long)bit) != 0;
#else
    const uint32_t mask = 1u << bit;
    return (__atomic_fetch_and((volatile uint32_t*)ptr, ~mask, __ATOMIC_SEQ_CST) & mask) != 0;
#endif
}

inline bool cpueaxh_atomic_bts64(volatile void* ptr, uint32_t bit) {
#if defined(_MSC_VER) && defined(_M_X64)
    return _interlockedbittestandset64((volatile long long*)ptr, (long long)bit) != 0;
#else
    const uint64_t mask = 1ULL << bit;
    return (__atomic_fetch_or((volatile uint64_t*)ptr, mask, __ATOMIC_SEQ_CST) & mask) != 0;
#endif
}

inline bool cpueaxh_atomic_btr64(volatile void* ptr, uint32_t bit) {
#if defined(_MSC_VER) && defined(_M_X64)
    return _interlockedbittestandreset64((volatile long long*)ptr, (long long)bit) != 0;
#else
    const uint64_t mask = 1ULL << bit;
    return (__atomic_fetch_and((volatile uint64_t*)ptr, ~mask, __ATOMIC_SEQ_CST) & mask) != 0;
#endif
}
