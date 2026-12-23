# Cpueaxh

[English](README.md) | [简体中文](README_CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> ![cpueaxh logo](assets/logo.jpg)

`Cpueaxh` is a lightweight, fully dependency-free `x86-64` CPU emulation library with innovative support for emulating execution directly inside the current process memory space.

***This project is under active development. It currently supports 64-bit x86-64 and 32-bit compatibility mode (including Heaven's Gate transitions), x87 FPU, MMX, SSE through SSE4.2, AVX/AVX2/FMA3, AVX-512 (F/BW/DQ/VL), BMI1/BMI2/ADX/AES-NI/VAES/PCLMULQDQ/SHA-NI, as well as optional 4-level paging and privileged system-mode execution capable of booting a real 64-bit Linux kernel. Issues and contributions are very welcome.***

The project is designed to provide:
- a core execution engine that can be embedded directly in user-mode or kernel/driver-side projects.
- a pure `C ABI` public interface.
- an API style that is as close as practical to [Unicorn](https://github.com/unicorn-engine/unicorn).
- both a [Unicorn](https://github.com/unicorn-engine/unicorn)-like self-managed memory mode **(guest mode)** and direct emulation in real memory space **(host mode)**.
- host-mode memory patching, allowing the emulated CPU to observe bytes different from the underlying real memory.
- a single core codebase that can be built for user mode or compiled directly into a kernel driver through a small platform abstraction layer, without maintaining two copies of the emulator core.
- the library does not depend on exception handling for execution.

### User-mode host-mode demo

![user-mode host-mode demo](assets/example.png)

### Kernel-mode host-mode demo

![kernel-mode host-mode demo](assets/kexample.png)

## Highlights

### 1. Pure C ABI
The public header is [cpueaxh/cpueaxh.hpp](cpueaxh/cpueaxh.hpp).

All exported APIs use the `cpueaxh_*` naming convention and can be called directly from both C and C++.

### 2. Static library form
The core project [cpueaxh/cpueaxh.vcxproj](cpueaxh/cpueaxh.vcxproj) builds as a static library, making integration straightforward.

### 3. Three memory modes
- `CPUEAXH_MEMORY_MODE_GUEST`
  - memory must be mapped explicitly by the user.
  - usage is intentionally close to Unicorn.
- `CPUEAXH_MEMORY_MODE_HOST`
  - emulation runs against the current process address space.
  - supports patch overlays so the CPU can see patched bytes without modifying the underlying real memory.
  - useful for host tracing, live function analysis, and instrumentation.
- **Paging + System Mode** (`CPUEAXH_MEMORY_MODE_PAGING` + `cpueaxh_set_system_mode(engine, 1)`):
  - opt-in architectural x86-64 4-level hardware page table walker (PML4/PDPT/PD/PT, 4 KB / 2 MB / 1 GB pages, `P/W/U/NX/A/D`, `CR3`/`INVLPG` TLB invalidation).
  - native privileged CPU instructions (`MOV CRx/DRx`, `RDMSR/WRMSR`, `LGDT/LIDT/LLDT/LTR`, `SWAPGS`, `CLI/STI`, `INVLPG`, `SYSCALL`, `SYSRETQ`, `IRETQ`) and 64-bit IDT + TSS (`RSP0`/`IST`) exception & external IRQ delivery (`cpueaxh_irq_inject`).
  - strictly pure CPU + MMU in `cpueaxh` core (zero devices or OS hacks; user-side boards wire UART/PIC/PIT via standard Escape callbacks).

### 4. Status-based CPU exceptions
Exception state is stored in the CPU context and can be queried through:
- `cpueaxh_code_exception()`
- `cpueaxh_error_code_exception()`

Currently modeled exception types include:
- `#DE`
- `#GP`
- `#SS`
- `#NP`
- `#UD`
- `#PF`
- `#AC`

### 5. Unicorn-like memory management semantics
Guest-mode memory management supports:
- `cpueaxh_mem_map()`
- `cpueaxh_mem_map_ptr()`
- `cpueaxh_mem_unmap()`
- `cpueaxh_mem_protect()`
- `cpueaxh_mem_regions()`

The current implementation includes:
- 4 KB page alignment checks
- range-splitting `unmap` and `protect`
- mapped region enumeration
- separate `READ/WRITE/FETCH_UNMAPPED` results
- separate `READ/WRITE/FETCH_PROT` results

### 6. CPU-level memory attributes
In addition to normal `R/W/X` page permissions, the engine supports CPU-visible page attributes:
- `cpueaxh_mem_set_cpu_attrs()`
- `CPUEAXH_MEM_ATTR_USER`

This allows the emulator to raise proper page faults when CPL and page attributes do not match, rather than degrading to a generic access failure.

### 7. Hooking and escape mechanism
The engine supports basic code hooks, Unicorn-like memory access hooks, and instruction escape handling:
- `cpueaxh_hook_add()` / `cpueaxh_hook_del()`
- `cpueaxh_hook_add_address()` for exact-address hooks
- `CPUEAXH_HOOK_CODE_PRE` and `CPUEAXH_HOOK_CODE_POST`
- `CPUEAXH_HOOK_MEM_READ`, `CPUEAXH_HOOK_MEM_WRITE`, and `CPUEAXH_HOOK_MEM_FETCH`
- `CPUEAXH_HOOK_MEM_READ_UNMAPPED`, `CPUEAXH_HOOK_MEM_WRITE_UNMAPPED`, and `CPUEAXH_HOOK_MEM_FETCH_UNMAPPED`
- `CPUEAXH_HOOK_MEM_READ_PROT`, `CPUEAXH_HOOK_MEM_WRITE_PROT`, and `CPUEAXH_HOOK_MEM_FETCH_PROT`
- `cpueaxh_escape_add()` / `cpueaxh_escape_del()`
- `cpueaxh_host_call()` for bridging an escape into native execution

Memory-access hooks are range-filterable and follow Unicorn-style split semantics. Successful accesses use `cpueaxh_cb_hookmem_t` and report instruction fetches, memory reads, and memory writes together with address, access size, and value. Invalid accesses use `cpueaxh_cb_hookmem_invalid_t`; the callback may fix the mapping/protection state and return nonzero to retry the access, or return `0` to let emulation fail with the corresponding memory error. For invalid reads and fetches the reported value is `0`, while invalid writes report the attempted write value.

An escape is intended for handing selected instructions off from the emulator to a host-side execution or emulation path.
The zero-copy escape callback (`cpueaxh_cb_escape_t`) receives `(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data)` — containing `address`, `instruction_id`, `length`, and `bytes` — and returns a `cpueaxh_escape_action`:
- `CPUEAXH_ESCAPE_ACTION_HANDLED`: instruction handled; advance `RIP` past the instruction (unless the callback modified `RIP` directly)
- `CPUEAXH_ESCAPE_ACTION_PASSTHROUGH`: fall through to the next matching escape handler or the emulator's built-in instruction semantics
- `CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION`: deliver the architectural exception raised inside the callback
- `CPUEAXH_ESCAPE_ACTION_STOP`: stop emulation immediately without advancing `RIP`

Callbacks may emulate the instruction directly via `cpueaxh_reg_read()` / `cpueaxh_reg_write()` or transfer execution into native code through `cpueaxh_host_call(engine, bridge)`.
When `cpueaxh_host_call()` is used, the library applies the emulated register, flag, and SIMD state to the real CPU context, jumps into the user-provided native bridge routine, and then captures the resulting machine state back into the emulator context.
In the native bridge routine, the top of the guest stack is prepared with a resume target, so the routine can jump back through the address stored at `[rsp]` when native handling is complete.
The current example project demonstrates both styles: native `asm` bridges for `syscall`, `cpuid`, and `xgetbv`, and direct `C/C++` emulation for instructions such as `rdtsc`, `rdtscp`, and `rdrand`.

The escape mechanism currently supports dispatch for these instruction classes:
- `syscall`, `sysret`, `sysenter`, `sysexit`, `iret`
- `int`, `int1` (`icebp`), `int3`, `hlt`, `ud2`
- `vmcall`, `vmmcall`, `swapgs`, `invd`, `wbinvd`, `invlpg`, `cli`, `sti`, `monitor`, `mwait`
- `cpuid`, `xgetbv`, `xsetbv`, `rdtsc`, `rdtscp`, `rdpmc`, `rdrand`, `rdseed`
- `rdsspd`, `rdsspq`
- `rdmsr`, `wrmsr`, `readcrx`, `writecrx`, `readdrx`, `writedrx`
- port I/O instructions `in`, `out`, `ins`, `outs`
- wildcard `CPUEAXH_ESCAPE_INSN_ANY`

Multiple escape callbacks may be registered per instruction class with independent address ranges and are dispatched in registration order (supporting chained `PASSTHROUGH` and dynamic add/delete inside callbacks).

### 8. Zero-JIT BasicBlock engine, FastTLB & memory efficiency
- **Zero-JIT / HVCI & kernel safe**: allocates no executable memory or shellcode; works identically in Windows user mode (`cpueaxh`), Windows kernel mode (`kcpueaxh`), and Linux/POSIX user mode.
- **Static x86-64 direct-threaded BasicBlock engine**: compiles straight-line hot x86-64 sequences into compact micro-ops packed in a shared Arena pool with intra-block Dead-Flag Elimination (DFE), 8 fused `CMP/TEST/DEC + JCC` macro-ops, forward-`JMP` superblock chaining, in-ASM indirect branch chaining (`RET`/`JMP r64`/`CALL r64`), dedicated ASM `CODE_PRE` traced BasicBlock dispatch (`cpueaxh_trace_exec_asm`), byte-range selective SMC invalidation + adaptive high-SMC bypass, and physical-tagged code cache + `MOV CR3` Global-page TLB retention. Uses a static direct-threaded x86-64 assembly dispatcher on both Windows MSVC/WDK (`bb_dispatch.asm`) and Linux/macOS GCC/Clang (`bb_dispatch_sysv.hpp`, 32-bit PIC/PIE-safe relative jump table).
- **64-entry Addend FastTLB & bulk string ops**: register-resident read/write FastTLB (`fast_tlb_r` / `fast_tlb_w`) for single-addend host page access, plus page-bulk `REP MOVS/STOS` acceleration with exact overlap and SMC handling.
- **Demand-zero paged Guest memory**: `cpueaxh_mem_map()` allocates 4 KB pages lazily on first write and transfers page ownership with zero `memcpy` on `cpueaxh_mem_protect()` / `cpueaxh_mem_unmap()` splits.
- **Configurable cache profiles & lazy allocation**: `cpueaxh_open()` stays ~35 KB until first execution; callers can select `CPUEAXH_CACHE_PROFILE_TINY` (~133 KB), `DEFAULT` (~427 KB), `PERF` (~819 KB), or `NONE`, reclaim cache pools via `cpueaxh_cache_trim()`, and inspect live usage with `cpueaxh_mem_stats()`.
- **Optional kernel PagedPool**: define `CPUEAXH_KERNEL_PAGED_POOL` for `PASSIVE_LEVEL` kernel callers (defaults to `NonPagedPoolNx`).

### 9. Full public x86 context structure
The public `cpueaxh_x86_context` includes:
- GPRs, `RIP`, `RFLAGS`
- `XMM`, upper `YMM`, upper `ZMM` (AVX-512), and `opmask` (`k0`-`k7`)
- `MMX`, `MXCSR`, and x87 FPU state
- segment registers, `GDTR`/`LDTR`/`IDTR`/`TR`
- control, debug, and system MSRs (`CR0`/`CR2`/`CR3`/`CR4`/`CR8`, `DR0`-`DR7`, `EFER`/`STAR`/`LSTAR`/`CSTAR`/`SFMASK`/`FS_BASE`/`GS_BASE`/`KERNEL_GS_BASE`)
- `CPL` and current exception state

This is useful for host mode, escape callbacks, debugging, and state synchronization.

## What is implemented

### Core execution framework
Implemented components include:
- instruction fetch, decode, and dispatch
- general-purpose register read/write
- basic segment and privilege state handling
- memory read/write/execute permission checks
- page-fault generation and page-fault error codes
- hook and escape dispatch

### Major implemented instruction groups
The project contains a broad set of integer, bit-manipulation, control-flow, string, x87, SIMD, cryptographic, and privileged x86-64 instructions under [cpueaxh/instructions](cpueaxh/instructions) and [cpueaxh/cpu](cpueaxh/cpu).

Major coverage includes:

- Data movement & 32-bit compatibility
  - `mov`, `movsx`, `movzx`, `movsxd`, `movbe`, `lea`, `xchg`, `xadd`, `cmpxchg`, `cmpxchg8b/16b`
  - 32-bit compatibility mode (`CPUEAXH_MODE_COMPAT32`) and Heaven's Gate far jumps / far returns

- Integer arithmetic, logic & bit manipulation
  - `add`, `adc`, `sub`, `sbb`, `imul`, `mul`, `idiv`, `div`, `inc`, `dec`, `neg`, `not`, `and`, `or`, `xor`, `test`, `cmp`
  - `shl`, `shr`, `sar`, `shld`, `shrd`, `rol`, `ror`, `rcl`, `rcr`
  - `bt`, `bts`, `btr`, `btc`, `bsf`, `bsr`, `bswap`, `popcnt`, `lzcnt`, `tzcnt`, `crc32`
  - `BMI1` (`andn`, `bextr`, `blsi`, `blsmsk`, `blsr`), `BMI2` (`bzhi`, `mulx`, `pdep`, `pext`, `rorx`, `sarx`, `shlx`, `shrx`), `ADX` (`adcx`, `adox`)

- Control flow, stack & flags
  - `jmp`, `jcc`, `call`, `ret`, `setcc`, `cmovcc`, `loop`/`loope`/`loopne`, `jrcxz`
  - `push`, `pop`, `pushf`/`popf`, `lahf`/`sahf`, `enter`, `leave`

- String instructions
  - `movs`, `stos`, `lods`, `cmps`, `scas`, `rep`/`repe`/`repne`

- x87 FPU & MMX
  - common x87 stack/arithmetic/comparison/conversion instructions (`fld`/`fst`/`fstp`, `fadd`/`fsub`/`fmul`/`fdiv`, `fcom`/`fucom`, `fxsave`/`fxrstor`, `fnstcw`/`fldcw`/`fnstsw`, etc.)
  - `MMX` integer and conversion instructions

- SSE / SSE2 / SSE3 / SSSE3 / SSE4.1 / SSE4.2
  - scalar and packed single/double movement, arithmetic, math, shuffle, unpack, convert, compare, blend, and rounding (`roundss`/`roundsd`/`roundps`/`roundpd`)
  - string comparison (`pcmpistrm`, `pcmpistri`, `pcmpestrm`, `pcmpestri`) and integer/dot-product extensions

- AVX / AVX2 / FMA3 / AVX-512
  - VEX-encoded 128-bit and 256-bit `AVX` & `AVX2` arithmetic, logic, shuffle, permute, broadcast, blend, gather, and masked load/store
  - `FMA3` fused multiply-add instructions
  - EVEX-encoded `AVX-512F/BW/DQ/VL` (512-bit `ZMM0`-`ZMM31` and `k0`-`k7` opmask operations)

- Crypto & hash extensions
  - `AES-NI` and `VAES` (`aesenc`, `aesenclast`, `aesdec`, `aesdeclast`, `aesimc`, `aeskeygenassist` and VEX 128/256-bit variants)
  - `PCLMULQDQ` / `VPCLMULQDQ`
  - `SHA-NI` (`sha1*`, `sha256*`)

- System, timing & privileged instructions
  - `cpuid`, `rdtsc`, `rdtscp`, `xgetbv`, `rdrand`, `rdseed`
  - `mov crx/drx`, `rdmsr`, `wrmsr`, `lgdt`, `lidt`, `lldt`, `ltr`, `sgdt`, `sidt`, `swapgs`, `cli`, `sti`, `invlpg`, `syscall`, `sysretq`, `iretq`, `hlt`, `in`/`out`/`ins`/`outs`

## Repository layout

- [cpueaxh](cpueaxh)
  - core static library
- [cpueaxh/cpu](cpueaxh/cpu)
  - CPU context, executor, memory access, and helpers
- [cpueaxh/memory](cpueaxh/memory)
  - virtual memory manager
- [cpueaxh/instructions](cpueaxh/instructions)
  - instruction and instruction-family implementations
- [example](example)
  - example program
- [kcpueaxh](kcpueaxh)
  - kernel-mode static library variant of the core
- [kexample](kexample)
  - KMDF kernel usage sample that links against `kcpueaxh`
- [cpueaxh.sln](cpueaxh.sln)
  - Visual Studio solution

## Public API overview

### Engine lifecycle & modes
- `cpueaxh_open()` (`CPUEAXH_MODE_64`, `CPUEAXH_MODE_COMPAT32`)
- `cpueaxh_close()`
- `cpueaxh_set_memory_mode()` (`CPUEAXH_MEMORY_MODE_GUEST`, `CPUEAXH_MEMORY_MODE_HOST`, `CPUEAXH_MEMORY_MODE_PAGING`)
- `cpueaxh_set_system_mode()`
- `cpueaxh_irq_inject()`

### Memory management
- `cpueaxh_mem_map()`
- `cpueaxh_mem_map_ptr()`
- `cpueaxh_mem_unmap()`
- `cpueaxh_mem_protect()`
- `cpueaxh_mem_set_cpu_attrs()`
- `cpueaxh_mem_regions()`
- `cpueaxh_mem_read()`
- `cpueaxh_mem_write()`
- `cpueaxh_mem_patch_add()`
- `cpueaxh_mem_patch_del()`
- `cpueaxh_free()`

### Register access
- `cpueaxh_reg_read()`
- `cpueaxh_reg_write()`

### Execution control
- `cpueaxh_emu_start()`
- `cpueaxh_emu_start_function()`
- `cpueaxh_emu_stop()`

### Hooking / escape
- `cpueaxh_cb_hookcode_t`
- `cpueaxh_cb_hookmem_t`
- `cpueaxh_cb_hookmem_invalid_t`
- `cpueaxh_hook_add()`
- `cpueaxh_hook_add_address()`
- `cpueaxh_hook_del()`
- `CPUEAXH_HOOK_CODE_PRE`
- `CPUEAXH_HOOK_CODE_POST`
- `CPUEAXH_HOOK_MEM_READ`
- `CPUEAXH_HOOK_MEM_WRITE`
- `CPUEAXH_HOOK_MEM_FETCH`
- `CPUEAXH_HOOK_MEM_READ_UNMAPPED`
- `CPUEAXH_HOOK_MEM_WRITE_UNMAPPED`
- `CPUEAXH_HOOK_MEM_FETCH_UNMAPPED`
- `CPUEAXH_HOOK_MEM_READ_PROT`
- `CPUEAXH_HOOK_MEM_WRITE_PROT`
- `CPUEAXH_HOOK_MEM_FETCH_PROT`
- `cpueaxh_escape_add()`
- `cpueaxh_escape_del()`
- `cpueaxh_host_call()`
- `cpueaxh_set_cache_profile()`
- `cpueaxh_cache_trim()`
- `cpueaxh_mem_stats()`

### Exception query & injection
- `cpueaxh_code_exception()`
- `cpueaxh_error_code_exception()`
- `cpueaxh_exception_raise()`

## Quick example

### 1. Create an engine
```c
cpueaxh_engine* engine = NULL;
cpueaxh_err err = cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &engine);
```

### 2. Map a code page in guest mode
```c
cpueaxh_set_memory_mode(engine, CPUEAXH_MEMORY_MODE_GUEST);
cpueaxh_mem_map(engine, 0x1000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
cpueaxh_mem_write(engine, 0x1000, code, code_size);
```

### 3. Set registers and start execution
```c
uint64_t rip = 0x1000;
cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RIP, &rip);
cpueaxh_emu_start(engine, 0x1000, 0, 0, 0);
```

### 4. Query mapped regions
```c
cpueaxh_mem_region* regions = NULL;
uint32_t count = 0;
if (cpueaxh_mem_regions(engine, &regions, &count) == CPUEAXH_ERR_OK) {
    cpueaxh_free(regions);
}
```

## Example program

The example is located in [example/main.cpp](example/main.cpp) and includes:
- a basic guest-mode execution demo
- a guest pre-hook demo that prints the current address and the next 16 bytes
- a guest post-hook demo that prints the post-instruction `RIP`
- a guest exact-address hook demo
- a guest memory-access hook demo for fetch/read/write events
- a guest invalid-memory recovery demo for `READ_UNMAPPED` and `WRITE_PROT`
- a host-mode `MessageBoxA` execution demo
- a host-mode memory patch demo
- a **Paging + System-Mode & Linux VM demo** (`--demo 9` self-contained Ring 0/3 + 4-level Paging + IDT `#PF` + Timer IRQ + UART self-test, and `--linux <vmlinux|bzImage> [initramfs.cpio]` to boot a real 64-bit Linux kernel into an interactive serial shell)
- default escape handlers covering `syscall`, `sysenter`, `int`, `int3`, `cpuid`, `xgetbv`, `rdtsc`, `rdtscp`, `rdrand`, `rdsspd`, `rdsspq`, `hlt`, `in`, and `out`

The example project currently has no external library dependency beyond the Windows / MSVC toolchain and uses MASM for the native escape bridge samples.

The kernel sample is located in [kexample/main.cpp](kexample/main.cpp). It demonstrates host-mode execution inside a KMDF non-PnP driver and links against the kernel-mode static library [kcpueaxh](kcpueaxh), so the emulator implementation remains shared between user mode and kernel mode.

## Build

### Windows (User Mode & Kernel Mode)
- Visual Studio 2022 / 2026 (`v143` / `v145`), x64
- WDK / KMDF if you want to build [kcpueaxh](kcpueaxh) and [kexample](kexample)

Open [cpueaxh.sln](cpueaxh.sln) and build the solution.

### Linux / POSIX (GCC / Clang)
The core library builds natively on Linux with zero external dependencies, zero `<intrin.h>` shim, and no mandatory `-maes`/`-mfma` compiler flags:

```bash
g++ -std=c++20 -O2 -Icpueaxh cpueaxh/cpueaxh.cpp cpueaxh/cpueaxh_core.cpp your_app.cpp -o your_app
```

On x86-64 Linux/macOS (GCC/Clang), the embedded System V direct-threaded assembly dispatcher (`bb_dispatch_sysv.hpp`) is enabled automatically with no extra `.S` files required.

## Benchmark

Measured on **Intel Core i5-14600KF** (Windows x64, single-threaded, Release builds) running identical x86-64 machine code across all 4 engines:

![x86-64 emulator benchmark](assets/benchmark.png)

| Benchmark | `cpueaxh` (Zero-JIT) | `Unicorn 2.1.4` (TCG JIT) | `Bochs 3.x` (`bochscpu`) | `mwemu 1.0.2` (Rust) |
|---|---:|---:|---:|---:|
| **1. Tight ALU Loop (50M insts)** | **839.0 MIPS** | **2,389.9 MIPS** | 153.9 MIPS | 31.8 MIPS |
| **2. Mem + Stack + Call/Ret (26M insts)** | **370.9 MIPS** | 116.4 MIPS | 111.7 MIPS | 27.1 MIPS |
| **3. Bulk `REP MOVSB` (64 MB)** | **50.23 GB/s** | 0.030 GB/s | 0.087 GB/s | 6.45 GB/s |
| **4. Self-Modifying Code (10K hits)** | **2.76 ms** | 65.59 ms | **2.48 ms** | 4.02 ms |
| **5. Cold-Start Lifecycle (500×)** | **49.2 ms** | 133.2 ms | 289.1 ms | 156.5 ms |
| **6. Code-Hooked Trace (1M insts)** | **210.3 MIPS** | 163.7 MIPS | 138.1 MIPS | 30.2 MIPS |

- Compared with zero-JIT interpreters (**Bochs 3.x** / **mwemu 1.0.2**), `cpueaxh` is **5.5× / 26.4×** faster on tight ALU loops, **3.3× / 13.7×** faster on memory + stack + call/ret workloads, **5.9× / 3.2×** faster on cold-start lifecycle, and **1.5× / 7.0×** faster on per-instruction hooked traces.
- Compared with **Unicorn 2.1.4 (QEMU TCG JIT)**, TCG JIT leads on pure-register tight loops, while zero-JIT `cpueaxh` is **3.2×** faster on memory + stack + call/ret, **23.8×** faster on self-modifying code, **2.7×** faster on cold-start lifecycle, **1.28×** faster on per-instruction `CODE_PRE` traces, and **1,674×** faster on bulk `REP MOVSB` — without allocating any executable memory.

## Verification & testing

The [test](test) project implements a multi-suite adversarial verification framework combining real-silicon 3-way differential testing (native x86-64 CPU vs single-step interpreter vs BasicBlock+DFE) with 58,752 legacy ISA differential cases (**115,062 total test cases** passing on Windows MSVC, plus Linux GCC 15 `ASan + UBSan + LSan` verification on `engine_runtime`):
- `isa_boundaries`: sign/carry/overflow/NaN/shift/zero-extension corner cases
- `decoder_limits`: 15-byte boundary, redundant prefixes, `LOCK` `#UD` rules, cross-page fetch
- `fault_atomicity`: `#PF`/`#DE`/`#GP`/`#UD` rollback atomicity and split-page atomics
- `bb_dfe_adversarial`: 3-way Silicon vs Single-Step vs BB+DFE differential fuzzer (`--fuzz-iters=N`)
- `engine_runtime`: SMC, hook state machine, Host+Patch overlay, Escape chaining, demand-zero & FastTLB coherency, null-page unmapped hooks, VAES/VPADDUSB decode, and cache trim

Run `test.exe` (or filter with `--suite=<name> --skip-legacy --fuzz-iters=5000`).

## License

This project is licensed under the [MIT License](LICENSE).

## Current project position

This project currently fits best as a:
- research-oriented or production-embeddable zero-JIT `x86-64` emulator (Windows user mode, Windows kernel driver, and Linux)
- Windows host analysis and instrumentation core
- lightweight execution engine with Unicorn-like API design and optional 4-level paging / privileged system-mode support

It is not a full hardware virtualization solution, but it already provides broad user-mode and system-mode x86-64 execution, memory permission and page-table control, exception/IRQ modeling, and host escape capabilities.

## Acknowledgements

- [QingChan](https://github.com/QingChan0o0): for major contributions to instruction-set coverage
- [Unicorn](https://github.com/unicorn-engine/unicorn)
- [mwemu](https://github.com/sha0coder/mwemu)

## Community

- QQ Group: 878316370
- Discord: [Join](https://discord.com/invite/U9AgvZkxQm)
