# Cpueaxh

[English](README.md) | [简体中文](README_CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> ![cpueaxh logo](assets/logo.jpg)

`Cpueaxh` 是一个轻量、完全无依赖的 `x86-64` CPU 模拟库，支持直接在当前进程真实内存空间中进行执行模拟。

***该项目仍在积极开发中。目前已支持 64 位 x86-64 与 32 位兼容模式（含 Heaven's Gate 远跳转/返回）、x87 FPU、MMX、SSE 至 SSE4.2、AVX/AVX2/FMA3、AVX-512（F/BW/DQ/VL）、BMI1/BMI2/ADX/AES-NI/VAES/PCLMULQDQ/SHA-NI，以及可选的四级页表与系统模式（已可引导真实 64 位 Linux 内核进入串口 Shell）。欢迎提交 issue 和贡献代码。***

该项目旨在提供：
- 可直接嵌入用户态或内核/驱动侧项目的核心执行引擎。
- 纯 `C ABI` 公共接口。
- 尽可能接近 [Unicorn](https://github.com/unicorn-engine/unicorn) 的 API 风格。
- 同时支持类似 [Unicorn](https://github.com/unicorn-engine/unicorn) 的自管理内存模式 **(guest mode)** 与真实内存空间直接模拟 **(host mode)**。
- 在 host 模式下支持内存补丁覆盖，使模拟 CPU 看到的字节可与底层真实内存不同。
- 通过一层很小的平台适配封装，让同一份核心代码既可用于用户态，也可直接编译进内核驱动，而不需要维护两套核心实现。
- 执行过程不依赖异常处理机制。

### 用户态 host 模式演示

![用户态 host 模式演示](assets/example.png)

### 内核态 host 模式演示

![内核态 host 模式演示](assets/kexample.png)

## 特性概览

### 1. 纯 C ABI
公共头文件位于 [cpueaxh/cpueaxh.hpp](cpueaxh/cpueaxh.hpp)。

所有导出 API 均使用 `cpueaxh_*` 命名，可直接从 C 和 C++ 调用。

### 2. 静态库形式
核心项目 [cpueaxh/cpueaxh.vcxproj](cpueaxh/cpueaxh.vcxproj) 以静态库形式构建，便于集成。

### 3. 三种内存模式
- `CPUEAXH_MEMORY_MODE_GUEST`
  - 需要由用户显式映射内存。
  - 使用方式有意设计为接近 Unicorn。
- `CPUEAXH_MEMORY_MODE_HOST`
  - 直接针对当前进程地址空间执行模拟。
  - 支持补丁覆盖，使 CPU 可看到未实际写回到底层真实内存的补丁字节。
  - 适用于主机侧跟踪、在线函数分析与插桩。
- **页表分页 + 系统模式**（`CPUEAXH_MEMORY_MODE_PAGING` + `cpueaxh_set_system_mode(engine, 1)`）：
  - 可选开启的原生 x86-64 四级硬件页表遍历（PML4/PDPT/PD/PT，支持 4KB/2MB/1GB 大页与 `P/W/U/NX/A/D` 权限位、`CR3`/`INVLPG` TLB 刷新）。
  - 原生特权 CPU 指令（`MOV CRx/DRx`、`RDMSR/WRMSR`、`LGDT/LIDT/LLDT/LTR`、`SWAPGS`、`CLI/STI`、`INVLPG`、`SYSCALL`、`SYSRETQ`、`IRETQ`）与 64 位 IDT + TSS（`RSP0`/`IST`）异常和外部中断投递（`cpueaxh_irq_inject`）。
  - `cpueaxh` 核心严格保持纯粹的 CPU + MMU 定位（零外设、零 OS 耦合，串口/PIC/PIT 等主板外设完全由用户侧通过标准 Escape 回调实现）。

### 4. 基于状态的 CPU 异常
异常状态保存在 CPU 上下文中，可通过以下接口查询：
- `cpueaxh_code_exception()`
- `cpueaxh_error_code_exception()`

当前已建模的异常类型包括：
- `#DE`
- `#GP`
- `#SS`
- `#NP`
- `#UD`
- `#PF`
- `#AC`

### 5. 类 Unicorn 的内存管理语义
Guest 模式内存管理支持：
- `cpueaxh_mem_map()`
- `cpueaxh_mem_map_ptr()`
- `cpueaxh_mem_unmap()`
- `cpueaxh_mem_protect()`
- `cpueaxh_mem_regions()`

当前实现包括：
- 4 KB 页对齐检查
- 支持按区间拆分的 `unmap` 与 `protect`
- 已映射区域枚举
- 区分 `READ/WRITE/FETCH_UNMAPPED` 结果
- 区分 `READ/WRITE/FETCH_PROT` 结果

### 6. CPU 级内存属性
除普通的 `R/W/X` 页权限外，引擎还支持 CPU 可见的页属性：
- `cpueaxh_mem_set_cpu_attrs()`
- `CPUEAXH_MEM_ATTR_USER`

这样在 CPL 与页属性不匹配时，模拟器可以触发正确的页错误，而不是退化成普通访问失败。

### 7. Hook 与 escape 机制
引擎支持基础代码 Hook、类似 Unicorn 的内存访问 Hook，以及指令 escape 处理：
- `cpueaxh_hook_add()` / `cpueaxh_hook_del()`
- `cpueaxh_hook_add_address()`：精确地址 Hook
- `CPUEAXH_HOOK_CODE_PRE` 与 `CPUEAXH_HOOK_CODE_POST`
- `CPUEAXH_HOOK_MEM_READ`、`CPUEAXH_HOOK_MEM_WRITE` 与 `CPUEAXH_HOOK_MEM_FETCH`
- `CPUEAXH_HOOK_MEM_READ_UNMAPPED`、`CPUEAXH_HOOK_MEM_WRITE_UNMAPPED` 与 `CPUEAXH_HOOK_MEM_FETCH_UNMAPPED`
- `CPUEAXH_HOOK_MEM_READ_PROT`、`CPUEAXH_HOOK_MEM_WRITE_PROT` 与 `CPUEAXH_HOOK_MEM_FETCH_PROT`
- `cpueaxh_escape_add()` / `cpueaxh_escape_del()`
- `cpueaxh_host_call()`：将 escape 桥接到原生执行流

内存访问 Hook 现在按 Unicorn 风格拆分语义。成功访问使用 `cpueaxh_cb_hookmem_t`，可观察指令抓取、内存读取、内存写入的地址、大小和值；未映射/权限 Hook 使用 `cpueaxh_cb_hookmem_invalid_t`，回调中可以修复映射或权限，并返回非 `0` 让引擎重试该访问，返回 `0` 则保持原来的失败路径。非法读取与抓取的 `value` 为 `0`，非法写入的 `value` 为尝试写入的值。

escape 的用途，是把模拟器中的特定指令转交给主机侧执行或自定义模拟路径处理。
零拷贝 escape 回调（`cpueaxh_cb_escape_t`）接收 `(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data)`（包含 `address`、`instruction_id`、`length`、`bytes`），并返回 `cpueaxh_escape_action`：
- `CPUEAXH_ESCAPE_ACTION_HANDLED`：指令已处理，自动推进 `RIP`（若回调内主动改写了 `RIP` 则以改写值为准）
- `CPUEAXH_ESCAPE_ACTION_PASSTHROUGH`：透传给下一个匹配的 escape 处理器，或回落至模拟器内置指令语义
- `CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION`：向执行器交付回调中抛出的架构级异常
- `CPUEAXH_ESCAPE_ACTION_STOP`：立即停止模拟且不推进 `RIP`

回调既可以通过 `cpueaxh_reg_read()` / `cpueaxh_reg_write()` 在 `C/C++` 中直接模拟指令，也可以通过 `cpueaxh_host_call(engine, bridge)` 转入原生桥接代码。
当使用 `cpueaxh_host_call()` 时，库会先把模拟上下文中的寄存器、标志位和 SIMD 状态应用到真实 CPU 上下文，再跳入用户提供的原生桥接例程，最后把执行结果机器状态回写到模拟器上下文。
在原生桥接例程中，guest 栈顶会被预先布置一个恢复目标地址，因此桥接例程完成后可以通过 `[rsp]` 中保存的地址跳回模拟流程。
当前示例项目同时展示了这两种方式：`syscall`、`cpuid`、`xgetbv` 使用原生 `asm` 桥；`rdtsc`、`rdtscp`、`rdrand` 等则直接在 `C/C++` 中模拟。

当前 escape 机制可分发的指令类别包括：
- `syscall`, `sysret`, `sysenter`, `sysexit`, `iret`
- `int`, `int1` (`icebp`), `int3`, `hlt`, `ud2`
- `vmcall`, `vmmcall`, `swapgs`, `invd`, `wbinvd`, `invlpg`, `cli`, `sti`, `monitor`, `mwait`
- `cpuid`, `xgetbv`, `xsetbv`, `rdtsc`, `rdtscp`, `rdpmc`, `rdrand`, `rdseed`
- `rdsspd`, `rdsspq`
- `rdmsr`, `wrmsr`, `readcrx`, `writecrx`, `readdrx`, `writedrx`
- 端口 I/O 指令 `in`、`out`、`ins`、`outs`
- 通配类别 `CPUEAXH_ESCAPE_INSN_ANY`

同一指令类别支持按不同地址区间注册多个 escape 回调，按注册顺序链式分发（支持 `PASSTHROUGH` 透传以及在回调中动态增删）。

### 8. 零 JIT BasicBlock 引擎、FastTLB 与内存优化
- **零 JIT / 兼容 HVCI 与内核态**：不申请任何可执行内存或 shellcode，Windows 用户态（`cpueaxh`）、Windows 内核态（`kcpueaxh`）与 Linux/POSIX 用户态共享同一套核心实现。
- **静态 x86-64 Direct-Threaded BasicBlock 引擎**：将热点直链 x86-64 指令编译为紧凑微指令并存入共享 Arena 池，配合块内死标志消除（DFE）、8 组 `CMP/TEST/DEC + JCC` 宏指令融合、正向 `JMP` 超级块合并、汇编内间接跳转直链（`RET`/`JMP r64`/`CALL r64`）、独立 `CODE_PRE` 纯汇编跟踪分发路径（`cpueaxh_trace_exec_asm`）、精确字节区间 SMC 增量失效与高频 SMC 自适应降级，以及带物理页标签的代码缓存和 `MOV CR3` Global-Page TLB 保留。Windows MSVC/WDK（`bb_dispatch.asm`）与 Linux/macOS GCC/Clang x86-64（`bb_dispatch_sysv.hpp`，32 位 PIC/PIE 相对跳转表）默认均启用静态纯汇编 Direct-Threaded 分发器。
- **64 项 Addend FastTLB 与页批量字符串指令**：读/写分离的 64 项 FastTLB（`fast_tlb_r` / `fast_tlb_w`）单次加法直访宿主页，配合 `REP MOVS/STOS` 页批量快路径（保留精确重叠与 SMC 语义）。
- **按 4KB 页延迟分配（Demand-Zero）**：`cpueaxh_mem_map()` 仅在首次写入时按页提交物理内存，`cpueaxh_mem_protect()` / `cpueaxh_mem_unmap()` 拆分区域时直接转移页指针所有权、零 `MEMCPY`。
- **缓存懒分配与档位控制**：`cpueaxh_open()` 空闲占用仅 ~35 KB，首次执行时按需初始化；支持 `CPUEAXH_CACHE_PROFILE_TINY`（~133 KB）/ `DEFAULT`（~427 KB）/ `PERF`（~819 KB）/ `NONE`，可通过 `cpueaxh_cache_trim()` 主动回收缓存、通过 `cpueaxh_mem_stats()` 查询实时内存占用。
- **内核可选 `PagedPool`**：默认使用 `NonPagedPoolNx`，`PASSIVE_LEVEL` 内核场景可定义 `CPUEAXH_KERNEL_PAGED_POOL` 切换至分页池。

### 9. 完整公开的 x86 上下文结构
公共 `cpueaxh_x86_context` 包含：
- GPR、`RIP`、`RFLAGS`
- `XMM`、高位 `YMM`、高位 `ZMM`（AVX-512）与 `opmask`（`k0`-`k7`）
- `MMX`、`MXCSR` 与 x87 FPU 状态
- 段寄存器、`GDTR`/`LDTR`/`IDTR`/`TR`
- 控制/调试/系统 MSR 寄存器（`CR0`/`CR2`/`CR3`/`CR4`/`CR8`、`DR0`-`DR7`、`EFER`/`STAR`/`LSTAR`/`CSTAR`/`SFMASK`/`FS_BASE`/`GS_BASE`/`KERNEL_GS_BASE`）
- `CPL` 与当前异常状态

这对于 host 模式、escape 回调、调试和状态同步都很有用。

## 当前已实现内容

### 核心执行框架
已实现的组件包括：
- 指令抓取、解码与分发
- 通用寄存器读写
- 基础段与特权级状态处理
- 内存读/写/执行权限检查
- 页错误生成与页错误码处理
- Hook 与 escape 分发

### 主要已实现指令组
项目已经在 [cpueaxh/instructions](cpueaxh/instructions) 与 [cpueaxh/cpu](cpueaxh/cpu) 下实现了覆盖广泛的整数、位操作、控制流、字符串、x87、SIMD、密码学与特权指令。

主要覆盖包括：

- 数据传输与 32 位兼容模式
  - `mov`、`movsx`、`movzx`、`movsxd`、`movbe`、`lea`、`xchg`、`xadd`、`cmpxchg`、`cmpxchg8b/16b`
  - 32 位兼容模式（`CPUEAXH_MODE_COMPAT32`）与 Heaven's Gate 远跳转/远返回

- 整数算术、逻辑与位操作
  - `add`、`adc`、`sub`、`sbb`、`imul`、`mul`、`idiv`、`div`、`inc`、`dec`、`neg`、`not`、`and`、`or`、`xor`、`test`、`cmp`
  - `shl`、`shr`、`sar`、`shld`、`shrd`、`rol`、`ror`、`rcl`、`rcr`
  - `bt`、`bts`、`btr`、`btc`、`bsf`、`bsr`、`bswap`、`popcnt`、`lzcnt`、`tzcnt`、`crc32`
  - `BMI1`（`andn`、`bextr`、`blsi`、`blsmsk`、`blsr`）、`BMI2`（`bzhi`、`mulx`、`pdep`、`pext`、`rorx`、`sarx`、`shlx`、`shrx`）、`ADX`（`adcx`、`adox`）

- 控制流、栈与标志位
  - `jmp`、`jcc`、`call`、`ret`、`setcc`、`cmovcc`、`loop`/`loope`/`loopne`、`jrcxz`
  - `push`、`pop`、`pushf`/`popf`、`lahf`/`sahf`、`enter`、`leave`

- 字符串指令
  - `movs`、`stos`、`lods`、`cmps`、`scas`、`rep`/`repe`/`repne`

- x87 FPU 与 MMX
  - 常用 x87 浮点栈、算术、比较与转换指令（`fld`/`fst`/`fstp`、`fadd`/`fsub`/`fmul`/`fdiv`、`fcom`/`fucom`、`fxsave`/`fxrstor`、`fnstcw`/`fldcw`/`fnstsw` 等）
  - `MMX` 整数与转换指令

- SSE / SSE2 / SSE3 / SSSE3 / SSE4.1 / SSE4.2
  - 标量/打包单双精度浮点传输、算术、数学、重排、解包、转换、比较、混合与舍入（`roundss`/`roundsd`/`roundps`/`roundpd`）
  - 字符串比较（`pcmpistrm`、`pcmpistri`、`pcmpestrm`、`pcmpestri`）及整数/点积扩展

- AVX / AVX2 / FMA3 / AVX-512
  - VEX 编码 128/256 位 `AVX` 与 `AVX2` 算术、逻辑、重排、置换、广播、混合、gather 与掩码读写
  - `FMA3` 融合乘加指令
  - EVEX 编码 `AVX-512F/BW/DQ/VL`（512 位 `ZMM0`-`ZMM31` 与 `k0`-`k7` 掩码运算）

- 密码学与哈希扩展
  - `AES-NI` 与 `VAES`（`aesenc`、`aesenclast`、`aesdec`、`aesdeclast`、`aesimc`、`aeskeygenassist` 及 VEX 128/256 位版本）
  - `PCLMULQDQ` / `VPCLMULQDQ`
  - `SHA-NI`（`sha1*`、`sha256*`）

- 系统、计时与特权指令
  - `cpuid`、`rdtsc`、`rdtscp`、`xgetbv`、`rdrand`、`rdseed`
  - `mov crx/drx`、`rdmsr`、`wrmsr`、`lgdt`、`lidt`、`lldt`、`ltr`、`sgdt`、`sidt`、`swapgs`、`cli`、`sti`、`invlpg`、`syscall`、`sysretq`、`iretq`、`hlt`、`in`/`out`/`ins`/`outs`

## 仓库结构

- [cpueaxh](cpueaxh)
  - 核心静态库
- [cpueaxh/cpu](cpueaxh/cpu)
  - CPU 上下文、执行器、内存访问与辅助函数
- [cpueaxh/memory](cpueaxh/memory)
  - 虚拟内存管理器
- [cpueaxh/instructions](cpueaxh/instructions)
  - 指令及指令族实现
- [example](example)
  - 示例程序
- [kcpueaxh](kcpueaxh)
  - 内核态核心静态库
- [kexample](kexample)
  - KMDF 内核使用示例，链接 `kcpueaxh`
- [cpueaxh.sln](cpueaxh.sln)
  - Visual Studio 解决方案

## 公共 API 概览

### 引擎生命周期与模式
- `cpueaxh_open()`（`CPUEAXH_MODE_64`、`CPUEAXH_MODE_COMPAT32`）
- `cpueaxh_close()`
- `cpueaxh_set_memory_mode()`（`CPUEAXH_MEMORY_MODE_GUEST`、`CPUEAXH_MEMORY_MODE_HOST`、`CPUEAXH_MEMORY_MODE_PAGING`）
- `cpueaxh_set_system_mode()`
- `cpueaxh_irq_inject()`

### 内存管理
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

### 寄存器访问
- `cpueaxh_reg_read()`
- `cpueaxh_reg_write()`

### 执行控制
- `cpueaxh_emu_start()`
- `cpueaxh_emu_start_function()`
- `cpueaxh_emu_stop()`

### Hook / escape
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

### 异常查询与注入
- `cpueaxh_code_exception()`
- `cpueaxh_error_code_exception()`
- `cpueaxh_exception_raise()`

## 快速示例

### 1. 创建引擎
```c
cpueaxh_engine* engine = NULL;
cpueaxh_err err = cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &engine);
```

### 2. 在 guest 模式映射代码页
```c
cpueaxh_set_memory_mode(engine, CPUEAXH_MEMORY_MODE_GUEST);
cpueaxh_mem_map(engine, 0x1000, 0x1000, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
cpueaxh_mem_write(engine, 0x1000, code, code_size);
```

### 3. 设置寄存器并开始执行
```c
uint64_t rip = 0x1000;
cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RIP, &rip);
cpueaxh_emu_start(engine, 0x1000, 0, 0, 0);
```

### 4. 查询映射区域
```c
cpueaxh_mem_region* regions = NULL;
uint32_t count = 0;
if (cpueaxh_mem_regions(engine, &regions, &count) == CPUEAXH_ERR_OK) {
    cpueaxh_free(regions);
}
```

## 示例程序

示例位于 [example/main.cpp](example/main.cpp)，当前包括：
- 基础 guest 模式执行示例
- guest pre-hook 示例：打印当前地址和后续 16 字节
- guest post-hook 示例：打印指令执行后的 `RIP`
- guest 精确地址 hook 示例
- guest 内存访问 hook 示例：观察 fetch/read/write
- guest 非法内存恢复示例：恢复 `READ_UNMAPPED` 与 `WRITE_PROT`
- host 模式 `MessageBoxA` 执行示例
- host 模式内存补丁示例
- **页表系统模式与 Linux 虚拟机示例**（`--demo 9` 自包含 Ring 0/3 + 四级页表 + IDT `#PF` + 时钟中断 + UART 自测；`--linux <vmlinux|bzImage> [initramfs.cpio]` 可直接引导真实 64 位 Linux 内核进入交互式串口 Shell）
- 默认 escape 处理器，覆盖 `syscall`、`sysenter`、`int`、`int3`、`cpuid`、`xgetbv`、`rdtsc`、`rdtscp`、`rdrand`、`rdsspd`、`rdsspq`、`hlt`、`in`、`out`

当前示例项目除 Windows / MSVC 工具链外不依赖其他外部库，并使用 MASM 展示原生 escape 桥接样例。

内核示例位于 [kexample/main.cpp](kexample/main.cpp)，展示了如何在 KMDF 非 PnP 驱动中运行 host 模式示例，并通过内核态静态库 [kcpueaxh](kcpueaxh) 复用同一个模拟器核心实现。

## 构建

### Windows（用户态与内核态）
- Visual Studio 2022 / 2026（`v143` / `v145`），x64
- 如需构建 [kcpueaxh](kcpueaxh) 与 [kexample](kexample)，需安装 WDK / KMDF

打开 [cpueaxh.sln](cpueaxh.sln) 并构建解决方案。

### Linux / POSIX（GCC / Clang）
核心库可在 Linux 下原生零依赖编译，无需任何 `<intrin.h>` shim，也无需强制传 `-maes`/`-mfma` 等编译参数：

```bash
g++ -std=c++20 -O2 -Icpueaxh cpueaxh/cpueaxh.cpp cpueaxh/cpueaxh_core.cpp your_app.cpp -o your_app
```

在 Linux/macOS x86-64（GCC/Clang）下会自动启用内置 System V 纯汇编 Direct-Threaded 分发器（`bb_dispatch_sysv.hpp`），无需额外传入 `.S` 文件。

## 性能基准

在 **Intel Core i5-14600KF**（Windows x64，单线程，Release 构建）上使用完全相同的 6 组 x86-64 机器码对 4 个引擎实测对比：

![x86-64 模拟器性能对比](assets/benchmark.png)

| 基准项 | `cpueaxh` (Zero-JIT) | `Unicorn 2.1.4` (TCG JIT) | `Bochs 3.x` (`bochscpu`) | `mwemu 1.0.2` (Rust) |
|---|---:|---:|---:|---:|
| **1. Tight ALU Loop (50M insts)** | **839.0 MIPS** | **2,389.9 MIPS** | 153.9 MIPS | 31.8 MIPS |
| **2. Mem + Stack + Call/Ret (26M insts)** | **370.9 MIPS** | 116.4 MIPS | 111.7 MIPS | 27.1 MIPS |
| **3. Bulk `REP MOVSB` (64 MB)** | **50.23 GB/s** | 0.030 GB/s | 0.087 GB/s | 6.45 GB/s |
| **4. Self-Modifying Code (10K hits)** | **2.76 ms** | 65.59 ms | **2.48 ms** | 4.02 ms |
| **5. Cold-Start Lifecycle (500×)** | **49.2 ms** | 133.2 ms | 289.1 ms | 156.5 ms |
| **6. Code-Hooked Trace (1M insts)** | **210.3 MIPS** | 163.7 MIPS | 138.1 MIPS | 30.2 MIPS |

- 对比零 JIT 解释器（**Bochs 3.x** / **mwemu 1.0.2**）：`cpueaxh` 在纯计算循环上快 **5.5× / 26.4×**，在内存 + 栈 + Call/Ret 负载上快 **3.3× / 13.7×**，冷启动生命周期快 **5.9× / 3.2×**，逐条 Code Hook 跟踪快 **1.5× / 7.0×**。
- 对比 **Unicorn 2.1.4（QEMU TCG JIT）**：纯寄存器紧循环仍是 JIT 占优，但在**内存 + 栈 + Call/Ret**（**3.2×**）、**自修改代码 SMC**（**23.8×**）、**短生命周期冷启动**（**2.7×**）、**逐条 `CODE_PRE` 跟踪**（**1.28×**）及 **`REP MOVSB` 批量拷贝**（**1,674×**）上，零 JIT 的 `cpueaxh` 全面领先，且不申请任何可执行内存、原生兼容内核态与 HVCI。

## 验证与测试

[test](test) 项目内置多套件对抗验证框架，结合真机 x86-64 三路差分测试（真机 Silicon vs 单步解释器 vs BasicBlock+DFE）与 58,752 条基线差分语料（Windows MSVC 下共 **115,062 条用例全通过**，并在 Linux GCC 15 下通过 `ASan + UBSan + LSan` 验证）：
- `isa_boundaries`：符号/进位/溢出/NaN/移位/32位零扩展等架构边界
- `decoder_limits`：15 字节上限、冗余前缀、`LOCK` `#UD` 规则、跨页取指
- `fault_atomicity`：`#PF`/`#DE`/`#GP`/`#UD` 异常回滚原子性与跨页原子指令
- `bb_dfe_adversarial`：真机 vs 单步 vs BB+DFE 三路差分 Fuzzer（支持 `--fuzz-iters=N`）
- `engine_runtime`：自修改代码（SMC）、Hook 状态机、Host+Patch 覆盖、Escape 链式分发、按需提交与 FastTLB 一致性、空页缺页钩子、VAES/VPADDUSB 解码与缓存裁剪

直接运行 `test.exe`（也支持 `--suite=<name> --skip-legacy --fuzz-iters=5000` 按需筛选）。

## 开源协议

本项目采用 [MIT License](LICENSE) 开源。

## 当前项目定位

该项目当前适合作为：
- 面向研究或可直接嵌入的零 JIT `x86-64` 模拟器（支持 Windows 用户态、Windows 内核驱动与 Linux）
- Windows 主机侧分析与插桩核心
- 具有 Unicorn 风格 API 设计、并可选开启四级页表与系统级特权模拟的轻量执行引擎

它不是完整的硬件虚拟化方案，但目前已经具备较完整的用户态与系统级 x86-64 执行、内存权限与页表控制、异常/中断建模以及 host escape 能力。

## 致谢

- [QingChan](https://github.com/QingChan0o0)：感谢其对指令集补全的大量贡献
- [Unicorn](https://github.com/unicorn-engine/unicorn)
- [mwemu](https://github.com/sha0coder/mwemu)

## 项目交流方式

- QQ 群：878316370
- Discord：[Join](https://discord.com/invite/U9AgvZkxQm)
