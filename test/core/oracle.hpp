#pragma once

#include "test_common.hpp"
#include "boundary_values.hpp"

namespace cpueaxh_test_v2 {

// Full-state 256-bit Differential Oracle.
// Executes identical machine-code snippets ending in `RET` (0xC3) on:
//   (1) Real Host CPU via `cpueaxh_test_run_native` (capturing GPR0..15,
//       RFLAGS, MXCSR, XMM0..15, YMM_UPPER0..15, and scratch memory)
//   (2) cpueaxh Guest Mode (full BasicBlock + DFE fast path)
//   (3) Optional cpueaxh Uncached Single-Step mode (`count=1` per call)
class DifferentialOracle {
public:
    static constexpr std::uint64_t kGuestCodeBase  = 0x0000000010000000ULL;
    static constexpr std::uint64_t kGuestDataBase  = 0x0000000020000000ULL;
    static constexpr std::uint64_t kGuestStackBase = 0x0000000030000000ULL;
    static constexpr std::size_t   kCodeSize       = 0x2000;
    static constexpr std::size_t   kDataSize       = 0x2000;
    static constexpr std::size_t   kStackSize      = 0x4000;
    static constexpr std::size_t   kInitRspOff     = 0x3000;

    DifferentialOracle() {
        native_code_  = static_cast<std::uint8_t*>(::VirtualAlloc(nullptr, kCodeSize,  MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        native_data_  = static_cast<std::uint8_t*>(::VirtualAlloc(nullptr, kDataSize,  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        native_stack_ = static_cast<std::uint8_t*>(::VirtualAlloc(nullptr, kStackSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));

        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &fast_eng_) == CPUEAXH_ERR_OK) {
            cpueaxh_set_memory_mode(fast_eng_, CPUEAXH_MEMORY_MODE_GUEST);
            cpueaxh_mem_map(fast_eng_, kGuestCodeBase,  kCodeSize,  CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(fast_eng_, kGuestDataBase,  kDataSize,  CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            cpueaxh_mem_map(fast_eng_, kGuestStackBase, kStackSize, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            cpueaxh_context_read(fast_eng_, &template_ctx_);
        }

        if (cpueaxh_open(CPUEAXH_ARCH_X86, CPUEAXH_MODE_64, &step_eng_) == CPUEAXH_ERR_OK) {
            cpueaxh_set_memory_mode(step_eng_, CPUEAXH_MEMORY_MODE_GUEST);
            cpueaxh_mem_map(step_eng_, kGuestCodeBase,  kCodeSize,  CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE | CPUEAXH_PROT_EXEC);
            cpueaxh_mem_map(step_eng_, kGuestDataBase,  kDataSize,  CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
            cpueaxh_mem_map(step_eng_, kGuestStackBase, kStackSize, CPUEAXH_PROT_READ | CPUEAXH_PROT_WRITE);
        }

        has_avx_ = host_supports_avx_os();
    }

    ~DifferentialOracle() {
        if (fast_eng_) cpueaxh_close(fast_eng_);
        if (step_eng_) cpueaxh_close(step_eng_);
        if (native_code_)  ::VirtualFree(native_code_,  0, MEM_RELEASE);
        if (native_data_)  ::VirtualFree(native_data_,  0, MEM_RELEASE);
        if (native_stack_) ::VirtualFree(native_stack_, 0, MEM_RELEASE);
    }

    bool ready() const {
        return native_code_ && native_data_ && native_stack_ && fast_eng_ && step_eng_;
    }

    bool has_avx() const { return has_avx_; }

    cpueaxh_x86_context make_clean_context(std::uint64_t rflags = kFlagsAllClear) const {
        cpueaxh_x86_context ctx = template_ctx_;
        ctx.rflags = rflags;
        ctx.mxcsr  = 0x1F80u;
        // Pre-fill all 16 YMM upper lanes with non-zero sentinels!
        for (int i = 0; i < 16; ++i) {
            ctx.xmm[i].low  = 0x1111111100000000ULL | static_cast<std::uint64_t>(i);
            ctx.xmm[i].high = 0x2222222200000000ULL | static_cast<std::uint64_t>(i);
            if (has_avx_) {
                ctx.ymm_upper[i].low  = kYmmSentinelLo ^ static_cast<std::uint64_t>(i);
                ctx.ymm_upper[i].high = kYmmSentinelHi ^ static_cast<std::uint64_t>(i);
            }
        }
        return ctx;
    }

    // `reg_is_data_ptr_mask`: bit `r` = 1 means GPR `r` holds an offset relative
    // to DataBase (will be relocated to `native_data_ + offset` on native CPU
    // and `kGuestDataBase + offset` on guest CPU, and normalized back before compare).
    bool verify_snippet(const std::vector<std::uint8_t>& code_with_ret,
                        const cpueaxh_x86_context& init_ctx,
                        std::uint64_t flag_mask,
                        std::uint16_t reg_is_data_ptr_mask,
                        const std::uint8_t* init_data,
                        std::size_t init_data_len,
                        bool three_way_single_step,
                        std::string& out_error)
    {
        if (code_with_ret.empty() || code_with_ret.size() > kCodeSize) {
            out_error = "invalid code size";
            return false;
        }

        // 1) Prepare & run on Real Native CPU.
        std::memset(native_code_, 0xCC, 256);
        std::memcpy(native_code_, code_with_ret.data(), code_with_ret.size());
        std::memset(native_data_, 0, 512);
        if (init_data && init_data_len > 0) {
            std::memcpy(native_data_, init_data, init_data_len);
        }
        std::memset(native_stack_ + kInitRspOff - 256, 0, 512);

        cpueaxh_x86_context native_ctx = init_ctx;
        for (int r = 0; r < 16; ++r) {
            if (reg_is_data_ptr_mask & (1u << r)) {
                native_ctx.regs[r] = reinterpret_cast<std::uint64_t>(native_data_) + init_ctx.regs[r];
            }
        }
        native_ctx.regs[4] = reinterpret_cast<std::uint64_t>(native_stack_) + kInitRspOff;
        native_ctx.rip     = reinterpret_cast<std::uint64_t>(native_code_);

        NativeFaultRecord fault{};
        if (!run_native_captured(&native_ctx, native_code_, code_with_ret.size(), &fault)) {
            std::ostringstream ss;
            ss << "native faulted win_code=" << to_hex32(fault.win_code)
               << " at rip_off=" << (fault.fault_rip - reinterpret_cast<std::uint64_t>(native_code_));
            out_error = ss.str();
            return false;
        }

        // 2) Prepare & run on cpueaxh (Full BasicBlock + DFE).
        cpueaxh_x86_context guest_init = init_ctx;
        for (int r = 0; r < 16; ++r) {
            if (reg_is_data_ptr_mask & (1u << r)) {
                guest_init.regs[r] = kGuestDataBase + init_ctx.regs[r];
            }
        }
        guest_init.regs[4] = kGuestStackBase + kInitRspOff;
        guest_init.rip     = kGuestCodeBase;

        static const std::uint8_t kZero512[512] = {};
        cpueaxh_mem_write(fast_eng_, kGuestDataBase, kZero512, sizeof(kZero512));
        if (init_data && init_data_len > 0) {
            cpueaxh_mem_write(fast_eng_, kGuestDataBase, init_data, init_data_len);
        }
        cpueaxh_mem_write(fast_eng_, kGuestStackBase + kInitRspOff - 256, kZero512, sizeof(kZero512));
        cpueaxh_mem_write(fast_eng_, kGuestCodeBase, code_with_ret.data(), code_with_ret.size());
        cpueaxh_context_write(fast_eng_, &guest_init);

        cpueaxh_err err = cpueaxh_emu_start_function(fast_eng_, kGuestCodeBase, 0, 200000);
        if (err != CPUEAXH_ERR_OK) {
            std::ostringstream ss;
            ss << "guest fast_eng failed err=" << err
               << " exc=" << to_hex32(cpueaxh_code_exception(fast_eng_));
            out_error = ss.str();
            return false;
        }

        cpueaxh_x86_context fast_out{};
        cpueaxh_context_read(fast_eng_, &fast_out);
        std::uint8_t fast_data[512] = {};
        cpueaxh_mem_read(fast_eng_, kGuestDataBase, fast_data, sizeof(fast_data));

        if (!compare_states("fast_bb", fast_out, fast_data, native_ctx, native_data_, flag_mask, out_error)) {
            return false;
        }

        // 3) Optional 3-way verification: Single-step (`count = 1`) mode!
        if (three_way_single_step) {
            cpueaxh_mem_write(step_eng_, kGuestDataBase, kZero512, sizeof(kZero512));
            if (init_data && init_data_len > 0) {
                cpueaxh_mem_write(step_eng_, kGuestDataBase, init_data, init_data_len);
            }
            cpueaxh_mem_write(step_eng_, kGuestStackBase + kInitRspOff - 256, kZero512, sizeof(kZero512));
            cpueaxh_mem_write(step_eng_, kGuestCodeBase, code_with_ret.data(), code_with_ret.size());
            cpueaxh_context_write(step_eng_, &guest_init);

            // Overwrite [RSP] with CPUEAXH_EMU_RETURN_MAGIC and step 1 instruction at a time!
            const std::uint64_t magic = CPUEAXH_EMU_RETURN_MAGIC;
            cpueaxh_mem_write(step_eng_, kGuestStackBase + kInitRspOff, &magic, 8);
            for (std::size_t steps = 0; steps < 200000; ++steps) {
                std::uint64_t cur_rip = 0;
                cpueaxh_reg_read(step_eng_, CPUEAXH_X86_REG_RIP, &cur_rip);
                if (cur_rip == magic) {
                    break;
                }
                cpueaxh_err st = cpueaxh_emu_start(step_eng_, 0, magic, 0, 1);
                if (st != CPUEAXH_ERR_OK) {
                    std::ostringstream ss;
                    ss << "guest step_eng failed at step " << steps << " err=" << st;
                    out_error = ss.str();
                    return false;
                }
            }
            cpueaxh_x86_context step_out{};
            cpueaxh_context_read(step_eng_, &step_out);
            std::uint8_t step_data[512] = {};
            cpueaxh_mem_read(step_eng_, kGuestDataBase, step_data, sizeof(step_data));

            if (!compare_states("single_step", step_out, step_data, native_ctx, native_data_, flag_mask, out_error)) {
                return false;
            }
        }

        return true;
    }

private:
    std::uint64_t normalize_native_ptr(std::uint64_t val) const {
        const std::uint64_t nd = reinterpret_cast<std::uint64_t>(native_data_);
        if (val >= nd && val < nd + kDataSize) {
            return kGuestDataBase + (val - nd);
        }
        const std::uint64_t ns = reinterpret_cast<std::uint64_t>(native_stack_);
        if (val >= ns && val < ns + kStackSize) {
            return kGuestStackBase + (val - ns);
        }
        const std::uint64_t nc = reinterpret_cast<std::uint64_t>(native_code_);
        if (val >= nc && val < nc + kCodeSize) {
            return kGuestCodeBase + (val - nc);
        }
        return val;
    }

    bool compare_states(const char* label,
                        const cpueaxh_x86_context& guest,
                        const std::uint8_t* guest_data,
                        const cpueaxh_x86_context& native,
                        const std::uint8_t* native_data,
                        std::uint64_t flag_mask,
                        std::string& out_error) const
    {
        for (std::size_t r = 0; r < 16; ++r) {
            const std::uint64_t gv = guest.regs[r];
            const std::uint64_t nv = normalize_native_ptr(native.regs[r]);
            if (gv != nv) {
                std::ostringstream ss;
                ss << "[" << label << "] GPR " << gpr_name(r)
                   << " guest=" << to_hex64(gv) << " native=" << to_hex64(nv);
                out_error = ss.str();
                return false;
            }
        }

        const std::uint64_t gf = guest.rflags & flag_mask;
        const std::uint64_t nf = native.rflags & flag_mask;
        if (gf != nf) {
            std::ostringstream ss;
            ss << "[" << label << "] RFLAGS (mask=" << to_hex64(flag_mask) << ") "
               << "guest=" << to_hex64(gf) << " native=" << to_hex64(nf)
               << " diff=" << to_hex64(gf ^ nf);
            out_error = ss.str();
            return false;
        }

        for (std::size_t x = 0; x < 16; ++x) {
            if (guest.xmm[x].low != native.xmm[x].low || guest.xmm[x].high != native.xmm[x].high) {
                std::ostringstream ss;
                ss << "[" << label << "] XMM" << x
                   << " guest={" << to_hex64(guest.xmm[x].high) << ":" << to_hex64(guest.xmm[x].low) << "}"
                   << " native={" << to_hex64(native.xmm[x].high) << ":" << to_hex64(native.xmm[x].low) << "}";
                out_error = ss.str();
                return false;
            }
            if (has_avx_) {
                if (guest.ymm_upper[x].low != native.ymm_upper[x].low ||
                    guest.ymm_upper[x].high != native.ymm_upper[x].high) {
                    std::ostringstream ss;
                    ss << "[" << label << "] YMM_UPPER" << x
                       << " guest={" << to_hex64(guest.ymm_upper[x].high) << ":" << to_hex64(guest.ymm_upper[x].low) << "}"
                       << " native={" << to_hex64(native.ymm_upper[x].high) << ":" << to_hex64(native.ymm_upper[x].low) << "}";
                    out_error = ss.str();
                    return false;
                }
            }
        }

        for (std::size_t i = 0; i < 512; ++i) {
            if (guest_data[i] != native_data[i]) {
                std::ostringstream ss;
                ss << "[" << label << "] data[" << i << "] guest=0x"
                   << std::hex << static_cast<unsigned>(guest_data[i])
                   << " native=0x" << static_cast<unsigned>(native_data[i]);
                out_error = ss.str();
                return false;
            }
        }
        return true;
    }

    cpueaxh_engine*     fast_eng_     = nullptr;
    cpueaxh_engine*     step_eng_     = nullptr;
    cpueaxh_x86_context template_ctx_{};
    std::uint8_t*       native_code_  = nullptr;
    std::uint8_t*       native_data_  = nullptr;
    std::uint8_t*       native_stack_ = nullptr;
    bool                has_avx_      = false;
};

} // namespace cpueaxh_test_v2
