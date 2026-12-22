#pragma once

extern "C" cpueaxh_err cpueaxh_host_call(cpueaxh_engine* engine, cpueaxh_cb_host_bridge_t bridge);
extern "C" void __int2d();
extern "C" void __readcr0_rax();
extern "C" void __readcr2_rax();
extern "C" void __readcr3_rax();
extern "C" void __readcr4_rax();
extern "C" void __readcr8_rax();
extern "C" void __writecr0_rax();
extern "C" void __writecr2_rax();
extern "C" void __writecr3_rax();
extern "C" void __writecr4_rax();
extern "C" void __writecr8_rax();

static bool add_host_escape(cpueaxh_engine* engine, cpueaxh_escape_insn_id instruction_id, cpueaxh_cb_escape_t callback) {
	cpueaxh_escape_handle handle = 0;
	return cpueaxh_escape_add(engine, &handle, instruction_id, callback, nullptr, 0, 0) == CPUEAXH_ERR_OK;
}

static cpueaxh_escape_action rdtsc_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
	UNREFERENCED_PARAMETER(info);
	UNREFERENCED_PARAMETER(user_data);
	const unsigned __int64 tsc = __rdtsc();
	const uint64_t lo = static_cast<uint32_t>(tsc);
	const uint64_t hi = static_cast<uint32_t>(tsc >> 32);
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &lo);
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RDX, &hi);
	return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

static cpueaxh_escape_action rdtscp_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
	UNREFERENCED_PARAMETER(info);
	UNREFERENCED_PARAMETER(user_data);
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

static cpueaxh_escape_action cpuid_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
	UNREFERENCED_PARAMETER(info);
	UNREFERENCED_PARAMETER(user_data);
	uint64_t rax = 0, rcx = 0;
	cpueaxh_reg_read(engine, CPUEAXH_X86_REG_RAX, &rax);
	cpueaxh_reg_read(engine, CPUEAXH_X86_REG_RCX, &rcx);
	int cpu_info[4] = {};
	__cpuidex(cpu_info, static_cast<int>(rax), static_cast<int>(rcx));
	uint64_t r0 = static_cast<uint32_t>(cpu_info[0]);
	uint64_t r1 = static_cast<uint32_t>(cpu_info[1]);
	uint64_t r2 = static_cast<uint32_t>(cpu_info[2]);
	uint64_t r3 = static_cast<uint32_t>(cpu_info[3]);
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &r0);
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RBX, &r1);
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RCX, &r2);
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RDX, &r3);
	return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

static bool decode_mov_crx(const uint8_t* instruction, uint8_t expected_opcode, uint8_t* out_control_register, uint8_t* out_general_register) {
	if (!instruction || !out_control_register || !out_general_register) {
		return false;
	}

	uint8_t rex_prefix = 0;
	uint8_t prefix_length = 0;
	bool has_lock_prefix = false;
	while (prefix_length < 15) {
		const uint8_t byte = instruction[prefix_length];
		if (byte >= 0x40 && byte <= 0x4F) {
			rex_prefix = byte;
			prefix_length++;
			continue;
		}
		if (byte == 0xF0) {
			has_lock_prefix = true;
			prefix_length++;
			continue;
		}
		if (byte == 0x26 || byte == 0x2E || byte == 0x36 || byte == 0x3E ||
			byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67 ||
			byte == 0xF2 || byte == 0xF3) {
			prefix_length++;
			continue;
		}
		break;
	}

	if (has_lock_prefix || instruction[prefix_length] != 0x0F || instruction[prefix_length + 1] != expected_opcode) {
		return false;
	}

	const uint8_t modrm = instruction[prefix_length + 2];
	const uint8_t rex_r = (rex_prefix & 0x04) != 0 ? 1 : 0;
	const uint8_t rex_b = (rex_prefix & 0x01) != 0 ? 1 : 0;
	const uint8_t control_register = (uint8_t)(((modrm >> 3) & 0x07) | (rex_r << 3));
	const uint8_t general_register = (uint8_t)((modrm & 0x07) | (rex_b << 3));

	if ((rex_r != 0 && control_register != 8) ||
		(control_register != 0 && control_register != 2 && control_register != 3 && control_register != 4 && control_register != 8)) {
		return false;
	}

	*out_control_register = control_register;
	*out_general_register = general_register;
	return true;
}

static cpueaxh_cb_host_bridge_t get_readcrx_bridge(uint8_t control_register) {
	switch (control_register) {
	case 0: return __readcr0_rax;
	case 2: return __readcr2_rax;
	case 3: return __readcr3_rax;
	case 4: return __readcr4_rax;
	case 8: return __readcr8_rax;
	default: return nullptr;
	}
}

static cpueaxh_cb_host_bridge_t get_writecrx_bridge(uint8_t control_register) {
	switch (control_register) {
	case 0: return __writecr0_rax;
	case 2: return __writecr2_rax;
	case 3: return __writecr3_rax;
	case 4: return __writecr4_rax;
	case 8: return __writecr8_rax;
	default: return nullptr;
	}
}

static cpueaxh_escape_action readcrx_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
	UNREFERENCED_PARAMETER(user_data);

	if (!engine || !info || !info->instruction) {
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	uint8_t control_register = 0;
	uint8_t destination_register = 0;
	if (!decode_mov_crx(info->instruction, 0x20, &control_register, &destination_register)) {
		cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_UD, 0);
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	cpueaxh_cb_host_bridge_t bridge = get_readcrx_bridge(control_register);
	if (!bridge) {
		cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_UD, 0);
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	uint64_t saved_rax = 0;
	cpueaxh_reg_read(engine, CPUEAXH_X86_REG_RAX, &saved_rax);
	cpueaxh_err err = cpueaxh_host_call(engine, bridge);
	if (err != CPUEAXH_ERR_OK) {
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	uint64_t value = 0;
	cpueaxh_reg_read(engine, CPUEAXH_X86_REG_RAX, &value);
	if (destination_register != CPUEAXH_X86_REG_RAX) {
		cpueaxh_reg_write(engine, destination_register, &value);
		cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &saved_rax);
	}
	return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

static cpueaxh_escape_action writecrx_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
	UNREFERENCED_PARAMETER(user_data);

	if (!engine || !info || !info->instruction) {
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	uint8_t control_register = 0;
	uint8_t source_register = 0;
	if (!decode_mov_crx(info->instruction, 0x22, &control_register, &source_register)) {
		cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_UD, 0);
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	cpueaxh_cb_host_bridge_t bridge = get_writecrx_bridge(control_register);
	if (!bridge) {
		cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_UD, 0);
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	uint64_t saved_rax = 0;
	cpueaxh_reg_read(engine, CPUEAXH_X86_REG_RAX, &saved_rax);
	if (source_register != CPUEAXH_X86_REG_RAX) {
		uint64_t src_val = 0;
		cpueaxh_reg_read(engine, source_register, &src_val);
		cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &src_val);
	}

	cpueaxh_err err = cpueaxh_host_call(engine, bridge);
	if (source_register != CPUEAXH_X86_REG_RAX) {
		cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RAX, &saved_rax);
	}
	return err == CPUEAXH_ERR_OK ? CPUEAXH_ESCAPE_ACTION_HANDLED : CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
}

static cpueaxh_escape_action int_escape_callback(cpueaxh_engine* engine, const cpueaxh_escape_info* info, void* user_data) {
	UNREFERENCED_PARAMETER(user_data);

	if (!engine || !info || !info->instruction) {
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	if (info->instruction[0] != 0xCD || info->instruction[1] != 0x2D) {
		cpueaxh_exception_raise(engine, CPUEAXH_EXCEPTION_UD, 0);
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}

	cpueaxh_err err = cpueaxh_host_call(engine, __int2d);
	if (err != CPUEAXH_ERR_OK) {
		return CPUEAXH_ESCAPE_ACTION_RAISE_EXCEPTION;
	}
	uint64_t rip = info->address + 3;
	cpueaxh_reg_write(engine, CPUEAXH_X86_REG_RIP, &rip);
	return CPUEAXH_ESCAPE_ACTION_HANDLED;
}

static bool register_default_host_escapes(cpueaxh_engine* engine) {
	return add_host_escape(engine, CPUEAXH_ESCAPE_INSN_CPUID, cpuid_escape_callback)
		&& add_host_escape(engine, CPUEAXH_ESCAPE_INSN_RDTSC, rdtsc_escape_callback)
		&& add_host_escape(engine, CPUEAXH_ESCAPE_INSN_RDTSCP, rdtscp_escape_callback)
		&& add_host_escape(engine, CPUEAXH_ESCAPE_INSN_READCRX, readcrx_escape_callback)
		&& add_host_escape(engine, CPUEAXH_ESCAPE_INSN_WRITECRX, writecrx_escape_callback)
		&& add_host_escape(engine, CPUEAXH_ESCAPE_INSN_INT, int_escape_callback);
}
