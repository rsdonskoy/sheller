#include "intercept.h"

#include "alloc_space.h"
#include "diag_trace.h"
#include "dll_loader.h"
#include "engine_hooks.h"
#include "intercept_span_dispatch.h"

#include "../loader/imports.h"
#include "../loader/loader.h"
#include "../syscalls/win32_nt_equivalence.h"

namespace sheller::engine {
namespace {

std::uint32_t protect_to_perms(std::uint32_t protect)
{
    switch (protect & 0xFF) {
    case 0x02:
        return UC_PROT_READ;
    case 0x04:
    case 0x08:
        return UC_PROT_READ | UC_PROT_WRITE;
    case 0x10:
        return UC_PROT_EXEC;
    case 0x20:
        return UC_PROT_READ | UC_PROT_EXEC;
    case 0x40:
    case 0x80:
        return UC_PROT_ALL;
    default:
        return UC_PROT_ALL;
    }
}

// Intercept argument fetch: x64 fastcall reads the call registers; x86
// stdcall reads the stack slots above the return address.
std::uint64_t intercept_arg(const SyscallRunState& state, const std::size_t index)
{
    if (state.guest_mode == GuestMode::kX86) {
        return read_guest_u32(state.uc, read_rsp(state.uc) + 4 + 4 * index);
    }
    constexpr uc_x86_reg kArgRegs[4]{UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9};
    std::uint64_t value = 0;
    if (index < 4) {
        uc_reg_read(state.uc, kArgRegs[index], &value);
    } else {
        // x64 fastcall spills arguments 5+ onto the caller's stack above
        // the 32-byte shadow space. The code hook fires at the entry's
        // FIRST instruction with the return address already pushed, so
        // rsp = entry_rsp - 8: slot i (0-based) sits at rsp + 8 + 0x20 +
        // 8*(i-4). uc_mem_read failure leaves 0 (deterministic).
        const auto slot = read_rsp(state.uc) + 0x28 + 8 * (index - 4);
        static_cast<void>(uc_mem_read(state.uc, slot, &value, sizeof value));
    }
    return value;
}

// Guest UTF-16 at va -> UTF-8 at the capture point (pinned conversion in
// the contract codec; NUL-terminated, capped by the parameter record cap).
std::string read_guest_wstring_utf8(SyscallRunState& state, const std::uint64_t va);
std::string read_guest_cstring(SyscallRunState& state, std::uint64_t va);

std::string read_guest_wstring_utf8(SyscallRunState& state, const std::uint64_t va)
{
    std::vector<std::uint8_t> raw;
    for (std::size_t i = 0; i < 260; ++i) {
        std::uint16_t c = 0;
        if (uc_mem_read(state.uc, va + 2 * i, &c, sizeof c) != UC_ERR_OK || c == 0) {
            break;
        }
        raw.push_back(static_cast<std::uint8_t>(c & 0xFF));
        raw.push_back(static_cast<std::uint8_t>(c >> 8));
    }
    std::string out;
    static_cast<void>(convert_utf16le_to_utf8(raw, out, kParamStrMaxBytes));
    return out;
}

std::string read_guest_cstring(SyscallRunState& state, std::uint64_t va)
{
    std::string out;
    for (std::size_t i = 0; i < 260; ++i) {
        char c = 0;
        if (uc_mem_read(state.uc, va + i, &c, 1) != UC_ERR_OK || c == 0) {
            break;
        }
        out.push_back(c);
    }
    return out;
}

// -- registry family --------------------------------

// Registry handles live in their own value range, away from the file and
// section handle ranges so a sample's cross-probing cannot alias them.
constexpr std::uint64_t kRegHandleBase = 0x5245470000000000ULL;

// Predefined root HKEY values (winreg.h): fold to stable small integers for
// the key table. Values outside the table are treated as their own custom
// root (fake-root probes from hostile samples answer normally).
std::uint32_t fold_registry_root(const std::uint64_t hkey)
{
    switch (static_cast<std::uint32_t>(hkey)) {
    case 0x80000000u:
        return 1; // HKEY_CLASSES_ROOT
    case 0x80000001u:
        return 2; // HKEY_CURRENT_USER
    case 0x80000002u:
        return 3; // HKEY_LOCAL_MACHINE
    case 0x80000003u:
        return 4; // HKEY_USERS
    case 0x80000005u:
        return 5; // HKEY_CURRENT_CONFIG
    default:
        return static_cast<std::uint32_t>(hkey) | 0x80000000u; // custom root
    }
}

// RegOpenKeyExA/W(hKey, lpSubKey, ulOptions, samDesired, phkResult):
// deterministic handle derived from (root, subkey); same key reopens to the
// same handle. phkResult receives the handle (ERROR_SUCCESS=0).
void intercept_reg_open(SyscallRunState& state, const bool wide)
{
    const auto root = fold_registry_root(intercept_arg(state, 0));
    const auto name_va = intercept_arg(state, 1);
    std::string subkey;
    if (wide) {
        std::string utf8;
        std::vector<std::uint8_t> raw;
        for (std::size_t i = 0; i < 260; ++i) {
            std::uint16_t c = 0;
            if (uc_mem_read(state.uc, name_va + 2 * i, &c, sizeof c) != UC_ERR_OK || c == 0) {
                break;
            }
            raw.push_back(static_cast<std::uint8_t>(c & 0xFF));
            raw.push_back(static_cast<std::uint8_t>(c >> 8));
        }
        static_cast<void>(convert_utf16le_to_utf8(raw, utf8, kParamStrMaxBytes));
        subkey = fold_name(utf8);
    } else {
        subkey = fold_name(read_guest_cstring(state, name_va));
    }
    const auto out_ptr = intercept_arg(state, 4);
    auto& table = state.registry_keys;
    const auto key = std::make_pair(root, subkey);
    const auto it = table.find(key);
    std::uint64_t handle = 0;
    if (it != table.end()) {
        handle = it->second; // reopen: same key, same handle
    } else {
        handle = kRegHandleBase + table.size();
        table.emplace(key, handle);
    }
    if (state.guest_mode == GuestMode::kX86) {
        const auto handle32 = static_cast<std::uint32_t>(handle);
        static_cast<void>(uc_mem_write(state.uc, out_ptr, &handle32, sizeof handle32));
    } else {
        static_cast<void>(uc_mem_write(state.uc, out_ptr, &handle, sizeof handle));
    }
    intercept_return(state, 0, state.guest_mode == GuestMode::kX86 ? 20 : 0);
}

// RegQueryValueExA/W(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData):
// the honest value-missing answer - ERROR_FILE_NOT_FOUND (2), type and
// length outputs zeroed - so the sample takes its "value absent" branch
// (the same design as the packed route's DLL-probe OBJECT_NAME_NOT_FOUND).
void intercept_reg_query(SyscallRunState& state)
{
    const auto type_ptr = intercept_arg(state, 3);
    const auto len_ptr = intercept_arg(state, 5);
    const auto zero32 = std::uint32_t{0};
    const auto handle = intercept_arg(state, 0);
    const bool valid = [&state, handle] {
        for (const auto& [key, value] : state.registry_keys) {
            if (value == handle) {
                return true;
            }
        }
        return false;
    }();
    if (type_ptr != 0) {
        static_cast<void>(uc_mem_write(state.uc, type_ptr, &zero32, sizeof zero32));
    }
    if (len_ptr != 0) {
        static_cast<void>(uc_mem_write(state.uc, len_ptr, &zero32, sizeof zero32));
    }
    const auto retval = valid ? 2u : 6u; // ERROR_FILE_NOT_FOUND / INVALID_HANDLE
    intercept_return(state, retval, state.guest_mode == GuestMode::kX86 ? 24 : 0);
}

// RegCloseKey(hKey): drops the table entry; stale handles answer
// INVALID_HANDLE on the next use.
void intercept_reg_close(SyscallRunState& state)
{
    const auto handle = intercept_arg(state, 0);
    for (auto it = state.registry_keys.begin(); it != state.registry_keys.end(); ++it) {
        if (it->second == handle) {
            state.registry_keys.erase(it);
            intercept_return(state, 0, state.guest_mode == GuestMode::kX86 ? 4 : 0);
            return;
        }
    }
    intercept_return(state, 6, state.guest_mode == GuestMode::kX86 ? 4 : 0); // INVALID_HANDLE
}

void intercept_virtual_alloc(SyscallRunState& state)
{
    // (process, size, type, protect)
    const auto size = intercept_arg(state, 1);
    const auto protect = intercept_arg(state, 3);
    const auto aligned = (size + 0xFFF) & ~0xFFFULL;
    const auto& layout = layout_for(state.guest_mode);
    std::uint64_t base = 0;
    if (state.guest_mode == GuestMode::kX86) {
        // Full-span first-fit over the live mapping: the x86 space is shared
        // with the snapshot's captured regions, so the bump cursor alone can
        // land on occupied pages. The cursor is the floor and only advances
        // on a real commit.
        const auto reserved = standard_reserved_spans(state.wow64_stub_page);
        const auto span = find_free_alloc_span(state.uc, state.valloc_cursor, aligned,
                                               layout.alloc_end, reserved);
        if (!span.has_value()) {
            intercept_return(state, 0, 16); // NULL: out of the deterministic range
            return;
        }
        base = *span;
        if (uc_mem_map(state.uc, base, static_cast<std::size_t>(aligned),
                       protect_to_perms(static_cast<std::uint32_t>(protect))) != UC_ERR_OK) {
            intercept_return(state, 0, 16); // map refused: no record, no cursor move
            return;
        }
        state.valloc_cursor = base + aligned;
    } else {
        if (aligned == 0 || state.valloc_cursor + aligned > layout.alloc_end) {
            intercept_return(state, 0, 16); // NULL: out of the deterministic range
            return;
        }
        base = state.valloc_cursor;
        state.valloc_cursor += aligned;
        static_cast<void>(uc_mem_map(state.uc, base, static_cast<std::size_t>(aligned),
                                     protect_to_perms(static_cast<std::uint32_t>(protect))));
    }
    if (state.write_ledger != nullptr) {
        state.write_ledger->add_region(base, aligned, static_cast<std::uint32_t>(protect) & 0xFF,
                                       kMemPrivate);
    }
    // Issuer attribution (direct-issuance, symmetric with the syscall
    // route's alloc seam): the bounded stack scan classifies the allocation -
    // sample territory gets the full event surface, system-issued machinery
    // (CRT startup heaps) maps event-silently.
    const bool x64 = state.guest_mode == GuestMode::kX64;
    const bool sample_issued =
        stack_carries_sample_frame(state.uc, read_rsp(state.uc), x64, state.region_map, state);
    if (state.region_map != nullptr) {
        state.region_map->register_region(base, aligned, static_cast<std::uint32_t>(protect) & 0xFF,
                                          kMemPrivate, sample_issued);
    }
    diag::emit(sheller::log::level::kDebug, diag::alloc_on(),
               "[alloc] route=virtualalloc base=0x{:x} size=0x{:x} prot=0x{:x} sample={}", base,
               aligned, protect & 0xFF, sample_issued);
    intercept_return(state, base, 16);
}

void intercept_virtual_protect(SyscallRunState& state)
{
    // (process, page_bytes, new_protect, old_ptr)
    const auto address = intercept_arg(state, 0);
    const auto size = intercept_arg(state, 1);
    const auto protect = intercept_arg(state, 2);
    const auto old_ptr = intercept_arg(state, 3);
    const auto aligned_base = address & ~0xFFFULL;
    const auto aligned_size = (size + 0xFFF) & ~0xFFFULL;
    const auto requested = static_cast<std::uint32_t>(protect);
    // Unicorn refuses a span that is not fully mapped; the real kernel
    // answers FALSE for the same request, so no ledger or query state may be
    // updated on a refused flip.
    const bool applied =
        aligned_size != 0 &&
        uc_mem_protect(state.uc, aligned_base, static_cast<std::size_t>(aligned_size),
                       protect_to_perms(requested)) == UC_ERR_OK;
    // Symmetric with the syscall route's protect consumption: the covered
    // interval is carved at page granularity in the attribution map, and only
    // when the permission change actually landed.
    if (applied && state.region_map != nullptr) {
        state.region_map->apply_protection(aligned_base, aligned_size, requested & 0xFF);
    }
    // The engine-owned query record follows a successful flip that covers it,
    // keeping the identity and origin the range was registered with. The
    // unmasked request is recorded so a PAGE_GUARD request still answers "not
    // writable" (a guard page never takes a guest store).
    if (applied && state.seh_region_registered && state.write_ledger != nullptr) {
        state.write_ledger->set_engine_protection(aligned_base, aligned_size, requested);
    }
    // The behavior fact rides the issuer (direct-issuance): a system module
    // protecting its own memory is infrastructure and stays event-silent.
    const bool x64_protect = state.guest_mode == GuestMode::kX64;
    const bool protect_sample_issued = stack_carries_sample_frame(
        state.uc, read_rsp(state.uc), x64_protect, state.region_map, state);
    // the protection flip is the behavior layer's RWX signal source
    if (state.behavior_sink && protect_sample_issued) {
        BehaviorFact fact;
        fact.kind = BehaviorFact::Kind::kProtect;
        fact.pc = 0;
        fact.addr = aligned_base;
        fact.aux = aligned_size;
        fact.size = static_cast<std::uint32_t>(protect);
        state.behavior_sink(fact);
    }
    if (old_ptr != 0) {
        const auto old_protect = static_cast<std::uint32_t>(protect);
        uc_mem_write(state.uc, old_ptr, &old_protect, sizeof old_protect);
    }
    intercept_return(state, 1, 16); // TRUE
}

// Resident-module lookup by folded name (API-set reduction first, then the
// module table). Pure: no load side effects. Shared by the load and handle
// queries. The API-set reduction follows the run's explicit context — the
// prefix rules in the synthetic routes, the directory map in directory mode
// (no fallback); an api-set name the map does not cover reduces to nothing.
std::uint64_t resident_module_base(const SyscallRunState& state, const std::string& folded)
{
    for (const auto& record : state.loader_modules) {
        if (fold_name(std::string_view(record.name.data())) == folded) {
            return record.base;
        }
    }
    if (state.directory_mode) {
        if (state.api_set_ctx.mode == loader::ApiSetContext::Mode::kDirectoryMap &&
            state.api_set_ctx.directory_map != nullptr) {
            auto contract = folded;
            if (contract.size() > 4 && contract.compare(contract.size() - 4, 4, ".dll") == 0) {
                contract.resize(contract.size() - 4);
            }
            if (contract.rfind("api-ms-", 0) != 0 && contract.rfind("ext-ms-", 0) != 0) {
                return 0;
            }
            const auto host = state.api_set_ctx.directory_map->host_for(contract, {});
            if (!host.has_value()) {
                return 0;
            }
            const auto host_folded = fold_name(*host);
            for (const auto& record : state.loader_modules) {
                if (fold_name(std::string_view(record.name.data())) == host_folded) {
                    return record.base;
                }
            }
        }
        return 0;
    }
    // API-set request: reduce to the host module (API Set Schema pre-pass,
    // loader::api_set_host) - the set has no image of its own, and the real
    // loader answers with the host module's base.
    if (const auto host = loader::api_set_host(folded); !host.empty()) {
        for (const auto& record : state.loader_modules) {
            if (fold_name(std::string_view(record.name.data())) == host) {
                return record.base;
            }
        }
    }
    return 0;
}

void intercept_load_library(SyscallRunState& state, const bool wide)
{
    const auto name_va = intercept_arg(state, 0);
    std::string name;
    if (wide) {
        for (std::size_t i = 0; i < 260; ++i) {
            std::uint16_t c = 0;
            uc_mem_read(state.uc, name_va + 2 * i, &c, sizeof c);
            if (c == 0) {
                break;
            }
            name.push_back(static_cast<char>(c));
        }
    } else {
        name = read_guest_cstring(state, name_va);
    }
    const auto folded = fold_name(name);

    // Dispatch order: resident modules (with API-set reduction) first; the
    // pending module second (synthetic load - the DLL-input route); a miss
    // answers 0 (DLL_NOT_FOUND family).
    const auto resident = resident_module_base(state, folded);
    if (resident != 0) {
        intercept_return(state, resident, 4);
        return;
    }
    if (state.pending_module != nullptr && folded == fold_name(state.pending_module->name)) {
        // Record the caller's resume site before the frames take over the
        // stack; the continuation slot finishes this call. call_base is the
        // aligned stack base every synthetic frame (TLS/DllMain) builds
        // from, so a callback's stack use cannot leak into the next frame.
        std::uint64_t rsp = read_rsp(state.uc);
        std::uint64_t ret = 0;
        uc_mem_read(state.uc, rsp, &ret, sizeof ret);
        state.dll_load.caller_rip = ret;
        state.dll_load.caller_rsp = rsp + 8;
        state.dll_load.call_base_rsp = state.dll_load.caller_rsp;
        if (state.dll_load.active) {
            // Repeat request: same base, no re-entry - answer directly.
            intercept_return(state, state.dll_load.base, 4);
            return;
        }
        if (const auto failure = synthesize_pending_load(state)) {
            // Construction failure: answer NULL, name the reason in the log
            // channel only - the guest sees a plain load failure.
            state.dll_load = {};
            intercept_return(state, 0, 4);
            return;
        }
        // Frames armed: hand the leg over (the resume slot completes the
        // answer with the handle or NULL after DllMain).
        state.api_resume = true;
        uc_emu_stop(state.uc);
        return;
    }
    intercept_return(state, 0, 4);
}

void intercept_get_module_handle(SyscallRunState& state, const bool wide)
{
    // Pure query: resident modules only. A not-yet-loaded pending module
    // does NOT materialize here (no mapping, no TLS, no DllMain) - that is
    // the whole point of splitting this from the load path.
    const auto name_va = intercept_arg(state, 0);
    std::string name;
    if (wide) {
        for (std::size_t i = 0; i < 260; ++i) {
            std::uint16_t c = 0;
            uc_mem_read(state.uc, name_va + 2 * i, &c, sizeof c);
            if (c == 0) {
                break;
            }
            name.push_back(static_cast<char>(c));
        }
    } else {
        name = read_guest_cstring(state, name_va);
    }
    intercept_return(state, resident_module_base(state, fold_name(name)), 4);
}

void intercept_get_proc_address(SyscallRunState& state)
{
    // (module, proc_name)
    const auto module_base = intercept_arg(state, 0);
    const auto name_va = intercept_arg(state, 1);
    const auto function_name = read_guest_cstring(state, name_va);
    std::uint64_t va = 0;
    for (const auto& entry : state.loader_exports) {
        if (entry.module_base == module_base && entry.name == function_name) {
            va = entry.function_va;
            break;
        }
    }
    intercept_return(state, va, 8);
}

void intercept_exit_process(SyscallRunState& state)
{
    const auto code = intercept_arg(state, 0);
    state.terminated = true;
    state.exit_code = static_cast<std::uint32_t>(code);
    uc_emu_stop(state.uc);
}

// DllMain-support family (DLL-input route). DisableThreadLibraryCalls is
// answered TRUE: thread events were never delivered, so "disabling" them
// changes nothing. GetStdHandle answers stable pseudo-handles; the write
// path does not read the handle (the single-sink contract), so the value
// only needs to be non-zero and distinct per standard stream.
void intercept_disable_thread_library_calls(SyscallRunState& state)
{
    intercept_return(state, 1, 4); // TRUE
}

void intercept_get_std_handle(SyscallRunState& state)
{
    // STD_INPUT_HANDLE (-10) / STD_OUTPUT_HANDLE (-11) / STD_ERROR_HANDLE (-12)
    constexpr std::uint64_t kStdPseudoBase = 0x5A1200000ULL;
    const auto which = static_cast<std::int64_t>(intercept_arg(state, 0));
    std::uint64_t handle = kStdPseudoBase;
    if (which == -11) {
        handle = kStdPseudoBase + 1;
    } else if (which == -12) {
        handle = kStdPseudoBase + 2;
    }
    intercept_return(state, handle, 4);
}

// strlen(s): the honest length of the NUL-terminated guest string, walked
// byte by byte (a failed read ends the walk - unmapped memory reads as if
// the string ended there). Capped to keep a hostile unterminated buffer
// from spinning the hook; cdecl cleans its own frame on both bitnesses.
void intercept_strlen(SyscallRunState& state)
{
    constexpr std::uint64_t kStrlenCap = 1ULL << 20;
    const auto va = intercept_arg(state, 0);
    std::uint64_t length = 0;
    if (va != 0) {
        while (length < kStrlenCap) {
            std::uint8_t byte = 0;
            if (uc_mem_read(state.uc, va + length, &byte, sizeof byte) != UC_ERR_OK || byte == 0) {
                break;
            }
            ++length;
        }
    }
    intercept_return(state, length, 0);
}

// ntdll!RtlImageNtHeader(Base) / RtlImageNtHeaderEx(flags, base, headers**):
// a pure parse of the mapped image - MZ at the base, e_lfanew at +0x3C,
// "PE\0\0" at base+e_lfanew - answered from guest memory. Directory-mode
// init legs call the pair (kernel32's process attach walks the image
// header); the derived ntdll bodies are trap-classified. Ex reports through
// the out-pointer and answers the NTSTATUS; the wrapper answers the pointer
// directly (NULL when the base does not parse).
void intercept_rtl_image_nt_header(SyscallRunState& state, const bool ex)
{
    constexpr std::uint16_t kMzMagic = 0x5A4D;
    constexpr std::uint32_t kPeMagic = 0x00004550;
    constexpr std::uint64_t kStatusInvalidParameter = 0xC000000D;
    constexpr std::size_t kELfanewOffset = 0x3C;
    std::uint64_t flags = 0;
    std::uint64_t base = 0;
    std::uint64_t out = 0;
    if (ex) {
        flags = intercept_arg(state, 0);
        base = intercept_arg(state, 1);
        out = intercept_arg(state, 2);
    } else {
        base = intercept_arg(state, 0);
    }
    std::uint64_t headers = 0;
    std::uint16_t mz = 0;
    if (base != 0 && uc_mem_read(state.uc, base, &mz, sizeof mz) == UC_ERR_OK && mz == kMzMagic) {
        std::uint32_t e_lfanew = 0;
        if (uc_mem_read(state.uc, base + kELfanewOffset, &e_lfanew, sizeof e_lfanew) == UC_ERR_OK &&
            e_lfanew != 0) {
            std::uint32_t pe = 0;
            if (uc_mem_read(state.uc, base + e_lfanew, &pe, sizeof pe) == UC_ERR_OK &&
                pe == kPeMagic) {
                headers = base + e_lfanew;
            }
        }
    }
    if (ex) {
        if (flags != 0) {
            intercept_return(state, kStatusInvalidParameter, 12);
            return;
        }
        if (state.guest_mode == GuestMode::kX86) {
            const auto value = static_cast<std::uint32_t>(headers);
            uc_mem_write(state.uc, out, &value, sizeof value);
        } else {
            uc_mem_write(state.uc, out, &headers, sizeof headers);
        }
        intercept_return(state, 0, 12); // STATUS_SUCCESS
        return;
    }
    intercept_return(state, headers, 4);
}

// ntdll!RtlQueryPerformanceCounter(PLARGE_INTEGER) / RtlQueryPerformance
// Frequency(PLARGE_INTEGER): the export spellings of the QPC face the
// syscall policy already answers from the virtual clock - the same pure
// function of the block count, so both spellings agree. Directory-mode init
// legs call the pair (the CRT's timing init). TRUE on the write; FALSE when
// the caller's pointer is unwritable.
void intercept_rtl_query_performance_counter(SyscallRunState& state)
{
    const auto counter_ptr = intercept_arg(state, 0);
    std::uint64_t retval = 1; // TRUE
    if (counter_ptr != 0) {
        const std::uint64_t counter =
            state.clock.base_qpc + state.clock.qpc_per_block * state.blocks;
        if (uc_mem_write(state.uc, counter_ptr, &counter, sizeof counter) != UC_ERR_OK) {
            retval = 0;
        }
    }
    intercept_return(state, retval, 4);
}

void intercept_rtl_query_performance_frequency(SyscallRunState& state)
{
    const auto frequency_ptr = intercept_arg(state, 0);
    std::uint64_t retval = 1; // TRUE
    if (frequency_ptr != 0) {
        const std::uint64_t frequency = state.clock.qpc_frequency;
        if (uc_mem_write(state.uc, frequency_ptr, &frequency, sizeof frequency) != UC_ERR_OK) {
            retval = 0;
        }
    }
    intercept_return(state, retval, 4);
}

// The S-list/SRW init family: the CRT attach's free-lists and lock state.
// The run is single-threaded, so the SRW lock operations are no-ops (the
// same rationale as the critical-section family) and the two init shapes
// are their zero fills, sized by the guest bitness (SLIST_HEADER is 16
// bytes on x64, 8 on x86; SRWLOCK is pointer-sized).
void intercept_rtl_slist_init(SyscallRunState& state)
{
    const auto va = intercept_arg(state, 0);
    if (va != 0) {
        const std::array<std::uint64_t, 2> zero{};
        const std::size_t bytes = state.guest_mode == GuestMode::kX86 ? 8 : 16;
        static_cast<void>(uc_mem_write(state.uc, va, zero.data(), bytes));
    }
    intercept_return(state, 0, 4); // void-shaped
}

void intercept_rtl_srw_init(SyscallRunState& state)
{
    const auto va = intercept_arg(state, 0);
    if (va != 0) {
        const std::uint64_t zero = 0;
        const std::size_t bytes = state.guest_mode == GuestMode::kX86 ? 4 : 8;
        static_cast<void>(uc_mem_write(state.uc, va, &zero, bytes));
    }
    intercept_return(state, 0, 4); // void-shaped
}

void intercept_rtl_srw_noop(SyscallRunState& state)
{
    intercept_return(state, 0, 4); // void-shaped
}

void intercept_rtl_dll_shutdown_in_progress(SyscallRunState& state)
{
    intercept_return(state, 0, 0); // FALSE: the run never shuts down
}

// ntdll!RtlInitializeCriticalSectionEx(RTL_CRITICAL_SECTION*, ULONG, ULONG):
// the Ex spelling the CRT attach uses. STATUS_SUCCESS; a no-op lock like
// the rest of the family, but 3 args cleaned on stdcall.
void intercept_rtl_initialize_critical_section_ex(SyscallRunState& state)
{
    intercept_return(state, 0, 12); // STATUS_SUCCESS
}

// ntdll!RtlInitUnicodeString(PUNICODE_STRING, PCWSTR) / Ex: the real body
// walks the source string to compute its length and validates the result
// against UNICODE_STRING_MAX_CHARS. Semantics (matching ntdll):
//   destination == NULL -> STATUS_INVALID_PARAMETER;
//   source == NULL      -> destination zeroed (Length/MaximumLength 0,
//                          Buffer NULL), STATUS_SUCCESS;
//   otherwise           -> Length = 2*wcslen(source), MaximumLength =
//                          Length + 2 (the terminator fits), Buffer =
//                          source; a source longer than
//                          UNICODE_STRING_MAX_CHARS fails closed with
//                          STATUS_INVALID_PARAMETER, destination untouched.
// The boundary manifest marks the whole Unicode-string family `trap` and
// the payload's CRT init reaches this one right after its std-handle
// writes; the derived ntdll body never runs.
void intercept_rtl_init_unicode_string_ex(SyscallRunState& state)
{
    constexpr std::uint64_t kUnicodeStringMaxChars = 0x7FFF;
    const auto destination = intercept_arg(state, 0);
    const auto source = intercept_arg(state, 1);
    const bool x86 = state.guest_mode == GuestMode::kX86;
    const std::uint64_t buffer_offset = x86 ? 4 : 8;
    const std::uint64_t buffer_width = x86 ? 4 : 8;
    if (destination == 0) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 8);
        return;
    }
    if (source == 0) {
        std::array<std::uint8_t, 12> zeroed{};
        static_cast<void>(uc_mem_write(state.uc, destination, zeroed.data(),
                                       static_cast<std::size_t>(buffer_offset + buffer_width)));
        intercept_return(state, 0, 8);
        return;
    }
    // Length in characters: scan for the UTF-16 terminator, bounded by the
    // maximum the real routine accepts. A scan that reaches the bound
    // without a terminator is the fail-closed case.
    std::uint64_t chars = 0;
    std::uint16_t unit = 0;
    while (chars <= kUnicodeStringMaxChars) {
        if (uc_mem_read(state.uc, source + chars * 2, &unit, sizeof unit) != UC_ERR_OK) {
            intercept_return(state, syscalls::kStatusInvalidParameter, 8);
            return;
        }
        if (unit == 0) {
            break;
        }
        ++chars;
    }
    if (chars > kUnicodeStringMaxChars) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 8);
        return;
    }
    const auto length = static_cast<std::uint16_t>(chars * 2);
    const auto maximum = static_cast<std::uint16_t>(length + 2);
    static_cast<void>(uc_mem_write(state.uc, destination, &length, sizeof length));
    static_cast<void>(uc_mem_write(state.uc, destination + 2, &maximum, sizeof maximum));
    if (x86) {
        const auto source32 = static_cast<std::uint32_t>(source);
        static_cast<void>(
            uc_mem_write(state.uc, destination + buffer_offset, &source32, sizeof source32));
    } else {
        static_cast<void>(
            uc_mem_write(state.uc, destination + buffer_offset, &source, sizeof source));
    }
    intercept_return(state, 0, 8); // STATUS_SUCCESS; stdcall: two pointer args
}

// The status/lock/last-error family the payload's CRT init calls. The
// status-to-Win32 mapping carries the standard low-table entries plus the
// WIN32-facility pass-through; everything else falls to
// ERROR_MR_MID_NOT_FOUND, the real fallback. The PEB lock pair is a no-op
// (the run is single-threaded, the same rationale as the critical-section
// family). The last-error writers store into the TEB's LastErrorValue so a
// later real GetLastError reads what the CRT stored.
std::uint32_t rtl_ntstatus_to_dos_error(const std::uint64_t status)
{
    // WIN32 facility: the low 16 bits are the Win32 error already.
    if (((status >> 16) & 0xFFF) == 7) {
        return static_cast<std::uint32_t>(status & 0xFFFF);
    }
    switch (status) {
    case 0x00000000:
        return 0; // ERROR_SUCCESS
    case 0xC0000001:
        return 31; // STATUS_UNSUCCESSFUL -> ERROR_GEN_FAILURE
    case 0xC0000005:
        return 998; // STATUS_ACCESS_VIOLATION -> ERROR_NOACCESS
    case 0xC0000008:
        return 6; // STATUS_INVALID_HANDLE -> ERROR_INVALID_HANDLE
    case 0xC000000D:
        return 87; // STATUS_INVALID_PARAMETER -> ERROR_INVALID_PARAMETER
    case 0xC0000011:
        return 38; // STATUS_END_OF_FILE -> ERROR_HANDLE_EOF
    case 0xC0000017:
        return 8; // STATUS_NO_MEMORY -> ERROR_NOT_ENOUGH_MEMORY
    case 0xC0000022:
        return 5; // STATUS_ACCESS_DENIED -> ERROR_ACCESS_DENIED
    case 0xC0000034:
        return 2; // STATUS_OBJECT_NAME_NOT_FOUND -> ERROR_FILE_NOT_FOUND
    case 0xC000003A:
        return 3; // STATUS_OBJECT_PATH_NOT_FOUND -> ERROR_PATH_NOT_FOUND
    case 0xC00000BB:
        return 50; // STATUS_NOT_SUPPORTED -> ERROR_NOT_SUPPORTED
    case 0xC000012D:
        return 1455; // STATUS_INSUFFICIENT_RESOURCES -> ERROR_COMMITMENT_LIMIT
    default:
        return 317; // ERROR_MR_MID_NOT_FOUND, the real fallback
    }
}

void intercept_rtl_ntstatus_to_dos_error(SyscallRunState& state)
{
    const auto status = intercept_arg(state, 0);
    intercept_return(state, rtl_ntstatus_to_dos_error(status), 4);
}

void intercept_rtl_peb_lock_noop(SyscallRunState& state)
{
    intercept_return(state, 0, 0); // void-shaped
}

void intercept_rtl_try_acquire_peb_lock(SyscallRunState& state)
{
    intercept_return(state, 1, 0); // TRUE: acquired
}

void intercept_rtl_set_last_win32_error(SyscallRunState& state)
{
    const auto error = intercept_arg(state, 0);
    const std::uint64_t offset = state.guest_mode == GuestMode::kX86 ? 0x34 : 0x68;
    const auto value = static_cast<std::uint32_t>(error);
    static_cast<void>(uc_mem_write(state.uc, state.teb_base + offset, &value, sizeof value));
    intercept_return(state, error, 4);
}

// The CRT-in-ntdll primitive spellings (memset/memmove/memcpy/wcslen and
// the RtlCopyMemory alias): pure memory answers from guest memory. The
// copy family handles overlap like memmove (the CRT spellings share one
// shape); the fills and scans are bounded so a hostile length cannot spin
// the hook.
void intercept_rtl_crt_memset(SyscallRunState& state)
{
    constexpr std::uint64_t kMemsetCap = 1ULL << 24;
    const auto dst = intercept_arg(state, 0);
    const auto value32 = static_cast<std::uint32_t>(intercept_arg(state, 1));
    auto count = intercept_arg(state, 2);
    if (count > kMemsetCap) {
        count = kMemsetCap;
    }
    const auto value = static_cast<std::uint8_t>(value32 & 0xFF);
    std::array<std::uint8_t, 4096> chunk{};
    chunk.fill(value);
    std::uint64_t done = 0;
    while (done < count) {
        const auto span = static_cast<std::size_t>((std::min)(chunk.size(), count - done));
        if (uc_mem_write(state.uc, dst + done, chunk.data(), span) != UC_ERR_OK) {
            break;
        }
        done += span;
    }
    intercept_return(state, dst, 24); // stdcall: three args cleaned
}

void intercept_rtl_crt_memmove(SyscallRunState& state)
{
    constexpr std::uint64_t kMemmoveCap = 1ULL << 24;
    const auto dst = intercept_arg(state, 0);
    const auto src = intercept_arg(state, 1);
    auto count = intercept_arg(state, 2);
    if (count > kMemmoveCap) {
        count = kMemmoveCap;
    }
    std::vector<std::uint8_t> buffer;
    if (count != 0) {
        buffer.resize(static_cast<std::size_t>(count));
        if (uc_mem_read(state.uc, src, buffer.data(), buffer.size()) == UC_ERR_OK) {
            static_cast<void>(uc_mem_write(state.uc, dst, buffer.data(), buffer.size()));
        }
    }
    intercept_return(state, dst, 24); // stdcall: three args cleaned
}

void intercept_rtl_wcslen(SyscallRunState& state)
{
    constexpr std::uint64_t kWcslenCap = 1ULL << 20;
    const auto va = intercept_arg(state, 0);
    std::uint64_t length = 0;
    if (va != 0) {
        while (length < kWcslenCap) {
            std::uint16_t unit = 0;
            if (uc_mem_read(state.uc, va + length * 2, &unit, sizeof unit) != UC_ERR_OK ||
                unit == 0) {
                break;
            }
            ++length;
        }
    }
    intercept_return(state, length, 4);
}

void intercept_rtl_copy_memory(SyscallRunState& state)
{
    // RtlCopyMemory(Destination, Source, Length): the memcpy alias
    // (macro-shaped three-arg copy, no overlap guarantee needed here).
    const auto dst = intercept_arg(state, 0);
    const auto src = intercept_arg(state, 1);
    auto count = intercept_arg(state, 2);
    constexpr std::uint64_t kCopyCap = 1ULL << 24;
    if (count > kCopyCap) {
        count = kCopyCap;
    }
    std::vector<std::uint8_t> buffer;
    if (count != 0) {
        buffer.resize(static_cast<std::size_t>(count));
        if (uc_mem_read(state.uc, src, buffer.data(), buffer.size()) == UC_ERR_OK) {
            static_cast<void>(uc_mem_write(state.uc, dst, buffer.data(), buffer.size()));
        }
    }
    intercept_return(state, dst, 24);
}

// The conversion trio the CRT's stdio init calls. UTF-8 <-> UTF-16 are
// pure algorithms (surrogate pairs combine/split per RFC 3629, the shape
// the real routines implement); the multi-byte direction answers through a
// fixed direct map because the NLS tables the real routine walks are not
// provisioned in the constructed world. All three answer *ActualSize with
// the byte count the full conversion needs and fail with
// STATUS_BUFFER_TOO_SMALL without writing a partial result, matching the
// real buffer-too-small shape.
std::size_t utf8_decode_one(const std::uint8_t* data, std::size_t size, char32_t& out)
{
    const std::uint8_t lead = data[0];
    std::size_t width = 0;
    char32_t value = 0;
    if (lead < 0x80) {
        width = 1;
        value = lead;
    } else if ((lead & 0xE0) == 0xC0 && lead >= 0xC2) {
        width = 2;
        value = lead & 0x1F;
    } else if ((lead & 0xF0) == 0xE0) {
        width = 3;
        value = lead & 0x0F;
    } else if ((lead & 0xF8) == 0xF0 && lead <= 0xF4) {
        width = 4;
        value = lead & 0x07;
    } else {
        return 0;
    }
    if (width > size) {
        return 0;
    }
    for (std::size_t i = 1; i < width; ++i) {
        if ((data[i] & 0xC0) != 0x80) {
            return 0;
        }
        value = (value << 6) | (data[i] & 0x3F);
    }
    out = value;
    return width;
}

std::size_t utf8_encode_one(char32_t value, std::array<std::uint8_t, 4>& out)
{
    if (value < 0x80) {
        out[0] = static_cast<std::uint8_t>(value);
        return 1;
    }
    if (value < 0x800) {
        out[0] = static_cast<std::uint8_t>(0xC0 | (value >> 6));
        out[1] = static_cast<std::uint8_t>(0x80 | (value & 0x3F));
        return 2;
    }
    if (value < 0x10000) {
        out[0] = static_cast<std::uint8_t>(0xE0 | (value >> 12));
        out[1] = static_cast<std::uint8_t>(0x80 | ((value >> 6) & 0x3F));
        out[2] = static_cast<std::uint8_t>(0x80 | (value & 0x3F));
        return 3;
    }
    out[0] = static_cast<std::uint8_t>(0xF0 | (value >> 18));
    out[1] = static_cast<std::uint8_t>(0x80 | ((value >> 12) & 0x3F));
    out[2] = static_cast<std::uint8_t>(0x80 | ((value >> 6) & 0x3F));
    out[3] = static_cast<std::uint8_t>(0x80 | (value & 0x3F));
    return 4;
}

// ntdll!RtlUTF8ToUnicodeN(PWSTR, ULONG dest bytes, PULONG actual, PCCH,
// ULONG source bytes): UTF-8 -> UTF-16.
void intercept_rtl_utf8_to_unicode(SyscallRunState& state)
{
    const auto dest = intercept_arg(state, 0);
    const auto dest_size = intercept_arg(state, 1);
    const auto actual_ptr = intercept_arg(state, 2);
    const auto source = intercept_arg(state, 3);
    const auto source_size = intercept_arg(state, 4);
    constexpr std::uint64_t kConvertCap = 1ULL << 22;
    const std::uint64_t in_bytes = (std::min)(source_size, kConvertCap);
    std::vector<std::uint8_t> input(static_cast<std::size_t>(in_bytes));
    if (in_bytes != 0 && uc_mem_read(state.uc, source, input.data(), in_bytes) != UC_ERR_OK) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 20);
        return;
    }
    std::vector<std::uint16_t> units;
    std::size_t i = 0;
    bool valid = true;
    while (i < input.size()) {
        char32_t value = 0;
        const auto width = utf8_decode_one(input.data() + i, input.size() - i, value);
        if (width == 0) {
            valid = false;
            break;
        }
        i += width;
        if (value >= 0x10000) {
            const char32_t high = 0xD800 + ((value - 0x10000) >> 10);
            const char32_t low = 0xDC00 + ((value - 0x10000) & 0x3FF);
            units.push_back(static_cast<std::uint16_t>(high));
            units.push_back(static_cast<std::uint16_t>(low));
        } else {
            units.push_back(static_cast<std::uint16_t>(value));
        }
    }
    if (!valid) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 20);
        return;
    }
    const std::uint64_t needed = units.size() * 2;
    if (actual_ptr != 0) {
        static_cast<void>(uc_mem_write(state.uc, actual_ptr, &needed, sizeof needed));
    }
    if (needed > dest_size) {
        intercept_return(state, syscalls::kStatusBufferTooSmall, 20);
        return;
    }
    std::vector<std::uint8_t> raw(needed);
    for (std::size_t u = 0; u < units.size(); ++u) {
        raw[u * 2] = static_cast<std::uint8_t>(units[u] & 0xFF);
        raw[u * 2 + 1] = static_cast<std::uint8_t>(units[u] >> 8);
    }
    if (needed != 0) {
        static_cast<void>(uc_mem_write(state.uc, dest, raw.data(), raw.size()));
    }
    intercept_return(state, 0, 20); // STATUS_SUCCESS; stdcall: five args
}

// ntdll!RtlUnicodeToUTF8N(PCHAR, ULONG dest bytes, PULONG actual, PCWCH,
// ULONG source bytes): UTF-16 -> UTF-8, surrogate pairs combined.
void intercept_rtl_unicode_to_utf8(SyscallRunState& state)
{
    const auto dest = intercept_arg(state, 0);
    const auto dest_size = intercept_arg(state, 1);
    const auto actual_ptr = intercept_arg(state, 2);
    const auto source = intercept_arg(state, 3);
    const auto source_size = intercept_arg(state, 4);
    constexpr std::uint64_t kConvertCap = 1ULL << 22;
    const std::uint64_t in_bytes = (std::min)(source_size, kConvertCap);
    std::vector<std::uint8_t> raw(static_cast<std::size_t>(in_bytes));
    if (in_bytes != 0 && uc_mem_read(state.uc, source, raw.data(), in_bytes) != UC_ERR_OK) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 20);
        return;
    }
    std::vector<std::uint8_t> out;
    std::size_t i = 0;
    bool valid = true;
    while (i + 2 <= raw.size()) {
        const std::uint16_t unit = static_cast<std::uint16_t>(raw[i] | (raw[i + 1] << 8));
        i += 2;
        char32_t value = unit;
        if (unit >= 0xD800 && unit <= 0xDBFF && i + 2 <= raw.size()) {
            const std::uint16_t low = static_cast<std::uint16_t>(raw[i] | (raw[i + 1] << 8));
            if (low >= 0xDC00 && low <= 0xDFFF) {
                value = 0x10000 + ((char32_t(unit) - 0xD800) << 10) + (low - 0xDC00);
                i += 2;
            }
        }
        std::array<std::uint8_t, 4> encoded{};
        const auto width = utf8_encode_one(value, encoded);
        for (std::size_t e = 0; e < width; ++e) {
            out.push_back(encoded[e]);
        }
    }
    if (!valid) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 20);
        return;
    }
    const std::uint64_t needed = out.size();
    if (actual_ptr != 0) {
        static_cast<void>(uc_mem_write(state.uc, actual_ptr, &needed, sizeof needed));
    }
    if (needed > dest_size) {
        intercept_return(state, syscalls::kStatusBufferTooSmall, 20);
        return;
    }
    if (needed != 0) {
        static_cast<void>(uc_mem_write(state.uc, dest, out.data(), out.size()));
    }
    intercept_return(state, 0, 20); // STATUS_SUCCESS; stdcall: five args
}

// ntdll!RtlUnicodeToMultiByteN(PCHAR, ULONG, PULONG, PCWCH, ULONG):
// UTF-16 -> the ANSI code page. The NLS tables the real routine walks are
// not provisioned in the constructed world, so the answer maps 0x00-0x7F
// directly and everything else to '?' - a fixed, deterministic
// approximation documented here rather than a silent guess.
void intercept_rtl_unicode_to_multi_byte(SyscallRunState& state)
{
    const auto dest = intercept_arg(state, 0);
    const auto dest_size = intercept_arg(state, 1);
    const auto actual_ptr = intercept_arg(state, 2);
    const auto source = intercept_arg(state, 3);
    const auto source_size = intercept_arg(state, 4);
    constexpr std::uint64_t kConvertCap = 1ULL << 22;
    const std::uint64_t in_bytes = (std::min)(source_size, kConvertCap);
    std::vector<std::uint8_t> raw(static_cast<std::size_t>(in_bytes));
    if (in_bytes != 0 && uc_mem_read(state.uc, source, raw.data(), in_bytes) != UC_ERR_OK) {
        intercept_return(state, syscalls::kStatusInvalidParameter, 20);
        return;
    }
    const std::uint64_t needed = raw.size() / 2;
    if (actual_ptr != 0) {
        static_cast<void>(uc_mem_write(state.uc, actual_ptr, &needed, sizeof needed));
    }
    if (needed > dest_size) {
        intercept_return(state, syscalls::kStatusBufferTooSmall, 20);
        return;
    }
    std::vector<std::uint8_t> out(static_cast<std::size_t>(needed));
    for (std::size_t u = 0; u < out.size(); ++u) {
        const std::uint16_t unit = static_cast<std::uint16_t>(raw[u * 2] | (raw[u * 2 + 1] << 8));
        out[u] = unit < 0x80 ? static_cast<std::uint8_t>(unit) : static_cast<std::uint8_t>('?');
    }
    if (needed != 0) {
        static_cast<void>(uc_mem_write(state.uc, dest, out.data(), out.size()));
    }
    intercept_return(state, 0, 20); // STATUS_SUCCESS; stdcall: five args
}

// ntdll!LdrUnloadDll(HMODULE): the load probe's cleanup half. The engine's
// module set stays as constructed (the probe's load half is answered
// in-engine too); STATUS_SUCCESS closes the probe pattern.
void intercept_ldr_unload_dll(SyscallRunState& state)
{
    intercept_return(state, 0, 4); // STATUS_SUCCESS
}

// The pointer-encoding pairs: XOR with a fixed cookie. The real routine
// uses a per-process random cookie the world cannot carry; a fixed one
// keeps every encode/decode pair self-consistent and every run identical.
constexpr std::uint64_t kPointerCookie = 0x1B1592C3;

void intercept_rtl_pointer_cookie(SyscallRunState& state)
{
    const auto pointer = intercept_arg(state, 0);
    intercept_return(state, pointer ^ kPointerCookie, 4);
}

// Critical-section family: a no-op lock. Initialize writes nothing (the
// emulated Enter never reads the structure), Enter/Leave are vacuous, and
// Delete returns void. The spin-count variant answers TRUE.
void intercept_critical_section(SyscallRunState& state, const InterceptId id)
{
    switch (id) {
    case InterceptId::kInitializeCriticalSection:
    case InterceptId::kEnterCriticalSection:
    case InterceptId::kLeaveCriticalSection:
    case InterceptId::kDeleteCriticalSection:
        intercept_return(state, 0, 4); // void-shaped: rax value unused
        break;
    case InterceptId::kInitializeCriticalSectionAndSpinCount:
        intercept_return(state, 1, 4); // TRUE
        break;
    default:
        break;
    }
}

// FLS/TLS family: engine-side slot tables (deterministic indices, values
// kept per run state - the same slot answers for the whole run). Win32
// semantics: out-of-range index is FALSE/0, alloc never fails in practice;
// a deterministic exhaustion point (0xFFFFFFFF) keeps hostile loops honest.
void intercept_fls_tls(SyscallRunState& state, const InterceptId id)
{
    switch (id) {
    case InterceptId::kFlsAlloc:   // (callback) -> index
    case InterceptId::kTlsAlloc: { // () -> index
        if (state.tls_next_index == 0xFFFFFFFFull) {
            intercept_return(state, 0xFFFFFFFFull, 4); // TLS_OUT_OF_INDEXES
            return;
        }
        const auto index = state.tls_next_index++;
        intercept_return(state, index, 4);
        return;
    }
    case InterceptId::kFlsFree:
    case InterceptId::kTlsFree: // (index) -> BOOL
        intercept_return(state, 1, 4);
        return;
    case InterceptId::kFlsSetValue: // (index, value) -> BOOL
    case InterceptId::kTlsSetValue: {
        const auto index = static_cast<std::uint32_t>(intercept_arg(state, 0));
        const auto value = intercept_arg(state, 1);
        state.tls_slots[index] = value;
        intercept_return(state, 1, 4);
        return;
    }
    case InterceptId::kFlsGetValue:
    case InterceptId::kTlsGetValue: { // (index) -> value (0 on miss)
        const auto index = static_cast<std::uint32_t>(intercept_arg(state, 0));
        const auto found = state.tls_slots.find(index);
        intercept_return(state, found != state.tls_slots.end() ? found->second : 0, 4);
        return;
    }
    case InterceptId::kAddVectoredExceptionHandler: // (first, handler) -> handle
        // Honest unsupported answer: NULL. The engine's dispatcher owns
        // exception delivery in this world; a silently dropped handler (a
        // fake success) would turn a DLL's handled exceptions into
        // unhandled ones with no observable reason. The CRT's fail-fast
        // registration tolerates a failed add.
        intercept_return(state, 0, 4);
        return;
    case InterceptId::kRemoveVectoredExceptionHandler: // (handle) -> ULONG
        intercept_return(state, 0, 4);                 // nothing was ever registered
        return;
    default:
        return;
    }
}

void intercept_rtl_allocate_heap(SyscallRunState& state)
{
    // (heap, flags, size)
    const auto size = intercept_arg(state, 2);
    const auto aligned = (size + 0xF) & ~0xFULL;
    const auto heap_end =
        layout_for(state.guest_mode).heap_base + layout_for(state.guest_mode).heap_size;
    if (aligned == 0 || state.heap_cursor + aligned > heap_end) {
        intercept_return(state, 0, 12);
        return;
    }
    const auto ptr = state.heap_cursor;
    state.heap_cursor += aligned;
    intercept_return(state, ptr, 12);
}

void intercept_virtual_free(SyscallRunState& state)
{
    intercept_return(state, 1, 12); // TRUE: decommit recorded, pages stay mapped
}

void intercept_rtl_free_heap(SyscallRunState& state)
{
    intercept_return(state, 1, 12); // TRUE: same recorded no-op as VirtualFree
}

void intercept_rtl_re_allocate_heap(SyscallRunState& state)
{
    // (heap, flags, ptr, size): a fresh allocation of the new size; the
    // contents copy needs the old size, which the heap bookkeeping does not
    // track - documented MVP limitation
    const auto size = intercept_arg(state, 3);
    const auto aligned = (size + 0xF) & ~0xFULL;
    const auto heap_end =
        layout_for(state.guest_mode).heap_base + layout_for(state.guest_mode).heap_size;
    if (aligned == 0 || state.heap_cursor + aligned > heap_end) {
        intercept_return(state, 0, 16);
        return;
    }
    const auto ptr = state.heap_cursor;
    state.heap_cursor += aligned;
    intercept_return(state, ptr, 16);
}

void intercept_rtl_create_heap(SyscallRunState& state)
{
    // (flags, base, reserve, commit, lock, params): the handle value is
    // opaque to the guest - the heap family never dereferences it, every
    // entry lands back in the engine bump allocator.
    intercept_return(state, layout_for(state.guest_mode).heap_base, 24);
}

void intercept_rtl_destroy_heap(SyscallRunState& state)
{
    // (heap): success; the bump region is not reclaimed (deterministic
    // no-reclaim, same contract as the free path).
    intercept_return(state, 1, 4);
}

void intercept_rtl_size_heap(SyscallRunState& state)
{
    // (heap, flags, ptr): sizes are untracked by the bump bookkeeping -
    // documented MVP limitation, same as the realloc copy gap.
    intercept_return(state, 0, 12);
}

void intercept_ldr_load_dll(SyscallRunState& state)
{
    // (path, chars, *UNICODE_STRING, *handle): resolve the requested DLL
    // against the loader route's resident modules. A resident hit returns
    // its synthetic LDR entry as the handle - downstream dereferences walk
    // a valid entry - and a miss answers STATUS_DLL_NOT_FOUND. Both without
    // running the real loader's load/teardown paths against the synthetic
    // Ldr: those read structures the environment does not provide and died
    // in cleanup on the packed corpus.
    constexpr std::uint64_t kStatusDllNotFound = 0xC0000135;
    const auto name_struct = intercept_arg(state, 2);
    const auto handle_ptr = intercept_arg(state, 3);
    const bool x86 = state.guest_mode == GuestMode::kX86;
    std::uint16_t bytes = 0;
    std::uint64_t buffer = 0;
    if (x86) {
        bytes = static_cast<std::uint16_t>(read_guest_u32(state.uc, name_struct));
        buffer = read_guest_u32(state.uc, name_struct + 4);
    } else {
        uc_mem_read(state.uc, name_struct, &bytes, sizeof bytes);
        uc_mem_read(state.uc, name_struct + 8, &buffer, sizeof buffer);
    }
    std::string requested;
    for (std::uint16_t i = 0; i + 2 <= bytes; i += 2) {
        char c = 0;
        uc_mem_read(state.uc, buffer + i, &c, 1);
        requested.push_back(c);
    }
    auto folded = fold_name(requested);
    if (!folded.empty() && folded.size() >= 4 &&
        folded.compare(folded.size() - 4, 4, ".exe") == 0) {
        folded.resize(folded.size() - 4); // resident under the module record name
    }
    for (std::size_t i = 0; i < state.loader_modules.size() && i < state.ldr_entry_vas.size();
         ++i) {
        const auto candidate = std::string(state.loader_modules.at(i).name.data());
        if (candidate != folded && (folded + ".dll") != candidate &&
            (folded + ".exe") != candidate) {
            continue;
        }
        if (x86) {
            const auto entry32 = static_cast<std::uint32_t>(state.ldr_entry_vas.at(i));
            uc_mem_write(state.uc, handle_ptr, &entry32, sizeof entry32);
        } else {
            const auto entry = state.ldr_entry_vas.at(i);
            uc_mem_write(state.uc, handle_ptr, &entry, sizeof entry);
        }
        intercept_return(state, 0, 16);
        return;
    }
    // A non-resident name in the SNAPSHOT route falls
    // through to the real captured loader - its native resolution path (API
    // set fold, KnownDll probe, System32 file search, file-backed image
    // section) is exactly what the native machine runs, and the engine's
    // aligned syscall answers carry it. The old unconditional DLL_NOT_FOUND
    // short-circuit killed the ucrtbase AppPolicy delay-load of
    // kernel.appcore.dll at its FIRST (api-set) attempt, forcing the fallback
    // full-path load whose KnownDll-probe failure ends in the WER report
    // path (built on NtAlpcConnectPort). The LOADER
    // route keeps the answer: its synthetic Ldr dies in real load-path
    // cleanup (the reason this intercept exists).
    if (!state.loader_route) {
        state.pending_intercept = -1; // not handled: the real function runs
        return;
    }
    intercept_return(state, kStatusDllNotFound, 16);
}

} // namespace

// -- Loader-route API interception --

// Deterministic bump allocators. VirtualAlloc carves page-granular mappings
// upward from kLoaderAllocBase (defined with the loader layout constants);
// the Rtl heap trio carves 16-byte chunks from a pre-mapped heap region
// (Free is a recorded no-op - determinism over fidelity).

// intercept-set membership by resolved final function name
std::optional<std::uint32_t> intercept_id_for(std::string_view name)
{
    static const std::pair<std::string_view, std::uint32_t> kTable[] = {
        {"VirtualAlloc", static_cast<std::uint32_t>(InterceptId::kVirtualAlloc)},
        {"VirtualProtect", static_cast<std::uint32_t>(InterceptId::kVirtualProtect)},
        {"VirtualFree", static_cast<std::uint32_t>(InterceptId::kVirtualFree)},
        {"LoadLibraryA", static_cast<std::uint32_t>(InterceptId::kLoadLibraryA)},
        {"LoadLibraryW", static_cast<std::uint32_t>(InterceptId::kLoadLibraryW)},
        {"GetProcAddress", static_cast<std::uint32_t>(InterceptId::kGetProcAddress)},
        {"GetModuleHandleA", static_cast<std::uint32_t>(InterceptId::kGetModuleHandleA)},
        {"GetModuleHandleW", static_cast<std::uint32_t>(InterceptId::kGetModuleHandleW)},
        {"ExitProcess", static_cast<std::uint32_t>(InterceptId::kExitProcess)},
        // DLL-input route: DllMain bodies of real corpora call these before
        // anything else; their real implementations walk ntdll internals the
        // emulated world does not provision, so they answer in-engine.
        {"DisableThreadLibraryCalls",
         static_cast<std::uint32_t>(InterceptId::kDisableThreadLibraryCalls)},
        {"GetStdHandle", static_cast<std::uint32_t>(InterceptId::kGetStdHandle)},
        {"InitializeCriticalSection",
         static_cast<std::uint32_t>(InterceptId::kInitializeCriticalSection)},
        {"InitializeCriticalSectionAndSpinCount",
         static_cast<std::uint32_t>(InterceptId::kInitializeCriticalSectionAndSpinCount)},
        {"EnterCriticalSection", static_cast<std::uint32_t>(InterceptId::kEnterCriticalSection)},
        {"LeaveCriticalSection", static_cast<std::uint32_t>(InterceptId::kLeaveCriticalSection)},
        {"DeleteCriticalSection", static_cast<std::uint32_t>(InterceptId::kDeleteCriticalSection)},
        // The kernel32 critical-section exports are forwarders: IAT binding
        // follows them to these ntdll entries, so the ntdll-side names need
        // the same treatment.
        {"RtlInitializeCriticalSection",
         static_cast<std::uint32_t>(InterceptId::kInitializeCriticalSection)},
        {"RtlInitializeCriticalSectionAndSpinCount",
         static_cast<std::uint32_t>(InterceptId::kInitializeCriticalSectionAndSpinCount)},
        {"RtlEnterCriticalSection", static_cast<std::uint32_t>(InterceptId::kEnterCriticalSection)},
        {"RtlLeaveCriticalSection", static_cast<std::uint32_t>(InterceptId::kLeaveCriticalSection)},
        {"RtlDeleteCriticalSection",
         static_cast<std::uint32_t>(InterceptId::kDeleteCriticalSection)},
        // FLS/TLS: the CRT resolves these dynamically during DllMain init
        // (FlsGetValue2 is the Win11 spelling it probes for). Engine-side
        // slot tables answer - the real bodies read TEB storage that is not
        // provisioned.
        {"FlsAlloc", static_cast<std::uint32_t>(InterceptId::kFlsAlloc)},
        {"RtlFlsAlloc", static_cast<std::uint32_t>(InterceptId::kFlsAlloc)},
        {"FlsFree", static_cast<std::uint32_t>(InterceptId::kFlsFree)},
        {"RtlFlsFree", static_cast<std::uint32_t>(InterceptId::kFlsFree)},
        {"FlsSetValue", static_cast<std::uint32_t>(InterceptId::kFlsSetValue)},
        {"RtlFlsSetValue", static_cast<std::uint32_t>(InterceptId::kFlsSetValue)},
        {"FlsGetValue", static_cast<std::uint32_t>(InterceptId::kFlsGetValue)},
        {"FlsGetValue2", static_cast<std::uint32_t>(InterceptId::kFlsGetValue)},
        {"RtlFlsGetValue", static_cast<std::uint32_t>(InterceptId::kFlsGetValue)},
        {"TlsAlloc", static_cast<std::uint32_t>(InterceptId::kTlsAlloc)},
        {"RtlTlsAlloc", static_cast<std::uint32_t>(InterceptId::kTlsAlloc)},
        {"TlsFree", static_cast<std::uint32_t>(InterceptId::kTlsFree)},
        {"RtlTlsFree", static_cast<std::uint32_t>(InterceptId::kTlsFree)},
        {"TlsSetValue", static_cast<std::uint32_t>(InterceptId::kTlsSetValue)},
        {"RtlTlsSetValue", static_cast<std::uint32_t>(InterceptId::kTlsSetValue)},
        {"TlsGetValue", static_cast<std::uint32_t>(InterceptId::kTlsGetValue)},
        {"RtlTlsGetValue", static_cast<std::uint32_t>(InterceptId::kTlsGetValue)},
        // Vectored registration: answered in-engine (stable pseudo-handle);
        // the real path's ntdll bookkeeping cannot run against the
        // emulated world.
        {"AddVectoredExceptionHandler",
         static_cast<std::uint32_t>(InterceptId::kAddVectoredExceptionHandler)},
        {"AddVectoredContinueHandler",
         static_cast<std::uint32_t>(InterceptId::kAddVectoredExceptionHandler)},
        {"RtlAddVectoredExceptionHandler",
         static_cast<std::uint32_t>(InterceptId::kAddVectoredExceptionHandler)},
        {"RemoveVectoredExceptionHandler",
         static_cast<std::uint32_t>(InterceptId::kRemoveVectoredExceptionHandler)},
        {"RemoveVectoredContinueHandler",
         static_cast<std::uint32_t>(InterceptId::kRemoveVectoredExceptionHandler)},
        {"RtlRemoveVectoredExceptionHandler",
         static_cast<std::uint32_t>(InterceptId::kRemoveVectoredExceptionHandler)},
        {"RtlAllocateHeap", static_cast<std::uint32_t>(InterceptId::kRtlAllocateHeap)},
        {"RtlFreeHeap", static_cast<std::uint32_t>(InterceptId::kRtlFreeHeap)},
        {"RtlReAllocateHeap", static_cast<std::uint32_t>(InterceptId::kRtlReAllocateHeap)},
        {"RtlTerminateProcess", static_cast<std::uint32_t>(InterceptId::kExitProcess)},
        {"RegOpenKeyExA", static_cast<std::uint32_t>(InterceptId::kRegOpenKeyEx)},
        {"RegOpenKeyExW", static_cast<std::uint32_t>(InterceptId::kRegOpenKeyEx)},
        {"RegQueryValueExA", static_cast<std::uint32_t>(InterceptId::kRegQueryValueEx)},
        {"RegQueryValueExW", static_cast<std::uint32_t>(InterceptId::kRegQueryValueEx)},
        {"RegCloseKey", static_cast<std::uint32_t>(InterceptId::kRegCloseKey)},
        // Directory mode: real kernelbase bodies (lstrlenA et al) call this
        // CRT-in-ntdll spelling; the trap-classified derived body never runs.
        {"strlen", static_cast<std::uint32_t>(InterceptId::kStrlen)},
        // Directory-mode init legs: kernel32's process attach walks the image
        // header through this ntdll pair; the trap-classified derived bodies
        // never run. The pure header parse answers from guest memory.
        {"RtlImageNtHeader", static_cast<std::uint32_t>(InterceptId::kRtlImageNtHeader)},
        {"RtlImageNtHeaderEx", static_cast<std::uint32_t>(InterceptId::kRtlImageNtHeader)},
        {"RtlQueryPerformanceCounter",
         static_cast<std::uint32_t>(InterceptId::kRtlQueryPerformanceCounter)},
        {"RtlQueryPerformanceFrequency",
         static_cast<std::uint32_t>(InterceptId::kRtlQueryPerformanceFrequency)},
        {"RtlInitializeSListHead",
         static_cast<std::uint32_t>(InterceptId::kRtlInitializeSListHead)},
        {"RtlInitializeSRWLock", static_cast<std::uint32_t>(InterceptId::kRtlInitializeSRWLock)},
        {"RtlAcquireSRWLockExclusive", static_cast<std::uint32_t>(InterceptId::kRtlSrwLockOp)},
        {"RtlAcquireSRWLockShared", static_cast<std::uint32_t>(InterceptId::kRtlSrwLockOp)},
        {"RtlReleaseSRWLockExclusive", static_cast<std::uint32_t>(InterceptId::kRtlSrwLockOp)},
        {"RtlReleaseSRWLockShared", static_cast<std::uint32_t>(InterceptId::kRtlSrwLockOp)},
        {"RtlDllShutdownInProgress",
         static_cast<std::uint32_t>(InterceptId::kRtlDllShutdownInProgress)},
        {"RtlInitializeCriticalSectionEx",
         static_cast<std::uint32_t>(InterceptId::kRtlInitializeCriticalSectionEx)},
        {"RtlInitUnicodeStringEx",
         static_cast<std::uint32_t>(InterceptId::kRtlInitUnicodeStringEx)},
        {"RtlInitUnicodeString", static_cast<std::uint32_t>(InterceptId::kRtlInitUnicodeStringEx)},
        {"RtlNtStatusToDosError", static_cast<std::uint32_t>(InterceptId::kRtlNtStatusToDosError)},
        {"RtlNtStatusToDosErrorNoTeb",
         static_cast<std::uint32_t>(InterceptId::kRtlNtStatusToDosError)},
        {"RtlAcquirePebLock", static_cast<std::uint32_t>(InterceptId::kRtlPebLockOp)},
        {"RtlReleasePebLock", static_cast<std::uint32_t>(InterceptId::kRtlPebLockOp)},
        {"RtlTryAcquirePebLock", static_cast<std::uint32_t>(InterceptId::kRtlTryAcquirePebLock)},
        {"RtlSetLastWin32Error", static_cast<std::uint32_t>(InterceptId::kRtlSetLastWin32Error)},
        {"RtlRestoreLastWin32Error",
         static_cast<std::uint32_t>(InterceptId::kRtlSetLastWin32Error)},
        {"memset", static_cast<std::uint32_t>(InterceptId::kRtlCrtMemset)},
        {"memmove", static_cast<std::uint32_t>(InterceptId::kRtlCrtMemmove)},
        {"memcpy", static_cast<std::uint32_t>(InterceptId::kRtlCrtMemmove)},
        {"wcslen", static_cast<std::uint32_t>(InterceptId::kRtlWcslen)},
        {"RtlCopyMemory", static_cast<std::uint32_t>(InterceptId::kRtlCopyMemory)},
        {"LdrUnloadDll", static_cast<std::uint32_t>(InterceptId::kLdrUnloadDll)},
        {"RtlUTF8ToUnicodeN", static_cast<std::uint32_t>(InterceptId::kRtlUtf8ToUnicode)},
        {"RtlUnicodeToUTF8N", static_cast<std::uint32_t>(InterceptId::kRtlUnicodeToUtf8)},
        {"RtlUnicodeToMultiByteN", static_cast<std::uint32_t>(InterceptId::kRtlUnicodeToMultiByte)},
        {"RtlEncodePointer", static_cast<std::uint32_t>(InterceptId::kRtlPointerCookieOp)},
        {"RtlDecodePointer", static_cast<std::uint32_t>(InterceptId::kRtlPointerCookieOp)},
        {"RtlEncodeSystemPointer", static_cast<std::uint32_t>(InterceptId::kRtlPointerCookieOp)},
        {"RtlDecodeSystemPointer", static_cast<std::uint32_t>(InterceptId::kRtlPointerCookieOp)},
    };
    for (const auto& [key, id] : kTable) {
        if (key == name) {
            return id;
        }
    }
    return std::nullopt;
}

// The apicall event for the intercept in flight: name-in-band + module
// index + flags + retval (the handler's result) + caller (stack return
// address, still intact at this point) + kind-encoded parameters. Scalar
// intercepts report four u64 register values; the string-taking Win32
// entries report the captured text (A raw, W converted). Called from
// intercept_return BEFORE the stack pop mutates the frame.
void emit_intercept_event(SyscallRunState& state, const std::uint64_t retval)
{
    const auto index = state.pending_intercept;
    state.pending_intercept = -1;
    if (!state.event_sink || index < 0 ||
        index >= static_cast<std::int32_t>(state.intercept_names.size())) {
        return;
    }
    // Engine-driven process-attach legs stand the event ledger down too: the
    // leg's resolved imports and header parses are initialisation, not the
    // sample's API usage - the same stand-down the stub counter applies, so
    // the direct and replay routes' API-call tables stay exact (their leg
    // counts differ).
    if (state.dll_init_legs_active) {
        return;
    }
    const auto slot = static_cast<std::size_t>(index);
    const auto id = static_cast<InterceptId>(state.intercept_ids[slot]);
    std::uint64_t caller = 0;
    static_cast<void>(uc_mem_read(state.uc, read_rsp(state.uc), &caller, sizeof caller));
    std::array<std::uint8_t, kApiCallFixedBytes + 255 + 3 + kParamStrMaxBytes + 3 * 11> fields{};
    const ApiCallFields head{.name = state.intercept_names[slot],
                             .module = state.intercept_modules[slot],
                             .flags = retval != 0 ? kEventFlagSuccess : std::uint8_t{0},
                             .retval = retval,
                             .caller_retaddr = caller};
    auto head_end = encode_api_call_head(fields, head);
    if (!head_end.has_value()) {
        return;
    }
    std::size_t cursor = *head_end;
    const auto add_scalar_args = [&] {
        for (std::size_t a = 0; a < 4; ++a) {
            std::array<std::uint8_t, 8> value{};
            le::store_le64(value.data(), intercept_arg(state, a));
            static_cast<void>(append_param_record(fields, cursor, ParamKind::kU64, value));
        }
    };
    const auto add_str_arg = [&](const std::size_t arg_index, const bool wide) {
        const auto text = wide ? read_guest_wstring_utf8(state, intercept_arg(state, arg_index))
                               : read_guest_cstring(state, intercept_arg(state, arg_index));
        static_cast<void>(append_param_record(
            fields, cursor, wide ? ParamKind::kStrW : ParamKind::kStrA,
            std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(text.data()),
                                          text.size()}));
    };
    switch (id) {
    case InterceptId::kLoadLibraryA:
    case InterceptId::kGetModuleHandleA:
        add_str_arg(0, false);
        break;
    case InterceptId::kLoadLibraryW:
    case InterceptId::kGetModuleHandleW:
        add_str_arg(0, true);
        break;
    case InterceptId::kGetProcAddress:
        add_str_arg(1, false);
        break;
    default:
        add_scalar_args();
        break;
    }
    // Shallow-stack snapshot: the caller's
    // frame above its return address, same three-slot shape as syscalls.
    // The stack is still intact here - intercept_return pops after this.
    for (const std::uint64_t stack_slot :
         {std::uint64_t{8}, std::uint64_t{0x10}, std::uint64_t{0x18}}) {
        std::uint64_t value = 0;
        static_cast<void>(
            uc_mem_read(state.uc, read_rsp(state.uc) + stack_slot, &value, sizeof value));
        std::array<std::uint8_t, 8> bytes{};
        le::store_le64(bytes.data(), value);
        static_cast<void>(append_param_record(fields, cursor, ParamKind::kStackSlot, bytes));
    }
    const EventPreamble preamble{
        .seq = 0, .tid = state.current_tid, .pc = state.intercept_vas[slot]};
    state.event_sink(EventTypeId::kApiCall, preamble,
                     std::span<const std::uint8_t>{fields.data(), cursor});

    // When the intercepted export has an Nt equivalent
    // that resolves to a real syscall number, re-emit the operation as a
    // zero-record synthetic kSyscall - the loader route's Nt timeline then
    // matches what the snapshot route would observe. No parameters and no
    // shallow stack: nothing was observed at the Nt layer, so nothing is
    // fabricated. No success bit either - Win32 and NT success encodings
    // disagree; the status value speaks for itself.
    if (const auto nt_name = syscalls::win32_nt_equivalent(state.intercept_names[slot]);
        nt_name.has_value()) {
        const auto number = state.syscall_numbers_by_name.find(std::string{*nt_name});
        if (number != state.syscall_numbers_by_name.end()) {
            std::array<std::uint8_t, kSyscallFixedBytes> synth{};
            const SyscallFields synth_head{.number = number->second,
                                           .flags = kEventFlagSynthetic,
                                           .status = static_cast<std::uint32_t>(retval),
                                           .caller_retaddr = caller};
            if (encode_syscall_head(synth, synth_head).has_value()) {
                state.event_sink(EventTypeId::kSyscall, preamble,
                                 std::span<const std::uint8_t>{synth.data(), kSyscallFixedBytes});
            }
        }
    }
}

// An intercepted call has already computed its results; pop the return
// address and hand the leg back to the run loop. arg_bytes is the stdcall
// callee-clean count (x86 only; x64 callers leave the default 0).
void intercept_return(SyscallRunState& state, const std::uint64_t rax,
                      const std::uint64_t arg_bytes)
{
    if (log::would_log(log::level::kDebug)) {
        const auto index = state.pending_intercept;
        const std::string name =
            index >= 0 && index < static_cast<std::int32_t>(state.intercept_names.size())
                ? std::string(state.intercept_names[static_cast<std::size_t>(index)])
                : std::string("?");
        log::debug(std::format("engine api {} -> 0x{:x}", name, rax));
    }
    // The event carries the handler's retval and the still-intact argument
    // frame; emit before the pop.
    emit_intercept_event(state, rax);
    std::uint64_t rsp = read_rsp(state.uc);
    std::uint64_t ret = 0;
    if (state.guest_mode == GuestMode::kX86) {
        ret = read_guest_u32(state.uc, rsp);
        rsp += 4 + arg_bytes;
        const auto eax = static_cast<std::uint32_t>(rax);
        uc_reg_write(state.uc, UC_X86_REG_EAX, &eax);
    } else {
        uc_mem_read(state.uc, rsp, &ret, sizeof ret);
        rsp += 8;
        uc_reg_write(state.uc, UC_X86_REG_RAX, &rax);
    }
    write_rsp(state.uc, rsp);
    write_rip(state.uc, ret);
    state.api_resume = true;
    uc_emu_stop(state.uc);
}

// Deterministic-stub call counting. The hook is
// range-scoped to each loader module; only an exact export-entry pc counts,
// so a stub call is exactly one hit regardless of stub body length. O(1)
// slot bump - no allocation on the hook path.
void on_stub_code([[maybe_unused]] uc_engine* uc, const std::uint64_t address, const std::uint32_t,
                  void* const user_data)
{
    auto* state = static_cast<SyscallRunState*>(user_data);
    if (state->dll_init_legs_active) {
        return; // engine-driven process attach, not the sample's usage
    }
    if (const auto it = state->stub_slots.find(address); it != state->stub_slots.end()) {
        ++state->stub_entries[it->second].count;
    }
}

// The C++ accept unwind: the accepting __CxxFrameHandler4 drove the REAL
// ntdll!RtlUnwindEx as guest code. The unwind machinery is stack-address
// sensitive (its local-frame walk spans the dispatch stack) and cannot run
// against the staged callback's engine stack, so the engine retires the
// dispatch handshake and re-delivers the same fault through the real guest
// dispatcher: KiUserExceptionDispatcher re-walks the frames, the handler
// re-runs its search, RtlUnwindEx drives the unwind callbacks, the
// accepting frame is re-called with the target-unwind record and the catch
// protocol completes (catch funclet, continuation transfer) - all as guest
// code, exactly the fidelity-mode chain.
void on_rtl_unwind_ex(uc_engine* const uc, [[maybe_unused]] const std::uint64_t address,
                      [[maybe_unused]] const std::uint32_t size, void* const user_data)
{
    auto* state = static_cast<SyscallRunState*>(user_data);
    if (state->fidelity_dispatch) {
        if (diag::seh_on()) {
            std::uint64_t target_frame = 0;
            std::uint64_t target_ip = 0;
            uc_reg_read(uc, UC_X86_REG_RCX, &target_frame);
            uc_reg_read(uc, UC_X86_REG_RDX, &target_ip);
            diag::emit(sheller::log::level::kDebug, diag::file_on(),
                       "[seh-cb] fidelity unwind-ex tf={:x} ti={:x}", target_frame, target_ip);
        }
        return; // fidelity dispatch: execute the real function
    }
    if (!state->seh.active || !state->seh.awaiting_callback || state->seh.layers.empty()) {
        return; // not a dispatch callback: execute the real function
    }
    seh::retire_dispatch(state->seh);
    seh::restore_snapshot(uc, state->seh, false);
    auto& facts = state->exception;
    facts.valid = true;
    facts.unhandled = false;
    facts.code = state->seh.code;
    facts.pc = state->seh.pc;
    for (std::size_t i = 0; i < state->seh.information_count && i < std::size(facts.information);
         ++i) {
        facts.information[i] = state->seh.information[i];
    }
    facts.information_count = state->seh.information_count;
    facts.replay_in_guest = true;
    uc_emu_stop(uc);
}

// dispatch by the intercepted entry address: one binary search over the
// sorted dispatch index. The span hooks fire on every instruction of every
// intercept-owning module, so a miss is the common case, not an anomaly:
// return before touching any uc_ call or run state, and let the instruction
// run. A hit dispatches through the ORIGINAL row the index kept - never the
// row's position in the table - because the identity columns are row-aligned
// with the plan's intercept list.
void on_intercept([[maybe_unused]] uc_engine* uc, const std::uint64_t address, const std::uint32_t,
                  void* const user_data)
{
    auto* state = static_cast<SyscallRunState*>(user_data);
    const auto* entry = find_intercept_span_entry(state->intercept_span_table, address);
    if (entry == nullptr) {
        return; // not an intercepted entry: no side effects
    }
    {
        // identity for the event emitted in intercept_return
        const auto row = entry->row;
        state->pending_intercept = static_cast<std::int32_t>(row);
        const auto id = static_cast<InterceptId>(state->intercept_ids[row]);
        // The directory-only families exist for the derived ntdll of the
        // directory route: their real bodies run fine on a capture route
        // (the captured world carries them initialised), and an engine
        // answer there replaces working real code - measured, DllE2E broke
        // on the capture route through this set. Everything registered
        // before this change answers on every route, as before.
        switch (id) {
        case InterceptId::kRtlImageNtHeader:
        case InterceptId::kRtlQueryPerformanceCounter:
        case InterceptId::kRtlQueryPerformanceFrequency:
        case InterceptId::kRtlInitializeSListHead:
        case InterceptId::kRtlInitializeSRWLock:
        case InterceptId::kRtlSrwLockOp:
        case InterceptId::kRtlDllShutdownInProgress:
        case InterceptId::kRtlInitializeCriticalSectionEx:
        case InterceptId::kRtlInitUnicodeStringEx:
        case InterceptId::kRtlNtStatusToDosError:
        case InterceptId::kRtlPebLockOp:
        case InterceptId::kRtlTryAcquirePebLock:
        case InterceptId::kRtlSetLastWin32Error:
        case InterceptId::kRtlCrtMemset:
        case InterceptId::kRtlCrtMemmove:
        case InterceptId::kRtlWcslen:
        case InterceptId::kRtlCopyMemory:
        case InterceptId::kLdrUnloadDll:
        case InterceptId::kRtlUtf8ToUnicode:
        case InterceptId::kRtlUnicodeToUtf8:
        case InterceptId::kRtlUnicodeToMultiByte:
        case InterceptId::kRtlPointerCookieOp:
            if (!state->loader_route) {
                state->pending_intercept = -1; // not handled: the real body runs
                return;
            }
            break;
        default:
            break;
        }
        switch (id) {
        case InterceptId::kVirtualAlloc:
            intercept_virtual_alloc(*state);
            break;
        case InterceptId::kVirtualProtect:
            intercept_virtual_protect(*state);
            break;
        case InterceptId::kVirtualFree:
            intercept_virtual_free(*state);
            break;
        case InterceptId::kLoadLibraryA:
        case InterceptId::kLoadLibraryW:
            intercept_load_library(*state, id == InterceptId::kLoadLibraryW);
            break;
        case InterceptId::kDllLoadResume:
            dll_load_resume(*state);
            break;
        case InterceptId::kDisableThreadLibraryCalls:
            intercept_disable_thread_library_calls(*state);
            break;
        case InterceptId::kGetStdHandle:
            intercept_get_std_handle(*state);
            break;
        case InterceptId::kInitializeCriticalSection:
        case InterceptId::kInitializeCriticalSectionAndSpinCount:
        case InterceptId::kEnterCriticalSection:
        case InterceptId::kLeaveCriticalSection:
        case InterceptId::kDeleteCriticalSection:
            intercept_critical_section(*state, id);
            break;
        case InterceptId::kFlsAlloc:
        case InterceptId::kFlsFree:
        case InterceptId::kFlsSetValue:
        case InterceptId::kFlsGetValue:
        case InterceptId::kTlsAlloc:
        case InterceptId::kTlsFree:
        case InterceptId::kTlsSetValue:
        case InterceptId::kTlsGetValue:
        case InterceptId::kAddVectoredExceptionHandler:
        case InterceptId::kRemoveVectoredExceptionHandler:
            intercept_fls_tls(*state, id);
            break;
        case InterceptId::kGetProcAddress:
            intercept_get_proc_address(*state);
            break;
        case InterceptId::kGetModuleHandleA:
        case InterceptId::kGetModuleHandleW:
            intercept_get_module_handle(*state, id == InterceptId::kGetModuleHandleW);
            break;
        case InterceptId::kExitProcess:
            intercept_exit_process(*state);
            break;
        case InterceptId::kRtlAllocateHeap:
            intercept_rtl_allocate_heap(*state);
            break;
        case InterceptId::kRtlFreeHeap:
            intercept_rtl_free_heap(*state);
            break;
        case InterceptId::kRtlReAllocateHeap:
            intercept_rtl_re_allocate_heap(*state);
            break;
        case InterceptId::kRtlCreateHeap:
            intercept_rtl_create_heap(*state);
            break;
        case InterceptId::kRtlDestroyHeap:
            intercept_rtl_destroy_heap(*state);
            break;
        case InterceptId::kRtlSizeHeap:
            intercept_rtl_size_heap(*state);
            break;
        case InterceptId::kLdrLoadDll:
            intercept_ldr_load_dll(*state);
            break;
        case InterceptId::kRegOpenKeyEx:
            intercept_reg_open(*state, state->intercept_names[row].back() == 'W');
            break;
        case InterceptId::kRegQueryValueEx:
            intercept_reg_query(*state);
            break;
        case InterceptId::kRegCloseKey:
            intercept_reg_close(*state);
            break;
        case InterceptId::kStrlen:
            intercept_strlen(*state);
            break;
        case InterceptId::kRtlImageNtHeader:
            intercept_rtl_image_nt_header(*state, state->intercept_names[row].ends_with("Ex"));
            break;
        case InterceptId::kRtlQueryPerformanceCounter:
            intercept_rtl_query_performance_counter(*state);
            break;
        case InterceptId::kRtlQueryPerformanceFrequency:
            intercept_rtl_query_performance_frequency(*state);
            break;
        case InterceptId::kRtlInitializeSListHead:
            intercept_rtl_slist_init(*state);
            break;
        case InterceptId::kRtlInitializeSRWLock:
            intercept_rtl_srw_init(*state);
            break;
        case InterceptId::kRtlSrwLockOp:
            intercept_rtl_srw_noop(*state);
            break;
        case InterceptId::kRtlDllShutdownInProgress:
            intercept_rtl_dll_shutdown_in_progress(*state);
            break;
        case InterceptId::kRtlInitializeCriticalSectionEx:
            intercept_rtl_initialize_critical_section_ex(*state);
            break;
        case InterceptId::kRtlInitUnicodeStringEx:
            intercept_rtl_init_unicode_string_ex(*state);
            break;
        case InterceptId::kRtlNtStatusToDosError:
            intercept_rtl_ntstatus_to_dos_error(*state);
            break;
        case InterceptId::kRtlPebLockOp:
            intercept_rtl_peb_lock_noop(*state);
            break;
        case InterceptId::kRtlTryAcquirePebLock:
            intercept_rtl_try_acquire_peb_lock(*state);
            break;
        case InterceptId::kRtlSetLastWin32Error:
            intercept_rtl_set_last_win32_error(*state);
            break;
        case InterceptId::kRtlCrtMemset:
            intercept_rtl_crt_memset(*state);
            break;
        case InterceptId::kRtlCrtMemmove:
            intercept_rtl_crt_memmove(*state);
            break;
        case InterceptId::kRtlWcslen:
            intercept_rtl_wcslen(*state);
            break;
        case InterceptId::kRtlCopyMemory:
            intercept_rtl_copy_memory(*state);
            break;
        case InterceptId::kLdrUnloadDll:
            intercept_ldr_unload_dll(*state);
            break;
        case InterceptId::kRtlUtf8ToUnicode:
            intercept_rtl_utf8_to_unicode(*state);
            break;
        case InterceptId::kRtlUnicodeToUtf8:
            intercept_rtl_unicode_to_utf8(*state);
            break;
        case InterceptId::kRtlUnicodeToMultiByte:
            intercept_rtl_unicode_to_multi_byte(*state);
            break;
        case InterceptId::kRtlPointerCookieOp:
            intercept_rtl_pointer_cookie(*state);
            break;
        }
    }
}

} // namespace sheller::engine
