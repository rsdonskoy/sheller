#include "run.h"

#include "avx_shim.h"
#include "diag_trace.h"
#include "dump_writer.h"
#include "engine_hooks.h"
#include "esp_target.h"
#include "exception_pipeline.h"
#include "intercept.h"
#include "run_apply.h"
#include "run_facts.h"
#include "run_plan.h"
#include "syscall_dispatch.h"

#include "../syscalls/syscall_number_map.h"
#include "../syscalls/syscall_policy.h"

#include <sheller/clock_policy.h>
#include <sheller/log.h>
#include <unicorn/unicorn.h>

#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <span>
#include <string_view>

namespace sheller::engine {
namespace {

struct BlockCounters {
    std::uint64_t blocks{};
    std::uint64_t entry_hits{};
    std::uint64_t entry_address{};
};

// Plain function pointer: the unicorn API takes callbacks as void* and the
// conversion from a lambda is not portable across compilers.
void on_block_callback(uc_engine*, const std::uint64_t address, const std::uint32_t,
                       void* const user_data)
{
    auto* block_counters = static_cast<BlockCounters*>(user_data);
    ++block_counters->blocks;
    if (address == block_counters->entry_address) {
        ++block_counters->entry_hits;
    }
}

// The name-parsed builtin seeds (real ntdll numbers resolved by name). The
// six contract APIs are deliberately absent: their semantics come from
// kSyntheticSyscalls, matched by name, so an API cannot answer with one
// builtin on the synthetic side and another here.
constexpr std::array<std::pair<std::string_view, syscalls::BuiltinHandler>, 22> kSeedBuiltins{
    std::pair<std::string_view, syscalls::BuiltinHandler>{
        "NtAllocateVirtualMemory", syscalls::BuiltinHandler::kAllocateMemory},
    {"NtCreateSection", syscalls::BuiltinHandler::kCreateSection},
    {"NtOpenSection", syscalls::BuiltinHandler::kOpenSection},
    {"NtMapViewOfSection", syscalls::BuiltinHandler::kMapViewOfSection},
    {"NtQueryInformationProcess", syscalls::BuiltinHandler::kQueryZero},
    // The real Ldr's post-map policy
    // check reads the WNF-published loader policy state and
    // fails the load (FAST_FAIL path) when the query is denied
    // (packed corpus, 2026-09-30). Zeroed state = policy not
    // enforced - the deterministic desktop answer.
    {"NtQueryWnfStateData", syscalls::BuiltinHandler::kQueryZero},
    {"NtQueryWnfStateNameInformation", syscalls::BuiltinHandler::kQueryZero},
    // the post-map policy flow emits a trace event and maps a
    // denial of the emit into a fatal load failure
    {"NtTraceEvent", syscalls::BuiltinHandler::kAccept},
    {"NtQuerySystemInformation", syscalls::BuiltinHandler::kQueryZero},
    {"NtOpenEvent", syscalls::BuiltinHandler::kOpenEvent},
    {"NtSetInformationProcess", syscalls::BuiltinHandler::kAccept},
    {"NtQueryInformationJobObject", syscalls::BuiltinHandler::kQueryZero},
    {"NtQueryDebugFilterState", syscalls::BuiltinHandler::kAccept},
    {"NtSetSystemInformation", syscalls::BuiltinHandler::kAccept},
    {"NtProtectVirtualMemory", syscalls::BuiltinHandler::kProtectVirtualMemory},
    {"NtWaitForMultipleObjects", syscalls::BuiltinHandler::kWaitMultiple},
    {"NtRaiseException", syscalls::BuiltinHandler::kRaiseException},
    {"NtQueryVirtualMemory", syscalls::BuiltinHandler::kQueryVirtualMemory},
    // The loader's AppPolicy preamble queries the
    // calling thread (class 0x2a) between the token check and
    // the DLL open; the desktop answers it, a denial there is
    // an error branch native never walks
    {"NtQueryInformationThread", syscalls::BuiltinHandler::kQueryZero},
    // The loader's mapped-module path issues a QPC
    // after the file-backed map; the desktop answers it, a
    // rejection there ends the load
    {"NtQueryPerformanceCounter", syscalls::BuiltinHandler::kQueryPerformanceCounter},
    // Loader-initiated event/handle objects (the shell corpus's init chain).
    // Committed after every existing seed (see kDeferredSeedNames): a name
    // that resolves onto an occupied number must leave that policy alone.
    {"NtCreateEvent", syscalls::BuiltinHandler::kCreateEvent},
    {"NtDuplicateObject", syscalls::BuiltinHandler::kDuplicateObject}};

// The seeds committed only after every pre-existing binding: set_builtin
// overwrites, so a late name-parsed binding must never replace a policy an
// earlier seed (or an explicit rejection override still to come) owns.
constexpr std::array<std::string_view, 2> kDeferredSeedNames{"NtCreateEvent", "NtDuplicateObject"};

constexpr bool is_deferred_seed(const std::string_view name)
{
    for (const auto deferred : kDeferredSeedNames) {
        if (name == deferred) {
            return true;
        }
    }
    return false;
}

} // namespace

// Entry proof: spin on the patched entry for a fixed instruction count.
std::expected<BoundedRun, RebuildFailure> run_entry_proof(PreparedGuest& guest)
{
    BlockCounters counters{
        .blocks = 0, .entry_hits = 0, .entry_address = guest.metadata.entry_address};
    uc_hook block_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &block_hook, UC_HOOK_BLOCK,
                    reinterpret_cast<void*>(on_block_callback), &counters, 1, 0) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }

    const auto entry = guest.metadata.entry_address;
    const uc_err run_error =
        uc_emu_start(guest.unicorn.get(), entry, 0, 0, kEntryProofInstructionCount);

    std::uint64_t final_rip = 0;
    if (uc_reg_read(guest.unicorn.get(), UC_X86_REG_RIP, &final_rip) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    const RebuildStats stats{.reached_entry = false,
                             .blocks = counters.blocks,
                             .entry_hits = counters.entry_hits,
                             .final_rip = final_rip};

    if (run_error != UC_ERR_OK) {
        return std::unexpected(RebuildFailure{RebuildError::kEmulationFailure,
                                              static_cast<std::uint32_t>(run_error), stats});
    }
    if (counters.entry_hits == 0 || final_rip != entry) {
        return std::unexpected(RebuildFailure{RebuildError::kEntryNotReached, 0, stats});
    }
    return BoundedRun{std::move(guest.unicorn), RebuildStats{.reached_entry = true,
                                                             .blocks = counters.blocks,
                                                             .entry_hits = counters.entry_hits,
                                                             .final_rip = final_rip}};
}

// Assembles the syscall-run state: decides the run plan (pure), then applies it
// (the write half). The orchestration stays here so callers keep one entry
// point; the two halves live in run_plan.* and run_apply.*.
std::expected<void, SyscallRunFailure>
assemble_run_state(PreparedGuest& guest, const SyscallRunOptions& options, const FactChannel& facts,
                   const GuestFacts& guest_facts, SyscallRunState& state)
{
    // The orchestration: decide once (pure), then apply with the original
    // write order. The two halves are separate functions so the split's
    // boundary is visible at the call site.
    auto plan = build_run_plan(guest, guest_facts, options);
    if (!plan) {
        return std::unexpected(std::move(plan.error()));
    }
    return apply_run_plan(guest, options, facts, guest_facts, *plan, state);
}

// The deferred name-parsed bindings (D3). Each binds only when its stub
// decoded into a number, exactly one resolved Nt* name carries that number,
// and no existing policy entry owns it: set_builtin overwrites, and a
// name-parsed late binding must never replace an earlier seed. A number
// shared with another resolved name keeps its existing default deny.
void commit_deferred_name_builtins(syscalls::PolicyTable& policy,
                                   const std::span<const syscalls::SyscallNumberEntry> resolved)
{
    std::map<std::uint32_t, std::size_t> names_per_number;
    for (const auto& entry : resolved) {
        ++names_per_number[entry.number];
    }
    for (const auto name : kDeferredSeedNames) {
        auto builtin = syscalls::BuiltinHandler::kNone;
        for (const auto& seed : kSeedBuiltins) {
            if (seed.first == name) {
                builtin = seed.second;
                break;
            }
        }
        if (builtin == syscalls::BuiltinHandler::kNone) {
            continue; // no seed row: nothing to commit
        }
        const auto hit = std::find_if(resolved.begin(), resolved.end(), [name](const auto& entry) {
            return name == std::string_view(entry.name.data());
        });
        if (hit == resolved.end()) {
            continue; // stub absent or undecodable
        }
        if (names_per_number[hit->number] != 1) {
            continue; // another resolved Nt* name shares the number
        }
        if (policy.contains(hit->number)) {
            continue; // an existing seed or override owns the number
        }
        policy.set_builtin(hit->number, builtin);
    }
}

// Seeds the policy table with the built-in semantics (real numbers resolved
// from the guest ntdll), applies the caller's rejection overrides and runs
// the environment self-consistency passes. Returns the resolved ntdll base.
std::uint64_t seed_policy_and_normalize(PreparedGuest& guest, const SyscallRunOptions& options,
                                        SyscallRunState& state)
{
    // ucrt AppPolicy termination-mode pre-seed: RETIRED (2026-10-02). This block used to pre-seed
    // ucrtbase's AppPolicy cache with a synthesized desktop stub because the delay-load of
    // kernel.appcore.dll could not complete against a replayed loader. The native-aligned answer
    // surface (KnownDlls honest absence, the file-backed SEC_IMAGE section
    // path, the token/thread-query/perf-counter truths, and the QAF answer
    // that preserves the loader frame's GS cookie slot) lets the real
    // delay-load complete - the exit path resolves the REAL
    // AppPolicyGetProcessTerminationMethod from the mapped module and the
    // packed corpus's no-arg replay matches native byte-for-byte without the
    // seed. The SHELLER_NO_APPPOLICY_PRESEED diagnostic switch is gone with
    // it: there is no seed left to bypass.

    // Real-number registration: the build-specific
    // numbers of the seed functions come from the guest ntdll itself, so
    // the same builtin semantics answer real samples. Unknown names stay
    // default deny - full emulation, never pass-through.
    std::uint64_t ntdll_base = 0;
    if (const auto ntdll_index = guest.map.module_index_by_name("ntdll.dll")) {
        ntdll_base = guest.map.module(*ntdll_index).base;
    }
    if (ntdll_base != 0) {
        // The unpacking stubs' memory-management calls join as minimal
        // semantics: allocation maps deterministic
        // guest memory, the section family accepts so UPX-class stubs run
        // their course. The query/set family answers the policy and
        // mitigation checks ntdll's own dispatcher performs before it can
        // walk frames - a rejection there derails the real dispatch into
        // garbage (a known unwind crash). Unknown names stay default deny.
        // The six contract APIs are deliberately absent: their semantics come
        // from kSyntheticSyscalls below, matched by name, so an API cannot
        // answer with one builtin on the synthetic side and another here.
        const auto resolved_syscalls =
            syscalls::enumerate_ntdll_syscalls(guest.unicorn.get(), ntdll_base);
        for (const auto& resolved : resolved_syscalls) {
            for (const auto& seed : kSeedBuiltins) {
                if (is_deferred_seed(seed.first)) {
                    continue; // committed after every existing binding (D3)
                }
                if (std::string_view(resolved.name.data()) == seed.first) {
                    state.policy.set_builtin(resolved.number, seed.second);
                }
            }
            // The contract rows keep the builtin next to the name, so the real
            // number of the same API lands on the same semantics instead of a
            // second hand-written pair that can disagree with the first.
            for (const auto& synthetic : syscalls::kSyntheticSyscalls) {
                if (std::string_view(resolved.name.data()) == synthetic.name) {
                    state.policy.set_builtin(resolved.number, synthetic.builtin);
                }
            }
            // Heap-fidelity: the engine has no
            // filesystem, so the loader's DLL-load probes must fail with the
            // status real Windows uses for a missing object. The plain
            // ACCESS_DENIED default deny sends LdrpLoadDllInternal down an
            // unusual failure path whose cleanup dies on the packed corpus.
            // Real file semantics for the sample's
            // own opens - the payload's fopen must succeed with real bytes
            // for the work path to run. A missing host file answers
            // OBJECT_NAME_NOT_FOUND (the loader's DLL probes keep the real
            // failure path), NtReadFile serves the captured host bytes.
            if (std::string_view(resolved.name.data()) == "NtCreateFile" ||
                std::string_view(resolved.name.data()) == "NtOpenFile") {
                state.policy.set_builtin(resolved.number, syscalls::BuiltinHandler::kCreateFile);
            }
            if (std::string_view(resolved.name.data()) == "NtReadFile") {
                state.policy.set_builtin(resolved.number, syscalls::BuiltinHandler::kReadFile);
            }
            if (std::string_view(resolved.name.data()) == "NtQueryInformationFile") {
                state.policy.set_builtin(resolved.number,
                                         syscalls::BuiltinHandler::kQueryInformationFile);
            }
            if (std::string_view(resolved.name.data()) == "NtQueryAttributesFile") {
                state.policy.set_builtin(resolved.number,
                                         syscalls::BuiltinHandler::kQueryAttributesFile);
            }
            if (std::string_view(resolved.name.data()) == "NtClose") {
                state.policy.set_builtin(resolved.number, syscalls::BuiltinHandler::kClose);
            }
            // The loader's AppPolicy preamble opens the calling thread's
            // impersonation token before the DLL open; the native desktop
            // answer for a plain main thread is STATUS_NO_TOKEN. The old
            // default deny (ACCESS_DENIED) sent the replayed loader down an
            // error branch native never walks. A rejection with the honest
            // status keeps the probe shape (no side effects) - any caller
            // still fails, it just fails the way the desktop fails.
            if (std::string_view(resolved.name.data()) == "NtOpenThreadToken") {
                state.policy.set_entry(
                    resolved.number,
                    syscalls::PolicyEntry{.kind = syscalls::EntryKind::kReject,
                                          .reject_status = syscalls::kStatusNoToken,
                                          .builtin = syscalls::BuiltinHandler::kNone});
            }
            // the x86 fidelity dispatch resumes through NtContinue; the
            // engine-side dispatcher applies the context itself, so this
            // seed stays fidelity-only and x86-shaped
            if (state.fidelity_dispatch && state.guest_mode == GuestMode::kX86 &&
                std::string_view(resolved.name.data()) == "NtContinue") {
                state.policy.set_builtin(resolved.number, syscalls::BuiltinHandler::kContinue);
            }
        }
        // Deferred name-parsed bindings last: every existing seed is in
        // place, so the conflict checks below can see what owns a number.
        commit_deferred_name_builtins(state.policy, resolved_syscalls);
    }

    for (const auto& [number, status] : options.reject_overrides) {
        state.policy.set_entry(number, syscalls::PolicyEntry{.kind = syscalls::EntryKind::kReject,
                                                             .reject_status = status});
    }

    // Environment self-consistency: keep the modules'
    // baked CPU-feature caches agreeing with the masked CPUID.
    normalize_isa_feature_gates(guest.unicorn.get(), guest.map);

    // Same self-consistency class for the loader's
    // baked CFG dispatch behavior - the replayed ntdll runs the Win11
    // shadow-stack-compatible registration whose backing the replay lacks;
    // the gate flip presents the process as SCP-dispatch-off (the Windows 10
    // shape, and what the engine's own mitigation answers already claim).
    normalize_scp_cfg_gate(
        guest.unicorn.get(), ntdll_base,
        ntdll_base != 0 ? guest.map.module(*guest.map.module_index_by_name("ntdll.dll")).size : 0);
    return ntdll_base;
}

// Runs the TLS callback legs ahead of the entry, in array order. Each leg
// starts at the callback with a return address pointing at the entry; the
// leg stops the moment execution reaches it, so the callback's ret is the
// hand-off back to the scheduler.
std::expected<void, SyscallRunFailure> run_tls_callback_legs(PreparedGuest& guest)
{
    // TLS callbacks: run before the entry, in
    // array order. Each leg starts at the callback with a return address
    // pointing at the entry; the leg stops the moment execution reaches it,
    // so the callback's ret is the hand-off back to the scheduler.
    uc_err tls_error = UC_ERR_OK;
    for (const auto callback : guest.tls_callbacks) {
        constexpr std::uint64_t kTlsLegBudget = 1000000;
        const auto& layout = layout_for(guest.guest_mode);
        const std::uint64_t magic = guest.metadata.entry_address;
        std::uint64_t rsp = layout.stack_base + layout.stack_size - 0x1000;
        if (guest.guest_mode == GuestMode::kX86) {
            // stdcall callback(base, reason, reserved): the stack at entry must
            // hold [esp]=return, [esp+4]=base, [esp+8]=reason, [esp+12]=reserved
            // (args pushed right-to-left under the return slot; callee cleans).
            rsp = (rsp - 4) & ~0x3ULL;
            const std::uint32_t reserved = 0;
            rsp -= 4;
            uc_mem_write(guest.unicorn.get(), rsp, &reserved, sizeof reserved);
            const std::uint32_t reason = 1; // DLL_PROCESS_ATTACH
            rsp -= 4;
            uc_mem_write(guest.unicorn.get(), rsp, &reason, sizeof reason);
            const auto image_base32 = static_cast<std::uint32_t>(guest.metadata.image_base);
            rsp -= 4;
            uc_mem_write(guest.unicorn.get(), rsp, &image_base32, sizeof image_base32);
            rsp -= 4;
            const auto magic32 = static_cast<std::uint32_t>(magic);
            uc_mem_write(guest.unicorn.get(), rsp, &magic32, sizeof magic32);
            write_rsp(guest.unicorn.get(), rsp);
        } else {
            rsp = (rsp - 8) & ~0xFULL; // keep 16-byte alignment for the return slot
            rsp -= 8;
            uc_mem_write(guest.unicorn.get(), rsp, &magic, sizeof magic);
            write_rsp(guest.unicorn.get(), rsp);
            uc_reg_write(guest.unicorn.get(), UC_X86_REG_RCX, &guest.metadata.image_base);
            std::uint64_t reason = 1; // DLL_PROCESS_ATTACH
            uc_reg_write(guest.unicorn.get(), UC_X86_REG_RDX, &reason);
            std::uint64_t reserved = 0;
            uc_reg_write(guest.unicorn.get(), UC_X86_REG_R8, &reserved);
        }
        tls_error = uc_emu_start(guest.unicorn.get(), callback, magic, 0, kTlsLegBudget);
        if (tls_error != UC_ERR_OK) {
            return std::unexpected(SyscallRunFailure{
                SyscallRunError::kEmulationFailure, static_cast<std::uint32_t>(tls_error), {}, {}});
        }
    }
    return {};
}

// Directory route: arm one process-attach leg. The initialiser runs with
// DLL_PROCESS_ATTACH arguments and a zero return address. The zero is the
// leg boundary, not a crash: the main loop runs every leg with until=0, and
// unicorn stops the leg when rip reaches that address - the initialiser's
// ret pops the sentinel and lands there (the same stop the main loop's
// crash check keys on, which the boundary handler below must therefore
// consume first).
void arm_dll_init_leg(PreparedGuest& guest, const std::uint64_t entry_va,
                      const std::uint64_t module_base)
{
    const auto& layout = layout_for(guest.guest_mode);
    const bool x64 = guest.guest_mode == GuestMode::kX64;
    std::uint64_t rsp = layout.stack_base + layout.stack_size - 0x1000;
    if (!x64) {
        // stdcall initialiser(base, reason, reserved): the stack at entry
        // holds [esp] = return, then the three arguments, right to left.
        rsp = (rsp - 4) & ~std::uint64_t{0x3};
        const std::uint32_t reserved = 0;
        rsp -= 4;
        uc_mem_write(guest.unicorn.get(), rsp, &reserved, sizeof reserved);
        const std::uint32_t reason = 1; // DLL_PROCESS_ATTACH
        rsp -= 4;
        uc_mem_write(guest.unicorn.get(), rsp, &reason, sizeof reason);
        const auto base32 = static_cast<std::uint32_t>(module_base);
        rsp -= 4;
        uc_mem_write(guest.unicorn.get(), rsp, &base32, sizeof base32);
        rsp -= 4;
        const std::uint32_t sentinel = 0;
        uc_mem_write(guest.unicorn.get(), rsp, &sentinel, sizeof sentinel);
        write_rsp(guest.unicorn.get(), rsp);
    } else {
        rsp = (rsp - 8) & ~std::uint64_t{0xF}; // keep 16-byte alignment
        rsp -= 8;
        const std::uint64_t sentinel = 0;
        uc_mem_write(guest.unicorn.get(), rsp, &sentinel, sizeof sentinel);
        write_rsp(guest.unicorn.get(), rsp);
        uc_reg_write(guest.unicorn.get(), UC_X86_REG_RCX, &module_base);
        std::uint64_t reason = 1; // DLL_PROCESS_ATTACH
        uc_reg_write(guest.unicorn.get(), UC_X86_REG_RDX, &reason);
        std::uint64_t reserved = 0;
        uc_reg_write(guest.unicorn.get(), UC_X86_REG_R8, &reserved);
    }
    write_rip(guest.unicorn.get(), entry_va);
}

// The sample's entry face, saved before the first leg and restored when the
// queue empties: a DllMain is a full function call entitled to leave every
// register at any ABI-legal value. Restoring only rsp/rax left the packed
// decompressor with a clobbered rbp and it read below the image (measured).
void save_entry_face(PreparedGuest& guest, SyscallRunState& state)
{
    const std::size_t gpr_count = gpr_count_for(guest.guest_mode);
    state.dll_init_saved_gpr.assign(gpr_count, 0);
    for (std::size_t i = 0; i < gpr_count; ++i) {
        uc_reg_read(guest.unicorn.get(), gpr_register_for(guest.guest_mode, i),
                    &state.dll_init_saved_gpr[i]);
    }
    state.dll_init_saved_rip = read_rip(guest.unicorn.get());
}

void restore_entry_face(PreparedGuest& guest, SyscallRunState& state)
{
    for (std::size_t i = 0; i < state.dll_init_saved_gpr.size(); ++i) {
        uc_reg_write(guest.unicorn.get(), gpr_register_for(guest.guest_mode, i),
                     &state.dll_init_saved_gpr[i]);
    }
    write_rip(guest.unicorn.get(), state.dll_init_saved_rip);
}

// Registers the run-scoped unicorn hooks: the diagnostic windows, the
// syscall/cpuid/rdtsc instruction hooks, the behavior monitored windows,
// the block/intr/invalid-memory hooks, the per-module intercept spans plus
// the per-row solo hooks and the C++ accept takeover on ntdll!RtlUnwindEx.
// The write-prot hook stays with the caller (it needs the caller-owned
// ledger).
std::expected<void, SyscallRunFailure> register_run_hooks(PreparedGuest& guest,
                                                          const SyscallRunOptions& options,
                                                          SyscallRunState& state,
                                                          std::uint64_t sample_image_size)
{
    // Diagnostic per-instruction code window: same gating shape as the
    // per-write window - a range-scoped hook costs nothing outside it.
    // The three flags below are the SHELLER_HOOK_TRACE inventory of the code
    // hooks this function registers; they are read once at the end.
    bool diag_code_registered = false;
    bool behavior_code_registered = false;
    bool unwind_registered = false;
    uc_hook diag_code_hook = 0;
    if (options.diag_code_hit && options.diag_code_window_lo != 0 &&
        options.diag_code_window_hi > options.diag_code_window_lo) {
        if (uc_hook_add(guest.unicorn.get(), &diag_code_hook, UC_HOOK_CODE,
                        reinterpret_cast<void*>(on_diag_code_window), &state,
                        options.diag_code_window_lo, options.diag_code_window_hi) != UC_ERR_OK) {
            return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
        }
        diag_code_registered = true;
    }

    // Diagnostic per-write window: registered
    // only when the harness gates it with a window and a callback - a
    // range-scoped hook costs nothing outside the window.
    uc_hook diag_write_hook = 0;
    if (options.diag_write_hit && options.diag_write_window_lo != 0 &&
        options.diag_write_window_hi > options.diag_write_window_lo) {
        if (uc_hook_add(guest.unicorn.get(), &diag_write_hook, UC_HOOK_MEM_WRITE,
                        reinterpret_cast<void*>(on_diag_write_window), &state,
                        options.diag_write_window_lo, options.diag_write_window_hi) != UC_ERR_OK) {
            return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
        }
    }

    uc_hook syscall_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &syscall_hook, UC_HOOK_INSN,
                    reinterpret_cast<void*>(on_syscall_callback), &state, 1, 0,
                    UC_X86_INS_SYSCALL) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    uc_hook cpuid_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &cpuid_hook, UC_HOOK_INSN,
                    reinterpret_cast<void*>(on_cpuid_callback), &state, 1, 0,
                    UC_X86_INS_CPUID) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    uc_hook rdtsc_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &rdtsc_hook, UC_HOOK_INSN,
                    reinterpret_cast<void*>(on_rdtsc_callback), &state, 1, 0,
                    UC_X86_INS_RDTSC) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    uc_hook rdtscp_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &rdtscp_hook, UC_HOOK_INSN,
                    reinterpret_cast<void*>(on_rdtscp_callback), &state, 1, 0,
                    UC_X86_INS_RDTSCP) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    // Behavior monitored windows: memory windows from
    // snapshot facts (TEB/PEB pages + KUSER) and the monitored code window
    // over the sample's own image. Everything outside stays unhooked.
    if (state.behavior_sink) {
        std::vector<std::uint64_t> read_windows;
        if (guest.metadata.teb_address != 0) {
            read_windows.push_back(guest.metadata.teb_address & ~(kLedgerPageSize - 1));
        }
        if (guest.metadata.peb_address != 0) {
            read_windows.push_back(guest.metadata.peb_address & ~(kLedgerPageSize - 1));
        }
        read_windows.push_back(0x7FFE0000); // KUSER_SHARED_DATA
        std::ranges::sort(read_windows);
        read_windows.erase(std::unique(read_windows.begin(), read_windows.end()),
                           read_windows.end());
        for (const auto page : read_windows) {
            uc_hook read_window = 0;
            if (uc_hook_add(guest.unicorn.get(), &read_window, UC_HOOK_MEM_READ,
                            reinterpret_cast<void*>(on_behavior_mem_read), &state, page,
                            page + kLedgerPageSize) != UC_ERR_OK) {
                return std::unexpected(
                    SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
            }
        }
        if (sample_image_size != 0) {
            uc_hook code_window = 0;
            if (uc_hook_add(guest.unicorn.get(), &code_window, UC_HOOK_CODE,
                            reinterpret_cast<void*>(on_behavior_code), &state,
                            guest.metadata.image_base,
                            guest.metadata.image_base + sample_image_size) != UC_ERR_OK) {
                return std::unexpected(
                    SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
            }
            behavior_code_registered = true;
        }
    }

    uc_hook block_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &block_hook, UC_HOOK_BLOCK,
                    reinterpret_cast<void*>(on_syscall_run_block), &state, 1, 0) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    uc_hook intr_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &intr_hook, UC_HOOK_INTR,
                    reinterpret_cast<void*>(on_intr_callback), &state, 1, 0) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    uc_hook mem_invalid_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &mem_invalid_hook, UC_HOOK_MEM_INVALID,
                    reinterpret_cast<void*>(on_mem_invalid_callback), &state, 1, 0) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    uc_hook insn_invalid_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &insn_invalid_hook, UC_HOOK_INSN_INVALID,
                    reinterpret_cast<void*>(on_insn_invalid_callback), &state, 1, 0) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }

    // Loader-route API interception: one range-bound code hook per
    // intercept-owning module plus one 1-byte hook per solo row (sentinel
    // attribution, or a row the selected spans fail to cover exactly once),
    // all sharing the by-address dispatcher. The apply stage built both lists
    // under the coverage hard invariant: every intercept row is registered
    // either through its module's span or as its own hook - a silently
    // dropped intercept is structurally unreachable. No arch/mode branch and
    // no module-name or fixed-base special case: the lists are all the
    // registration site knows.
    for (const auto& span : state.intercept_spans) {
        uc_hook api_hook = 0;
        const uc_err api_error = uc_hook_add(guest.unicorn.get(), &api_hook, UC_HOOK_CODE,
                                             reinterpret_cast<void*>(on_intercept), &state,
                                             span.base, span.base + span.size);
        if (api_error != UC_ERR_OK) {
            return std::unexpected(SyscallRunFailure{
                SyscallRunError::kUnicornFailure, static_cast<std::uint32_t>(api_error), {}, {}});
        }
    }
    for (const auto va : state.intercept_solo_vas) {
        uc_hook api_hook = 0;
        const uc_err api_error =
            uc_hook_add(guest.unicorn.get(), &api_hook, UC_HOOK_CODE,
                        reinterpret_cast<void*>(on_intercept), &state, va, va + 1);
        if (api_error != UC_ERR_OK) {
            return std::unexpected(SyscallRunFailure{
                SyscallRunError::kUnicornFailure, static_cast<std::uint32_t>(api_error), {}, {}});
        }
    }

    // The C++ accept handoff hook on ntdll!RtlUnwindEx: an active engine
    // dispatch reaching this export means the accepting handler drove the
    // real unwind machinery - the hook retires the handshake and re-delivers
    // the fault through the guest dispatcher (intercept.cpp). Fidelity mode
    // only traces there. A missing export (synthetic ntdll) skips the hook -
    // the C++ unwind then degrades to the unhandled fallback, as scoped.
    if (guest.guest_mode == GuestMode::kX64) {
        const auto ntdll = guest.map.module_index_by_name("ntdll.dll");
        if (ntdll.has_value()) {
            const auto unwind_va = syscalls::resolve_export(
                guest.unicorn.get(), guest.map.module(*ntdll).base, "RtlUnwindEx");
            if (unwind_va.has_value() && unwind_va.value() != 0) {
                state.rtl_unwind_address = unwind_va.value();
                uc_hook unwind_hook = 0;
                if (uc_hook_add(guest.unicorn.get(), &unwind_hook, UC_HOOK_CODE,
                                reinterpret_cast<void*>(on_rtl_unwind_ex), &state,
                                state.rtl_unwind_address,
                                state.rtl_unwind_address + 1) != UC_ERR_OK) {
                    return std::unexpected(
                        SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
                }
                unwind_registered = true;
            }
        }
    }
    // SHELLER_HOOK_TRACE: the code-hook half registered here. The apply stage
    // printed the trap/stub half; the intercepts count is the intercept table
    // length N and spans+solo is the hook count this half adds for them, so
    // with the budget's own count hook the two lines still read as one chain.
    if (diag::wanted(sheller::log::level::kDebug, diag::hook_on())) {
        diag::emit(sheller::log::level::kDebug, true,
                   "[hookinv] code: diag={} behavior={} intercepts={} spans={} solo={} unwind={}",
                   diag_code_registered ? 1 : 0, behavior_code_registered ? 1 : 0,
                   state.intercept_vas.size(), state.intercept_spans.size(),
                   state.intercept_solo_vas.size(), unwind_registered ? 1 : 0);
    }
    return {};
}

// Produces the run verdict: drains the stub tally, snapshots the stats,
// writes the exit-time dump for the four deterministic stops, and
// translates everything else (crash fallback, emulation error, budget or
// timeout expiry) into the typed failure.
std::expected<SyscallRunStats, SyscallRunFailure>
finish_run(SyscallRunState& state, PreparedGuest& guest, const SyscallRunOptions& options,
           std::uint64_t ntdll_base, uc_err run_error,
           const std::chrono::steady_clock::time_point run_started);

// Syscall run: rebuild, attach the policy, execute until the guest
// terminates or the budget/timeout expires.

std::expected<SyscallRunStats, SyscallRunFailure>
run_syscalls(PreparedGuest& guest, const SyscallRunOptions& options, const FactChannel& facts)
{
    // The module source table is a construction fact: deliver it before any
    // state assembly or hook registration can fail the run - a run that
    // never executes still carries its provenance.
    if (options.module_source_sink) {
        for (const auto& [name, source] : guest.module_sources) {
            options.module_source_sink(name, system_module_source_spelling(source));
        }
    }
    SyscallRunState state;
    // The clock: a container's pinned policy when it carries a clock block,
    // the engine default otherwise - either way the run's answers are a pure
    // function of the block count under one fixed policy. The publication
    // channel is the world's host-backed KUSER page, when the world maps one.
    state.clock = guest.clock_policy ? *guest.clock_policy : snapshot::default_clock_policy();
    state.kuser_host_page = guest.kuser_host_page.get();
    // The read-only facts are gathered once, before any write assembly: the
    // PEB-derived cwd, the ntdll number <-> name tables, and the sample
    // module's index/image span feed both the state assembly and the write
    // ledger below.
    const GuestFacts guest_facts = snapshot_guest_facts(guest);
    if (const auto assembled = assemble_run_state(guest, options, facts, guest_facts, state);
        !assembled) {
        return std::unexpected(assembled.error());
    }
    std::uint64_t ntdll_base = seed_policy_and_normalize(guest, options, state);
    // Write ledger: every guest memory write marks its page dirty in the
    // owning snapshot region. Writer attribution needs the sample's full image
    // span (base + SizeOfImage from the module record at the snapshot image
    // base) - a capture splits the image into several protection regions, so a
    // bare base check would drop the body writes. The ledger object stays on
    // this stack (it must outlive the apply stage and the whole run; the run
    // state only carries its pointer).
    const std::uint64_t sample_image_size = guest_facts.sample_image_size;
    MemWriteLedger write_ledger(guest.regions, guest.metadata.image_base, sample_image_size);
    uc_hook mem_write_hook = 0;
    if (uc_hook_add(guest.unicorn.get(), &mem_write_hook, UC_HOOK_MEM_WRITE_PROT,
                    reinterpret_cast<void*>(on_mem_write_prot_callback), &state, 1,
                    0) != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
    }
    state.write_ledger = &write_ledger;
    // x86 SEH transition + scratch range: the engine maps it UC_PROT_ALL, so
    // the engine itself edits it (dispatcher staging, callback structs). The
    // out-parameter validation must see it writable, but it must NOT join the
    // fault-based dirty tracking (no first-touch grant, no dirty page, no
    // sample-writer verdict, no dump selection). The engine-owned query record
    // gives exactly that split.
    if (guest.guest_mode == GuestMode::kX86) {
        write_ledger.add_engine_region(state.seh.trampoline, 0x21000, kPageExecuteReadwrite);
    }
    // The live wow64 stub page joins the same way: engine-owned, answered
    // execute-read (never writable through an out-parameter) and kept out of
    // the tracked regions - no first-touch grant, no dirty page, no dump
    // span, no sample-writer verdict. The seed wrote it through uc_mem_write
    // before any hook existed, so the seed itself produces no event.
    if (guest.wow64_stub_page.has_value()) {
        write_ledger.add_engine_region(guest.wow64_stub_page->base, kLoaderWow64StubPageBytes,
                                       kPageExecuteRead);
    }

    if (const auto hooks = register_run_hooks(guest, options, state, sample_image_size); !hooks) {
        return std::unexpected(hooks.error());
    }
    // The clock's first KUSER publication, forced: the container's seed bytes
    // (the synthetic fixed tick, or the captured world's) must not leak
    // through the TickCount fields - from here on the memory image reads
    // back the pure function of `blocks`, starting at tick(blocks = 0)
    // before any guest code (TLS legs included) executes.
    publish_kusd_ticks(state, true);
    if (const auto tls = run_tls_callback_legs(guest); !tls) {
        return std::unexpected(tls.error());
    }
    // Directory route: the mapped runtime DLLs' process attach runs as the
    // first main-loop legs, ahead of the sample's entry. The legs ride the
    // main loop's own resume machinery (write-prot grants, the AVX shim,
    // exception dispatch, intercept resume) instead of a private emulation
    // loop: a ucrtbase DllMain exercises every one of those paths. The
    // boundary is the initialiser's ret to the zero sentinel - the until
    // address - handled at the loop's rip-0 check. The esp window is scoped
    // on the entry face (post legs), so install moves to that boundary for
    // the leg route.
    if (!guest.dll_init_entries.empty()) {
        state.dll_init_queue = guest.dll_init_entries;
        state.dll_init_index = 0;
        save_entry_face(guest, state);
        state.dll_init_legs_active = true;
        if (log::would_log(log::level::kDebug)) {
            log::debug(std::format(
                "engine init leg 1/{}: entry=0x{:x} base=0x{:x}", state.dll_init_queue.size(),
                state.dll_init_queue.front().entry_va, state.dll_init_queue.front().module_base));
        }
        arm_dll_init_leg(guest, state.dll_init_queue.front().entry_va,
                         state.dll_init_queue.front().module_base);
    }
    // The esp stop target: the entry face is the world's starting registers
    // (post TLS legs), the window comes from the static save-extent scan,
    // and a run that never asked for an esp goal returns without touching
    // the guest. The leg route installs at its queue-exhaustion boundary
    // instead, where the face is back.
    if (state.dll_init_queue.empty()) {
        esp_target::install(guest.unicorn.get(), guest, state);
    }
    // Multi-leg loop: the first leg runs guest code; an exception stops the
    // leg and the next leg executes the real dispatcher (which itself runs
    // handlers and resumes the guest). Each leg is bounded by the full
    // instruction budget and wall-clock timeout; a guest cycling distinct
    // exceptions is therefore bounded by time, and repeated identical
    // deliveries by the dispatch guard.
    const auto entry = guest.metadata.entry_address;
    std::uint64_t begin = entry;
    if (!state.dll_init_queue.empty()) {
        begin = state.dll_init_queue.front().entry_va;
    }
    uc_err run_error = UC_ERR_OK;
    const auto run_started = std::chrono::steady_clock::now();
    // The one host-side diagnostic at the point where every run route
    // converges: the snapshot replay and the loader run both arrive here
    // through run_syscalls, so a single record says "the emulation started"
    // for either. Level kDebug on purpose - the facade's installed threshold is
    // kWarning by default, so a host that never lowered it sees nothing and the
    // observable stream (artifacts, event ledger, goldens) stays byte-for-byte
    // untouched. It is also what makes the sink round-trip assertable across the
    // library boundary: this record is raised inside the shared library by code
    // it linked statically, and the exported log::set_sink is the only public
    // way to install the sink it lands in (see shared_api_test - a binary that
    // carried a second copy of that state would go empty here, which is exactly
    // the failure the one-binary-one-link-route rule exists to prevent).
    // The format sits behind the pre-check: with no sink installed, or a
    // threshold above kDebug (the default), the run pays one uncontended lock
    // and two integer compares instead of building a string that write() would
    // immediately drop.
    if (log::would_log(log::level::kDebug)) {
        log::debug(std::format("engine run start: entry=0x{:x} budget={} timeout_ms={}", entry,
                               options.max_instructions, options.timeout_ms));
    }
    // Legs run with timeout=0 and a bounded instruction count instead: every
    // uc_emu_start call with a live unicorn timeout arms the host alarm
    // timer, which costs a system-timer tick (~11ms on Windows) per leg -
    // and the fault-based write ledger plus the AVX shim make this loop
    // re-enter thousands of times. The wall-clock budget is enforced
    // host-side at leg boundaries; a leg is at most kLegInstructionCount
    // instructions (~tens of ms), which bounds the timeout granularity.
    constexpr std::uint64_t kLegInstructionCount = 1000000;
    std::uint64_t remaining_instructions = options.max_instructions;
    // Scheduler: main thread is tid 0; the scheduler stays a pass-
    // through until a thread creation flips it on.
    auto& sched = state.scheduler;
    sched.uc = guest.unicorn.get();
    sched.mode = guest.guest_mode;
    sched.threads.push_back(SchedulerThread{.tid = 0,
                                            .context = nullptr,
                                            .teb_base = guest.metadata.teb_address,
                                            .rip_resume = begin,
                                            .stack_base = 0,
                                            .stack_limit = 0,
                                            .finished = false});
    sched.slice_size = options.thread_slice_blocks != 0 ? options.thread_slice_blocks : 10000;
    for (;;) {
        const std::uint64_t leg_count =
            remaining_instructions == 0 ? kLegInstructionCount
                                        : (std::min)(kLegInstructionCount, remaining_instructions);
        const std::uint64_t leg_start_blocks = state.blocks;
        run_error = uc_emu_start(guest.unicorn.get(), begin, 0, 0, leg_count);
        // A leg return carries one stop reason: the xfer hook stops before the
        // landing block runs, so no resume or exception flag can be set
        // alongside it. The esp read hook stops mid-block, but its leg can
        // never carry a pending write grant (a grant stops its own leg in the
        // write hook), so the same "one reason" invariant holds. This check
        // stays ahead of every trailing continue.
        if (state.xfer_stop_reached) {
            break;
        }
        if (state.esp_stop_reached) {
            break;
        }
        if (state.terminated) {
            // The terminate-side disposition: when the process dies with the
            // last dispatched exception's own code, that exception is what
            // ended it - the walk's UnhandledExceptionFilter absorbed the
            // delivery and its handler called NtTerminateProcess with the
            // status. Emit the last-chance event so the report distinguishes
            // this death from exceptions the sample absorbed and moved past.
            if (state.exit_code != 0 && state.exit_code == state.last_dispatch_code) {
                emit_exception_event(state, state.last_dispatch_code, state.last_dispatch_pc, true);
            }
            break;
        }
        if (state.iretq_pending) {
            // The v2 unwind tail's IRETQ: pop the machine frame the walk
            // pushed - {rip, cs, eflags, rsp, ss} - and continue at the
            // restored context. Done between legs so the register writes
            // stay consistent with the executing guest. The interrupted
            // context resumes: the exception ended handled. The dispatch
            // guard disarms - a later delivery of the same (pc, code) pair
            // is a legitimate fresh dispatch (sequential C++ throws share
            // both), not a re-raise of an unhandled walk.
            state.iretq_pending = false;
            state.dispatch_guard_armed = false;
            std::uint64_t new_rip = 0, new_rsp = 0;
            uc_mem_read(guest.unicorn.get(), state.iretq_rsp, &new_rip, sizeof new_rip);
            uc_mem_read(guest.unicorn.get(), state.iretq_rsp + 0x18, &new_rsp, sizeof new_rsp);
            write_rip(guest.unicorn.get(), new_rip);
            write_rsp(guest.unicorn.get(), new_rsp);
            begin = new_rip;
            continue;
        }
        if (state.exception.valid) {
            if (state.exception.unhandled) {
                emit_exception_event(state, state.exception.code, state.exception.pc, true);
                state.unhandled = true;
                break;
            }
            if (state.exception.replay_in_guest) {
                // The C++ accept handoff: the same fault re-delivered through
                // the real guest dispatcher, whose unwind machinery completes
                // the catch protocol (silent - the fault is already in the
                // ledger). synthesize_and_dispatch consumes the replay flag
                // with the rest of the exception state.
                switch (synthesize_and_dispatch(guest, state)) {
                case DispatchOutcome::kDispatched:
                    begin = read_rip(guest.unicorn.get());
                    continue;
                case DispatchOutcome::kUnhandled:
                    state.unhandled = true;
                    break;
                case DispatchOutcome::kEngineError:
                    return std::unexpected(
                        SyscallRunFailure{SyscallRunError::kEmulationFailure, {}, {}, {}});
                }
                break;
            }
            if (!state.fidelity_dispatch) {
                // Engine dispatch: first-chance event, then step the
                // state machine. Nested faults inside callbacks arrive here
                // too - begin_dispatch stacks a new layer.
                emit_exception_event(state, state.exception.code, state.exception.pc, false);
                const bool x86 = state.guest_mode == GuestMode::kX86;
                seh::begin_dispatch(
                    state.seh, guest.unicorn.get(), x86, state.exception.code, state.exception.pc,
                    state.exception.information_count >= 2 ? state.exception.information[1] : 0,
                    state.exception.information,
                    static_cast<std::uint32_t>(state.exception.information_count));
                state.exception = {};
                const auto step =
                    seh::step(guest.unicorn.get(), state.seh, x86, state.teb_base, guest.map);
                switch (step.action) {
                case seh::Step::RunCallback:
                    // the dispatcher staged a guest handler: report who is
                    // about to absorb the fault (engine-dispatch mode only;
                    // fidelity dispatch never knows the handler)
                    emit_handler_dispatch_event(state, seh::fault_code(state.seh),
                                                read_rip(guest.unicorn.get()),
                                                seh::fault_pc(state.seh));
                    begin = read_rip(guest.unicorn.get());
                    continue;
                case seh::Step::ResumeHandled:
                    begin = read_rip(guest.unicorn.get());
                    continue;
                case seh::Step::Unhandled:
                    emit_exception_event(state, seh::fault_code(state.seh),
                                         seh::fault_pc(state.seh), true);
                    state.unhandled = true;
                    break;
                case seh::Step::EngineError:
                    return std::unexpected(
                        SyscallRunFailure{SyscallRunError::kEmulationFailure, {}, {}, {}});
                }
                break;
            }
            switch (synthesize_and_dispatch(guest, state)) {
            case DispatchOutcome::kDispatched:
                begin = read_rip(guest.unicorn.get());
                continue;
            case DispatchOutcome::kUnhandled:
                state.unhandled = true;
                break;
            case DispatchOutcome::kEngineError:
                return std::unexpected(
                    SyscallRunFailure{SyscallRunError::kEmulationFailure, {}, {}, {}});
            }
            break;
        }
        if (!state.fidelity_dispatch && state.seh_unwind_resume) {
            // the C++ accept takeover: the frame handler
            // drove RtlUnwindEx and the engine owns the unwind pass now -
            // step the state machine (first UNWINDING callback staging)
            state.seh_unwind_resume = false;
            const bool x86 = state.guest_mode == GuestMode::kX86;
            const auto step =
                seh::step(guest.unicorn.get(), state.seh, x86, state.teb_base, guest.map);
            switch (step.action) {
            case seh::Step::RunCallback:
                emit_handler_dispatch_event(state, seh::fault_code(state.seh),
                                            read_rip(guest.unicorn.get()),
                                            seh::fault_pc(state.seh));
                begin = read_rip(guest.unicorn.get());
                continue;
            case seh::Step::ResumeHandled:
                begin = read_rip(guest.unicorn.get());
                continue;
            case seh::Step::Unhandled:
                emit_exception_event(state, seh::fault_code(state.seh), seh::fault_pc(state.seh),
                                     true);
                state.unhandled = true;
                break;
            case seh::Step::EngineError:
                return std::unexpected(
                    SyscallRunFailure{SyscallRunError::kEmulationFailure, {}, {}, {}});
            }
            break;
        }
        if (!state.fidelity_dispatch && state.seh.active && state.seh.callback_done) {
            // a staged callback returned through the trampoline: advance the
            // dispatch state machine. A leg stop while the callback is still
            // in flight (write-prot claims, shim resumes) must fall through
            // to those resume paths instead - stepping here would abandon
            // the running callback mid-frame.
            const bool x86 = state.guest_mode == GuestMode::kX86;
            const auto step =
                seh::step(guest.unicorn.get(), state.seh, x86, state.teb_base, guest.map);
            switch (step.action) {
            case seh::Step::RunCallback:
                // a follow-up callback staged (unwind scope handlers, nested
                // layers): report it the same way
                emit_handler_dispatch_event(state, seh::fault_code(state.seh),
                                            read_rip(guest.unicorn.get()),
                                            seh::fault_pc(state.seh));
                begin = read_rip(guest.unicorn.get());
                continue;
            case seh::Step::ResumeHandled:
                begin = read_rip(guest.unicorn.get());
                continue;
            case seh::Step::Unhandled:
                emit_exception_event(state, seh::fault_code(state.seh), seh::fault_pc(state.seh),
                                     true);
                state.unhandled = true;
                break;
            case seh::Step::EngineError:
                return std::unexpected(
                    SyscallRunFailure{SyscallRunError::kEmulationFailure, {}, {}, {}});
            }
            break;
        }
        if (state.avx_resume) {
            state.avx_resume = false;
            // The shim advances RIP past the unsupported instruction and the
            // aborting translation never commits to the code cache, so the
            // shim re-fires on every re-encounter without a flush. Flushing
            // here cost a full-cache retranslation per shim hit (~0.7s on
            // the packed corpus, ~5000 hits). If a unicorn base starts
            // caching aborting translations, this is the line to revisit.
            begin = read_rip(guest.unicorn.get());
            continue;
        }
        if (state.write_prot_resume) {
            state.write_prot_resume = false;
            // Apply the deferred page grants (outside the hook context),
            // then re-enter at the same RIP so the store executes natively.
            for (const auto& grant : state.pending_write_grants) {
                uc_mem_protect(guest.unicorn.get(), grant.first, kLedgerPageSize,
                               static_cast<std::uint32_t>(grant.second));
            }
            state.pending_write_grants.clear();
            begin = read_rip(guest.unicorn.get());
            continue;
        }
        if (state.api_resume) {
            state.api_resume = false;
            // an intercepted API call completed: resume at the caller's
            // return address the handler wrote into RIP
            begin = read_rip(guest.unicorn.get());
            continue;
        }
        if (state.loop_probe_pending) {
            // Burn-loop fast-forward: probe the detected cycle and force its
            // natural exit. The probe restores everything when the cycle
            // turns out to be real computation. The flag stays armed while
            // the probe emulates: its chunks re-enter the block hook with
            // hot_run still at the trigger count, and a cleared flag there
            // would re-trigger the probe mid-experiment (a truncated first
            // chunk plus a spurious second probe and leg - the historical
            // +2 block overshoot on budget-exhausted spins).
            run_loop_probe(state, guest.unicorn.get());
            state.loop_probe_pending = false;
            begin = read_rip(guest.unicorn.get());
            continue;
        }
        // The leg ran to its instruction count with no engine stop pending:
        // enforce the wall clock, then continue with the next leg. A guest
        // fault that no hook claimed surfaces as a non-OK uc_err and ends
        // the run - the exception paths above cover the
        // handled kinds.
        if (run_error != UC_ERR_OK) {
            break;
        }
        // A leg that returns OK without reaching its instruction count stopped
        // at the until address (0): the guest transferred control to rip 0.
        // That is a crash, not a full-count leg - re-entering here would
        // restart at rip 0 and burn the whole budget leg by leg with zero
        // execution (the deterministic budget stop, no dump, no diagnostics).
        // During the process-attach legs it is the boundary instead: the
        // initialiser's ret popped the zero sentinel and landed the leg on
        // the until address.
        if (read_rip(guest.unicorn.get()) == 0) {
            if (!state.dll_init_queue.empty()) {
                if (log::would_log(log::level::kDebug)) {
                    std::uint64_t attach_rax = 0;
                    uc_reg_read(guest.unicorn.get(), UC_X86_REG_RAX, &attach_rax);
                    log::debug(std::format("engine init leg {}/{} returned rax=0x{:x}",
                                           state.dll_init_index + 1, state.dll_init_queue.size(),
                                           attach_rax));
                }
                state.dll_init_index += 1;
                if (state.dll_init_index < state.dll_init_queue.size()) {
                    if (log::would_log(log::level::kDebug)) {
                        log::debug(
                            std::format("engine init leg {}/{}: entry=0x{:x} base=0x{:x}",
                                        state.dll_init_index + 1, state.dll_init_queue.size(),
                                        state.dll_init_queue[state.dll_init_index].entry_va,
                                        state.dll_init_queue[state.dll_init_index].module_base));
                    }
                    arm_dll_init_leg(guest, state.dll_init_queue[state.dll_init_index].entry_va,
                                     state.dll_init_queue[state.dll_init_index].module_base);
                    begin = state.dll_init_queue[state.dll_init_index].entry_va;
                    continue;
                }
                // The queue emptied: hand the world back to the sample's entry
                // face - the legs' registers leave with them - and scope the
                // esp window on the post-leg face.
                restore_entry_face(guest, state);
                state.dll_init_legs_active = false;
                state.dll_init_queue.clear();
                esp_target::install(guest.unicorn.get(), guest, state);
                begin = read_rip(guest.unicorn.get());
                continue;
            }
            state.unhandled = true;
            break;
        }
        if (options.timeout_ms != 0 && std::chrono::steady_clock::now() - run_started >=
                                           std::chrono::milliseconds(options.timeout_ms)) {
            break; // timeout_stop below
        }
        if (remaining_instructions != 0) {
            remaining_instructions -= leg_count;
            if (remaining_instructions == 0) {
                break; // instruction budget expired
            }
        }
        // Scheduler: rotate threads at the leg boundary. The timeslice
        // is block-accounted (blocks executed this leg belong to the current
        // thread); a pending blocking yield (wait-class syscall) rotates
        // unconditionally.
        if (state.scheduler.enabled) {
            sched.slice_used += state.blocks - leg_start_blocks;
            if (sched.blocked || sched.slice_used >= sched.slice_size) {
                auto& cur = sched.cur();
                if (!sched.blocked) {
                    // slice yield: resume where the leg stopped. A blocked
                    // yield already set rip_resume past its syscall (the
                    // dispatch), and read_rip here would still point AT it.
                    cur.rip_resume = read_rip(guest.unicorn.get());
                }
                if (cur.context == nullptr &&
                    uc_context_alloc(guest.unicorn.get(), &cur.context) != UC_ERR_OK) {
                    return std::unexpected(
                        SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
                }
                if (uc_context_save(guest.unicorn.get(), cur.context) != UC_ERR_OK) {
                    return std::unexpected(
                        SyscallRunFailure{SyscallRunError::kUnicornFailure, {}, {}, {}});
                }
                // pick the next non-finished thread (round-robin, may be us)
                std::size_t next = sched.current;
                for (std::size_t n = 1; n <= sched.threads.size(); ++n) {
                    const auto idx = (sched.current + n) % sched.threads.size();
                    if (!sched.threads[idx].finished) {
                        next = idx;
                        break;
                    }
                }
                sched.slice_used = 0;
                sched.blocked = false;
                if (next != sched.current) {
                    sched.current = next;
                    state.current_tid = sched.threads[next].tid;
                    apply_teb_switch(guest.unicorn.get(), sched.mode, sched.threads[next].teb_base);
                }
                uc_context_restore(guest.unicorn.get(), sched.threads[next].context);
                begin = sched.threads[next].rip_resume;
            } else {
                begin = read_rip(guest.unicorn.get());
            }
        } else {
            begin = read_rip(guest.unicorn.get());
        }
    }
    sched.shutdown();

    return finish_run(state, guest, options, ntdll_base, run_error, run_started);
}

// Produces the run verdict: drains the stub tally, snapshots the stats,
// writes the exit-time dump for the four deterministic stops, and
// translates everything else (crash fallback, emulation error, budget or
// timeout expiry) into the typed failure.
std::expected<SyscallRunStats, SyscallRunFailure>
finish_run(SyscallRunState& state, PreparedGuest& guest, const SyscallRunOptions& options,
           std::uint64_t ntdll_base, uc_err run_error,
           const std::chrono::steady_clock::time_point run_started)
{
    // Loop-gate verdict distribution: accumulated unconditionally per probe
    // window, rendered only under the trace switch - and then as one kDebug
    // record, because these pieces were always one line. The counters fill
    // either way, so the event stream and the dump stay byte-identical.
    if (diag::wanted(sheller::log::level::kDebug, state.loop_gate_trace)) {
        std::uint64_t total = 0;
        for (const auto count : state.loop_gate_counts) {
            total += count;
        }
        std::string line = std::format("[loop-gate] run summary: windows={}", total);
        if (const auto c = state.loop_gate_counts[native_gate::kAdmitZeroWriteSlot]; c != 0) {
            line += std::format(" admitted_zero_write={}", c);
        }
        if (const auto c = state.loop_gate_counts[native_gate::kAdmitComputeSlot]; c != 0) {
            line += std::format(" admitted_compute={}", c);
        }
        for (std::size_t slot = native_gate::kRejectSlotBase; slot < native_gate::kVerdictSlotCount;
             ++slot) {
            if (const auto c = state.loop_gate_counts[slot]; c != 0) {
                line += std::format(
                    " reject_{}={}",
                    native_gate::reject_reason_name(native_gate::reason_for_slot(slot)), c);
            }
        }
        sheller::log::write(sheller::log::level::kDebug, line);
    }

    // Drain the stub tally once, off the hook hot
    // path - one sink call per counted export, deterministic order (slot
    // fill order = loader export table order).
    if (static_cast<bool>(state.stub_sink)) {
        for (const auto& stub_entry : state.stub_entries) {
            if (stub_entry.count != 0) {
                state.stub_sink(stub_entry.module, stub_entry.name, stub_entry.count);
            }
        }
    }

    SyscallRunStats stats{.terminated = state.terminated,
                          .exit_code = state.exit_code,
                          .blocks = state.blocks,
                          .syscalls = state.syscalls,
                          .rejects = state.rejects,
                          .exceptions = state.exceptions,
                          .xfers = state.xfers,
                          .xfer_stop = state.xfer_stop_reached,
                          // esp+xfer's stop is taken by the xfer machinery at
                          // the transfer the confirmation armed - that stop is
                          // the esp goal's hit (xfer_stop rides alongside, and
                          // xfers carries the ordinal). A stop the arm never
                          // preceded is a plain xfer target's and leaves
                          // esp_stop clear.
                          .esp_stop = state.esp_stop_reached ||
                                      (state.esp_armed_next_xfer && state.xfer_stop_reached),
                          // DLL-input route: where the synthesized sample
                          // module landed (0 without a pending module).
                          .sample_module_base = state.dll_load.active ? state.dll_load.base : 0};
    // Exit-time dump pipeline: the five deterministic stop
    // kinds (normal exit, crash fallback, block budget, xfer target, esp
    // target) all land here; wall-clock timeout does not (non-deterministic,
    // excluded from baselines). A target stop vetoes the recomputed wall
    // clock: the clock is only read at leg boundaries, so it can cross the
    // threshold inside the very leg the target ends - whichever target got
    // there first owns the stop.
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - run_started)
                                .count();
    const bool target_stop_reached = state.xfer_stop_reached || state.esp_stop_reached;
    const bool timeout_stop = options.timeout_ms != 0 &&
                              elapsed_ms >= static_cast<std::int64_t>(options.timeout_ms) &&
                              !target_stop_reached;
    // The five deterministic stops dump: normal exit (state.terminated),
    // crash fallback (state.unhandled - via fastfail or via exception
    // dispatch, which keeps the interrupted leg's run_error: that stale
    // value must not veto the dump), budget expiry, and the xfer or esp
    // target (both keep run_error UC_ERR_OK). A stop with pending exception
    // facts is not converged.
    const bool dump_eligible =
        !timeout_stop &&
        (state.terminated || state.unhandled || (run_error == UC_ERR_OK && !state.exception.valid));
    if (dump_eligible && !options.dump_directory.empty()) {
        if (!sheller::engine::write_dump(options.dump_directory, *state.write_ledger,
                                         guest.unicorn.get())) {
            return std::unexpected(SyscallRunFailure{SyscallRunError::kIoFailure, 0, stats, {}});
        }
    }

    // The boundary-trap stop: a deliberate, named stop at an instruction the
    // engine has no answer for. It is NOT the world's end on its own - the
    // trap hook stops the current leg only, and the run loop continues, so a
    // guest that recovers (a packed payload's CRT resuming after a
    // kernelbase-internal call) can still reach its own termination. Only a
    // run that never terminates is a trap failure; a later genuine
    // termination wins and the trap degrades to the diagnostic line below.
    const bool trap_ended_the_run = state.boundary_trap.fired && !state.terminated;
    if (state.boundary_trap.fired) {
        auto detail = std::format("boundary-trap: {}!{} (ordinal {}) at 0x{:x} called from 0x{:x}",
                                  state.boundary_trap.module, state.boundary_trap.name,
                                  state.boundary_trap.ordinal, state.boundary_trap.va,
                                  state.boundary_trap.caller);
        sheller::log::write(sheller::log::level::kWarning, "sheller run: " + detail);
        if (trap_ended_the_run) {
            stats.terminated = false;
            SyscallRunFailure failure{SyscallRunError::kBoundaryTrap, 0, stats, {}};
            failure.detail = std::move(detail);
            return std::unexpected(failure);
        }
        // The guest recovered and terminated after the trap: the termination
        // stands, and the trap line above already named the stop it survived.
    }
    // unicorn2 stops silently (UC_ERR_OK) when the count or the timeout
    // expires; only real emulation faults come back as errors here.
    if (state.unhandled) {
        if (state.uc != nullptr) {
            // Crash diagnostics: state for the SEH-dispatch audit.
            std::uint64_t rip = 0;
            uc_reg_read(state.uc, UC_X86_REG_RIP, &rip);
            std::array<std::uint8_t, 16> code_bytes{};
            uc_mem_read(state.uc, rip, code_bytes.data(), code_bytes.size());
            std::string hex;
            for (const auto b : code_bytes) {
                hex += std::format("{:02x} ", b);
            }
            std::uint64_t rsp = 0, rax = 0, rcx = 0, rdx = 0, rdi = 0;
            uc_reg_read(state.uc, UC_X86_REG_RSP, &rsp);
            uc_reg_read(state.uc, UC_X86_REG_RAX, &rax);
            uc_reg_read(state.uc, UC_X86_REG_RCX, &rcx);
            uc_reg_read(state.uc, UC_X86_REG_RDX, &rdx);
            uc_reg_read(state.uc, UC_X86_REG_RDI, &rdi);
            std::uint64_t rbx = 0, rbp = 0, rsi = 0, r8 = 0, r9 = 0, r10 = 0;
            uc_reg_read(state.uc, UC_X86_REG_RBX, &rbx);
            uc_reg_read(state.uc, UC_X86_REG_RBP, &rbp);
            uc_reg_read(state.uc, UC_X86_REG_RSI, &rsi);
            uc_reg_read(state.uc, UC_X86_REG_R8, &r8);
            uc_reg_read(state.uc, UC_X86_REG_R9, &r9);
            uc_reg_read(state.uc, UC_X86_REG_R10, &r10);
            for (std::size_t i = 0; i < state.region_map->module_count(); ++i) {
                if (std::string_view(state.region_map->module(i).name.data()) == "ntdll.dll") {
                    ntdll_base = state.region_map->module(i).base;
                }
            }
            // The one engine diagnostic that is not a trace: a guest that died with
            // no handler is the operator's business even when nobody asked for
            // diagnostics, so the record goes at kWarning - the threshold the CLI's
            // own sink installs, which keeps the line reachable there while a host
            // that installed no sink stays silent, and no path writes a standard
            // stream on its own authority.
            // Probe the unicorn permission of the crashing page: a fetch fault
            // with bytes present is a permission story, and the probe settles
            // it in one line.
            std::string perm_probe;
            {
                uc_mem_region* regions = nullptr;
                std::uint32_t region_count = 0;
                if (uc_mem_regions(state.uc, &regions, &region_count) == UC_ERR_OK) {
                    for (std::uint32_t i = 0; i < region_count; ++i) {
                        if (rip >= regions[i].begin && rip < regions[i].begin + regions[i].end) {
                            perm_probe = std::format(" page-perm={:#x}", regions[i].perms);
                            break;
                        }
                    }
                    uc_free(regions);
                }
            }
            // The caller chain: four words at rsp. A crash inside a real
            // module body is only diagnosable with who called it, and the
            // register set above never carries that.
            std::string stack_probe;
            for (std::uint64_t word = 0; word < 4; ++word) {
                std::uint64_t value = 0;
                if (uc_mem_read(state.uc, rsp + word * 8, &value, sizeof value) != UC_ERR_OK) {
                    break;
                }
                stack_probe += std::format(" {:x}", value);
            }
            const auto crash = std::format(
                "sheller run: unhandled crash rip=0x{:x} rsp=0x{:x} rax=0x{:x} rcx=0x{:x} "
                "rdx=0x{:x} rdi=0x{:x} rbx=0x{:x} rbp=0x{:x} rsi=0x{:x} r8=0x{:x} r9=0x{:x} "
                "r10=0x{:x} ntdll=0x{:x}{} stack=:{} bytes={}",
                rip, rsp, rax, rcx, rdx, rdi, rbx, rbp, rsi, r8, r9, r10, ntdll_base, perm_probe,
                stack_probe, hex);
            sheller::log::write(sheller::log::level::kWarning, crash);
        }
        return std::unexpected(
            SyscallRunFailure{SyscallRunError::kUnhandledException, 0, stats, {}});
    }
    if (run_error != UC_ERR_OK) {
        return std::unexpected(SyscallRunFailure{
            SyscallRunError::kEmulationFailure, static_cast<std::uint32_t>(run_error), stats, {}});
    }
    if (state.xfer_stop_reached) {
        return stats; // deliberate stop: success, guest did not terminate
    }
    if (state.esp_stop_reached) {
        return stats; // deliberate stop: success, guest did not terminate
    }
    if (!state.terminated) {
        // Distinguish the two silent expiry kinds by the same wall-clock
        // reading that gated the dump decision above.
        const auto expiry =
            timeout_stop ? SyscallRunError::kTimeout : SyscallRunError::kBudgetExhausted;
        return std::unexpected(SyscallRunFailure{expiry, 0, stats, {}});
    }
    return stats;
}
} // namespace sheller::engine
