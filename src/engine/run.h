// The run stage: bounded execution paths over a rebuilt guest - the entry
// proof and the syscall run loop. Construction lives in loader_route.*; the
// public facades that compose rebuild + run live in rebuild.cpp.

#ifndef SHELLER_ENGINE_RUN_H
#define SHELLER_ENGINE_RUN_H

#include "../syscalls/syscall_number_map.h"
#include "../syscalls/syscall_policy.h"
#include "rebuild_state.h"
#include <sheller/syscallrun.h>

#include <expected>
#include <span>

namespace sheller::engine {

// Commits the deferred name-parsed bindings (NtCreateEvent/NtDuplicateObject)
// onto the policy table from the resolved ntdll stub numbers. Runs after every
// pre-existing seed: a name binds only when its stub decoded, exactly one
// resolved Nt* name carries the number, and no existing entry owns it.
void commit_deferred_name_builtins(syscalls::PolicyTable& policy,
                                   std::span<const syscalls::SyscallNumberEntry> resolved);

// A completed entry-proof run: the live Unicorn instance (kept alive so the
// probe can read state back) plus the verdict statistics.
struct BoundedRun {
    UnicornEngine unicorn{nullptr};
    RebuildStats stats{};
};

// Entry proof: spin on the patched entry for a fixed instruction count.
std::expected<BoundedRun, RebuildFailure> run_entry_proof(PreparedGuest& guest);

// Syscall run: rebuild, attach the policy, execute until the guest
// terminates or the budget/timeout expires. The fact channel (the rules
// layer's internal seam) rides beside the options, not on them.
std::expected<SyscallRunStats, SyscallRunFailure>
run_syscalls(PreparedGuest& guest, const SyscallRunOptions& options, const FactChannel& facts);

} // namespace sheller::engine

#endif // SHELLER_ENGINE_RUN_H
