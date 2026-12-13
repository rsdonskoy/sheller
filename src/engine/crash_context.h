// Crash transfer context: the extension of the unhandled-crash record that
// answers "where did the faulting rip come from". The base crash line
// (run.cpp) reports the faulting registers; this pass adds the transfer
// provenance the line cannot carry:
//   * the block executing when the fault surfaced (snapshotted at the
//     mem-invalid callback, because SEH-dispatch emulation runs further
//     blocks before the run reports the crash) and the decoded indirect
//     transfer inside it whose target register matches the faulting rip;
//   * the most recent write to that register before the transfer - for a
//     rip-relative load this pins the exact global slot that fed the wild
//     pointer, for an immediate the constant itself;
//   * stack words around rsp, the TEB stack bounds, and the write-ledger
//     region covering the provenance address.
// Everything here is a guarded read: a crash context line must never turn a
// reported crash into a reporting failure.

#ifndef SHELLER_ENGINE_CRASH_CONTEXT_H
#define SHELLER_ENGINE_CRASH_CONTEXT_H

#include <cstdint>

namespace sheller::engine {

struct SyscallRunState;

// Emits the crash-ctx record lines (kWarning, "sheller run: crash-ctx: ...")
// for an unhandled crash. `fault_rip`/`fault_rsp` are the registers the base
// crash line already read; the rest is derived from the stopped unicorn
// context and the run state.
void log_crash_xfer_context(const SyscallRunState& state, std::uint64_t fault_rip,
                            std::uint64_t fault_rsp);

} // namespace sheller::engine

#endif // SHELLER_ENGINE_CRASH_CONTEXT_H
