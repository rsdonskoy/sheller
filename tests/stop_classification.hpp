// Closed, ordered stop classification for one syscall-enabled run, shared by
// the resident determinism helper (tests/det_helper.cpp) and the capture
// suite that drives it (tests/dll_capture_e2e_test.cpp).
//
// The engine's documented deterministic-stop set (replay-determinism) is
// normal exit, crash fallback, budget exhaustion and the xfer target; esp is
// the additional dumping stop docs/cli.md and include/sheller/syscallrun.h
// state. Everything else is rejected by name:
//
//   - kTimeout is the nondeterministic abort (no dump, excluded from the set);
//   - kBoundaryTrap is a deliberate named stop that can still have written a
//     dump (run.cpp evaluates dump eligibility before the trap return), so
//     "a dump exists" must not be read as "a deterministic stop";
//   - emulation/unicorn/IO/setup failures are errors, not stops;
//   - a success value that carries no stop flag is not a documented stop.
//
// The table is ordered and evaluated top-down on the stop, not on the raw
// flags: a terminated run is `exit` even when the xfer counter or flag is
// set, and a failure is classified by its failure kind even when partial
// statistics carry a target flag. On the esp+xfer goal both esp_stop and
// xfer_stop are true; esp wins because it is the armed goal, and both raw
// flags stay readable on the statistics (the classifier only reads).
//
// The function is pure so every row - including the kinds the helper's own
// harness cannot reach (it runs unbounded with no xfer/esp target) - is
// unit-tested with synthetic values.

#ifndef SHELLER_TESTS_STOP_CLASSIFICATION_HPP
#define SHELLER_TESTS_STOP_CLASSIFICATION_HPP

#include <sheller/syscallrun.h>

#include <expected>
#include <string_view>

namespace sheller_test {

enum class StopKind {
    kExit,
    kCrash,
    kBudget,
    kEsp,
    kXfer,
    kTimeout,
    kBoundaryTrap,
    kError,
};

// The accepted list: the four replay-determinism stops plus the esp target.
constexpr bool accepted(const StopKind kind) noexcept
{
    switch (kind) {
    case StopKind::kExit:
    case StopKind::kCrash:
    case StopKind::kBudget:
    case StopKind::kEsp:
    case StopKind::kXfer:
        return true;
    case StopKind::kTimeout:
    case StopKind::kBoundaryTrap:
    case StopKind::kError:
        return false;
    }
    return false;
}

constexpr std::string_view stop_kind_name(const StopKind kind) noexcept
{
    switch (kind) {
    case StopKind::kExit:
        return "exit";
    case StopKind::kCrash:
        return "crash";
    case StopKind::kBudget:
        return "budget";
    case StopKind::kEsp:
        return "esp";
    case StopKind::kXfer:
        return "xfer";
    case StopKind::kTimeout:
        return "timeout";
    case StopKind::kBoundaryTrap:
        return "boundary-trap";
    case StopKind::kError:
        return "error";
    }
    return "error";
}

// One classification for both return paths: the success value's flags, or
// the failure's kind (with its partial statistics never overriding it).
inline StopKind
classify_stop(const std::expected<sheller::engine::SyscallRunStats,
                                  sheller::engine::SyscallRunFailure>& result) noexcept
{
    if (result.has_value()) {
        const auto& stats = *result;
        if (stats.terminated) {
            return StopKind::kExit;
        }
        if (stats.esp_stop) {
            return StopKind::kEsp;
        }
        if (stats.xfer_stop) {
            return StopKind::kXfer;
        }
        return StopKind::kError;
    }
    switch (result.error().error) {
    case sheller::engine::SyscallRunError::kUnhandledException:
        return StopKind::kCrash;
    case sheller::engine::SyscallRunError::kBudgetExhausted:
        return StopKind::kBudget;
    case sheller::engine::SyscallRunError::kTimeout:
        return StopKind::kTimeout;
    case sheller::engine::SyscallRunError::kBoundaryTrap:
        return StopKind::kBoundaryTrap;
    default:
        return StopKind::kError;
    }
}

} // namespace sheller_test

#endif // SHELLER_TESTS_STOP_CLASSIFICATION_HPP
