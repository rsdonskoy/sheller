// Deterministic run-time allocation site selection.
//
// The x86 guest address space is 4GB wide and shared with the snapshot's
// captured regions, the engine's reserved pages and everything mapped so far.
// The old bump cursor only compared against the static layout end, so a
// captured region or a previous engine mapping could sit on the candidate -
// the allocation then either failed or landed on occupied pages. The search
// below reads the live unicorn mapping (plus the pages the engine reserves
// without a mapping) and answers the first page-aligned span the request
// fits in, so the same input and options produce the same allocation
// sequence.
//
// The unicorn handle is forward declared so this header stays free of
// third-party includes.

#ifndef SHELLER_ENGINE_ALLOC_SPACE_H
#define SHELLER_ENGINE_ALLOC_SPACE_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

struct uc_struct;
typedef struct uc_struct uc_engine;

namespace sheller::engine {

// The live wow64 stub page record (rebuild_state.h); forward declared so
// this header stays free of the engine's third-party includes.
struct Wow64StubPage;

inline constexpr std::uint64_t kAllocSpanPageBytes = 0x1000;

// One engine-reserved range the search must treat as occupied even when no
// unicorn mapping backs it (the NULL protection range, the KUSER page, and
// the WOW64 transition page).
struct AllocReservedSpan {
    std::uint64_t base{};
    std::uint64_t size{};
};

// The reserved spans every run honours, in a fixed order (deterministic
// output, no allocation): the NULL protection range, KUSER, and the WOW64
// transition page at its selected base when one is live. Inactive entries
// carry size 0 and are ignored by the search.
[[nodiscard]] std::array<AllocReservedSpan, 3>
standard_reserved_spans(const std::optional<Wow64StubPage>& wow64_stub_page);

// First page-aligned span [base, base + size) with base >= floor and
// base + size <= limit that intersects neither a mapped region nor a
// reserved span. Occupied spans that start below the floor still block a
// candidate whose head they cover, so the walk merges and sorts the live
// ranges before the first-fit pass. Returns nullopt when no such span exists
// (base >= limit, a non-page-aligned size, or an exhausted range). Never
// wraps: the search walks upward once and stops at the limit.
[[nodiscard]] std::optional<std::uint64_t>
find_free_alloc_span(uc_engine* uc, std::uint64_t floor, std::uint64_t size, std::uint64_t limit,
                     std::span<const AllocReservedSpan> reserved = {});

// True when [base, base + size) lies entirely inside one mapped region -
// the availability test for an out-parameter write-back that must not fault
// the run.
[[nodiscard]] bool guest_span_mapped(uc_engine* uc, std::uint64_t base, std::uint64_t size);

} // namespace sheller::engine

#endif // SHELLER_ENGINE_ALLOC_SPACE_H
