#include "alloc_space.h"

#include "rebuild_state.h"

#include <unicorn/unicorn.h>

#include <algorithm>
#include <vector>

namespace sheller::engine {
namespace {

struct Span {
    std::uint64_t start{};
    std::uint64_t end{};
};

// Unicorn's `end` is the last mapped byte (inclusive); the walk works on
// half-open spans, so one past it. A region ending at the top of the address
// space keeps its own value (the increment would wrap).
std::uint64_t end_exclusive(const std::uint64_t inclusive_end)
{
    return inclusive_end == ~std::uint64_t{0} ? inclusive_end : inclusive_end + 1;
}

// Page-align up; nullopt when the rounding overflows the address space (the
// caller treats that as "nothing fits above here").
std::optional<std::uint64_t> align_up(const std::uint64_t value)
{
    const std::uint64_t page_mask = kAllocSpanPageBytes - 1;
    const std::uint64_t aligned = (value + page_mask) & ~page_mask;
    if (aligned < value) {
        return std::nullopt;
    }
    return aligned;
}

} // namespace

std::array<AllocReservedSpan, 3>
standard_reserved_spans(const std::optional<Wow64StubPage>& wow64_stub_page)
{
    // Fixed order so the flattened occupancy view is deterministic. Inactive
    // slots carry size 0 and are skipped by the search. The stub page's span
    // is whatever base the preparation selected - the fixed loader base, or
    // the capture route's preferred/relocated page.
    const bool stub_live = wow64_stub_page.has_value();
    return {AllocReservedSpan{0, kLoaderNullBytes}, AllocReservedSpan{kLoaderKUser, kPageBytes},
            AllocReservedSpan{stub_live ? wow64_stub_page->base : 0,
                              stub_live ? kLoaderWow64StubPageBytes : 0}};
}

bool guest_span_mapped(uc_engine* const uc, const std::uint64_t base, const std::uint64_t size)
{
    if (uc == nullptr || size == 0 || base + size < base) {
        return false;
    }
    uc_mem_region* regions = nullptr;
    std::uint32_t count = 0;
    if (uc_mem_regions(uc, &regions, &count) != UC_ERR_OK) {
        return false;
    }
    // Unicorn splits memory into per-`uc_mem_map` regions, so a legal store
    // that straddles two adjacent mappings (a slot at the end of one page,
    // the rest in its neighbour) covers two regions. Collect the overlapping
    // pieces, merge them, and require the merge to span the whole request.
    std::vector<Span> pieces;
    pieces.reserve(count);
    const std::uint64_t last = base + size - 1;
    for (std::uint32_t i = 0; i < count; ++i) {
        if (regions[i].begin > last || regions[i].end < base) {
            continue;
        }
        pieces.push_back({(std::max)(regions[i].begin, base),
                          (std::min)(end_exclusive(regions[i].end), base + size)});
    }
    uc_free(regions);
    std::sort(pieces.begin(), pieces.end(),
              [](const Span& a, const Span& b) { return a.start < b.start; });
    std::uint64_t covered_to = base;
    for (const auto& piece : pieces) {
        if (piece.start > covered_to) {
            break; // a hole: the span is not continuously mapped
        }
        covered_to = (std::max)(covered_to, piece.end);
        if (covered_to >= base + size) {
            return true;
        }
    }
    return false;
}

std::optional<std::uint64_t> find_free_alloc_span(uc_engine* const uc, const std::uint64_t floor,
                                                  const std::uint64_t size,
                                                  const std::uint64_t limit,
                                                  const std::span<const AllocReservedSpan> reserved)
{
    if (size == 0 || (size % kAllocSpanPageBytes) != 0) {
        return std::nullopt;
    }
    auto aligned = align_up(floor);
    if (!aligned.has_value()) {
        return std::nullopt;
    }
    std::uint64_t candidate = *aligned;
    if (candidate >= limit || size > limit - candidate) {
        return std::nullopt; // no room at the floor itself
    }

    std::vector<Span> occupied;
    if (uc != nullptr) {
        uc_mem_region* regions = nullptr;
        std::uint32_t count = 0;
        // The design makes the live mapping the authority on occupancy: with
        // no view of it the search cannot promise a free span, so it fails
        // instead of guessing from the reserved pages alone.
        if (uc_mem_regions(uc, &regions, &count) != UC_ERR_OK) {
            return std::nullopt;
        }
        occupied.reserve(count + reserved.size());
        for (std::uint32_t i = 0; i < count; ++i) {
            const std::uint64_t begin = regions[i].begin;
            const std::uint64_t end = end_exclusive(regions[i].end);
            if (end <= candidate || begin >= limit) {
                continue;
            }
            // Clip to [candidate, limit): a span straddling the floor
            // still blocks its whole visible part.
            occupied.push_back({(std::max)(begin, candidate), (std::min)(end, limit)});
        }
        uc_free(regions);
    } else {
        occupied.reserve(reserved.size());
    }
    for (const auto& span : reserved) {
        if (span.size == 0) {
            continue;
        }
        // Clip against the top of the address space before adding: a
        // reservation reaching the last byte must still block everything it
        // covers instead of wrapping to a tiny end and vanishing.
        const std::uint64_t end =
            span.base > ~std::uint64_t{0} - span.size ? ~std::uint64_t{0} : span.base + span.size;
        if (end <= candidate || span.base >= limit) {
            continue;
        }
        occupied.push_back({(std::max)(span.base, candidate), (std::min)(end, limit)});
    }

    std::sort(occupied.begin(), occupied.end(),
              [](const Span& a, const Span& b) { return a.start < b.start; });
    // Merge touching spans (end == next start is still one wall) so the walk
    // skips in one step instead of re-testing adjacent regions.
    std::vector<Span> merged;
    merged.reserve(occupied.size());
    for (const auto& span : occupied) {
        if (!merged.empty() && span.start <= merged.back().end) {
            merged.back().end = (std::max)(merged.back().end, span.end);
        } else {
            merged.push_back(span);
        }
    }

    for (const auto& span : merged) {
        if (span.end <= candidate) {
            continue; // already behind the candidate
        }
        if (span.start >= candidate) {
            // Free gap between the candidate and this span: the request fits
            // when the gap holds it (ending exactly at the span is adjacent,
            // not overlapping).
            if (span.start >= candidate + size && candidate + size <= limit) {
                return candidate;
            }
        }
        // The candidate now starts inside (or exactly at) this span: jump to
        // the span's tail and keep walking up.
        auto next = align_up(span.end);
        if (!next.has_value()) {
            return std::nullopt; // page-align overflow at the top of the space
        }
        candidate = *next;
        if (candidate >= limit || size > limit - candidate) {
            return std::nullopt;
        }
    }
    if (candidate < limit && size <= limit - candidate) {
        return candidate;
    }
    return std::nullopt;
}

} // namespace sheller::engine
