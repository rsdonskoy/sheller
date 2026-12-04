// Fixed-input regression tests for the capture address-space walk. The walk
// rules live in region_walk.h; these tests replay query/read tables, never a
// live process, so the x64 record set can be compared byte for byte against
// the pre-change algorithm and the WOW64 rules can be pinned on both hosts.

#include "region_walk.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {

namespace walk = sheller::capture::detail;

struct QueryTable {
    // keyed by the region's base; a query at an address inside it returns it
    std::vector<walk::RegionQuery> regions;
    std::vector<std::uint64_t> failed; // exact addresses whose query fails
};

walk::RegionQuery region(std::uint64_t base, std::uint64_t size, std::uint32_t state,
                         std::uint32_t protection, std::uint32_t type);

// Models VirtualQueryEx: a mapped region contains the address, free space is
// answered with a free span up to the next mapped region (or the top of the
// user address space), and only the listed addresses fail.
walk::RegionQueryFn query_fn(const QueryTable& table)
{
    return [&table](const std::uint64_t address) -> std::optional<walk::RegionQuery> {
        for (const auto& failed : table.failed) {
            if (failed == address) {
                return std::nullopt;
            }
        }
        for (const auto& region : table.regions) {
            if (region.base <= address && address < region.base + region.size) {
                return region;
            }
        }
        std::uint64_t end = walk::kMaxUserAddress;
        for (const auto& region : table.regions) {
            if (region.base > address && region.base < end) {
                end = region.base;
            }
        }
        if (end <= address) {
            return std::nullopt;
        }
        return region(address, end - address, 0x10000 /*MEM_FREE*/, walk::kPageReadonly, 0);
    };
}

walk::RegionReadFn read_fn(const std::map<std::uint64_t, std::vector<std::uint8_t>>& content,
                           const std::map<std::uint64_t, std::uint32_t>& failures = {})
{
    return [content, failures](const std::uint64_t base, const std::uint64_t size)
               -> std::expected<std::vector<std::uint8_t>, std::uint32_t> {
        if (const auto failure = failures.find(base); failure != failures.end()) {
            return std::unexpected(failure->second);
        }
        const auto found = content.find(base);
        if (found == content.end() || found->second.size() != size) {
            return std::unexpected(5u);
        }
        return found->second;
    };
}

walk::RegionQuery region(const std::uint64_t base, const std::uint64_t size,
                         const std::uint32_t state, const std::uint32_t protection,
                         const std::uint32_t type)
{
    return walk::RegionQuery{
        .base = base, .size = size, .state = state, .protection = protection, .type = type};
}

std::vector<std::uint8_t> bytes_of(const std::uint8_t seed, const std::size_t size)
{
    std::vector<std::uint8_t> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<std::uint8_t>(seed + i);
    }
    return out;
}

// Serialize one walk result with a fixed field layout: the before/after
// comparison is byte level, not just structural.
std::vector<std::uint8_t> serialize(const std::vector<walk::CapturedRegion>& regions)
{
    std::vector<std::uint8_t> out;
    const auto put = [&out](const std::uint64_t value) {
        for (int i = 0; i < 8; ++i) {
            out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
        }
    };
    for (const auto& region : regions) {
        put(region.base);
        put(region.size);
        put(region.protection);
        put(region.type);
        out.push_back(region.content_present ? 1 : 0);
        if (region.content_present) {
            out.insert(out.end(), region.content.begin(), region.content.end());
        }
    }
    return out;
}

// The pre-change algorithm, verbatim in behavior: stop at the first failed
// query, record MEM_COMMIT regions only, hard-fail a readable read.
struct LegacyResult {
    std::vector<walk::CapturedRegion> regions;
    walk::WalkFailure failure{};
    bool failed{};
};

LegacyResult legacy_walk(const walk::RegionQueryFn& query, const walk::RegionReadFn& read)
{
    LegacyResult result;
    std::uint64_t address = 0;
    for (;;) {
        const auto answer = query(address);
        if (!answer) {
            break;
        }
        const walk::RegionQuery& region = *answer;
        if ((region.state & walk::kMemCommit) != 0 && region.size > 0) {
            walk::CapturedRegion captured;
            captured.base = region.base;
            captured.size = region.size;
            captured.protection = region.protection;
            captured.type = region.type;
            captured.content_present = walk::protection_readable(region.protection);
            if (captured.content_present) {
                auto bytes = read(region.base, region.size);
                if (!bytes) {
                    result.failed = true;
                    result.failure = walk::WalkFailure::kReadFailed;
                    return result;
                }
                captured.content = std::move(*bytes);
            }
            result.regions.push_back(std::move(captured));
        }
        const auto next = region.base + region.size;
        if (next <= address) {
            break;
        }
        address = next;
    }
    return result;
}

// A small mixed address space: free gap, image header, committed sections,
// a guard page, a reserved image pad (WOW64-only record), then the end.
QueryTable mixed_table()
{
    QueryTable table;
    table.regions = {
        region(0x00000, 0x10000, 0x10000 /*MEM_FREE*/, 0x01, 0),
        region(0x10000, 0x2000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
        region(0x12000, 0xE000, 0x10000 /*MEM_FREE*/, 0x01, 0),
        region(0x20000, 0x10000, walk::kMemCommit, walk::kPageExecuteRead, walk::kMemImage),
        region(0x30000, 0x1000, walk::kMemCommit, walk::kPageGuard | walk::kPageReadwrite,
               walk::kMemImage),
        region(0x31000, 0xF000, walk::kMemReserve, 0, walk::kMemImage),
        region(0x40000, 0x4000, walk::kMemCommit, walk::kPageReadwrite, 0x20000 /*MEM_PRIVATE*/),
        region(0x80000000, 0x2000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
        region(0x100000000, 0x1000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
    };
    return table;
}

// An x64-shaped space: no mid-space query failure (VirtualQueryEx answers
// free regions), so the legacy walk and the new one must agree byte for byte.
QueryTable x64_table()
{
    QueryTable table;
    table.regions = {
        region(0x10000, 0x2000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
        region(0x20000, 0x10000, walk::kMemCommit, walk::kPageExecuteRead, walk::kMemImage),
        region(0x30000, 0x1000, walk::kMemCommit, walk::kPageGuard | walk::kPageReadwrite,
               walk::kMemImage),
        region(0x31000, 0xF000, walk::kMemReserve, 0, walk::kMemImage),
        region(0x40000, 0x4000, walk::kMemCommit, walk::kPageReadwrite, 0x20000 /*MEM_PRIVATE*/),
    };
    table.failed = {walk::kMaxUserAddress};
    return table;
}

std::map<std::uint64_t, std::vector<std::uint8_t>> x64_content()
{
    return {
        {0x10000, bytes_of(0x10, 0x2000)},
        {0x20000, bytes_of(0x20, 0x10000)},
        {0x40000, bytes_of(0x40, 0x4000)},
    };
}

std::map<std::uint64_t, std::vector<std::uint8_t>> mixed_content()
{
    return {
        {0x10000, bytes_of(0x10, 0x2000)},     {0x20000, bytes_of(0x20, 0x10000)},
        {0x40000, bytes_of(0x40, 0x4000)},     {0x80000000, bytes_of(0x80, 0x2000)},
        {0x100000000, bytes_of(0x01, 0x1000)},
    };
}

TEST(CaptureRegionWalk, X64RecordSetIsByteIdenticalToTheLegacyWalk)
{
    const auto table = x64_table();
    const auto content = x64_content();
    const auto query = query_fn(table);
    const auto read = read_fn(content);

    const auto before = legacy_walk(query, read);
    ASSERT_FALSE(before.failed);

    const auto after = walk::collect_regions(query, read, false);
    ASSERT_TRUE(after.has_value()) << after.error().message();
    EXPECT_EQ(serialize(*after), serialize(before.regions));
    // x64 never records the reserved image pad, and the large addresses are
    // preserved without truncation.
    ASSERT_EQ(after->size(), before.regions.size());
    // the reserved image pad is not part of the x64 record set
    EXPECT_EQ(std::count_if(after->begin(), after->end(),
                            [](const auto& region) { return region.base == 0x31000; }),
              0);
}

TEST(CaptureRegionWalk, Wow64RecordsReservedImagePaddingContentAbsent)
{
    const auto table = mixed_table();
    const auto content = mixed_content();
    const auto result = walk::collect_regions(query_fn(table), read_fn(content), true);
    ASSERT_TRUE(result.has_value()) << result.error().message();

    const auto pad = std::find_if(result->begin(), result->end(), [](const auto& region) {
        return region.base == 0x31000 && region.size == 0xF000;
    });
    ASSERT_NE(pad, result->end());
    EXPECT_FALSE(pad->content_present);
    EXPECT_TRUE(pad->content.empty());
    EXPECT_EQ(pad->type, walk::kMemImage);
    // The committed regions around it keep their content.
    const auto before = std::find_if(result->begin(), result->end(),
                                     [](const auto& region) { return region.base == 0x20000; });
    ASSERT_NE(before, result->end());
    EXPECT_TRUE(before->content_present);
    EXPECT_EQ(before->content.size(), 0x10000u);
}

TEST(CaptureRegionWalk, QueryFailureDoesNotEndTheWalk)
{
    QueryTable table;
    table.regions = {
        region(0x10000, 0x10000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
        // the query at 0x20000 fails; the walk must skip one allocation
        // granularity and still record the next committed region
        region(0x30000, 0x10000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
    };
    table.failed = {0x20000, 0x30000 + 0x10000};
    const auto content = std::map<std::uint64_t, std::vector<std::uint8_t>>{
        {0x10000, bytes_of(1, 0x10000)},
        {0x30000, bytes_of(2, 0x10000)},
    };
    const auto result = walk::collect_regions(query_fn(table), read_fn(content), false);
    ASSERT_TRUE(result.has_value()) << result.error().message();
    ASSERT_EQ(result->size(), 2u);
    EXPECT_EQ((*result)[0].base, 0x10000u);
    EXPECT_EQ((*result)[1].base, 0x30000u);
}

TEST(CaptureRegionWalk, PrivateReservedAndFreeHolesStayUnrecorded)
{
    QueryTable table;
    table.regions = {
        region(0x10000, 0x1000, 0x10000 /*MEM_FREE*/, 0x01, 0),
        region(0x20000, 0x1000, walk::kMemReserve, 0, 0x20000 /*MEM_PRIVATE*/),
        region(0x30000, 0x1000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
    };
    table.failed = {0x31000};
    const auto content = std::map<std::uint64_t, std::vector<std::uint8_t>>{
        {0x30000, bytes_of(3, 0x1000)},
    };
    const auto result = walk::collect_regions(query_fn(table), read_fn(content), true);
    ASSERT_TRUE(result.has_value()) << result.error().message();
    ASSERT_EQ(result->size(), 1u);
    EXPECT_EQ((*result)[0].base, 0x30000u);
}

TEST(CaptureRegionWalk, LargeAddressesCrossTheFourGigabyteBoundary)
{
    QueryTable table;
    table.regions = {
        region(0x80000000ull, 0x2000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
        // this span crosses 0x100000000: half-open arithmetic must keep it
        // whole, and the following region keeps its 64-bit base
        region(0xFFFFF000ull, 0x2000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
        region(0x100001000ull, 0x1000, walk::kMemCommit, walk::kPageReadonly, walk::kMemImage),
    };
    const auto content = std::map<std::uint64_t, std::vector<std::uint8_t>>{
        {0x80000000ull, bytes_of(7, 0x2000)},
        {0xFFFFF000ull, bytes_of(8, 0x2000)},
        {0x100001000ull, bytes_of(9, 0x1000)},
    };
    const auto result = walk::collect_regions(query_fn(table), read_fn(content), false);
    ASSERT_TRUE(result.has_value()) << result.error().message();
    ASSERT_EQ(result->size(), 3u);
    EXPECT_EQ((*result)[0].base, 0x80000000ull);
    EXPECT_EQ((*result)[1].base, 0xFFFFF000ull);
    EXPECT_EQ((*result)[1].size, 0x2000u);
    EXPECT_EQ((*result)[2].base, 0x100001000ull);
}

TEST(CaptureRegionWalk, DegenerateRegionsAreNamedFailures)
{
    const auto empty_read = read_fn({});

    // zero size
    auto result = walk::collect_regions(
        [](const std::uint64_t) -> std::optional<walk::RegionQuery> {
            return region(0x10000, 0, walk::kMemCommit, walk::kPageReadonly, 0);
        },
        empty_read, false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().failure, walk::WalkFailure::kZeroSize);

    // cannot advance: the answer ends at or below the cursor
    result = walk::collect_regions(
        [](const std::uint64_t) -> std::optional<walk::RegionQuery> {
            return region(0, 0x1000, walk::kMemCommit, walk::kPageNoAccess, 0);
        },
        empty_read, false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().failure, walk::WalkFailure::kNoProgress);

    // overlap: the second answer starts before the first one ends
    QueryTable overlap;
    overlap.regions = {
        region(0x10000, 0x2000, walk::kMemCommit, walk::kPageReadonly, 0),
        region(0x11000, 0x2000, walk::kMemCommit, walk::kPageReadonly, 0),
    };
    const auto overlap_content = std::map<std::uint64_t, std::vector<std::uint8_t>>{
        {0x10000, bytes_of(1, 0x2000)},
        {0x11000, bytes_of(2, 0x1000)},
    };
    result = walk::collect_regions(query_fn(overlap), read_fn(overlap_content), false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().failure, walk::WalkFailure::kOverlap);

    // unaligned
    QueryTable unaligned;
    unaligned.regions = {region(0x10000, 0x800, walk::kMemCommit, walk::kPageReadonly, 0)};
    result = walk::collect_regions(query_fn(unaligned), empty_read, false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().failure, walk::WalkFailure::kUnaligned);
}

TEST(CaptureRegionWalk, ReadFailureIsNamed)
{
    QueryTable table;
    table.regions = {region(0x10000, 0x1000, walk::kMemCommit, walk::kPageReadonly, 0)};
    const auto failures = std::map<std::uint64_t, std::uint32_t>{{0x10000, 299}};
    const auto result = walk::collect_regions(query_fn(table), read_fn({}, failures), false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().failure, walk::WalkFailure::kReadFailed);
    EXPECT_EQ(result.error().win32_error, 299u);
    EXPECT_NE(result.error().message().find("Win32 error 299"), std::string::npos);
}

TEST(CaptureRegionWalk, EmitterFailureAbortsTheWalk)
{
    QueryTable table;
    table.regions = {
        region(0x10000, 0x1000, walk::kMemCommit, walk::kPageReadonly, 0),
        region(0x20000, 0x1000, walk::kMemCommit, walk::kPageReadonly, 0),
    };
    table.failed = {0x21000};
    const auto content = std::map<std::uint64_t, std::vector<std::uint8_t>>{
        {0x10000, bytes_of(1, 0x1000)},
        {0x20000, bytes_of(2, 0x1000)},
    };
    std::size_t emitted = 0;
    const auto walked = walk::walk_regions(
        query_fn(table), read_fn(content),
        [&emitted](const walk::CapturedRegion&) {
            ++emitted;
            return emitted < 2; // the writer fails on the second region
        },
        false);
    ASSERT_FALSE(walked.has_value());
    EXPECT_EQ(walked.error().failure, walk::WalkFailure::kEmitFailed);
    EXPECT_EQ(walked.error().address, 0x20000u);
    EXPECT_EQ(emitted, 2u);
}

TEST(CaptureRegionWalk, SameFixedInputIsByteIdenticalAcrossRuns)
{
    const auto table = mixed_table();
    const auto content = mixed_content();
    const auto first = walk::collect_regions(query_fn(table), read_fn(content), true);
    const auto second = walk::collect_regions(query_fn(table), read_fn(content), true);
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(serialize(*first), serialize(*second));
}

} // namespace
