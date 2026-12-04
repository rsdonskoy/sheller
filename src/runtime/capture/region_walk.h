// Portable address-space walk core behind the capture path. The Windows
// capture photographs committed regions through VirtualQueryEx /
// ReadProcessMemory; this header owns the enumeration rules so they can be
// exercised against fixed query/read tables (no live process) and so the
// x64 path keeps its exact record set.
//
// Contract (snapshot-capture spec):
//  - a query failure or a free/reserved hole never ends the walk: the cursor
//    advances to the next allocation granularity and enumeration continues;
//  - committed regions are recorded (content present only when the caller's
//    read succeeds);
//  - on a WOW64 target the MEM_RESERVE padding inside an image view
//    (MEM_IMAGE) is recorded content-absent, so the rebuilt world maps it
//    and a module's SizeOfImage can be read across the 64 KiB chunk gaps.
//    The x64 record set stays untouched;
//  - arithmetic is unsigned half-open ([base, base + size)), covering PE32
//    addresses above 0x80000000 and the 0x100000000 boundary without
//    truncation or wrap-around;
//  - a region that cannot advance, overlaps the previous one, is not 4 KiB
//    aligned, or fails its content read is a named failure.

#ifndef SHELLER_CAPTURE_REGION_WALK_H
#define SHELLER_CAPTURE_REGION_WALK_H

#include <cstdint>
#include <expected>
#include <format>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace sheller::capture::detail {

// Stable Win32 values (winnt.h); kept numeric so this header stays portable.
inline constexpr std::uint32_t kMemCommit = 0x1000;
inline constexpr std::uint32_t kMemReserve = 0x2000;
inline constexpr std::uint32_t kMemImage = 0x1000000;
inline constexpr std::uint32_t kPageGuard = 0x100;
inline constexpr std::uint32_t kPageNoAccess = 0x01;
inline constexpr std::uint32_t kPageReadonly = 0x02;
inline constexpr std::uint32_t kPageReadwrite = 0x04;
inline constexpr std::uint32_t kPageWritecopy = 0x08;
inline constexpr std::uint32_t kPageExecute = 0x10;
inline constexpr std::uint32_t kPageExecuteRead = 0x20;
inline constexpr std::uint32_t kPageExecuteReadwrite = 0x40;
inline constexpr std::uint32_t kPageExecuteWritecopy = 0x80;

inline constexpr std::uint64_t kPageBytes = 0x1000;
inline constexpr std::uint64_t kAllocationGranularity = 0x10000;
// Top of the 64-bit user-mode address space (exclusive). VirtualQueryEx
// fails at or above it; that failure is the normal end of the walk.
inline constexpr std::uint64_t kMaxUserAddress = 0x7FFFFFFF0000ull;

// Guard pages and no-access pages carry facts (protection, type) but no
// readable payload; the engine maps them as UC_PROT_NONE, same semantics.
inline bool protection_readable(const std::uint32_t protect)
{
    if ((protect & kPageGuard) != 0) {
        return false;
    }
    switch (protect & 0xFFu) {
    case kPageReadonly:
    case kPageReadwrite:
    case kPageWritecopy:
    case kPageExecuteRead:
    case kPageExecuteReadwrite:
    case kPageExecuteWritecopy:
        return true;
    default:
        return false;
    }
}

// One VirtualQueryEx answer, reduced to the fields capture consumes.
struct RegionQuery {
    std::uint64_t base{};
    std::uint64_t size{};
    std::uint32_t state{};
    std::uint32_t protection{};
    std::uint32_t type{};
};

struct CapturedRegion {
    std::uint64_t base{};
    std::uint64_t size{};
    std::uint32_t protection{};
    std::uint32_t type{};
    bool content_present{};
    std::vector<std::uint8_t> content{};
};

enum class WalkFailure {
    kZeroSize,
    kNoProgress,
    kOverlap,
    kUnaligned,
    kReadFailed,
    kEmitFailed,
};

struct WalkError {
    WalkFailure failure{WalkFailure::kNoProgress};
    std::uint64_t address{};
    std::uint32_t win32_error{}; // kReadFailed only

    [[nodiscard]] std::string message() const;
};

// Query returns nullopt when VirtualQueryEx failed at that address.
using RegionQueryFn = std::function<std::optional<RegionQuery>(std::uint64_t)>;
// Read fills [base, base + size); the error channel is the Win32 error code.
using RegionReadFn = std::function<std::expected<std::vector<std::uint8_t>, std::uint32_t>(
    std::uint64_t, std::uint64_t)>;
// The emitter consumes one region at a time (the payload vector is alive only
// for the call), so a capture keeps its old one-region-at-a-time memory
// profile. Returning false aborts the walk with kEmitFailed; the emitter
// keeps its own error.
using RegionEmitFn = std::function<bool(const CapturedRegion&)>;

// record_reserved_image selects the WOW64 rule above. x64 callers pass false
// and keep the legacy record set byte for byte.
std::expected<void, WalkError> walk_regions(const RegionQueryFn& query, const RegionReadFn& read,
                                            const RegionEmitFn& emit, bool record_reserved_image);

// Convenience collector for fixed-input tests; it materializes every region.
std::expected<std::vector<CapturedRegion>, WalkError>
collect_regions(const RegionQueryFn& query, const RegionReadFn& read, bool record_reserved_image);

inline std::string WalkError::message() const
{
    switch (failure) {
    case WalkFailure::kZeroSize:
        return std::format("VirtualQueryEx returned a zero-sized region at 0x{:X}", address);
    case WalkFailure::kNoProgress:
        return std::format("region enumeration cannot advance past 0x{:X}", address);
    case WalkFailure::kOverlap:
        return std::format("captured region at 0x{:X} overlaps the previous region", address);
    case WalkFailure::kUnaligned:
        return std::format("captured region at 0x{:X} is not {}-byte aligned", address, kPageBytes);
    case WalkFailure::kReadFailed:
        return std::format("ReadProcessMemory failed for readable region at 0x{:X} "
                           "(Win32 error {})",
                           address, win32_error);
    case WalkFailure::kEmitFailed:
        return std::format("cannot record the region at 0x{:X}", address);
    }
    return "unknown region-walk failure";
}

inline std::expected<void, WalkError> walk_regions(const RegionQueryFn& query,
                                                   const RegionReadFn& read,
                                                   const RegionEmitFn& emit,
                                                   const bool record_reserved_image)
{
    std::uint64_t address = 0;
    std::uint64_t previous_end = 0;
    while (address < kMaxUserAddress) {
        const auto answer = query(address);
        if (!answer) {
            // A failed query is a hole, not the end of the address space:
            // move one allocation granularity forward and keep enumerating.
            // The only failure a live walk can reach is the top of the user
            // space, where the bound below ends the loop.
            if (address > kMaxUserAddress - kAllocationGranularity) {
                break;
            }
            address += kAllocationGranularity;
            continue;
        }
        const RegionQuery& region = *answer;
        if (region.size == 0) {
            return std::unexpected(WalkError{WalkFailure::kZeroSize, address, 0});
        }
        if ((region.base % kPageBytes) != 0 || (region.size % kPageBytes) != 0) {
            return std::unexpected(WalkError{WalkFailure::kUnaligned, region.base, 0});
        }
        const std::uint64_t end = region.base + region.size;
        if (end <= address || end < region.base) {
            return std::unexpected(WalkError{WalkFailure::kNoProgress, address, 0});
        }
        if (region.base < previous_end) {
            return std::unexpected(WalkError{WalkFailure::kOverlap, region.base, 0});
        }
        const bool committed = (region.state & kMemCommit) != 0;
        const bool reserved_image = record_reserved_image && (region.state & kMemReserve) != 0 &&
                                    (region.type & kMemImage) != 0;
        if (committed || reserved_image) {
            CapturedRegion captured;
            captured.base = region.base;
            captured.size = region.size;
            captured.protection = region.protection;
            captured.type = region.type;
            captured.content_present = committed && protection_readable(region.protection);
            if (captured.content_present) {
                auto bytes = read(region.base, region.size);
                if (!bytes) {
                    return std::unexpected(
                        WalkError{WalkFailure::kReadFailed, region.base, bytes.error()});
                }
                captured.content = std::move(*bytes);
            }
            previous_end = end;
            if (!emit(captured)) {
                return std::unexpected(WalkError{WalkFailure::kEmitFailed, captured.base, 0});
            }
        }
        address = end;
    }
    return {};
}

inline std::expected<std::vector<CapturedRegion>, WalkError>
collect_regions(const RegionQueryFn& query, const RegionReadFn& read,
                const bool record_reserved_image)
{
    std::vector<CapturedRegion> regions;
    const auto walked = walk_regions(
        query, read,
        [&regions](const CapturedRegion& region) {
            regions.push_back(region);
            return true;
        },
        record_reserved_image);
    if (!walked) {
        return std::unexpected(walked.error());
    }
    return regions;
}

} // namespace sheller::capture::detail

#endif // SHELLER_CAPTURE_REGION_WALK_H
