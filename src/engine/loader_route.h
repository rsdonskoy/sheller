// Guest construction for both rebuild routes: prepare_guest rebuilds a
// captured snapshot at its original addresses, prepare_pe_file builds the
// loader route from a PE file (layered layout with resident system modules).
// Both produce the PreparedGuest the run stage executes.

#ifndef SHELLER_ENGINE_LOADER_ROUTE_H
#define SHELLER_ENGINE_LOADER_ROUTE_H

#include "rebuild_state.h"

#include <cstdint>
#include <expected>
#include <filesystem>
#include <istream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sheller::engine {

// Capture-route wow64 stub placement (design D5 of the relocation change).
// The allocation-band fallback is opt-in: off - every caller outside the
// tests - an exhausted relocation band is the named rebuild failure; on, the
// seed takes the first free page from the top of the x86 allocation band
// downward instead. The band page is reserved like any other selected page
// and never moves the allocation cursor.
struct Wow64StubOptions {
    bool alloc_band_fallback{false};
};

// execution_prep opts into the execution-preparation steps (the x86 wow64
// transition seed). The observer reads (module images, snapshot ranges, unpack
// repair) leave it false so they see the original snapshot bytes. wow64
// configures the seed's placement; it is inert without execution_prep.
std::expected<PreparedGuest, RebuildFailure>
prepare_guest_stream(std::istream& in, bool execution_prep = false,
                     const Wow64StubOptions& wow64 = {});

// DLL-input route: rebuild the loader tables for a photographed-world
// container that carries a pending-module block (Windows capture route).
// Construction-attached guests (synthetic route) pass through untouched.
std::expected<bool, SyscallRunError> attach_resident_world(PreparedGuest& guest);

// The finite base set the synthetic construction actually uses: the three
// main module bases (always, so a container without the directory is still
// recognized) plus the extras continuation positions bounded by the module
// directory's actual contents. Exact equality only - never interval or
// modulo membership (review P1).
std::vector<std::uint64_t> synthetic_world_bases(GuestMode mode,
                                                 const std::filesystem::path& module_dir);

// The synthetic-world predicate over enumerated Ldr module images: how many
// distinct images have a base that equals a member of the finite set exactly.
// Exact equality only - never interval or modulo membership (review P1).
std::size_t count_synthetic_module_pages(std::span<const mem_region::ModuleImage> images,
                                         std::span<const std::uint64_t> bases);

// Rebuilds the five loader-side tables (modules, exports, LDR entry VAs,
// interception pairs, TLS callbacks) and the loader_route marker from a
// replayed container plus the synthetic module directory. Returns false when
// the container does not carry the synthetic module pages (capture containers
// keep their replay behavior untouched); recognition needs at least two
// distinct module pages on the finite base set - a single exact coincidence
// is the capture-replay noise floor, not the synthetic world. A hit without
// a directory is the explicit missing-modules failure.
std::expected<bool, SyscallRunError>
reattach_synthetic_world(PreparedGuest& guest, const std::filesystem::path& synthetic_module_dir);

// The directory-mode replay attach: rebuilds the full run
// tables (modules, exports, normal semantic intercepts, API Set context,
// source table, boundary rules) from the guest's own images plus the
// decoded metadata record, verifying each against the record. Declared for
// the run-stage tests; prepare_guest_stream calls it before execution.
std::expected<void, SyscallRunError> attach_directory_world(PreparedGuest& guest);

// The bilateral replay-side check: the derived ntdll's e_res2
// mode marker and the metadata region must both be present and agree
// (version, address); either side alone, or a damaged payload, is the named
// rejection - never a silent fall back to the legacy route. Both sides
// absent: nullopt, the container route without a directory. Discovery is
// mode-shaped: the metadata region sits at the container's own metadata
// base (x64 fixed above 4GiB, x86 the 32-bit base) and the derived ntdll
// marker is read at the mode's first reserved base (x86 = kBases86[0]).
std::expected<std::optional<boundary_metadata::MetadataInput>, RebuildFailure>
inspect_replay_metadata(const std::vector<snapshot::Region>& regions, std::uint32_t bitness);

// The directory mode's full-interval overlap gate: every mapped
// interval - the resident modules, the sample image, the fixed environment
// regions (stack, heap, environment block, KUSER, the null range, the
// allocator bump range) - must be pairwise disjoint, whole-interval, never
// base-equality-only. Returns the two interval names that overlap;
// nullopt = disjoint.
std::optional<std::pair<std::string, std::string>>
find_directory_range_overlap(std::span<const loader::LoadedModule> modules, GuestMode mode,
                             std::uint64_t sample_base, std::uint64_t sample_size);

// Loader route: build the address space
// from a PE file instead of a snapshot, and produce the same PreparedGuest
// the snapshot path runs. An empty system_modules_dir keeps the existing
// synthetic/host routes; a set one switches to the directory mode's strict
// source tiers.
std::expected<PreparedGuest, RebuildFailure>
prepare_pe_file(const std::filesystem::path& path, bool fidelity_seams = true,
                const std::filesystem::path& synthetic_module_dir = {},
                const std::filesystem::path& system_modules_dir = {},
                bool system_modules_fallback = false, std::string_view arrival_name = {},
                std::span<const std::uint8_t> closure_root = {},
                std::string_view closure_root_name = {});

std::expected<PreparedGuest, RebuildFailure> prepare_guest(const std::filesystem::path& path,
                                                           bool execution_prep = false);

// The x86 directory wow64 slot validation chain (the seed's steps 2 and 3):
// the whole 4-byte write span must lie inside the module image and inside one
// non-executable section. Returns the named rejection detail, or nullopt when
// the slot is writable. Exposed for the rejection-shape unit tests.
std::optional<std::string> validate_wow64_slot(const std::vector<std::uint8_t>& image,
                                               std::uint64_t module_base, std::uint64_t slot_va);

} // namespace sheller::engine

#endif // SHELLER_ENGINE_LOADER_ROUTE_H
