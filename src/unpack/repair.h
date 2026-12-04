// Repair pipeline internals: manifest parsing,
// region aggregation, PE probing and IAT auditing as pure functions over
// bytes for the unit tests; repair_dump orchestrates them into the
// three-state report. Windows only.

#ifndef SHELLER_UNPACK_REPAIR_H
#define SHELLER_UNPACK_REPAIR_H

#include "exports_mapper.h"

#include <sheller/unpack.h> // UncoveredThunk

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sheller::unpack {

// One manifest line: base size type protection first-dirty-page, fixed-width
// hex (dump format).
struct ManifestEntry {
    std::uint64_t base{};
    std::uint64_t size{};
    std::uint32_t type{};
    std::uint32_t protection{};
    std::uint64_t first_dirty_page{};
};

// Contiguous same-type run of manifest regions: one repair candidate.
struct AggregatedRegion {
    std::uint64_t base{};
    std::uint64_t size{};
    std::uint32_t type{};
};

// Parses the manifest text; malformed lines are skipped (the dump writer is
// the only producer, so this is corruption defence, not format tolerance).
std::vector<ManifestEntry> parse_manifest(const std::string& text);

// Sorts by base and merges address-adjacent same-type regions so an image
// header sits at the aggregated region's start.
std::vector<AggregatedRegion> aggregate_regions(const std::vector<ManifestEntry>& entries);

// SizeOfImage from the PE header at the buffer start; nullopt without a
// valid DOS + PE header pair.
std::optional<std::uint32_t> probe_size_of_image(const std::uint8_t* image, std::size_t size);

// Import-table layout selected from OptionalHeader.Magic. Both widths share
// one repair core; every directory/thunk consumer must take its offsets from
// this instead of re-deriving them.
struct ImageLayout {
    std::size_t dir_base{};      // optional + dir_base = DataDirectory[0]
    std::size_t thunk_size{};    // ILT/IAT entry width
    std::uint64_t ordinal_bit{}; // lookup-form ordinal flag
    bool pe32plus{};
};

// Validated PE header view: DOS/COFF/optional-header fields the repair
// keys on. `reason` names the first structural failure.
struct ImageHead {
    std::size_t e_lfanew{};
    std::size_t optional{};
    std::uint16_t machine{};
    std::uint16_t magic{};
    std::uint16_t size_of_optional_header{};
    std::uint32_t number_of_rva_and_sizes{};
    std::uint32_t size_of_image{};
    std::uint64_t image_base{};
    ImageLayout layout;
};
std::optional<ImageHead> parse_image_head(const std::uint8_t* image, std::size_t size,
                                          std::string* reason);

// State of one bounded import-directory walk. kAbsent = directory RVA zero;
// kWalked = at least one usable thunk; kWiped = non-zero directory whose
// descriptor chain terminates immediately or yields no thunks; kMalformed =
// a bounds/shape violation (reads never silently return zero).
enum class ImportTableState : std::uint8_t {
    kAbsent,
    kWalked,
    kWiped,
    kMalformed,
};

// Walks the import directory in the (pre-rewrite) dump image and resolves
// every bound thunk against the mapper; zero thunks terminate each
// descriptor. Unresolved entries come back as rva/va pairs for the report.
struct IatAudit {
    std::vector<UncoveredThunk> uncovered;
    std::uint64_t covered_count{};
};
IatAudit audit_imports(const std::uint8_t* image, std::size_t size, const ExportsMapper& mapper);

struct ImportTableAudit {
    IatAudit audit;
    ImportTableState state{ImportTableState::kAbsent};
    std::string reason;
};
ImportTableAudit audit_import_table(const std::uint8_t* image, std::size_t size,
                                    const ExportsMapper& mapper);

// Residual absolute-VA audit over a REPAIRED copy: after the synthesis every
// thunk in the covered import tables must be name-record form (in-image
// hint/name record) or an ordinal lookup form the repair itself wrote - a
// thunk still holding any other non-zero value keeps a capture-time bound VA
// and is reported. Pure bytes, no mapper needed. `ordinal_slots` names the
// slot RVAs the repair wrote as ordinal form (an IAT value alone cannot be
// told apart from a bit31 bound VA).
struct ResidualAudit {
    std::vector<UncoveredThunk> residual; // non-name-record thunks found
    std::uint64_t covered_count{};
};
ResidualAudit audit_residual_abs_va(const std::uint8_t* image, std::size_t size);
ResidualAudit audit_residual_abs_va(const std::uint8_t* image, std::size_t size,
                                    const std::vector<std::uint32_t>* ordinal_slots);

// Structural self-check of a repaired copy: SizeOfHeaders, section
// alignment, PointerToRawData == VirtualAddress, import/added-section and
// hint/name bounds, OEP inside the image. `require_covered_table` additionally
// requires every IAT slot of a walked table to be lookup form (name record or
// ordinal) - the `complete` gate; partial reports skip that form check.
bool validate_repaired_image(const std::uint8_t* image, std::size_t size,
                             bool require_covered_table,
                             const std::vector<std::uint32_t>* ordinal_slots, std::string* reason);

// Mapper-driven import normalization, in place on the merged dump image.
// Thunks carrying absolute runtime VAs (the packer resolved them through
// its own table) are rewritten to proper name imports: a hint/name record
// is synthesized in the image's zero tail and the thunk points at it.
// peconv's uneraser only reuses name strings already present in the image,
// which leaves every thunk whose function name the dump doesn't carry as
// an unportable absolute address while the mapper-based audit reports
// full coverage - the two must not disagree, so this runs before
// peconv::fix_imports and produces the authoritative audit.
IatAudit synthesize_name_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper);
IatAudit synthesize_name_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper,
                                 std::vector<std::uint32_t>* ordinal_slots);

// Scylla-style IAT reconstruction for packer-resolved payload imports.
// Scans the dump for runs of thunks holding absolute runtime VAs the mapper
// resolves (the unpacking stub writes GetProcAddress results over the
// payload's own thunk arrays and zeroes the original descriptors, so the
// header's import directory cannot reach them), groups each run by the
// module that actually exports the resolved function, rebuilds a descriptor
// array + name records in the image's zero tail, rewrites the thunks to
// point at the records, and repoints the header's import directory at the
// rebuilt table. The audit counts the thunks the reconstruction covers.
IatAudit reconstruct_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper);
IatAudit reconstruct_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper,
                             std::vector<std::uint32_t>* ordinal_slots);

} // namespace sheller::unpack

#endif // SHELLER_UNPACK_REPAIR_H
