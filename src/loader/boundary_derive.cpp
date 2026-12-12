#include "boundary_derive.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <iterator>
#include <map>
#include <utility>

namespace sheller::loader {
namespace {

// Source-side layout facts. Offsets mirror winnt.h (same minimum as
// loader.cpp); the export-directory field positions are shared by both
// optional-header magics.
constexpr std::uint32_t kELfanewOffset = 0x3C;
constexpr std::uint32_t kOptionalHeaderOffset = 24;
constexpr std::uint32_t kDataDirectoryOffset64 = 112; // PE32+ optional+0x70
constexpr std::uint32_t kDataDirectoryOffset32 = 96;  // PE32  optional+0x60
// Bounded walks over untrusted directory files (same discipline as
// imports.cpp's caps).
constexpr std::uint32_t kMaxFunctions = 16384;
constexpr std::uint32_t kMaxNames = 8192;
constexpr std::uint32_t kMaxNameBytes = 255;
constexpr std::uint32_t kMaxDataSlotBytes = 0x10000;

std::uint16_t read16(std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    if (offset + 2 > bytes.size()) {
        return 0;
    }
    return static_cast<std::uint16_t>(bytes[offset] |
                                      (static_cast<std::uint16_t>(bytes[offset + 1]) << 8));
}

std::uint32_t read32(std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    if (offset + 4 > bytes.size()) {
        return 0;
    }
    std::uint32_t value = 0;
    std::memcpy(&value, bytes.data() + offset, sizeof value);
    return value;
}

// NUL-terminated ASCII string at a file offset, bounded (export names and
// forwarder strings are short). Empty when unterminated within the bound.
std::string read_c_string(std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    if (offset >= bytes.size()) {
        return {};
    }
    const auto end = std::min(bytes.size(), offset + static_cast<std::size_t>(kMaxNameBytes) + 1);
    std::string out;
    for (auto i = offset; i < end; ++i) {
        if (bytes[i] == 0) {
            return out;
        }
        out.push_back(static_cast<char>(bytes[i]));
    }
    return {};
}

// Return only the contiguous bytes backed by the same file span as the RVA.
// A zero-filled virtual tail cannot borrow bytes from the next raw section.
std::span<const std::uint8_t>
file_bytes_at(const ImageInfo& info, std::span<const std::uint8_t> file, const std::uint64_t rva)
{
    if (rva >= info.image_size) {
        return {};
    }
    for (const auto& section : info.sections) {
        if (rva < section.virtual_address) {
            continue;
        }
        const auto in_section = rva - section.virtual_address;
        if (in_section >= std::max(section.raw_size, section.virtual_size)) {
            continue;
        }
        const auto offset = section.raw_pointer + in_section;
        if (in_section >= section.raw_size || offset >= file.size()) {
            return {};
        }
        const auto size =
            std::min({section.raw_size - in_section, file.size() - offset, info.image_size - rva});
        return file.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(size));
    }
    const auto headers = std::min<std::uint64_t>(
        {file.size(), info.image_size,
         std::max<std::uint64_t>({0x400, info.size_of_headers, info.table_end_rva})});
    return rva < headers ? file.subspan(static_cast<std::size_t>(rva),
                                        static_cast<std::size_t>(headers - rva))
                         : std::span<const std::uint8_t>{};
}

// The u32 at an RVA, when the four bytes are file-backed.
std::optional<std::uint32_t> read_rva32(const ImageInfo& info, std::span<const std::uint8_t> file,
                                        const std::uint64_t rva)
{
    const auto bytes = file_bytes_at(info, file, rva);
    if (bytes.size() < 4) {
        return std::nullopt;
    }
    return read32(bytes, 0);
}

BoundaryDeriveFailure fail(const BoundaryDeriveError code, std::string detail)
{
    return BoundaryDeriveFailure{code, std::move(detail)};
}

// One source EAT slot: the function RVA plus every name that resolves to it
// (in source name-array order - the disposition records keep the spelling).
struct SourceExport {
    std::uint32_t function_rva{};
    std::vector<std::string> names;
};

struct SourceExports {
    std::uint32_t export_base{};
    std::uint32_t directory_rva{};
    std::uint32_t directory_size{};
    std::vector<SourceExport> functions; // EAT index order
    // (EAT index, name position) in the source names-array walking order -
    // the disposition records preserve this exact order.
    std::vector<std::pair<std::uint32_t, std::size_t>> name_order;
};

std::expected<SourceExports, BoundaryDeriveFailure>
walk_source_exports(std::span<const std::uint8_t> file, const ImageInfo& info)
{
    const auto pe = static_cast<std::size_t>(read32(file, kELfanewOffset));
    const auto optional = pe + kOptionalHeaderOffset;
    const auto dirs = info.bitness == kBitness32 ? kDataDirectoryOffset32 : kDataDirectoryOffset64;
    SourceExports out;
    if (read32(file, optional + dirs - 4) != 0) {
        out.directory_rva = read32(file, optional + dirs);
        out.directory_size = read32(file, optional + dirs + 4);
    }
    if (out.directory_rva == 0 || out.directory_size == 0) {
        return std::unexpected(
            fail(BoundaryDeriveError::kNoExportDirectory, "boundary module exports nothing"));
    }
    const auto directory = file_bytes_at(info, file, out.directory_rva);
    if (out.directory_size < 40 || directory.size() < out.directory_size) {
        return std::unexpected(
            fail(BoundaryDeriveError::kBadSource,
                 std::format("export directory RVA 0x{:x} not file-backed", out.directory_rva)));
    }
    out.export_base = read32(directory, 0x10);
    const auto number_of_functions = read32(directory, 0x14);
    const auto number_of_names = read32(directory, 0x18);
    const auto functions_rva = read32(directory, 0x1C);
    const auto names_rva = read32(directory, 0x20);
    const auto ordinals_rva = read32(directory, 0x24);
    if (number_of_functions == 0 || number_of_functions > kMaxFunctions ||
        number_of_names > kMaxNames ||
        static_cast<std::uint64_t>(out.export_base) + number_of_functions - 1 > 0xFFFFFFFFULL) {
        return std::unexpected(
            fail(BoundaryDeriveError::kBadSource,
                 std::format("export table span {} functions / {} names exceeds the bounded walk",
                             number_of_functions, number_of_names)));
    }
    out.functions.assign(number_of_functions, {});
    for (std::uint32_t i = 0; i < number_of_functions; ++i) {
        const auto entry_rva = functions_rva + 4ULL * i;
        auto function_rva = read_rva32(info, file, entry_rva);
        if (!function_rva.has_value()) {
            return std::unexpected(
                fail(BoundaryDeriveError::kBadSource,
                     std::format("EAT entry {} at RVA 0x{:x} not file-backed", i, entry_rva)));
        }
        out.functions[i].function_rva = *function_rva;
    }
    for (std::uint32_t i = 0; i < number_of_names; ++i) {
        const auto name_rva_slot = names_rva + 4ULL * i;
        auto name_rva = read_rva32(info, file, name_rva_slot);
        if (!name_rva.has_value()) {
            return std::unexpected(
                fail(BoundaryDeriveError::kBadSource,
                     std::format("names array entry {} at RVA 0x{:x} not file-backed", i,
                                 name_rva_slot)));
        }
        const auto ordinal_slot = ordinals_rva + 2ULL * i;
        const auto ordinal_bytes = file_bytes_at(info, file, ordinal_slot);
        if (ordinal_bytes.size() < 2) {
            return std::unexpected(
                fail(BoundaryDeriveError::kBadSource,
                     std::format("ordinals array entry {} at RVA 0x{:x} not file-backed", i,
                                 ordinal_slot)));
        }
        const auto ordinal_index = read16(ordinal_bytes, 0);
        if (ordinal_index >= number_of_functions) {
            return std::unexpected(
                fail(BoundaryDeriveError::kBadSource,
                     std::format("name ordinal {} out of the EAT range", ordinal_index)));
        }
        auto name = read_c_string(file_bytes_at(info, file, *name_rva), 0);
        if (name.empty()) {
            return std::unexpected(
                fail(BoundaryDeriveError::kBadSource,
                     std::format("export name at RVA 0x{:x} is empty or unterminated", *name_rva)));
        }
        out.functions[ordinal_index].names.push_back(std::move(name));
        out.name_order.emplace_back(ordinal_index, out.functions[ordinal_index].names.size() - 1);
    }
    return out;
}

bool is_forwarder_rva(const SourceExports& source, const std::uint32_t function_rva)
{
    return function_rva >= source.directory_rva &&
           function_rva < source.directory_rva + source.directory_size;
}

// The image bytes over [rva, rva+bytes). The folded image maps RVA ==
// offset inside the header block and every section's virtual span, so the
// range check plus the section walk settles mapped-ness. A whitelist write
// or read lands only when the WHOLE span sits inside one mapped region - a
// span straddling a section end into an inter-section gap is not mapped.
bool rva_span_mapped(const ImageInfo& info, const std::uint64_t image_size, const std::uint32_t rva,
                     const std::uint64_t bytes)
{
    if (rva >= image_size || bytes > image_size - rva) {
        return false;
    }
    const auto header_end = std::min<std::uint64_t>(
        image_size,
        std::max<std::uint64_t>(0x400, std::max(info.size_of_headers, info.table_end_rva)));
    if (rva < header_end && bytes <= header_end - rva) {
        return true;
    }
    for (const auto& section : info.sections) {
        const auto span = std::max(section.virtual_size, section.raw_size);
        if (span == 0 || rva < section.virtual_address) {
            continue;
        }
        const auto offset_in_section = static_cast<std::uint64_t>(rva - section.virtual_address);
        if (offset_in_section >= span) {
            continue;
        }
        if (bytes <= span - offset_in_section) {
            return true; // the whole span sits inside this section
        }
    }
    return false;
}

} // namespace

std::string_view boundary_derive_error_message(const BoundaryDeriveError error)
{
    switch (error) {
    case BoundaryDeriveError::kNone:
        return "ok";
    case BoundaryDeriveError::kBadSource:
        return "boundary source file is not a walkable PE";
    case BoundaryDeriveError::kUnsupportedMachine:
        return "boundary derivation accepts AMD64 and i386 images only";
    case BoundaryDeriveError::kNoExportDirectory:
        return "boundary module has no export directory";
    case BoundaryDeriveError::kUnknownExport:
        return "export outside the boundary manifest rule set";
    case BoundaryDeriveError::kManifestMismatch:
        return "boundary manifest rule disagrees with the source image";
    case BoundaryDeriveError::kBadRule:
        return "boundary manifest rule payload invalid for its kind";
    }
    return "unknown boundary derivation error";
}

std::optional<std::uint32_t> syscall_stub_number_from_bytes(std::span<const std::uint8_t> body,
                                                            const bool pe32)
{
    // The number sits at body[1..4] for both x86 shapes and body[4..7] for
    // the x64 shape; the shape, never a name prefix, is the verdict. The
    // matcher selects shapes by architecture (2.3): a 64-bit body that
    // happens to start with B8 is never mistaken for an x86 gate stub.
    const auto number_at = [&body](const std::size_t at) {
        return static_cast<std::uint32_t>(body[at]) |
               (static_cast<std::uint32_t>(body[at + 1]) << 8) |
               (static_cast<std::uint32_t>(body[at + 2]) << 16) |
               (static_cast<std::uint32_t>(body[at + 3]) << 24);
    };
    if (!pe32) {
        // Canonical Win10+ x64 ntdll stub: mov r10, rcx; mov eax, imm32.
        static constexpr std::array<std::uint8_t, 4> kStubPrefix{0x4C, 0x8B, 0xD1, 0xB8};
        if (body.size() < 8) {
            return std::nullopt;
        }
        if (body[0] == kStubPrefix[0] && body[1] == kStubPrefix[1] && body[2] == kStubPrefix[2] &&
            body[3] == kStubPrefix[3]) {
            return number_at(4);
        }
        return std::nullopt;
    }
    // x86 wow64 gate stub: mov eax, imm32; mov edx, transition; call edx.
    // Needs 12 bytes: B8 <num32> BA <thunk32> FF D2. The +5/+10/+11 predicate
    // bytes are the same ones syscall_number_map.cpp reads (one truth).
    if (body.size() >= 12 && body[0] == 0xB8 && body[5] == 0xBA && body[10] == 0xFF &&
        body[11] == 0xD2) {
        return number_at(1);
    }
    // x86 wow64 base-check stub: mov eax, imm32; call $+5; pop edx; cmp byte
    // [edx+disp8], 0x4B; ... Needs 15 bytes. The E8 rel32 displacement is
    // not part of the predicate (+5 must be E8, nothing about its operand).
    if (body.size() >= 15 && body[0] == 0xB8 && body[5] == 0xE8 && body[10] == 0x5A &&
        body[11] == 0x80 && body[12] == 0x7A && body[14] == 0x4B) {
        return number_at(1);
    }
    return std::nullopt;
}

std::expected<DerivedBoundary, BoundaryDeriveFailure>
derive_boundary_image(std::span<const std::uint8_t> file, const std::string_view module_name,
                      const std::vector<BoundaryRule>& rules, const std::uint64_t base)
{
    const auto info = parse_pe(file);
    if (!info.has_value()) {
        return std::unexpected(fail(info.error() == LoadError::kUnsupportedMachine
                                        ? BoundaryDeriveError::kUnsupportedMachine
                                        : BoundaryDeriveError::kBadSource,
                                    std::format("{}: source rejected: {}", module_name,
                                                load_error_message(info.error(), file))));
    }
    // The derivation covers both boundary image widths: PE32+ (AMD64) and
    // PE32 (i386). parse_pe already rejected any other machine/magic
    // combination before this point (kUnsupportedMachine /
    // kUnsupportedOptHeader); a width we cannot derive names itself here.
    if (info->bitness != kBitness64 && info->bitness != kBitness32) {
        return std::unexpected(
            fail(BoundaryDeriveError::kUnsupportedMachine,
                 std::format("{}: {} boundary images are not derived", module_name,
                             info->bitness == kBitness32 ? "i386" : "AMD64")));
    }
    const bool pe32 = info->bitness == kBitness32;

    // The real file is the base: fold it, then take the same relocation
    // pipeline as every real-byte module (a base move without a usable
    // relocation table is the named rejection - no half-fixed image).
    auto image = build_image(file, *info);
    if (!image.has_value()) {
        return std::unexpected(fail(BoundaryDeriveError::kBadSource,
                                    std::format("{}: image build failed: {}", module_name,
                                                load_error_message(image.error()))));
    }
    const auto delta = base - info->image_base;
    if (delta != 0 && (info->reloc_directory_rva != 0 || info->reloc_directory_size != 0)) {
        if (const auto valid = validate_relocations(*image, *info); !valid.has_value()) {
            // a moved image whose relocation directory is out of image, or
            // whose effective type set carries a type the engine cannot apply,
            // rejects here with the module and directory range named
            return std::unexpected(fail(
                BoundaryDeriveError::kBadSource,
                std::format("{}: relocation directory (RVA 0x{:x}, {} bytes) unusable on a "
                            "moved image",
                            module_name, info->reloc_directory_rva, info->reloc_directory_size)));
        }
        if (const auto relocated = apply_relocations(*image, *info, delta);
            !relocated.has_value()) {
            return std::unexpected(fail(BoundaryDeriveError::kBadSource,
                                        std::format("{}: relocation failed: {}", module_name,
                                                    load_error_message(relocated.error()))));
        }
    } else if (delta != 0) {
        return std::unexpected(
            fail(BoundaryDeriveError::kBadSource,
                 std::format("{}: mapped at 0x{:x} but carries no relocation directory",
                             module_name, base)));
    }

    // The whitelist's marker slot precondition: the engine writes the
    // directory-mode marker into the reserved DOS e_res2 slot, so the
    // source must keep it zero (a dirty slot would make the marker write
    // overwrite real bytes - rejected here, before anything maps).
    bool marker_slot_zero = true;
    for (std::uint32_t i = 0; i < kBoundaryMarkerSize; ++i) {
        if ((*image)[kBoundaryMarkerOffset + i] != 0) {
            marker_slot_zero = false;
            break;
        }
    }
    if (!marker_slot_zero) {
        return std::unexpected(
            fail(BoundaryDeriveError::kBadSource,
                 std::format("{}: the reserved DOS e_res2 marker slot is not zero", module_name)));
    }

    const auto source = walk_source_exports(file, *info);
    if (!source.has_value()) {
        return std::unexpected(source.error());
    }

    // Rule lookup: exact name spelling first, true-ordinal fallback for
    // unnamed exports. Duplicate rules are a manifest defect, not a tie.
    std::map<std::string, std::size_t> rules_by_name;
    std::map<std::uint32_t, std::size_t> rules_by_ordinal;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto& rule = rules[i];
        const bool inserted = rule.name.empty() ? rules_by_ordinal.emplace(rule.ordinal, i).second
                                                : rules_by_name.emplace(rule.name, i).second;
        if (!inserted) {
            return std::unexpected(
                fail(BoundaryDeriveError::kBadRule,
                     std::format("{}: duplicate rule for '{}'", module_name, rule.name)));
        }
    }

    // Classification pass over the source exports, EAT order. Aliases
    // produce one disposition per name, all sharing the ordinal's address.
    // No body is emitted: the dispositions ride the runtime table, and the
    // only image writes are the whitelist slots below.
    struct Classified {
        DerivedBoundaryExport record;
        const BoundaryRule* rule{};
        std::vector<std::uint8_t> data_bytes; // kData, when the slot writes
        std::size_t preserved_bytes{};
    };
    std::vector<Classified> classified;
    const auto classify =
        [&](const std::string& name, const std::uint32_t source_index,
            const SourceExport& slot) -> std::expected<void, BoundaryDeriveFailure> {
        const auto true_ordinal = source->export_base + source_index;
        const BoundaryRule* rule = nullptr;
        if (name.empty()) {
            if (const auto it = rules_by_ordinal.find(true_ordinal); it != rules_by_ordinal.end()) {
                rule = &rules[it->second];
            }
        } else {
            if (const auto it = rules_by_name.find(name); it != rules_by_name.end()) {
                rule = &rules[it->second];
            }
        }
        Classified item;
        item.record.name = name;
        item.record.ordinal = true_ordinal;
        item.record.body_rva = slot.function_rva;
        if (slot.function_rva == 0) {
            // EAT hole: preserved as an empty entry; no rule can give it a
            // body.
            if (rule != nullptr) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kManifestMismatch,
                         std::format("{}!{}: rule targets an empty EAT entry", module_name, name)));
            }
            item.record.kind = BoundaryKind::kEmpty;
            item.record.body_rva = 0;
            classified.push_back(std::move(item));
            return {};
        }
        if (is_forwarder_rva(*source, slot.function_rva)) {
            // Forwarder relation: preserved verbatim - the EAT keeps the
            // string's RVA inside the mapped export directory, classified
            // along the chain at bind time. A rule here means the manifest
            // and the source disagree about what this name is.
            const auto bytes = file_bytes_at(*info, file, slot.function_rva);
            const auto end = source->directory_rva + source->directory_size;
            auto target = read_c_string(
                bytes.first(std::min<std::size_t>(bytes.size(), end - slot.function_rva)), 0);
            if (target.empty()) {
                return std::unexpected(fail(BoundaryDeriveError::kBadSource,
                                            std::format("{}!{}: forwarder string is empty or "
                                                        "unterminated",
                                                        module_name, name)));
            }
            if (rule != nullptr) {
                return std::unexpected(fail(BoundaryDeriveError::kManifestMismatch,
                                            std::format("{}!{}: rule targets a forwarder to '{}'",
                                                        module_name, name, target)));
            }
            item.record.kind = BoundaryKind::kForwarder;
            item.record.forwarded = true;
            item.record.forwarder_target = std::move(target);
            classified.push_back(std::move(item));
            return {};
        }
        if (rule == nullptr) {
            return std::unexpected(
                fail(BoundaryDeriveError::kUnknownExport,
                     std::format("{}!{}: no boundary manifest rule covers this export", module_name,
                                 name.empty() ? std::format("<ordinal {}>", true_ordinal) : name)));
        }
        item.rule = rule;
        item.record.kind = rule->kind;
        switch (rule->kind) {
        case BoundaryKind::kSyscallStub: {
            // the number is validated against the source body bytes - the
            // stub keeps those bytes, no shape is synthesized
            const auto bytes = file_bytes_at(*info, file, slot.function_rva);
            const auto body = bytes.first(std::min<std::size_t>(16, bytes.size()));
            const auto number = syscall_stub_number_from_bytes(body, pe32);
            // a syscall stub rule carries no generated return body: its
            // cleanup byte count lives in the source `ret n`, so an
            // abi.x86_cleanup on it is a manifest defect
            if (rule->has_x86_cleanup) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kBadRule,
                         std::format("{}!{}: abi.x86_cleanup on a syscallstub rule", module_name,
                                     name)));
            }
            if (!number.has_value()) {
                // Shape validation is the whole syscall verdict: a rule
                // cannot promote a non-stub body, and an `Nt` prefix never
                // substitutes for the bytes.
                return std::unexpected(fail(BoundaryDeriveError::kManifestMismatch,
                                            std::format("{}!{}: syscallstub rule but the body "
                                                        "fails stub-shape validation",
                                                        module_name, name)));
            }
            if (syscall_stub_number_from_bytes(
                    std::span<const std::uint8_t>(*image).subspan(slot.function_rva, body.size()),
                    pe32) != number) {
                return std::unexpected(fail(
                    BoundaryDeriveError::kManifestMismatch,
                    std::format("{}!{}: mapped syscall shape or number differs from the source",
                                module_name, name)));
            }
            item.preserved_bytes = body.size();
            item.record.syscall_number = *number;
            break;
        }
        case BoundaryKind::kIntercept:
            // whitelist slot (c): the hook-miss guard body is written at the
            // export's own address below (the engine hook owns the answer).
            // The x86 guard is `31 C0 C2 <n>` (5 bytes) or `31 C0 C3`
            // (3 bytes when n == 0); the x64 guard stays `31 C0 C3`.
            {
                if (rule->has_x86_cleanup && !pe32) {
                    return std::unexpected(
                        fail(BoundaryDeriveError::kBadRule,
                             std::format("{}!{}: abi.x86_cleanup on an x64 boundary image",
                                         module_name, name)));
                }
                // an x86 intercept stub must declare its stdcall cleanup byte
                // count (an explicitly declared zero is fine); a missing field
                // would silently emit a plain `ret` and unbalance the caller.
                if (pe32 && !rule->has_x86_cleanup) {
                    return std::unexpected(
                        fail(BoundaryDeriveError::kBadRule,
                             std::format("{}!{}: x86 intercept rule must carry abi.x86_cleanup",
                                         module_name, name)));
                }
                const std::uint64_t body_bytes = pe32 && rule->x86_cleanup != 0 ? 5ULL : 3ULL;
                if (!rva_span_mapped(*info, image->size(), slot.function_rva, body_bytes)) {
                    return std::unexpected(fail(BoundaryDeriveError::kManifestMismatch,
                                                std::format("{}!{}: stub body RVA 0x{:x} is not "
                                                            "mapped",
                                                            module_name, name, slot.function_rva)));
                }
            }
            break;
        case BoundaryKind::kTrap:
            // the engine-side runtime table owns the disposition (the trap
            // stops the run at the block boundary) - the source bytes stay
            // untouched. A trap carries no generated return body, so an
            // abi.x86_cleanup on it is a manifest defect.
            if (rule->has_x86_cleanup) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kBadRule,
                         std::format("{}!{}: abi.x86_cleanup on a trap rule", module_name, name)));
            }
            if (!rva_span_mapped(*info, image->size(), slot.function_rva, 1)) {
                return std::unexpected(fail(BoundaryDeriveError::kManifestMismatch,
                                            std::format("{}!{}: trap RVA 0x{:x} is not mapped",
                                                        module_name, name, slot.function_rva)));
            }
            item.preserved_bytes = 1;
            break;
        case BoundaryKind::kReal:
            // syscall-only north star: the export's own bytes execute as
            // mapped - no engine answer, no stop point, nothing written
            // (like a trap the source bytes stay untouched, and the derive
            // preserves them against unrelated whitelist writes). The body
            // was reviewed to be safely runnable when the row was promoted
            // from trap; a `syscall` inside it is answered by the syscall
            // layer like any other. No generated body, so an
            // abi.x86_cleanup on it is a manifest defect.
            if (rule->has_x86_cleanup) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kBadRule,
                         std::format("{}!{}: abi.x86_cleanup on a real rule", module_name, name)));
            }
            if (!rva_span_mapped(*info, image->size(), slot.function_rva, 1)) {
                return std::unexpected(fail(BoundaryDeriveError::kManifestMismatch,
                                            std::format("{}!{}: real RVA 0x{:x} is not mapped",
                                                        module_name, name, slot.function_rva)));
            }
            item.preserved_bytes = 1;
            break;
        case BoundaryKind::kCompat:
            // whitelist slot (c): the manifest's per-function answer is
            // written at the export's own address below. x64: 6 bytes (32-bit
            // answer) or 11 (64-bit). x86: B8 <imm32> C2 <n16> = 8 bytes, or
            // B8 <imm32> C3 = 6 bytes when n == 0; a >32-bit answer cannot be
            // expressed as `B8 <imm32>` and is a named rejection.
            {
                if (rule->has_x86_cleanup && !pe32) {
                    return std::unexpected(
                        fail(BoundaryDeriveError::kBadRule,
                             std::format("{}!{}: abi.x86_cleanup on an x64 boundary image",
                                         module_name, name)));
                }
                std::uint64_t body_bytes = 6;
                if (pe32) {
                    // the stdcall cleanup byte count is required for every x86
                    // compat rule (an explicit zero means a plain `ret`).
                    if (!rule->has_x86_cleanup) {
                        return std::unexpected(
                            fail(BoundaryDeriveError::kBadRule,
                                 std::format("{}!{}: x86 compat rule must carry abi.x86_cleanup",
                                             module_name, name)));
                    }
                    if (rule->compat_return > 0xFFFFFFFFULL) {
                        return std::unexpected(
                            fail(BoundaryDeriveError::kBadRule,
                                 std::format("{}!{}: x86 compat answer 0x{:x} exceeds 32 bits",
                                             module_name, name, rule->compat_return)));
                    }
                    body_bytes = rule->x86_cleanup != 0 ? 8ULL : 6ULL;
                } else if (rule->compat_return > 0xFFFFFFFFULL) {
                    body_bytes = 11ULL;
                }
                if (!rva_span_mapped(*info, image->size(), slot.function_rva, body_bytes)) {
                    return std::unexpected(
                        fail(BoundaryDeriveError::kManifestMismatch,
                             std::format("{}!{}: stub body RVA 0x{:x} is not mapped", module_name,
                                         name, slot.function_rva)));
                }
            }
            break;
        case BoundaryKind::kData: {
            if (rule->has_x86_cleanup) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kBadRule,
                         std::format("{}!{}: abi.x86_cleanup on a data rule", module_name, name)));
            }
            if (rule->data_size == 0 || rule->data_size > kMaxDataSlotBytes ||
                rule->data_bytes.size() != rule->data_size || rule->data_align == 0 ||
                (rule->data_align & (rule->data_align - 1)) != 0) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kBadRule,
                         std::format("{}!{}: data rule layout invalid (size {}, {} bytes, "
                                     "align {})",
                                     module_name, name, rule->data_size, rule->data_bytes.size(),
                                     rule->data_align)));
            }
            // whitelist slot (b): the slot resolves to the real address; the
            // manifest's bytes only land when the mapped slot is free (all
            // zero - no real content to overwrite)
            if (!rva_span_mapped(*info, image->size(), slot.function_rva, rule->data_size)) {
                return std::unexpected(fail(BoundaryDeriveError::kManifestMismatch,
                                            std::format("{}!{}: data slot RVA 0x{:x} is not mapped",
                                                        module_name, name, slot.function_rva)));
            }
            const auto at = static_cast<std::size_t>(slot.function_rva);
            const bool slot_free =
                std::all_of(image->begin() + static_cast<std::ptrdiff_t>(at),
                            image->begin() + static_cast<std::ptrdiff_t>(at + rule->data_size),
                            [](const std::uint8_t b) { return b == 0; });
            if (slot_free) {
                item.data_bytes = rule->data_bytes;
            } else {
                item.preserved_bytes = rule->data_size;
            }
            break;
        }
        case BoundaryKind::kForwarder:
        case BoundaryKind::kEmpty:
            return std::unexpected(fail(BoundaryDeriveError::kBadRule,
                                        std::format("{}!{}: the kind is disposition-only and "
                                                    "cannot be a manifest rule",
                                                    module_name, name)));
        }
        classified.push_back(std::move(item));
        return {};
    };
    for (std::uint32_t index = 0; index < source->functions.size(); ++index) {
        const auto& slot = source->functions[index];
        if (slot.names.empty()) {
            if (const auto ok = classify({}, index, slot); !ok) {
                return std::unexpected(ok.error());
            }
            continue;
        }
        for (const auto& name : slot.names) {
            if (const auto ok = classify(name, index, slot); !ok) {
                return std::unexpected(ok.error());
            }
        }
    }

    // The emitted body for one classified rule: the exact bytes the
    // whitelist write lays down (empty for kinds that write no body). Used
    // both by the alias check below and by the write pass, so "same bytes"
    // is computed one way, never twice.
    struct EmittedBodies {
        std::vector<std::uint8_t> body;

        bool operator==(const EmittedBodies& other) const
        {
            return body == other.body;
        }
    };
    const auto emitted_body = [&](const Classified& item) -> EmittedBodies {
        EmittedBodies out;
        if (item.record.kind == BoundaryKind::kCompat) {
            const auto compat_return = item.rule->compat_return;
            out.body.push_back(0xB8);
            const unsigned width = pe32 ? 4u : (compat_return <= 0xFFFFFFFFULL ? 4u : 8u);
            if (!pe32 && compat_return > 0xFFFFFFFFULL) {
                out.body.insert(out.body.begin(), 0x48); // REX.W for mov rax, imm64
            }
            for (unsigned i = 0; i < width; ++i) {
                out.body.push_back(static_cast<std::uint8_t>(compat_return >> (8 * i)));
            }
            if (pe32 && item.rule->x86_cleanup != 0) {
                out.body.push_back(0xC2);
                out.body.push_back(static_cast<std::uint8_t>(item.rule->x86_cleanup & 0xFF));
                out.body.push_back(static_cast<std::uint8_t>(item.rule->x86_cleanup >> 8));
            } else {
                out.body.push_back(0xC3);
            }
        } else if (item.record.kind == BoundaryKind::kIntercept) {
            if (pe32 && item.rule->x86_cleanup != 0) {
                out.body = {0x31, 0xC0, 0xC2,
                            static_cast<std::uint8_t>(item.rule->x86_cleanup & 0xFF),
                            static_cast<std::uint8_t>(item.rule->x86_cleanup >> 8)};
            } else {
                out.body = {0x31, 0xC0, 0xC3};
            }
        } else if (item.record.kind == BoundaryKind::kData) {
            out.body = item.data_bytes;
        }
        return out;
    };

    // Whitelist write integrity, two invariants:
    //  (a) rules sharing one body RVA (aliases, or distinct EAT slots on the
    //      same body) MUST emit identical bytes - including "one writes, the
    //      other writes nothing" (e.g. a compat stub aliased by a trap);
    //  (b) any two writes whose spans overlap MUST agree over the overlap -
    //      a short PE32 compat stub overlapping the next slot must not clobber
    //      bytes the neighbour validated.
    struct Emitted {
        std::vector<std::uint8_t> bytes;
        bool operator==(const Emitted& o) const
        {
            return bytes == o.bytes;
        }
    };
    // (a) same-start equality over every classified write-capable rule.
    for (std::size_t i = 1; i < classified.size(); ++i) {
        const auto& item = classified[i];
        if (item.record.kind == BoundaryKind::kForwarder ||
            item.record.kind == BoundaryKind::kEmpty || item.rule == nullptr) {
            continue;
        }
        const Emitted item_bytes{emitted_body(item).body};
        for (std::size_t j = 0; j < i; ++j) {
            const auto& other = classified[j];
            if (other.record.kind == BoundaryKind::kForwarder ||
                other.record.kind == BoundaryKind::kEmpty || other.rule == nullptr) {
                continue;
            }
            if (other.record.body_rva != item.record.body_rva) {
                continue;
            }
            if (!(Emitted{emitted_body(other).body} == item_bytes)) {
                return std::unexpected(
                    fail(BoundaryDeriveError::kManifestMismatch,
                         std::format("{}!{} and {}!: rules at body RVA 0x{:x} emit different bytes",
                                     module_name, item.record.name, other.record.name,
                                     item.record.body_rva)));
            }
        }
    }
    // (b) overlap agreement between non-empty writes at distinct starts.
    struct WriteSpan {
        std::uint64_t lo;
        std::uint64_t hi; // exclusive
        std::vector<std::uint8_t> bytes;
    };
    // Spans of entries that keep their source bytes even when an unrelated
    // write starts elsewhere: a manifest-declared stub must not clobber the
    // body of a syscall/trap/real/data entry that was validated as source
    // bytes (a real entry's span extends to the next classified export).
    // (The header copy block and the export directory are NOT preserved here -
    // a manifest-declared whitelist slot is permitted to live there, see
    // WhitelistCanUseTheFullyCopiedHeaderSpan; the per-entry mapping checks
    // already bound those slots.)
    std::vector<std::pair<std::uint64_t, std::uint64_t>> preserved;
    {
        // every disposition-claimed address, for the real-body span ends
        // below: a real entry's bytes execute, so its preserved span runs to
        // the next classified export's body RVA (or the image end). Writes
        // only ever start at a classified body RVA (the whitelist pass
        // iterates manifest rules), so no manifest write can begin strictly
        // inside this span - the extension guards future write sources and
        // documents that the bytes run; a disposition whose address ALIASES
        // the real body's first byte is still refused by invariant (a) above
        // ("run the bytes" vs "overwrite them" cannot share one address)
        std::vector<std::uint64_t> classified_rvas;
        for (const auto& item : classified) {
            if (item.record.body_rva != 0) {
                classified_rvas.push_back(item.record.body_rva);
            }
        }
        std::ranges::sort(classified_rvas);
        const auto last_distinct = std::ranges::unique(classified_rvas).begin();
        classified_rvas.erase(last_distinct, classified_rvas.end());
        for (const auto& item : classified) {
            if (item.preserved_bytes == 0) {
                continue;
            }
            auto end = item.record.body_rva + item.preserved_bytes;
            if (item.record.kind == BoundaryKind::kReal) {
                const auto next =
                    std::ranges::upper_bound(classified_rvas, item.record.body_rva);
                end = next != classified_rvas.end() ? *next
                                                    : static_cast<std::uint64_t>(image->size());
            }
            preserved.emplace_back(item.record.body_rva, end);
        }
    }
    std::ranges::sort(preserved);
    if (!preserved.empty()) {
        auto merged = preserved.begin();
        for (auto interval = std::next(merged); interval != preserved.end(); ++interval) {
            if (interval->first <= merged->second) {
                merged->second = std::max(merged->second, interval->second);
            } else {
                *++merged = *interval;
            }
        }
        preserved.erase(std::next(merged), preserved.end());
    }
    std::vector<std::pair<std::size_t, WriteSpan>> writes;
    for (std::size_t i = 0; i < classified.size(); ++i) {
        const auto& item = classified[i];
        if (item.record.kind == BoundaryKind::kForwarder ||
            item.record.kind == BoundaryKind::kEmpty || item.rule == nullptr) {
            continue;
        }
        const auto body = emitted_body(item).body;
        if (body.empty()) {
            continue; // syscall/trap/real write no bytes
        }
        const std::uint64_t start = item.record.body_rva;
        const auto end = start + body.size();
        auto interval = std::ranges::upper_bound(preserved, start, {},
                                                 [](const auto& span) { return span.second; });
        for (; interval != preserved.end() && interval->first < end; ++interval) {
            const auto lo = std::max(start, interval->first);
            const auto hi = std::min(end, interval->second);
            if (!std::equal(body.begin() + (lo - start), body.begin() + (hi - start),
                            image->begin() + lo)) {
                return std::unexpected(fail(
                    BoundaryDeriveError::kManifestMismatch,
                    std::format("{}!{}: whitelist write overlaps preserved bytes at RVA 0x{:x}",
                                module_name, item.record.name, lo)));
            }
        }
        writes.push_back({i, WriteSpan{start, end, body}});
    }
    for (std::size_t a = 0; a < writes.size(); ++a) {
        for (std::size_t b = 0; b < a; ++b) {
            const auto& [ia, sa] = writes[a];
            const auto& [ib, sb] = writes[b];
            if (sa.lo == sb.lo) {
                continue; // same start already covered by (a)
            }
            const auto lo = (std::max)(sa.lo, sb.lo);
            const auto hi = (std::min)(sa.hi, sb.hi);
            if (lo >= hi) {
                continue; // disjoint
            }
            for (std::uint64_t at = lo; at < hi; ++at) {
                if (sa.bytes[static_cast<std::size_t>(at - sa.lo)] !=
                    sb.bytes[static_cast<std::size_t>(at - sb.lo)]) {
                    return std::unexpected(fail(
                        BoundaryDeriveError::kManifestMismatch,
                        std::format("{}!{} and {}!: writes overlap at RVA 0x{:x} with different "
                                    "bytes",
                                    module_name, classified[ia].record.name,
                                    classified[ib].record.name, at)));
                }
            }
        }
    }

    // The whitelist writes, disposition order. Everything outside this loop
    // keeps the load-pipeline bytes (the pin test holds the image against
    // the plain loaded image except these slots).
    for (const auto& item : classified) {
        const auto at = static_cast<std::size_t>(item.record.body_rva);
        if (item.record.kind == BoundaryKind::kCompat ||
            item.record.kind == BoundaryKind::kIntercept) {
            const auto body = emitted_body(item).body;
            std::memcpy(image->data() + at, body.data(), body.size());
        } else if (!item.data_bytes.empty()) {
            // (b) the free data slot takes the manifest's known bytes
            std::memcpy(image->data() + at, item.data_bytes.data(), item.data_bytes.size());
        }
    }

    DerivedBoundary out;
    out.image = std::move(*image);
    out.exports.reserve(classified.size());
    for (auto& item : classified) {
        out.exports.push_back(std::move(item.record));
    }
    return out;
}

} // namespace sheller::loader
