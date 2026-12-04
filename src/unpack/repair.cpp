#include "repair.h"

#include "exports_mapper.h"
#include "rebuild_probe.h"

#include <sheller/log.h>
#include <sheller/unpack.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <fstream>
#include <string_view>

namespace sheller::unpack {

// -- PE header field offsets (layout offsets pinned as
// constexpr with provenance). "COFF" offsets are from the COFF header
// start (e_lfanew + 4); "optional" offsets are from the optional header
// start (e_lfanew + 4 + COFF). The data directory is an array of
// 8-byte {VirtualAddress, Size} entries indexed by kDataDirectory*:
// DataDirectory[0] = export dir, DataDirectory[1] = import dir. Values
// cross-checked against sizeof/offsetof over the SDK's IMAGE_DOS_HEADER,
// IMAGE_FILE_HEADER, IMAGE_OPTIONAL_HEADER32/64, IMAGE_SECTION_HEADER and
// IMAGE_IMPORT_DESCRIPTOR (MSVC will not constant-fold offsetof on these
// into constexpr initializers, hence the literals).
inline constexpr std::size_t kDosHeaderELfanewOffset = 0x3C;
inline constexpr std::size_t kPeSignatureSize = 4;
inline constexpr std::size_t kCoffHeaderSize = 20;
inline constexpr std::size_t kCoffMachineOffset = 0;
inline constexpr std::size_t kCoffNumberOfSectionsOffset = 2;
inline constexpr std::size_t kCoffSizeOfOptionalHeaderOffset = 16;
inline constexpr std::size_t kPeSectionHeaderSize = 40;
inline constexpr std::size_t kOptionalHeaderOffset = kPeSignatureSize + kCoffHeaderSize;
inline constexpr std::size_t kOptionalHeaderMagicOffset = 0;
inline constexpr std::size_t kOptionalHeaderAddressOfEntryPointOffset = 0x10;
inline constexpr std::size_t kOptionalHeaderImageBaseOffset32 = 0x1C;
inline constexpr std::size_t kOptionalHeaderImageBaseOffset64 = 0x18;
inline constexpr std::size_t kOptionalHeaderSectionAlignmentOffset = 0x20;
inline constexpr std::size_t kOptionalHeaderFileAlignmentOffset = 0x24;
inline constexpr std::size_t kOptionalHeaderSizeOfImageOffset = 0x38;
inline constexpr std::size_t kOptionalHeaderSizeOfHeadersOffset = 0x3C;
inline constexpr std::size_t kOptionalHeaderNumberOfRvaAndSizesOffset32 = 0x5C;
inline constexpr std::size_t kOptionalHeaderNumberOfRvaAndSizesOffset64 = 0x6C;
inline constexpr std::size_t kOptionalHeaderDataDirectoryBase64 = 0x70; // PE32+
inline constexpr std::size_t kOptionalHeaderDataDirectoryBase32 = 0x60; // PE32
inline constexpr std::uint16_t kOptionalHeaderMagic32 = 0x010B;
inline constexpr std::uint16_t kOptionalHeaderMagic64 = 0x020B;
inline constexpr std::uint16_t kMachineI386 = 0x014C;
inline constexpr std::uint16_t kMachineAmd64 = 0x8664;
inline constexpr std::size_t kDataDirectoryEntrySize = 8;
inline constexpr std::size_t kDataDirectoryExport = 0; // DataDirectory[0]
inline constexpr std::size_t kDataDirectoryImport = 1; // DataDirectory[1]
inline constexpr std::size_t kSectionHeaderVirtualSizeOffset = 8;
inline constexpr std::size_t kSectionHeaderVirtualAddressOffset = 12;
inline constexpr std::size_t kSectionHeaderSizeOfRawDataOffset = 16;
inline constexpr std::size_t kSectionHeaderPointerToRawDataOffset = 20;
inline constexpr std::size_t kSectionHeaderCharacteristicsOffset = 36;
namespace {

constexpr std::size_t kMaxImageBytes = 64ULL * 1024 * 1024; // SizeOfImage sanity bound
constexpr std::size_t kMaxImportDescriptors = 4096;
constexpr std::size_t kMaxThunksPerDescriptor = 65536;
constexpr std::size_t kMaxModuleNameChars = 256;

std::string hex16(const std::uint64_t value)
{
    char buf[17] = {};
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(value));
    return buf;
}

std::string read_file(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// -- bounds-checked little-endian reads --------------------------------------

bool read_u16(const std::uint8_t* image, const std::size_t size, const std::size_t at,
              std::uint16_t& value)
{
    if (at > size || size - at < 2) {
        return false;
    }
    value =
        static_cast<std::uint16_t>(image[at]) | (static_cast<std::uint16_t>(image[at + 1]) << 8);
    return true;
}

bool read_u32(const std::uint8_t* image, const std::size_t size, const std::size_t at,
              std::uint32_t& value)
{
    if (at > size || size - at < 4) {
        return false;
    }
    value = static_cast<std::uint32_t>(image[at]) |
            (static_cast<std::uint32_t>(image[at + 1]) << 8) |
            (static_cast<std::uint32_t>(image[at + 2]) << 16) |
            (static_cast<std::uint32_t>(image[at + 3]) << 24);
    return true;
}

bool read_u64(const std::uint8_t* image, const std::size_t size, const std::size_t at,
              std::uint64_t& value)
{
    if (at > size || size - at < 8) {
        return false;
    }
    value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(image[at + i]) << (i * 8);
    }
    return true;
}

// Reads one thunk word at the selected width; failure means "outside the
// image", never a silent zero (the D2 contract).
bool read_thunk(const std::uint8_t* image, const std::size_t size, const std::size_t at,
                const std::size_t width, std::uint64_t& value)
{
    return width == 4 ? [&] {
        std::uint32_t v = 0;
        if (!read_u32(image, size, at, v)) {
            return false;
        }
        value = v;
        return true;
    }()
                      : read_u64(image, size, at, value);
}

void write_thunk(std::uint8_t* image, const std::size_t at, const std::uint64_t value,
                 const std::size_t width)
{
    for (std::size_t i = 0; i < width; ++i) {
        image[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

// A thunk classified as name-record form must point at a plausible
// hint/name record: a hint word followed by printable ASCII and a NUL,
// inside the image. Small unresolvable values fail this and stay in the
// uncovered report.
bool looks_like_name_record(const std::uint8_t* image, const std::size_t size,
                            const std::uint64_t rva)
{
    // Subtraction-based bound: `rva + 3` wraps for an all-ones thunk and
    // would classify byte 1 (the DOS stub's 'Z') as a name record.
    if (rva < 2 || rva > size || size - static_cast<std::size_t>(rva) < 3) {
        return false;
    }
    auto i = static_cast<std::size_t>(rva) + 2;
    while (i < size && image[i] != 0) {
        if (image[i] < 0x20 || image[i] > 0x7e) {
            return false;
        }
        ++i;
    }
    return i > static_cast<std::size_t>(rva) + 2 && i < size;
}

bool read_module_name(const std::uint8_t* image, const std::size_t size, const std::uint32_t rva,
                      std::string& out)
{
    if (rva >= size) {
        return false;
    }
    out.clear();
    for (std::size_t i = rva; i < size && out.size() < kMaxModuleNameChars; ++i) {
        if (image[i] == 0) {
            return !out.empty();
        }
        out.push_back(static_cast<char>(image[i]));
    }
    return false;
}

std::optional<std::uint32_t> import_directory_rva(const std::uint8_t* image, const std::size_t size,
                                                  const ImageHead& head)
{
    std::uint32_t rva = 0;
    const std::size_t at =
        head.optional + head.layout.dir_base + kDataDirectoryImport * kDataDirectoryEntrySize;
    if (!read_u32(image, size, at, rva)) {
        return std::nullopt;
    }
    return rva;
}

struct WalkedDescriptor {
    std::size_t rva{};
    std::uint32_t original_first_thunk{};
    std::uint32_t name_rva{};
    std::uint32_t first_thunk{};
    std::string module;
    std::vector<std::size_t> slot_rvas;
    std::vector<std::uint64_t> iat_values;
    std::vector<std::uint64_t> ilt_values;
};

struct ImportWalk {
    ImportTableState state{ImportTableState::kAbsent};
    std::string reason;
    std::vector<WalkedDescriptor> descriptors;
    std::size_t thunk_count{};
};

// Bounded import-directory walk (D2): the declared directory size caps the
// descriptor count, the lookup table (when present) or the IAT zero
// terminator caps each descriptor's thunks, and every read is bounds-checked
// - an out-of-image read is a failure, never a zero. Distinguishes absent
// (directory RVA zero), wiped (non-zero directory with no usable thunk) and
// malformed (shape/bounds violation).
ImportWalk walk_import_table(const std::uint8_t* image, const std::size_t size,
                             const ImageHead& head)
{
    ImportWalk walk;
    const auto fail = [&](std::string reason) {
        walk.state = ImportTableState::kMalformed;
        walk.reason = std::move(reason);
        return walk;
    };
    const auto rva = import_directory_rva(image, size, head);
    const std::size_t dir_at =
        head.optional + head.layout.dir_base + kDataDirectoryImport * kDataDirectoryEntrySize;
    std::uint32_t dir_rva = 0;
    std::uint32_t dir_size = 0;
    if (!rva.has_value() || !read_u32(image, size, dir_at, dir_rva) ||
        !read_u32(image, size, dir_at + 4, dir_size)) {
        return fail("import directory entry outside the image");
    }
    if (dir_rva == 0) {
        walk.state = ImportTableState::kAbsent;
        return walk;
    }
    if (dir_size < 20) {
        return fail("import directory size below one descriptor");
    }
    // The declared span itself must be inside the image: an early terminator
    // must not hide a directory that claims bytes past the buffer.
    if (dir_rva > size || dir_size > size - dir_rva) {
        return fail("import directory span outside the image");
    }
    const std::size_t limit = dir_size / 20;
    if (limit > kMaxImportDescriptors) {
        return fail("import descriptor count exceeds bound");
    }
    const std::size_t width = head.layout.thunk_size;
    bool terminated = false;
    for (std::size_t d = 0; d < limit; ++d) {
        const std::size_t desc = static_cast<std::size_t>(dir_rva) + d * 20;
        if (desc > size || size - desc < 20) {
            return fail("import descriptor " + std::to_string(d) + " outside the image");
        }
        std::uint32_t original_first_thunk = 0;
        std::uint32_t name_rva = 0;
        std::uint32_t first_thunk = 0;
        read_u32(image, size, desc, original_first_thunk);
        read_u32(image, size, desc + 12, name_rva);
        read_u32(image, size, desc + 16, first_thunk);
        if (original_first_thunk == 0 && name_rva == 0 && first_thunk == 0) {
            terminated = true;
            break; // null terminator descriptor
        }
        if (name_rva == 0) {
            return fail("import descriptor " + std::to_string(d) + " has no module name");
        }
        if (first_thunk == 0) {
            return fail("import descriptor " + std::to_string(d) + " has no FirstThunk");
        }
        WalkedDescriptor entry;
        entry.rva = desc;
        entry.original_first_thunk = original_first_thunk;
        entry.name_rva = name_rva;
        entry.first_thunk = first_thunk;
        if (!read_module_name(image, size, name_rva, entry.module)) {
            return fail("import descriptor " + std::to_string(d) +
                        " module name outside the image");
        }
        // Thunk count: the lookup table (when present) owns it; otherwise the
        // IAT zero terminator does. A distinct ILT may leave IAT slots zero
        // (unbound before load) or short of the ILT length - read every slot
        // by position, never by the IAT's own value, when the ILT is present.
        std::size_t count = 0;
        if (original_first_thunk != 0) {
            for (std::size_t t = 0; t < kMaxThunksPerDescriptor; ++t) {
                const std::size_t at = static_cast<std::size_t>(original_first_thunk) + t * width;
                std::uint64_t value = 0;
                if (!read_thunk(image, size, at, width, value)) {
                    return fail("lookup table of descriptor " + std::to_string(d) +
                                " outside the image");
                }
                if (value == 0) {
                    break;
                }
                entry.ilt_values.push_back(value);
            }
            if (entry.ilt_values.size() == kMaxThunksPerDescriptor) {
                return fail("lookup table of descriptor " + std::to_string(d) + " not terminated");
            }
            count = entry.ilt_values.size();
            for (std::size_t t = 0; t < count; ++t) {
                const std::size_t at = static_cast<std::size_t>(first_thunk) + t * width;
                std::uint64_t value = 0;
                if (!read_thunk(image, size, at, width, value)) {
                    return fail("IAT of descriptor " + std::to_string(d) + " outside the image");
                }
                entry.slot_rvas.push_back(at);
                entry.iat_values.push_back(value);
            }
        } else {
            bool iat_terminated = false;
            for (std::size_t t = 0; t < kMaxThunksPerDescriptor; ++t) {
                const std::size_t at = static_cast<std::size_t>(first_thunk) + t * width;
                std::uint64_t value = 0;
                if (!read_thunk(image, size, at, width, value)) {
                    return fail("IAT of descriptor " + std::to_string(d) + " outside the image");
                }
                if (value == 0) {
                    iat_terminated = true;
                    break; // null terminator thunk
                }
                entry.slot_rvas.push_back(at);
                entry.iat_values.push_back(value);
            }
            if (!iat_terminated) {
                return fail("IAT of descriptor " + std::to_string(d) + " not terminated");
            }
        }
        if (entry.iat_values.empty()) {
            continue; // no usable thunk in this descriptor
        }
        walk.thunk_count += entry.iat_values.size();
        walk.descriptors.push_back(std::move(entry));
    }
    if (!terminated) {
        return fail("import descriptor table not terminated within the declared size");
    }
    walk.state = walk.thunk_count == 0 ? ImportTableState::kWiped : ImportTableState::kWalked;
    return walk;
}

// True when a lookup-table value is the ordinal form: the ordinal flag set
// and no bits above the ordinal field. A capture-time bound VA with the flag
// set but other bits present is not an ordinal.
bool lookup_is_ordinal(const std::uint64_t value, const std::uint64_t ordinal_bit)
{
    return (value & ordinal_bit) != 0 && (value & ~(ordinal_bit | 0xFFFFULL)) == 0;
}

IatAudit audit_walk(const std::uint8_t* image, const std::size_t size, const ImportWalk& walk,
                    const ExportsMapper& mapper, const std::vector<std::uint32_t>& ordinal_slots,
                    const std::uint64_t ordinal_bit)
{
    IatAudit audit;
    const auto is_ordinal_slot = [&](const std::uint32_t rva) {
        return std::find(ordinal_slots.begin(), ordinal_slots.end(), rva) != ordinal_slots.end();
    };
    for (const auto& descriptor : walk.descriptors) {
        for (std::size_t i = 0; i < descriptor.iat_values.size(); ++i) {
            const auto value = descriptor.iat_values[i];
            if (value == 0) {
                continue; // unbound slot (a distinct ILT still owns the identity)
            }
            const auto slot = static_cast<std::uint32_t>(descriptor.slot_rvas[i]);
            // A distinct ILT that already carries a name/ordinal lookup form is
            // the authoritative identity even when the IAT slot was never bound.
            const bool ilt_identity =
                i < descriptor.ilt_values.size() &&
                (looks_like_name_record(image, size, descriptor.ilt_values[i]) ||
                 lookup_is_ordinal(descriptor.ilt_values[i], ordinal_bit));
            if (looks_like_name_record(image, size, value) || is_ordinal_slot(slot) ||
                ilt_identity || mapper.resolve(value).has_value()) {
                ++audit.covered_count;
            } else {
                audit.uncovered.push_back({slot, value});
            }
        }
    }
    return audit;
}

bool parse_ordinal(const std::string& function, std::uint16_t& ordinal)
{
    if (function.size() < 2 || function[0] != '#') {
        return false;
    }
    std::uint32_t value = 0;
    const auto result =
        std::from_chars(function.data() + 1, function.data() + function.size(), value);
    if (result.ec != std::errc{} || result.ptr != function.data() + function.size() || value == 0 ||
        value > 0xFFFF) {
        return false;
    }
    ordinal = static_cast<std::uint16_t>(value);
    return true;
}

} // namespace

std::optional<ImageHead> parse_image_head(const std::uint8_t* image, const std::size_t size,
                                          std::string* reason)
{
    const auto fail = [&](std::string text) -> std::optional<ImageHead> {
        if (reason != nullptr) {
            *reason = std::move(text);
        }
        return std::nullopt;
    };
    if (image == nullptr || size < 0x40) {
        return fail("image smaller than a DOS header");
    }
    if (image[0] != 'M' || image[1] != 'Z') {
        return fail("missing MZ signature");
    }
    std::uint32_t e_lfanew = 0;
    if (!read_u32(image, size, kDosHeaderELfanewOffset, e_lfanew) || e_lfanew < 0x40 ||
        e_lfanew > size || size - e_lfanew < kPeSignatureSize + kCoffHeaderSize) {
        return fail("PE header outside the image");
    }
    if (image[e_lfanew] != 'P' || image[e_lfanew + 1] != 'E' || image[e_lfanew + 2] != 0 ||
        image[e_lfanew + 3] != 0) {
        return fail("missing PE signature");
    }
    const std::size_t coff = e_lfanew + kPeSignatureSize;
    std::uint16_t machine = 0;
    std::uint16_t size_of_optional_header = 0;
    if (!read_u16(image, size, coff + kCoffMachineOffset, machine) ||
        !read_u16(image, size, coff + kCoffSizeOfOptionalHeaderOffset, size_of_optional_header)) {
        return fail("COFF header outside the image");
    }
    const std::size_t optional = coff + kCoffHeaderSize;
    if (size_of_optional_header < 2 || optional > size ||
        size - optional < size_of_optional_header) {
        return fail("optional header outside the image");
    }
    std::uint16_t magic = 0;
    if (!read_u16(image, size, optional + kOptionalHeaderMagicOffset, magic)) {
        return fail("optional-header magic outside the image");
    }
    ImageHead head;
    head.e_lfanew = e_lfanew;
    head.optional = optional;
    head.machine = machine;
    head.magic = magic;
    head.size_of_optional_header = size_of_optional_header;
    if (magic == kOptionalHeaderMagic32) {
        if (machine != kMachineI386) {
            return fail("machine 0x" + hex16(machine) + " does not match PE32 magic");
        }
        head.layout = {kOptionalHeaderDataDirectoryBase32, 4, 0x80000000ULL, false};
    } else if (magic == kOptionalHeaderMagic64) {
        if (machine != kMachineAmd64) {
            return fail("machine 0x" + hex16(machine) + " does not match PE32+ magic");
        }
        head.layout = {kOptionalHeaderDataDirectoryBase64, 8, 0x8000000000000000ULL, true};
    } else {
        return fail("unsupported optional-header magic 0x" + hex16(magic));
    }
    const std::size_t number_of_rva_and_sizes_offset =
        optional + (head.layout.pe32plus ? kOptionalHeaderNumberOfRvaAndSizesOffset64
                                         : kOptionalHeaderNumberOfRvaAndSizesOffset32);
    if (!read_u32(image, size, number_of_rva_and_sizes_offset, head.number_of_rva_and_sizes)) {
        return fail("NumberOfRvaAndSizes outside the image");
    }
    if (head.number_of_rva_and_sizes < 2) {
        return fail("NumberOfRvaAndSizes < 2 (no import directory)");
    }
    const std::size_t directories_end =
        optional + head.layout.dir_base + std::size_t(head.number_of_rva_and_sizes) * 8;
    if (directories_end > optional + size_of_optional_header || directories_end > size) {
        return fail("data directories exceed SizeOfOptionalHeader");
    }
    if (!read_u32(image, size, optional + kOptionalHeaderSizeOfImageOffset, head.size_of_image)) {
        return fail("SizeOfImage outside the image");
    }
    if (head.layout.pe32plus) {
        if (!read_u64(image, size, optional + kOptionalHeaderImageBaseOffset64, head.image_base)) {
            return fail("ImageBase outside the image");
        }
    } else {
        std::uint32_t image_base = 0;
        if (!read_u32(image, size, optional + kOptionalHeaderImageBaseOffset32, image_base)) {
            return fail("ImageBase outside the image");
        }
        head.image_base = image_base;
    }
    return head;
}

std::vector<ManifestEntry> parse_manifest(const std::string& text)
{
    std::vector<ManifestEntry> entries;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t end = text.find('\n', pos);
        if (end == std::string::npos) {
            end = text.size();
        }
        std::string_view line(text.data() + pos, end - pos);
        pos = end + 1;
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        std::uint64_t fields[5] = {};
        std::size_t count = 0;
        std::size_t cursor = 0;
        while (cursor <= line.size() && count < 5) {
            const auto space = line.find(' ', cursor);
            const auto token = line.substr(
                cursor, space == std::string_view::npos ? std::string_view::npos : space - cursor);
            const auto [ptr, ec] =
                std::from_chars(token.data(), token.data() + token.size(), fields[count], 16);
            if (ec != std::errc{} || ptr != token.data() + token.size()) {
                count = 0; // not a manifest line
                break;
            }
            ++count;
            if (space == std::string_view::npos) {
                break;
            }
            cursor = space + 1;
        }
        if (count == 5) {
            entries.push_back({fields[0], fields[1], static_cast<std::uint32_t>(fields[2]),
                               static_cast<std::uint32_t>(fields[3]), fields[4]});
        }
    }
    return entries;
}

std::vector<AggregatedRegion> aggregate_regions(const std::vector<ManifestEntry>& entries)
{
    std::vector<ManifestEntry> sorted = entries;
    std::sort(sorted.begin(), sorted.end(),
              [](const ManifestEntry& a, const ManifestEntry& b) { return a.base < b.base; });
    std::vector<AggregatedRegion> out;
    for (const auto& entry : sorted) {
        if (!out.empty() && out.back().type == entry.type &&
            out.back().base + out.back().size == entry.base) {
            out.back().size += entry.size;
            continue;
        }
        out.push_back({entry.base, entry.size, entry.type});
    }
    return out;
}

std::optional<std::uint32_t> probe_size_of_image(const std::uint8_t* image, const std::size_t size)
{
    if (size < 0x98 || image[0] != 'M' || image[1] != 'Z') {
        return std::nullopt;
    }
    const auto e_lfanew = static_cast<std::size_t>(image[kDosHeaderELfanewOffset]) |
                          (static_cast<std::size_t>(image[0x3D]) << 8) |
                          (static_cast<std::size_t>(image[0x3E]) << 16) |
                          (static_cast<std::size_t>(image[0x3F]) << 24);
    if (e_lfanew + 0x58 > size || e_lfanew == 0) {
        return std::nullopt;
    }
    if (image[e_lfanew] != 'P' || image[e_lfanew + 1] != 'E' || image[e_lfanew + 2] != 0 ||
        image[e_lfanew + 3] != 0) {
        return std::nullopt;
    }
    // Optional header magic at +0x18, SizeOfImage at optional + 0x38:
    // e_lfanew + 4 (sig) + 20 (COFF) + 0x38 = e_lfanew + 0x50.
    const std::size_t offset =
        e_lfanew + kPeSignatureSize + kCoffHeaderSize + kOptionalHeaderSizeOfImageOffset;
    return static_cast<std::uint32_t>(image[offset]) |
           (static_cast<std::uint32_t>(image[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(image[offset + 2]) << 16) |
           (static_cast<std::uint32_t>(image[offset + 3]) << 24);
}

ImportTableAudit audit_import_table(const std::uint8_t* image, const std::size_t size,
                                    const ExportsMapper& mapper)
{
    ImportTableAudit result;
    std::string reason;
    const auto head = parse_image_head(image, size, &reason);
    if (!head.has_value()) {
        result.state = ImportTableState::kMalformed;
        result.reason = std::move(reason);
        return result;
    }
    auto walk = walk_import_table(image, size, *head);
    result.state = walk.state;
    result.reason = std::move(walk.reason);
    if (walk.state == ImportTableState::kWalked) {
        result.audit = audit_walk(image, size, walk, mapper, {}, head->layout.ordinal_bit);
    }
    return result;
}

IatAudit audit_imports(const std::uint8_t* image, const std::size_t size,
                       const ExportsMapper& mapper)
{
    return audit_import_table(image, size, mapper).audit;
}

namespace {

// One reconstructed import: the thunk's slot RVA, the (module, function) the
// mapper attributed to its runtime value, and the lookup-table form the
// loader must see. An ordinal import keeps the ordinal-flag form instead of
// a name.
struct ReconstructedImport {
    std::size_t thunk_rva{};
    std::string module;
    std::string function;
    bool by_ordinal{};
    std::uint16_t ordinal{};
    std::uint64_t lookup{};
};

// Scans the verified section ranges for runs of consecutive thunks whose
// values are absolute runtime VAs the mapper resolves exactly - the mark of
// a packer-resolved original IAT (the unpacking stub writes GetProcAddress
// results back over the payload's own thunk arrays, and zeroes the original
// descriptors, so the header's import directory cannot reach them).
// Multi-evidence gate: a run needs three consecutive entries, or a single
// entry sitting on a slot the declared directory already names. Reads are
// width-aware (4/8 bytes) and never cross a section boundary.
std::vector<std::vector<ReconstructedImport>>
find_resolved_iat_runs(const std::vector<std::uint8_t>& image, const ExportsMapper& mapper,
                       const ImageHead& head)
{
    std::vector<std::vector<ReconstructedImport>> runs;
    const auto size = image.size();
    const std::size_t width = head.layout.thunk_size;
    // Verified section ranges from the header's section table; the merged
    // image's headers keep the packed file's file layout, but VirtualAddress
    // and VirtualSize are the virtual truth.
    struct Range {
        std::size_t begin{};
        std::size_t end{};
    };
    std::vector<Range> ranges;
    std::uint16_t section_count = 0;
    if (!read_u16(image.data(), size,
                  head.e_lfanew + kPeSignatureSize + kCoffNumberOfSectionsOffset, section_count)) {
        return runs;
    }
    const std::size_t section_table = head.optional + head.size_of_optional_header;
    for (std::size_t i = 0; i < section_count; ++i) {
        const std::size_t sh = section_table + i * kPeSectionHeaderSize;
        std::uint32_t virtual_size = 0;
        std::uint32_t virtual_address = 0;
        if (!read_u32(image.data(), size, sh + kSectionHeaderVirtualSizeOffset, virtual_size) ||
            !read_u32(image.data(), size, sh + kSectionHeaderVirtualAddressOffset,
                      virtual_address)) {
            break;
        }
        const std::size_t begin = virtual_address;
        const std::size_t span = std::max<std::size_t>(virtual_size, width);
        const std::size_t end = std::min<std::size_t>(size, begin + span);
        if (begin < end) {
            ranges.push_back({begin, end});
        }
    }
    const auto make_import = [&](const std::size_t rva, const auto& resolved) {
        ReconstructedImport imp;
        imp.thunk_rva = rva;
        imp.module = resolved.module;
        imp.function = resolved.function;
        if (resolved.by_ordinal) {
            imp.by_ordinal = true;
            imp.ordinal = resolved.ordinal;
        }
        return imp;
    };
    if (!head.layout.pe32plus) {
        // PE32: each verified section range is scanned independently, so a run
        // never spans a boundary and a section below 0x1000 is not skipped.
        // Three consecutive exact exports are the evidence gate.
        constexpr std::size_t kMinRun = 3;
        for (const auto& range : ranges) {
            std::vector<ReconstructedImport> current;
            std::size_t rva = (range.begin + width - 1) & ~(width - 1);
            for (; rva + width <= range.end; rva += width) {
                std::uint64_t value = 0;
                if (!read_thunk(image.data(), size, rva, width, value)) {
                    break;
                }
                // An in-image hint/name RVA is lookup form, not a bound VA; a
                // real low-address export still resolves as a VA, so exact
                // export membership decides.
                const auto resolved = looks_like_name_record(image.data(), size, value)
                                          ? std::nullopt
                                          : mapper.resolve(value);
                if (resolved.has_value()) {
                    current.push_back(make_import(rva, *resolved));
                } else {
                    if (current.size() >= kMinRun) {
                        runs.push_back(std::move(current));
                    }
                    current.clear();
                }
            }
            if (current.size() >= kMinRun) {
                runs.push_back(std::move(current));
            }
        }
        return runs;
    }
    // PE32+ keeps the long-validated policy (whole-image scan, an "outside the
    // image" size floor, one entry already an array): the x64 corpora pin its
    // byte output, and the 4-byte false-positive risk this gate exists for is
    // PE32-only.
    std::vector<ReconstructedImport> current;
    for (std::size_t rva = 0x1000; rva + width <= size; rva += width) {
        std::uint64_t value = 0;
        if (!read_thunk(image.data(), size, rva, width, value)) {
            break;
        }
        const auto resolved = value < size ? std::nullopt : mapper.resolve(value);
        if (resolved.has_value()) {
            current.push_back(make_import(rva, *resolved));
        } else {
            if (!current.empty()) {
                runs.push_back(std::move(current));
            }
            current.clear();
        }
    }
    if (!current.empty()) {
        runs.push_back(std::move(current));
    }
    return runs;
}

} // namespace

bool reconstruct_from_original_directory(std::vector<std::uint8_t>& image,
                                         [[maybe_unused]] const ExportsMapper& mapper,
                                         IatAudit& audit,
                                         std::vector<std::vector<ReconstructedImport>>& groups,
                                         std::vector<std::uint32_t>* ordinal_slots)
{
    // First-chance reconstruction from the dump's own import directory. An
    // unpacking stub that restores the payload's original import table leaves
    // the ground truth in the image: DataDirectory[1] descriptors carry each
    // dependency's real name and - through the OriginalFirstThunk - the
    // ORIGINAL referenced symbol per slot, forwarders included. Committing
    // those lookup forms keeps every (DLL, name) pair resolvable even though
    // the bound slot address landed in a forwarder host. Returns false when
    // no usable directory exists.
    std::string reason;
    const auto head = parse_image_head(image.data(), image.size(), &reason);
    if (!head.has_value()) {
        return false;
    }
    const auto walk = walk_import_table(image.data(), image.size(), *head);
    if (walk.state != ImportTableState::kWalked) {
        return false;
    }
    const std::size_t width = head->layout.thunk_size;
    const std::uint64_t ordinal_bit = head->layout.ordinal_bit;
    std::vector<std::vector<ReconstructedImport>> candidate;
    for (const auto& descriptor : walk.descriptors) {
        if (descriptor.original_first_thunk == 0) {
            continue; // no lookup forms here; synthesis handles this descriptor
        }
        const std::size_t count =
            std::min(descriptor.ilt_values.size(), descriptor.iat_values.size());
        if (count == 0) {
            continue;
        }
        std::vector<ReconstructedImport> imports;
        bool usable = true;
        for (std::size_t i = 0; i < count; ++i) {
            const auto lookup = descriptor.ilt_values[i];
            ReconstructedImport imp;
            imp.thunk_rva = descriptor.slot_rvas[i];
            imp.module = descriptor.module;
            imp.lookup = lookup;
            if (lookup_is_ordinal(lookup, ordinal_bit)) {
                imp.by_ordinal = true;
                imp.ordinal = static_cast<std::uint16_t>(lookup & 0xFFFF);
                if (imp.ordinal == 0) {
                    usable = false;
                    break;
                }
            } else {
                const auto hint_rva = static_cast<std::uint64_t>(lookup & ~ordinal_bit);
                if (hint_rva < 2 || hint_rva > image.size() ||
                    image.size() - static_cast<std::size_t>(hint_rva) < 3) {
                    usable = false;
                    break;
                }
                for (std::size_t p = static_cast<std::size_t>(hint_rva) + 2;
                     p < image.size() && image[p] != 0 && imp.function.size() < 128; ++p) {
                    imp.function.push_back(static_cast<char>(image[p]));
                }
                if (imp.function.empty()) {
                    usable = false;
                    break;
                }
            }
            imports.push_back(std::move(imp));
        }
        if (!usable || imports.empty()) {
            continue; // not a restored table for this descriptor; leave it to synthesis
        }
        candidate.push_back(std::move(imports));
    }
    if (candidate.empty()) {
        return false;
    }
    // Commit: write the recovered lookup form into each IAT slot, preserving
    // the slot RVA. A distinct ILT keeps its forms (already the lookup truth).
    for (const auto& imports : candidate) {
        for (const auto& imp : imports) {
            const auto value = width == 4 ? (imp.lookup & 0xFFFFFFFFULL) : imp.lookup;
            write_thunk(image.data(), imp.thunk_rva, value, width);
            if (imp.by_ordinal && ordinal_slots != nullptr) {
                ordinal_slots->push_back(static_cast<std::uint32_t>(imp.thunk_rva));
            }
            ++audit.covered_count;
        }
    }
    groups = std::move(candidate);
    return true;
}

IatAudit reconstruct_from_runs(std::vector<std::uint8_t>& image, const ExportsMapper& mapper,
                               std::vector<std::uint32_t>* ordinal_slots)
{
    IatAudit audit;
    std::string reason;
    const auto head = parse_image_head(image.data(), image.size(), &reason);
    if (!head.has_value()) {
        return audit;
    }
    const auto runs = find_resolved_iat_runs(image, mapper, *head);
    if (runs.empty()) {
        return audit;
    }

    // One descriptor per RESOLVED module within each run: forwarded
    // slots resolve into their final host DLL, and a (kernel32, Rtl*)
    // pair is unresolvable for the Windows loader - so the run splits
    // into consecutive sub-groups, each with its own descriptor and its
    // own fresh ILT in the blob. Slot positions never move (the code
    // references fixed IAT slots); the loader binds each descriptor's
    // slots from that descriptor's ILT, which terminates in the blob.
    struct Group {
        std::string module;
        std::vector<const ReconstructedImport*> imports;
    };
    std::vector<Group> groups;
    for (const auto& run : runs) {
        std::string current_module = run.front().module;
        std::vector<const ReconstructedImport*> current_imports{&run.front()};
        for (std::size_t i = 1; i < run.size(); ++i) {
            if (run[i].module != current_module) {
                groups.push_back({current_module, std::move(current_imports)});
                current_module = run[i].module;
                current_imports.clear();
            }
            current_imports.push_back(&run[i]);
        }
        groups.push_back({current_module, std::move(current_imports)});
    }

    // Build the reconstruction blob: hint/name records, then the DLL name
    // strings, then the descriptor array with its null terminator. The blob
    // becomes a new section appended past the current SizeOfImage - the
    // image's own tail is far too small for a full payload import set.
    std::uint32_t declared_alignment = 0;
    read_u32(image.data(), image.size(), head->optional + kOptionalHeaderSectionAlignmentOffset,
             declared_alignment);
    const std::size_t section_alignment =
        declared_alignment != 0 && (declared_alignment & (declared_alignment - 1)) == 0
            ? declared_alignment
            : 0x1000;
    const std::size_t width = head->layout.thunk_size;
    const auto e_lfanew = head->e_lfanew;
    std::uint32_t size_of_image = 0;
    read_u32(image.data(), image.size(),
             e_lfanew + kPeSignatureSize + kCoffHeaderSize + kOptionalHeaderSizeOfImageOffset,
             size_of_image);
    const std::size_t section_rva =
        (std::size_t(size_of_image) + section_alignment - 1) & ~(section_alignment - 1);
    std::vector<std::uint8_t> blob;
    std::size_t cursor = 0;
    const auto reserve = [&](const std::size_t bytes) {
        if (cursor + bytes > blob.size()) {
            blob.resize(cursor + bytes, 0);
        }
        const auto at = cursor;
        cursor += bytes;
        return at;
    };

    std::vector<std::uint32_t> name_rvas;
    for (const auto& group : groups) {
        for (const auto* imp : group.imports) {
            if (imp->by_ordinal) {
                // Ordinal imports have no hint/name record: the thunk value
                // is the ordinal-flagged ILT form, filled in at rewrite.
                name_rvas.push_back(0);
                continue;
            }
            const std::string& function = imp->function;
            // PE32 appended tables carry 2-byte-aligned hint/name records;
            // the PE32+ layout stays byte-identical to the pre-change output.
            if (!head->layout.pe32plus) {
                cursor = (cursor + 1) & ~std::size_t{1};
            }
            const auto at = reserve(2 + function.size() + 1);
            blob[at] = 0;
            blob[at + 1] = 0; // Hint
            std::memcpy(blob.data() + at + 2, function.c_str(), function.size() + 1);
            name_rvas.push_back(static_cast<std::uint32_t>(section_rva + at));
        }
    }
    if (!head->layout.pe32plus) {
        cursor = (cursor + 1) & ~std::size_t{1};
    }
    std::vector<std::uint32_t> dll_rvas;
    for (const auto& group : groups) {
        const auto at = reserve(group.module.size() + 1);
        std::memcpy(blob.data() + at, group.module.c_str(), group.module.size() + 1);
        dll_rvas.push_back(static_cast<std::uint32_t>(section_rva + at));
    }
    // Each descriptor reads its own terminated lookup table. Its IAT slice
    // remains adjacent to the next module's slice in the original image.
    cursor = (cursor + width - 1) & ~(width - 1);
    std::vector<std::size_t> ilt_offsets;
    for (const auto& group : groups) {
        ilt_offsets.push_back(reserve((group.imports.size() + 1) * width));
    }
    const std::size_t desc_at = reserve((groups.size() + 1) * 20);
    const std::size_t blob_used = cursor;

    // Header fit: the new section header must land before the first section's
    // RVA (the real header extent), not merely before the appended section.
    // Compute first - nothing in the original image is touched until every
    // check passes.
    const std::uint16_t section_count = [&] {
        std::uint16_t value = 0;
        read_u16(image.data(), image.size(),
                 e_lfanew + kPeSignatureSize + kCoffNumberOfSectionsOffset, value);
        return value;
    }();
    const std::uint16_t opt_size = head->size_of_optional_header;
    const std::size_t new_header = e_lfanew + kOptionalHeaderOffset + opt_size +
                                   std::size_t(section_count) * kPeSectionHeaderSize;
    std::size_t first_section_rva = section_rva;
    bool section_table_ok = section_count != 0;
    for (std::size_t i = 0; section_table_ok && i < section_count; ++i) {
        const std::size_t sh =
            head->optional + head->size_of_optional_header + i * kPeSectionHeaderSize;
        std::uint32_t virtual_address = 0;
        if (!read_u32(image.data(), image.size(), sh + kSectionHeaderVirtualAddressOffset,
                      virtual_address)) {
            section_table_ok = false;
            break;
        }
        first_section_rva = std::min(first_section_rva, std::size_t(virtual_address));
    }
    if (!section_table_ok || new_header + 40 > first_section_rva) {
        return audit; // header page full: nothing claimed, image untouched
    }

    // All checks passed - commit: rewrite the thunks to the new records.
    std::size_t name_index = 0;
    for (std::size_t g = 0; g < groups.size(); ++g) {
        std::size_t slot = ilt_offsets[g];
        for (const auto* imp : groups[g].imports) {
            std::uint64_t value = 0;
            if (imp->by_ordinal) {
                value = head->layout.ordinal_bit | static_cast<std::uint64_t>(imp->ordinal);
                if (ordinal_slots != nullptr) {
                    ordinal_slots->push_back(static_cast<std::uint32_t>(imp->thunk_rva));
                }
            } else {
                value = static_cast<std::uint64_t>(name_rvas[name_index]);
            }
            write_thunk(image.data(), imp->thunk_rva, value, width);
            write_thunk(blob.data(), slot, value, width);
            slot += width;
            ++audit.covered_count;
            ++name_index;
        }
    }

    // Fill the descriptor array in the blob.
    const auto put32_blob = [&](const std::size_t at, const std::uint32_t value) {
        blob[at] = static_cast<std::uint8_t>(value);
        blob[at + 1] = static_cast<std::uint8_t>(value >> 8);
        blob[at + 2] = static_cast<std::uint8_t>(value >> 16);
        blob[at + 3] = static_cast<std::uint8_t>(value >> 24);
    };
    for (std::size_t g = 0; g < groups.size(); ++g) {
        const std::size_t desc = desc_at + g * 20;
        put32_blob(desc, static_cast<std::uint32_t>(section_rva + ilt_offsets[g]));
        put32_blob(desc + 4, 0);            // TimeDateStamp
        put32_blob(desc + 8, 0);            // ForwarderChain
        put32_blob(desc + 12, dll_rvas[g]); // Name
        put32_blob(desc + 16, static_cast<std::uint32_t>(groups[g].imports.front()->thunk_rva));
        // FirstThunk preserves the addresses referenced by the payload.
    }
    // The null terminator descriptor stays zero (blob was zero-initialized).

    // Append the blob as a new section and update the headers.
    image.resize(section_rva + blob.size(), 0);
    std::memcpy(image.data() + section_rva, blob.data(), blob.size());
    image[e_lfanew + 6] = static_cast<std::uint8_t>(section_count + 1);
    image[e_lfanew + 7] = static_cast<std::uint8_t>((section_count + 1) >> 8);
    const std::uint32_t new_size_of_image = static_cast<std::uint32_t>(
        section_rva + ((blob.size() + section_alignment - 1) & ~(section_alignment - 1)));
    const std::size_t size_of_image_at =
        e_lfanew + kPeSignatureSize + kCoffHeaderSize + kOptionalHeaderSizeOfImageOffset;
    write_thunk(image.data(), size_of_image_at, new_size_of_image, 4);
    const std::size_t header = new_header;
    const char sec_name[8] = {'.', 'i', 'd', 'a', 't', 'a', '2', 0};
    std::memcpy(image.data() + header, sec_name, 8);
    write_thunk(image.data(), header + 8, static_cast<std::uint32_t>(blob_used), 4); // VirtualSize
    write_thunk(image.data(), header + 12, static_cast<std::uint32_t>(section_rva),
                4); // VirtualAddress
    write_thunk(image.data(), header + 16, static_cast<std::uint32_t>(blob.size()),
                4); // SizeOfRawData
    write_thunk(image.data(), header + 20, static_cast<std::uint32_t>(section_rva),
                4);                                        // PointerToRawData
    write_thunk(image.data(), header + 36, 0xC0000040, 4); // INITIALIZED_DATA | READ

    // Repoint the header's import directory (DataDirectory[1]) at the
    // rebuilt table. The packer's own minimal table stays in memory
    // untouched - the dump keeps its memory truth. The directory base is the
    // selected layout's (0x70 PE32+ / 0x60 PE32).
    const std::size_t dir_entry = e_lfanew + kOptionalHeaderOffset + head->layout.dir_base +
                                  kDataDirectoryImport * kDataDirectoryEntrySize;
    write_thunk(image.data(), dir_entry, static_cast<std::uint32_t>(section_rva + desc_at), 4);
    write_thunk(image.data(), dir_entry + 4, static_cast<std::uint32_t>(groups.size() * 20 + 20),
                4);
    return audit;
}

IatAudit reconstruct_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper)
{
    return reconstruct_imports(image, mapper, nullptr);
}

IatAudit reconstruct_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper,
                             std::vector<std::uint32_t>* ordinal_slots)
{
    IatAudit audit;
    std::vector<std::vector<ReconstructedImport>> original_groups;
    if (reconstruct_from_original_directory(image, mapper, audit, original_groups, ordinal_slots)) {
        return audit; // the commit wrote the recovered lookup forms in place
    }
    std::string reason;
    const auto head = parse_image_head(image.data(), image.size(), &reason);
    if (!head.has_value()) {
        return audit;
    }
    const auto walk = walk_import_table(image.data(), image.size(), *head);
    // Do not replace a declared, partially unresolved IAT with only the
    // resolvable runs: that would erase evidence and turn partial into
    // complete. Only absent/wiped directories fall through to the run scan.
    if (walk.state == ImportTableState::kMalformed || walk.state == ImportTableState::kWalked) {
        return audit;
    }
    return reconstruct_from_runs(image, mapper, ordinal_slots);
}

IatAudit synthesize_name_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper)
{
    return synthesize_name_imports(image, mapper, nullptr);
}

IatAudit synthesize_name_imports(std::vector<std::uint8_t>& image, const ExportsMapper& mapper,
                                 std::vector<std::uint32_t>* ordinal_slots)
{
    IatAudit audit;
    std::string reason;
    const auto head = parse_image_head(image.data(), image.size(), &reason);
    if (!head.has_value()) {
        return audit;
    }
    const auto walk = walk_import_table(image.data(), image.size(), *head);
    if (walk.state != ImportTableState::kWalked) {
        return audit;
    }
    const std::size_t width = head->layout.thunk_size;
    const auto is_ordinal_slot = [&](const std::uint32_t rva) {
        return ordinal_slots != nullptr &&
               std::find(ordinal_slots->begin(), ordinal_slots->end(), rva) != ordinal_slots->end();
    };

    // The synthesis appends hint/name records past the last non-zero byte of
    // the image: the dump's tail is the payload's clean zero pages, and the
    // region is verified zero before each record so corruption can never be
    // introduced by a wrong placement guess. (PE32+ keeps the pre-change
    // layout; PE32 aligns every record to 2 bytes.)
    std::size_t cursor = image.size();
    while (cursor > 0 && image[cursor - 1] == 0) {
        --cursor;
    }
    cursor = (cursor + 1) & ~static_cast<std::size_t>(1);

    for (const auto& descriptor : walk.descriptors) {
        const bool has_ilt = descriptor.original_first_thunk != 0;
        for (std::size_t i = 0; i < descriptor.iat_values.size(); ++i) {
            const auto bound = descriptor.iat_values[i];
            const auto slot = static_cast<std::uint32_t>(descriptor.slot_rvas[i]);
            const auto ilt =
                has_ilt && i < descriptor.ilt_values.size() ? descriptor.ilt_values[i] : 0;
            if (looks_like_name_record(image.data(), image.size(), bound) ||
                is_ordinal_slot(slot)) {
                ++audit.covered_count; // already name/ordinal lookup form
                continue;
            }
            // A distinct ILT that already carries lookup form is the original
            // (DLL, symbol) identity - forwarders included. Prefer it over the
            // bound VA, and cover a zero/unbound slot from it too.
            if (has_ilt && (looks_like_name_record(image.data(), image.size(), ilt) ||
                            lookup_is_ordinal(ilt, head->layout.ordinal_bit))) {
                write_thunk(image.data(), descriptor.slot_rvas[i], ilt, width);
                if (lookup_is_ordinal(ilt, head->layout.ordinal_bit)) {
                    if (ordinal_slots != nullptr) {
                        ordinal_slots->push_back(slot);
                    }
                }
                ++audit.covered_count;
                continue;
            }
            if (bound == 0) {
                continue; // unbound slot with no lookup identity carries no import
            }
            const auto resolved = mapper.resolve(bound);
            if (!resolved.has_value()) {
                audit.uncovered.push_back({slot, bound});
                continue;
            }
            // Ordinal exports resolve as "#<ordinal>": keep the ordinal form
            // rather than inventing a hint/name record.
            std::uint16_t ordinal = 0;
            if (parse_ordinal(resolved->function, ordinal)) {
                write_thunk(image.data(), descriptor.slot_rvas[i],
                            head->layout.ordinal_bit | static_cast<std::uint64_t>(ordinal), width);
                if (has_ilt && descriptor.original_first_thunk != descriptor.first_thunk) {
                    write_thunk(
                        image.data(),
                        static_cast<std::size_t>(descriptor.original_first_thunk) + i * width,
                        head->layout.ordinal_bit | static_cast<std::uint64_t>(ordinal), width);
                }
                if (ordinal_slots != nullptr) {
                    ordinal_slots->push_back(slot);
                }
                ++audit.covered_count;
                continue;
            }
            // Exact-address attribution only: the loader writes precise
            // export addresses into the IAT, and a gap VA must stay
            // uncovered instead of borrowing a neighbouring export's name.
            const std::string& function = resolved->function;
            const std::size_t need = 2 + function.size() + 1;
            if (cursor + need > image.size()) {
                audit.uncovered.push_back({slot, bound});
                continue;
            }
            bool clear = true;
            for (std::size_t k = 0; k < need; ++k) {
                if (image[cursor + k] != 0) {
                    clear = false;
                    break;
                }
            }
            if (!clear) {
                audit.uncovered.push_back({slot, bound});
                continue;
            }
            image[cursor] = 0;
            image[cursor + 1] = 0; // Hint
            std::memcpy(image.data() + cursor + 2, function.c_str(), function.size() + 1);
            const auto record_rva = static_cast<std::uint32_t>(cursor);
            write_thunk(image.data(), descriptor.slot_rvas[i], record_rva, width);
            if (has_ilt && descriptor.original_first_thunk != descriptor.first_thunk) {
                write_thunk(image.data(),
                            static_cast<std::size_t>(descriptor.original_first_thunk) + i * width,
                            record_rva, width);
            }
            cursor = (cursor + need + 1) & ~static_cast<std::size_t>(1);
            ++audit.covered_count;
        }
    }
    return audit;
}

} // namespace sheller::unpack

namespace sheller::unpack {

// OEP stamp: writes the identified OEP (as an RVA from the image base) into the
// PE optional header's AddressOfEntryPoint. The dump is a virtual-layout
// image whose head starts at the region base, so file offset == RVA in the
// header region. Returns false when the header is not a PE we dare touch.
bool stamp_entry_point(std::uint8_t* image, const std::size_t size, const std::uint32_t entry_rva)
{
    if (size < 0x40) {
        return false;
    }
    const auto e_lfanew = static_cast<std::size_t>(image[kDosHeaderELfanewOffset]) |
                          (static_cast<std::size_t>(image[0x3D]) << 8) |
                          (static_cast<std::size_t>(image[0x3E]) << 16) |
                          (static_cast<std::size_t>(image[0x3F]) << 24);
    if (e_lfanew + 4 + 20 + 0x48 > size || e_lfanew == 0) {
        return false;
    }
    if (image[e_lfanew] != 'P' || image[e_lfanew + 1] != 'E' || image[e_lfanew + 2] != 0 ||
        image[e_lfanew + 3] != 0) {
        return false;
    }
    // AddressOfEntryPoint: optional header + 0x10 (same offset PE32/PE32+).
    const std::size_t entry_offset =
        e_lfanew + kPeSignatureSize + kCoffHeaderSize + kOptionalHeaderAddressOfEntryPointOffset;
    image[entry_offset] = static_cast<std::uint8_t>(entry_rva);
    image[entry_offset + 1] = static_cast<std::uint8_t>(entry_rva >> 8);
    image[entry_offset + 2] = static_cast<std::uint8_t>(entry_rva >> 16);
    image[entry_offset + 3] = static_cast<std::uint8_t>(entry_rva >> 24);
    return true;
}

// Residual absolute-VA audit over a REPAIRED copy: after the synthesis every thunk in the covered
// import tables must be name-record form (in-image hint/name record) or an
// ordinal lookup form the repair itself wrote - a thunk still holding any
// other non-zero value keeps a capture-time bound VA and is reported. Pure
// bytes: the mapper is not needed here.
ResidualAudit audit_residual_abs_va(const std::uint8_t* image, std::size_t size)
{
    return audit_residual_abs_va(image, size, nullptr);
}

ResidualAudit audit_residual_abs_va(const std::uint8_t* image, std::size_t size,
                                    const std::vector<std::uint32_t>* ordinal_slots)
{
    ResidualAudit audit;
    std::string reason;
    const auto head = parse_image_head(image, size, &reason);
    if (!head.has_value()) {
        return audit;
    }
    const auto walk = walk_import_table(image, size, *head);
    if (walk.state != ImportTableState::kWalked) {
        return audit;
    }
    const auto is_ordinal_slot = [&](const std::uint32_t rva) {
        return ordinal_slots != nullptr &&
               std::find(ordinal_slots->begin(), ordinal_slots->end(), rva) != ordinal_slots->end();
    };
    for (const auto& descriptor : walk.descriptors) {
        for (std::size_t i = 0; i < descriptor.iat_values.size(); ++i) {
            const auto value = descriptor.iat_values[i];
            if (value == 0) {
                continue; // unbound slot, not residual evidence
            }
            const auto slot = static_cast<std::uint32_t>(descriptor.slot_rvas[i]);
            // An ordinal slot marker alone is not enough: the word itself must
            // actually be the ordinal lookup form.
            const bool ordinal_form =
                is_ordinal_slot(slot) && lookup_is_ordinal(value, head->layout.ordinal_bit);
            if (looks_like_name_record(image, size, value) || ordinal_form) {
                ++audit.covered_count;
            } else {
                audit.residual.push_back({slot, value});
            }
        }
    }
    return audit;
}

bool validate_repaired_image(const std::uint8_t* image, const std::size_t size,
                             const bool require_covered_table,
                             const std::vector<std::uint32_t>* ordinal_slots, std::string* reason)
{
    const auto fail = [&](std::string text) {
        if (reason != nullptr) {
            *reason = std::move(text);
        }
        return false;
    };
    std::string head_reason;
    const auto head = parse_image_head(image, size, &head_reason);
    if (!head.has_value()) {
        return fail("header: " + head_reason);
    }
    const std::size_t optional = head->optional;
    std::uint32_t size_of_headers = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint32_t entry_point = 0;
    if (!read_u32(image, size, optional + kOptionalHeaderSizeOfHeadersOffset, size_of_headers) ||
        !read_u32(image, size, optional + kOptionalHeaderSectionAlignmentOffset,
                  section_alignment) ||
        !read_u32(image, size, optional + kOptionalHeaderFileAlignmentOffset, file_alignment) ||
        !read_u32(image, size, optional + kOptionalHeaderAddressOfEntryPointOffset, entry_point)) {
        return fail("optional-header layout fields outside the image");
    }
    if (size_of_headers == 0 || size_of_headers > size) {
        return fail("SizeOfHeaders outside the image");
    }
    if (section_alignment == 0 || (section_alignment & (section_alignment - 1)) != 0) {
        return fail("SectionAlignment is not a power of two");
    }
    if (file_alignment == 0 || (file_alignment & (file_alignment - 1)) != 0) {
        return fail("FileAlignment is not a power of two");
    }
    if (file_alignment > section_alignment) {
        return fail("FileAlignment exceeds SectionAlignment");
    }
    if (size_of_headers % file_alignment != 0) {
        return fail("SizeOfHeaders is not FileAlignment-aligned");
    }
    std::uint16_t section_count = 0;
    if (!read_u16(image, size, head->e_lfanew + kPeSignatureSize + kCoffNumberOfSectionsOffset,
                  section_count)) {
        return fail("section count outside the image");
    }
    const std::size_t section_table = optional + head->size_of_optional_header;
    if (section_count == 0) {
        return fail("image carries no sections");
    }
    std::size_t first_section_rva = head->size_of_image;
    for (std::size_t i = 0; i < section_count; ++i) {
        const std::size_t sh = section_table + i * kPeSectionHeaderSize;
        std::uint32_t virtual_size = 0;
        std::uint32_t virtual_address = 0;
        std::uint32_t size_of_raw_data = 0;
        std::uint32_t pointer_to_raw_data = 0;
        if (!read_u32(image, size, sh + kSectionHeaderVirtualSizeOffset, virtual_size) ||
            !read_u32(image, size, sh + kSectionHeaderVirtualAddressOffset, virtual_address) ||
            !read_u32(image, size, sh + kSectionHeaderSizeOfRawDataOffset, size_of_raw_data) ||
            !read_u32(image, size, sh + kSectionHeaderPointerToRawDataOffset,
                      pointer_to_raw_data)) {
            return fail("section " + std::to_string(i) + " header outside the image");
        }
        if (pointer_to_raw_data != virtual_address) {
            return fail("section " + std::to_string(i) + " PointerToRawData != VirtualAddress");
        }
        if (virtual_address >= head->size_of_image) {
            return fail("section " + std::to_string(i) + " VirtualAddress beyond SizeOfImage");
        }
        if (pointer_to_raw_data > size || size - pointer_to_raw_data < size_of_raw_data) {
            return fail("section " + std::to_string(i) + " raw data past the image end");
        }
        const std::uint64_t extent =
            static_cast<std::uint64_t>(virtual_address) + std::max(virtual_size, size_of_raw_data);
        if (extent > head->size_of_image) {
            return fail("section " + std::to_string(i) + " extends beyond SizeOfImage");
        }
        first_section_rva = std::min(first_section_rva, std::size_t(virtual_address));
    }
    if (section_table + std::size_t(section_count) * kPeSectionHeaderSize > first_section_rva) {
        return fail("section table overlaps the first section");
    }
    if (entry_point != 0 && entry_point >= head->size_of_image) {
        return fail("AddressOfEntryPoint outside SizeOfImage");
    }
    const auto walk = walk_import_table(image, size, *head);
    if (walk.state == ImportTableState::kMalformed) {
        return fail("import directory: " + walk.reason);
    }
    if (walk.state == ImportTableState::kWiped) {
        return fail("import directory non-zero but not walkable");
    }
    if (require_covered_table && walk.state == ImportTableState::kWalked) {
        const auto is_ordinal_slot = [&](const std::uint32_t rva) {
            return ordinal_slots != nullptr &&
                   std::find(ordinal_slots->begin(), ordinal_slots->end(), rva) !=
                       ordinal_slots->end();
        };
        for (const auto& descriptor : walk.descriptors) {
            for (std::size_t i = 0; i < descriptor.iat_values.size(); ++i) {
                const auto value = descriptor.iat_values[i];
                if (value == 0) {
                    continue; // unbound slot (a distinct ILT still supplies it)
                }
                const auto slot = static_cast<std::uint32_t>(descriptor.slot_rvas[i]);
                const bool ordinal_form =
                    is_ordinal_slot(slot) && lookup_is_ordinal(value, head->layout.ordinal_bit);
                if (looks_like_name_record(image, size, value) || ordinal_form) {
                    continue;
                }
                return fail("IAT slot " + hex16(slot) + " is not name/ordinal lookup form");
            }
        }
    }
    return true;
}

std::expected<RepairSummary, RepairError>
repair_dump_impl(const std::vector<std::uint8_t>* snapshot_bytes,
                 const std::filesystem::path* snapshot_path, const std::filesystem::path& dump_dir,
                 const std::filesystem::path& out_dir,
                 const std::vector<std::uint64_t>& oep_candidates)
{
    const std::vector<std::uint8_t>* const snapshot_bytes_ptr = snapshot_bytes;
    const std::filesystem::path* const snapshot_path_ptr = snapshot_path;
    const auto read_range = [&](const std::uint64_t base, const std::uint32_t size) {
        return snapshot_bytes_ptr != nullptr
                   ? engine::detail::read_snapshot_range(*snapshot_bytes_ptr, base, size)
                   : engine::detail::read_snapshot_range(*snapshot_path_ptr, base, size);
    };
    auto module_images = snapshot_bytes != nullptr
                             ? engine::detail::read_module_images(*snapshot_bytes)
                             : engine::detail::read_module_images(*snapshot_path);
    if (!module_images) {
        return std::unexpected(RepairError::kBadSnapshot);
    }
    ExportsMapper mapper;
    for (auto& module : *module_images) {
        mapper.add_module(std::string(module.module.name.data()), module.module.base,
                          module.image.data(), module.image.size());
    }

    const auto manifest_text = read_file(dump_dir / "manifest.txt");
    if (manifest_text.empty()) {
        return std::unexpected(RepairError::kBadDump);
    }
    const auto entries = parse_manifest(manifest_text);
    const auto merged = aggregate_regions(entries);
    if (merged.empty()) {
        return std::unexpected(RepairError::kBadDump);
    }

    std::error_code fs_err;
    std::filesystem::create_directories(out_dir, fs_err);

    RepairSummary summary;
    for (const auto& region : merged) {
        RegionRepairReport entry;
        entry.base = region.base;
        entry.size = region.size;

        // Byte sourcing: clean pages come from the rebuilt snapshot (the
        // capture mapped the whole image, e.g. UPX's header page the stub
        // never rewrites), dirty pages from the dump overlay them.
        std::vector<std::uint8_t> image;
        bool files_ok = true;
        std::uint64_t min_first_dirty = 0;
        auto snapshot_page_bytes = read_range(region.base, static_cast<std::uint32_t>(region.size));
        if (snapshot_page_bytes.has_value()) {
            image = std::move(*snapshot_page_bytes);
            for (const auto& member : entries) {
                if (member.base < region.base || member.base >= region.base + region.size) {
                    continue;
                }
                auto chunk = read_file(dump_dir / (hex16(member.base) + ".bin"));
                if (chunk.size() != member.size) {
                    files_ok = false;
                    break;
                }
                const auto at = static_cast<std::size_t>(member.base - region.base);
                // An overlapping/hostile manifest member can start inside the
                // region and extend past it; never copy beyond the buffer.
                if (at > image.size() || chunk.size() > image.size() - at) {
                    files_ok = false;
                    break;
                }
                std::memcpy(image.data() + at, chunk.data(), chunk.size());
                if (min_first_dirty == 0 || member.first_dirty_page < min_first_dirty) {
                    min_first_dirty = member.first_dirty_page;
                }
            }
        } else {
            // Region absent from the snapshot: dump-only image (the crafted
            // unit-test case).
            for (const auto& member : entries) {
                if (member.base < region.base || member.base >= region.base + region.size) {
                    continue;
                }
                auto chunk = read_file(dump_dir / (hex16(member.base) + ".bin"));
                if (chunk.size() != member.size) {
                    files_ok = false;
                    break;
                }
                image.insert(image.end(), chunk.begin(), chunk.end());
            }
        }
        if (!files_ok || image.size() != region.size) {
            entry.verdict = RepairVerdict::kFailed;
            entry.detail = "region .bin files missing or size mismatch";
            summary.regions.push_back(entry);
            sheller::log::warning("repair region " + hex16(region.base) +
                                  " verdict=failed detail=" + entry.detail);
            continue;
        }
        entry.actual_bytes = image.size();

        std::string head_reason;
        const auto head = parse_image_head(image.data(), image.size(), &head_reason);
        if (!head.has_value() || head->size_of_image == 0 || head->size_of_image > kMaxImageBytes) {
            if (probe_size_of_image(image.data(), image.size()).has_value()) {
                entry.verdict = RepairVerdict::kFailed;
                entry.detail = head.has_value() ? "SizeOfImage out of bounds"
                                                : "PE header invalid: " + head_reason;
                summary.regions.push_back(entry);
                sheller::log::warning("repair region " + hex16(region.base) +
                                      " verdict=failed detail=" + entry.detail);
                continue;
            }
            entry.verdict = RepairVerdict::kNotImage;
            summary.regions.push_back(entry);
            sheller::log::info("repair region " + hex16(region.base) + " verdict=not-image");
            continue;
        }
        entry.expected_bytes = head->size_of_image;
        entry.first_dirty_page = min_first_dirty;
        entry.runtime_base = region.base;
        entry.preferred_base = head->image_base;
        entry.relocate_needed = head->image_base != 0 && region.base != head->image_base;
        // Prefer the snapshot-backed full image: the dump carries only the
        // dirty pages (UPX's original import directory sits in a clean page
        // beyond the truncated tail), while clean pages are unchanged since
        // the capture. Dirty dump bytes overlay the snapshot prefix. Read the
        // image's OWN SizeOfImage from the snapshot (a dirty manifest run may
        // be shorter than the image) and clip the working bytes to that
        // boundary on both routes: an aggregated adjacent same-type region
        // must never donate bytes to this image.
        const std::size_t image_extent = head->size_of_image;
        if (snapshot_page_bytes.has_value()) {
            auto full = read_range(region.base, static_cast<std::uint32_t>(image_extent));
            if (full.has_value()) {
                const auto copy = std::min<std::size_t>(image.size(), full->size());
                std::memcpy(full->data(), image.data(), copy);
                image = std::move(*full);
            }
        }
        if (image.size() > image_extent) {
            image.resize(image_extent);
        }
        entry.truncated = image.size() < image_extent;

        // Recovery pipeline (D5 order): bounded audit -> reconstruct when the
        // directory is unwalkable -> commit -> structure check -> residual
        // audit -> three-state verdict. A non-zero directory that yields no
        // descriptor cannot be "complete".
        IatAudit audit;
        std::vector<std::uint32_t> ordinal_slots;
        std::string failure;
        const auto initial = walk_import_table(image.data(), image.size(), *head);
        if (initial.state == ImportTableState::kMalformed) {
            failure = "import directory malformed: " + initial.reason;
        } else if (initial.state == ImportTableState::kWalked) {
            audit = audit_walk(image.data(), image.size(), initial, mapper, ordinal_slots,
                               head->layout.ordinal_bit);
            IatAudit recovered;
            std::vector<std::vector<ReconstructedImport>> original_groups;
            const bool committed = reconstruct_from_original_directory(
                image, mapper, recovered, original_groups, &ordinal_slots);
            // A fully resolvable declared table can still be the packer
            // stub's: on PE32+ the address-run scan may find the payload IAT
            // elsewhere (the x64 corpora's shape). PE32 keeps the declared
            // table - a 4-byte scan would shred it - and just normalizes its
            // slots. A committed original-directory table skips the scan.
            if (!committed && head->layout.pe32plus && audit.uncovered.empty()) {
                static_cast<void>(reconstruct_from_runs(image, mapper, &ordinal_slots));
            }
            // Synthesis runs after the commit too: descriptors without a
            // lookup table still need their bound VAs rewritten, while the
            // committed slots already carry their ILT-derived lookup forms.
            audit = synthesize_name_imports(image, mapper, &ordinal_slots);
        } else {
            // Absent or wiped: the address-run fallback rebuilds the table.
            static_cast<void>(reconstruct_imports(image, mapper, &ordinal_slots));
            audit = synthesize_name_imports(image, mapper, &ordinal_slots);
            if (initial.state == ImportTableState::kWiped && audit.covered_count == 0 &&
                audit.uncovered.empty()) {
                failure = "import directory non-zero but not walkable (导入目录不可行走)";
            }
        }
        entry.covered = audit.covered_count;
        entry.uncovered = audit.uncovered;
        if (failure.empty()) {
            // OEP stamp: the first candidate inside this image becomes the
            // repaired copy's AddressOfEntryPoint (an RVA from the region
            // base).
            for (const auto candidate : oep_candidates) {
                if (candidate >= region.base && candidate < region.base + image_extent) {
                    const auto oep_rva = static_cast<std::uint32_t>(candidate - region.base);
                    if (stamp_entry_point(image.data(), image.size(), oep_rva)) {
                        summary.oep_found = true;
                        summary.oep_va = candidate;
                        summary.oep_rva = oep_rva;
                    }
                    break;
                }
            }
            // Virtual-layout normalization: the merged image carries the
            // packed file's file-layout section headers (PointerToRawData !=
            // RVA) while the bytes are the virtual memory dump - rewrite every
            // section to raw == virtual so the written file is self-consistent
            // for any section-aware consumer (the reconstruction's appended
            // section already uses this convention).
            {
                // Every offset here is checked before a read or a write: the
                // section table is attacker-shaped input, and this pass runs
                // before the structural gate.
                std::uint16_t img_nsec = 0;
                bool section_table_ok = read_u16(
                    image.data(), image.size(),
                    head->e_lfanew + kPeSignatureSize + kCoffNumberOfSectionsOffset, img_nsec);
                for (std::size_t i = 0; section_table_ok && i < img_nsec; ++i) {
                    const std::size_t sh =
                        head->optional + head->size_of_optional_header + i * kPeSectionHeaderSize;
                    if (sh > image.size() || image.size() - sh < kPeSectionHeaderSize) {
                        section_table_ok = false;
                        break;
                    }
                    std::uint32_t va = 0;
                    std::uint32_t vsz = 0;
                    if (!read_u32(image.data(), image.size(),
                                  sh + kSectionHeaderVirtualAddressOffset, va) ||
                        !read_u32(image.data(), image.size(), sh + kSectionHeaderVirtualSizeOffset,
                                  vsz) ||
                        va > image.size()) {
                        section_table_ok = false;
                        break;
                    }
                    const std::uint64_t rounded_vsz =
                        (static_cast<std::uint64_t>(vsz) + 0x1FF) & ~std::uint64_t{0x1FF};
                    const auto raw =
                        std::min<std::uint32_t>(static_cast<std::uint32_t>(rounded_vsz),
                                                static_cast<std::uint32_t>(image.size() - va));
                    write_thunk(image.data(), sh + kSectionHeaderSizeOfRawDataOffset, raw, 4);
                    write_thunk(image.data(), sh + kSectionHeaderPointerToRawDataOffset, va, 4);
                }
                if (!section_table_ok) {
                    failure = "section table malformed before normalization";
                }
            }
            std::string structure_reason;
            if (!validate_repaired_image(image.data(), image.size(), audit.uncovered.empty(),
                                         &ordinal_slots, &structure_reason)) {
                failure = "repaired image inconsistent: " + structure_reason;
            }
        }

        if (!failure.empty()) {
            entry.verdict = RepairVerdict::kFailed;
            entry.detail = failure;
            entry.residual_abs_va.clear();
            summary.regions.push_back(entry);
            sheller::log::warning("repair region " + hex16(region.base) +
                                  " verdict=failed detail=" + entry.detail);
            continue;
        }

        // The merged image is already the virtual-layout PE with every
        // repair applied (reconstructed imports, OEP stamp), and its header
        // is the authoritative one - writing it directly keeps the header
        // exactly as repaired. peconv::dump_pe would re-derive the header
        // from its own parse and drop the repointed import directory.
        const auto out_path = out_dir / ("repaired_" + hex16(region.base) + ".exe");
        std::ofstream repaired_out(out_path.string(), std::ios::binary | std::ios::trunc);
        const bool dumped = repaired_out.is_open() &&
                            repaired_out.write(reinterpret_cast<const char*>(image.data()),
                                               static_cast<std::streamsize>(image.size()));
        repaired_out.close();
        if (!dumped) {
            entry.verdict = RepairVerdict::kFailed;
            entry.detail = "repaired image write failed";
            summary.regions.push_back(entry);
            sheller::log::warning("repair region " + hex16(region.base) +
                                  " verdict=failed detail=" + entry.detail);
            continue;
        }

        const auto residual = audit_residual_abs_va(image.data(), image.size(), &ordinal_slots);
        entry.residual_abs_va = residual.residual;
        entry.verdict = audit.uncovered.empty() && residual.residual.empty()
                            ? RepairVerdict::kComplete
                            : RepairVerdict::kPartial;
        summary.regions.push_back(entry);
        sheller::log::info(
            "repair region " + hex16(region.base) + " size=" + hex16(region.size) +
            " verdict=" + (entry.verdict == RepairVerdict::kComplete ? "complete" : "partial") +
            " covered=" + std::to_string(audit.covered_count) +
            " uncovered=" + std::to_string(audit.uncovered.size()) +
            (entry.truncated ? " truncated expected=" + hex16(head->size_of_image) +
                                   " actual=" + hex16(entry.actual_bytes)
                             : "") +
            " residual_abs=" + std::to_string(residual.residual.size()) +
            " residual_covered=" + std::to_string(residual.covered_count) +
            " relocate=" + (entry.relocate_needed ? "needed" : "none"));
        for (const auto& thunk : audit.uncovered) {
            sheller::log::debug("repair uncovered rva=" + hex16(thunk.rva) +
                                " va=" + hex16(thunk.va));
        }
    }

    return summary;
}

std::expected<RepairSummary, RepairError> repair_dump(const std::filesystem::path& snapshot,
                                                      const std::filesystem::path& dump_dir,
                                                      const std::filesystem::path& out_dir)
{
    return repair_dump_impl(nullptr, &snapshot, dump_dir, out_dir, {});
}

std::expected<RepairSummary, RepairError>
repair_dump(const std::filesystem::path& snapshot, const std::filesystem::path& dump_dir,
            const std::filesystem::path& out_dir, const std::vector<std::uint64_t>& oep_candidates)
{
    return repair_dump_impl(nullptr, &snapshot, dump_dir, out_dir, oep_candidates);
}

std::expected<RepairSummary, RepairError> repair_dump(const std::vector<std::uint8_t>& snapshot,
                                                      const std::filesystem::path& dump_dir,
                                                      const std::filesystem::path& out_dir)
{
    return repair_dump_impl(&snapshot, nullptr, dump_dir, out_dir, {});
}

std::expected<RepairSummary, RepairError>
repair_dump(const std::vector<std::uint8_t>& snapshot, const std::filesystem::path& dump_dir,
            const std::filesystem::path& out_dir, const std::vector<std::uint64_t>& oep_candidates)
{
    return repair_dump_impl(&snapshot, nullptr, dump_dir, out_dir, oep_candidates);
}

} // namespace sheller::unpack
