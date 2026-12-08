#include "loader.h"

#include <algorithm>
#include <cstring>
#include <format>

namespace sheller::loader {
namespace {

// Offsets mirror winnt.h; the module keeps its own portable minimum.
constexpr std::uint32_t kELfanewOffset = 0x3C;
constexpr std::uint32_t kOptionalHeaderOffset = 24;
constexpr std::uint32_t kSizeOfImageOffset = 56;      // optional+0x38 (both magics)
constexpr std::uint32_t kSizeOfHeadersOffset = 60;    // optional+0x3C (both magics)
constexpr std::uint32_t kEntryOffset = 16;            // optional+0x10 (both magics)
constexpr std::uint32_t kImageBaseOffset64 = 24;      // PE32+ optional+0x18 (8 bytes)
constexpr std::uint32_t kImageBaseOffset32 = 28;      // PE32  optional+0x1C (4 bytes)
constexpr std::uint32_t kDataDirectoryOffset64 = 112; // PE32+ optional+0x70
constexpr std::uint32_t kDataDirectoryOffset32 = 96;  // PE32  optional+0x60
constexpr std::size_t kMaxSections = 96;
constexpr std::size_t kMaxTlsCallbacks = 64;
constexpr std::uint16_t kMachineAmd64 = 0x8664;
constexpr std::uint16_t kMachineI386 = 0x014C;
constexpr std::uint16_t kPe32PlusMagic = 0x20B;
constexpr std::uint16_t kPe32Magic = 0x10B;
constexpr std::uint16_t kRelocAbsolute = 0x00;   // padding entry: skipped
constexpr std::uint16_t kRelocHighLow = 0x03;    // IMAGE_REL_BASED_HIGHLOW: 32-bit += delta
constexpr std::uint16_t kRelocDir64Value = 0x0A; // IMAGE_REL_BASED_DIR64: 64-bit += delta

std::uint16_t read16(std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    return static_cast<std::uint16_t>(bytes[offset] |
                                      (static_cast<std::uint16_t>(bytes[offset + 1]) << 8));
}

std::uint32_t read32(std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    std::uint32_t value = 0;
    std::memcpy(&value, bytes.data() + offset, sizeof value);
    return value;
}

std::uint64_t read64(std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    std::uint64_t value = 0;
    std::memcpy(&value, bytes.data() + offset, sizeof value);
    return value;
}

void write32(std::span<std::uint8_t> bytes, const std::size_t offset, const std::uint32_t value)
{
    std::memcpy(bytes.data() + offset, &value, sizeof value);
}

void write64(std::span<std::uint8_t> bytes, const std::size_t offset, const std::uint64_t value)
{
    std::memcpy(bytes.data() + offset, &value, sizeof value);
}

} // namespace

std::string_view load_error_message(const LoadError error)
{
    switch (error) {
    case LoadError::kNone:
        return "ok";
    case LoadError::kTooSmall:
        return "PE file too small";
    case LoadError::kBadDos:
        return "broken PE file (e_lfanew out of range)";
    case LoadError::kBadPe:
        return "broken PE file (PE signature missing)";
    case LoadError::kUnsupportedMachine:
        return "loader route accepts AMD64/i386 images only";
    case LoadError::kUnsupportedOptHeader:
        return "loader route accepts PE32+/PE32 images only";
    case LoadError::kBadImageSize:
        return "SizeOfImage missing or beyond the loader cap";
    case LoadError::kBadHeaders:
        return "header span (SizeOfHeaders / section table) leaves the image";
    case LoadError::kBadReloc:
        return "relocation block out of range";
    case LoadError::kBadDelayImport:
        return "delay import descriptor out of range or VA-addressed";
    case LoadError::kBadImport:
        return "import descriptor or thunk malformed";
    }
    return "unknown loader error";
}

std::string load_error_message(const LoadError error, std::span<const std::uint8_t> file)
{
    if (error == LoadError::kUnsupportedMachine && file.size() >= kELfanewOffset + 4) {
        const auto pe = static_cast<std::size_t>(read32(file, kELfanewOffset));
        if (pe <= file.size() && file.size() - pe >= 6) {
            return std::format("source machine type 0x{:04x} is neither AMD64 nor i386",
                               read16(file, pe + 4));
        }
    }
    return std::string(load_error_message(error));
}

std::expected<ImageInfo, LoadError> parse_pe(std::span<const std::uint8_t> file)
{
    if (file.size() < 0x40 + 4 + 20) {
        return std::unexpected(LoadError::kTooSmall);
    }
    if (read16(file, 0) != 0x5A4D) {
        return std::unexpected(LoadError::kBadDos);
    }
    const auto pe = static_cast<std::size_t>(read32(file, kELfanewOffset));
    if (pe == 0 || pe > file.size() - kOptionalHeaderOffset) {
        return std::unexpected(LoadError::kBadDos);
    }
    if (read32(file, pe) != 0x00004550) {
        return std::unexpected(LoadError::kBadPe);
    }
    const auto coff = pe + 4;
    const auto machine = read16(file, coff);
    if (machine != kMachineAmd64 && machine != kMachineI386) {
        return std::unexpected(LoadError::kUnsupportedMachine);
    }
    const auto opt = coff + 20;
    const auto size_of_optional = read16(file, coff + 16);
    if (size_of_optional < 2 || size_of_optional > file.size() - opt) {
        return std::unexpected(LoadError::kBadHeaders);
    }
    const auto magic = read16(file, opt);
    const bool pe32plus = magic == kPe32PlusMagic;
    if (!pe32plus && magic != kPe32Magic) {
        return std::unexpected(LoadError::kUnsupportedOptHeader);
    }
    if (pe32plus != (machine == kMachineAmd64)) {
        // PE32+ headers come with AMD64, PE32 with i386; mixtures are broken
        // input, not a supported shape
        return std::unexpected(LoadError::kUnsupportedOptHeader);
    }

    const auto dir_offset = pe32plus ? kDataDirectoryOffset64 : kDataDirectoryOffset32;
    if (size_of_optional < dir_offset) {
        return std::unexpected(LoadError::kBadHeaders);
    }
    ImageInfo info;
    info.bitness = pe32plus ? kBitness64 : kBitness32;
    info.image_base =
        pe32plus ? read64(file, opt + kImageBaseOffset64) : read32(file, opt + kImageBaseOffset32);
    info.entry_rva = read32(file, opt + kEntryOffset);
    info.image_size = read32(file, opt + kSizeOfImageOffset);
    if (info.image_size == 0 || info.image_size > kMaxImageSize) {
        return std::unexpected(LoadError::kBadImageSize);
    }

    const auto dir_base = opt + dir_offset;
    // Safety bound: every directory read must live inside the declared
    // optional header. (NumberOfRvaAndSizes is a count, not a byte bound; a
    // minimal but valid PE may leave it unset while still carrying the
    // standard-size optional header with real directories at the fixed
    // offsets, so it is sanity-checked but never used to suppress reads that
    // the optional-header size backs.)
    const auto directory_count = read32(file, dir_base - 4);
    if (directory_count > (size_of_optional - dir_offset) / 8) {
        return std::unexpected(LoadError::kBadHeaders);
    }
    if (size_of_optional >= dir_offset + 6 * 8) {
        info.reloc_directory_rva = read32(file, dir_base + 5 * 8);
        info.reloc_directory_size = read32(file, dir_base + 5 * 8 + 4);
    }
    if (size_of_optional >= dir_offset + 10 * 8) {
        info.tls_directory_rva = read32(file, dir_base + 9 * 8);
        info.tls_directory_size = read32(file, dir_base + 9 * 8 + 4);
    }

    const auto section_count = std::min<std::size_t>(read16(file, coff + 2), kMaxSections);
    // section table follows the optional header, whose full size (read from
    // the COFF header) already includes the data directory array for either
    // magic (PE32+ 0xF0, PE32 0xE0)
    const auto first_section = opt + size_of_optional;
    if (section_count > (file.size() - first_section) / 40) {
        return std::unexpected(LoadError::kBadHeaders);
    }
    // SizeOfHeaders sits at optional+60 for both magics
    info.size_of_headers = read32(file, opt + 60);
    info.table_end_rva = static_cast<std::uint32_t>(
        std::min<std::uint64_t>(first_section + section_count * 40, 0xFFFFFFFFULL));
    for (std::size_t i = 0; i < section_count; ++i) {
        const auto base = first_section + i * 40;
        SectionInfo section;
        section.virtual_size = read32(file, base + 8);
        section.virtual_address = read32(file, base + 12);
        section.raw_size = read32(file, base + 16);
        section.raw_pointer = read32(file, base + 20);
        section.characteristics = read32(file, base + 36);
        info.sections.push_back(section);
    }
    return info;
}

std::expected<std::vector<std::uint8_t>, LoadError> build_image(std::span<const std::uint8_t> file,
                                                                const ImageInfo& info)
{
    if (info.image_size == 0 || info.image_size > kMaxImageSize) {
        return std::unexpected(LoadError::kBadImageSize);
    }
    // The header block covers the whole header: DOS + PE + optional header +
    // the FULL section table. A fixed 0x400 copy silently zeroes the trailing
    // section headers of images whose table extends past 0x400 (real ntdll's
    // 15-section table runs to 0x450 - the .rsrc/.reloc headers vanished and
    // the mapped shape diverged from the file). The copy length is the
    // header span the file declares (or the section-table end as the floor),
    // clamped to BOTH the source file and the destination image - a header
    // declaration that leaves either span is the named rejection, never a
    // truncated or overflowing copy.
    const auto table_end = static_cast<std::uint64_t>(info.table_end_rva);
    if (table_end > file.size() || table_end > info.image_size) {
        return std::unexpected(LoadError::kBadHeaders);
    }
    const auto declared_headers = static_cast<std::uint64_t>(info.size_of_headers);
    if (declared_headers != 0 &&
        (declared_headers > file.size() || declared_headers > info.image_size)) {
        return std::unexpected(LoadError::kBadHeaders);
    }
    std::vector<std::uint8_t> image(static_cast<std::size_t>(info.image_size), 0);
    const auto header_bytes = std::min<std::uint64_t>(
        std::max<std::uint64_t>(std::max<std::uint64_t>(declared_headers, table_end), 0x400),
        std::min<std::uint64_t>(file.size(), info.image_size));
    std::memcpy(image.data(), file.data(), static_cast<std::size_t>(header_bytes));
    for (const auto& section : info.sections) {
        if (section.raw_size == 0 || section.raw_pointer >= file.size()) {
            continue;
        }
        const auto copy =
            std::min<std::uint64_t>(section.raw_size, file.size() - section.raw_pointer);
        const auto target = section.virtual_address;
        if (target >= image.size() || copy > image.size() - target) {
            continue; // out-of-bounds section: skipped, guest is untrusted input
        }
        std::memcpy(image.data() + target, file.data() + section.raw_pointer,
                    static_cast<std::size_t>(copy));
    }
    return image;
}

namespace {

template <typename Fixup>
std::expected<void, LoadError> walk_relocations(std::span<const std::uint8_t> image,
                                                const ImageInfo& info, Fixup fixup)
{
    const std::size_t start = info.reloc_directory_rva;
    const std::size_t size = info.reloc_directory_size;
    if (start == 0 && size == 0) {
        return {}; // no relocation directory declared: nothing to rewrite
    }
    if (start == 0 || size == 0 || start >= image.size() || size > image.size() - start) {
        return std::unexpected(LoadError::kBadReloc);
    }
    const auto end = start + size;
    for (auto offset = start; offset < end;) {
        const auto remaining = end - offset;
        if (remaining < 8) {
            break; // trailing alignment padding after the last block
        }
        const auto page_rva = read32(image, offset);
        const auto block_size = read32(image, offset + 4);
        if (page_rva == 0 && block_size == 0) {
            return {}; // the zero terminator block ends the table normally
        }
        if (block_size < 8 || block_size > remaining || block_size % 2 != 0) {
            return std::unexpected(LoadError::kBadReloc);
        }
        const auto entry_count = (block_size - 8) / 2;
        for (std::size_t i = 0; i < entry_count; ++i) {
            const auto entry = read16(image, offset + 8 + 2 * i);
            const auto type = entry >> 12;
            if (type == kRelocAbsolute) {
                continue;
            }
            if (type != kRelocHighLow && type != kRelocDir64Value) {
                return std::unexpected(LoadError::kBadReloc);
            }
            const auto target = static_cast<std::uint64_t>(page_rva) + (entry & 0xFFF);
            const auto width = type == kRelocHighLow ? 4u : 8u;
            // A fixup must not change the table being traversed.
            if (target + width > image.size() || (target < end && target + width > start)) {
                return std::unexpected(LoadError::kBadReloc);
            }
            fixup(static_cast<std::size_t>(target), width);
        }
        offset += block_size;
    }
    return {};
}

} // namespace

std::expected<void, LoadError> apply_relocations(std::span<std::uint8_t> image,
                                                 const ImageInfo& info,
                                                 const std::uint64_t base_delta)
{
    if (base_delta == 0) {
        return {};
    }
    return walk_relocations(image, info, [&](const std::size_t target, const unsigned width) {
        if (width == 4) {
            write32(image, target, static_cast<std::uint32_t>(read32(image, target) + base_delta));
        } else {
            write64(image, target, read64(image, target) + base_delta);
        }
    });
}

std::expected<void, LoadError> validate_relocations(std::span<const std::uint8_t> image,
                                                    const ImageInfo& info)
{
    return walk_relocations(image, info, [](std::size_t, unsigned) {});
}

std::expected<std::vector<std::uint64_t>, LoadError>
tls_callbacks(std::span<const std::uint8_t> image, const ImageInfo& info,
              const std::uint64_t base_delta)
{
    std::vector<std::uint64_t> callbacks;
    if (info.tls_directory_rva == 0 || info.tls_directory_rva >= image.size() ||
        info.tls_directory_rva + 64 > image.size()) {
        return callbacks;
    }
    // AddressOfCallBacks slot position and entry width follow the TLS
    // directory variant: PE32+ has four 8-byte fields (callbacks at +0x18),
    // PE32 four 4-byte fields (callbacks at +0x0C)
    const bool pe32plus = info.bitness == kBitness64;
    const auto callbacks_field = info.tls_directory_rva + (pe32plus ? 0x18 : 0x0C);
    const auto array_va =
        pe32plus ? read64(image, callbacks_field) : read32(image, callbacks_field);
    const auto mapped_base = info.image_base + base_delta;
    if (array_va < mapped_base || array_va >= mapped_base + info.image_size) {
        return callbacks;
    }
    const auto entry_size = pe32plus ? 8 : 4;
    auto offset = static_cast<std::size_t>(array_va - mapped_base);
    while (offset + entry_size <= image.size() && callbacks.size() < kMaxTlsCallbacks) {
        const auto callback = pe32plus ? read64(image, offset) : read32(image, offset);
        if (callback == 0) {
            break;
        }
        callbacks.push_back(callback);
        offset += entry_size;
    }
    return callbacks;
}

} // namespace sheller::loader
