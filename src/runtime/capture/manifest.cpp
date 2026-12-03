#include "manifest.h"

#include "pe_headers.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <format>
#include <random>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
// clang-format off
// windows.h must precede sddl.h: the SDDL declarations live behind the
// WINAPI_FAMILY partition macros windows.h defines.
#include <windows.h>
#include <sddl.h>
// clang-format on
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sheller::capture {
namespace {

constexpr std::uint32_t kResourceDirectoryIndex = 2;
constexpr std::uint32_t kManifestTypeId = 24;
constexpr std::uint32_t kManifestNameId = 1;
constexpr std::uint32_t kResourceDirHeaderBytes = 16;
constexpr std::uint32_t kResourceEntryBytes = 8;
constexpr std::uint32_t kResourceDataEntryBytes = 16;
// Bound the XML nesting so a hostile manifest cannot grow the stack.
constexpr std::size_t kMaxXmlDepth = 64;

constexpr std::string_view kRequireAdministrator = "requireAdministrator";
constexpr std::string_view kAsInvoker = "asInvoker";

// The manifest schema namespaces whose requestedExecutionLevel is the
// Windows execution level. A lookalike element or attribute in another
// namespace is not the target (Windows would not read it either).
constexpr std::array<std::string_view, 3> kManifestNamespaces{
    "urn:schemas-microsoft-com:asm.v1",
    "urn:schemas-microsoft-com:asm.v2",
    "urn:schemas-microsoft-com:asm.v3",
};

std::uint16_t read_u16(const std::uint8_t* data, const std::size_t offset)
{
    std::uint16_t value = 0;
    std::memcpy(&value, data + offset, sizeof value);
    return value;
}

std::uint32_t read_u32(const std::uint8_t* data, const std::size_t offset)
{
    std::uint32_t value = 0;
    std::memcpy(&value, data + offset, sizeof value);
    return value;
}

// ---- PE layout and RVA mapping -------------------------------------------

// The PE facts the walk needs. Once the PE signature is recognized, a
// truncated declaration must not look like an absent resource directory.
struct PeLayout {
    bool pe32plus{};
    std::size_t optional{};
    std::uint32_t optional_size{};
    std::size_t section_table{};
    std::uint16_t section_count{};
    std::uint32_t headers_size{};
    std::uint32_t resource_rva{};
    std::uint32_t resource_size{};
    bool declares_resources{};
    bool section_table_truncated{};
};

std::expected<PeLayout, ManifestError> parse_layout(std::span<const std::uint8_t> file)
{
    PeLayout layout;
    if (file.size() < sizeof(DosHeader)) {
        return layout;
    }
    const auto& dos = *reinterpret_cast<const DosHeader*>(file.data());
    if (dos.e_magic != kMzSignature || dos.e_lfanew < 0) {
        return layout;
    }
    const auto e_lfanew = static_cast<std::size_t>(dos.e_lfanew);
    // The signature decides whether this is a PE at all; a *present* signature
    // followed by a cut-short COFF header is a truncated PE, not "no manifest".
    if (e_lfanew + 4 > file.size()) {
        return layout;
    }
    if (read_u32(file.data(), e_lfanew) != kPeSignature) {
        return layout;
    }
    if (e_lfanew + 24 > file.size()) {
        return std::unexpected(ManifestError::kTruncated);
    }
    const std::uint16_t section_count = read_u16(file.data(), e_lfanew + 6);
    const std::uint32_t optional_size = read_u16(file.data(), e_lfanew + 20);
    layout.optional = e_lfanew + 24;
    if (optional_size > file.size() - layout.optional) {
        return std::unexpected(ManifestError::kTruncated);
    }
    if (optional_size < 64) {
        return layout; // cannot even hold the magic and the fixed fields
    }
    layout.optional_size = optional_size;
    const std::uint16_t magic = read_u16(file.data(), layout.optional);
    std::size_t directory_offset = 0;
    std::size_t count_offset = 0;
    if (magic == kPe32PlusMagic) {
        layout.pe32plus = true;
        directory_offset = 0x70;
        count_offset = 0x6C;
    } else if (magic == kPe32Magic) {
        layout.pe32plus = false;
        directory_offset = 0x60;
        count_offset = 0x5C;
    } else {
        return layout;
    }
    if (count_offset + 4 > optional_size) {
        return layout;
    }
    const std::uint32_t directory_count = read_u32(file.data(), layout.optional + count_offset);
    const std::size_t slot = directory_offset + (kResourceDirectoryIndex * 8);
    if (directory_count <= kResourceDirectoryIndex) {
        return layout;
    }
    if (slot + 8 > optional_size) {
        return std::unexpected(ManifestError::kOutOfBounds);
    }
    layout.headers_size = read_u32(file.data(), layout.optional + 0x3C);
    layout.resource_rva = read_u32(file.data(), layout.optional + slot);
    layout.resource_size = read_u32(file.data(), layout.optional + slot + 4);
    // A slot with exactly one zero field is inconsistent, not an absent
    // resource directory: only an all-zero slot is a coherent omission.
    if ((layout.resource_rva == 0) != (layout.resource_size == 0)) {
        return std::unexpected(ManifestError::kOutOfBounds);
    }
    layout.section_table = layout.optional + optional_size;
    layout.section_count = section_count;
    if (layout.section_table + static_cast<std::size_t>(section_count) * 40 > file.size()) {
        layout.section_table_truncated = true;
    }
    layout.declares_resources = layout.resource_rva != 0 && layout.resource_size != 0;
    return layout;
}

struct SectionSpan {
    std::uint32_t virtual_address{};
    std::uint32_t virtual_size{};
    std::uint32_t raw_size{};
    std::uint32_t raw_ptr{};
};

SectionSpan section_at(std::span<const std::uint8_t> file, const PeLayout& layout,
                       const std::uint16_t index)
{
    const std::size_t at = layout.section_table + static_cast<std::size_t>(index) * 40;
    SectionSpan span;
    span.virtual_size = read_u32(file.data(), at + 8);
    span.virtual_address = read_u32(file.data(), at + 12);
    span.raw_size = read_u32(file.data(), at + 16);
    span.raw_ptr = read_u32(file.data(), at + 20);
    return span;
}

// Why a declared RVA span cannot be read from the file. The distinction the
// requirement draws: a span the PE declaration does not back is out of
// bounds; a span the declaration names but the actual file cuts short is
// truncated.
enum class MapError : std::uint8_t { kNone, kOutOfBounds, kTruncated };

// Maps [rva, rva + length) onto a file offset. The whole span must be a
// 32-bit RVA, inside one section's file-backed extent (the virtual zero-fill
// tail does not count) and inside the actual file. All arithmetic is 64-bit;
// nothing is narrowed before the range is proven.
MapError map_rva(std::span<const std::uint8_t> file, const PeLayout& layout,
                 const std::uint64_t rva, const std::uint64_t length, std::size_t& offset)
{
    if (length == 0) {
        return MapError::kOutOfBounds;
    }
    const std::uint64_t last = rva + length - 1;
    if (last < rva || last > 0xFFFFFFFFULL) {
        return MapError::kOutOfBounds;
    }
    if (rva < layout.headers_size) {
        if (last >= layout.headers_size) {
            return MapError::kOutOfBounds;
        }
        offset = static_cast<std::size_t>(rva);
        return rva + length <= file.size() ? MapError::kNone : MapError::kTruncated;
    }
    if (layout.section_table_truncated) {
        return MapError::kTruncated; // no section table: nothing can be mapped
    }
    for (std::uint16_t i = 0; i < layout.section_count; ++i) {
        const auto section = section_at(file, layout, i);
        const std::uint64_t span = (std::min)(section.virtual_size, section.raw_size);
        if (rva < section.virtual_address ||
            rva >= static_cast<std::uint64_t>(section.virtual_address) + span) {
            continue;
        }
        // The whole declared span must stay inside the file-backed extent.
        if (last >= static_cast<std::uint64_t>(section.virtual_address) + span) {
            return MapError::kOutOfBounds;
        }
        const std::uint64_t delta = rva - section.virtual_address;
        if (delta + length > section.raw_size) {
            return MapError::kOutOfBounds;
        }
        const std::uint64_t file_offset = static_cast<std::uint64_t>(section.raw_ptr) + delta;
        if (file_offset + length > file.size()) {
            return MapError::kTruncated;
        }
        offset = static_cast<std::size_t>(file_offset);
        return MapError::kNone;
    }
    return MapError::kOutOfBounds;
}

ManifestError manifest_error_for(const MapError error)
{
    return error == MapError::kTruncated ? ManifestError::kTruncated : ManifestError::kOutOfBounds;
}

// ---- resource tree -------------------------------------------------------

// One resource directory entry after the high-bit flags are peeled off.
struct ResourceEntry {
    std::uint32_t id{};     // the numeric ID (named entries surface as 0)
    std::uint32_t offset{}; // relative to the resource base
    bool named{};
    bool directory{};
};

// Reads a resource directory's header plus both entry tables. Every byte is
// resolved through the declared resource directory first (out of bounds) and
// then the actual file (truncated); a table whose entries do not match their
// partition's name/ID flag is a malformed directory.
bool read_resource_directory(std::span<const std::uint8_t> file, const PeLayout& layout,
                             const std::uint32_t directory_offset, std::vector<ResourceEntry>& out,
                             ManifestError& error)
{
    out.clear();
    if (directory_offset > layout.resource_size ||
        layout.resource_size - directory_offset < kResourceDirHeaderBytes) {
        error = ManifestError::kOutOfBounds;
        return false;
    }
    const std::uint64_t node_rva =
        static_cast<std::uint64_t>(layout.resource_rva) + directory_offset;
    std::size_t node_offset = 0;
    if (const auto mapped = map_rva(file, layout, node_rva, kResourceDirHeaderBytes, node_offset);
        mapped != MapError::kNone) {
        error = manifest_error_for(mapped);
        return false;
    }
    const std::uint32_t named = read_u16(file.data(), node_offset + 12);
    const std::uint32_t ids = read_u16(file.data(), node_offset + 14);
    const std::uint64_t count = static_cast<std::uint64_t>(named) + ids;
    const std::uint64_t table_bytes = count * kResourceEntryBytes;
    if (directory_offset + kResourceDirHeaderBytes + table_bytes > layout.resource_size) {
        error = ManifestError::kOutOfBounds;
        return false;
    }
    if (count == 0) {
        return true; // structurally valid empty directory
    }
    std::size_t table_offset = 0;
    if (const auto mapped =
            map_rva(file, layout, node_rva + kResourceDirHeaderBytes, table_bytes, table_offset);
        mapped != MapError::kNone) {
        error = manifest_error_for(mapped);
        return false;
    }
    out.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t i = 0; i < count; ++i) {
        const std::size_t at = table_offset + i * kResourceEntryBytes;
        const std::uint32_t name_field = read_u32(file.data(), at);
        const std::uint32_t offset_field = read_u32(file.data(), at + 4);
        ResourceEntry entry;
        entry.named = (name_field & 0x80000000U) != 0;
        if (entry.named != (i < named)) {
            error = ManifestError::kInvalidDirectory; // table partition mismatch
            return false;
        }
        entry.id = entry.named ? 0 : name_field;
        if (i > named && entry.id <= out.back().id) {
            error = ManifestError::kInvalidDirectory;
            return false;
        }
        entry.directory = (offset_field & 0x80000000U) != 0;
        entry.offset = offset_field & 0x7FFFFFFFU;
        out.push_back(entry);
    }
    return true;
}

std::optional<ResourceEntry> find_id(const std::vector<ResourceEntry>& entries,
                                     const std::uint32_t wanted)
{
    for (const auto& entry : entries) {
        if (!entry.named && entry.id == wanted) {
            return entry;
        }
    }
    return std::nullopt;
}

struct ManifestSpan {
    std::uint64_t offset{};
    std::uint32_t length{};
};

std::expected<std::optional<ManifestSpan>, ManifestError>
locate_manifest(std::span<const std::uint8_t> file)
{
    const auto parsed = parse_layout(file);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    const auto& layout = *parsed;
    if (!layout.declares_resources) {
        return std::optional<ManifestSpan>{}; // no resource directory: pass through
    }
    if (layout.section_table_truncated) {
        return std::unexpected(ManifestError::kTruncated);
    }
    if (layout.resource_size < kResourceDirHeaderBytes) {
        return std::unexpected(ManifestError::kOutOfBounds);
    }
    std::vector<ResourceEntry> type_entries;
    ManifestError error = ManifestError::kInvalidDirectory;
    if (!read_resource_directory(file, layout, 0, type_entries, error)) {
        return std::unexpected(error);
    }
    const auto type_entry = find_id(type_entries, kManifestTypeId);
    if (!type_entry.has_value()) {
        return std::optional<ManifestSpan>{}; // no RT_MANIFEST: pass through
    }
    if (!type_entry->directory) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    std::vector<ResourceEntry> name_entries;
    if (!read_resource_directory(file, layout, type_entry->offset, name_entries, error)) {
        return std::unexpected(error);
    }
    const auto name_entry = find_id(name_entries, kManifestNameId);
    if (!name_entry.has_value()) {
        return std::optional<ManifestSpan>{}; // no numeric ID 1: pass through
    }
    if (!name_entry->directory) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    std::vector<ResourceEntry> language_entries;
    if (!read_resource_directory(file, layout, name_entry->offset, language_entries, error)) {
        return std::unexpected(error);
    }
    if (language_entries.empty() ||
        std::any_of(language_entries.begin(), language_entries.end(),
                    [](const ResourceEntry& entry) { return entry.named || entry.directory; })) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    std::size_t data_entry_offset = 0;
    for (const auto& entry : language_entries) {
        if (entry.offset > layout.resource_size ||
            layout.resource_size - entry.offset < kResourceDataEntryBytes) {
            return std::unexpected(ManifestError::kOutOfBounds);
        }
        const auto rva = static_cast<std::uint64_t>(layout.resource_rva) + entry.offset;
        if (const auto mapped =
                map_rva(file, layout, rva, kResourceDataEntryBytes, data_entry_offset);
            mapped != MapError::kNone) {
            return std::unexpected(manifest_error_for(mapped));
        }
    }
    if (language_entries.size() != 1) {
        // The language choice is ambiguous regardless of the manifest bodies.
        return std::unexpected(ManifestError::kMultipleEntries);
    }
    const std::uint32_t data_rva = read_u32(file.data(), data_entry_offset);
    const std::uint32_t data_size = read_u32(file.data(), data_entry_offset + 4);
    std::size_t xml_offset = 0;
    if (const auto mapped = map_rva(file, layout, data_rva, data_size, xml_offset);
        mapped != MapError::kNone) {
        return std::unexpected(manifest_error_for(mapped));
    }
    return std::optional<ManifestSpan>{{static_cast<std::uint64_t>(xml_offset), data_size}};
}

// ---- XML validation -------------------------------------------------------
//
// A validator for the manifest subset the requirement names, not a general
// XML parser: well-formed tags with quoted attributes, namespace scopes with
// prefix resolution (unbound prefixes and duplicate expanded attribute names
// are malformed), validated entity/character references, comments, PIs and
// CDATA. DOCTYPE is refused outright: manifests never carry one, and skipping
// a DTD would either accept undeclared entities or require external
// resolution. Prolog and epilog admit only whitespace, comments and PIs.

constexpr std::string_view kXmlNamespace = "http://www.w3.org/XML/1998/namespace";
constexpr std::string_view kXmlnsNamespace = "http://www.w3.org/2000/xmlns/";

enum class XmlError : std::uint8_t { kNone, kUnsupportedEncoding, kInvalid };

struct XmlAttribute {
    std::string local;
    std::string prefix;
    std::string uri;     // resolved namespace ("" = no namespace)
    std::string decoded; // entity-decoded, attribute whitespace normalized
    std::size_t value_begin{};
    std::size_t value_end{}; // the closing quote position
    char quote{};
};

struct XmlElement {
    std::string qualified;
    std::string prefix;
    std::string local;
    std::string uri;
    std::vector<XmlAttribute> attributes;
    std::vector<std::pair<std::string, std::string>> ns_decls; // prefix ("" = default) -> URI
};

struct XmlCandidate {
    bool found{};
    std::size_t value_begin{};
    std::size_t value_end{};
    std::size_t value_length{};
    char quote{};
    std::string decoded;
};

struct XmlScanResult {
    std::size_t candidates{};
    XmlCandidate target{};
};

bool is_space(const char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool is_xml_char(const std::uint32_t c)
{
    return c == 0x9 || c == 0xA || c == 0xD || (c >= 0x20 && c <= 0xD7FF) ||
           (c >= 0xE000 && c <= 0xFFFD) || (c >= 0x10000 && c <= 0x10FFFF);
}

bool is_ascii_letter(const std::uint32_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool is_ncname_start(const std::uint32_t c)
{
    return is_ascii_letter(c) || c == '_' || (c >= 0xC0 && c <= 0xD6) || (c >= 0xD8 && c <= 0xF6) ||
           (c >= 0xF8 && c <= 0x2FF) || (c >= 0x370 && c <= 0x37D) || (c >= 0x37F && c <= 0x1FFF) ||
           (c >= 0x200C && c <= 0x200D) || (c >= 0x2070 && c <= 0x218F) ||
           (c >= 0x2C00 && c <= 0x2FEF) || (c >= 0x3001 && c <= 0xD7FF) ||
           (c >= 0xF900 && c <= 0xFDCF) || (c >= 0xFDF0 && c <= 0xFFFD) ||
           (c >= 0x10000 && c <= 0xEFFFF);
}

bool is_ncname_char(const std::uint32_t c)
{
    return is_ncname_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == 0xB7 ||
           (c >= 0x300 && c <= 0x36F) || (c >= 0x203F && c <= 0x2040);
}

// Advances only for a valid UTF-8 scalar, so callers retain the raw offsets.
std::optional<std::uint32_t> next_utf8(const std::string_view text, std::size_t& pos)
{
    const auto lead = static_cast<std::uint8_t>(text[pos]);
    if (lead < 0x80) {
        ++pos;
        return lead;
    }
    if (lead < 0xC2 || lead > 0xF4) {
        return std::nullopt;
    }
    const std::size_t width = lead < 0xE0 ? 2 : lead < 0xF0 ? 3 : 4;
    if (width > text.size() - pos) {
        return std::nullopt;
    }
    std::uint32_t code = lead & (0x7FU >> width);
    for (std::size_t i = 1; i < width; ++i) {
        const auto byte = static_cast<std::uint8_t>(text[pos + i]);
        if ((byte & 0xC0) != 0x80) {
            return std::nullopt;
        }
        code = (code << 6) | (byte & 0x3F);
    }
    constexpr std::array<std::uint32_t, 3> minimum{0x80, 0x800, 0x10000};
    if (code < minimum[width - 2] || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) {
        return std::nullopt;
    }
    pos += width;
    return code;
}

std::string_view consume_name(const std::string_view text, std::size_t& pos, const bool qname)
{
    const auto start = pos;
    while (pos < text.size()) {
        auto next = pos;
        const auto c = next_utf8(text, next);
        if (!c || (!(qname && pos != start && *c == ':') &&
                   !(pos == start ? is_ncname_start(*c) : is_ncname_char(*c)))) {
            break;
        }
        pos = next;
    }
    return text.substr(start, pos - start);
}

bool is_manifest_namespace(const std::string& uri)
{
    return std::any_of(kManifestNamespaces.begin(), kManifestNamespaces.end(),
                       [&uri](const std::string_view candidate) { return uri == candidate; });
}

// Splits a QName at its single colon. An empty prefix or local name, or more
// than one colon, is not a valid QName.
bool split_qname(const std::string_view qualified, std::string& prefix, std::string& local)
{
    prefix.clear();
    local.clear();
    const auto colon = qualified.find(':');
    if (colon == std::string_view::npos) {
        local = qualified;
        return !local.empty();
    }
    if (qualified.find(':', colon + 1) != std::string_view::npos) {
        return false;
    }
    prefix = qualified.substr(0, colon);
    local = qualified.substr(colon + 1);
    std::size_t pos = 0;
    const auto first = local.empty() ? std::nullopt : next_utf8(local, pos);
    return !prefix.empty() && first && is_ncname_start(*first);
}

// Decodes XML character/entity references and applies attribute-value
// whitespace normalization to literal characters (references keep their
// exact code point). Undefined named entities are malformed: no DTD is
// supported, so nothing can declare them.
bool decode_references(const std::string_view raw, const bool attribute, std::string& out)
{
    out.clear();
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c != '&') {
            if (attribute && (c == '\t' || c == '\n' || c == '\r')) {
                out.push_back(' ');
                if (c == '\r' && i + 1 < raw.size() && raw[i + 1] == '\n') {
                    ++i;
                }
            } else {
                out.push_back(c);
            }
            continue;
        }
        const auto semi = raw.find(';', i + 1);
        if (semi == std::string_view::npos || semi == i + 1) {
            return false;
        }
        const std::string_view name = raw.substr(i + 1, semi - i - 1);
        if (name == "amp") {
            out.push_back('&');
        } else if (name == "lt") {
            out.push_back('<');
        } else if (name == "gt") {
            out.push_back('>');
        } else if (name == "apos") {
            out.push_back('\'');
        } else if (name == "quot") {
            out.push_back('"');
        } else if (!name.empty() && name.front() == '#') {
            std::uint32_t code = 0;
            const bool hex = name.size() > 1 && name[1] == 'x';
            const std::string_view digits = name.substr(hex ? 2 : 1);
            if (digits.empty() || std::any_of(digits.begin(), digits.end(), [hex](const char d) {
                    return hex ? std::isxdigit(static_cast<unsigned char>(d)) == 0
                               : std::isdigit(static_cast<unsigned char>(d)) == 0;
                })) {
                return false;
            }
            const auto parsed =
                std::from_chars(digits.data(), digits.data() + digits.size(), code, hex ? 16 : 10);
            if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size() ||
                !is_xml_char(code)) {
                return false;
            }
            // Encode the code point as UTF-8.
            if (code < 0x80) {
                out.push_back(static_cast<char>(code));
            } else if (code < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
            } else if (code < 0x10000) {
                out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xF0 | (code >> 18)));
                out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
            }
        } else {
            return false; // undefined entity: no DTD support
        }
        i = semi;
    }
    return true;
}

void skip_xml_space(const std::string_view text, std::size_t& pos)
{
    while (pos < text.size() && is_space(text[pos])) {
        ++pos;
    }
}

std::optional<std::string_view> declaration_value(const std::string_view text, std::size_t& pos,
                                                  const std::string_view name)
{
    if (!text.substr(pos).starts_with(name)) {
        return std::nullopt;
    }
    pos += name.size();
    skip_xml_space(text, pos);
    if (pos == text.size() || text[pos++] != '=') {
        return std::nullopt;
    }
    skip_xml_space(text, pos);
    if (pos == text.size() || (text[pos] != '"' && text[pos] != '\'')) {
        return std::nullopt;
    }
    const auto quote = text[pos++];
    const auto end = text.find(quote, pos);
    if (end == std::string_view::npos) {
        return std::nullopt;
    }
    const auto value = text.substr(pos, end - pos);
    pos = end + 1;
    return value;
}

char ascii_lower(const char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

XmlError parse_declaration(const std::string_view text, std::size_t& pos, bool& declares_ascii)
{
    const auto start = pos;
    if (!text.substr(pos).starts_with("<?xml") || pos + 5 == text.size() ||
        (!is_space(text[pos + 5]) && text[pos + 5] != '?')) {
        return XmlError::kNone;
    }
    pos += 5;
    skip_xml_space(text, pos);
    if (pos == start + 5 || declaration_value(text, pos, "version") != "1.0") {
        return XmlError::kInvalid;
    }

    auto previous = pos;
    skip_xml_space(text, pos);
    std::string encoding;
    if (pos != previous && text.substr(pos).starts_with("encoding")) {
        const auto value = declaration_value(text, pos, "encoding");
        if (!value || value->empty() || !is_ascii_letter(value->front()) ||
            !std::all_of(value->begin() + 1, value->end(), [](const char c) {
                return is_ascii_letter(c) || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                       c == '-';
            })) {
            return XmlError::kInvalid;
        }
        encoding = *value;
        std::transform(encoding.begin(), encoding.end(), encoding.begin(), ascii_lower);
        previous = pos;
        skip_xml_space(text, pos);
    }
    if (pos != previous && text.substr(pos).starts_with("standalone")) {
        const auto value = declaration_value(text, pos, "standalone");
        if (value != "yes" && value != "no") {
            return XmlError::kInvalid;
        }
        skip_xml_space(text, pos);
    }
    if (!text.substr(pos).starts_with("?>")) {
        return XmlError::kInvalid;
    }
    pos += 2;
    declares_ascii = encoding == "us-ascii" || encoding == "ascii";
    if (!encoding.empty() && !declares_ascii && encoding != "utf-8" && encoding != "utf8") {
        return XmlError::kUnsupportedEncoding;
    }
    return XmlError::kNone;
}

XmlError check_encoding(std::span<const std::uint8_t> xml, std::size_t& begin)
{
    begin = 0;
    if (xml.size() >= 4 && xml[0] == 0x00 && xml[1] == 0x00 && xml[2] == 0x00 && xml[3] == '<') {
        return XmlError::kUnsupportedEncoding; // UTF-32BE without BOM
    }
    if (xml.size() >= 4 && xml[0] == 0x00 && xml[1] == 0x00 && xml[2] == 0xFE && xml[3] == 0xFF) {
        return XmlError::kUnsupportedEncoding; // UTF-32BE BOM
    }
    if (xml.size() >= 2 &&
        ((xml[0] == 0xFF && xml[1] == 0xFE) || (xml[0] == 0xFE && xml[1] == 0xFF) ||
         (xml[0] == '<' && xml[1] == 0x00) || (xml[0] == 0x00 && xml[1] == '<'))) {
        return XmlError::kUnsupportedEncoding; // UTF-16 or UTF-32LE
    }
    if (xml.size() >= 3 && xml[0] == 0xEF && xml[1] == 0xBB && xml[2] == 0xBF) {
        begin = 3;
    }
    const bool has_utf8_bom = begin == 3;
    const std::string_view text{reinterpret_cast<const char*>(xml.data()), xml.size()};
    bool declares_ascii = false;
    const auto declaration = parse_declaration(text, begin, declares_ascii);
    if (declaration != XmlError::kNone) {
        return declaration;
    }
    if (has_utf8_bom && declares_ascii) {
        // A UTF-8 BOM is itself a statement about the encoding; a declaration
        // naming ASCII contradicts it.
        return XmlError::kUnsupportedEncoding;
    }
    for (auto pos = begin; pos < text.size();) {
        const auto code = next_utf8(text, pos);
        if (!code || (declares_ascii && *code >= 0x80)) {
            return XmlError::kUnsupportedEncoding;
        }
        if (!is_xml_char(*code)) {
            return XmlError::kInvalid;
        }
    }
    return XmlError::kNone;
}

class XmlValidator {
  public:
    XmlValidator(std::span<const std::uint8_t> xml, const std::size_t begin)
        : xml_(xml), pos_(begin)
    {
        text_ = {reinterpret_cast<const char*>(xml_.data()), xml_.size()};
    }

    // Returns true when the document is well-formed; error() then carries the
    // verdict and result the target candidate.
    bool run(XmlScanResult& result)
    {
        if (!parse_prolog()) {
            return false;
        }
        if (!parse_root(result)) {
            return false;
        }
        return parse_epilog();
    }

    XmlError error() const
    {
        return error_;
    }

  private:
    void fail(const XmlError error = XmlError::kInvalid)
    {
        if (error_ == XmlError::kNone) {
            error_ = error;
        }
    }

    void skip_ws()
    {
        while (pos_ < text_.size() && is_space(text_[pos_])) {
            ++pos_;
        }
    }

    bool starts_with(const std::string_view token) const
    {
        return text_.substr(pos_, token.size()) == token;
    }

    bool parse_comment()
    {
        const auto end = text_.find("-->", pos_ + 4);
        if (end == std::string_view::npos) {
            fail();
            return false;
        }
        if (text_.find("--", pos_ + 4) < end) {
            fail(); // "--" inside a comment is not well-formed
            return false;
        }
        pos_ = end + 3;
        return true;
    }

    bool parse_pi()
    {
        const auto end = text_.find("?>", pos_ + 2);
        if (end == std::string_view::npos) {
            fail();
            return false;
        }
        auto target_end = pos_ + 2;
        const auto target = consume_name(text_, target_end, false);
        constexpr std::string_view reserved = "xml";
        const bool xml_target =
            std::equal(target.begin(), target.end(), reserved.begin(), reserved.end(),
                       [](char left, char right) { return ascii_lower(left) == right; });
        if (target.empty() || xml_target || (target_end < end && !is_space(text_[target_end]))) {
            fail();
            return false;
        }
        pos_ = end + 2;
        return true;
    }

    bool parse_cdata()
    {
        const auto end = text_.find("]]>", pos_ + 9);
        if (end == std::string_view::npos) {
            fail();
            return false;
        }
        pos_ = end + 3;
        return true;
    }

    // Text outside tags: every '&' must start a valid reference and "]]>" is
    // not allowed in character data.
    bool parse_text(const bool allow_non_space)
    {
        const std::size_t begin = pos_;
        while (pos_ < text_.size() && text_[pos_] != '<') {
            if (!allow_non_space && !is_space(text_[pos_])) {
                fail();
                return false;
            }
            if (text_[pos_] == '&') {
                const auto semi = text_.find(';', pos_ + 1);
                if (semi == std::string_view::npos) {
                    fail();
                    return false;
                }
                std::string decoded;
                if (!decode_references(text_.substr(pos_, semi - pos_ + 1), false, decoded)) {
                    fail();
                    return false;
                }
                pos_ = semi + 1;
                continue;
            }
            ++pos_;
        }
        if (text_.substr(begin, pos_ - begin).find("]]>") != std::string_view::npos) {
            fail();
            return false;
        }
        return true;
    }

    bool parse_prolog()
    {
        for (;;) {
            skip_ws();
            if (pos_ >= text_.size()) {
                fail(); // no root element
                return false;
            }
            if (starts_with("<!--")) {
                if (!parse_comment()) {
                    return false;
                }
                continue;
            }
            if (starts_with("<?")) {
                if (!parse_pi()) {
                    return false;
                }
                continue;
            }
            if (starts_with("<!")) {
                fail(); // DOCTYPE and other declarations are refused
                return false;
            }
            if (text_[pos_] != '<') {
                fail();
                return false;
            }
            return true; // the root start tag
        }
    }

    bool parse_epilog()
    {
        for (;;) {
            skip_ws();
            if (pos_ >= text_.size()) {
                return true;
            }
            if (starts_with("<!--")) {
                if (!parse_comment()) {
                    return false;
                }
                continue;
            }
            if (starts_with("<?")) {
                if (!parse_pi()) {
                    return false;
                }
                continue;
            }
            fail(); // anything but whitespace/comments/PIs after the root
            return false;
        }
    }

    bool parse_root(XmlScanResult& result)
    {
        std::vector<XmlElement> stack;
        bool saw_root = false;
        for (;;) {
            if (pos_ >= text_.size()) {
                fail(); // root never closed
                return false;
            }
            if (starts_with("<!--")) {
                if (!parse_comment()) {
                    return false;
                }
                continue;
            }
            if (starts_with("<?")) {
                if (!parse_pi()) {
                    return false;
                }
                continue;
            }
            if (starts_with("<![CDATA[")) {
                if (stack.empty()) {
                    fail();
                    return false;
                }
                if (!parse_cdata()) {
                    return false;
                }
                continue;
            }
            if (starts_with("<!")) {
                fail();
                return false;
            }
            if (starts_with("</")) {
                if (!parse_end_tag(stack)) {
                    return false;
                }
                if (stack.empty()) {
                    return true;
                }
                continue;
            }
            if (text_[pos_] != '<') {
                if (!parse_text(!stack.empty())) {
                    return false;
                }
                continue;
            }
            XmlElement element;
            bool self_closing = false;
            if (!parse_start_tag(stack, element, self_closing)) {
                return false;
            }
            if (!saw_root) {
                saw_root = true;
            } else if (stack.empty()) {
                fail(); // a second root element
                return false;
            }
            if (!check_target(result, stack, element)) {
                return false;
            }
            if (!self_closing) {
                if (stack.size() >= kMaxXmlDepth) {
                    fail();
                    return false;
                }
                stack.push_back(std::move(element));
            } else if (stack.empty()) {
                return true; // a self-closing root closed the document
            }
        }
    }

    bool parse_start_tag(const std::vector<XmlElement>& open, XmlElement& element,
                         bool& self_closing)
    {
        ++pos_; // past '<'
        element.qualified = consume_name(text_, pos_, true);
        if (!split_qname(element.qualified, element.prefix, element.local)) {
            fail();
            return false;
        }
        struct RawAttribute {
            std::string_view qname;
            XmlAttribute value;
        };
        std::vector<RawAttribute> raw_attributes;
        for (;;) {
            const bool had_space = pos_ < text_.size() && is_space(text_[pos_]);
            skip_ws();
            if (pos_ >= text_.size()) {
                fail();
                return false;
            }
            if (text_[pos_] == '>') {
                ++pos_;
                break;
            }
            if (text_[pos_] == '/') {
                if (pos_ + 1 >= text_.size() || text_[pos_ + 1] != '>') {
                    fail();
                    return false;
                }
                self_closing = true;
                pos_ += 2;
                break;
            }
            if (!had_space) {
                fail(); // attributes must be separated by whitespace
                return false;
            }
            RawAttribute raw;
            raw.qname = consume_name(text_, pos_, true);
            if (!split_qname(raw.qname, raw.value.prefix, raw.value.local)) {
                fail();
                return false;
            }
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != '=') {
                fail();
                return false;
            }
            ++pos_;
            skip_ws();
            if (pos_ >= text_.size() || (text_[pos_] != '"' && text_[pos_] != '\'')) {
                fail();
                return false;
            }
            raw.value.quote = text_[pos_];
            raw.value.value_begin = ++pos_;
            while (pos_ < text_.size() && text_[pos_] != raw.value.quote) {
                if (text_[pos_] == '<') {
                    fail(); // raw '<' is not allowed in an attribute value
                    return false;
                }
                ++pos_;
            }
            if (pos_ >= text_.size()) {
                fail();
                return false;
            }
            raw.value.value_end = pos_;
            const std::string_view value =
                text_.substr(raw.value.value_begin, raw.value.value_end - raw.value.value_begin);
            if (!decode_references(value, true, raw.value.decoded)) {
                fail();
                return false;
            }
            ++pos_; // past the closing quote
            raw_attributes.push_back(std::move(raw));
        }
        // First pass: collect the namespace declarations (they are in scope
        // for the element itself and its attributes, wherever they appear in
        // the tag).
        for (const auto& raw : raw_attributes) {
            const auto& attr = raw.value;
            if (raw.qname != "xmlns" && attr.prefix != "xmlns") {
                continue;
            }
            const auto prefix = attr.prefix.empty() ? std::string{} : attr.local;
            const auto& uri = attr.decoded;
            if (prefix == "xmlns" || uri == kXmlnsNamespace ||
                (prefix == "xml") != (uri == kXmlNamespace) || (!prefix.empty() && uri.empty()) ||
                std::any_of(element.ns_decls.begin(), element.ns_decls.end(),
                            [&prefix](const auto& decl) { return decl.first == prefix; })) {
                fail();
                return false;
            }
            element.ns_decls.emplace_back(prefix, uri);
        }
        // Second pass: resolve the element and attribute prefixes.
        element.uri = resolve_prefix(open, element, element.prefix);
        if (!element.prefix.empty() && element.uri.empty()) {
            fail(); // unbound prefix
            return false;
        }
        for (auto& raw : raw_attributes) {
            if (raw.qname == "xmlns" || raw.qname.starts_with("xmlns:")) {
                continue; // declarations are not attributes
            }
            auto attribute = std::move(raw.value);
            attribute.uri = attribute.prefix.empty()
                                ? std::string{}
                                : resolve_prefix(open, element, attribute.prefix);
            if (!attribute.prefix.empty() && attribute.uri.empty()) {
                fail(); // unbound prefix
                return false;
            }
            element.attributes.push_back(std::move(attribute));
        }
        // Expanded-name uniqueness: same local name and same namespace (or
        // both namespace-free) is a duplicate.
        for (std::size_t i = 0; i < element.attributes.size(); ++i) {
            for (std::size_t j = i + 1; j < element.attributes.size(); ++j) {
                if (element.attributes[i].local == element.attributes[j].local &&
                    element.attributes[i].uri == element.attributes[j].uri) {
                    fail();
                    return false;
                }
            }
        }
        return true;
    }

    bool parse_end_tag(std::vector<XmlElement>& stack)
    {
        const auto close = text_.find('>', pos_ + 2);
        if (close == std::string_view::npos) {
            fail();
            return false;
        }
        std::string_view name = text_.substr(pos_ + 2, close - (pos_ + 2));
        while (!name.empty() && is_space(name.back())) {
            name.remove_suffix(1);
        }
        if (stack.empty() || stack.back().qualified != name) {
            fail();
            return false;
        }
        stack.pop_back();
        pos_ = close + 1;
        return true;
    }

    // Path and value matching for the manifest target. The supported path is
    // assembly > trustInfo > security > requestedPrivileges >
    // requestedExecutionLevel. The manifest root may be v1/v2/v3; the
    // documented v2 manifest puts trustInfo+security in asm.v2 and
    // requestedPrivileges+requestedExecutionLevel in asm.v3, while uniform
    // v1/v2/v3 layouts keep one namespace throughout. The two groups must each
    // be a supported manifest namespace, and `level` must be unprefixed.
    bool check_target(XmlScanResult& result, const std::vector<XmlElement>& parents,
                      const XmlElement& element)
    {
        if (element.local != "requestedExecutionLevel" || parents.size() != 4) {
            return true;
        }
        const std::array<std::string_view, 4> path{"assembly", "trustInfo", "security",
                                                   "requestedPrivileges"};
        for (std::size_t i = 0; i < path.size(); ++i) {
            if (parents[i].local != path[i]) {
                return true; // a lookalike path: not the target
            }
        }
        if (!is_manifest_namespace(parents[0].uri) || !is_manifest_namespace(parents[1].uri) ||
            parents[1].uri != parents[2].uri || !is_manifest_namespace(parents[3].uri) ||
            parents[3].uri != element.uri) {
            return true;
        }
        const XmlAttribute* level = nullptr;
        for (const auto& attribute : element.attributes) {
            if (attribute.local != "level" || !attribute.prefix.empty()) {
                continue; // the execution level is an unprefixed attribute
            }
            if (level != nullptr) {
                fail(); // multiple level candidates
                return false;
            }
            level = &attribute;
        }
        if (level == nullptr) {
            return true;
        }
        ++result.candidates;
        if (result.candidates > 1) {
            fail(); // two target elements is ambiguous
            return false;
        }
        result.target.found = true;
        result.target.value_begin = level->value_begin;
        result.target.value_end = level->value_end;
        result.target.value_length = level->value_end - level->value_begin;
        result.target.quote = level->quote;
        result.target.decoded = level->decoded;
        return true;
    }

    // Resolves a prefix against the element's own declarations and then the
    // open scopes (the innermost declaration wins). An empty prefix resolves
    // the default namespace, which is what elements inherit.
    static std::string resolve_prefix(const std::vector<XmlElement>& open,
                                      const XmlElement& element, const std::string& prefix)
    {
        if (prefix == "xml") {
            return std::string{kXmlNamespace};
        }
        for (const auto& declaration : element.ns_decls) {
            if (declaration.first == prefix) {
                return declaration.second;
            }
        }
        for (auto it = open.rbegin(); it != open.rend(); ++it) {
            for (const auto& declaration : it->ns_decls) {
                if (declaration.first == prefix) {
                    return declaration.second;
                }
            }
        }
        return {};
    }

    std::span<const std::uint8_t> xml_;
    std::string_view text_;
    std::size_t pos_{};
    XmlError error_{XmlError::kNone};
};

// Validates the document and reports the target candidate.
std::expected<XmlScanResult, XmlError> scan_manifest(std::span<const std::uint8_t> xml)
{
    // RT_MANIFEST resources are commonly NUL-terminated (the resource compiler
    // writes the string plus its terminator). The NULs are not document text:
    // trim the trailing run so the real shape validates, while every offset
    // stays relative to the resource start.
    while (!xml.empty() && xml.back() == 0x00) {
        xml = xml.first(xml.size() - 1);
    }
    std::size_t begin = 0;
    if (xml.empty()) {
        return std::unexpected(XmlError::kInvalid);
    }
    const auto encoding = check_encoding(xml, begin);
    if (encoding != XmlError::kNone) {
        return std::unexpected(encoding);
    }
    XmlValidator validator(xml, begin);
    XmlScanResult result;
    if (!validator.run(result)) {
        return std::unexpected(validator.error());
    }
    return result;
}

// ---- staging -------------------------------------------------------------

std::string host_error_text(const std::filesystem::path& path, const std::error_code& ec)
{
    return std::format("{} ({})", path.string(), ec.message());
}

#ifdef _WIN32
std::string win32_error_text(const std::filesystem::path& path, const char* action,
                             const unsigned long code)
{
    return std::format("{}: {} (Win32 error {})", action, path.string(), code);
}
#else
std::string posix_error_text(const std::filesystem::path& path, const char* action, const int code)
{
    return std::format("{}: {} (errno {})", action, path.string(), code);
}
#endif

enum class CreateOutcome : std::uint8_t { kOk, kExists, kError };

// Creates the private per-run directory. Windows restricts the DACL to the
// owner (the temp root's ACL is not trusted); POSIX creates it 0700. The
// caller retries on a name collision and fails on any other error.
CreateOutcome create_private_directory(StagedCopy& staged, std::string& error)
{
    const auto& directory = staged.directory;
#ifdef _WIN32
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr) == 0) {
        error = win32_error_text(directory, "cannot build the private DACL", GetLastError());
        return CreateOutcome::kError;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const BOOL created = CreateDirectoryW(directory.c_str(), &attributes);
    const DWORD create_error = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (!created) {
        if (create_error == ERROR_ALREADY_EXISTS) {
            return CreateOutcome::kExists;
        }
        error = win32_error_text(directory, "cannot create", create_error);
        return CreateOutcome::kError;
    }

    // CreateDirectoryW applies the DACL atomically but cannot return a handle.
    // A parent with DELETE_CHILD can still replace the directory before this
    // open. From here through removal the handle denies delete-sharing.
    HANDLE handle = CreateFileW(directory.c_str(), DELETE | FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        // Ownership is not established, so the path may already name a
        // replacement: refuse without touching it. The leftover is reported.
        error = win32_error_text(directory, "cannot hold the staging directory", GetLastError());
        error += "; left in place: " + directory.string();
        return CreateOutcome::kError;
    }
    staged.directory_handle.reset(handle);
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof info)) {
        error = win32_error_text(directory, "cannot inspect the staging directory", GetLastError());
        return CreateOutcome::kError;
    }
    if ((info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
        FILE_ATTRIBUTE_DIRECTORY) {
        error = "staging directory changed before it could be held: " + directory.string();
        staged.directory_handle.reset();
        return CreateOutcome::kError;
    }
    DWORD volume_flags = 0;
    if (!GetVolumeInformationByHandleW(handle, nullptr, 0, nullptr, nullptr, &volume_flags, nullptr,
                                       0)) {
        error = win32_error_text(directory, "cannot inspect the staging volume", GetLastError());
        return CreateOutcome::kError;
    }
    if ((volume_flags & FILE_PERSISTENT_ACLS) == 0) {
        error = win32_error_text(directory, "staging volume does not support DACLs",
                                 ERROR_NOT_SUPPORTED);
        return CreateOutcome::kError;
    }
    return CreateOutcome::kOk;
#else
    if (::mkdir(directory.c_str(), 0700) != 0) {
        if (errno == EEXIST) {
            return CreateOutcome::kExists;
        }
        error = posix_error_text(directory, "cannot create", errno);
        return CreateOutcome::kError;
    }
    return CreateOutcome::kOk;
#endif
}

// Writes the bytes through an exclusively created handle. The handle stays
// the only writer: nothing reopens the path between creation and the close
// check.
bool write_exclusive_file(const std::filesystem::path& path,
                          const std::span<const std::uint8_t> bytes, std::string& error)
{
#ifdef _WIN32
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = win32_error_text(path, "cannot create", GetLastError());
        return false;
    }
    std::size_t written = 0;
    while (written < bytes.size()) {
        const auto chunk =
            static_cast<DWORD>((std::min<std::size_t>)(bytes.size() - written, 1u << 20));
        DWORD got = 0;
        if (WriteFile(handle, bytes.data() + written, chunk, &got, nullptr) == 0) {
            error = win32_error_text(path, "cannot write", GetLastError());
            CloseHandle(handle);
            return false;
        }
        if (got == 0) {
            error = "zero-byte staging write: " + path.string();
            CloseHandle(handle);
            return false;
        }
        written += got;
    }
    if (CloseHandle(handle) == 0) {
        error = win32_error_text(path, "cannot close", GetLastError());
        return false;
    }
    return true;
#else
    const int descriptor = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) {
        error = posix_error_text(path, "cannot create", errno);
        return false;
    }
    std::size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t got = ::write(descriptor, bytes.data() + written, bytes.size() - written);
        if (got < 0) {
            error = posix_error_text(path, "cannot write", errno);
            ::close(descriptor);
            return false;
        }
        if (got == 0) {
            error = "zero-byte staging write: " + path.string();
            ::close(descriptor);
            return false;
        }
        written += static_cast<std::size_t>(got);
    }
    if (::close(descriptor) != 0) {
        error = posix_error_text(path, "cannot close", errno);
        return false;
    }
    return true;
#endif
}

// Publishes the completed copy under the final name with a no-replace
// operation: a destination that appeared in the meantime is a failure, never
// an overwrite.
bool publish_no_replace(const std::filesystem::path& source, const std::filesystem::path& target,
                        std::string& error)
{
#ifdef _WIN32
    // Win32 refuses a handful of characters in a file name on every volume;
    // deciding that here keeps the verdict independent of any scanner hold on
    // the written copy (MoveFileEx would otherwise report the sharing
    // violation first and only then the name).
    for (const wchar_t character : target.filename().native()) {
        if (character < 0x20 || character == L'<' || character == L'>' || character == L':' ||
            character == L'"' || character == L'|' || character == L'?' || character == L'*') {
            error = win32_error_text(target, "cannot publish", ERROR_INVALID_NAME);
            return false;
        }
    }
    // A freshly written image is regularly held open by on-access scanners
    // (real-time protection keeps the handle through its cloud lookup), and
    // MoveFileExW answers ERROR_SHARING_VIOLATION while that happens. The
    // hold is bounded by the scanner, not by us, so the window is generous;
    // every other answer (an existing destination, a missing directory) is
    // final on the first call.
    constexpr int kPublishAttempts = 3000;
    constexpr auto kPublishRetryDelay = std::chrono::milliseconds(10);
    DWORD last_code = ERROR_SUCCESS;
    for (int attempt = 0; attempt < kPublishAttempts; ++attempt) {
        if (MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH) != 0) {
            return true;
        }
        last_code = GetLastError();
        if (last_code != ERROR_SHARING_VIOLATION) {
            break;
        }
        std::this_thread::sleep_for(kPublishRetryDelay);
    }
    error = win32_error_text(target, "cannot publish", last_code);
    return false;
#else
    if (::link(source.c_str(), target.c_str()) != 0) {
        error = posix_error_text(target, "cannot publish", errno);
        return false;
    }
    if (::unlink(source.c_str()) != 0) {
        error = posix_error_text(source, "cannot unlink after publication", errno);
        return false;
    }
    return true;
#endif
}

void remove_staged_tree(StagedCopy& staged, std::string& detail)
{
    if (const auto failure = remove_staged_copy(staged); failure.has_value()) {
        detail += "; cleanup failed: " + *failure;
    }
}

} // namespace

std::string_view manifest_error_message(const ManifestError error)
{
    switch (error) {
    case ManifestError::kInvalidDirectory:
        return "manifest-invalid-directory";
    case ManifestError::kTruncated:
        return "manifest-truncated";
    case ManifestError::kOutOfBounds:
        return "manifest-out-of-bounds";
    case ManifestError::kUnsupportedEncoding:
        return "manifest-unsupported-encoding";
    case ManifestError::kInvalidXml:
        return "manifest-invalid-xml";
    case ManifestError::kMultipleEntries:
        return "manifest-multiple-entries";
    }
    return "manifest-invalid-directory";
}

std::expected<std::optional<ManifestPatch>, ManifestError>
neutralize_require_administrator(const std::span<const std::uint8_t> file_bytes)
{
    const auto span = locate_manifest(file_bytes);
    if (!span.has_value()) {
        return std::unexpected(span.error());
    }
    if (!span->has_value()) {
        return std::optional<ManifestPatch>{}; // no manifest / no ID 1: pass through
    }
    const ManifestSpan& xml = **span;
    const auto xml_bytes = file_bytes.subspan(static_cast<std::size_t>(xml.offset), xml.length);
    const auto scan = scan_manifest(xml_bytes);
    if (!scan.has_value()) {
        return std::unexpected(scan.error() == XmlError::kUnsupportedEncoding
                                   ? ManifestError::kUnsupportedEncoding
                                   : ManifestError::kInvalidXml);
    }
    if (scan->candidates == 0 || !scan->target.found) {
        return std::optional<ManifestPatch>{}; // no target attribute: pass through
    }
    if (scan->target.decoded != kRequireAdministrator) {
        return std::optional<ManifestPatch>{}; // another level: pass through
    }
    const std::size_t raw_length = scan->target.value_length;
    if (raw_length < kAsInvoker.size()) {
        return std::unexpected(ManifestError::kInvalidXml);
    }
    ManifestPatch patch;
    patch.bytes.assign(file_bytes.begin(), file_bytes.end());
    patch.xml_offset = xml.offset;
    patch.xml_length = xml.length;
    patch.old_value_length = raw_length;
    patch.new_value_length = kAsInvoker.size();
    patch.padding_bytes = raw_length - kAsInvoker.size();
    const std::size_t value_at = static_cast<std::size_t>(xml.offset) + scan->target.value_begin;
    patch.value_offset = value_at;
    std::memcpy(patch.bytes.data() + value_at, kAsInvoker.data(), kAsInvoker.size());
    patch.bytes[value_at + kAsInvoker.size()] = static_cast<std::uint8_t>(scan->target.quote);
    const auto fill_begin = static_cast<std::ptrdiff_t>(value_at + kAsInvoker.size() + 1);
    std::fill(patch.bytes.begin() + fill_begin,
              patch.bytes.begin() + fill_begin + static_cast<std::ptrdiff_t>(patch.padding_bytes),
              std::uint8_t{' '});
    // Re-validate the patched manifest: same span, now asInvoker, still
    // well-formed and no longer a target. A failure here is a rewrite bug and
    // surfaces as the same named verdict rather than a half-patch.
    const auto patched_xml =
        std::span<const std::uint8_t>(patch.bytes.data() + patch.xml_offset, patch.xml_length);
    const auto rescanned = scan_manifest(patched_xml);
    if (!rescanned.has_value() || rescanned->candidates != 1 || !rescanned->target.found ||
        rescanned->target.decoded != kAsInvoker) {
        return std::unexpected(ManifestError::kInvalidXml);
    }
    return std::optional<ManifestPatch>{std::move(patch)};
}

std::expected<StagedCopy, std::string> stage_sample_copy(const std::span<const std::uint8_t> bytes,
                                                         const std::filesystem::path& sample_path,
                                                         const StageOverrides& overrides,
                                                         const std::filesystem::path& temp_root)
{
    std::error_code ec;
    std::filesystem::path root = temp_root;
    if (root.empty()) {
        root = std::filesystem::temp_directory_path(ec);
        if (ec) {
            return std::unexpected("stage failed: cannot resolve the temp directory (" +
                                   ec.message() + ")");
        }
    }
    StagedCopy staged;
    staged.directory = overrides.directory;
    if (staged.directory.empty()) {
        thread_local std::mt19937_64 generator{std::random_device{}()};
        std::string last_error = "cannot create a private directory under " + root.string();
        for (int attempt = 0; attempt < 32; ++attempt) {
            char name[48] = {};
            std::snprintf(name, sizeof name, "sheller_stage_%llx",
                          static_cast<unsigned long long>(generator()));
            staged.directory = root / name;
            std::string error;
            const auto outcome = create_private_directory(staged, error);
            if (outcome == CreateOutcome::kOk) {
                break;
            }
            if (outcome == CreateOutcome::kError) {
                if (staged.directory_handle) {
                    remove_staged_tree(staged, error);
                }
                last_error = std::move(error);
            } else {
                last_error = "cannot create " + staged.directory.string() + " (already exists)";
            }
            staged.directory.clear();
            if (outcome == CreateOutcome::kError) {
                break;
            }
        }
        if (staged.directory.empty()) {
            return std::unexpected("stage failed: " + last_error);
        }
    } else {
        std::string error;
        const auto outcome = create_private_directory(staged, error);
        if (outcome == CreateOutcome::kExists) {
            return std::unexpected("stage failed: cannot create " + staged.directory.string() +
                                   " (already exists)");
        }
        if (outcome != CreateOutcome::kOk) {
            if (staged.directory_handle) {
                remove_staged_tree(staged, error);
            }
            return std::unexpected("stage failed: " + error);
        }
    }

    std::string temp_name = overrides.temp_name;
    if (temp_name.empty()) {
        thread_local std::mt19937_64 generator{std::random_device{}()};
        char name[48] = {};
        std::snprintf(name, sizeof name, "stage_%llx.tmp",
                      static_cast<unsigned long long>(generator()));
        temp_name = name;
    }
    const auto temp_path = staged.directory / temp_name;
    std::string detail = "stage failed";
    {
        std::string write_error;
        if (!write_exclusive_file(temp_path, bytes, write_error)) {
            detail += ": " + write_error;
            remove_staged_tree(staged, detail);
            return std::unexpected(detail);
        }
    }
    const auto published = staged.directory / sample_path.filename();
    if (published.filename().empty()) {
        detail += ": the sample path carries no file name";
        remove_staged_tree(staged, detail);
        return std::unexpected(detail);
    }
    std::string publish_error;
    if (!publish_no_replace(temp_path, published, publish_error)) {
        detail += ": " + publish_error;
        remove_staged_tree(staged, detail);
        return std::unexpected(detail);
    }
    staged.file = published;
    return staged;
}

void StagedCopy::CloseDirectory::operator()(void* handle) const noexcept
{
#ifdef _WIN32
    CloseHandle(handle);
#else
    static_cast<void>(handle);
#endif
}

std::optional<std::string> remove_staged_copy(StagedCopy& staged)
{
#ifdef _WIN32
    if (staged.directory_handle) {
        std::string last_error;
        // Keep the directory pinned while removing the contents and marking
        // the held directory itself for deletion. Closing first would leave
        // a path replacement window during cleanup.
        for (int attempt = 0; attempt < 100; ++attempt) {
            std::error_code ec;
            std::filesystem::directory_iterator entry(staged.directory, ec);
            const std::filesystem::directory_iterator end;
            while (!ec && entry != end) {
                const auto& child = entry->path();
                std::filesystem::remove_all(child, ec);
                if (!ec) {
                    entry.increment(ec);
                }
            }
            if (ec) {
                last_error = host_error_text(staged.directory, ec);
            } else {
                FILE_DISPOSITION_INFO disposition{TRUE};
                if (SetFileInformationByHandle(staged.directory_handle.get(), FileDispositionInfo,
                                               &disposition, sizeof disposition)) {
                    staged.directory_handle.reset();
                    return std::nullopt;
                }
                last_error = win32_error_text(staged.directory, "cannot remove", GetLastError());
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return last_error;
    }
#endif
    return remove_staged_copy(staged.directory);
}

std::optional<std::string> remove_staged_copy(const std::filesystem::path& directory)
{
    if (directory.empty()) {
        return std::nullopt;
    }
    std::error_code last_error;
    // The spawned process may still hold the image mapped for a moment:
    // retry while the kernel releases the last handle.
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::error_code remove_ec;
        std::filesystem::remove_all(directory, remove_ec);
        if (remove_ec) {
            last_error = remove_ec;
        }
        std::error_code exists_ec;
        const bool still_present = std::filesystem::exists(directory, exists_ec);
        if (!still_present && !exists_ec) {
            return std::nullopt;
        }
        if (exists_ec) {
            last_error = exists_ec;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (last_error) {
        return host_error_text(directory, last_error);
    }
    return std::format("{} (still present after 100 attempts)", directory.string());
}

} // namespace sheller::capture
