#include "manifest.h"

#include "pe_headers.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <format>
#include <fstream>
#include <random>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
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
// Bound the directory walk: real images stay far below this depth.
constexpr int kMaxResourceDepth = 8;
// Bound the XML nesting so a hostile manifest cannot grow the stack.
constexpr std::size_t kMaxXmlDepth = 64;

constexpr std::string_view kRequireAdministrator = "requireAdministrator";
constexpr std::string_view kAsInvoker = "asInvoker";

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

// The PE facts the walk needs: where the section table is and how the
// resource data directory is declared. A file whose headers do not parse is
// not a standard PE - the caller treats that as "no manifest".
struct PeLayout {
    bool valid{};
    bool pe32plus{};
    std::size_t section_table{};
    std::uint16_t section_count{};
    std::uint32_t headers_size{};
    std::uint32_t resource_rva{};
    std::uint32_t resource_size{};
};

PeLayout parse_layout(std::span<const std::uint8_t> file)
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
    if (e_lfanew + sizeof(NtHeaders64) > file.size()) {
        return layout;
    }
    const auto& nt = *reinterpret_cast<const NtHeaders64*>(file.data() + e_lfanew);
    if (nt.signature != kPeSignature) {
        return layout;
    }
    const std::size_t optional_size = nt.file_header.size_of_optional_header;
    const std::size_t section_table = e_lfanew + 24 + optional_size;
    if (optional_size < 96 || section_table > file.size()) {
        return layout;
    }
    if (nt.optional_header.magic == kPe32PlusMagic) {
        layout.pe32plus = true;
        layout.headers_size = nt.optional_header.size_of_headers;
        if (nt.optional_header.number_of_rva_and_sizes <= kResourceDirectoryIndex) {
            layout.valid = true; // parsed, but declares no resource directory
            return layout;
        }
        const auto& directory = nt.optional_header.data_directory[kResourceDirectoryIndex];
        layout.resource_rva = directory.virtual_address;
        layout.resource_size = directory.size;
    } else if (nt.optional_header.magic == kPe32Magic) {
        if (e_lfanew + sizeof(NtHeaders32) > file.size()) {
            return layout;
        }
        const auto& nt32 = *reinterpret_cast<const NtHeaders32*>(file.data() + e_lfanew);
        layout.pe32plus = false;
        layout.headers_size = nt32.optional_header.size_of_headers;
        if (nt32.optional_header.number_of_rva_and_sizes <= kResourceDirectoryIndex) {
            layout.valid = true;
            return layout;
        }
        const auto& directory = nt32.optional_header.data_directory[kResourceDirectoryIndex];
        layout.resource_rva = directory.virtual_address;
        layout.resource_size = directory.size;
    } else {
        return layout;
    }
    layout.section_table = section_table;
    layout.section_count = nt.file_header.number_of_sections;
    // The section table itself must be fully inside the file; otherwise the
    // layout cannot be trusted to map anything.
    if (section_table + static_cast<std::size_t>(layout.section_count) * 40 > file.size()) {
        return layout;
    }
    layout.valid = true;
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

// Maps [rva, rva + length) onto a file offset, requiring the whole span
// inside one section's file-backed extent (the virtual zero-fill tail does
// not count) and inside the actual file.
MapError map_rva(std::span<const std::uint8_t> file, const PeLayout& layout,
                 const std::uint32_t rva, const std::uint32_t length, std::size_t& offset)
{
    if (length == 0) {
        return MapError::kOutOfBounds;
    }
    const std::uint64_t end = static_cast<std::uint64_t>(rva) + length - 1;
    if (end > 0xFFFFFFFFULL) {
        return MapError::kOutOfBounds;
    }
    if (rva < layout.headers_size) {
        if (end >= layout.headers_size) {
            return MapError::kOutOfBounds;
        }
        offset = rva;
        return offset + length <= file.size() ? MapError::kNone : MapError::kTruncated;
    }
    for (std::uint16_t i = 0; i < layout.section_count; ++i) {
        const auto section = section_at(file, layout, i);
        const std::uint64_t span = (std::min)(section.virtual_size, section.raw_size);
        if (rva < section.virtual_address ||
            rva >= static_cast<std::uint64_t>(section.virtual_address) + span) {
            continue;
        }
        // The whole declared span must stay inside the file-backed extent.
        if (end >= static_cast<std::uint64_t>(section.virtual_address) + span) {
            return MapError::kOutOfBounds;
        }
        const std::uint64_t delta = rva - section.virtual_address;
        const std::uint64_t file_offset = static_cast<std::uint64_t>(section.raw_ptr) + delta;
        if (delta + length > section.raw_size) {
            return MapError::kOutOfBounds;
        }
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

// One resource directory entry after the high-bit flags are peeled off.
struct ResourceEntry {
    std::uint32_t id{};     // the numeric ID (named entries surface as 0)
    std::uint32_t offset{}; // relative to the resource base
    bool named{};
    bool directory{};
};

// Reads a resource directory's header plus entries. Every byte is resolved
// through the declared resource directory first (out of bounds) and then the
// actual file (truncated).
bool read_resource_directory(std::span<const std::uint8_t> file, const PeLayout& layout,
                             const std::uint32_t directory_offset, std::vector<ResourceEntry>& out,
                             ManifestError& error)
{
    out.clear();
    const std::uint32_t resource_base = layout.resource_rva;
    // The directory node must lie inside the declared resource directory.
    if (directory_offset > layout.resource_size ||
        layout.resource_size - directory_offset < kResourceDirHeaderBytes) {
        error = ManifestError::kOutOfBounds;
        return false;
    }
    const std::uint64_t node_rva = static_cast<std::uint64_t>(resource_base) + directory_offset;
    if (node_rva > 0xFFFFFFFFULL) {
        error = ManifestError::kOutOfBounds;
        return false;
    }
    std::size_t node_offset = 0;
    if (const auto mapped = map_rva(file, layout, static_cast<std::uint32_t>(node_rva),
                                    kResourceDirHeaderBytes, node_offset);
        mapped != MapError::kNone) {
        error = manifest_error_for(mapped);
        return false;
    }
    const std::uint32_t named = read_u16(file.data(), node_offset + 12);
    const std::uint32_t ids = read_u16(file.data(), node_offset + 14);
    const std::uint64_t count = static_cast<std::uint64_t>(named) + ids;
    if (count == 0) {
        return true; // an empty directory is structurally valid (no entry)
    }
    const std::uint64_t table_bytes = count * kResourceEntryBytes;
    if (directory_offset + kResourceDirHeaderBytes + table_bytes > layout.resource_size) {
        error = ManifestError::kOutOfBounds;
        return false;
    }
    std::size_t table_offset = 0;
    if (const auto mapped =
            map_rva(file, layout, static_cast<std::uint32_t>(node_rva + kResourceDirHeaderBytes),
                    static_cast<std::uint32_t>(table_bytes), table_offset);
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
        entry.id = entry.named ? 0 : name_field;
        entry.directory = (offset_field & 0x80000000U) != 0;
        entry.offset = offset_field & 0x7FFFFFFFU;
        out.push_back(entry);
    }
    return true;
}

// The location the resource walk produces: the manifest XML's file span.
struct ManifestSpan {
    std::uint64_t offset{};
    std::uint32_t length{};
};

std::expected<std::optional<ManifestSpan>, ManifestError>
locate_manifest(std::span<const std::uint8_t> file)
{
    const auto layout = parse_layout(file);
    if (!layout.valid || layout.resource_rva == 0 || layout.resource_size == 0) {
        return std::optional<ManifestSpan>{}; // no resource directory: pass through
    }
    // The root node itself: declared size covers the header, actual file may
    // cut it short.
    if (layout.resource_size < kResourceDirHeaderBytes) {
        return std::unexpected(ManifestError::kOutOfBounds);
    }
    std::vector<ResourceEntry> type_entries;
    ManifestError error = ManifestError::kInvalidDirectory;
    if (!read_resource_directory(file, layout, 0, type_entries, error)) {
        return std::unexpected(error);
    }
    const auto type_entry =
        std::find_if(type_entries.begin(), type_entries.end(), [](const ResourceEntry& entry) {
            return !entry.named && entry.id == kManifestTypeId;
        });
    if (type_entry == type_entries.end()) {
        return std::optional<ManifestSpan>{}; // no RT_MANIFEST: pass through
    }
    if (!type_entry->directory) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    std::vector<ResourceEntry> name_entries;
    if (!read_resource_directory(file, layout, type_entry->offset, name_entries, error)) {
        return std::unexpected(error);
    }
    const auto name_entry =
        std::find_if(name_entries.begin(), name_entries.end(), [](const ResourceEntry& entry) {
            return !entry.named && entry.id == kManifestNameId;
        });
    if (name_entry == name_entries.end()) {
        return std::optional<ManifestSpan>{}; // no numeric ID 1: pass through
    }
    if (!name_entry->directory) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    std::vector<ResourceEntry> language_entries;
    if (!read_resource_directory(file, layout, name_entry->offset, language_entries, error)) {
        return std::unexpected(error);
    }
    if (language_entries.empty()) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    if (language_entries.size() != 1) {
        // Decided before any manifest body is parsed: the language choice is
        // not ours to make and equal/hybrid levels get the same verdict.
        return std::unexpected(ManifestError::kMultipleEntries);
    }
    const auto& data_entry = language_entries.front();
    if (data_entry.directory) {
        return std::unexpected(ManifestError::kInvalidDirectory);
    }
    if (data_entry.offset > layout.resource_size ||
        layout.resource_size - data_entry.offset < kResourceDataEntryBytes) {
        return std::unexpected(ManifestError::kOutOfBounds);
    }
    const std::uint64_t data_entry_rva =
        static_cast<std::uint64_t>(layout.resource_rva) + data_entry.offset;
    if (data_entry_rva > 0xFFFFFFFFULL) {
        return std::unexpected(ManifestError::kOutOfBounds);
    }
    std::size_t data_entry_offset = 0;
    if (const auto mapped = map_rva(file, layout, static_cast<std::uint32_t>(data_entry_rva),
                                    kResourceDataEntryBytes, data_entry_offset);
        mapped != MapError::kNone) {
        return std::unexpected(manifest_error_for(mapped));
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

// ---- minimal XML scan -----------------------------------------------------
//
// Not a general XML parser: it validates the manifest subset the requirement
// names (well-formed tags, quoted attributes, comments/PIs/CDATA) and locates
// the requestedExecutionLevel attribute by local element names, so a
// namespace prefix never hides the target.

enum class XmlError : std::uint8_t { kNone, kUnsupportedEncoding, kInvalid };

struct XmlAttribute {
    std::string_view name; // qualified, as written
    std::string_view value;
    std::size_t value_begin{}; // XML-relative, inside the quotes
    std::size_t value_end{};   // the closing quote position
    char quote{};
};

struct XmlElement {
    std::string_view qualified_name;
    std::string_view local_name;
    std::vector<XmlAttribute> attributes;
    bool self_closing{};
};

struct XmlCandidate {
    bool found{};
    std::size_t value_begin{};
    std::size_t value_end{};
    std::size_t value_length{};
    char quote{};
    std::string_view value{};
};

struct XmlScanResult {
    std::size_t candidates{};
    XmlCandidate target{}; // filled only for a requireAdministrator value
};

std::string_view local_name_of(const std::string_view qualified)
{
    const auto colon = qualified.rfind(':');
    return colon == std::string_view::npos ? qualified : qualified.substr(colon + 1);
}

bool is_space(const char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool is_name_start(const char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == ':';
}

bool is_name_char(const char c)
{
    return is_name_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

// The manifest must be ASCII/UTF-8. UTF-16 (BOM or the '<' NUL pattern) and a
// declaration naming any other encoding are refused; the PE resource
// CodePage field is not consulted (it does not describe the XML encoding).
XmlError check_encoding(std::span<const std::uint8_t> xml)
{
    std::size_t begin = 0;
    if (xml.size() >= 2 &&
        ((xml[0] == 0xFF && xml[1] == 0xFE) || (xml[0] == 0xFE && xml[1] == 0xFF))) {
        return XmlError::kUnsupportedEncoding;
    }
    if (xml.size() >= 3 && xml[0] == 0xEF && xml[1] == 0xBB && xml[2] == 0xBF) {
        begin = 3; // UTF-8 BOM: allowed
    }
    // UTF-16/32 without a BOM shows a NUL inside the first tag's bytes.
    const std::size_t probe = (std::min)(xml.size(), begin + 32);
    for (std::size_t i = begin; i < probe; ++i) {
        if (xml[i] == 0x00) {
            return XmlError::kUnsupportedEncoding;
        }
    }
    // Validate the byte stream as UTF-8 (a NUL-free ASCII subset is trivially
    // valid). Invalid sequences are an unsupported encoding, not malformed
    // XML.
    for (std::size_t i = begin; i < xml.size();) {
        const auto byte = xml[i];
        if (byte < 0x80) {
            ++i;
            continue;
        }
        std::size_t extra = 0;
        std::uint32_t code_point = 0;
        if ((byte & 0xE0) == 0xC0) {
            extra = 1;
            code_point = byte & 0x1Fu;
        } else if ((byte & 0xF0) == 0xE0) {
            extra = 2;
            code_point = byte & 0x0Fu;
        } else if ((byte & 0xF8) == 0xF0) {
            extra = 3;
            code_point = byte & 0x07u;
        } else {
            return XmlError::kUnsupportedEncoding;
        }
        if (i + extra >= xml.size()) {
            return XmlError::kUnsupportedEncoding;
        }
        for (std::size_t k = 1; k <= extra; ++k) {
            if ((xml[i + k] & 0xC0) != 0x80) {
                return XmlError::kUnsupportedEncoding;
            }
            code_point = (code_point << 6) | (xml[i + k] & 0x3Fu);
        }
        const bool overlong = (extra == 1 && code_point < 0x80) ||
                              (extra == 2 && code_point < 0x800) ||
                              (extra == 3 && code_point < 0x10000);
        if (overlong || code_point > 0x10FFFF || (code_point >= 0xD800 && code_point <= 0xDFFF)) {
            return XmlError::kUnsupportedEncoding;
        }
        i += extra + 1;
    }
    // XML declaration encoding, when present.
    std::string_view text{reinterpret_cast<const char*>(xml.data()) + begin, xml.size() - begin};
    if (text.starts_with("<?xml")) {
        const auto end = text.find("?>", 5);
        if (end == std::string_view::npos) {
            return XmlError::kInvalid;
        }
        const auto declaration = text.substr(0, end);
        const auto at = declaration.find("encoding");
        if (at != std::string_view::npos) {
            auto rest = declaration.substr(at + 8);
            const auto equal = rest.find('=');
            if (equal == std::string_view::npos) {
                return XmlError::kInvalid;
            }
            rest = rest.substr(equal + 1);
            const auto quote_at = rest.find_first_not_of(" \t\r\n");
            if (quote_at == std::string_view::npos ||
                (rest[quote_at] != '"' && rest[quote_at] != '\'')) {
                return XmlError::kInvalid;
            }
            const char quote = rest[quote_at];
            const auto close = rest.find(quote, quote_at + 1);
            if (close == std::string_view::npos) {
                return XmlError::kInvalid;
            }
            std::string encoding{rest.substr(quote_at + 1, close - quote_at - 1)};
            for (auto& c : encoding) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            if (encoding != "utf-8" && encoding != "utf8" && encoding != "us-ascii" &&
                encoding != "ascii") {
                return XmlError::kUnsupportedEncoding;
            }
        }
    }
    return XmlError::kNone;
}

class XmlScanner {
  public:
    XmlScanner(std::span<const std::uint8_t> xml, const std::size_t begin) : xml_(xml), pos_(begin)
    {
        text_ = {reinterpret_cast<const char*>(xml_.data()), xml_.size()};
    }

    XmlScanResult run()
    {
        XmlScanResult result;
        std::vector<XmlElement> stack;
        bool saw_root = false;
        bool finished = false;
        while (pos_ < text_.size()) {
            if (text_[pos_] != '<') {
                if (!saw_root) {
                    // Only whitespace may precede the root element.
                    if (!is_space(text_[pos_])) {
                        fail();
                        return result;
                    }
                    ++pos_;
                    continue;
                }
                ++pos_;
                continue;
            }
            if (!parse_markup(stack, saw_root, finished, result)) {
                return result;
            }
        }
        if (!stack.empty() || !saw_root) {
            fail();
        }
        return result;
    }

    bool ok() const
    {
        return error_ == XmlError::kNone;
    }
    XmlError error() const
    {
        return error_;
    }

  private:
    void fail()
    {
        if (error_ == XmlError::kNone) {
            error_ = XmlError::kInvalid;
        }
    }

    bool parse_markup(std::vector<XmlElement>& stack, bool& saw_root, bool& finished,
                      XmlScanResult& result)
    {
        if (finished) {
            return true; // trailing bytes after the root are tolerated
        }
        if (text_.substr(pos_, 4) == "<!--") {
            const auto end = text_.find("-->", pos_ + 4);
            if (end == std::string_view::npos) {
                fail();
                return false;
            }
            pos_ = end + 3;
            return true;
        }
        if (text_.substr(pos_, 9) == "<![CDATA[") {
            if (!saw_root) {
                fail();
                return false;
            }
            const auto end = text_.find("]]>", pos_ + 9);
            if (end == std::string_view::npos) {
                fail();
                return false;
            }
            pos_ = end + 3;
            return true;
        }
        if (text_.substr(pos_, 2) == "<?") {
            const auto end = text_.find("?>", pos_ + 2);
            if (end == std::string_view::npos) {
                fail();
                return false;
            }
            pos_ = end + 2;
            return true;
        }
        if (text_.substr(pos_, 2) == "<!") {
            // DOCTYPE and friends: skip to the closing '>' honoring quotes.
            char quote = 0;
            for (std::size_t i = pos_ + 2; i < text_.size(); ++i) {
                const char c = text_[i];
                if (quote != 0) {
                    if (c == quote) {
                        quote = 0;
                    }
                } else if (c == '"' || c == '\'') {
                    quote = c;
                } else if (c == '>') {
                    pos_ = i + 1;
                    return true;
                }
            }
            fail();
            return false;
        }
        if (text_.substr(pos_, 2) == "</") {
            const auto close = text_.find('>', pos_ + 2);
            if (close == std::string_view::npos) {
                fail();
                return false;
            }
            std::string_view name = text_.substr(pos_ + 2, close - (pos_ + 2));
            while (!name.empty() && is_space(name.back())) {
                name.remove_suffix(1);
            }
            if (stack.empty() || stack.back().qualified_name != name) {
                fail();
                return false;
            }
            stack.pop_back();
            pos_ = close + 1;
            if (stack.empty()) {
                finished = true;
            }
            return true;
        }

        // Start tag.
        XmlElement element;
        std::size_t i = pos_ + 1;
        const std::size_t name_begin = i;
        if (i >= text_.size() || !is_name_start(text_[i])) {
            fail();
            return false;
        }
        while (i < text_.size() && is_name_char(text_[i])) {
            ++i;
        }
        element.qualified_name = text_.substr(name_begin, i - name_begin);
        element.local_name = local_name_of(element.qualified_name);
        if (element.local_name.empty()) {
            fail();
            return false;
        }
        while (true) {
            while (i < text_.size() && is_space(text_[i])) {
                ++i;
            }
            if (i >= text_.size()) {
                fail();
                return false;
            }
            if (text_[i] == '>') {
                ++i;
                break;
            }
            if (text_[i] == '/') {
                if (i + 1 >= text_.size() || text_[i + 1] != '>') {
                    fail();
                    return false;
                }
                element.self_closing = true;
                i += 2;
                break;
            }
            // Attribute name.
            const std::size_t attribute_name_begin = i;
            if (!is_name_start(text_[i])) {
                fail();
                return false;
            }
            while (i < text_.size() && is_name_char(text_[i])) {
                ++i;
            }
            XmlAttribute attribute;
            attribute.name = text_.substr(attribute_name_begin, i - attribute_name_begin);
            while (i < text_.size() && is_space(text_[i])) {
                ++i;
            }
            if (i >= text_.size() || text_[i] != '=') {
                fail();
                return false;
            }
            ++i;
            while (i < text_.size() && is_space(text_[i])) {
                ++i;
            }
            if (i >= text_.size() || (text_[i] != '"' && text_[i] != '\'')) {
                fail();
                return false;
            }
            attribute.quote = text_[i];
            attribute.value_begin = i + 1;
            const auto value_end = text_.find(attribute.quote, attribute.value_begin);
            if (value_end == std::string_view::npos) {
                fail();
                return false;
            }
            attribute.value_end = value_end;
            attribute.value =
                text_.substr(attribute.value_begin, value_end - attribute.value_begin);
            for (const auto& existing : element.attributes) {
                if (existing.name == attribute.name) {
                    fail(); // duplicate attribute: not well-formed
                    return false;
                }
            }
            element.attributes.push_back(attribute);
            i = value_end + 1;
        }

        if (!saw_root) {
            saw_root = true;
        } else if (stack.empty()) {
            fail(); // a second root element
            return false;
        }
        // Path check before the element joins the stack, so the ancestry is
        // the enclosing chain (parent = requestedPrivileges) for both the
        // start-tag and self-closing shapes. Attributes are counted across
        // every matching element: two candidates are ambiguous.
        const bool path_matches = element.local_name == "requestedExecutionLevel" &&
                                  stack.size() >= 3 &&
                                  stack[stack.size() - 1].local_name == "requestedPrivileges" &&
                                  stack[stack.size() - 2].local_name == "security" &&
                                  stack[stack.size() - 3].local_name == "trustInfo";
        if (path_matches) {
            const XmlAttribute* level = nullptr;
            for (const auto& attribute : element.attributes) {
                if (local_name_of(attribute.name) != "level") {
                    continue;
                }
                if (level != nullptr) {
                    fail(); // multiple level candidates
                    return false;
                }
                level = &attribute;
            }
            if (level != nullptr) {
                ++result.candidates;
                if (result.candidates > 1) {
                    fail();
                    return false;
                }
                result.target.found = true;
                result.target.value_begin = level->value_begin;
                result.target.value_end = level->value_end;
                result.target.value_length = level->value.size();
                result.target.quote = level->quote;
                result.target.value = level->value;
            }
        }
        if (!element.self_closing) {
            if (stack.size() >= kMaxXmlDepth) {
                fail();
                return false;
            }
            stack.push_back(element);
        } else if (stack.empty()) {
            finished = true;
        }
        pos_ = i;
        return true;
    }

    std::span<const std::uint8_t> xml_;
    std::string_view text_;
    std::size_t pos_{};
    XmlError error_{XmlError::kNone};
};

std::expected<XmlScanResult, XmlError> scan_manifest(std::span<const std::uint8_t> xml)
{
    const auto encoding_error = check_encoding(xml);
    if (encoding_error != XmlError::kNone) {
        return std::unexpected(encoding_error);
    }
    std::size_t begin = 0;
    if (xml.size() >= 3 && xml[0] == 0xEF && xml[1] == 0xBB && xml[2] == 0xBF) {
        begin = 3;
    }
    XmlScanner scanner(xml, begin);
    auto result = scanner.run();
    if (!scanner.ok()) {
        return std::unexpected(XmlError::kInvalid);
    }
    return result;
}

// ---- staging --------------------------------------------------------------

// Creates a file exclusively (no truncation of an existing one). The stage
// directory is private and fresh, so a collision means something is wrong
// with the host - a named failure either way.
bool create_exclusive_file(const std::filesystem::path& path, std::string& error)
{
#ifdef _WIN32
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = std::format("cannot create {} (Win32 error {})", path.string(), GetLastError());
        return false;
    }
    CloseHandle(handle);
    return true;
#else
    const int descriptor = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) {
        error = std::format("cannot create {} (errno {})", path.string(), errno);
        return false;
    }
    ::close(descriptor);
    return true;
#endif
}

std::string host_error_text(const std::filesystem::path& path, const std::error_code& ec)
{
    return std::format("{} ({})", path.string(), ec.message());
}

void remove_staged_tree(const std::filesystem::path& directory, std::string& detail)
{
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
    if (ec) {
        detail += "; cleanup failed: " + host_error_text(directory, ec);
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
    if (scan->target.value != kRequireAdministrator) {
        return std::optional<ManifestPatch>{}; // another level: pass through
    }
    const std::size_t old_length = scan->target.value_length;
    if (old_length < kAsInvoker.size()) {
        return std::unexpected(ManifestError::kInvalidXml);
    }
    ManifestPatch patch;
    patch.bytes.assign(file_bytes.begin(), file_bytes.end());
    patch.xml_offset = xml.offset;
    patch.xml_length = xml.length;
    patch.old_value_length = old_length;
    patch.new_value_length = kAsInvoker.size();
    patch.padding_bytes = old_length - kAsInvoker.size();
    const std::size_t value_at = static_cast<std::size_t>(xml.offset) + scan->target.value_begin;
    patch.value_offset = value_at;
    std::memcpy(patch.bytes.data() + value_at, kAsInvoker.data(), kAsInvoker.size());
    patch.bytes[value_at + kAsInvoker.size()] = static_cast<std::uint8_t>(scan->target.quote);
    std::fill(patch.bytes.begin() + value_at + kAsInvoker.size() + 1,
              patch.bytes.begin() + value_at + kAsInvoker.size() + 1 +
                  (old_length - kAsInvoker.size()),
              std::uint8_t{' '});
    // Re-parse the patched manifest: same span, now asInvoker, still
    // well-formed. A failure here is a bug in the rewrite, surfaced as the
    // same named verdict rather than a silent half-patch.
    const auto patched_xml =
        std::span<const std::uint8_t>(patch.bytes.data() + patch.xml_offset, patch.xml_length);
    const auto rescanned = scan_manifest(patched_xml);
    if (!rescanned.has_value()) {
        return std::unexpected(ManifestError::kInvalidXml);
    }
    if (rescanned->candidates != 1 || !rescanned->target.found ||
        rescanned->target.value != kAsInvoker) {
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
    std::filesystem::path directory = overrides.directory;
    if (directory.empty()) {
        thread_local std::mt19937_64 generator{std::random_device{}()};
        for (int attempt = 0; attempt < 32; ++attempt) {
            char name[48] = {};
            std::snprintf(name, sizeof name, "sheller_stage_%llx",
                          static_cast<unsigned long long>(generator()));
            auto candidate = root / name;
            if (std::filesystem::create_directory(candidate, ec) && !ec) {
                directory = std::move(candidate);
                break;
            }
            ec.clear();
        }
        if (directory.empty()) {
            return std::unexpected("stage failed: cannot create a private directory under " +
                                   root.string());
        }
    } else if (!std::filesystem::create_directory(directory, ec) || ec) {
        return std::unexpected("stage failed: cannot create " + host_error_text(directory, ec));
    }

    std::string temp_name = overrides.temp_name;
    if (temp_name.empty()) {
        thread_local std::mt19937_64 generator{std::random_device{}()};
        char name[48] = {};
        std::snprintf(name, sizeof name, "stage_%llx.tmp",
                      static_cast<unsigned long long>(generator()));
        temp_name = name;
    }
    const auto temp_path = directory / temp_name;
    std::string detail = "stage failed";
    {
        std::string create_error;
        if (!create_exclusive_file(temp_path, create_error)) {
            detail += ": " + create_error;
            remove_staged_tree(directory, detail);
            return std::unexpected(detail);
        }
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            detail += ": cannot open " + temp_path.string() + " for writing";
            remove_staged_tree(directory, detail);
            return std::unexpected(detail);
        }
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
        out.close();
        if (!out) {
            detail += ": cannot write " + temp_path.string();
            remove_staged_tree(directory, detail);
            return std::unexpected(detail);
        }
    }
    // Publish under the original file name, never overwriting anything.
    const auto published = directory / sample_path.filename();
    if (published.empty()) {
        detail += ": the sample path carries no file name";
        remove_staged_tree(directory, detail);
        return std::unexpected(detail);
    }
    if (std::filesystem::exists(published, ec) && !ec) {
        detail += ": " + published.string() + " already exists";
        std::filesystem::remove(temp_path, ec);
        remove_staged_tree(directory, detail);
        return std::unexpected(detail);
    }
    std::filesystem::rename(temp_path, published, ec);
    if (ec) {
        detail += ": cannot publish " + published.string() + " (" + ec.message() + ")";
        std::filesystem::remove(temp_path, ec);
        remove_staged_tree(directory, detail);
        return std::unexpected(detail);
    }
    return StagedCopy{.directory = directory, .file = published};
}

std::optional<std::string> remove_staged_copy(const std::filesystem::path& directory)
{
    if (directory.empty()) {
        return std::nullopt;
    }
    std::error_code ec;
    // The spawned process may still hold the image mapped for a moment:
    // retry while the kernel releases the last handle.
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::filesystem::remove_all(directory, ec);
        if (!std::filesystem::exists(directory, ec)) {
            return std::nullopt;
        }
        ec.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return host_error_text(directory, ec);
}

} // namespace sheller::capture
