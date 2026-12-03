// Manifest neutralization unit pins: the RT_MANIFEST resource walk (type 24 ->
// numeric ID 1 -> single numeric language entry), the named failure classes,
// the namespace-aware equal-length level rewrite, and the staging writer's
// exclusive-write/cleanup contract. Portable by construction - the
// walker carries no Win32 headers, so the whole matrix runs on every host.

#include "manifest.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;

namespace capture = sheller::capture;

constexpr std::uint32_t kResourceSectionRva = 0x1000;
constexpr std::size_t kResourceRawOffset = 0x200;

// The standard PE32 fixture: DOS/NT headers, one resource section, the
// resource tree and one XML body per language entry.
struct ResourceFixture {
    std::vector<std::uint32_t> languages{0x409};
    std::string xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\">";
    std::vector<std::string> extra_bodies; // bodies[1..]; empty = xml
    std::string section_name = ".rsrc";
    bool omit_resource_directory{};
    bool omit_manifest_type{};
    bool omit_manifest_name{};
    bool zero_language_entries{};
    bool named_language_leaf{};
    bool second_language_directory{};
    bool duplicate_type_entry{};
    bool duplicate_name_entry{};
    std::uint32_t type_directory_flag{};
    std::uint32_t data_rva_override{};
    std::uint32_t data_size_override{};
    bool zero_data_size{};
};

std::uint32_t align_up(const std::uint32_t value, const std::uint32_t alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

std::vector<std::uint8_t> build_exe(const ResourceFixture& fixture)
{
    const std::uint32_t xml_size = static_cast<std::uint32_t>(fixture.xml.size());
    const std::uint32_t language_count =
        fixture.zero_language_entries ? 0 : static_cast<std::uint32_t>(fixture.languages.size());
    const std::uint32_t extra_raw =
        0x400 + static_cast<std::uint32_t>(fixture.extra_bodies.size()) * 0x200;
    const std::uint32_t raw_size = align_up((std::max)(0x200 + xml_size + 0x40, extra_raw), 0x200);
    const std::uint32_t xml_rva = kResourceSectionRva + 0x200;

    std::vector<std::uint8_t> file(kResourceRawOffset + raw_size, 0);
    const auto put_u16 = [&file](const std::size_t at, const std::uint16_t value) {
        std::memcpy(file.data() + at, &value, sizeof value);
    };
    const auto put_u32 = [&file](const std::size_t at, const std::uint32_t value) {
        std::memcpy(file.data() + at, &value, sizeof value);
    };

    file[0] = 'M';
    file[1] = 'Z';
    put_u32(0x3C, 0x40); // e_lfanew
    put_u32(0x40, 0x00004550);
    put_u16(0x44, 0x014C); // machine i386
    put_u16(0x46, 1);      // one section
    put_u16(0x54, 0xE0);   // optional header size (PE32)
    put_u16(0x56, 0x0102); // executable
    constexpr std::size_t kOptional = 0x58;
    put_u16(kOptional, 0x10B);         // PE32 magic
    put_u32(kOptional + 0x24, 0x1000); // SectionAlignment
    put_u32(kOptional + 0x28, 0x200);  // FileAlignment
    put_u32(kOptional + 0x38, 0x2000); // SizeOfImage
    put_u32(kOptional + 0x3C, 0x200);  // SizeOfHeaders
    constexpr std::size_t kDirectory = kOptional + 0x60;
    put_u32(kDirectory + 2 * 8, kResourceSectionRva); // DataDirectory[2] resource
    put_u32(kDirectory + 2 * 8 + 4, raw_size);
    put_u32(kOptional + 0x5C, 16); // NumberOfRvaAndSizes

    const std::size_t section = 0x40 + 24 + 0xE0;
    std::memcpy(file.data() + section, fixture.section_name.data(), fixture.section_name.size());
    put_u32(section + 8, raw_size);             // VirtualSize
    put_u32(section + 12, kResourceSectionRva); // VirtualAddress
    put_u32(section + 16, raw_size);            // SizeOfRawData
    put_u32(section + 20, kResourceRawOffset);  // PointerToRawData
    put_u32(section + 36, 0x40000040);          // initialized data, read

    const std::size_t base = kResourceRawOffset;
    const auto dir = [&](const std::size_t at, const std::uint16_t named, const std::uint16_t ids) {
        put_u16(base + at + 12, named);
        put_u16(base + at + 14, ids);
    };
    const auto entry = [&](const std::size_t at, const std::uint32_t id,
                           const std::uint32_t offset) {
        put_u32(base + at, id);
        put_u32(base + at + 4, offset);
    };

    if (fixture.omit_resource_directory) {
        put_u32(kDirectory + 2 * 8, 0);
        put_u32(kDirectory + 2 * 8 + 4, 0);
        return file;
    }
    dir(0x00, 0, static_cast<std::uint16_t>(fixture.duplicate_type_entry ? 2 : 1));
    entry(0x10, fixture.omit_manifest_type ? 25U : 24U,
          fixture.type_directory_flag != 0 && !fixture.omit_manifest_type
              ? fixture.type_directory_flag
              : (0x80000000U | 0x18U));
    if (fixture.duplicate_type_entry) {
        entry(0x18, 24, 0x80000000U | 0x18); // second numeric type-24 entry
        std::memcpy(file.data() + base + 0x200, fixture.xml.data(), fixture.xml.size());
        return file;
    }
    dir(0x18, 0, static_cast<std::uint16_t>(fixture.duplicate_name_entry ? 2 : 1));
    entry(0x28, fixture.omit_manifest_name ? 2U : 1U, 0x80000000U | 0x30);
    if (fixture.duplicate_name_entry) {
        entry(0x30, 1, 0x80000000U | 0x30); // second numeric ID-1 entry
        std::memcpy(file.data() + base + 0x200, fixture.xml.data(), fixture.xml.size());
        return file;
    }
    const auto named_languages = static_cast<std::uint16_t>(fixture.named_language_leaf);
    dir(0x30, named_languages, static_cast<std::uint16_t>(language_count - named_languages));
    for (std::uint32_t i = 0; i < language_count; ++i) {
        const std::uint32_t data_offset = static_cast<std::uint32_t>(0x100 + i * 0x10);
        if (i < named_languages) {
            put_u32(base + 0x40 + i * 8ULL, 0x80000000U | 0x300); // a named language item
            put_u32(base + 0x40 + i * 8ULL + 4, data_offset);     // a data-entry leaf
        } else {
            const auto flag = i == 1 && fixture.second_language_directory ? 0x80000000U : 0;
            entry(0x40 + i * 8ULL, fixture.languages[i], data_offset | flag);
        }
        const std::uint32_t rva =
            fixture.data_rva_override != 0 ? fixture.data_rva_override : xml_rva;
        const std::uint32_t size =
            fixture.zero_data_size
                ? 0
                : (fixture.data_size_override != 0 ? fixture.data_size_override : xml_size);
        put_u32(base + 0x100 + i * 0x10, rva);
        put_u32(base + 0x100 + i * 0x10 + 4, size);
    }
    std::memcpy(file.data() + base + 0x200, fixture.xml.data(), fixture.xml.size());
    // Extra language bodies ride at 0x400 + i * 0x200 inside the section and
    // their data entries point at them.
    for (std::size_t i = 0; i < fixture.extra_bodies.size(); ++i) {
        const auto& extra = fixture.extra_bodies[i];
        if (extra.empty() || extra.size() > 0x200) {
            continue;
        }
        std::memcpy(file.data() + base + 0x400 + i * 0x200, extra.data(), extra.size());
        const std::uint32_t body_rva =
            static_cast<std::uint32_t>(kResourceSectionRva + 0x400 + i * 0x200);
        put_u32(base + 0x100 + (i + 1) * 0x10, body_rva);
        put_u32(base + 0x100 + (i + 1) * 0x10 + 4, static_cast<std::uint32_t>(extra.size()));
    }
    return file;
}

std::string standard_xml(const std::string& level_attribute = "level=\"requireAdministrator\"")
{
    return "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"><trustInfo "
           "xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges>"
           "<requestedExecutionLevel " +
           level_attribute +
           " uiAccess=\"false\"></requestedExecutionLevel></requestedPrivileges></security>"
           "</trustInfo></assembly>";
}

std::vector<std::uint8_t> read_file(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_file(const fs::path& path, const std::vector<std::uint8_t>& bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

class ManifestTest : public testing::Test {
  protected:
    void SetUp() override
    {
        root_ = fs::temp_directory_path() / ("sheller_manifest_test_" + random_suffix());
        ASSERT_TRUE(fs::create_directories(root_));
    }
    void TearDown() override
    {
        std::error_code ec;
        fs::remove_all(root_, ec);
    }
    static std::string random_suffix()
    {
        static int counter = 0;
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        return std::to_string(stamp) + "_" + std::to_string(++counter);
    }

    fs::path root_;
};

// ---- locator + equal-length patch ----------------------------------------

TEST_F(ManifestTest, RewritesRequireAdministratorEqualLength)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml();
    const auto original = build_exe(fixture);

    const auto patched = capture::neutralize_require_administrator(original);
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    ASSERT_TRUE(patched->has_value());

    const auto& patch = **patched;
    EXPECT_EQ(patch.bytes.size(), original.size());
    // Everything outside the rewritten value span is byte-identical.
    const std::size_t value_at = static_cast<std::size_t>(patch.value_offset);
    EXPECT_EQ(std::memcmp(patch.bytes.data(), original.data(), value_at), 0);
    const std::size_t after = value_at + std::strlen("asInvoker") + 1 + patch.padding_bytes;
    EXPECT_EQ(
        std::memcmp(patch.bytes.data() + after, original.data() + after, original.size() - after),
        0);
    // level="requireAdministrator" (28) -> level="asInvoker" (17) + 11 spaces.
    EXPECT_EQ(patch.old_value_length, 20U);
    EXPECT_EQ(patch.new_value_length, 9U);
    EXPECT_EQ(patch.padding_bytes, 11U);
    const std::string rewritten(reinterpret_cast<const char*>(patch.bytes.data() + value_at),
                                patch.new_value_length + 1 + patch.padding_bytes);
    EXPECT_EQ(rewritten, std::string("asInvoker\"") + std::string(11, ' '));
    // The XML span still validates and carries the new level.
    const std::string xml(reinterpret_cast<const char*>(patch.bytes.data() + patch.xml_offset),
                          patch.xml_length);
    EXPECT_NE(xml.find("level=\"asInvoker\""), std::string::npos);
    EXPECT_EQ(xml.find("requireAdministrator"), std::string::npos);
    // Idempotent: the patched copy has no target any more.
    const auto again = capture::neutralize_require_administrator(patch.bytes);
    ASSERT_TRUE(again.has_value());
    EXPECT_FALSE(again->has_value());
}

TEST_F(ManifestTest, SingleQuotesAndSelfClosingTagArePreserved)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml("level = 'requireAdministrator'");
    const auto close = fixture.xml.find("></requestedExecutionLevel>");
    ASSERT_NE(close, std::string::npos);
    fixture.xml.replace(close, std::strlen("></requestedExecutionLevel>"), "/>");
    const auto original = build_exe(fixture);

    const auto patched = capture::neutralize_require_administrator(original);
    ASSERT_TRUE(patched.has_value());
    ASSERT_TRUE(patched->has_value());
    const auto& patch = **patched;
    const std::string xml(reinterpret_cast<const char*>(patch.bytes.data() + patch.xml_offset),
                          patch.xml_length);
    // The original quote style and the whitespace around '=' survive; the fill
    // follows the new closing quote, before the next attribute.
    EXPECT_NE(xml.find("level = 'asInvoker'" + std::string(11, ' ') + " uiAccess=\"false\"/>"),
              std::string::npos);
}

TEST_F(ManifestTest, LocatesManifestInANamedSection)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml();
    fixture.section_name = ".rdata";
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value());
    EXPECT_TRUE(patched->has_value());
}

TEST_F(ManifestTest, NulTerminatedResourceIsAccepted)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml() + std::string(4, '\0'); // rc-style terminator
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    ASSERT_TRUE(patched->has_value());
    const auto& patch = **patched;
    const auto end =
        patch.bytes.begin() + static_cast<std::ptrdiff_t>(patch.xml_offset + patch.xml_length);
    EXPECT_EQ(std::vector<std::uint8_t>(end - 4, end), std::vector<std::uint8_t>(4, 0));
}

TEST_F(ManifestTest, TrailingCommentAndPiAfterTheRootAreAccepted)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml() + "<!-- trailing comment --><?pi keep?>";
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    EXPECT_TRUE(patched->has_value());
}

TEST_F(ManifestTest, DocumentedMixedV2V3LayoutIsLocated)
{
    // Microsoft's v2->v3 layout: trustInfo/security in asm.v2,
    // requestedPrivileges/requestedExecutionLevel in asm.v3.
    ResourceFixture fixture;
    fixture.xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\">"
                  "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\"><security>"
                  "<requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">"
                  "<requestedExecutionLevel level=\"requireAdministrator\"/>"
                  "</requestedPrivileges></security></trustInfo></assembly>";
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    EXPECT_TRUE(patched->has_value());
}

TEST_F(ManifestTest, Utf8BomWithAsciiDeclarationIsRefused)
{
    ResourceFixture fixture;
    fixture.xml = std::string("\xEF\xBB\xBF") + "<?xml version=\"1.0\" encoding=\"US-ASCII\"?>" +
                  standard_xml();
    const auto result = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), capture::ManifestError::kUnsupportedEncoding);
}

TEST_F(ManifestTest, PrefixedElementsStillLocateTheTarget)
{
    ResourceFixture fixture;
    for (const std::string_view trust_version : {"v2", "v3"}) {
        fixture.xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" xml:lang=\"en\">"
                      "<\xC3\xA9:trustInfo xmlns:\xC3\xA9=\"urn:schemas-microsoft-com:asm.";
        fixture.xml += trust_version;
        fixture.xml += "\"><\xC3\xA9:security><\xC3\xA9:requestedPrivileges>"
                       "<\xC3\xA9:requestedExecutionLevel level=\"requireAdministrator\"/>"
                       "</\xC3\xA9:requestedPrivileges></\xC3\xA9:security>"
                       "</\xC3\xA9:trustInfo></assembly>";
        const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
        EXPECT_TRUE(patched->has_value());
    }
    const auto security_end = fixture.xml.find(":security>") + std::strlen(":security");
    fixture.xml.insert(security_end, " xmlns:\xC3\xA9=\"urn:schemas-microsoft-com:asm.v2\"");
    const auto mixed = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(mixed.has_value());
    EXPECT_FALSE(mixed->has_value());
}

TEST_F(ManifestTest, CharacterReferencesInTheValueAreDecoded)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml("level=\"require&#65;dministrator\"");
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    ASSERT_TRUE(patched->has_value());
    // The raw value is 24 bytes (the 5-byte reference replaces one letter),
    // so the equal-length fill is 15 bytes.
    EXPECT_EQ((*patched)->old_value_length, 24U);
    EXPECT_EQ((*patched)->padding_bytes, 15U);
}

TEST_F(ManifestTest, PassesThroughWhenNoTargetExists)
{
    // No resource directory at all.
    {
        ResourceFixture fixture;
        fixture.omit_resource_directory = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // No RT_MANIFEST type.
    {
        ResourceFixture fixture;
        fixture.omit_manifest_type = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // No numeric ID 1.
    {
        ResourceFixture fixture;
        fixture.omit_manifest_name = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // Target attribute absent.
    {
        ResourceFixture fixture;
        fixture.xml = standard_xml("other=\"x\"");
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // A different level.
    {
        ResourceFixture fixture;
        fixture.xml = standard_xml("level=\"highestAvailable\"");
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // Same-shaped text in a comment and in another element: not a candidate.
    {
        ResourceFixture fixture;
        fixture.xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\">"
                      "<!-- <requestedExecutionLevel level=\"requireAdministrator\"/> -->"
                      "<trustInfo><security><requestedPrivileges>"
                      "<other level=\"requireAdministrator\"/>"
                      "</requestedPrivileges></security></trustInfo></assembly>";
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // A prefixed level attribute is not the execution level.
    {
        ResourceFixture fixture;
        fixture.xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" "
                      "xmlns:a=\"urn:schemas-microsoft-com:asm.v3\">"
                      "<trustInfo><security><requestedPrivileges>"
                      "<requestedExecutionLevel a:level=\"requireAdministrator\"/>"
                      "</requestedPrivileges></security></trustInfo></assembly>";
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
    // A foreign-namespace lookalike path is not the target.
    {
        ResourceFixture fixture;
        fixture.xml = "<assembly xmlns=\"urn:evil\"><trustInfo><security><requestedPrivileges>"
                      "<requestedExecutionLevel level=\"requireAdministrator\"/>"
                      "</requestedPrivileges></security></trustInfo></assembly>";
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
}

TEST_F(ManifestTest, MultipleLanguageEntriesFailBeforeAnyBodyParse)
{
    ResourceFixture fixture;
    fixture.languages = {0x407, 0x409};
    fixture.xml = "<assembly><broken";
    fixture.extra_bodies = {standard_xml()};
    const auto result = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), capture::ManifestError::kMultipleEntries);
    EXPECT_EQ(capture::manifest_error_message(result.error()), "manifest-multiple-entries");
}

TEST_F(ManifestTest, StructuralFailuresAreNamed)
{
    // Empty language directory.
    {
        ResourceFixture fixture;
        fixture.zero_language_entries = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidDirectory);
    }
    // The type entry points at a leaf, not a directory.
    {
        ResourceFixture fixture;
        fixture.type_directory_flag = 0x18;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidDirectory);
    }
    // Two numeric type-24 entries: ambiguous.
    {
        ResourceFixture fixture;
        fixture.duplicate_type_entry = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidDirectory);
    }
    // Two numeric ID-1 entries: ambiguous.
    {
        ResourceFixture fixture;
        fixture.duplicate_name_entry = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidDirectory);
    }
    // A named language leaf is not a language data entry.
    {
        ResourceFixture fixture;
        fixture.named_language_leaf = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidDirectory);
    }
    // Ordering and row shape are checked before the multiple-entries verdict.
    for (const bool descending : {true, false}) {
        ResourceFixture fixture;
        fixture.languages = descending ? std::vector<std::uint32_t>{0x409, 0x407}
                                       : std::vector<std::uint32_t>{0x407, 0x409};
        fixture.second_language_directory = !descending;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidDirectory);
    }
    // Data RVA outside every section (no file mapping).
    {
        ResourceFixture fixture;
        fixture.data_rva_override = 0x900000;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kOutOfBounds);
    }
    // Zero length.
    {
        ResourceFixture fixture;
        fixture.zero_data_size = true;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kOutOfBounds);
    }
    // A *mapped* start whose declared length runs past the 32-bit RVA space:
    // the span must be refused for its extent, not because the start is
    // unmapped.
    {
        ResourceFixture fixture;
        fixture.data_rva_override = 0x1200;
        fixture.data_size_override = 0xFFFFFF00;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kOutOfBounds);
    }
}

TEST_F(ManifestTest, TruncatedFileIsDistinguishedFromOutOfBounds)
{
    ResourceFixture fixture;
    fixture.xml = standard_xml();
    auto file = build_exe(fixture);
    ASSERT_GT(file.size(), 0x230U);
    file.resize(0x220); // the resource tree's type directory is cut short
    const auto result = capture::neutralize_require_administrator(file);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), capture::ManifestError::kTruncated);
}

TEST_F(ManifestTest, ShortOptionalHeaderNeverReadsTheSectionTable)
{
    // Slot 2 is outside the shortened PE32 optional header even though the
    // original directory count still claims it.
    ResourceFixture fixture;
    auto file = build_exe(fixture);
    constexpr std::size_t kOptional = 0x58;
    constexpr std::size_t kSectionTable = kOptional + 0x70;
    std::memcpy(file.data() + 0x54, std::array<std::uint8_t, 2>{0x70, 0x00}.data(), 2);
    const std::uint32_t bogus_rva = kResourceSectionRva;
    const std::uint32_t bogus_size = 0x200;
    std::memcpy(file.data() + kSectionTable, &bogus_rva, sizeof bogus_rva);
    std::memcpy(file.data() + kSectionTable + 4, &bogus_size, sizeof bogus_size);
    const auto out_of_bounds = capture::neutralize_require_administrator(file);
    ASSERT_FALSE(out_of_bounds.has_value());
    EXPECT_EQ(out_of_bounds.error(), capture::ManifestError::kOutOfBounds);

    const std::uint32_t directory_count = 2;
    std::memcpy(file.data() + kOptional + 0x5C, &directory_count, sizeof directory_count);
    const auto result = capture::neutralize_require_administrator(file);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->has_value());
    file.resize(kSectionTable - 1);
    const auto truncated = capture::neutralize_require_administrator(file);
    ASSERT_FALSE(truncated.has_value());
    EXPECT_EQ(truncated.error(), capture::ManifestError::kTruncated);
}

TEST_F(ManifestTest, UnsupportedEncodingsAreRefused)
{
    { // UTF-16LE BOM.
        ResourceFixture fixture;
        fixture.xml = "\xFF\xFE" + std::string(64, '\0');
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kUnsupportedEncoding);
    }
    { // UTF-32BE without a BOM.
        ResourceFixture fixture;
        fixture.xml = std::string("\x00\x00\x00<\x00\x00\x00"
                                  "a",
                                  8);
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kUnsupportedEncoding);
    }
    { // Declaration names UTF-16 without a BOM.
        ResourceFixture fixture;
        fixture.xml = "<?xml version=\"1.0\" encoding=\"utf-16\"?>" + standard_xml();
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kUnsupportedEncoding);
    }
    { // An 8-bit legacy code page declaration.
        ResourceFixture fixture;
        fixture.xml = "<?xml version=\"1.0\" encoding=\"gb2312\"?>" + standard_xml();
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kUnsupportedEncoding);
    }
}

TEST_F(ManifestTest, XmlStylesheetPiIsNotADeclaration)
{
    ResourceFixture fixture;
    fixture.xml =
        "<?xml-stylesheet type=\"text/xsl\" href=\"a.xsl\" encoding=\"utf-16\"?>" + standard_xml();
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    EXPECT_TRUE(patched->has_value());
}

TEST_F(ManifestTest, MalformedXmlIsRefused)
{
    const auto expect_invalid = [](const std::string& body) {
        ResourceFixture fixture;
        fixture.xml = body;
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value()) << body;
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidXml) << body;
    };
    expect_invalid("<assembly><trustInfo></assembly>"); // mismatched end tag
    expect_invalid(standard_xml("level=\"requireAdministrator\" level=\"asInvoker\""));
    expect_invalid( // two target elements: ambiguous candidates
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"><trustInfo><security>"
        "<requestedPrivileges><requestedExecutionLevel level=\"requireAdministrator\"/>"
        "<requestedExecutionLevel level=\"asInvoker\"/>"
        "</requestedPrivileges></security></trustInfo></assembly>");
    expect_invalid( // attributes must be separated by whitespace
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"manifestVersion=\"1.0\"/>");
    expect_invalid( // raw '<' in an attribute value
        standard_xml("level=\"require<Administrator\""));
    expect_invalid( // unbound prefix
        "<asm:assembly><trustInfo/></asm:assembly>");
    expect_invalid( // duplicate expanded attribute name through two prefixes
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" "
        "xmlns:a=\"urn:schemas-microsoft-com:asm.v1\" "
        "xmlns:b=\"urn:schemas-microsoft-com:asm.v1\" a:x=\"1\" b:x=\"2\"/>");
    expect_invalid("<!DOCTYPE assembly SYSTEM \"a.dtd\"><assembly/>"); // declarations refused
    expect_invalid(                                                    // content after the root
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"/><second/>");
    expect_invalid( // undefined entity in an attribute
        standard_xml("level=\"require&nbsp;Administrator\""));
    expect_invalid("<![CDATA[x]]><assembly/>"); // CDATA in the prolog
    for (const auto* xml : {
             "<p:1bad xmlns:p=\"urn:x\"/>",
             "<a xmlns=\"urn:x\" xmlns=\"urn:y\"/>",
             "<a xmlns:p=\"\"/>",
             "<a xmlns:xml=\"urn:wrong\"/>",
             "<a xmlns:p=\"http://www.w3.org/XML/1998/namespace\"/>",
             "<a xmlns=\"http://www.w3.org/XML/1998/namespace\"/>",
             "<a xmlns:p=\"http://www.w3.org/2000/xmlns/\"/>",
             "<a>&#1;</a>",
             "<a>&#X41;</a>",
             "<a>&#xFFFE;</a>",
             "<a>\xEF\xBF\xBE</a>",
             "<?xml?><a/>",
             "<?xml encoding=\"UTF-8\" version=\"1.0\"?><a/>",
             "<?xml version=\"1.0\" bogus=\"yes\"?><a/>",
             "<?xml version=\"1.0\"standalone=\"yes\"?><a/>",
             "<?XML?><a/>",
             "<?pi/data?><a/>",
             "<?1pi?><a/>",
         }) {
        expect_invalid(xml);
    }

    // These expanded attribute names collide only if CRLF normalizes to
    // one space in the namespace URI.
    expect_invalid("<a xmlns:p=\"urn:x\r\ny\" xmlns:q=\"urn:x y\" p:b=\"1\" q:b=\"2\"/>");

    ResourceFixture valid;
    valid.xml =
        "<?xml version = '1.0' encoding='UTF-8' standalone=\"yes\"?><?xmlns?>" + standard_xml();
    const auto patched = capture::neutralize_require_administrator(build_exe(valid));
    ASSERT_TRUE(patched.has_value());
    EXPECT_TRUE(patched->has_value());
}

// ---- staging --------------------------------------------------------------

TEST_F(ManifestTest, StagesACopyUnderTheOriginalFileName)
{
    const auto original_path = root_ / "sample.exe";
    const std::vector<std::uint8_t> bytes{0x4D, 0x5A, 0x90, 0x00, 0xFF};
    write_file(original_path, bytes);

    auto staged = capture::stage_sample_copy(bytes, original_path, {}, root_);
    ASSERT_TRUE(staged.has_value()) << staged.error();
    EXPECT_EQ(staged->file.filename(), original_path.filename());
    EXPECT_EQ(staged->file.parent_path(), staged->directory);
    EXPECT_EQ(read_file(staged->file), bytes);
    // The private directory holds exactly the published copy (no temp residue).
    std::size_t entries = 0;
    for (const auto& entry : fs::directory_iterator(staged->directory)) {
        static_cast<void>(entry);
        ++entries;
    }
    EXPECT_EQ(entries, 1U);

#ifdef _WIN32
    std::error_code rename_error;
    fs::rename(staged->directory, root_ / "moved_stage", rename_error);
    EXPECT_TRUE(rename_error);
#endif
    const auto cleanup = capture::remove_staged_copy(*staged);
    EXPECT_FALSE(cleanup.has_value()) << cleanup.value_or("");
    EXPECT_FALSE(fs::exists(staged->directory));
}

TEST_F(ManifestTest, StagingFailureLeavesNoArtifacts)
{
    const auto original_path = root_ / "sample.exe";
    const std::vector<std::uint8_t> bytes{0x4D, 0x5A};
    write_file(original_path, bytes);

    // The temp root is a regular file: creating the private directory fails
    // with the host error preserved.
    const auto not_a_directory = root_ / "not_a_dir";
    write_file(not_a_directory, {0x00});
    const auto staged = capture::stage_sample_copy(bytes, original_path, {}, not_a_directory);
    ASSERT_FALSE(staged.has_value());
    EXPECT_NE(staged.error().find("stage failed: cannot create"), std::string::npos)
        << staged.error();
    EXPECT_EQ(read_file(original_path), bytes);

    // An explicit stage directory that already exists is refused instead of
    // being reused.
    const auto existing = root_ / "existing_stage";
    ASSERT_TRUE(fs::create_directories(existing));
    const auto refused = capture::stage_sample_copy(
        bytes, original_path, capture::StageOverrides{.directory = existing}, root_);
    ASSERT_FALSE(refused.has_value());
    EXPECT_NE(refused.error().find("already exists"), std::string::npos) << refused.error();

    // A file name whose parent does not exist fails the exclusive write with
    // the host error, and the stage directory is cleaned up.
    const auto write_failure = capture::stage_sample_copy(
        bytes, original_path, capture::StageOverrides{.file_name = "missing_dir/stage.tmp"}, root_);
    ASSERT_FALSE(write_failure.has_value());
    EXPECT_NE(write_failure.error().find("stage failed: cannot create"), std::string::npos)
        << write_failure.error();
    for (const auto& entry : fs::directory_iterator(root_)) {
        EXPECT_NE(entry.path().filename().string().find("sheller_stage_"), 0U)
            << "stage directory left behind: " << entry.path().string();
    }
}

#ifdef _WIN32
TEST_F(ManifestTest, InvalidNameFailsTheExclusiveCreate)
{
    // A file name Windows refuses (< is invalid) fails the exclusive create
    // with the host error; nothing is written and the stage directory is
    // removed.
    const auto original_path = root_ / "bad<name>.exe";
    const std::vector<std::uint8_t> bytes{0x4D, 0x5A};
    const auto staged = capture::stage_sample_copy(bytes, original_path, {}, root_);
    ASSERT_FALSE(staged.has_value());
    EXPECT_NE(staged.error().find("cannot create"), std::string::npos) << staged.error();
    EXPECT_NE(staged.error().find("(Win32 error 123)"), std::string::npos) << staged.error();
    EXPECT_TRUE(fs::is_empty(root_));
}
#endif

} // namespace
