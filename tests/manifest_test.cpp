// Manifest neutralization unit pins: the RT_MANIFEST resource walk (type 24 ->
// numeric ID 1 -> single language entry), the named failure classes, the
// equal-length level rewrite, and the staging writer's publish/cleanup
// contract. Portable by construction - the walker carries no Win32 headers,
// so the whole matrix runs on every host.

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
#include <vector>

namespace {

namespace fs = std::filesystem;

namespace capture = sheller::capture;

constexpr std::uint32_t kResourceSectionRva = 0x1000;
constexpr std::size_t kResourceRawOffset = 0x200;

// The standard PE32 fixture: DOS/NT headers, one resource section, the
// resource tree and the XML the tree's single data entry points at.
struct ResourceFixture {
    std::vector<std::uint32_t> languages{0x409};
    std::string xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\">";
    std::string section_name = ".rsrc";
    bool omit_resource_directory{};
    bool omit_manifest_type{};
    bool omit_manifest_name{};
    // Mutations the failure tests drive.
    std::uint32_t data_rva_override{};  // non-zero replaces the XML RVA
    std::uint32_t data_size_override{}; // non-zero replaces the XML size
    bool zero_data_size{};
    std::uint32_t type_directory_flag{}; // override the type entry's directory bit
    bool zero_language_entries{};
};

std::uint32_t align_up(const std::uint32_t value, const std::uint32_t alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

std::vector<std::uint8_t> build_exe(const ResourceFixture& fixture)
{
    const std::uint32_t xml_rva = kResourceSectionRva + 0x200;
    const std::uint32_t xml_size = static_cast<std::uint32_t>(fixture.xml.size());
    const std::uint32_t language_count =
        fixture.zero_language_entries ? 0 : static_cast<std::uint32_t>(fixture.languages.size());
    const std::uint32_t raw_size = align_up(0x200 + xml_size + 0x40, 0x200);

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

    // Resource tree, relative to the section start.
    const std::size_t base = kResourceRawOffset;
    const auto dir = [&](const std::size_t at, const std::uint16_t ids) {
        put_u16(base + at + 12, 0); // named
        put_u16(base + at + 14, ids);
    };
    const auto entry = [&](const std::size_t at, const std::uint32_t id,
                           const std::uint32_t offset) {
        put_u32(base + at, id), put_u32(base + at + 4, offset);
    };

    if (fixture.omit_resource_directory) {
        put_u32(kDirectory + 2 * 8, 0);
        put_u32(kDirectory + 2 * 8 + 4, 0);
    } else {
        dir(0x00, 1); // root directory
        if (fixture.omit_manifest_type) {
            entry(0x10, 25, 0x80000000U | 0x18); // RT_VERSION, not RT_MANIFEST
        } else {
            entry(0x10, 24,
                  fixture.type_directory_flag != 0 ? fixture.type_directory_flag
                                                   : (0x80000000U | 0x18));
        }
        dir(0x18, 1); // type directory
        if (fixture.omit_manifest_name) {
            entry(0x28, 2, 0x80000000U | 0x30); // numeric ID 2, not 1
        } else {
            entry(0x28, 1, 0x80000000U | 0x30);
        }
        dir(0x30, static_cast<std::uint16_t>(language_count)); // language directory
        for (std::uint32_t i = 0; i < language_count; ++i) {
            entry(0x40 + i * 8ULL, fixture.languages[i],
                  static_cast<std::uint32_t>(0x100 + i * 0x10));
            // Data entry: RVA, size, code page, reserved.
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
    }
    return file;
}

std::string standard_xml(const std::string& level_attribute = "level=\"requireAdministrator\"")
{
    return "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"><trustInfo><security>"
           "<requestedPrivileges><requestedExecutionLevel " +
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
    // The XML span still parses (the patch function re-scans it) and the
    // value is the new level.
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
    // Self-closing shape: replace the trailing element pair.
    const auto open = fixture.xml.find("<requestedExecutionLevel");
    const auto close = fixture.xml.find("></requestedExecutionLevel>");
    ASSERT_NE(open, std::string::npos);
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
    // follows the new closing quote.
    EXPECT_NE(xml.find("level = 'asInvoker'"), std::string::npos);
    // The fill follows the closing quote, so the self-closing tag keeps its
    // deliberate trailing whitespace before "/>".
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
        fixture.xml = "<assembly><!-- <requestedExecutionLevel level=\"requireAdministrator\"/> -->"
                      "<trustInfo><security><requestedPrivileges>"
                      "<other level=\"requireAdministrator\"/>"
                      "</requestedPrivileges></security></trustInfo></assembly>";
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->has_value());
    }
}

TEST_F(ManifestTest, MultipleLanguageEntriesFailBeforeAnyBodyParse)
{
    ResourceFixture fixture;
    fixture.languages = {0x409, 0x407};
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

TEST_F(ManifestTest, UnsupportedEncodingsAreRefused)
{
    { // UTF-16LE BOM.
        ResourceFixture fixture;
        fixture.xml = "\xFF\xFE" + std::string(64, '\0');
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

TEST_F(ManifestTest, MalformedXmlIsRefused)
{
    { // Unclosed element.
        ResourceFixture fixture;
        fixture.xml = "<assembly><trustInfo></assembly>";
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidXml);
    }
    { // Two level attributes on the target element.
        ResourceFixture fixture;
        fixture.xml = standard_xml("level=\"requireAdministrator\" level=\"requireAdministrator\"");
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidXml);
    }
    { // Two target elements: ambiguous candidates.
        ResourceFixture fixture;
        fixture.xml = "<assembly><trustInfo><security><requestedPrivileges>"
                      "<requestedExecutionLevel level=\"requireAdministrator\"/>"
                      "<requestedExecutionLevel level=\"asInvoker\"/>"
                      "</requestedPrivileges></security></trustInfo></assembly>";
        const auto result = capture::neutralize_require_administrator(build_exe(fixture));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), capture::ManifestError::kInvalidXml);
    }
}

TEST_F(ManifestTest, PrefixedNamespacesStillLocateTheTarget)
{
    ResourceFixture fixture;
    fixture.xml = "<asm:assembly xmlns:asm=\"urn:schemas-microsoft-com:asm.v1\">"
                  "<asm:trustInfo><asm:security><asm:requestedPrivileges>"
                  "<asm:requestedExecutionLevel asm:level=\"requireAdministrator\"/>"
                  "</asm:requestedPrivileges></asm:security></asm:trustInfo></asm:assembly>";
    const auto patched = capture::neutralize_require_administrator(build_exe(fixture));
    ASSERT_TRUE(patched.has_value()) << capture::manifest_error_message(patched.error());
    EXPECT_TRUE(patched->has_value());
}

// ---- staging --------------------------------------------------------------

TEST_F(ManifestTest, StagesACopyUnderTheOriginalFileName)
{
    const auto original_path = root_ / "sample.exe";
    const std::vector<std::uint8_t> bytes{0x4D, 0x5A, 0x90, 0x00, 0xFF};
    write_file(original_path, bytes);

    const auto staged = capture::stage_sample_copy(bytes, original_path, {}, root_);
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

    EXPECT_FALSE(capture::remove_staged_copy(staged->directory).has_value());
    EXPECT_FALSE(fs::exists(staged->directory));
}

TEST_F(ManifestTest, StagingFailureLeavesNoArtifacts)
{
    const auto original_path = root_ / "sample.exe";
    const std::vector<std::uint8_t> bytes{0x4D, 0x5A};
    write_file(original_path, bytes);

    // The temp root is a regular file: creating the private directory fails.
    const auto not_a_directory = root_ / "not_a_dir";
    write_file(not_a_directory, {0x00});
    const auto staged = capture::stage_sample_copy(bytes, original_path, {}, not_a_directory);
    ASSERT_FALSE(staged.has_value());
    EXPECT_NE(staged.error().find("stage failed"), std::string::npos);
    // Nothing was published anywhere: the original and the root stay as-is.
    EXPECT_EQ(read_file(original_path), bytes);
    EXPECT_TRUE(fs::is_regular_file(not_a_directory));

    // An explicit stage directory that already exists is refused instead of
    // being reused (the copy would otherwise land in a foreign directory).
    const auto existing = root_ / "existing_stage";
    ASSERT_TRUE(fs::create_directories(existing));
    const auto refused = capture::stage_sample_copy(
        bytes, original_path, capture::StageOverrides{.directory = existing}, root_);
    ASSERT_FALSE(refused.has_value());
    EXPECT_NE(refused.error().find("cannot create"), std::string::npos);
}

} // namespace
