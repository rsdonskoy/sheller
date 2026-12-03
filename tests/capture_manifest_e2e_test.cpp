// Windows e2e: capture an unelevated PE32 fixture whose embedded ID-1
// manifest demands requireAdministrator. The old spawn path answers
// ERROR_ELEVATION_REQUIRED (740); the neutralized path rewrites the level in
// an equal-length staged copy and captures that copy. The snapshot must carry
// the patched XML, the PEB/Ldr identity must reflect the staged image, the
// original file must stay byte-identical, and the replay must terminate with
// the fixture's exit code.

#include "capture_detail.h"
#include "manifest.h"
#include "wrapper.h"

#include <sheller/capture.h>
#include <sheller/snapshot.h>
#include <sheller/syscallrun.h>

#include <windows.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

namespace {

namespace capture = sheller::capture;
namespace fs = std::filesystem;
namespace snapshot = sheller::snapshot;

constexpr std::uint64_t kPe32ImageBase = 0x00400000; // wrap_blob's PE32 base
constexpr std::uint32_t kTextSectionRva = 0x1000;

std::vector<std::uint8_t> read_bytes(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_bytes(const fs::path& path, const std::vector<std::uint8_t>& bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

std::uint32_t align_up(const std::uint32_t value, const std::uint32_t alignment)
{
    return (value + alignment - 1) / alignment * alignment;
}

void store_u16(std::vector<std::uint8_t>& bytes, const std::size_t at, const std::uint16_t value)
{
    std::memcpy(bytes.data() + at, &value, sizeof value);
}

void store_u32(std::vector<std::uint8_t>& bytes, const std::size_t at, const std::uint32_t value)
{
    std::memcpy(bytes.data() + at, &value, sizeof value);
}

const char kManifestXml[] =
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
    "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">"
    "<security><requestedPrivileges>"
    "<requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\">"
    "</requestedExecutionLevel>"
    "</requestedPrivileges></security></trustInfo></assembly>";

// A small PE32 fixture with the RT_MANIFEST resource: the wrap_blob x86
// wrapper (its entry executes the blob) plus an appended .rsrc section
// carrying the standard resource tree (type 24 -> numeric ID 1 -> one
// language entry) and the requireAdministrator manifest.
struct ManifestFixture {
    std::vector<std::uint8_t> bytes;
    std::uint32_t xml_rva{};
    std::size_t xml_size{};
    std::vector<std::uint8_t> patched_xml; // the expected neutralized body
};

std::optional<ManifestFixture> inject_manifest(std::vector<std::uint8_t> pe)
{
    if (pe.size() < 0x200 || pe[0] != 'M' || pe[1] != 'Z') {
        return std::nullopt;
    }
    constexpr std::size_t kOpt = 0x58;       // PE32 optional header
    constexpr std::size_t kSections = 0x138; // DOS + sig + COFF + opt224
    if (pe.size() < kSections + 40) {
        return std::nullopt;
    }
    const std::uint32_t text_raw_size = [&] {
        std::uint32_t value = 0;
        std::memcpy(&value, pe.data() + kSections + 16, sizeof value);
        return value;
    }();
    const std::uint32_t text_va = [&] {
        std::uint32_t value = 0;
        std::memcpy(&value, pe.data() + kSections + 12, sizeof value);
        return value;
    }();
    (void)text_va;

    const std::uint32_t rsrc_va = 0x2000; // text lives at 0x1000 and is < 0x1000 bytes
    const std::uint32_t xml_size = static_cast<std::uint32_t>(std::strlen(kManifestXml));
    const std::uint32_t rsrc_size = align_up(0x200 + xml_size, 0x200);
    const std::uint32_t rsrc_raw_ptr = align_up(0x200 + text_raw_size, 0x200);
    const std::uint32_t xml_rva = rsrc_va + 0x200;

    std::vector<std::uint8_t> resource(rsrc_size, 0);
    const auto put16 = [&resource](const std::size_t at, const std::uint16_t value) {
        std::memcpy(resource.data() + at, &value, sizeof value);
    };
    const auto put32 = [&resource](const std::size_t at, const std::uint32_t value) {
        std::memcpy(resource.data() + at, &value, sizeof value);
    };
    // Root directory: one ID entry, type 24 -> directory at 0x18.
    put16(0x0C, 0);
    put16(0x0E, 1);
    put32(0x10, 24);
    put32(0x14, 0x80000000U | 0x18);
    // Type directory: one ID entry, ID 1 -> directory at 0x30.
    put16(0x18 + 0x0C, 0);
    put16(0x18 + 0x0E, 1);
    put32(0x28, 1);
    put32(0x2C, 0x80000000U | 0x30);
    // Language directory: one entry (0x409) -> data entry at 0x100.
    put16(0x30 + 0x0C, 0);
    put16(0x30 + 0x0E, 1);
    put32(0x40, 0x409);
    put32(0x44, 0x100);
    // Data entry: the manifest XML.
    put32(0x100, xml_rva);
    put32(0x104, xml_size);
    std::memcpy(resource.data() + 0x200, kManifestXml, xml_size);

    ManifestFixture fixture;
    fixture.xml_rva = xml_rva;
    fixture.xml_size = xml_size;
    fixture.bytes = std::move(pe);
    fixture.bytes.resize(rsrc_raw_ptr + rsrc_size, 0);
    std::memcpy(fixture.bytes.data() + rsrc_raw_ptr, resource.data(), resource.size());

    // Two sections now: the .rsrc header follows .text's.
    store_u16(fixture.bytes, 0x46, 2);
    const std::size_t rsrc_header = kSections + 40;
    std::memcpy(fixture.bytes.data() + rsrc_header, ".rsrc", 5);
    store_u32(fixture.bytes, rsrc_header + 8, rsrc_size);     // VirtualSize
    store_u32(fixture.bytes, rsrc_header + 12, rsrc_va);      // VirtualAddress
    store_u32(fixture.bytes, rsrc_header + 16, rsrc_size);    // SizeOfRawData
    store_u32(fixture.bytes, rsrc_header + 20, rsrc_raw_ptr); // PointerToRawData
    store_u32(fixture.bytes, rsrc_header + 36, 0x40000040);   // data, read
    store_u32(fixture.bytes, kOpt + 0x38, rsrc_va + align_up(rsrc_size, 0x1000)); // SizeOfImage
    // DataDirectory[2]: resource table.
    store_u32(fixture.bytes, kOpt + 0x60 + 2 * 8, rsrc_va);
    store_u32(fixture.bytes, kOpt + 0x60 + 2 * 8 + 4, rsrc_size);

    fixture.patched_xml.assign(kManifestXml, kManifestXml + xml_size);
    const std::string original_value = "requireAdministrator\"";
    const std::string replacement = std::string("asInvoker\"") + std::string(11, ' ');
    const auto at = std::search(fixture.patched_xml.begin(), fixture.patched_xml.end(),
                                original_value.begin(), original_value.end());
    if (at == fixture.patched_xml.end()) {
        return std::nullopt;
    }
    fixture.patched_xml.erase(at, at + static_cast<std::ptrdiff_t>(original_value.size()));
    fixture.patched_xml.insert(at, replacement.begin(), replacement.end());
    return fixture;
}

bool process_is_elevated()
{
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == 0) {
        return true; // cannot prove unelevated: treat the control as unavailable
    }
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &size);
    CloseHandle(token);
    return ok == 0 || elevation.TokenIsElevated != 0;
}

struct SnapshotContents {
    snapshot::Header header{};
    snapshot::Registers registers{};
    snapshot::Metadata metadata{};
    std::vector<snapshot::Region> regions;
};

std::optional<SnapshotContents> read_snapshot(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        ADD_FAILURE() << "cannot open snapshot: " << path.string();
        return std::nullopt;
    }
    snapshot::Reader reader{in};
    SnapshotContents contents;
    auto header = reader.read_header();
    if (!header) {
        ADD_FAILURE() << snapshot::error_message(header.error());
        return std::nullopt;
    }
    contents.header = *header;
    auto registers = reader.read_registers();
    auto metadata = reader.read_metadata();
    if (!registers || !metadata) {
        ADD_FAILURE() << "snapshot header ok but blocks unreadable";
        return std::nullopt;
    }
    contents.registers = *registers;
    contents.metadata = *metadata;
    for (std::uint32_t i = 0; i < contents.header.region_count; ++i) {
        auto region = reader.read_region();
        if (!region) {
            ADD_FAILURE() << snapshot::error_message(region.error());
            return std::nullopt;
        }
        contents.regions.push_back(std::move(*region));
    }
    return contents;
}

const snapshot::Region* region_containing(const SnapshotContents& contents,
                                          const std::uint64_t address)
{
    for (const auto& region : contents.regions) {
        if (region.header.base_address <= address &&
            address < region.header.base_address + region.header.size) {
            return &region;
        }
    }
    return nullptr;
}

std::optional<std::uint32_t> read_u32(const SnapshotContents& contents, const std::uint64_t address)
{
    const auto* region = region_containing(contents, address);
    if (region == nullptr || address + 4 > region->header.base_address + region->header.size) {
        return std::nullopt;
    }
    std::uint32_t value = 0;
    std::memcpy(&value, region->content.data() + (address - region->header.base_address),
                sizeof value);
    return value;
}

std::optional<std::uint16_t> read_u16(const SnapshotContents& contents, const std::uint64_t address)
{
    const auto* region = region_containing(contents, address);
    if (region == nullptr || address + 2 > region->header.base_address + region->header.size) {
        return std::nullopt;
    }
    std::uint16_t value = 0;
    std::memcpy(&value, region->content.data() + (address - region->header.base_address),
                sizeof value);
    return value;
}

// Password-free UTF-16 read from the snapshot (x86 PEB/Ldr strings).
std::optional<std::wstring> read_utf16(const SnapshotContents& contents, const std::uint64_t buffer,
                                       const std::uint16_t length_bytes)
{
    if (length_bytes == 0 || length_bytes % 2 != 0) {
        return std::nullopt;
    }
    const auto* region = region_containing(contents, buffer);
    if (region == nullptr ||
        buffer + length_bytes > region->header.base_address + region->header.size) {
        return std::nullopt;
    }
    std::wstring text(length_bytes / 2, L'\0');
    std::memcpy(text.data(), region->content.data() + (buffer - region->header.base_address),
                length_bytes);
    return text;
}

// PEB32 -> ProcessParameters -> ImagePathName/CommandLine.
struct Peb32Strings {
    std::optional<std::wstring> image_path;
    std::optional<std::wstring> command_line;
};

Peb32Strings read_peb32_strings(const SnapshotContents& contents)
{
    Peb32Strings out;
    const std::uint64_t peb = contents.metadata.peb_address;
    const auto params = read_u32(contents, peb + 0x10); // ProcessParameters
    if (!params.has_value() || *params == 0) {
        return out;
    }
    const auto read_string = [&](const std::uint64_t at, std::optional<std::wstring>& field) {
        const auto length = read_u16(contents, at);
        const auto buffer = read_u32(contents, at + 4);
        if (length.has_value() && buffer.has_value()) {
            field = read_utf16(contents, *buffer, *length);
        }
    };
    read_string(static_cast<std::uint64_t>(*params) + 0x38, out.image_path);   // ImagePathName
    read_string(static_cast<std::uint64_t>(*params) + 0x40, out.command_line); // CommandLine
    return out;
}

// PEB32 -> Ldr -> InLoadOrderModuleList: the main module's FullDllName and
// BaseDllName (the entry whose DllBase equals PEB.ImageBaseAddress).
struct Ldr32Names {
    std::optional<std::wstring> full_dll_name;
    std::optional<std::wstring> base_dll_name;
};

Ldr32Names read_ldr32_main_module_names(const SnapshotContents& contents)
{
    Ldr32Names out;
    const std::uint64_t peb = contents.metadata.peb_address;
    const auto image_base = read_u32(contents, peb + 0x08);
    const auto ldr = read_u32(contents, peb + 0x0C);
    if (!image_base.has_value() || !ldr.has_value() || *ldr == 0) {
        return out;
    }
    const auto head = static_cast<std::uint64_t>(*ldr) + 0x0C; // InLoadOrderModuleList
    auto node = read_u32(contents, head);
    for (int guard = 0; guard < 256 && node.has_value() && *node != 0 && *node != head; ++guard) {
        const auto entry = static_cast<std::uint64_t>(*node);
        const auto base = read_u32(contents, entry + 0x18); // DllBase
        if (base.has_value() && *base == *image_base) {
            const auto read_string = [&](const std::uint64_t at,
                                         std::optional<std::wstring>& field) {
                const auto length = read_u16(contents, at);
                const auto buffer = read_u32(contents, at + 4);
                if (length.has_value() && buffer.has_value()) {
                    field = read_utf16(contents, *buffer, *length);
                }
            };
            read_string(entry + 0x24, out.full_dll_name); // FullDllName
            read_string(entry + 0x2C, out.base_dll_name); // BaseDllName
            return out;
        }
        node = read_u32(contents, entry); // InLoadOrderLinks.Flink
    }
    return out;
}

class CaptureManifestE2E : public testing::Test {
  protected:
    void SetUp() override
    {
        const auto candidate =
            fs::temp_directory_path() /
            ("sheller_capture_manifest_e2e_" + std::to_string(::GetCurrentProcessId()) + "_" +
             std::to_string(++counter_));
        ASSERT_TRUE(fs::create_directory(candidate));
        dir_ = candidate;
        original_path_ = dir_ / "manifest_sample.exe";
        snap_path_ = dir_ / "manifest_sample.snap";

        const auto blob = read_bytes(SHELLER_QIP_X86_BIN);
        ASSERT_FALSE(blob.empty());
        const auto wrapped = capture::wrap_blob(capture::WrapArch::kX86, blob);
        ASSERT_TRUE(wrapped.has_value());
        const auto fixture = inject_manifest(*wrapped);
        ASSERT_TRUE(fixture.has_value());
        original_bytes_ = fixture->bytes;
        xml_rva_ = fixture->xml_rva;
        patched_xml_ = fixture->patched_xml;
        write_bytes(original_path_, original_bytes_);
    }

    void TearDown() override
    {
        if (!dir_.empty()) {
            std::error_code ec;
            fs::remove_all(dir_, ec);
        }
    }

    static inline int counter_{};
    fs::path dir_;
    fs::path original_path_;
    fs::path snap_path_;
    std::vector<std::uint8_t> original_bytes_;
    std::uint32_t xml_rva_{};
    std::vector<std::uint8_t> patched_xml_;
};

TEST_F(CaptureManifestE2E, UnelevatedSpawnOfTheOriginalAnswers740)
{
    // The control the neutralization replaces: CreateProcessW on the original
    // manifest-bearing image fails the elevation check (740). Only a
    // non-elevated host can observe that answer - an elevated runner (CI)
    // starts the image directly, so the control is inapplicable there. The
    // capture case below is elevation-independent and still runs.
    if (process_is_elevated()) {
        GTEST_SKIP() << "the 740 control needs a non-elevated host: an elevated runner "
                        "cannot observe ERROR_ELEVATION_REQUIRED";
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    PROCESS_INFORMATION process{};
    std::wstring command = L"\"" + original_path_.wstring() + L"\"";
    const BOOL created =
        CreateProcessW(original_path_.c_str(), command.data(), nullptr, nullptr, FALSE,
                       CREATE_SUSPENDED, nullptr, nullptr, &startup, &process);
    if (created != 0) {
        TerminateProcess(process.hProcess, 0);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    EXPECT_EQ(created, FALSE);
    EXPECT_EQ(GetLastError(), ERROR_ELEVATION_REQUIRED);
}

TEST_F(CaptureManifestE2E, OutputCannotBeTheInputFile)
{
    // The writer truncates its target: an output path naming the sample -
    // directly or through a hard link - must be refused before the spawn,
    // leaving the original bytes untouched.
    const auto original_bytes = read_bytes(original_path_);
    capture::Options direct{.sample_path = original_path_, .output_path = original_path_};
    const auto refused = capture::detail::run_impl(direct);
    EXPECT_EQ(refused.status, capture::Status::kWriteFailed) << refused.detail;
    EXPECT_EQ(read_bytes(original_path_), original_bytes);

    const auto alias_path = dir_ / "sample_alias.exe";
    ASSERT_TRUE(CreateHardLinkW(alias_path.c_str(), original_path_.c_str(), nullptr) != 0);
    capture::Options aliased{.sample_path = original_path_, .output_path = alias_path};
    const auto alias_refused = capture::detail::run_impl(aliased);
    EXPECT_EQ(alias_refused.status, capture::Status::kWriteFailed) << alias_refused.detail;
    EXPECT_EQ(read_bytes(original_path_), original_bytes);
    EXPECT_EQ(read_bytes(alias_path), original_bytes);
    // Replace the destination after preflight but before the verified open.
    const auto redirected =
        capture::detail::run_impl({.sample_path = original_path_, .output_path = snap_path_}, [&] {
            ASSERT_TRUE(CreateHardLinkW(snap_path_.c_str(), original_path_.c_str(), nullptr));
        });
    EXPECT_EQ(redirected.status, capture::Status::kWriteFailed) << redirected.detail;
    // The input is pinned with FILE_SHARE_READ only, so the alias cannot even be
    // opened for writing (sharing violation) - the identity comparison is the
    // fallback when a destination could be opened. Either refusal is correct;
    // the bytes staying intact is the property that matters.
    const bool refused_by_identity =
        redirected.detail.find("output path is the input sample file") != std::string::npos;
    const bool refused_by_sharing =
        redirected.detail.find("cannot open or identify output") != std::string::npos;
    EXPECT_TRUE(refused_by_identity || refused_by_sharing) << redirected.detail;
    EXPECT_EQ(read_bytes(original_path_), original_bytes);
    EXPECT_EQ(read_bytes(snap_path_), original_bytes);
}

TEST_F(CaptureManifestE2E, InvalidManifestFailsBeforeStagingOrSpawn)
{
    auto malformed = original_bytes_;
    const auto xml = std::search(malformed.begin(), malformed.end(), std::begin(kManifestXml),
                                 std::end(kManifestXml) - 1);
    ASSERT_NE(xml, malformed.end());
    *xml = '!';
    write_bytes(original_path_, malformed);

    const auto staged_paths = [] {
        std::vector<fs::path> paths;
        for (const auto& entry : fs::directory_iterator(fs::temp_directory_path())) {
            if (entry.path().filename().wstring().starts_with(L"sheller_stage_")) {
                paths.push_back(entry.path());
            }
        }
        std::sort(paths.begin(), paths.end());
        return paths;
    };
    const auto before = staged_paths();
    int spawn_attempts = 0;
    const auto result = capture::detail::run_impl(
        {.sample_path = original_path_, .output_path = snap_path_}, [&] { ++spawn_attempts; });
    EXPECT_EQ(result.status, capture::Status::kCaptureFailed) << result.detail;
    EXPECT_EQ(result.detail.find("manifest-invalid-xml"), 0U) << result.detail;
    EXPECT_EQ(spawn_attempts, 0);
    EXPECT_EQ(staged_paths(), before);
    EXPECT_FALSE(fs::exists(snap_path_));
    EXPECT_EQ(read_bytes(original_path_), malformed);
}

TEST_F(CaptureManifestE2E, CaptureStagesAndNeutralizesThenReplays)
{
    capture::Options options{.sample_path = original_path_, .output_path = snap_path_};
    const auto result = capture::detail::run_impl(options);
    ASSERT_EQ(result.status, capture::Status::kOk) << result.detail;

    // The result records the original input, the patch fact and the staged
    // path; the staged copy is already cleaned up.
    EXPECT_NE(result.detail.find("manifest-neutralized"), std::string::npos) << result.detail;
    EXPECT_NE(result.detail.find(original_path_.string()), std::string::npos) << result.detail;
    const auto from = result.detail.find(" to ");
    ASSERT_NE(from, std::string::npos) << result.detail;
    const auto end = result.detail.find_first_of(",;\n", from + 4);
    const fs::path staged_file = result.detail.substr(from + 4, end - (from + 4));
    EXPECT_NE(staged_file.filename().string(), "") << result.detail;
    EXPECT_EQ(staged_file.filename(), original_path_.filename());
    EXPECT_NE(staged_file.parent_path().filename().string().find("sheller_stage_"),
              std::string::npos)
        << staged_file.string();
    EXPECT_FALSE(fs::exists(staged_file)) << "the staged copy must not outlive the capture";

    // The original file's bytes are untouched.
    EXPECT_EQ(read_bytes(original_path_), original_bytes_);

    const auto contents = read_snapshot(snap_path_);
    ASSERT_TRUE(contents.has_value());

    // The mapped image carries the patched manifest at image_base + RVA.
    const auto xml_address = contents->metadata.image_base + xml_rva_;
    const auto* xml_region = region_containing(*contents, xml_address);
    ASSERT_NE(xml_region, nullptr);
    const auto offset = xml_address - xml_region->header.base_address;
    ASSERT_GE(xml_region->content.size(), offset + patched_xml_.size());
    const std::vector<std::uint8_t> captured_xml(
        xml_region->content.begin() + static_cast<std::ptrdiff_t>(offset),
        xml_region->content.begin() + static_cast<std::ptrdiff_t>(offset + patched_xml_.size()));
    EXPECT_EQ(captured_xml, patched_xml_);

    // The PEB and Ldr identity reflect the staged image; the base name stays
    // the original file name.
    const auto peb = read_peb32_strings(*contents);
    ASSERT_TRUE(peb.image_path.has_value());
    EXPECT_EQ(fs::path(*peb.image_path), staged_file);
    ASSERT_TRUE(peb.command_line.has_value());
    EXPECT_EQ(peb.command_line->front(), L'"');
    EXPECT_EQ(fs::path(std::wstring(peb.command_line->begin() + 1, peb.command_line->end() - 1)),
              staged_file);
    const auto ldr = read_ldr32_main_module_names(*contents);
    ASSERT_TRUE(ldr.full_dll_name.has_value());
    EXPECT_EQ(fs::path(*ldr.full_dll_name), staged_file);
    ASSERT_TRUE(ldr.base_dll_name.has_value());
    EXPECT_EQ(fs::path(*ldr.base_dll_name), original_path_.filename());

    // Replay terminates with the fixture's own exit code.
    sheller::engine::SyscallRunOptions run_options;
    run_options.max_instructions = 2000000;
    run_options.timeout_ms = 60000;
    const auto stats = sheller::engine::run_snapshot_syscalls(snap_path_, run_options);
    if (!stats.has_value()) {
        std::printf("manifest replay error=%d ucode=%u blocks=%llu\n",
                    static_cast<int>(stats.error().error), stats.error().unicorn_code,
                    static_cast<unsigned long long>(stats.error().stats.blocks));
    }
    ASSERT_TRUE(stats.has_value());
    EXPECT_TRUE(stats->terminated);
    EXPECT_EQ(stats->exit_code, 0x1234U);
}

} // namespace
