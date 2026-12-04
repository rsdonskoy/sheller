// IAT repair tests: the export mapper resolves bound
// thunks from crafted export tables, the pure pipeline pieces (manifest,
// aggregation, PE probe, IAT audit) behave on hand-built bytes, and - on a
// Windows capture host - the full repair over a real packed.exe dump
// produces a complete verdict with an untouched original. The mapper and the
// repair pipeline are engine-native and portable; the packed acceptance is
// the only Windows-gated part (it needs the real capture route).

#include "../src/loader/imports.h"
#include "capture_detail.h"
#include "log_detail.h"
#include "repair.h"

#include <sheller/capture.h>
#include <sheller/snapshot.h>
#include <sheller/syscallrun.h>
#include <sheller/unpack.h>

#include "../behavior/behavior_rules.h"
#include "../engine/rebuild_probe.h"

#include <gtest/gtest.h>

#include "test_temp.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace unpack = sheller::unpack;

// Captures the diagnostics the repair pipeline delivers through the log
// facade (the verdicts' only presentation channel inside the library).
struct LogCapture {
    struct Record {
        sheller::log::level level{};
        std::string message;
    };

    LogCapture()
    {
        sheller::log::detail::set_sink_impl(
            [this](const sheller::log::level level, const std::string_view message) {
                records.push_back(Record{level, std::string{message}});
            },
            sheller::log::level::kDebug);
    }
    ~LogCapture()
    {
        sheller::log::detail::set_sink_impl({}, sheller::log::level::kWarning);
    }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;

    [[nodiscard]] bool has(const sheller::log::level level, const std::string_view needle) const
    {
        for (const auto& record : records) {
            if (record.level == level && record.message.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    std::vector<Record> records;
};

std::string hex16(const std::uint64_t value)
{
    char buf[17] = {};
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(value));
    return buf;
}

// Environment lookup without the MSVC deprecation warning (the harness is
// opt-in through three variables).
std::string env_value(const char* const name)
{
#ifdef _WIN32
    char* value = nullptr;
    std::size_t length = 0;
    if (_dupenv_s(&value, &length, name) != 0 || value == nullptr) {
        return {};
    }
    std::string out(value);
    std::free(value);
    return out;
#else
    const char* const value = std::getenv(name);
    return value != nullptr ? std::string{value} : std::string{};
#endif
}

// -- byte-crafting helpers ----------------------------------------------------

constexpr std::uint64_t kFakeModuleBase = 0x60000000;
constexpr std::uint64_t kFakeExportVa = kFakeModuleBase + 0x1100;

// A flat (file == memory) PE32+ image exporting one function "fake_export"
// at RVA 0x1100 from module "fake.dll". Just enough structure for the
// engine-native export-directory walk.
std::vector<std::uint8_t> make_export_pe()
{
    std::vector<std::uint8_t> image(0x2000, std::uint8_t{0});
    const auto w8 = [&](const std::uint32_t rva, const std::uint8_t value) { image[rva] = value; };
    const auto w16 = [&](const std::uint32_t rva, const std::uint16_t value) {
        image[rva] = static_cast<std::uint8_t>(value);
        image[rva + 1] = static_cast<std::uint8_t>(value >> 8);
    };
    const auto w32 = [&](const std::uint32_t rva, const std::uint32_t value) {
        w16(rva, static_cast<std::uint16_t>(value));
        w16(rva + 2, static_cast<std::uint16_t>(value >> 16));
    };
    // Consumed by the WIN32-gated packed acceptance only.
    [[maybe_unused]] const auto w64 = [&](const std::uint32_t rva, const std::uint64_t value) {
        w32(rva, static_cast<std::uint32_t>(value));
        w32(rva + 4, static_cast<std::uint32_t>(value >> 32));
    };
    const auto wstr = [&](const std::uint32_t rva, const char* const text) {
        for (std::size_t i = 0; i <= std::strlen(text); ++i) {
            w8(rva + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(text[i]));
        }
    };

    w16(0, 0x5A4D);        // MZ
    w32(0x3C, 0x40);       // e_lfanew
    w32(0x40, 0x00004550); // PE\0\0
    w16(0x44, 0x8664);     // machine
    w16(0x46, 1);          // number of sections
    w16(0x54, 0xF0);       // size of optional header
    w16(0x56, 0x0022);     // characteristics: executable + large address aware
    w16(0x58, 0x020B);     // PE32+ magic
    w32(0x78, 0x1000);     // SectionAlignment
    w32(0x7C, 0x200);      // FileAlignment
    w32(0x90, 0x2000);     // SizeOfImage
    w32(0x94, 0x200);      // SizeOfHeaders
    w32(0xC4, 16);         // NumberOfRvaAndSizes (opt + 0x6C)
    // DataDirectory[0] (export) at optional + 0x70 = 0xC8.
    w32(0xC8, 0x1000);
    w32(0xCC, 0x100);
    // One section header at 0x148: ".edata", RVA 0x1000, raw 0x1000@0x1000.
    wstr(0x148, ".edata");
    w32(0x150, 0x1000); // virtual size
    w32(0x154, 0x1000); // virtual address
    w32(0x158, 0x1000); // size of raw data
    w32(0x15C, 0x1000); // pointer to raw data
    w32(0x168, 0x40000040);

    // Export directory at RVA 0x1000.
    w32(0x1000 + 0x0C, 0x1050); // module name RVA ("fake.dll")
    w32(0x1000 + 0x10, 1);      // ordinal base
    w32(0x1000 + 0x14, 1);      // address table entries
    w32(0x1000 + 0x18, 1);      // number of names
    w32(0x1000 + 0x1C, 0x1060); // address table RVA
    w32(0x1000 + 0x20, 0x1070); // name table RVA
    w32(0x1000 + 0x24, 0x1080); // ordinal table RVA
    wstr(0x1050, "fake.dll");
    w32(0x1060, 0x1100); // function RVA
    w32(0x1070, 0x1090); // name string RVA
    w16(0x1080, 0);      // ordinal index
    wstr(0x1090, "fake_export");
    return image;
}

// A flat PE32+ image whose import directory carries one DLL with `thunks`
// bound addresses (what the capture-time loader leaves in memory).
std::vector<std::uint8_t> make_import_image(const std::vector<std::uint64_t>& thunks)
{
    std::vector<std::uint8_t> image(0x3000, std::uint8_t{0});
    const auto w16 = [&](const std::uint32_t rva, const std::uint16_t value) {
        image[rva] = static_cast<std::uint8_t>(value);
        image[rva + 1] = static_cast<std::uint8_t>(value >> 8);
    };
    const auto w32 = [&](const std::uint32_t rva, const std::uint32_t value) {
        w16(rva, static_cast<std::uint16_t>(value));
        w16(rva + 2, static_cast<std::uint16_t>(value >> 16));
    };
    const auto w64 = [&](const std::uint32_t rva, const std::uint64_t value) {
        w32(rva, static_cast<std::uint32_t>(value));
        w32(rva + 4, static_cast<std::uint32_t>(value >> 32));
    };
    const auto wstr = [&](const std::uint32_t rva, const char* const text) {
        for (std::size_t i = 0; i <= std::strlen(text); ++i) {
            image[rva + i] = static_cast<std::uint8_t>(text[i]);
        }
    };

    w16(0, 0x5A4D);
    w32(0x3C, 0x40);
    w32(0x40, 0x00004550);
    w16(0x44, 0x8664);
    w16(0x46, 1);
    w16(0x54, 0xF0);
    w16(0x56, 0x0022);
    w16(0x58, 0x020B);
    w32(0x78, 0x1000); // SectionAlignment
    w32(0x7C, 0x200);  // FileAlignment
    w32(0x90, 0x3000); // SizeOfImage
    w32(0x94, 0x400);  // SizeOfHeaders
    w32(0xC4, 16);     // NumberOfRvaAndSizes
    w32(0xD0, 0x2000); // DataDirectory[1] (import) RVA
    w32(0xD4, 40);     // size: one descriptor + terminator
    wstr(0x148, ".idata");
    w32(0x150, 0x1000);
    w32(0x154, 0x2000);
    w32(0x158, 0x1000);
    w32(0x15C, 0x2000);
    w32(0x168, 0xC0000040);

    // Import descriptor at RVA 0x2000, terminator at 0x2014.
    w32(0x2000, 0x2100); // OriginalFirstThunk (hint/name array)
    w32(0x200C, 0x2200); // DLL name RVA
    w32(0x2010, 0x2150); // FirstThunk (IAT)
    // Hint/name entry at 0x2100: hint word + function name. The IAT at
    // 0x2150 holds the bound addresses.
    w16(0x2100, 0);
    wstr(0x2102, "fake_export");
    for (std::size_t i = 0; i < thunks.size(); ++i) {
        w64(static_cast<std::uint32_t>(0x2150 + i * 8), thunks[i]);
    }
    wstr(0x2200, "fake.dll");
    return image;
}

// The mapper's fake module registered under its base; the thunks above point
// into it.
unpack::ExportsMapper make_mapper()
{
    unpack::ExportsMapper mapper;
    const auto module = make_export_pe();
    mapper.add_module("fake.dll", kFakeModuleBase, module.data(), module.size());
    return mapper;
}

// -- mapper -------------------------------------------------------------------

TEST(ExportsMapper, ResolvesBoundAddressToName)
{
    auto mapper = make_mapper();
    const auto module = make_export_pe();
    // Diagnose the registration count if the lookup below misses.
    EXPECT_EQ(mapper.add_module("fake.dll", kFakeModuleBase, module.data(), module.size()), 1U)
        << "export table not registered";
    const auto resolved = mapper.resolve(kFakeExportVa);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(resolved->module, "fake.dll");
    EXPECT_EQ(resolved->function, "fake_export");
}

TEST(ExportsMapper, UnmappedAddressResolvesNothing)
{
    const auto mapper = make_mapper();
    EXPECT_FALSE(mapper.resolve(kFakeModuleBase + 0x1800).has_value());
    EXPECT_FALSE(mapper.resolve(0).has_value());
}

// -- pure pipeline pieces ------------------------------------------------------

TEST(RepairPieces, ParsesManifestLines)
{
    const auto entries =
        unpack::parse_manifest("0000000040000000 000000003000 01000000 00000040 0000000040000000\n"
                               "garbage line\n");
    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].base, 0x40000000U);
    EXPECT_EQ(entries[0].size, 0x3000U);
    EXPECT_EQ(entries[0].type, 0x01000000U);
}

TEST(RepairPieces, AggregatesAdjacentSameTypeRegions)
{
    const unpack::ManifestEntry a{0x40000000, 0x1000, 0x01000000, 0x80, 0x40000000};
    const unpack::ManifestEntry b{0x40001000, 0x2000, 0x01000000, 0x80, 0x40002000};
    const unpack::ManifestEntry c{0x40005000, 0x1000, 0x01000000, 0x80, 0x40005000};
    const unpack::ManifestEntry d{0x40006000, 0x1000, 0x00020000, 0x04, 0x40006000};
    const auto merged = unpack::aggregate_regions({a, b, c, d});
    ASSERT_EQ(merged.size(), 3U);
    EXPECT_EQ(merged[0].base, 0x40000000U);
    EXPECT_EQ(merged[0].size, 0x3000U);
    EXPECT_EQ(merged[1].base, 0x40005000U);
    EXPECT_EQ(merged[2].type, 0x00020000U);
}

TEST(RepairPieces, ProbesSizeOfImage)
{
    auto image = make_import_image({});
    // SizeOfImage at optional + 0x38: e_lfanew(0x40) + 0x50 = 0x90.
    image[0x90] = 0x00;
    image[0x91] = 0x30;
    const auto size = unpack::probe_size_of_image(image.data(), image.size());
    ASSERT_TRUE(size.has_value());
    EXPECT_EQ(*size, 0x3000U);
    image[0] = 'X'; // broken MZ
    EXPECT_FALSE(unpack::probe_size_of_image(image.data(), image.size()).has_value());
}

TEST(RepairPieces, AuditsCoveredAndUncoveredThunks)
{
    const auto mapper = make_mapper();
    const auto image = make_import_image({kFakeExportVa, kFakeModuleBase + 0x1800});
    const auto audit = unpack::audit_imports(image.data(), image.size(), mapper);
    EXPECT_EQ(audit.covered_count, 1U);
    ASSERT_EQ(audit.uncovered.size(), 1U);
    EXPECT_EQ(audit.uncovered[0].rva, 0x2158U);
    EXPECT_EQ(audit.uncovered[0].va, kFakeModuleBase + 0x1800U);
}

TEST(RepairPieces, ResidualAuditClassifiesRepairedThunks)
{
    // Unrepaired absolute thunk: residual (not name-record form).
    const auto raw = make_import_image({kFakeExportVa});
    const auto raw_audit = unpack::audit_residual_abs_va(raw.data(), raw.size());
    EXPECT_EQ(raw_audit.covered_count, 0U);
    ASSERT_EQ(raw_audit.residual.size(), 1U);
    EXPECT_EQ(raw_audit.residual[0].va, kFakeExportVa);

    // Repaired to name-record form: the thunk points at a hint/name record
    // inside the image (hint word + printable name + NUL) - covered, zero
    // residual. A second thunk still holding the absolute VA stays residual.
    auto repaired = make_import_image({kFakeExportVa, kFakeModuleBase + 0x1800});
    // find the import thunks via the same walk the audit uses
    const std::uint32_t e_lfanew = static_cast<std::uint32_t>(repaired[0x3c]) |
                                   (static_cast<std::uint32_t>(repaired[0x3d]) << 8);
    std::uint32_t import_rva = 0;
    for (int i = 0; i < 4; ++i) {
        // DataDirectory[1] = Import (base 0x70 + entry size 8); the RVA is
        // 4 bytes - the old i<8 loop shifted the directory SIZE into the
        // value (shift >= 32 is UB; new toolchains fold it differently)
        import_rva |= static_cast<std::uint32_t>(repaired[e_lfanew + 0x18 + 0x78 + i]) << (8 * i);
    }
    const auto first_thunk = [&]() {
        for (std::uint32_t desc = import_rva;; desc += 20) {
            const auto name_rva = static_cast<std::uint32_t>(repaired[desc + 12]) |
                                  (static_cast<std::uint32_t>(repaired[desc + 13]) << 8);
            const auto ft = static_cast<std::uint32_t>(repaired[desc + 16]) |
                            (static_cast<std::uint32_t>(repaired[desc + 17]) << 8);
            if (name_rva == 0 && ft == 0) {
                return 0U;
            }
            if (ft != 0) {
                return ft;
            }
        }
    }();
    ASSERT_NE(first_thunk, 0U);
    // synthesize a hint/name record for the fake export at a fresh offset
    const std::uint32_t record_rva = 0x2600;
    repaired[record_rva] = 0;
    repaired[record_rva + 1] = 0; // hint
    const char name[] = "fake_export";
    std::memcpy(repaired.data() + record_rva + 2, name, sizeof name);
    // thunk[0] -> name record; thunk[1] keeps the absolute VA (residual).
    // Four bytes: record_rva is 32-bit and shifting it by >= 32 is UB -
    // the old i<8 loop duplicated the low half into the high bytes on the
    // current toolchain, so the audit read 0x260000002600 (never a record).
    for (int i = 0; i < 4; ++i) {
        repaired[first_thunk + i] = static_cast<std::uint8_t>((record_rva >> (8 * i)) & 0xFF);
        repaired[first_thunk + 4 + i] = 0;
    }
    const auto audit = unpack::audit_residual_abs_va(repaired.data(), repaired.size());
    EXPECT_EQ(audit.covered_count, 1U);
    ASSERT_EQ(audit.residual.size(), 1U);
    EXPECT_EQ(audit.residual[0].va, kFakeModuleBase + 0x1800U);
}

TEST(RepairPieces, ResidualAuditZeroImportTriviallyClean)
{
    // A PE whose import directory RVA is zero: nothing to walk, trivially
    // zero residual (the zero-import branch).
    const auto image = make_import_image({});
    auto audit = unpack::audit_residual_abs_va(image.data(), image.size());
    EXPECT_EQ(audit.residual.size(), 0U);
    EXPECT_EQ(audit.covered_count, 0U);
}

// -- full pipeline over a crafted snapshot + dump directory --------------------

class RepairDumpEnv : public testing::Test {
  protected:
    void SetUp() override
    {
        dir_ = sheller_test::temp_path("sheller_iat_repair_test");
        fs::remove_all(dir_);
        fs::create_directories(dir_);
        snapshot_ = dir_ / "crafted.snap";
        write_snapshot(snapshot_);
        dump_ = dir_ / "dump";
        fs::create_directories(dump_);
        // Two image regions (complete + partial) and one bare buffer. The
        // partial image sits non-adjacent so the two stay separate repair
        // candidates.
        write_dump_region(0x40000000, make_import_image({kFakeExportVa}));
        write_dump_region(0x40005000, make_import_image({kFakeExportVa, kFakeModuleBase + 0x1800}));
        write_dump_region(0x50000000, std::vector<std::uint8_t>(0x1000, 0xAB));
        std::string manifest;
        manifest += "0000000040000000 000000003000 01000000 00000040 0000000040000000\n";
        manifest += "0000000040005000 000000003000 01000000 00000040 0000000040005000\n";
        manifest += "0000000050000000 000000001000 00020000 00000004 0000000050000000\n";
        write_file(dump_ / "manifest.txt", manifest);
        out_ = dir_ / "out";
    }

    void write_snapshot(const fs::path& path)
    {
        std::ofstream out(path, std::ios::binary);
        sheller::snapshot::Writer writer(out);
        // region_count must start at 0: the Writer seeds its counter from
        // the header and finalize writes the number of write_region calls.
        static_cast<void>(writer.write_header({1, 64, 0}));
        sheller::snapshot::Registers registers{};
        registers.rip = kFakeModuleBase + 0x1100; // entry inside the module
        static_cast<void>(writer.write_registers(registers));
        sheller::snapshot::Metadata metadata;
        metadata.teb_address = 0x10000; // TEB page, laid out below
        metadata.image_base = kFakeModuleBase;
        metadata.entry_address = registers.rip;
        static_cast<void>(writer.write_metadata(metadata));
        // The module region plus the PEB/Ldr scaffolding the engine's module
        // walk reads (TEB+0x60 → PEB, PEB+0x18 → Ldr, Ldr+0x10 → entry),
        // all page aligned.
        const auto module = make_export_pe();
        write_region(writer, kFakeModuleBase, module);

        std::vector<std::uint8_t> teb(0x1000, 0);
        w64_at(teb, 0x60, 0x11000); // TEB.ProcessEnvironmentBlock
        write_region(writer, 0x10000, teb);
        std::vector<std::uint8_t> peb(0x1000, 0);
        w64_at(peb, 0x18, 0x12000); // PEB.Ldr
        write_region(writer, 0x11000, peb);
        std::vector<std::uint8_t> ldr(0x1000, 0);
        w64_at(ldr, 0x10, 0x13000); // InLoadOrderModuleList.Flink
        write_region(writer, 0x12000, ldr);
        std::vector<std::uint8_t> entry(0x1000, 0);
        w64_at(entry, 0x00, 0x13000);         // Flink (self: single-entry list)
        w64_at(entry, 0x08, 0x13000);         // Blink
        w64_at(entry, 0x30, kFakeModuleBase); // DllBase
        w32_at(entry, 0x40, 0x2000);          // SizeOfImage
        w16_at(entry, 0x58, 8);               // BaseDllName.Length (bytes)
        w64_at(entry, 0x60, 0x14000);         // BaseDllName.Buffer
        write_region(writer, 0x13000, entry);
        std::vector<std::uint8_t> name(0x1000, 0);
        name[0] = 'f';
        name[1] = 0;
        name[2] = 'a';
        name[3] = 0;
        name[4] = 'k';
        name[5] = 0;
        name[6] = 'e';
        name[7] = 0; // UTF-16 "fake"
        write_region(writer, 0x14000, name);
        static_cast<void>(writer.finalize_region_count());
    }

    static void w64_at(std::vector<std::uint8_t>& bytes, const std::size_t offset,
                       const std::uint64_t value)
    {
        for (std::size_t i = 0; i < 8; ++i) {
            bytes[offset + i] = static_cast<std::uint8_t>(value >> (i * 8));
        }
    }

    static void w32_at(std::vector<std::uint8_t>& bytes, const std::size_t offset,
                       const std::uint32_t value)
    {
        for (std::size_t i = 0; i < 4; ++i) {
            bytes[offset + i] = static_cast<std::uint8_t>(value >> (i * 8));
        }
    }

    static void w16_at(std::vector<std::uint8_t>& bytes, const std::size_t offset,
                       const std::uint16_t value)
    {
        bytes[offset] = static_cast<std::uint8_t>(value);
        bytes[offset + 1] = static_cast<std::uint8_t>(value >> 8);
    }

    static void write_region(sheller::snapshot::Writer& writer, const std::uint64_t base,
                             const std::vector<std::uint8_t>& bytes)
    {
        sheller::snapshot::RegionHeader header;
        header.base_address = base;
        header.size = bytes.size();
        header.protection = 0x40;
        header.type = 0x01000000;
        header.content = sheller::snapshot::kContentPresent;
        static_cast<void>(writer.write_region(header, bytes.data()));
    }

    void write_dump_region(const std::uint64_t base, const std::vector<std::uint8_t>& bytes)
    {
        char name[24] = {};
        std::snprintf(name, sizeof name, "%016llx.bin", static_cast<unsigned long long>(base));
        write_file(dump_ / name, std::string(bytes.begin(), bytes.end()));
    }

    static void write_file(const fs::path& path, const std::string& content)
    {
        std::ofstream out(path, std::ios::binary);
        out << content;
    }

    fs::path dir_;
    fs::path snapshot_;
    fs::path dump_;
    fs::path out_;
};

TEST_F(RepairDumpEnv, CompletePartialAndNotImageVerdicts)
{
    LogCapture logs;
    const auto summary = unpack::repair_dump(snapshot_, dump_, out_);
    ASSERT_TRUE(summary.has_value()) << "repair error=" << static_cast<int>(summary.error());
    ASSERT_EQ(summary->regions.size(), 3U);
    EXPECT_EQ(summary->regions[0].verdict, unpack::RepairVerdict::kComplete);
    EXPECT_EQ(summary->regions[1].verdict, unpack::RepairVerdict::kPartial);
    ASSERT_EQ(summary->regions[1].uncovered.size(), 1U);
    EXPECT_EQ(summary->regions[2].verdict, unpack::RepairVerdict::kNotImage);

    // The verdicts' only library-side presentation is the diagnostics log:
    // one info per region, one debug per uncovered thunk, structural fields
    // serve as the truth. No report file exists any more.
    EXPECT_TRUE(logs.has(sheller::log::level::kInfo, "verdict=complete"));
    EXPECT_TRUE(logs.has(sheller::log::level::kInfo, "verdict=partial"));
    EXPECT_TRUE(logs.has(sheller::log::level::kInfo, "verdict=not-image"));
    const auto& uncovered = summary->regions[1].uncovered[0];
    EXPECT_TRUE(logs.has(sheller::log::level::kDebug,
                         "uncovered rva=" + hex16(uncovered.rva) + " va=" + hex16(uncovered.va)));
    for (const auto& region : summary->regions) {
        const auto base = hex16(region.base);
        bool found = false;
        for (const auto& record : logs.records) {
            if (record.level == sheller::log::level::kInfo &&
                record.message.find("repair region " + base) != std::string::npos) {
                found = true;
                // The logged uncovered count must equal the structural field
                // (the not-image verdict has no import audit and no count).
                if (region.verdict == unpack::RepairVerdict::kComplete ||
                    region.verdict == unpack::RepairVerdict::kPartial) {
                    EXPECT_NE(
                        record.message.find("uncovered=" + std::to_string(region.uncovered.size())),
                        std::string::npos)
                        << record.message;
                }
            }
        }
        EXPECT_TRUE(found) << "no info record for region " << base;
    }
    EXPECT_FALSE(fs::exists(out_ / "repair_report.txt"));

    // Residual absolute-VA audit: the complete region
    // must come back empty; the partial region's residuals are exactly its
    // uncovered thunks keeping their bound VAs.
    EXPECT_TRUE(summary->regions[0].residual_abs_va.empty());
    ASSERT_EQ(summary->regions[1].residual_abs_va.size(), summary->regions[1].uncovered.size());
    EXPECT_EQ(summary->regions[1].residual_abs_va[0].rva, summary->regions[1].uncovered[0].rva);
    EXPECT_EQ(summary->regions[1].residual_abs_va[0].va, summary->regions[1].uncovered[0].va);
    EXPECT_TRUE(logs.has(sheller::log::level::kInfo, "residual_abs=0"));
}

TEST_F(RepairDumpEnv, FailedRegionLogsWarning)
{
    // Corrupt one dump chunk: its size no longer matches the manifest, so
    // the region fails structurally and the reason rides a warning record.
    const auto victim = [&] {
        for (const auto& entry : fs::directory_iterator(dump_)) {
            if (entry.path().extension() == ".bin") {
                return entry.path();
            }
        }
        return fs::path{};
    }();
    ASSERT_FALSE(victim.empty());
    fs::remove(victim);

    LogCapture logs;
    const auto summary = unpack::repair_dump(snapshot_, dump_, out_);
    ASSERT_TRUE(summary.has_value());
    bool failed = false;
    for (const auto& region : summary->regions) {
        failed = failed || region.verdict == unpack::RepairVerdict::kFailed;
    }
    EXPECT_TRUE(failed);
    EXPECT_TRUE(logs.has(sheller::log::level::kWarning, "verdict=failed detail="));
    EXPECT_FALSE(fs::exists(out_ / "repair_report.txt"));
}

TEST_F(RepairDumpEnv, DeterministicOutputs)
{
    const auto out_b = dir_ / "out_b";
    static_cast<void>(unpack::repair_dump(snapshot_, dump_, out_));
    static_cast<void>(unpack::repair_dump(snapshot_, dump_, out_b));
    const auto file_hash = [](const fs::path& path) {
        std::ifstream in(path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {});
    };
    for (const auto& entry : fs::directory_iterator(out_)) {
        const auto mirror = out_b / entry.path().filename();
        ASSERT_TRUE(fs::exists(mirror)) << entry.path();
        EXPECT_EQ(file_hash(entry.path()), file_hash(mirror)) << entry.path();
    }
}

TEST_F(RepairDumpEnv, OriginalDumpUntouched)
{
    const auto bin = dump_ / "0000000040000000.bin";
    const auto before = [&bin] {
        std::ifstream in(bin, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {});
    }();
    static_cast<void>(unpack::repair_dump(snapshot_, dump_, out_));
    EXPECT_EQ(before, [&bin] {
        std::ifstream in(bin, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {});
    }());
}

namespace {

// Reads a whole file as bytes (repaired copies, snapshots).
std::vector<std::uint8_t> read_whole(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Byte-compares two repair output trees: same file set, same bytes.
void expect_same_output_trees(const fs::path& a_dir, const fs::path& b_dir)
{
    ASSERT_TRUE(fs::exists(a_dir)) << a_dir;
    ASSERT_TRUE(fs::exists(b_dir)) << b_dir;
    std::vector<std::string> names;
    for (const auto& entry : fs::directory_iterator(a_dir)) {
        names.push_back(entry.path().filename().string());
    }
    std::sort(names.begin(), names.end());
    ASSERT_FALSE(names.empty()) << a_dir << " produced no repaired copies";
    for (const auto& name : names) {
        ASSERT_TRUE(fs::exists(b_dir / name)) << name << " missing from " << b_dir;
        EXPECT_EQ(read_whole(a_dir / name), read_whole(b_dir / name)) << name;
    }
    std::vector<std::string> b_names;
    for (const auto& entry : fs::directory_iterator(b_dir)) {
        b_names.push_back(entry.path().filename().string());
    }
    std::sort(b_names.begin(), b_names.end());
    EXPECT_EQ(names, b_names) << "output file sets differ";
}

// Field-by-field structural equality of two thunk lists (UncoveredThunk is
// an aggregate without a synthesized operator==).
void expect_thunk_lists_equal(const std::vector<unpack::UncoveredThunk>& a,
                              const std::vector<unpack::UncoveredThunk>& b, const char* what,
                              const std::size_t region)
{
    ASSERT_EQ(a.size(), b.size()) << what << " region " << region;
    for (std::size_t i = 0; i < a.size(); ++i) {
        EXPECT_EQ(a[i].rva, b[i].rva) << what << " region " << region << " entry " << i;
        EXPECT_EQ(a[i].va, b[i].va) << what << " region " << region << " entry " << i;
    }
}

// Field-by-field structural equality of two repairs' region reports.
void expect_regions_equal(const std::vector<unpack::RegionRepairReport>& a,
                          const std::vector<unpack::RegionRepairReport>& b)
{
    ASSERT_EQ(a.size(), b.size());
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto& x = a[i];
        const auto& y = b[i];
        EXPECT_EQ(x.base, y.base) << "region " << i;
        EXPECT_EQ(x.size, y.size) << "region " << i;
        EXPECT_EQ(x.verdict, y.verdict) << "region " << i;
        EXPECT_EQ(x.truncated, y.truncated) << "region " << i;
        EXPECT_EQ(x.expected_bytes, y.expected_bytes) << "region " << i;
        EXPECT_EQ(x.actual_bytes, y.actual_bytes) << "region " << i;
        EXPECT_EQ(x.first_dirty_page, y.first_dirty_page) << "region " << i;
        expect_thunk_lists_equal(x.uncovered, y.uncovered, "uncovered", i);
        expect_thunk_lists_equal(x.residual_abs_va, y.residual_abs_va, "residual", i);
        EXPECT_EQ(x.detail, y.detail) << "region " << i;
    }
}

// Field-by-field structural equality of two repair summaries.
void expect_summaries_equal(const unpack::RepairSummary& a, const unpack::RepairSummary& b)
{
    expect_regions_equal(a.regions, b.regions);
    EXPECT_EQ(a.oep_found, b.oep_found);
    EXPECT_EQ(a.oep_va, b.oep_va);
    EXPECT_EQ(a.oep_rva, b.oep_rva);
}

} // namespace

// Route symmetry, equivalent-input determinism: the same valid inputs (the
// snapshot's module map and export bytes, its repairable page bytes, the same
// dump/manifest content) expressed in the two container forms repair_dump
// accepts - the snapshot file (path form, the run --dump flow) and the same
// bytes in memory (the one-shot unpack flow's form) - must produce identical
// repaired copies and identical structured verdicts.
TEST_F(RepairDumpEnv, EquivalentContainerFormsRepairIdentically)
{
    auto snapshot_bytes = read_whole(snapshot_);
    ASSERT_FALSE(snapshot_bytes.empty());

    const auto out_bytes = dir_ / "out_bytes";
    const auto by_path = unpack::repair_dump(snapshot_, dump_, out_);
    ASSERT_TRUE(by_path.has_value())
        << "path-form repair error=" << static_cast<int>(by_path.error());
    const auto by_bytes = unpack::repair_dump(snapshot_bytes, dump_, out_bytes);
    ASSERT_TRUE(by_bytes.has_value())
        << "bytes-form repair error=" << static_cast<int>(by_bytes.error());
    expect_summaries_equal(*by_path, *by_bytes);
    expect_same_output_trees(out_, out_bytes);

    // The dump directory is only ever read, in both forms.
    const auto dump_fingerprint = [&] {
        std::vector<std::pair<std::string, std::vector<std::uint8_t>>> files;
        for (const auto& entry : fs::directory_iterator(dump_)) {
            files.emplace_back(entry.path().filename().string(), read_whole(entry.path()));
        }
        std::sort(files.begin(), files.end());
        return files;
    };
    const auto before = dump_fingerprint();
    static_cast<void>(unpack::repair_dump(snapshot_, dump_, dir_ / "out_again_path"));
    static_cast<void>(unpack::repair_dump(snapshot_bytes, dump_, dir_ / "out_again_bytes"));
    EXPECT_EQ(before, dump_fingerprint()) << "the dump directory changed under repair";
    // Cross-run determinism: the second repair over the same inputs must
    // reproduce the first run's copies exactly (both container forms).
    expect_same_output_trees(out_, dir_ / "out_again_path");
    expect_same_output_trees(out_bytes, dir_ / "out_again_bytes");

    // World-source attribution: the repaired complete region's import table
    // must carry the identities the snapshot's OWN module map resolved. The
    // names live nowhere but the snapshot world ("fake.dll" exports
    // "fake_export" from the crafted image; no host catalog has them), so a
    // host-directory read could never produce this repair.
    const auto repaired = read_whole(out_ / "repaired_0000000040000000.exe");
    ASSERT_GE(repaired.size(), 0x3000U);
    const auto r32 = [&repaired](const std::size_t at) {
        return static_cast<std::uint32_t>(repaired[at]) |
               (static_cast<std::uint32_t>(repaired[at + 1]) << 8) |
               (static_cast<std::uint32_t>(repaired[at + 2]) << 16) |
               (static_cast<std::uint32_t>(repaired[at + 3]) << 24);
    };
    const auto e_lfanew = r32(0x3C);
    ASSERT_EQ(repaired[e_lfanew], 'P');
    const auto import_rva = r32(e_lfanew + 0x18 + 0x70 + 8); // DataDirectory[1]
    ASSERT_NE(import_rva, 0U);
    ASSERT_LT(import_rva + 20U, repaired.size());
    const auto name_rva = r32(import_rva + 12);
    const auto first_thunk = r32(import_rva + 16);
    ASSERT_NE(name_rva, 0U);
    ASSERT_NE(first_thunk, 0U);
    ASSERT_LT(name_rva + 8U, repaired.size());
    ASSERT_LT(first_thunk + 8U, repaired.size());
    std::string dll_name(reinterpret_cast<const char*>(repaired.data() + name_rva), 8);
    dll_name.resize(dll_name.find('\0'));
    // The module identity is the snapshot world's own Ldr BaseDllName
    // ("fake" - the crafted entry carries no .dll suffix); no host catalog
    // module can supply it.
    EXPECT_EQ(dll_name, "fake");
    // The bound thunk was rewritten to an in-image hint/name record carrying
    // the world-resolved function name (the raw absolute VA is gone).
    const auto r64 = [&repaired](const std::size_t at) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            value |= static_cast<std::uint64_t>(repaired[at + i]) << (8 * i);
        }
        return value;
    };
    const auto thunk = r64(first_thunk);
    EXPECT_NE(thunk, kFakeExportVa) << "the absolute world VA survived the repair";
    ASSERT_LT(thunk, repaired.size());
    ASSERT_LT(thunk + 2U + 11U, repaired.size()); // hint word + "fake_export"
    EXPECT_EQ(repaired[thunk], 0);
    EXPECT_EQ(repaired[thunk + 1], 0);
    EXPECT_EQ(std::memcmp(repaired.data() + thunk + 2, "fake_export", 11), 0)
        << "the repaired thunk's name record does not carry the world's export name";
}

// OEP stamp route symmetry: the oep-candidate sequence is one of the pinned
// equivalent inputs, so both container forms stamp the first candidate inside
// a repaired region into AddressOfEntryPoint and report it - the same
// mechanism that wrote 0x53eb8 into the capture product - with byte-identical
// copies and a non-matching candidate applying nothing.
TEST_F(RepairDumpEnv, OepStampSymmetricAcrossContainerForms)
{
    auto snapshot_bytes = read_whole(snapshot_);
    ASSERT_FALSE(snapshot_bytes.empty());
    constexpr std::uint64_t kCompleteBase = 0x40000000;
    const std::vector<std::uint64_t> oep_candidates{kCompleteBase + 0x1234};

    const auto out_path = dir_ / "out_oep_path";
    const auto out_bytes = dir_ / "out_oep_bytes";
    const auto by_path = unpack::repair_dump(snapshot_, dump_, out_path, oep_candidates);
    ASSERT_TRUE(by_path.has_value());
    const auto by_bytes = unpack::repair_dump(snapshot_bytes, dump_, out_bytes, oep_candidates);
    ASSERT_TRUE(by_bytes.has_value());
    expect_summaries_equal(*by_path, *by_bytes);
    expect_same_output_trees(out_path, out_bytes);

    ASSERT_TRUE(by_path->oep_found);
    EXPECT_EQ(by_path->oep_va, kCompleteBase + 0x1234U);
    EXPECT_EQ(by_path->oep_rva, 0x1234U);
    // The stamp landed in both copies' optional header (AddressOfEntryPoint,
    // optional + 0x10): file offset == RVA in the header region.
    for (const auto* dir : {&out_path, &out_bytes}) {
        const auto image = read_whole(*dir / "repaired_0000000040000000.exe");
        ASSERT_GE(image.size(), 0x100U);
        const auto e_lfanew =
            static_cast<std::size_t>(image[0x3C]) | (static_cast<std::size_t>(image[0x3D]) << 8);
        const auto entry = static_cast<std::uint32_t>(image[e_lfanew + 0x18 + 0x10]) |
                           (static_cast<std::uint32_t>(image[e_lfanew + 0x18 + 0x11]) << 8) |
                           (static_cast<std::uint32_t>(image[e_lfanew + 0x18 + 0x12]) << 16) |
                           (static_cast<std::uint32_t>(image[e_lfanew + 0x18 + 0x13]) << 24);
        EXPECT_EQ(entry, 0x1234U) << *dir;
    }

    // A candidate outside every repaired region applies nothing (the
    // not-image region at 0x50000000 never produces a copy to stamp).
    const auto out_miss = dir_ / "out_oep_miss";
    const auto miss =
        unpack::repair_dump(snapshot_, dump_, out_miss, std::vector<std::uint64_t>{0x7F000000});
    ASSERT_TRUE(miss.has_value());
    EXPECT_FALSE(miss->oep_found);
    EXPECT_EQ(miss->oep_va, 0U);
    EXPECT_EQ(miss->oep_rva, 0U);
    // Its region verdicts equal the stamped run's; the complete region's copy
    // differs from the stamped one exactly by the entry-point field (all four
    // bytes of it - whatever the pre-stamp value was).
    expect_regions_equal(miss->regions, by_path->regions);
    const auto baseline = read_whole(out_miss / "repaired_0000000040000000.exe");
    auto stamped = read_whole(out_path / "repaired_0000000040000000.exe");
    ASSERT_EQ(baseline.size(), stamped.size());
    const auto e_lf =
        static_cast<std::size_t>(stamped[0x3C]) | (static_cast<std::size_t>(stamped[0x3D]) << 8);
    constexpr std::size_t kEntryField = 0x18 + 0x10; // optional header + AddressOfEntryPoint
    for (std::size_t i = 0; i < 4; ++i) {
        stamped[e_lf + kEntryField + i] = baseline[e_lf + kEntryField + i];
    }
    EXPECT_EQ(baseline, stamped) << "only the AddressOfEntryPoint field may differ";
}

#ifdef _WIN32

// -- real-corpus acceptance: packed.exe dump repairs complete ------------------

fs::path capture_to(const char* sample_path, const std::string& name)
{
    const auto dir = sheller_test::temp_path("sheller_iat_repair_test");
    fs::create_directories(dir);
    const auto snapshot = dir / name;
    const auto captured = sheller::capture::detail::run_impl(
        sheller::capture::Options{.sample_path = sample_path, .output_path = snapshot});
    EXPECT_EQ(captured.status, sheller::capture::Status::kOk) << captured.detail;
    return snapshot;
}

TEST(RepairPipeline, PackedSampleRepairsCompletely)
{
#ifndef SHELLER_SAMPLE_PACKED_PATH
    GTEST_SKIP() << "no packed corpus path configured";
#else
    const auto snapshot = capture_to(SHELLER_SAMPLE_PACKED_PATH, "iat_packed.snap");
    const auto dump = sheller_test::temp_path("sheller_iat_packed_dump");
    fs::remove_all(dump);

    sheller::engine::SyscallRunOptions options;
    // The UPX stub decompresses ~3M blocks: the default 1M-instruction
    // budget stops mid-unpack, so the acceptance run is unbounded.
    options.max_instructions = 0;
    options.timeout_ms = 300000;
    options.dump_directory = dump;
    const auto probe = sheller::engine::detail::attribute_snapshot_modules(snapshot);
    ASSERT_TRUE(probe.has_value());
    sheller::behavior::BehaviorRules rules([&] {
        sheller::behavior::BehaviorRulesParams params;
        params.teb_address = probe->teb_address;
        params.peb_address = probe->peb_address;
        params.sample_image_base = probe->image_base;
        params.sample_image_size = probe->image_size;
        for (const auto& image : probe->images) {
            params.modules.push_back(image.module);
        }
        return params;
    }());
    std::vector<std::uint64_t> oep_candidates;
    int emitted = 0;
    rules.set_event_emitter([&](const sheller::EventTypeId type,
                                const sheller::EventPreamble& preamble,
                                const std::span<const std::uint8_t>) {
        ++emitted;
        if (type == sheller::EventTypeId::kOepCandidate) {
            oep_candidates.push_back(preamble.pc);
        }
    });
    // The fact seam has no public options slot: the channel rides beside.
    sheller::engine::FactChannel fact_channel;
    fact_channel.behavior_sink = [&rules](const sheller::engine::BehaviorFact& fact) {
        rules.on_fact(fact);
    };
    options.event_sink =
        [&](const sheller::EventTypeId type, const sheller::EventPreamble& preamble,
            const std::span<const std::uint8_t> fields) { rules.on_event(type, preamble, fields); };
    const auto stats =
        sheller::engine::detail::run_snapshot_syscalls_with_facts(snapshot, options, fact_channel);
    // The dump must exist regardless of the stop kind: the corpus run stops
    // on the instruction budget inside the CRT startup, still after unpacking.
    ASSERT_TRUE(fs::exists(dump / "manifest.txt"));

    const auto out = sheller_test::temp_path("sheller_iat_packed_out");
    fs::remove_all(out);
    ASSERT_FALSE(oep_candidates.empty())
        << "the packed run identified no OEP candidate (total judgment events=" << emitted << ")";
    const auto summary = unpack::repair_dump(snapshot, dump, out, oep_candidates);
    ASSERT_TRUE(summary.has_value());
    ASSERT_TRUE(summary->oep_found);
    ASSERT_EQ(summary->oep_va, oep_candidates.front());

    const unpack::RegionRepairReport* complete = nullptr;
    for (const auto& region : summary->regions) {
        if (region.verdict == unpack::RepairVerdict::kComplete &&
            region.size >= 0x80000) { // the unpacked body region
            complete = &region;
        }
    }
    ASSERT_NE(complete, nullptr) << "no complete verdict for the unpacked image region";

    // The repaired copy parses as a PE with a name-import directory.
    const auto repaired = out / ("repaired_" + [&] {
                              char name[17] = {};
                              std::snprintf(name, sizeof name, "%016llx",
                                            static_cast<unsigned long long>(complete->base));
                              return std::string(name);
                          }() + ".exe");
    std::ifstream in(repaired, std::ios::binary);
    ASSERT_TRUE(in) << repaired;
    const std::string bytes((std::istreambuf_iterator<char>(in)), {});
    EXPECT_GE(bytes.size(), 0x200U);
    EXPECT_EQ(bytes[0], 'M');
    EXPECT_EQ(bytes[1], 'Z');
#endif
}

#endif // _WIN32

// Zero-drift harness for the x64 corpora: repair a pre-captured
// snapshot+dump pair (no live capture), so two builds see byte-identical
// inputs. `.unp` bytes across separate captures are NOT comparable - the
// image keeps ASLR-bound runtime VAs - so the drift gate must feed one fixed
// pair. Configure with SHELLER_REPAIR_SNAP / SHELLER_REPAIR_DUMP /
// SHELLER_REPAIR_OUT; skips otherwise.
TEST(RepairPipeline, FixedCorpusZeroDriftHarness)
{
    const auto snap = env_value("SHELLER_REPAIR_SNAP");
    const auto dump = env_value("SHELLER_REPAIR_DUMP");
    const auto out = env_value("SHELLER_REPAIR_OUT");
    if (snap.empty() || dump.empty() || out.empty()) {
        GTEST_SKIP() << "fixed corpus inputs not configured";
    }
    const fs::path out_dir{out};
    fs::remove_all(out_dir);
    fs::create_directories(out_dir);
    const auto summary = unpack::repair_dump(fs::path{snap}, fs::path{dump}, out_dir);
    ASSERT_TRUE(summary.has_value()) << "repair error=" << static_cast<int>(summary.error());
    std::ofstream text(out_dir / "summary.txt");
    for (const auto& region : summary->regions) {
        text << std::hex << region.base << ' ' << region.size << ' '
             << static_cast<int>(region.verdict) << ' ' << std::dec << region.truncated << ' '
             << region.expected_bytes << ' ' << region.actual_bytes << ' ' << region.covered << ' '
             << region.uncovered.size() << ' ' << region.residual_abs_va.size() << ' '
             << region.detail << '\n';
    }
    text << "oep " << summary->oep_found << ' ' << std::hex << summary->oep_va << ' '
         << summary->oep_rva << '\n';
}

// -- PE32 crafting helpers ----------------------------------------------------

struct Pe32ExportSpec {
    std::uint32_t rva{};
    const char* name{}; // nullptr = unnamed ordinal export
};

// A flat PE32 image exporting the requested table. Positions are the same
// RVAs the PE32+ helper uses (0x1000 export dir, 0x1100 functions,
// 0x1200 names, 0x1300 ordinals, 0x1400 strings); function bodies live at
// the caller-chosen RVAs.
std::vector<std::uint8_t> make_pe32_export_module(const char* module_name,
                                                  const std::vector<Pe32ExportSpec>& exports)
{
    std::vector<std::uint8_t> image(0x2000, std::uint8_t{0});
    const auto w16 = [&](const std::uint32_t rva, const std::uint16_t value) {
        image[rva] = static_cast<std::uint8_t>(value);
        image[rva + 1] = static_cast<std::uint8_t>(value >> 8);
    };
    const auto w32 = [&](const std::uint32_t rva, const std::uint32_t value) {
        w16(rva, static_cast<std::uint16_t>(value));
        w16(rva + 2, static_cast<std::uint16_t>(value >> 16));
    };
    const auto wstr = [&](const std::uint32_t rva, const char* const text) {
        for (std::size_t i = 0; i <= std::strlen(text); ++i) {
            image[rva + i] = static_cast<std::uint8_t>(text[i]);
        }
    };

    w16(0, 0x5A4D);
    w32(0x3C, 0x40);
    w32(0x40, 0x00004550);
    w16(0x44, 0x014C); // machine: i386
    w16(0x46, 1);
    w16(0x54, 0xE0);       // PE32 optional header size
    w16(0x58, 0x010B);     // PE32 magic
    w32(0x74, 0x10000000); // ImageBase (unused by the mapper)
    w32(0x78, 0x1000);     // SectionAlignment
    w32(0x7C, 0x200);      // FileAlignment
    w32(0x90, 0x2000);     // SizeOfImage
    w32(0x94, 0x200);      // SizeOfHeaders
    w32(0xB4, 16);         // NumberOfRvaAndSizes (optional + 0x5C)
    w32(0xB8, 0x1000);     // DataDirectory[0] export RVA
    w32(0xBC, 0x100);

    wstr(0x138, ".edata");
    w32(0x140, 0x1000); // virtual size
    w32(0x144, 0x1000); // virtual address
    w32(0x148, 0x1000); // raw size
    w32(0x14C, 0x1000); // raw pointer
    w32(0x158, 0x40000040);

    std::uint32_t named = 0;
    for (const auto& export_entry : exports) {
        if (export_entry.name != nullptr) {
            ++named;
        }
    }
    w32(0x1000 + 0x0C, 0x1050); // module name RVA
    w32(0x1000 + 0x10, 1);      // ordinal base
    w32(0x1000 + 0x14, static_cast<std::uint32_t>(exports.size()));
    w32(0x1000 + 0x18, named);
    w32(0x1000 + 0x1C, 0x1100); // functions
    w32(0x1000 + 0x20, 0x1200); // names
    w32(0x1000 + 0x24, 0x1300); // ordinals
    wstr(0x1050, module_name);
    for (std::size_t i = 0; i < exports.size(); ++i) {
        w32(static_cast<std::uint32_t>(0x1100 + i * 4), exports[i].rva);
    }
    std::uint32_t name_rva = 0x1400;
    std::uint32_t name_index = 0;
    for (std::size_t i = 0; i < exports.size(); ++i) {
        if (exports[i].name == nullptr) {
            continue;
        }
        w32(static_cast<std::uint32_t>(0x1200 + name_index * 4), name_rva);
        w16(static_cast<std::uint32_t>(0x1300 + name_index * 2), static_cast<std::uint16_t>(i));
        wstr(name_rva, exports[i].name);
        name_rva += static_cast<std::uint32_t>(std::strlen(exports[i].name) + 1);
        ++name_index;
    }
    return image;
}

enum class Pe32DirMode {
    kValid,  // DataDirectory[1] points at a real descriptor
    kAbsent, // DataDirectory[1] RVA zero; candidate words sit at 0x2400
    kWiped,  // DataDirectory[1] non-zero but its first descriptor is zero
};

// A flat PE32 import image. DataDirectory[3] (the exception slot) is always
// non-zero garbage so the mis-offset read is observable. Thunk slots are
// 4 bytes at 0x2200 (valid) or 0x2400 (absent/wiped scan candidates).
std::vector<std::uint8_t> make_pe32_import_image(const std::vector<std::uint32_t>& thunks,
                                                 const Pe32DirMode mode)
{
    std::vector<std::uint8_t> image(0x3000, std::uint8_t{0});
    const auto w16 = [&](const std::uint32_t rva, const std::uint16_t value) {
        image[rva] = static_cast<std::uint8_t>(value);
        image[rva + 1] = static_cast<std::uint8_t>(value >> 8);
    };
    const auto w32 = [&](const std::uint32_t rva, const std::uint32_t value) {
        w16(rva, static_cast<std::uint16_t>(value));
        w16(rva + 2, static_cast<std::uint16_t>(value >> 16));
    };
    const auto wstr = [&](const std::uint32_t rva, const char* const text) {
        for (std::size_t i = 0; i <= std::strlen(text); ++i) {
            image[rva + i] = static_cast<std::uint8_t>(text[i]);
        }
    };

    w16(0, 0x5A4D);
    w32(0x3C, 0x40);
    w32(0x40, 0x00004550);
    w16(0x44, 0x014C);
    w16(0x46, 1);
    w16(0x54, 0xE0);
    w16(0x58, 0x010B);
    w32(0x74, 0x100000); // ImageBase
    w32(0x78, 0x1000);   // SectionAlignment
    w32(0x7C, 0x200);    // FileAlignment
    w32(0x90, 0x3000);   // SizeOfImage
    w32(0x94, 0x400);    // SizeOfHeaders
    w32(0xB4, 16);       // NumberOfRvaAndSizes
    // DataDirectory[3] at optional + 0x60 + 3*8 = 0xD0: nonzero garbage.
    w32(0xD0, 0x2F00);
    w32(0xD4, 0x10);
    if (mode != Pe32DirMode::kAbsent) {
        w32(0xC0, 0x2000); // DataDirectory[1] import RVA (PE32 base 0x60)
        w32(0xC4, 40);
    }
    wstr(0x138, ".idata");
    w32(0x140, 0x1000);
    w32(0x144, 0x2000);
    w32(0x148, 0x1000);
    w32(0x14C, 0x2000);
    w32(0x158, 0xC0000040);
    if (mode == Pe32DirMode::kValid) {
        w32(0x2000, 0);      // OriginalFirstThunk absent: merged IAT
        w32(0x200C, 0x2300); // module name
        w32(0x2010, 0x2200); // FirstThunk
        for (std::size_t i = 0; i < thunks.size(); ++i) {
            w32(static_cast<std::uint32_t>(0x2200 + i * 4), thunks[i]);
        }
        wstr(0x2300, "pe32.dll");
    } else {
        for (std::size_t i = 0; i < thunks.size(); ++i) {
            w32(static_cast<std::uint32_t>(0x2400 + i * 4), thunks[i]);
        }
    }
    return image;
}

std::uint32_t read32_at(const std::vector<std::uint8_t>& image, const std::size_t at)
{
    return static_cast<std::uint32_t>(image[at]) |
           (static_cast<std::uint32_t>(image[at + 1]) << 8) |
           (static_cast<std::uint32_t>(image[at + 2]) << 16) |
           (static_cast<std::uint32_t>(image[at + 3]) << 24);
}

void write_bytes_file(const fs::path& path, const std::vector<std::uint8_t>& bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

// A one-module snapshot for the PE32 pipeline tests: the module image lives
// at kFakeModuleBase and the Ldr scaffolding lets read_module_images rebuild
// its export table. The sample image itself is dump-only (no snapshot region
// at its base), so repair consumes the .bin bytes directly.
void write_pe32_module_snapshot(const fs::path& path, const std::vector<std::uint8_t>& module_image)
{
    std::ofstream out(path, std::ios::binary);
    sheller::snapshot::Writer writer(out);
    static_cast<void>(writer.write_header({1, 64, 0}));
    sheller::snapshot::Registers registers{};
    registers.rip = kFakeModuleBase + 0x1100;
    static_cast<void>(writer.write_registers(registers));
    sheller::snapshot::Metadata metadata;
    metadata.teb_address = 0x10000;
    metadata.image_base = kFakeModuleBase;
    metadata.entry_address = registers.rip;
    static_cast<void>(writer.write_metadata(metadata));
    const auto put = [](std::vector<std::uint8_t>& bytes, const std::size_t offset,
                        const std::uint64_t value, const std::size_t width) {
        for (std::size_t i = 0; i < width; ++i) {
            bytes[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
        }
    };
    const auto write_region = [&](const std::uint64_t base,
                                  const std::vector<std::uint8_t>& bytes) {
        sheller::snapshot::RegionHeader header;
        header.base_address = base;
        header.size = bytes.size();
        header.protection = 0x40;
        header.type = 0x01000000;
        header.content = sheller::snapshot::kContentPresent;
        static_cast<void>(writer.write_region(header, bytes.data()));
    };
    write_region(kFakeModuleBase, module_image);
    std::vector<std::uint8_t> teb(0x1000, 0);
    put(teb, 0x60, 0x11000, 8);
    write_region(0x10000, teb);
    std::vector<std::uint8_t> peb(0x1000, 0);
    put(peb, 0x18, 0x12000, 8);
    write_region(0x11000, peb);
    std::vector<std::uint8_t> ldr(0x1000, 0);
    put(ldr, 0x10, 0x13000, 8);
    write_region(0x12000, ldr);
    std::vector<std::uint8_t> entry(0x1000, 0);
    put(entry, 0x00, 0x13000, 8);
    put(entry, 0x08, 0x13000, 8);
    put(entry, 0x30, kFakeModuleBase, 8);
    put(entry, 0x40, 0x2000, 4);
    put(entry, 0x58, 8, 2);
    put(entry, 0x60, 0x14000, 8);
    write_region(0x13000, entry);
    std::vector<std::uint8_t> name(0x1000, 0);
    name[0] = 'f';
    name[1] = 0;
    name[2] = 'a';
    name[3] = 0;
    name[4] = 'k';
    name[5] = 0;
    name[6] = 'e';
    name[7] = 0; // UTF-16 "fake"
    write_region(0x14000, name);
    static_cast<void>(writer.finalize_region_count());
}

} // namespace

TEST(RepairPieces, SplitForwarderHostsBindOnlyTheirOwnIatSlots)
{
    auto a = make_export_pe();
    auto b = a;
    std::memcpy(b.data() + 0x1090, "other_name", 11);
    unpack::ExportsMapper mapper;
    ASSERT_EQ(mapper.add_module("a.dll", 0x60000000, a.data(), a.size()), 1U);
    ASSERT_EQ(mapper.add_module("b.dll", 0x70000000, b.data(), b.size()), 1U);
    auto image = make_import_image({0x60001100, 0x70001100, 0x60001100});
    const auto write32 = [&](std::size_t at, std::uint32_t value) {
        std::memcpy(image.data() + at, &value, sizeof value);
    };
    const auto read32 = [&](std::size_t at) {
        std::uint32_t value{};
        std::memcpy(&value, image.data() + at, sizeof value);
        return value;
    };
    const auto read64 = [&](std::size_t at) {
        std::uint64_t value{};
        std::memcpy(&value, image.data() + at, sizeof value);
        return value;
    };
    write32(0xD0, 0); // erased directory: exercise address-run reconstruction
    ASSERT_EQ(unpack::reconstruct_imports(image, mapper).covered_count, 3U);
    const auto directory = read32(0xD0);
    for (std::size_t i = 0; i < 3; ++i) {
        const auto desc = directory + i * 20;
        const auto ilt = read32(desc);
        ASSERT_NE(ilt, 0U);
        ASSERT_LE(ilt + 16, image.size());
        EXPECT_NE(read64(ilt), 0U);
        EXPECT_EQ(read64(ilt + 8), 0U);
        EXPECT_EQ(read32(desc + 16), 0x2150U + i * 8);
        EXPECT_STREQ(reinterpret_cast<const char*>(image.data() + read32(desc + 12)),
                     i == 1 ? "b.dll" : "a.dll");
    }
    EXPECT_EQ(read32(directory + 3 * 20 + 12), 0U);
    const auto normalized = unpack::synthesize_name_imports(image, mapper);
    EXPECT_EQ(normalized.covered_count, 3U);
    EXPECT_TRUE(normalized.uncovered.empty());
    const auto residual = unpack::audit_residual_abs_va(image.data(), image.size());
    EXPECT_EQ(residual.covered_count, 3U);
    EXPECT_TRUE(residual.residual.empty());

    // Bind using the production loader's descriptor/ILT walk, then check
    // the fixed payload slots rather than just counting descriptors.
    sheller::loader::LoadedModule ma, mb;
    ma.base = 0x60000000;
    ma.image = a;
    std::memcpy(ma.name.data(), "a.dll", 6);
    mb.base = 0x70000000;
    mb.image = b;
    std::memcpy(mb.name.data(), "b.dll", 6);
    ASSERT_TRUE(sheller::loader::index_exports(ma).has_value());
    ASSERT_TRUE(sheller::loader::index_exports(mb).has_value());
    const std::vector<sheller::loader::LoadedModule> modules{ma, mb};
    std::vector<sheller::loader::UnresolvedImport> unresolved;
    ASSERT_TRUE(sheller::loader::resolve_imports(image, modules, &unresolved).has_value());
    EXPECT_TRUE(unresolved.empty());
    EXPECT_EQ(read64(0x2150), 0x60001100U);
    EXPECT_EQ(read64(0x2158), 0x70001100U);
    EXPECT_EQ(read64(0x2160), 0x60001100U);
    EXPECT_EQ(read64(0x2168), 0U);
}

// -- PE32 layout / ordinal / evidence-gate tests ------------------------------

TEST(Pe32Repair, WalksTheRealImportDirectoryNotTheExceptionSlot)
{
    const auto module = make_pe32_export_module(
        "pe32.dll", {{0x1800, "named_a"}, {0x1810, "named_b"}, {0x1820, nullptr}});
    unpack::ExportsMapper mapper;
    ASSERT_EQ(mapper.add_module("pe32.dll", 0x60000000, module.data(), module.size()), 3U);
    auto image = make_pe32_import_image({0x60001800, 0x60001810, 0x60001820}, Pe32DirMode::kValid);
    const auto initial = unpack::audit_import_table(image.data(), image.size(), mapper);
    ASSERT_EQ(initial.state, unpack::ImportTableState::kWalked);
    EXPECT_EQ(initial.audit.covered_count, 3U);
    EXPECT_TRUE(initial.audit.uncovered.empty());

    std::vector<std::uint32_t> ordinal_slots;
    const auto synth = unpack::synthesize_name_imports(image, mapper, &ordinal_slots);
    EXPECT_EQ(synth.covered_count, 3U);
    EXPECT_TRUE(synth.uncovered.empty());
    const auto slot0 = read32_at(image, 0x2200);
    const auto slot1 = read32_at(image, 0x2204);
    const auto slot2 = read32_at(image, 0x2208);
    EXPECT_LT(slot0, image.size());
    EXPECT_LT(slot1, image.size());
    EXPECT_EQ(slot0 % 2, 0U); // PE32 hint/name records are 2-byte aligned
    EXPECT_EQ(slot1 % 2, 0U);
    EXPECT_EQ(slot2, 0x80000003U); // ordinal base 1 + function index 2
    ASSERT_EQ(ordinal_slots.size(), 1U);
    EXPECT_EQ(ordinal_slots[0], 0x2208U);
    // The exception directory slot is never read as the import directory.
    EXPECT_EQ(read32_at(image, 0xD0), 0x2F00U);
    EXPECT_EQ(read32_at(image, 0xC0), 0x2000U);

    const auto residual = unpack::audit_residual_abs_va(image.data(), image.size(), &ordinal_slots);
    EXPECT_EQ(residual.residual.size(), 0U);
    EXPECT_EQ(residual.covered_count, 3U);
    std::string reason;
    EXPECT_TRUE(
        unpack::validate_repaired_image(image.data(), image.size(), true, &ordinal_slots, &reason))
        << reason;
}

TEST(Pe32Repair, HighBitBoundVaResolvesAsVa)
{
    const auto module = make_pe32_export_module("high.dll", {{0x1800, "high_named"}});
    unpack::ExportsMapper mapper;
    ASSERT_EQ(mapper.add_module("high.dll", 0x80000000, module.data(), module.size()), 1U);
    auto image = make_pe32_import_image({0x80001800}, Pe32DirMode::kValid);
    const auto initial = unpack::audit_import_table(image.data(), image.size(), mapper);
    EXPECT_EQ(initial.audit.covered_count, 1U);
    std::vector<std::uint32_t> ordinal_slots;
    const auto synth = unpack::synthesize_name_imports(image, mapper, &ordinal_slots);
    EXPECT_EQ(synth.covered_count, 1U);
    EXPECT_TRUE(ordinal_slots.empty());
    EXPECT_LT(read32_at(image, 0x2200), image.size()); // rewritten to a name record
}

TEST(Pe32Repair, LowAddressExportResolves)
{
    const auto module = make_pe32_export_module("low.dll", {{0x1800, "low_named"}});
    unpack::ExportsMapper mapper;
    // Module base below the image end: the bound VA is small but is still an
    // absolute export address, not an in-image lookup RVA.
    ASSERT_EQ(mapper.add_module("low.dll", 0x1000, module.data(), module.size()), 1U);
    auto image = make_pe32_import_image({0x2800}, Pe32DirMode::kValid);
    const auto initial = unpack::audit_import_table(image.data(), image.size(), mapper);
    EXPECT_EQ(initial.audit.covered_count, 1U);
    EXPECT_TRUE(initial.audit.uncovered.empty());
}

TEST(Pe32Repair, IsolatedResolvableWordIsNotAThunkArray)
{
    const auto module = make_pe32_export_module("cb.dll", {{0x1800, "callback"}});
    unpack::ExportsMapper mapper;
    ASSERT_EQ(mapper.add_module("cb.dll", 0x60000000, module.data(), module.size()), 1U);
    // One resolvable word in a section is a callback pointer, not an IAT.
    auto image = make_pe32_import_image({0x60001800}, Pe32DirMode::kAbsent);
    std::vector<std::uint32_t> ordinal_slots;
    const auto audit = unpack::reconstruct_imports(image, mapper, &ordinal_slots);
    EXPECT_EQ(audit.covered_count, 0U);
    EXPECT_EQ(read32_at(image, 0xC0), 0U); // no appended table, DD[1] untouched
}

TEST(Pe32Repair, ThreeConsecutiveWordsReconstructAWidthAwareTable)
{
    const auto module =
        make_pe32_export_module("run.dll", {{0x1800, "ra"}, {0x1810, "rb"}, {0x1820, "rc"}});
    unpack::ExportsMapper mapper;
    ASSERT_EQ(mapper.add_module("run.dll", 0x60000000, module.data(), module.size()), 3U);
    auto image = make_pe32_import_image({0x60001800, 0x60001810, 0x60001820}, Pe32DirMode::kAbsent);
    std::vector<std::uint32_t> ordinal_slots;
    const auto audit = unpack::reconstruct_imports(image, mapper, &ordinal_slots);
    EXPECT_EQ(audit.covered_count, 3U);
    const auto dir = read32_at(image, 0xC0);
    ASSERT_NE(dir, 0U);
    const auto ilt = read32_at(image, dir);
    ASSERT_NE(ilt, 0U);
    for (int i = 0; i < 3; ++i) {
        const auto value = read32_at(image, ilt + static_cast<std::size_t>(i) * 4);
        ASSERT_NE(value, 0U);
        EXPECT_LT(value, image.size());
        EXPECT_EQ(value % 2, 0U); // PE32 hint/name records are 2-byte aligned
    }
    EXPECT_EQ(read32_at(image, ilt + 12), 0U);      // ILT terminator
    EXPECT_EQ(read32_at(image, dir + 16), 0x2400U); // FirstThunk = original slot RVA
    std::string reason;
    EXPECT_TRUE(
        unpack::validate_repaired_image(image.data(), image.size(), true, &ordinal_slots, &reason))
        << reason;
}

TEST(Pe32Pipeline, CompleteOnValidDirectoryAndFailedOnWiped)
{
    const auto dir = sheller_test::temp_path("sheller_pe32_pipeline");
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto snap = dir / "pe32.snap";
    write_pe32_module_snapshot(
        snap, make_pe32_export_module("pe32.dll", {{0x1100, "pe32_named"}, {0x1120, nullptr}}));
    const std::uint64_t base = 0x500000;
    const auto write_dump = [&](const Pe32DirMode mode, const std::vector<std::uint32_t>& thunks,
                                const char* name) {
        const auto dump = dir / name;
        fs::create_directories(dump);
        write_bytes_file(dump / (hex16(base) + ".bin"), make_pe32_import_image(thunks, mode));
        std::ofstream manifest(dump / "manifest.txt");
        manifest << "0000000000500000 0000000000003000 01000000 00000040 0000000000500000\n";
        return dump;
    };
    // Valid PE32 directory: name + ordinal repair in place; DD[3] (the
    // mis-offset slot) is never read or written.
    {
        const auto dump = write_dump(Pe32DirMode::kValid,
                                     {static_cast<std::uint32_t>(kFakeModuleBase + 0x1100),
                                      static_cast<std::uint32_t>(kFakeModuleBase + 0x1120)},
                                     "dump-valid");
        const auto out = dir / "out-valid";
        const auto summary = unpack::repair_dump(snap, dump, out);
        ASSERT_TRUE(summary.has_value());
        ASSERT_EQ(summary->regions.size(), 1U);
        const auto& region = summary->regions.front();
        EXPECT_EQ(region.verdict, unpack::RepairVerdict::kComplete) << region.detail;
        EXPECT_EQ(region.covered, 2U);
        EXPECT_TRUE(region.uncovered.empty());
        EXPECT_TRUE(region.residual_abs_va.empty());
        const auto repaired = read_whole(out / ("repaired_" + hex16(base) + ".exe"));
        ASSERT_GE(repaired.size(), 0x1000U);
        const auto e_lfanew = read32_at(repaired, 0x3C);
        const auto optional = e_lfanew + 4 + 20;
        EXPECT_EQ(read32_at(repaired, optional + 0x60 + 8), 0x2000U);     // real DD[1]
        EXPECT_EQ(read32_at(repaired, optional + 0x60 + 3 * 8), 0x2F00U); // DD[3] untouched
    }
    // Wiped directory with one isolated resolvable word: no walkable
    // descriptor and no reconstruction -> failed, never complete.
    {
        const auto dump =
            write_dump(Pe32DirMode::kWiped, {static_cast<std::uint32_t>(kFakeModuleBase + 0x1100)},
                       "dump-wiped");
        const auto out = dir / "out-wiped";
        const auto summary = unpack::repair_dump(snap, dump, out);
        ASSERT_TRUE(summary.has_value());
        ASSERT_EQ(summary->regions.size(), 1U);
        const auto& region = summary->regions.front();
        EXPECT_EQ(region.verdict, unpack::RepairVerdict::kFailed);
        EXPECT_NE(region.detail.find("导入目录不可行走"), std::string::npos) << region.detail;
    }
}

// Gated real PE32 corpus layout check on a pre-captured snapshot+dump pair
// (SHELLER_REPAIR_SNAP / _DUMP / _OUT): the real import directory is walked
// (covered > 0), the exception slot is never repurposed, and a complete
// verdict carries zero residual. Modules whose body the capture world omits
// legitimately stay uncovered (partial) - the residual count must then equal
// the uncovered count exactly.
TEST(RepairPipeline, FixedPe32CorpusLayout)
{
    // Independent variables from the x64 harness: an unfiltered run must be
    // able to configure both corpus sets at once.
    const auto snap = env_value("SHELLER_PE32_SNAP");
    const auto dump = env_value("SHELLER_PE32_DUMP");
    const auto out = env_value("SHELLER_PE32_OUT");
    if (snap.empty() || dump.empty() || out.empty()) {
        GTEST_SKIP() << "fixed PE32 corpus inputs not configured";
    }
    const fs::path out_dir = fs::path{out} / "pe32";
    fs::remove_all(out_dir);
    fs::create_directories(out_dir);
    const auto summary = unpack::repair_dump(fs::path{snap}, fs::path{dump}, out_dir);
    ASSERT_TRUE(summary.has_value()) << "repair error=" << static_cast<int>(summary.error());
    const unpack::RegionRepairReport* image_region = nullptr;
    for (const auto& region : summary->regions) {
        if (region.expected_bytes > 0x10000 &&
            (image_region == nullptr || region.expected_bytes > image_region->expected_bytes)) {
            image_region = &region;
        }
    }
    ASSERT_NE(image_region, nullptr) << "no image region in the fixed inputs";
    EXPECT_GT(image_region->covered, 0U);
    EXPECT_EQ(image_region->residual_abs_va.size(), image_region->uncovered.size());
    if (image_region->uncovered.empty()) {
        EXPECT_EQ(image_region->verdict, unpack::RepairVerdict::kComplete);
        EXPECT_TRUE(image_region->residual_abs_va.empty());
    }
    const auto repaired = read_whole(out_dir / ("repaired_" + hex16(image_region->base) + ".exe"));
    ASSERT_GE(repaired.size(), 0x200U);
    const auto e_lfanew = read32_at(repaired, 0x3C);
    const auto optional = e_lfanew + 4 + 20;
    EXPECT_EQ(repaired[optional], 0x0B);
    EXPECT_EQ(repaired[optional + 1], 0x01);                 // PE32 magic
    EXPECT_NE(read32_at(repaired, optional + 0x60 + 8), 0U); // real PE32 DD[1]
    // DD[3] must equal the pre-repair value: the repair never writes it.
    const auto bin = read_whole(fs::path{dump} / (hex16(image_region->base) + ".bin"));
    if (bin.size() >= 0x100) {
        const auto bin_optional = read32_at(bin, 0x3C) + 4 + 20;
        EXPECT_EQ(read32_at(repaired, optional + 0x60 + 3 * 8),
                  read32_at(bin, bin_optional + 0x60 + 3 * 8));
    }
}

TEST(Pe32Repair, AbsentDirectoryIsZeroThunkComplete)
{
    // DD[1] RVA zero: a genuinely import-free image is complete with zero
    // thunks, not a wiped-directory failure.
    auto image = make_pe32_import_image({}, Pe32DirMode::kAbsent);
    unpack::ExportsMapper mapper;
    const auto audit = unpack::audit_import_table(image.data(), image.size(), mapper);
    EXPECT_EQ(audit.state, unpack::ImportTableState::kAbsent);
    std::string reason;
    EXPECT_TRUE(unpack::validate_repaired_image(image.data(), image.size(), true, nullptr, &reason))
        << reason;
}

TEST(Pe32Repair, DeclaredSpanPastTheImageIsMalformed)
{
    auto image = make_pe32_import_image({}, Pe32DirMode::kValid);
    // DD[1] RVA 0x2000 + size 0x2000 reaches past the 0x3000 image.
    image[0xC4] = 0x00;
    image[0xC5] = 0x20;
    image[0xC6] = 0x00;
    image[0xC7] = 0x00;
    unpack::ExportsMapper mapper;
    const auto audit = unpack::audit_import_table(image.data(), image.size(), mapper);
    EXPECT_EQ(audit.state, unpack::ImportTableState::kMalformed);
}

TEST(Pe32Repair, LowAddressRunScanReconstructs)
{
    // Three consecutive low-address exports (module base 0x1000, VAs < image
    // size) must still qualify in the section-bounded run scanner.
    const auto module =
        make_pe32_export_module("lowrun.dll", {{0x1800, "la"}, {0x1810, "lb"}, {0x1820, "lc"}});
    unpack::ExportsMapper mapper;
    ASSERT_EQ(mapper.add_module("lowrun.dll", 0x1000, module.data(), module.size()), 3U);
    auto image = make_pe32_import_image({0x2800, 0x2810, 0x2820}, Pe32DirMode::kAbsent);
    std::vector<std::uint32_t> ordinal_slots;
    const auto audit = unpack::reconstruct_imports(image, mapper, &ordinal_slots);
    EXPECT_EQ(audit.covered_count, 3U);
    const auto dir = read32_at(image, 0xC0);
    ASSERT_NE(dir, 0U);
    EXPECT_EQ(read32_at(image, dir + 16), 0x2400U);
}

TEST(RepairPieces, ZeroImportImageIsAbsent)
{
    auto image = make_import_image({});
    for (int i = 0; i < 4; ++i) {
        image[0xD0 + i] = 0; // PE32+ DataDirectory[1] RVA
    }
    unpack::ExportsMapper mapper;
    const auto audit = unpack::audit_import_table(image.data(), image.size(), mapper);
    EXPECT_EQ(audit.state, unpack::ImportTableState::kAbsent);
}

TEST(Pe32Pipeline, OverlappingManifestMemberFailsInsteadOfOverrunning)
{
    const auto dir = sheller_test::temp_path("sheller_pe32_overlap");
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto snap = dir / "pe32.snap";
    write_pe32_module_snapshot(snap, make_pe32_export_module("pe32.dll", {{0x1100, "named"}}));
    const auto dump = dir / "dump";
    fs::create_directories(dump);
    write_bytes_file(dump / "0000000000500000.bin",
                     make_pe32_import_image({static_cast<std::uint32_t>(kFakeModuleBase + 0x1100)},
                                            Pe32DirMode::kValid));
    write_bytes_file(dump / "0000000000501000.bin", std::vector<std::uint8_t>(0x3000, 0xAB));
    std::ofstream manifest(dump / "manifest.txt");
    manifest << "0000000000500000 0000000000003000 01000000 00000040 0000000000500000\n"
             << "0000000000501000 0000000000003000 01000000 00000040 0000000000501000\n";
    manifest.close();
    const auto summary = unpack::repair_dump(snap, dump, dir / "out");
    ASSERT_TRUE(summary.has_value());
    bool failed = false;
    for (const auto& region : summary->regions) {
        failed = failed || region.verdict == unpack::RepairVerdict::kFailed;
    }
    EXPECT_TRUE(failed) << "an overlapping manifest member must fail, not overrun";
}
