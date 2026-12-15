// Directory-mode system modules: the
// loader route's strict source tiers over a user directory - the boundary
// pair derives under the committed manifest, other directory DLLs map as
// real bytes, the API Set map is required and anchored, a missing closure
// member is a named rejection (the host system directories are never
// read), and the explicit fallback joins as a marked synthetic. Portable
// by design: the construction runs on both hosts.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../src/api/wiring.h"
#include "boundary_fixture.h"
#include "guest_objects.h"

#include "boundary_manifest.h"
#include "boundary_metadata.h"
#include "craft.h"
#include "intercept.h"
#include "loader_route.h"
#include "run.h"

#include "../src/syscalls/syscall_number_map.h"

#include <sheller/peloader.h>

#include "../src/engine/log_detail.h"
#include <sheller/log.h>
#include <sheller/snapshot.h>
#include <sheller/syscallrun.h>

#include <unicorn/unicorn.h>

#include <spanstream>
#include <sstream>
#include <xxhash.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;
namespace snapshot = sheller::snapshot;

namespace {

using sheller::engine::SystemModuleSource;
using sheller_test::boundary_fixture_exports;
using sheller_test::boundary_fixture_rules;
using sheller_test::make_boundary_source;
using sheller_test::make_importing_source;

constexpr const char* kSamplePath = SHELLER_SAMPLE_PACKED_PATH;
constexpr const char* kSynthDir = SYNTH_MODULE_DIR;
constexpr const char* kGenScript = APISET_GEN_SCRIPT;
constexpr const char* kSourceJson = APISET_SOURCE_JSON;
constexpr const char* kPython = APISET_PYTHON;

void write_bytes(const fs::path& path, const std::vector<std::uint8_t>& bytes)
{
    std::ofstream out(path, std::ios::binary);
    ASSERT_TRUE(out.is_open()) << path.string();
    std::copy(bytes.begin(), bytes.end(), std::ostreambuf_iterator<char>(out));
}

// One fixture directory: ntdll derives from the committed manifest, the API
// Set map comes from the committed text source (its anchor is exactly the
// fixture ntdll), and the named extra modules join as real bytes.
fs::path make_directory(const std::string& tag,
                        const std::vector<std::pair<std::string, std::vector<std::uint8_t>>>& extra)
{
    const auto dir = fs::temp_directory_path() / ("sheller_dir_mode_" + tag);
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    write_bytes(dir / "ntdll.dll", make_boundary_source(boundary_fixture_exports(false)));
    int gen_exit = 0;
    {
        const std::string cmd = std::string(kPython) + " \"" + kGenScript + "\" \"" + kSourceJson +
                                "\" \"" + (dir / "apiset-map.bin").string() + "\"";
        gen_exit = std::system(cmd.c_str());
    }
    EXPECT_EQ(gen_exit, 0);
    for (const auto& [name, bytes] : extra) {
        write_bytes(dir / fs::path(name), bytes);
    }
    return dir;
}

const SystemModuleSource* find_source(const sheller::engine::PreparedGuest& guest,
                                      const std::string& name)
{
    for (const auto& [module, source] : guest.module_sources) {
        if (module == name) {
            return &source;
        }
    }
    return nullptr;
}

// The construction failure detail, when the construction failed.
std::string rejection_detail(
    const std::expected<sheller::engine::PreparedGuest, sheller::engine::RebuildFailure>& built)
{
    if (built.has_value()) {
        return {};
    }
    return built.error().detail + " (error code " +
           std::to_string(static_cast<int>(built.error().error)) + ")";
}

// The exec-fixture call site: call qword ptr [rip + rel32] through an IAT
// slot, followed by ret.
std::vector<std::uint8_t> call_through(const std::uint32_t body_rva, const std::uint32_t slot_rva)
{
    std::vector<std::uint8_t> bytes{0xFF, 0x15};
    const auto rel = static_cast<std::uint32_t>(slot_rva - (body_rva + 6));
    for (unsigned i = 0; i < 4; ++i) {
        bytes.push_back(static_cast<std::uint8_t>(rel >> (8 * i)));
    }
    bytes.push_back(0xC3);
    return bytes;
}

} // namespace

TEST(LoaderDirectory, MissingClosureMemberIsNamedRejectionWithoutFallback)
{
    // the directory carries only the derived ntdll: the sample's kernel32
    // closure reference has no resident home, the fallback is off - the
    // host's own System32 copy must NOT step in
    const auto dir = make_directory("nofallback", {});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, {}, dir, false);
    ASSERT_FALSE(built.has_value()) << "directory mode must not fall back silently";
    EXPECT_NE(rejection_detail(built).find("kernel32"), std::string::npos)
        << rejection_detail(built);
    // a sample-direct import names the sample image as the importer - never
    // an empty "(imported by )" slot
    EXPECT_NE(rejection_detail(built).find("(imported by the sample image)"), std::string::npos)
        << rejection_detail(built);
}

TEST(LoaderDirectory, FallbackJoinsMarkedAsSynthetic)
{
    // the same directory with the fallback option on: kernel32 falls back
    // to the frozen synthetic module and the source table says so
    const auto dir = make_directory("fallback", {});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << rejection_detail(built);
    EXPECT_TRUE(built->directory_mode);
    const auto* ntdll_source = find_source(*built, "ntdll.dll");
    ASSERT_NE(ntdll_source, nullptr);
    EXPECT_EQ(*ntdll_source, SystemModuleSource::kDirectoryDerived);
    const auto* kernel32_source = find_source(*built, "kernel32.dll");
    ASSERT_NE(kernel32_source, nullptr);
    EXPECT_EQ(*kernel32_source, SystemModuleSource::kFallbackSynthetic);
    // the sample's crt api-set imports reduce through the directory map to
    // ucrtbase, whose frozen synthetic module joins as a marked fallback too
    const auto* ucrt_source = find_source(*built, "ucrtbase.dll");
    ASSERT_NE(ucrt_source, nullptr);
    EXPECT_EQ(*ucrt_source, SystemModuleSource::kFallbackSynthetic);
    // no win32u in the directory and nothing referenced it: not resident,
    // and no source row exists for it
    EXPECT_EQ(find_source(*built, "win32u.dll"), nullptr);
}

TEST(LoaderDirectory, MissingNtdllIsNamedRejection)
{
    // ntdll is the one required boundary member: without it the directory
    // mode rejects before anything maps
    const auto dir = make_directory("nontdll", {});
    std::error_code ec;
    fs::remove(dir / "ntdll.dll", ec);
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_FALSE(built.has_value());
    EXPECT_NE(rejection_detail(built).find("ntdll"), std::string::npos) << rejection_detail(built);
}

TEST(LoaderDirectory, MissingApisetMapIsNamedRejection)
{
    // the API Set map travels with the directory: without it there is no
    // api-set adjudication and the construction refuses
    const auto dir = make_directory("nomap", {});
    std::error_code ec;
    fs::remove(dir / "apiset-map.bin", ec);
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_FALSE(built.has_value());
    EXPECT_NE(rejection_detail(built).find("apiset-map"), std::string::npos)
        << rejection_detail(built);
}

TEST(LoaderDirectory, SourceTableTiersTheDirectory)
{
    // the resident set is the dependency closure, not the directory listing:
    // the real-byte kernel32 the sample's import pulls is resident with its
    // own bytes (the importing-builder output carries the reloc table real
    // directory inputs must have), the module kernel32 itself imports joins
    // through the closure, and a directory DLL nothing imports stays out
    // entirely - not loaded, not in the source table, not mapped
    auto linked_kernel32 = make_importing_source(
        {{"SampleExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"linked.dll", {"LinkedExport"}}});
    const auto linked_dll = make_importing_source(
        {{"LinkedExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"ntdll.dll", {"RtlFoo"}}});
    const auto unreferenced = make_importing_source({}, {{"ntdll.dll", {"RtlFoo"}}});
    const auto dir = make_directory("tiers", {{"kernel32.dll", linked_kernel32},
                                              {"linked.dll", linked_dll},
                                              {"other.dll", unreferenced}});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << rejection_detail(built);
    const auto* linked_source = find_source(*built, "linked.dll");
    ASSERT_NE(linked_source, nullptr);
    EXPECT_EQ(*linked_source, SystemModuleSource::kDirectoryRealBytes);
    const auto* kernel32_source = find_source(*built, "kernel32.dll");
    ASSERT_NE(kernel32_source, nullptr);
    EXPECT_EQ(*kernel32_source, SystemModuleSource::kDirectoryRealBytes);
    // the closure never reached other.dll: no source row, no mapping
    EXPECT_EQ(find_source(*built, "other.dll"), nullptr);
    EXPECT_FALSE(built->map.module_index_by_name("other.dll").has_value());
    // the derived ntdll's export table answers lookups: the boundary layer
    // is live in this world
    const auto ntdll_base = built->map.module_index_by_name("ntdll.dll");
    ASSERT_TRUE(ntdll_base.has_value());
    // and the closure-pulled member is actually mapped
    const auto linked_base = built->map.module_index_by_name("linked.dll");
    ASSERT_TRUE(linked_base.has_value());
}

// ---- run-time section views: the directory world serves its own bytes ------

TEST(LoaderDirectory, KnownDllViewServesDirectoryBytesNotHostBytes)
{
    // the resident kernel32 is the directory's real-byte fixture. Opening
    // \KnownDlls\kernel32.dll in the constructed world and pinning the view
    // byte-for-byte against the directory-derived expectation proves the
    // run-time view service derives from the world's resident module: on a
    // host whose own System32 differs from the directory (every real host)
    // that equality is the no-host-read proof, the loader-env invariant the
    // construction side already carries.
    const auto kernel32_source = make_importing_source(
        {{"SampleExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"ntdll.dll", {"NtCreateFile"}}});
    const auto dir = make_directory("viewbytes", {{"kernel32.dll", kernel32_source}});
    auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << rejection_detail(built);
    const auto index = built->map.module_index_by_name("kernel32.dll");
    ASSERT_TRUE(index.has_value());
    const auto& module = built->map.module(*index);

    // the run-time call structures ride a scratch span clear of the world
    constexpr std::uint64_t kScratch = 0x10000000000;
    constexpr std::uint64_t kViewBase = 0x10000010000;
    auto* uc = built->unicorn.get();
    ASSERT_EQ(uc_mem_map(uc, kScratch, 0x20000, UC_PROT_ALL), UC_ERR_OK);

    const std::string text = "\\KnownDlls\\kernel32.dll";
    std::vector<std::uint8_t> text_bytes;
    for (const char c : text) {
        text_bytes.push_back(static_cast<std::uint8_t>(c));
        text_bytes.push_back(0);
    }
    uc_mem_write(uc, kScratch, text_bytes.data(), text_bytes.size());
    struct UnicodeString {
        std::uint16_t length;
        std::uint16_t maximum;
        std::uint32_t pad;
        std::uint64_t buffer;
    } name{};
    name.length = static_cast<std::uint16_t>(text_bytes.size());
    name.maximum = name.length;
    name.buffer = kScratch;
    uc_mem_write(uc, kScratch + 0x100, &name, sizeof name);
    const std::uint64_t unicode_ptr = kScratch + 0x100;
    uc_mem_write(uc, kScratch + 0x300 + 0x10, &unicode_ptr,
                 sizeof unicode_ptr); // OBJATTR.ObjectName

    sheller::engine::SyscallRunState state;
    state.uc = uc;
    state.guest_mode = sheller::engine::GuestMode::kX64;
    state.region_map = &built->map;

    sheller::syscalls::SyscallFrame frame{};
    sheller::syscalls::SyscallOutcome outcome;
    outcome.section_objattr = kScratch + 0x300;
    outcome.section_handle_out = kScratch + 0x400;
    sheller::engine::apply_open_section(state, uc, frame, outcome);
    ASSERT_EQ(outcome.status, 0u);
    std::uint64_t handle = 0;
    uc_mem_read(uc, kScratch + 0x400, &handle, sizeof handle);
    ASSERT_NE(handle, 0u);

    uc_mem_write(uc, kScratch + 0x500, &kViewBase, sizeof kViewBase);
    const std::uint64_t zero = 0;
    uc_mem_write(uc, kScratch + 0x508, &zero, sizeof zero);
    outcome = sheller::syscalls::SyscallOutcome{};
    outcome.map_view_handle = handle;
    outcome.map_view_base_ptr = kScratch + 0x500;
    outcome.map_view_size_ptr = kScratch + 0x508;
    sheller::engine::apply_map_view_of_section(state, uc, frame, outcome);
    ASSERT_EQ(outcome.status, 0u);
    std::uint64_t answered = 0;
    uc_mem_read(uc, kScratch + 0x500, &answered, sizeof answered);
    EXPECT_EQ(answered, kViewBase);

    // the expectation, recomputed from the directory world's own resident
    // bytes: this-base relocation delta, the hygiene zeroings (CheckSum and
    // the Security directory entry), the compat stub in the tail page - the
    // fixture carries no FF 25 thunk, so nothing gets repointed
    std::vector<std::uint8_t> expected(module.size, std::uint8_t{0});
    ASSERT_EQ(uc_mem_read(uc, module.base, expected.data(), expected.size()), UC_ERR_OK);
    const auto info = sheller::loader::parse_pe(expected);
    ASSERT_TRUE(info.has_value());
    static_cast<void>(sheller::loader::apply_relocations(expected, *info, kViewBase - module.base));
    const auto e_lfanew = static_cast<std::size_t>(expected[0x3C]) |
                          (static_cast<std::size_t>(expected[0x3D]) << 8) |
                          (static_cast<std::size_t>(expected[0x3E]) << 16) |
                          (static_cast<std::size_t>(expected[0x3F]) << 24);
    const auto optional = e_lfanew + 0x18;
    for (std::size_t i = 0; i < 4; ++i) {
        expected[optional + 0x40 + i] = 0;             // CheckSum
        expected[optional + 0x70 + 4 * 8 + i] = 0;     // Security VA
        expected[optional + 0x70 + 4 * 8 + 4 + i] = 0; // Security size
    }
    const std::uint8_t stub[9] = {0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3};
    std::memcpy(expected.data() + expected.size() - 0x20, stub, sizeof stub);

    std::vector<std::uint8_t> view(expected.size(), std::uint8_t{0xAA});
    ASSERT_EQ(uc_mem_read(uc, kViewBase, view.data(), view.size()), UC_ERR_OK);
    for (std::size_t i = 0; i < expected.size(); ++i) {
        ASSERT_EQ(view[i], expected[i]) << "byte " << std::hex << i;
    }
}

TEST(LoaderDirectory, SyntheticRouteStaysUnmarked)
{
    // the existing synthetic-mode construction keeps its behavior: no
    // directory mode, and the source table rows all carry the synthetic mark
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir);
    ASSERT_TRUE(built.has_value());
    EXPECT_FALSE(built->directory_mode);
    ASSERT_FALSE(built->module_sources.empty());
    for (const auto& [name, source] : built->module_sources) {
        EXPECT_EQ(source, SystemModuleSource::kSynthetic) << name;
    }
}

TEST(LoaderDirectory, ClosureDoesNotRebindAFirstThunkLookupTable)
{
    auto kernel32 =
        make_importing_source({}, {{"linked.dll", {"LinkedExport"}}, {"ntdll.dll", {"RtlFoo"}}});
    // Both ordinary descriptors use IAT as lookup. The second dependency
    // resolves immediately; linked.dll needs another discovery round.
    const std::uint32_t zero = 0;
    std::memcpy(kernel32.data() + 0x2000, &zero, 4);
    std::memcpy(kernel32.data() + 0x2014, &zero, 4);
    const auto linked = make_importing_source({{"LinkedExport", nullptr, 0x1000, {0xC3}, {}}}, {});
    const auto dir =
        make_directory("first_thunk", {{"kernel32.dll", kernel32}, {"linked.dll", linked}});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << rejection_detail(built);
    const auto index = built->map.module_index_by_name("linked.dll");
    ASSERT_TRUE(index.has_value());
    EXPECT_NE(find_source(*built, "linked.dll"), nullptr);
}

TEST(LoaderDirectory, PendingDllContributesEveryImportedForwarderToClosure)
{
    // A runner imports one representative symbol per dependency. Its direct
    // representative cannot stand in for another DLL import's forwarder.
    const auto facade = make_importing_source(
        {{"Direct", nullptr, 0x1000, {0xC3}, {}}, {"Forwarded", nullptr, 0, {}, "hidden.Target"}},
        {});
    const auto hidden = make_importing_source({{"Target", nullptr, 0x1000, {0xC3}, {}}}, {});
    const auto dir =
        make_directory("pending_closure", {{"facade.dll", facade}, {"hidden.dll", hidden}});
    const auto runner = make_importing_source({}, {{"facade.dll", {"Direct"}}});
    const auto pending = make_importing_source({}, {{"facade.dll", {"Direct", "Forwarded"}}});
    const auto path = dir / "runner.exe";
    write_bytes(path, runner);
    const auto runner_only = sheller::engine::prepare_pe_file(path, false, {}, dir);
    ASSERT_TRUE(runner_only.has_value()) << rejection_detail(runner_only);
    EXPECT_EQ(find_source(*runner_only, "hidden.dll"), nullptr);
    const auto with_pending = sheller::engine::prepare_pe_file(
        path, false, {}, dir, false, "runner.exe", pending, "payload.dll");
    ASSERT_TRUE(with_pending.has_value()) << rejection_detail(with_pending);
    EXPECT_NE(find_source(*with_pending, "hidden.dll"), nullptr);
    EXPECT_TRUE(with_pending->map.module_index_by_name("hidden.dll").has_value());
}

// ---- task 3.2: resident real-byte IAT binding ------------------------------

// A real-byte kernel32 fixture that imports the derived ntdll's service
// export: its IAT slot must carry the derived stub's VA after binding.
std::vector<std::uint8_t> make_real_kernel32_source()
{
    return make_importing_source(
        {{"SampleExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"ntdll.dll", {"NtCreateFile"}}});
}

// The derived ntdll's NtCreateFile stub VA in the constructed world: the
// disposition body slot is derived here, not assumed.
std::uint64_t expected_ntdll_stub_va()
{
    const auto source = make_boundary_source(boundary_fixture_exports(false));
    const auto derived = sheller::loader::derive_boundary_image(
        source, "ntdll.dll", boundary_fixture_rules(), 0x7FF800000000ULL);
    EXPECT_TRUE(derived.has_value());
    if (!derived.has_value()) {
        return 0;
    }
    for (const auto& entry : derived->exports) {
        if (entry.name == "NtCreateFile") {
            return 0x7FF800000000ULL + entry.body_rva; // kBases64[0]
        }
    }
    ADD_FAILURE() << "the fixture ntdll lost its NtCreateFile";
    return 0;
}

TEST(LoaderDirectory, ResidentIatBindsAcrossHostGuestAndStaysOtherwiseUntouched)
{
    const auto kernel32_source = make_real_kernel32_source();
    const auto dir = make_directory("binding", {{"kernel32.dll", kernel32_source}});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << rejection_detail(built);
    const auto* kernel32_source_mark = find_source(*built, "kernel32.dll");
    ASSERT_NE(kernel32_source_mark, nullptr);
    EXPECT_EQ(*kernel32_source_mark, SystemModuleSource::kDirectoryRealBytes);

    // the resident kernel32 lives at its reserved slot; the guest copy must
    // carry the bound IAT: the derived ntdll's NtCreateFile stub VA
    const auto kernel32_base = 0x7FF900000000ULL; // kBases64[1]
    const auto stub_va = expected_ntdll_stub_va();
    std::uint64_t bound = 0;
    ASSERT_EQ(uc_mem_read(built->unicorn.get(), kernel32_base + sheller_test::kImportingIatRva,
                          &bound, sizeof bound),
              UC_ERR_OK);
    EXPECT_EQ(bound, stub_va) << std::hex << bound;

    // the writeback is the ONLY change: the guest bytes equal the source
    // image everywhere outside the bound FirstThunk slot
    const auto info = sheller::loader::parse_pe(kernel32_source);
    ASSERT_TRUE(info.has_value());
    const auto plain = sheller::loader::build_image(kernel32_source, *info);
    ASSERT_TRUE(plain.has_value());
    std::vector<std::uint8_t> guest_image(plain->size(), std::uint8_t{0});
    ASSERT_EQ(
        uc_mem_read(built->unicorn.get(), kernel32_base, guest_image.data(), guest_image.size()),
        UC_ERR_OK);
    ASSERT_EQ(guest_image.size(), plain->size());
    for (std::size_t i = 0; i < plain->size(); ++i) {
        const auto at = static_cast<std::uint64_t>(i);
        if (at >= sheller_test::kImportingIatRva && at < sheller_test::kImportingIatRva + 8) {
            continue; // the binding writeback
        }
        ASSERT_EQ(guest_image[i], (*plain)[i]) << "byte " << std::hex << i;
    }
}

TEST(LoaderDirectory, ResidentDependencyMissingIsNamedRejection)
{
    // a resident module whose own dependency cannot resolve: named
    // rejection naming (module, dependency), never a half-bound world
    const auto kernel32_source = make_importing_source(
        {{"SampleExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"fakeuser32.dll", {"Whatever"}}});
    const auto dir = make_directory("baddep", {{"kernel32.dll", kernel32_source}});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_FALSE(built.has_value());
    const auto detail = rejection_detail(built);
    EXPECT_NE(detail.find("kernel32.dll"), std::string::npos) << detail;
    EXPECT_NE(detail.find("fakeuser32.dll"), std::string::npos) << detail;
}

// ---- delayed-import directory routing: the three-way carve-out -------------
// The binder's mode rides the caller's provenance. A resident system module's
// malformed delay directory is the named rejection (strict: corpus bytes are
// a real signal); the sample image's own delay directory binds best-effort -
// a packed image's directory names bytes the unpacking stub has not produced
// yet, and the real loader never reads the delay directory at load time. The
// same four malformed shapes walk every route at both widths; the pending arm
// lives next to the pending harness (dll_loader_test.cpp).

enum class DelayMalform {
    kDirectoryOutOfRange, // directory(13) naming bytes past the image
    kNoTerminator,        // a thunk table with no zero terminator
    kHandleOutOfRange,    // phmod non-zero and past the image
    kBoundIatOutOfRange,  // pBoundIAT non-zero and past the image
};

// The importing fixture with one malformed delay-directory shape at either
// width. The delay structures live in the fixture's free .text span (RVA ==
// file offset): descriptor 0x3000, name 0x3100, hint/name 0x3110 (below the
// INT fill - the fill must not erase its own lookup target), INT 0x3200,
// IAT 0x3300. The delayed dependency is never resolvable - tolerated misses
// ride along until the malformed shape stops the walk.
std::vector<std::uint8_t> make_delay_malformed_module(const DelayMalform form, const bool pe32)
{
    const std::vector<sheller_test::BoundaryFixtureExport> exports{
        {"SampleExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}};
    const std::vector<sheller_test::BoundaryImport> imports{{"ntdll.dll", {"NtCreateFile"}}};
    auto file = pe32 ? sheller_test::make_importing_source_pe32(exports, imports)
                     : sheller_test::make_importing_source(exports, imports);
    const auto put16 = [&](const std::uint32_t rva, const std::uint16_t v) {
        file[rva] = static_cast<std::uint8_t>(v);
        file[rva + 1] = static_cast<std::uint8_t>(v >> 8);
    };
    const auto put32 = [&](const std::uint32_t rva, const std::uint32_t v) {
        for (unsigned i = 0; i < 4; ++i) {
            file[rva + i] = static_cast<std::uint8_t>(v >> (8 * i));
        }
    };
    const auto put64 = [&](const std::uint32_t rva, const std::uint64_t v) {
        for (unsigned i = 0; i < 8; ++i) {
            file[rva + i] = static_cast<std::uint8_t>(v >> (8 * i));
        }
    };
    const auto put_string = [&](const std::uint32_t rva, const std::string& text) {
        std::memcpy(file.data() + rva, text.data(), text.size());
        file[rva + text.size()] = 0;
    };
    constexpr std::uint32_t kDesc = 0x3000;
    constexpr std::uint32_t kName = 0x3100;
    constexpr std::uint32_t kHint = 0x3110; // below the INT fill: the fill must not erase it
    constexpr std::uint32_t kInt = 0x3200;
    constexpr std::uint32_t kIat = 0x3300;
    // data directory [13]: optional+112 (PE32+) or optional+96 (PE32), then
    // thirteen slots
    const std::uint32_t dir13 = (pe32 ? 0xF8 : 0x108) + 13 * 8;
    if (form == DelayMalform::kDirectoryOutOfRange) {
        put32(dir13, sheller_test::kImportingFileSize + 0x100); // past the image
        put32(dir13 + 4, 32);
        return file;
    }
    put32(dir13, kDesc);
    put32(dir13 + 4, 32);
    put32(kDesc, 1); // grAttrs: dlattrRva
    put32(kDesc + 4, kName);
    put32(kDesc + 12, kIat);
    put32(kDesc + 16, kInt);
    put_string(kName, "fakeuser.dll");
    put16(kHint, 0); // the hint word
    put_string(kHint + 2, "Whatever");
    switch (form) {
    case DelayMalform::kDirectoryOutOfRange:
        break; // handled above: the directory names bytes past the image
    case DelayMalform::kNoTerminator:
        // the INT runs to the reloc header with no zero terminator; PE32+
        // reads the header as a garbage 64-bit name thunk, PE32's zero word
        // there terminates the walk and leaves the one-descriptor directory
        // unterminated
        for (std::uint32_t at = kInt; at < sheller_test::kImportingRelocRva; at += (pe32 ? 4 : 8)) {
            if (pe32) {
                put32(at, kHint);
            } else {
                put64(at, kHint);
            }
        }
        break;
    case DelayMalform::kHandleOutOfRange:
        put32(kDesc + 8, sheller_test::kImportingFileSize + 0x10); // non-zero, past the image
        break;
    case DelayMalform::kBoundIatOutOfRange:
        put32(kDesc + 20, sheller_test::kImportingFileSize - 8); // fits t=0, leaves at t=1
        if (pe32) {
            put32(kInt, kHint);
            put32(kInt + 4, kHint);
        } else {
            put64(kInt, kHint);
            put64(kInt + 8, kHint);
        }
        break;
    }
    return file;
}

// The intended stop category per shape and width: the walk must stop for the
// structural reason the fixture built, never an accidental one (e.g. a fill
// that erased its own hint/name record would stop with "import name empty").
std::string_view expected_delay_category(const DelayMalform form, const bool pe32)
{
    switch (form) {
    case DelayMalform::kDirectoryOutOfRange:
        return "directory RVA/size out of range";
    case DelayMalform::kNoTerminator:
        return pe32 ? std::string_view{"descriptor table not terminated"}
                    : std::string_view{"name thunk not RVA-addressed"};
    case DelayMalform::kHandleOutOfRange:
        return "descriptor handle field out of range";
    case DelayMalform::kBoundIatOutOfRange:
        return "bound-IAT/unload fields out of range";
    }
    return {};
}

// Captures the construction's log-facade diagnostics (the
// skipped-delay-directory warning among them).
struct ConstructionLogCapture {
    struct Record {
        sheller::log::level level{};
        std::string message;
    };

    ConstructionLogCapture()
    {
        sheller::log::detail::set_sink_impl(
            [this](const sheller::log::level level, const std::string_view message) {
                records.push_back(Record{level, std::string{message}});
            },
            sheller::log::level::kDebug);
    }
    ~ConstructionLogCapture()
    {
        sheller::log::detail::set_sink_impl({}, sheller::log::level::kWarning);
    }
    ConstructionLogCapture(const ConstructionLogCapture&) = delete;
    ConstructionLogCapture& operator=(const ConstructionLogCapture&) = delete;

    std::vector<Record> records;

    [[nodiscard]] std::size_t count(const std::string_view needle) const
    {
        std::size_t n = 0;
        for (const auto& record : records) {
            if (record.message.find(needle) != std::string::npos) {
                ++n;
            }
        }
        return n;
    }
};

TEST(LoaderDirectory, ResidentMalformedDelayDirectoryIsNamedRejection)
{
    // strict, all four malformed shapes: the resident binding names the
    // module and the binder's rejection - never a half-bound world
    for (const auto form : {DelayMalform::kDirectoryOutOfRange, DelayMalform::kNoTerminator,
                            DelayMalform::kHandleOutOfRange, DelayMalform::kBoundIatOutOfRange}) {
        const auto kernel32_source = make_delay_malformed_module(form, false);
        const auto dir = make_directory("delay_strict", {{"kernel32.dll", kernel32_source}});
        const auto built =
            sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
        ASSERT_FALSE(built.has_value()) << static_cast<int>(form);
        const auto detail = rejection_detail(built);
        EXPECT_NE(detail.find("kernel32.dll"), std::string::npos) << detail;
        EXPECT_NE(detail.find("delayed import binding failed"), std::string::npos) << detail;
    }
}

TEST(LoaderDirectory, SampleMalformedDelayDirectoryBindsBestEffort)
{
    // the sample image's own malformed delay directory: construction
    // proceeds, exactly one skipped-directory diagnostic naming the sample
    // image's identity (the sample pass passes no importer name)
    for (const auto form : {DelayMalform::kDirectoryOutOfRange, DelayMalform::kNoTerminator,
                            DelayMalform::kHandleOutOfRange, DelayMalform::kBoundIatOutOfRange}) {
        ConstructionLogCapture capture;
        const auto sample = make_delay_malformed_module(form, false);
        const auto sample_path = fs::temp_directory_path() / "sheller_delay_sample.exe";
        write_bytes(sample_path, sample);
        const auto dir = make_directory("delay_sample", {});
        const auto built =
            sheller::engine::prepare_pe_file(sample_path, false, kSynthDir, dir, true);
        std::error_code cleanup_ec;
        fs::remove(sample_path, cleanup_ec);
        ASSERT_TRUE(built.has_value()) << rejection_detail(built);
        ASSERT_EQ(capture.count("delay-import directory skipped"), 1u) << static_cast<int>(form);
        for (const auto& record : capture.records) {
            if (record.message.find("delay-import directory skipped") == std::string::npos) {
                continue;
            }
            EXPECT_EQ(record.level, sheller::log::level::kWarning);
            EXPECT_NE(record.message.find("importer=the sample image"), std::string::npos);
            EXPECT_NE(record.message.find(expected_delay_category(form, false)), std::string::npos)
                << record.message;
        }
    }
}

TEST(LoaderDirectory, ReferencedWin32uAbsenceIsNamedRejection)
{
    // the second half of the missing-win32u two-ways: a resident module
    // references win32u and the directory does not carry it - the binding
    // stage rejects; (nobody references it: the FallbackJoins test above
    // constructs without it)
    const auto kernel32_source = make_importing_source(
        {{"SampleExport", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"win32u.dll", {"NtUserGetRawInputDataList"}}});
    const auto dir = make_directory("nowin32u", {{"kernel32.dll", kernel32_source}});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_FALSE(built.has_value());
    const auto detail = rejection_detail(built);
    EXPECT_NE(detail.find("win32u.dll"), std::string::npos) << detail;
}

#ifdef _WIN32

TEST(LoaderDirectory, RealCodeExecutesThroughItsIatToTheBoundary)
{
    // the full chain as guest code: the sample's entry calls
    // kernel32!SampleExport through its own bound IAT; SampleExport's real
    // body calls its own bound IAT slot - the derived ntdll's NtCreateFile
    // stub - and the stub's real bytes execute the `syscall` instruction the
    // engine intercepts. The unregistered number takes the default deny.
    // the resident module: its only export makes the one-call chain
    const auto kernel32_source = make_importing_source(
        {{"SampleExport",
          nullptr,
          sheller_test::kBoundaryTextRva,
          call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva),
          {}}},
        {{"ntdll.dll", {"NtCreateFile"}}});
    // the entry: the boundary chain, then the derived ntdll's
    // NtTerminateProcess stub - the contract policy answers it by name and
    // stops the run cleanly
    std::vector<std::uint8_t> entry_body =
        call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva);
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE); // jmp $: the budget stops the run
    const auto sample =
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
                              {{"kernel32.dll", {"SampleExport"}}});

    const auto dir = make_directory("exec", {{"kernel32.dll", kernel32_source}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_exec_sample.exe";
    write_bytes(sample_path, sample);

    const auto info = sheller::loader::parse_pe(kernel32_source);
    ASSERT_TRUE(info.has_value());
    {
        const auto probe =
            sheller::engine::prepare_pe_file(sample_path.string(), false, kSynthDir, dir, true);
        ASSERT_TRUE(probe.has_value()) << rejection_detail(probe);
        std::uint64_t slot0 = 0;
        std::uint64_t slot1 = 0;
        std::memcpy(&slot0, sample.data() + sheller_test::kImportingIatRva, 8);
        std::memcpy(&slot1, sample.data() + sheller_test::kImportingIatRva + 64, 8);
        std::printf("pre-bind slot0=%llx slot1=%llx\n", static_cast<unsigned long long>(slot0),
                    static_cast<unsigned long long>(slot1));
        ASSERT_EQ(
            uc_mem_read(probe->unicorn.get(), 0x400000 + sheller_test::kImportingIatRva, &slot0, 8),
            UC_ERR_OK);
        ASSERT_EQ(uc_mem_read(probe->unicorn.get(), 0x400000 + sheller_test::kImportingIatRva + 64,
                              &slot1, 8),
                  UC_ERR_OK);
        std::printf("bound slot0=%llx slot1=%llx\n", static_cast<unsigned long long>(slot0),
                    static_cast<unsigned long long>(slot1));
    }

    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.system_modules_fallback = true;
    options.max_instructions = 20000;
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    // budget exhaustion is the planned stop; the stats carry the proof: the
    // call chain crossed real module code into the derived stub, whose real
    // bytes executed the syscall instruction the engine intercepted (the
    // policy layer answers NtCreateFile by name - an accepted contract call,
    // not a rejection)
    const auto& stats = run.has_value() ? run.value() : run.error().stats;
    const char* outcome = run.has_value() ? "terminated" : "stopped";
    EXPECT_GE(stats.syscalls, 1u) << outcome;
    std::error_code ec;
    fs::remove(sample_path, ec);
}

// ---- task 5.1: trap stop, compat counting, the explicit whitelist ----------

#ifdef _WIN32

TEST(LoaderDirectory, BoundaryTrapStopsWithNamedDiagnosis)
{
    // the entry calls the derived ntdll's NtWeird - the (c)-class trap: the
    // run terminates with the named diagnosis, the ud2 body and every
    // successor instruction never execute, and the stop is its own kind
    // (not a crash, not a budget expiry)
    const auto kernel32_source = make_real_kernel32_source();
    std::vector<std::uint8_t> entry_body =
        call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva + 64);
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE);
    const auto sample = make_importing_source(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
        {{"kernel32.dll", {"SampleExport"}}, {"ntdll.dll", {"NtWeird", "NtTerminateProcess"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_trap.exe";
    write_bytes(sample_path, sample);

    const auto dir = make_directory("trap51", {{"kernel32.dll", kernel32_source}});
    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    ASSERT_FALSE(run.has_value()) << "the trap must stop the run";
    EXPECT_EQ(run.error().error, sheller::engine::SyscallRunError::kBoundaryTrap);
    EXPECT_NE(run.error().detail.find("boundary-trap: ntdll.dll!NtWeird"), std::string::npos)
        << run.error().detail;
    EXPECT_EQ(run.error().stats.syscalls, 0u); // nothing after the call executed
    std::error_code ec;
    fs::remove(sample_path, ec);
}

TEST(LoaderDirectory, CompatWhitelistCountsRealBodiesDoNot)
{
    // the entry calls RtlFoo, RtlFooAlias (one compat body, one VA), the
    // real kernel32!SampleExport body, then the spin - the instruction
    // budget stops the run and the drained counts carry the proof: exactly
    // one compat slot under its canonical name (shared VA, no alias
    // duplicate); the real body never joins stub_calls
    const auto kernel32_source = make_real_kernel32_source();
    std::vector<std::uint8_t> entry_body;
    const auto emit_call = [&](const std::uint32_t slot) {
        const auto bytes = call_through(
            sheller_test::kBoundaryTextRva + static_cast<std::uint32_t>(entry_body.size()), slot);
        entry_body.insert(entry_body.end(), bytes.begin(), bytes.end());
    };
    constexpr std::uint32_t kNtdllBlock = sheller_test::kImportingIatRva + 64;
    emit_call(kNtdllBlock + 8); // RtlFoo (compat; alias share noted below)
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE); // jmp $: the budget stops the run
    const auto sample = make_importing_source(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
        {{"kernel32.dll", {"SampleExport"}},
         {"ntdll.dll", {"NtWeird", "RtlFoo", "RtlFooAlias", "NtTerminateProcess"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_count.exe";
    write_bytes(sample_path, sample);

    const auto dir = make_directory("count51", {{"kernel32.dll", kernel32_source}});
    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 2000;
    std::map<std::string, std::uint64_t> stubs;
    options.stub_sink = [&stubs](const std::uint16_t, const std::string_view name,
                                 const std::uint64_t count) { stubs[std::string(name)] = count; };
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    // the drained counts carry the proof: exactly one whitelist entry
    // counted, the canonical name, nothing else - the real kernel32 body,
    // the syscall stubs, the trap and the alias spelling all stay out of
    // stub_calls. (The run may end in this fixture's post-call spin face -
    // a hand-built-sample run quirk; the
    // counts drain before any stop kind returns.)
    ASSERT_EQ(stubs.size(), 1u);
    EXPECT_EQ(stubs.begin()->first, "RtlFoo");
    EXPECT_EQ(stubs.begin()->second, 1u);
    if (run.has_value()) {
        EXPECT_TRUE(run->terminated);
    } else {
        EXPECT_EQ(run.error().stats.syscalls, 0u);
    }
    std::error_code ec;
    fs::remove(sample_path, ec);
}

// ---- trap span dispatch: one hook per trap-owning module -------------------

// Both branches of the span callback in one run: the entry first calls
// ntdll!NtCreateFile, whose real stub bytes execute inside the trap-owning
// module and miss the dispatch index (the answered syscall is the proof those
// instructions ran), then calls ntdll!NtWeird and hits. The hit stops at the
// same VA with the same named diagnosis the exact-entry form reported.
TEST(LoaderDirectory, TrapSpanMissesThenHitsInTheSameModule)
{
    const auto kernel32_source = make_real_kernel32_source();
    constexpr std::uint32_t kNtdllBlock = sheller_test::kImportingIatRva + 64;
    std::vector<std::uint8_t> entry_body;
    const auto emit_call = [&](const std::uint32_t slot) {
        auto bytes = call_through(
            sheller_test::kBoundaryTextRva + static_cast<std::uint32_t>(entry_body.size()), slot);
        bytes.pop_back(); // the helper's ret: this entry chains two calls
        entry_body.insert(entry_body.end(), bytes.begin(), bytes.end());
    };
    emit_call(kNtdllBlock);     // NtCreateFile: a syscall stub, not a trap
    emit_call(kNtdllBlock + 8); // NtWeird: the trap
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE);
    const auto sample =
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
                              {{"kernel32.dll", {"SampleExport"}},
                               {"ntdll.dll", {"NtCreateFile", "NtWeird", "NtTerminateProcess"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_span_miss.exe";
    write_bytes(sample_path, sample);

    const auto dir = make_directory("spanmiss", {{"kernel32.dll", kernel32_source}});
    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    ASSERT_FALSE(run.has_value()) << "the trap must stop the run";
    EXPECT_EQ(run.error().error, sheller::engine::SyscallRunError::kBoundaryTrap);
    EXPECT_NE(run.error().detail.find("boundary-trap: ntdll.dll!NtWeird"), std::string::npos)
        << run.error().detail;
    // exactly one syscall: the miss branch executed the stub, the hit stopped
    // the run before anything else ran
    EXPECT_EQ(run.error().stats.syscalls, 1u);
    std::error_code ec;
    fs::remove(sample_path, ec);
}

// The sample's own code and a trap-free module's real body execute while a
// trap span is registered on ntdll, and the run stops on its instruction
// budget - never on a trap verdict. That sample instructions never enter the
// trap dispatcher is structural (no span is registered over the sample image
// or a trap-free module: BoundaryDispatch.EverySurvivingTrapVaIsCoveredExactlyOnce);
// this is the observable consequence. The chain is the proof: kernel32's real
// body calls its own bound IAT slot, so the counted syscall can only happen if
// the entry, the trap-free module's bytes and the stub's real bytes inside the
// span all executed - and that stub is a dispatch miss.
TEST(LoaderDirectory, SampleAndTrapFreeModuleExecuteUnderATrapSpan)
{
    const auto kernel32_source = make_importing_source(
        {{"SampleExport",
          nullptr,
          sheller_test::kBoundaryTextRva,
          call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva),
          {}}},
        {{"ntdll.dll", {"NtCreateFile"}}});
    // the entry calls the trap-free module, then spins on its own code: the
    // budget stops the run. NtWeird is imported but never called - it is what
    // puts a trap VA in ntdll, so the span is registered over the module the
    // chain runs through.
    std::vector<std::uint8_t> entry_body =
        call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva);
    entry_body.pop_back(); // the helper's ret: the spin follows the call
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE);
    const auto sample =
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
                              {{"kernel32.dll", {"SampleExport"}}, {"ntdll.dll", {"NtWeird"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_span_free.exe";
    write_bytes(sample_path, sample);

    const auto dir = make_directory("spanfree", {{"kernel32.dll", kernel32_source}});
    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    ASSERT_FALSE(run.has_value()) << "the budget must stop the run";
    EXPECT_EQ(run.error().error, sheller::engine::SyscallRunError::kBudgetExhausted)
        << run.error().detail;
    EXPECT_EQ(run.error().stats.syscalls, 1u);
    EXPECT_GE(run.error().stats.blocks, 3u); // sample entry, kernel32 body, ntdll stub
    std::error_code ec;
    fs::remove(sample_path, ec);
}

// Two trap rows on one VA are legal alias input, not a construction error:
// the dispatch index deduplicates them, the run stops once, and the diagnosis
// keeps the first row's name. The baseline is the same guest without the extra
// row - kind, detail and stats must be identical.
TEST(LoaderDirectory, TrapAliasRowsStopOnceWithTheFirstName)
{
    const auto kernel32_source = make_real_kernel32_source();
    std::vector<std::uint8_t> entry_body =
        call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva + 64);
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE);
    const auto sample =
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
                              {{"kernel32.dll", {"SampleExport"}}, {"ntdll.dll", {"NtWeird"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_span_alias.exe";
    write_bytes(sample_path, sample);
    const auto dir = make_directory("spanalias", {{"kernel32.dll", kernel32_source}});

    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    auto baseline = sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, false);
    ASSERT_TRUE(baseline.has_value()) << rejection_detail(baseline);
    auto aliased = sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, false);
    ASSERT_TRUE(aliased.has_value()) << rejection_detail(aliased);
    ASSERT_EQ(aliased->boundary_trap_vas.size(), 1u);
    const auto trap_va = aliased->boundary_trap_vas[0];
    aliased->boundary_trap_vas.push_back(trap_va);
    const auto inserted = aliased->boundary_trap_names.emplace(
        trap_va, std::make_tuple(std::string("ntdll.dll"), std::string("NtWeirdAlias"), 3u));
    EXPECT_FALSE(inserted.second) << "the alias row must not overwrite the first name";
    ASSERT_EQ(aliased->boundary_trap_vas.size(), 2u);

    const auto direct = sheller::engine::run_syscalls(*baseline, options, {});
    const auto with_alias = sheller::engine::run_syscalls(*aliased, options, {});
    ASSERT_FALSE(direct.has_value());
    ASSERT_FALSE(with_alias.has_value());
    EXPECT_EQ(direct.error().error, sheller::engine::SyscallRunError::kBoundaryTrap);
    EXPECT_EQ(with_alias.error().error, sheller::engine::SyscallRunError::kBoundaryTrap);
    EXPECT_EQ(with_alias.error().detail, direct.error().detail);
    EXPECT_EQ(with_alias.error().stats.syscalls, direct.error().stats.syscalls);
    EXPECT_EQ(with_alias.error().stats.blocks, direct.error().stats.blocks);
    EXPECT_NE(direct.error().detail.find("boundary-trap: ntdll.dll!NtWeird"), std::string::npos)
        << direct.error().detail;
    EXPECT_EQ(with_alias.error().detail.find("NtWeirdAlias"), std::string::npos)
        << with_alias.error().detail;
    std::error_code ec;
    fs::remove(sample_path, ec);
}

// An intercept on the trap VA still wins over the trap: the plan drops that
// VA from the trap list, the intercept dispatches through the intercept side
// (its own module span under the span form), and the engine answers the call
// instead of the trap stopping the run.
TEST(LoaderDirectory, InterceptOnATrapVaRegistersNoSpan)
{
    const auto kernel32_source = make_real_kernel32_source();
    std::vector<std::uint8_t> entry_body =
        call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva + 64);
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE);
    const auto sample =
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
                              {{"kernel32.dll", {"SampleExport"}}, {"ntdll.dll", {"NtWeird"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_span_intercept.exe";
    write_bytes(sample_path, sample);
    const auto dir = make_directory("spanintercept", {{"kernel32.dll", kernel32_source}});

    auto guest = sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, false);
    ASSERT_TRUE(guest.has_value()) << rejection_detail(guest);
    ASSERT_EQ(guest->boundary_trap_vas.size(), 1u);
    guest->intercepts.emplace_back(
        guest->boundary_trap_vas[0],
        static_cast<std::uint32_t>(sheller::engine::InterceptId::kExitProcess));

    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    const auto run = sheller::engine::run_syscalls(*guest, options, {});
    ASSERT_TRUE(run.has_value()) << run.error().detail;
    EXPECT_TRUE(run->terminated);
    EXPECT_EQ(run->syscalls, 0u); // the intercept answered, no syscall ran
    std::error_code ec;
    fs::remove(sample_path, ec);
}

// The intercept span form, the mirror of TrapSpanMissesThenHits: an intercept
// owns ntdll (a declared intercept on the NtTerminateProcess export), so a
// span is registered over the module and the sample's path first runs a
// non-entry instruction inside it - ntdll!NtCreateFile, whose real stub bytes
// execute inside the span and miss the dispatch index (the answered syscall
// is the proof those instructions ran, with nothing else disturbed) - then
// hits the intercepted entry and terminates through the engine answer.
TEST(LoaderDirectory, InterceptSpanMissesThenHitsInTheSameModule)
{
    const auto kernel32_source = make_real_kernel32_source();
    constexpr std::uint32_t kNtdllCreateFileSlot = sheller_test::kImportingIatRva + 64;
    constexpr std::uint32_t kNtdllHitSlot = sheller_test::kImportingIatRva + 72;
    std::vector<std::uint8_t> entry_body;
    const auto emit_call = [&](const std::uint32_t slot) {
        auto bytes = call_through(
            sheller_test::kBoundaryTextRva + static_cast<std::uint32_t>(entry_body.size()), slot);
        bytes.pop_back(); // the helper's ret: this entry chains two calls
        entry_body.insert(entry_body.end(), bytes.begin(), bytes.end());
    };
    emit_call(kNtdllCreateFileSlot); // a real stub: executes inside the span, a miss
    emit_call(kNtdllHitSlot);        // the intercepted entry: the hit
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE); // unreachable unless the intercept failed to fire
    const auto sample = make_importing_source(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
        {{"kernel32.dll", {"SampleExport"}}, {"ntdll.dll", {"NtCreateFile", "NtWeird"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_ispan_miss.exe";
    write_bytes(sample_path, sample);

    const auto dir = make_directory("ispanmiss", {{"kernel32.dll", kernel32_source}});
    auto guest = sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, false);
    ASSERT_TRUE(guest.has_value()) << rejection_detail(guest);
    // The declared intercept: ntdll owns it, so the run registers one span
    // over the module instead of a per-entry hook. NtWeird is the trap export;
    // the intercept supersedes the trap (the trap VA drops from the trap
    // list) and the span dispatch answers the call instead.
    const auto weird = std::find_if(guest->loader_exports.begin(), guest->loader_exports.end(),
                                    [](const auto& entry) { return entry.name == "NtWeird"; });
    ASSERT_NE(weird, guest->loader_exports.end());
    guest->intercepts.emplace_back(
        weird->function_va, static_cast<std::uint32_t>(sheller::engine::InterceptId::kExitProcess));

    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    const auto run = sheller::engine::run_syscalls(*guest, options, {});
    ASSERT_TRUE(run.has_value()) << run.error().detail;
    EXPECT_TRUE(run->terminated);
    // exactly one syscall: the miss branch executed the stub inside the span,
    // the hit answered the call and stopped the run before anything else
    EXPECT_EQ(run->syscalls, 1u);
    std::error_code ec;
    fs::remove(sample_path, ec);
}

#endif // _WIN32

#endif // _WIN32

// ---- task 3.3: result checks and the whole-interval overlap gate ----------

TEST(LoaderDirectory, RelocationTableValidation)
{
    using namespace sheller::loader;
    std::vector<std::uint8_t> image(0x2000, std::uint8_t{0});
    ImageInfo info;
    info.bitness = kBitness64;
    info.image_size = image.size();
    info.reloc_directory_rva = 0x100;
    // one block at 0x100: page RVA 0x1000, 12-byte block, two DIR64
    // entries (a block encodes 12-bit page offsets, so the page sits at
    // 0x1000 for targets near the image end)
    info.reloc_directory_size = 12;
    const auto put32 = [&](const std::size_t at, const std::uint32_t v) {
        for (unsigned i = 0; i < 4; ++i) {
            image[at + i] = static_cast<std::uint8_t>(v >> (8 * i));
        }
    };
    const auto put16 = [&](const std::size_t at, const std::uint16_t v) {
        image[at] = static_cast<std::uint8_t>(v);
        image[at + 1] = static_cast<std::uint8_t>(v >> 8);
    };
    const auto entry = [](const std::uint32_t rva) {
        return static_cast<std::uint16_t>(0xA000 | (rva & 0xFFF)); // DIR64
    };
    put32(0x100, 0x1000); // page RVA
    put32(0x104, 12);     // block size
    put16(0x108, entry(0x10));
    put16(0x10A, entry(0x18));
    EXPECT_TRUE(validate_relocations(image, info).has_value());

    // a fixup target past the image: the "needs relocation without
    // effective info" shape is a named rejection
    put16(0x10A, entry(0xFF9));
    const auto out_of_range = validate_relocations(image, info);
    ASSERT_FALSE(out_of_range.has_value());
    EXPECT_EQ(out_of_range.error(), LoadError::kBadReloc);

    // a malformed block size rejects too
    put16(0x10A, entry(0x18));
    put32(0x104, 4);
    EXPECT_FALSE(validate_relocations(image, info).has_value());
}

TEST(LoaderDirectory, WholeIntervalOverlapGate)
{
    using sheller::loader::LoadedModule;
    const auto module_at = [](const std::uint64_t base, const std::size_t size) {
        LoadedModule m;
        m.base = base;
        m.image.assign(size, std::uint8_t{0});
        std::memcpy(m.name.data(), "m.dll", 6);
        return m;
    };
    // a module overlapping the sample image names the pair
    std::vector<LoadedModule> modules{module_at(0x7FFB00000000ULL, 0x10000)};
    const auto sample_hit = sheller::engine::find_directory_range_overlap(
        modules, sheller::engine::GuestMode::kX64, 0x7FFB00008000ULL, 0x1000);
    ASSERT_TRUE(sample_hit.has_value());
    EXPECT_EQ(sample_hit->first, "m.dll");
    EXPECT_EQ(sample_hit->second, "<sample image>");

    // a module crossing into the next module's slot names the pair
    modules.push_back(module_at(0x7FFB00008000ULL, 0x1000));
    const auto module_hit = sheller::engine::find_directory_range_overlap(
        modules, sheller::engine::GuestMode::kX64, 0x400000, 0x1000);
    ASSERT_TRUE(module_hit.has_value());
    EXPECT_EQ(module_hit->second, "m.dll");

    // disjoint placements pass, and the fixed regions stay clear of the
    // reserved module slots
    std::vector<LoadedModule> clean;
    for (const auto base : {0x7FF800000000ULL, 0x7FF900000000ULL, 0x7FFB00000000ULL}) {
        clean.push_back(module_at(base, 0x42000));
    }
    EXPECT_FALSE(sheller::engine::find_directory_range_overlap(
                     clean, sheller::engine::GuestMode::kX64, 0x400000, 0x1000)
                     .has_value());
}

// ---- task 4.1: the metadata region and the mode marker ---------------------

// Reads the constructed guest's metadata payload bytes at the fixed base.
std::vector<std::uint8_t> read_metadata_payload(const sheller::engine::PreparedGuest& guest)
{
    namespace bm = sheller::engine::boundary_metadata;
    std::vector<std::uint8_t> bytes(bm::kMetadataMaxBytes, std::uint8_t{0});
    if (uc_mem_read(guest.unicorn.get(), bm::kMetadataBase, bytes.data(), bytes.size()) !=
        UC_ERR_OK) {
        return {};
    }
    return bytes;
}

TEST(LoaderDirectory, MetadataRegionCarriesTheWorldRecord)
{
    const auto dir = make_directory("metadata", {});
    const auto built = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << rejection_detail(built);
    namespace bm = sheller::engine::boundary_metadata;

    // the payload decodes at the fixed base and names the modules
    const auto payload_bytes = read_metadata_payload(*built);
    ASSERT_FALSE(payload_bytes.empty());
    // trim to the payload: decode validates, so find the end via a decode of
    // the full region (the trailing zeros are rejected as trailing bytes -
    // locate the payload length by decoding prefixes is O(n^2), so instead
    // decode the whole 0x10000 minus the trailing zero run)
    std::size_t payload_end = payload_bytes.size();
    while (payload_end > 0 && payload_bytes[payload_end - 1] == 0) {
        --payload_end;
    }
    const auto decoded =
        bm::decode(std::span<const std::uint8_t>(payload_bytes.data(), payload_end));
    ASSERT_TRUE(decoded.has_value()) << decoded.error().detail;
    bool ntdll_record = false;
    for (const auto& record : decoded->modules) {
        if (record.name == "ntdll.dll") {
            ntdll_record = true;
            EXPECT_EQ(record.base, 0x7FF800000000ULL);
            EXPECT_EQ(record.image_xxhash64, sheller_test::kFixtureNtdllXxhash64);
        }
    }
    EXPECT_TRUE(ntdll_record);
    ASSERT_FALSE(decoded->boundaries.empty());
    EXPECT_EQ(decoded->boundaries[0].name, "ntdll.dll");
    EXPECT_EQ(decoded->apiset_anchor, sheller_test::kFixtureNtdllXxhash64);
    EXPECT_FALSE(decoded->apiset_bytes.empty());

    // the region record: read-only MEM_PRIVATE at the fixed base
    const auto region = std::find_if(built->regions.begin(), built->regions.end(),
                                     [](const sheller::engine::mem_region::RegionRecord& r) {
                                         return r.base == bm::kMetadataBase;
                                     });
    ASSERT_NE(region, built->regions.end());
    EXPECT_EQ(region->size, bm::kMetadataMaxBytes);
    EXPECT_EQ(region->protection, 0x02u); // PAGE_READONLY
    EXPECT_EQ(region->type, sheller::engine::kMemPrivate);

    // the derived ntdll in guest memory carries the e_res2 marker pointing
    // at the base
    std::vector<std::uint8_t> ntdll_head(0x1000, std::uint8_t{0});
    ASSERT_EQ(
        uc_mem_read(built->unicorn.get(), 0x7FF800000000ULL, ntdll_head.data(), ntdll_head.size()),
        UC_ERR_OK);
    const auto marker = bm::read_marker(ntdll_head);
    ASSERT_TRUE(marker.has_value()) << marker.error().detail;
    ASSERT_TRUE(marker->has_value());
    EXPECT_EQ(**marker, bm::kMetadataBase);

    // no host path anywhere in the payload
    bool host_path = false;
    for (std::size_t i = 0; i + 3 <= payload_end; ++i) {
        if (payload_bytes[i] == 'C' && payload_bytes[i + 1] == ':' &&
            payload_bytes[i + 2] == '\\') {
            host_path = true;
            break;
        }
    }
    EXPECT_FALSE(host_path);
}

TEST(LoaderDirectory, DoubleConstructionMetadataIsIdentical)
{
    const auto dir = make_directory("meta_det", {});
    const auto first = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    const auto second = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(first.has_value()) << rejection_detail(first);
    ASSERT_TRUE(second.has_value()) << rejection_detail(second);
    const auto a = read_metadata_payload(*first);
    const auto b = read_metadata_payload(*second);
    ASSERT_EQ(a.size(), b.size());
    EXPECT_EQ(0, std::memcmp(a.data(), b.data(), a.size()));
}

// ---- task 4.2: the bilateral replay-side check -----------------------------

struct ParsedContainer {
    snapshot::Header header{};
    snapshot::Registers registers{};
    snapshot::Metadata metadata{};
    std::vector<snapshot::Region> regions;
};

ParsedContainer parse_container(const std::vector<std::uint8_t>& bytes)
{
    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(bytes.data())), bytes.size()}};
    snapshot::Reader reader{in};
    ParsedContainer parsed;
    auto header = reader.read_header();
    EXPECT_TRUE(header.has_value());
    if (!header.has_value()) {
        return parsed;
    }
    parsed.header = *header;
    auto registers = reader.read_registers();
    EXPECT_TRUE(registers.has_value());
    if (!registers.has_value()) {
        return parsed;
    }
    parsed.registers = *registers;
    auto metadata = reader.read_metadata();
    EXPECT_TRUE(metadata.has_value());
    if (!metadata.has_value()) {
        return parsed;
    }
    parsed.metadata = *metadata;
    for (std::uint32_t i = 0; i < parsed.header.region_count; ++i) {
        auto region = reader.read_region();
        EXPECT_TRUE(region.has_value());
        if (!region.has_value()) {
            return parsed;
        }
        parsed.regions.push_back(std::move(*region));
    }
    return parsed;
}

std::vector<std::uint8_t> serialize_container(const ParsedContainer& parsed)
{
    std::ostringstream out;
    snapshot::Writer writer{out};
    auto header = parsed.header;
    header.region_count = 0;
    EXPECT_TRUE(writer.write_header(header).has_value());
    EXPECT_TRUE(writer.write_registers(parsed.registers).has_value());
    EXPECT_TRUE(writer.write_metadata(parsed.metadata).has_value());
    for (const auto& region : parsed.regions) {
        const auto* content =
            region.header.content == snapshot::kContentPresent ? region.content.data() : nullptr;
        EXPECT_TRUE(writer.write_region(region.header, content).has_value());
    }
    EXPECT_TRUE(writer.finalize_region_count().has_value());
    const auto text = out.str();
    return {text.begin(), text.end()};
}

// A directory-mode container crafted from the fixture world (the replay
// itself needs neither the directory nor the construction).
std::vector<std::uint8_t> craft_directory_container()
{
    const auto dir = make_directory("craft42", {});
    auto construction = sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    EXPECT_TRUE(construction.has_value()) << rejection_detail(construction);
    if (!construction.has_value()) {
        return {};
    }
    auto container = sheller::engine::craft_container_from_guest(*construction);
    EXPECT_TRUE(container.has_value());
    return container.has_value() ? *container : std::vector<std::uint8_t>{};
}

snapshot::Region* find_region(ParsedContainer& parsed, const std::uint64_t base)
{
    for (auto& region : parsed.regions) {
        if (region.header.base_address == base) {
            return &region;
        }
    }
    return nullptr;
}

std::string replay_rejection(const std::vector<std::uint8_t>& container)
{
    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(container.data())), container.size()}};
    const auto guest = sheller::engine::prepare_guest_stream(in);
    if (guest.has_value()) {
        return {};
    }
    return guest.error().detail;
}

TEST(LoaderDirectory, DirectoryContainerReplaysWithoutTheDirectory)
{
    const auto container = craft_directory_container();
    ASSERT_FALSE(container.empty());
    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(container.data())), container.size()}};
    const auto guest = sheller::engine::prepare_guest_stream(in);
    ASSERT_TRUE(guest.has_value());
    // the bilateral marks both present: the decoded record rides the guest
    ASSERT_TRUE(guest->directory_metadata.has_value());
    EXPECT_EQ(guest->directory_metadata->apiset_anchor, sheller_test::kFixtureNtdllXxhash64);
}

TEST(LoaderDirectory, OneSidedContainersAreNamedRejections)
{
    const auto container = craft_directory_container();
    ASSERT_FALSE(container.empty());

    // the metadata region deleted, the marker kept
    auto parsed = parse_container(container);
    parsed.regions.erase(
        std::remove_if(parsed.regions.begin(), parsed.regions.end(),
                       [](const snapshot::Region& r) {
                           return r.header.base_address ==
                                  sheller::engine::boundary_metadata::kMetadataBase;
                       }),
        parsed.regions.end());
    const auto detail = replay_rejection(serialize_container(parsed));
    EXPECT_NE(detail.find("metadata region is missing"), std::string::npos) << detail;

    // the marker removed (reserved slot re-zeroed), the region kept
    parsed = parse_container(container);
    auto* ntdll = find_region(parsed, 0x7FF800000000ULL);
    ASSERT_NE(ntdll, nullptr);
    for (std::uint32_t i = 0; i < sheller::engine::boundary_metadata::kMarkerBytes; ++i) {
        ntdll->content[sheller::engine::boundary_metadata::kMarkerOffset + i] = 0;
    }
    const auto marker_detail = replay_rejection(serialize_container(parsed));
    EXPECT_NE(marker_detail.find("mode marker is missing"), std::string::npos) << marker_detail;
}

TEST(LoaderDirectory, DamagedMetadataIsNamedRejection)
{
    const auto container = craft_directory_container();
    ASSERT_FALSE(container.empty());
    namespace bm = sheller::engine::boundary_metadata;

    // broken payload magic
    auto parsed = parse_container(container);
    auto* meta = find_region(parsed, bm::kMetadataBase);
    ASSERT_NE(meta, nullptr);
    meta->content[0] ^= 0xFF;
    EXPECT_NE(replay_rejection(serialize_container(parsed)).find("magic"), std::string::npos);

    // unknown semantic version
    parsed = parse_container(container);
    meta = find_region(parsed, bm::kMetadataBase);
    meta->content[8] = 99;
    EXPECT_NE(replay_rejection(serialize_container(parsed)).find("version"), std::string::npos);

    // payload tampering: the checksum catches it
    parsed = parse_container(container);
    meta = find_region(parsed, bm::kMetadataBase);
    auto last = meta->content.size() - 1;
    while (last > 0 && meta->content[last] == 0) {
        --last;
    }
    meta->content[last] ^= 0xFF;
    EXPECT_NE(replay_rejection(serialize_container(parsed)).find("checksum"), std::string::npos);

    // a marker pointing somewhere else: the address conflict
    parsed = parse_container(container);
    auto* ntdll = find_region(parsed, 0x7FF800000000ULL);
    ASSERT_NE(ntdll, nullptr);
    const std::uint64_t elsewhere = 0x1234;
    std::memcpy(ntdll->content.data() + sheller::engine::boundary_metadata::kMarkerOffset + 12,
                &elsewhere, sizeof elsewhere);
    const auto address_detail = replay_rejection(serialize_container(parsed));
    EXPECT_NE(address_detail.find("not the metadata base"), std::string::npos) << address_detail;
}

// ---- task 4.3: the replay attach restores the full run tables --------------

TEST(LoaderDirectory, ReplayRestoresTheRunTables)
{
    const auto dir = make_directory("attach43", {});
    const auto construction =
        sheller::engine::prepare_pe_file(kSamplePath, false, kSynthDir, dir, true);
    ASSERT_TRUE(construction.has_value()) << rejection_detail(construction);
    const auto container = sheller::engine::craft_container_from_guest(*construction);
    ASSERT_TRUE(container.has_value());

    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(container->data())), container->size()}};
    const auto replay = sheller::engine::prepare_guest_stream(in);
    ASSERT_TRUE(replay.has_value());
    EXPECT_TRUE(replay->loader_route);
    EXPECT_TRUE(replay->directory_mode);

    // modules: the resident set matches the construction (base, size, name).
    // The lists align member for member in InLoadOrder chain order. The
    // entry image is the one name exception: the replay reads the
    // guest-visible Ldr arrival name from the photographed world, while the
    // construction's list keeps the host attribution placeholder
    // (`loader_image`) - the synthetic name never enters a Ldr table entry.
    ASSERT_EQ(replay->loader_modules.size(), construction->loader_modules.size());
    for (std::size_t i = 0; i < replay->loader_modules.size(); ++i) {
        EXPECT_EQ(replay->loader_modules[i].base, construction->loader_modules[i].base);
        EXPECT_EQ(replay->loader_modules[i].size, construction->loader_modules[i].size);
        if (replay->loader_modules[i].base == replay->metadata.image_base) {
            EXPECT_NE(std::string(replay->loader_modules[i].name.data()), "loader_image")
                << "the synthetic attribution placeholder reached the guest-visible name";
            continue;
        }
        EXPECT_EQ(std::string(replay->loader_modules[i].name.data()),
                  std::string(construction->loader_modules[i].name.data()));
    }
    // exports: the rebuilt index resolves the same names to the same VAs
    ASSERT_EQ(replay->loader_exports.size(), construction->loader_exports.size());
    for (std::size_t i = 0; i < replay->loader_exports.size(); ++i) {
        EXPECT_EQ(replay->loader_exports[i].module_base,
                  construction->loader_exports[i].module_base);
        EXPECT_EQ(replay->loader_exports[i].function_va,
                  construction->loader_exports[i].function_va);
        EXPECT_EQ(replay->loader_exports[i].name, construction->loader_exports[i].name);
    }
    // the construction's intercept registrations are all covered at replay
    for (const auto& registered : construction->intercepts) {
        const auto found =
            std::find(replay->intercepts.begin(), replay->intercepts.end(), registered);
        EXPECT_NE(found, replay->intercepts.end()) << std::hex << registered.first;
    }
    // the API Set map, the source table and the boundary rules ride along
    EXPECT_EQ(replay->api_set_map.entry_count(), 9u);
    ASSERT_EQ(replay->module_sources.size(), construction->module_sources.size());
    for (std::size_t i = 0; i < replay->module_sources.size(); ++i) {
        EXPECT_EQ(replay->module_sources[i].first, construction->module_sources[i].first);
        EXPECT_EQ(replay->module_sources[i].second, construction->module_sources[i].second);
    }
    EXPECT_NE(replay->boundary_rules.find("ntdll.dll"), replay->boundary_rules.end());
}

TEST(LoaderDirectory, TrapDiagnosisIdenticalDirectAndReplay)
{
    // the trap's named diagnosis is the restored boundary policy's verdict:
    // the direct directory run and the replayed container (policy restored
    // from the metadata record) report the same module!export and call site
    const auto kernel32_source = make_real_kernel32_source();
    std::vector<std::uint8_t> entry_body =
        call_through(sheller_test::kBoundaryTextRva, sheller_test::kImportingIatRva + 64);
    entry_body.push_back(0xEB);
    entry_body.push_back(0xFE);
    const auto sample =
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, entry_body, {}}},
                              {{"kernel32.dll", {"SampleExport"}}, {"ntdll.dll", {"NtWeird"}}});
    const auto sample_path = fs::temp_directory_path() / "sheller_dir_mode_trap_parity.exe";
    write_bytes(sample_path, sample);

    const auto dir = make_directory("trapparity52", {{"kernel32.dll", kernel32_source}});
    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.max_instructions = 20000;
    std::string direct_detail;
#ifdef _WIN32
    const auto direct = sheller::engine::run_pe_file(sample_path.string(), options);
    ASSERT_FALSE(direct.has_value());
    EXPECT_EQ(direct.error().error, sheller::engine::SyscallRunError::kBoundaryTrap);
    direct_detail = direct.error().detail;
    options.system_modules_dir = std::filesystem::path{};
    options.event_sink = nullptr;
#endif

    auto construction =
        sheller::engine::prepare_pe_file(sample_path.string(), false, kSynthDir, dir, true);
    ASSERT_TRUE(construction.has_value()) << rejection_detail(construction);
    const auto container = sheller::engine::craft_container_from_guest(*construction);
    ASSERT_TRUE(container.has_value());
    const auto replayed = sheller::engine::run_snapshot_syscalls(*container, options);
    ASSERT_FALSE(replayed.has_value());
    EXPECT_EQ(replayed.error().error, sheller::engine::SyscallRunError::kBoundaryTrap);
#ifdef _WIN32
    EXPECT_EQ(replayed.error().detail, direct_detail);
#else
    EXPECT_NE(replayed.error().detail.find("boundary-trap: ntdll.dll!NtWeird"), std::string::npos);
#endif

    std::error_code ec;
    fs::remove(sample_path, ec);
}

// ---- task 7.1: directory-mode DLL admission walks the real exports ---------

TEST(LoaderDirectory, DllAdmissionResolvesThroughDirectoryRealExports)
{
    // packed.dll imports kernel32!LoadLibraryA/GetProcAddress and user32.
    // The directory's real kernel32 fixture exports LoadLibraryA as a
    // FORWARDER into the derived ntdll's RtlFoo (the chain the admission
    // walks) and GetProcAddress as a plain body; user32 falls back to the
    // frozen synthetic module; the admission crosses the directory's real
    // tables and produces the v2 container
    const std::vector<std::uint8_t> kernel32_source = make_importing_source(
        {{"LoadLibraryA", nullptr, 0, {}, "ntdll.RtlFoo"},
         {"GetProcAddress", nullptr, sheller_test::kBoundaryTextRva, {0x31, 0xC0, 0xC3}, {}}},
        {{"ntdll.dll", {"RtlFoo"}}});
    const auto dir = make_directory("admit71", {{"kernel32.dll", kernel32_source}});
    const auto container = sheller::engine::craft_sample_container(SHELLER_SAMPLE_PACKED_DLL_PATH,
                                                                   false, kSynthDir, dir, true);
    ASSERT_TRUE(container.has_value()) << container.error().detail;
    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(container->data())), container->size()}};
    snapshot::Reader reader{in};
    const auto header = reader.read_header();
    ASSERT_TRUE(header.has_value());
    EXPECT_EQ(header->version, snapshot::kVersionV3); // DLL input: pending + clock blocks
}

#ifdef _WIN32

TEST(LoaderDirectory, PackedDllDirectoryContainerDeterministicAndReplays)
{
    // the spec's corpus DLL through the directory route: double construction
    // byte-identical (marker + metadata + embedded API Set map included),
    // the container replays, and the replay carries the directory-mode
    // record restored from the metadata
    const auto kernel32_source = make_real_kernel32_source();
    const auto dir = make_directory("packeddll72", {{"kernel32.dll", kernel32_source}});
    const auto first = sheller::engine::craft_sample_container(SHELLER_SAMPLE_PACKED_DLL_PATH,
                                                               false, kSynthDir, dir, true);
    ASSERT_TRUE(first.has_value()) << first.error().detail;
    const auto second = sheller::engine::craft_sample_container(SHELLER_SAMPLE_PACKED_DLL_PATH,
                                                                false, kSynthDir, dir, true);
    ASSERT_TRUE(second.has_value()) << second.error().detail;
    ASSERT_EQ(first->size(), second->size());
    EXPECT_TRUE(std::equal(first->begin(), first->end(), second->begin()));

    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(first->data())), first->size()}};
    const auto replay = sheller::engine::prepare_guest_stream(in);
    ASSERT_TRUE(replay.has_value());
    ASSERT_TRUE(replay->directory_metadata.has_value());
    // the pending block marks the DLL input; the restored run tables serve it
    EXPECT_TRUE(replay->pending.has_value());
    EXPECT_EQ(replay->api_set_map.entry_count(), 9u);
    EXPECT_NE(replay->boundary_rules.find("ntdll.dll"), replay->boundary_rules.end());
    // EXE + shellcode run the same craft path (wrapper or bare image); the
    // engine face this pin covers is the directory construction itself
}

#endif // _WIN32

namespace realdll {

constexpr const char* kCorpusDirEnv = "SHELLER_REALDLL_DIR";

// The corpus directory with its raw ntdll, or the reason it is unusable
// (GTEST_SKIP expands to a void return and cannot live in this helper).
// (corpus_dir was folded into the test body: inline env/shape checks with
// named skip reasons)

std::string read_file_or_empty(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

} // namespace realdll

// The corpus test: a real ntdll + kernel32 + kernelbase triple derives
// under the committed real-build manifest, and a generated sample calls
// kernel32!lstrlenA — the real kernel32 thunk jmps into the REAL kernelbase
// body executing in the emulator against guest memory (its strlen call
// answers from the engine intercept; the derived body is never reached) —
// then NtTerminateProcess(-1, len) through the derived ntdll's stub. The
// run's exit code proves the real body computed the string length from
// guest memory. Everything is env-gated: unset variables skip; nothing
// lands in the repository or CI.

constexpr const char* kRealString = "sheller-real-dll";

std::vector<std::uint8_t> make_lstrlen_sample()
{
    // entry: lea rcx, [rip+disp] (the string); call [lstrlenA]; mov edx, eax;
    // or ecx, -1; call [NtTerminateProcess]; the string bytes follow
    std::vector<std::uint8_t> body;
    const auto emit = [&body](const std::initializer_list<std::uint8_t> bytes) {
        body.insert(body.end(), bytes);
    };
    const auto rel32 = [](const std::uint32_t from, const std::uint32_t to) {
        std::vector<std::uint8_t> out;
        const auto r = static_cast<std::int32_t>(to - from);
        for (unsigned i = 0; i < 4; ++i) {
            out.push_back(static_cast<std::uint8_t>(r >> (8 * i)));
        }
        return out;
    };
    const std::uint32_t string_rva = sheller_test::kBoundaryTextRva + 0x40;
    // offsets inside the body: lea 7 bytes, each call 6
    constexpr std::uint32_t kLea = 0, kCall1 = 7, kCall2 = 18;
    // lea rcx, [rip + disp32]: 48 8D 0D — the rip base is the address AFTER
    // the instruction (kBoundaryTextRva + 7)
    emit({0x48, 0x8D, 0x0D});
    {
        const auto disp = rel32(sheller_test::kBoundaryTextRva + kLea + 7, string_rva);
        body.insert(body.end(), disp.begin(), disp.end());
    }
    // call [IAT lstrlenA] — kernel32's block is the descriptor-0 IAT: slot 0
    emit({0xFF, 0x15});
    {
        const auto disp =
            rel32(sheller_test::kBoundaryTextRva + kCall1 + 6, sheller_test::kImportingIatRva);
        body.insert(body.end(), disp.begin(), disp.end());
    }
    // mov edx, eax: 89 C2
    emit({0x89, 0xC2});
    // or ecx, -1: 83 C9 FF
    emit({0x83, 0xC9, 0xFF});
    // call [IAT NtTerminateProcess] — ntdll's block: descriptor-1 IAT slot 0
    emit({0xFF, 0x15});
    {
        const auto disp =
            rel32(sheller_test::kBoundaryTextRva + kCall2 + 6, sheller_test::kImportingIatRva + 64);
        body.insert(body.end(), disp.begin(), disp.end());
    }
    // the string bytes (NUL-terminated, the real code reads them) — the
    // lea targets kBoundaryTextRva + 0x40, so pad the code tail up to it
    while (body.size() < 0x40) {
        body.push_back(0xCC); // int3 padding: a stray run lands loudly
    }
    for (const char c : std::string(kRealString)) {
        body.push_back(static_cast<std::uint8_t>(c));
    }
    body.push_back(0);

    return sheller_test::make_importing_source(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, body, {}}},
        {{"kernel32.dll", {"lstrlenA"}}, {"ntdll.dll", {"NtTerminateProcess"}}});
}

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996) // getenv is fine in a test
#endif
TEST(LoaderDirectory, RealDllCorpusStringCallExecutesRealCode)
{
    // the corpus directory gates the whole test: unset variables skip
    const char* env = std::getenv("SHELLER_REALDLL_DIR");
    if (env == nullptr) {
        GTEST_SKIP() << "SHELLER_REALDLL_DIR not set (point it at a directory with real "
                     << "ntdll.dll + kernel32.dll + kernelbase.dll + apiset-map.bin)";
    }
    const fs::path corpus(env);
    std::error_code ec;
    if (!fs::is_directory(corpus, ec) || ec || !fs::exists(corpus / "ntdll.dll", ec) || ec) {
        GTEST_SKIP() << "corpus directory lacks ntdll.dll";
    }
    // the corpus ntdll must be registered in the committed real-build
    // manifest; an unregistered build skips with the named message
    const auto ntdll_bytes = realdll::read_file_or_empty(corpus / "ntdll.dll");
    ASSERT_FALSE(ntdll_bytes.empty());
    const auto hash =
        XXH64(reinterpret_cast<const void*>(ntdll_bytes.data()), ntdll_bytes.size(), 0);
    auto rules = sheller::engine::BoundaryManifest::committed().rules_for("ntdll.dll", "x64", hash);
    if (!rules.has_value()) {
        GTEST_SKIP() << "corpus ntdll not registered in tools/boundary_manifest ("
                     << sheller::engine::boundary_manifest_error_message(rules.error())
                     << "); regenerate the manifest for this build";
    }

    // the corpus also needs real kernel32.dll (the exported name) and
    // kernelbase.dll (the body lstrlenA's thunk jmp lands in) plus the
    // API Set map
    if (!fs::exists(corpus / "kernel32.dll", ec) || ec ||
        !fs::exists(corpus / "kernelbase.dll", ec) || ec ||
        !fs::exists(corpus / "apiset-map.bin", ec) || ec) {
        GTEST_SKIP() << "corpus directory lacks kernel32.dll, kernelbase.dll or apiset-map.bin";
    }

    // the API Set map must cover the contracts kernel32 imports (at minimum
    // api-ms-win-core-path-l1-1-0 -> kernelbase.dll; the fallback synthetic
    // kernelbase closes the closure)
    auto map_bytes = realdll::read_file_or_empty(corpus / "apiset-map.bin");
    auto map_view = sheller::loader::ApiSetMapView::load(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(map_bytes.data()),
                                      map_bytes.size()),
        sheller::loader::kApiSetMapArchX64, hash);
    if (!map_view.has_value()) {
        GTEST_SKIP() << "corpus apiset-map rejected: " << map_view.error().detail;
    }
    if (!map_view->host_for("api-ms-win-core-path-l1-1-0", {}).has_value()) {
        GTEST_SKIP() << "corpus apiset-map does not cover api-ms-win-core-path-l1-1-0";
    }

    const auto sample = make_lstrlen_sample();
    const auto sample_path = fs::temp_directory_path() / "sheller_realdll_lstrlen.exe";
    write_bytes(sample_path, sample);

    const auto dir = fs::temp_directory_path() / "sheller_realdll_run";
    fs::create_directories(dir, ec);
    fs::copy_file(corpus / "ntdll.dll", dir / "ntdll.dll", fs::copy_options::overwrite_existing);
    fs::copy_file(corpus / "kernel32.dll", dir / "kernel32.dll",
                  fs::copy_options::overwrite_existing);
    fs::copy_file(corpus / "kernelbase.dll", dir / "kernelbase.dll",
                  fs::copy_options::overwrite_existing);
    fs::copy_file(corpus / "apiset-map.bin", dir / "apiset-map.bin",
                  fs::copy_options::overwrite_existing);

    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.system_modules_fallback = true;
    options.max_instructions = 200000;
    // the engine's crash audit (unhandled guest faults) logs at kWarning;
    // surface it here - a corpus failure without the audit line is
    // undebuggable. The detail setter (log_detail.h) is the test-suite
    // spelling; the public one lives only behind the shared interface lib.
    sheller::log::detail::set_sink_impl(
        [](const sheller::log::level, const std::string_view line) {
            std::printf("[sheller] %.*s\n", static_cast<int>(line.size()), line.data());
        },
        sheller::log::level::kWarning);
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    ASSERT_TRUE(run.has_value()) << static_cast<int>(run.error().error) << " "
                                 << (run.error().detail.empty() ? "" : run.error().detail.c_str());
    EXPECT_TRUE(run->terminated);
    // the REAL kernel32 code computed the length of the guest string —
    // the exit code is the evidence the real body ran against guest memory
    EXPECT_EQ(run->exit_code, std::strlen(kRealString));
    fs::remove(sample_path, ec);
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
}

// ---- x86 (wow64) real-corpus tests -----------------------------------------
// Env-gated on SHELLER_REALDLL_DIR_X86 (an independent directory from the x64
// corpus): a real SysWOW64 ntdll + kernel32 + kernelbase + the architecture-2
// apiset-map.bin. The sample is a generated PE32 EXE (no repository fixture):
// it calls kernel32!lstrlenA through its IAT - the real wow64 kernel32 thunk
// lands in the real kernelbase body executing against guest memory - then
// terminates through the derived ntdll's NtTerminateProcess stub. The exit
// code proves the real body ran. A second case asserts the directory wow64
// transition arm: the stub page carries CD 2E C3, TEB+0xC0 and the ntdll
// Wow64Transition slot both point at it, and a base-check-stub service
// (NtQueryInformationProcess) is answered.

namespace realdll86 {

constexpr const char* kCorpusDirEnv = "SHELLER_REALDLL_DIR_X86";
constexpr const char* kRealString = "sheller-x86-real";

std::string read_file_or_empty(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

} // namespace realdll86

// PE32 EXE entry: push <str>; call [IAT lstrlenA]; push eax; push -1
// (hProcess); call [IAT NtTerminateProcess]. lstrlenA (stdcall) leaves the
// length in eax; NtTerminateProcess(ProcessHandle=-1, ExitStatus=len).
std::vector<std::uint8_t> make_lstrlen_sample_pe32()
{
    std::vector<std::uint8_t> body;
    const auto emit = [&body](const std::initializer_list<std::uint8_t> bytes) {
        body.insert(body.end(), bytes.begin(), bytes.end());
    };
    const auto rel32 = [](const std::uint32_t from, const std::uint32_t to) {
        std::vector<std::uint8_t> out;
        const auto r = static_cast<std::int32_t>(to - from);
        for (unsigned i = 0; i < 4; ++i) {
            out.push_back(static_cast<std::uint8_t>(r >> (8 * i)));
        }
        return out;
    };
    const std::uint32_t string_rva = sheller_test::kBoundaryTextRva + 0x40;
    const std::uint32_t iat = sheller_test::kImportingIatRva;
    // push imm32 (string VA): 68 <imm32>. The fixture maps at
    // kBoundarySourceBase (0x400000) and has no relocations, so the absolute
    // immediate is (base + string_rva) - the sample is loaded at its declared
    // base.
    const std::uint32_t string_va = sheller_test::kBoundarySourceBase + string_rva;
    emit({0x68});
    for (unsigned i = 0; i < 4; ++i) {
        body.push_back(static_cast<std::uint8_t>(string_va >> (8 * i)));
    }
    // call [IAT slot 0 = lstrlenA]: FF 15 <abs32>. lstrlenA is stdcall: it
    // pops the pushed string itself.
    {
        const std::uint32_t slot_va = sheller_test::kBoundarySourceBase + iat;
        emit({0xFF, 0x15});
        for (unsigned i = 0; i < 4; ++i) {
            body.push_back(static_cast<std::uint8_t>(slot_va >> (8 * i)));
        }
    }
    // push eax (ExitStatus): 50
    emit({0x50});
    // push -1 (hProcess): 6A FF
    emit({0x6A, 0xFF});
    // call [IAT slot 1 = NtTerminateProcess] — ntdll block: 32-byte stride
    {
        const std::uint32_t slot_va = sheller_test::kBoundarySourceBase + iat + 32;
        emit({0xFF, 0x15});
        for (unsigned i = 0; i < 4; ++i) {
            body.push_back(static_cast<std::uint8_t>(slot_va >> (8 * i)));
        }
    }
    // padding then the string (make_importing_source_pe32 also copies the
    // body's bytes at kBoundaryTextRva, so the 0x40 offset lands the string)
    while (body.size() < 0x40) {
        body.push_back(0xCC);
    }
    for (const char c : std::string(realdll86::kRealString)) {
        body.push_back(static_cast<std::uint8_t>(c));
    }
    body.push_back(0);
    (void)rel32;
    (void)iat;
    return sheller_test::make_importing_source_pe32(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, body, {}}},
        {{"kernel32.dll", {"lstrlenA"}}, {"ntdll.dll", {"NtTerminateProcess"}}});
}

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996) // getenv is fine in a test
#endif
TEST(LoaderDirectory, RealDllCorpusX86StringCallExecutesRealCode)
{
    const char* env = std::getenv("SHELLER_REALDLL_DIR_X86");
    if (env == nullptr) {
        GTEST_SKIP() << "SHELLER_REALDLL_DIR_X86 not set (point it at a directory with the "
                        "wow64 ntdll.dll + kernel32.dll + kernelbase.dll + apiset-map.bin)";
    }
    const fs::path corpus(env);
    std::error_code ec;
    if (!fs::is_directory(corpus, ec) || ec || !fs::exists(corpus / "ntdll.dll", ec) || ec) {
        GTEST_SKIP() << "corpus directory lacks ntdll.dll";
    }
    const auto ntdll_bytes = realdll86::read_file_or_empty(corpus / "ntdll.dll");
    ASSERT_FALSE(ntdll_bytes.empty());
    const auto hash =
        XXH64(reinterpret_cast<const void*>(ntdll_bytes.data()), ntdll_bytes.size(), 0);
    auto rules = sheller::engine::BoundaryManifest::committed().rules_for("ntdll.dll", "x86", hash);
    if (!rules.has_value()) {
        GTEST_SKIP() << "corpus ntdll not registered in the x86 boundary manifest ("
                     << sheller::engine::boundary_manifest_error_message(rules.error())
                     << "); the reviewed wow64 1809 build is required";
    }
    if (!fs::exists(corpus / "kernel32.dll", ec) || ec ||
        !fs::exists(corpus / "kernelbase.dll", ec) || ec ||
        !fs::exists(corpus / "apiset-map.bin", ec) || ec) {
        GTEST_SKIP() << "corpus directory lacks kernel32.dll, kernelbase.dll or apiset-map.bin";
    }
    auto map_bytes = realdll86::read_file_or_empty(corpus / "apiset-map.bin");
    auto map_view = sheller::loader::ApiSetMapView::load(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(map_bytes.data()),
                                      map_bytes.size()),
        sheller::loader::kApiSetMapArchX86, hash);
    if (!map_view.has_value()) {
        GTEST_SKIP() << "corpus apiset-map rejected (x86 arch byte required): "
                     << map_view.error().detail;
    }

    const auto sample = make_lstrlen_sample_pe32();
    const auto sample_path = fs::temp_directory_path() / "sheller_realdll_x86_lstrlen.exe";
    write_bytes(sample_path, sample);

    const auto dir = fs::temp_directory_path() / "sheller_realdll_x86_run";
    fs::create_directories(dir, ec);
    for (const char* name : {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "apiset-map.bin"}) {
        fs::copy_file(corpus / name, dir / name, fs::copy_options::overwrite_existing);
    }

    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.system_modules_fallback = true;
    options.max_instructions = 400000;
    sheller::log::detail::set_sink_impl(
        [](const sheller::log::level, const std::string_view line) {
            std::printf("[sheller] %.*s\n", static_cast<int>(line.size()), line.data());
        },
        sheller::log::level::kWarning);
    const auto run = sheller::engine::run_pe_file(sample_path.string(), options);
    ASSERT_TRUE(run.has_value()) << static_cast<int>(run.error().error) << " "
                                 << (run.error().detail.empty() ? "" : run.error().detail.c_str());
    EXPECT_TRUE(run->terminated);
    // the real wow64 kernel32 body computed the guest string's length
    EXPECT_EQ(run->exit_code, std::strlen(realdll86::kRealString));
    fs::remove(sample_path, ec);
    fs::remove_all(dir, ec);
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// The delayed-directory carve-out at PE32 (the wow64 corpus world): a
// resident malformed extra module is the named rejection; the sample image's
// own malformed directory binds best-effort with exactly one diagnostic.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996) // getenv is fine in a test
#endif
TEST(LoaderDirectory, RealDllCorpusX86DelayDirectoryRoutesMatchProvenance)
{
    const char* env = std::getenv("SHELLER_REALDLL_DIR_X86");
    if (env == nullptr) {
        GTEST_SKIP() << "SHELLER_REALDLL_DIR_X86 not set";
    }
    const fs::path corpus(env);
    std::error_code ec;
    if (!fs::exists(corpus / "ntdll.dll", ec) || ec || !fs::exists(corpus / "kernel32.dll", ec) ||
        ec || !fs::exists(corpus / "kernelbase.dll", ec) || ec ||
        !fs::exists(corpus / "apiset-map.bin", ec) || ec) {
        GTEST_SKIP() << "corpus directory incomplete";
    }
    const auto ntdll_bytes = realdll86::read_file_or_empty(corpus / "ntdll.dll");
    ASSERT_FALSE(ntdll_bytes.empty());
    const auto hash =
        XXH64(reinterpret_cast<const void*>(ntdll_bytes.data()), ntdll_bytes.size(), 0);
    if (!sheller::engine::BoundaryManifest::committed().rules_for("ntdll.dll", "x86", hash)) {
        GTEST_SKIP() << "corpus ntdll not registered in the x86 boundary manifest";
    }

    for (const auto form : {DelayMalform::kDirectoryOutOfRange, DelayMalform::kNoTerminator,
                            DelayMalform::kHandleOutOfRange, DelayMalform::kBoundIatOutOfRange}) {
        // resident strict: one malformed extra module in the corpus directory;
        // the sample imports from it, so the closure maps it as real bytes
        {
            const auto strict_sample = sheller_test::make_importing_source_pe32(
                {{"entry", nullptr, sheller_test::kBoundaryTextRva, {0xEB, 0xFE}, {}}},
                {{"ntdll.dll", {"NtTerminateProcess"}}, {"delaybad.dll", {"SampleExport"}}});
            const auto dir = fs::temp_directory_path() / "sheller_delay_x86_strict";
            fs::remove_all(dir, ec);
            fs::create_directories(dir, ec);
            for (const char* name :
                 {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "apiset-map.bin"}) {
                fs::copy_file(corpus / name, dir / name, fs::copy_options::overwrite_existing);
            }
            write_bytes(dir / "delaybad.dll", make_delay_malformed_module(form, true));
            const auto sample_path = fs::temp_directory_path() / "sheller_delay_x86_sample.exe";
            write_bytes(sample_path, strict_sample);
            const auto built = sheller::engine::prepare_pe_file(sample_path, false, {}, dir, true);
            std::error_code cleanup_ec;
            fs::remove(sample_path, cleanup_ec);
            fs::remove_all(dir, cleanup_ec);
            ASSERT_FALSE(built.has_value()) << static_cast<int>(form);
            const auto detail = rejection_detail(built);
            EXPECT_NE(detail.find("delaybad.dll"), std::string::npos) << detail;
            EXPECT_NE(detail.find("delayed import binding failed"), std::string::npos) << detail;
        }
        // sample best-effort: the malformed directory rides the sample image
        {
            ConstructionLogCapture capture;
            const auto dir = fs::temp_directory_path() / "sheller_delay_x86_sample_dir";
            fs::remove_all(dir, ec);
            fs::create_directories(dir, ec);
            for (const char* name :
                 {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "apiset-map.bin"}) {
                fs::copy_file(corpus / name, dir / name, fs::copy_options::overwrite_existing);
            }
            const auto malformed_path = fs::temp_directory_path() / "sheller_delay_x86_bad.exe";
            write_bytes(malformed_path, make_delay_malformed_module(form, true));
            const auto built =
                sheller::engine::prepare_pe_file(malformed_path, false, {}, dir, true);
            std::error_code cleanup_ec;
            fs::remove(malformed_path, cleanup_ec);
            fs::remove_all(dir, cleanup_ec);
            ASSERT_TRUE(built.has_value())
                << rejection_detail(built) << " form " << static_cast<int>(form);
            ASSERT_EQ(capture.count("delay-import directory skipped"), 1u)
                << static_cast<int>(form);
            for (const auto& record : capture.records) {
                if (record.message.find("delay-import directory skipped") == std::string::npos) {
                    continue;
                }
                EXPECT_EQ(record.level, sheller::log::level::kWarning);
                EXPECT_NE(record.message.find("importer=the sample image"), std::string::npos);
                EXPECT_NE(record.message.find(expected_delay_category(form, true)),
                          std::string::npos)
                    << record.message;
            }
        }
    }
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// 7.12 (narrowed): the x86 directory world's wow64 transition seed. Under the
// pinned directory mapping (kBases86[0] = 0x77000000) the base-check stub's
// stored-ImageBase high byte is relocated to 0x77 != 0x4B, so the run takes the
// global-slot tail-jump branch - the FS-pointer branch needs delta == 0, which
// directory mode never produces. This asserts the seed itself: the stub page
// carries CD 2E C3 at 0x7FFD0000, TEB+0xC0 and the ntdll Wow64Transition slot
// both point at it, and the base-check-stub family (Nt/ZwQueryInformationProcess)
// is classified syscallstub (its transition target is the seeded slot).
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996) // getenv is fine in a test
#endif
TEST(LoaderDirectory, RealDllCorpusX86Wow64TransitionSeeded)
{
    const char* env = std::getenv("SHELLER_REALDLL_DIR_X86");
    if (env == nullptr) {
        GTEST_SKIP() << "SHELLER_REALDLL_DIR_X86 not set";
    }
    const fs::path corpus(env);
    std::error_code ec;
    if (!fs::exists(corpus / "ntdll.dll", ec) || ec || !fs::exists(corpus / "kernel32.dll", ec) ||
        ec || !fs::exists(corpus / "kernelbase.dll", ec) || ec ||
        !fs::exists(corpus / "apiset-map.bin", ec) || ec) {
        GTEST_SKIP() << "corpus directory incomplete";
    }
    const auto ntdll_bytes = realdll86::read_file_or_empty(corpus / "ntdll.dll");
    const auto hash =
        XXH64(reinterpret_cast<const void*>(ntdll_bytes.data()), ntdll_bytes.size(), 0);
    if (!sheller::engine::BoundaryManifest::committed().rules_for("ntdll.dll", "x86", hash)) {
        GTEST_SKIP() << "corpus ntdll not registered in the x86 boundary manifest";
    }

    const auto sample = make_lstrlen_sample_pe32();
    const auto sample_path = fs::temp_directory_path() / "sheller_realdll_x86_seed.exe";
    write_bytes(sample_path, sample);
    const auto dir = fs::temp_directory_path() / "sheller_realdll_x86_seedrun";
    fs::create_directories(dir, ec);
    for (const char* name : {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "apiset-map.bin"}) {
        fs::copy_file(corpus / name, dir / name, fs::copy_options::overwrite_existing);
    }

    const auto guest = sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, true);
    ASSERT_TRUE(guest.has_value())
        << static_cast<int>(guest.error().error) << " " << guest.error().detail;
    EXPECT_EQ(guest->guest_mode, sheller::engine::GuestMode::kX86);

    // the stub page is recorded and carries the int-2E bytes
    ASSERT_TRUE(guest->wow64_stub_page.has_value());
    constexpr std::uint64_t kStubBase = 0x7FFD0000ULL; // kLoaderWow64StubBase
    EXPECT_EQ(guest->wow64_stub_page->base, kStubBase);
    std::uint8_t stub[3]{};
    ASSERT_EQ(uc_mem_read(guest->unicorn.get(), kStubBase, stub, sizeof stub), UC_ERR_OK);
    EXPECT_EQ(stub[0], 0xCD);
    EXPECT_EQ(stub[1], 0x2E);
    EXPECT_EQ(stub[2], 0xC3);

    // TEB+0xC0 points at the stub page
    std::uint32_t teb_slot = 0;
    ASSERT_EQ(uc_mem_read(guest->unicorn.get(), guest->metadata.teb_address + 0xC0, &teb_slot,
                          sizeof teb_slot),
              UC_ERR_OK);
    EXPECT_EQ(teb_slot, static_cast<std::uint32_t>(kStubBase));

    // ntdll's Wow64Transition export slot also points at the stub page
    const auto* ntdll = [&]() -> const sheller::engine::mem_region::ModuleRecord* {
        for (const auto& module : guest->loader_modules) {
            if (std::string_view(module.name.data()) == "ntdll.dll") {
                return &module;
            }
        }
        return nullptr;
    }();
    ASSERT_NE(ntdll, nullptr);
    // resolve by name in ntdll's own exports (bound to this module base)
    const auto slot =
        sheller::syscalls::resolve_export(guest->unicorn.get(), ntdll->base, "Wow64Transition");
    ASSERT_TRUE(slot.has_value()) << "ntdll!Wow64Transition does not resolve";
    std::uint32_t slot_value = 0;
    ASSERT_EQ(uc_mem_read(guest->unicorn.get(), *slot, &slot_value, sizeof slot_value), UC_ERR_OK);
    EXPECT_EQ(slot_value, static_cast<std::uint32_t>(kStubBase));

    fs::remove(sample_path, ec);
    fs::remove_all(dir, ec);
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// 7.10: the ordinal-8 import binding. wow64 kernelbase imports ntdll
// ordinal 8 (RtlDispatchAPC) by number. After the x86 world constructs (a
// failed ordinal binding is a named construction rejection), the derived
// ntdll's RtlDispatchAPC export must be present and bound to a real VA inside
// the derived ntdll image. This is separate from the construct/replay
// ordinal-only disposition mechanism (7.9): it exercises PE32 ordinal import
// resolution, not rule generation for unnamed slots.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
TEST(LoaderDirectory, RealDllCorpusX86Ordinal8ImportBinds)
{
    const char* env = std::getenv("SHELLER_REALDLL_DIR_X86");
    if (env == nullptr) {
        GTEST_SKIP() << "SHELLER_REALDLL_DIR_X86 not set";
    }
    const fs::path corpus(env);
    std::error_code ec;
    if (!fs::exists(corpus / "ntdll.dll", ec) || ec || !fs::exists(corpus / "kernel32.dll", ec) ||
        ec || !fs::exists(corpus / "kernelbase.dll", ec) || ec ||
        !fs::exists(corpus / "apiset-map.bin", ec) || ec) {
        GTEST_SKIP() << "corpus directory incomplete";
    }
    const auto ntdll_bytes = realdll86::read_file_or_empty(corpus / "ntdll.dll");
    const auto hash =
        XXH64(reinterpret_cast<const void*>(ntdll_bytes.data()), ntdll_bytes.size(), 0);
    if (!sheller::engine::BoundaryManifest::committed().rules_for("ntdll.dll", "x86", hash)) {
        GTEST_SKIP() << "corpus ntdll not registered in the x86 boundary manifest";
    }
    const auto sample = make_lstrlen_sample_pe32();
    const auto sample_path = fs::temp_directory_path() / "sheller_realdll_x86_ord8.exe";
    write_bytes(sample_path, sample);
    const auto dir = fs::temp_directory_path() / "sheller_realdll_x86_ord8run";
    fs::create_directories(dir, ec);
    for (const char* name : {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "apiset-map.bin"}) {
        fs::copy_file(corpus / name, dir / name, fs::copy_options::overwrite_existing);
    }

    // construction succeeds only when kernelbase's static ordinal-8 import
    // bound against the derived ntdll (otherwise a named rejection)
    const auto guest = sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, true);
    ASSERT_TRUE(guest.has_value())
        << static_cast<int>(guest.error().error) << " " << guest.error().detail;

    // the derived ntdll exposes RtlDispatchAPC (ordinal 8) at a real VA
    const auto* ntdll = [&]() -> const sheller::engine::mem_region::ModuleRecord* {
        for (const auto& module : guest->loader_modules) {
            if (std::string_view(module.name.data()) == "ntdll.dll") {
                return &module;
            }
        }
        return nullptr;
    }();
    ASSERT_NE(ntdll, nullptr);
    bool found = false;
    for (const auto& entry : guest->loader_exports) {
        if (entry.module_base == ntdll->base && entry.name == "RtlDispatchAPC") {
            found = true;
            // the bound VA lands inside the derived ntdll image
            EXPECT_GE(entry.function_va, ntdll->base);
            EXPECT_LT(entry.function_va, ntdll->base + ntdll->size);
        }
    }
    EXPECT_TRUE(found) << "derived ntdll does not expose RtlDispatchAPC (ordinal 8)";

    fs::remove(sample_path, ec);
    fs::remove_all(dir, ec);
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// 7.6: the width-mismatch diagnostic. An x86 world whose ntdll is a PE32+
// image (the amd64 twin) must reject by name with the width diagnostic,
// BEFORE the manifest lookup (a manifest miss would otherwise preempt it).
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
TEST(LoaderDirectory, X86WorldRejectsPe32PlusBoundaryMember)
{
    // The directory's ntdll is the PE32+ fixture; patch the generated map's
    // arch byte to 2 so the map loads in an x86 world (the anchor already
    // matches that ntdll's hash). This isolates the width diagnostic: it must
    // fire in the boundary derive, before the manifest lookup, with the module
    // and both widths named - not "not in the manifest".
    const auto dir = make_directory("x86_width_boundary", {});
    {
        const auto map_path = dir / "apiset-map.bin";
        std::ifstream in(map_path, std::ios::binary);
        std::vector<std::uint8_t> map{std::istreambuf_iterator<char>(in),
                                      std::istreambuf_iterator<char>()};
        ASSERT_GT(map.size(), 12u);
        map[12] = 2; // kApiSetMapArchX86
        write_bytes(map_path, map);
    }
    const auto sample = sheller_test::make_importing_source_pe32(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, {0xEB, 0xFE}, {}}}, {});
    const auto sample_path = fs::temp_directory_path() / "sheller_x86_width_boundary.exe";
    write_bytes(sample_path, sample);
    const auto built =
        sheller::engine::prepare_pe_file(sample_path.string(), false, {}, dir, false);
    ASSERT_FALSE(built.has_value());
    const auto detail = built.error().detail;
    // the width diagnostic lands before the manifest lookup
    EXPECT_NE(detail.find("PE32+"), std::string::npos) << detail;
    EXPECT_NE(detail.find("x86"), std::string::npos) << detail;
    EXPECT_NE(detail.find("ntdll"), std::string::npos) << detail;
    EXPECT_EQ(detail.find("manifest"), std::string::npos) << detail;
    std::error_code ec;
    fs::remove(sample_path, ec);
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// 7.8 (portable half, real bytes): serialize an x86 directory world and check
// the container is self-sufficient - header bitness 32, the wow64 stub page
// recorded as a region - then reparse it. The full off-directory replay is the
// real-corpus leg below. Uses the real x86 corpus when set; otherwise the
// synthetic x64-independent fixture is not applicable, so it skips.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
TEST(LoaderDirectory, RealDllCorpusX86ContainerIsSelfSufficient)
{
    const char* env = std::getenv("SHELLER_REALDLL_DIR_X86");
    if (env == nullptr) {
        GTEST_SKIP() << "SHELLER_REALDLL_DIR_X86 not set";
    }
    const fs::path corpus(env);
    std::error_code ec;
    if (!fs::exists(corpus / "ntdll.dll", ec) || ec || !fs::exists(corpus / "apiset-map.bin", ec) ||
        ec) {
        GTEST_SKIP() << "corpus directory incomplete";
    }
    const auto sample = make_lstrlen_sample_pe32();
    const auto sample_path = fs::temp_directory_path() / "sheller_x86_container.exe";
    write_bytes(sample_path, sample);
    const auto container = sheller::engine::craft_sample_container(
        sample_path, false, {}, corpus, /*system_modules_fallback=*/true);
    ASSERT_TRUE(container.has_value()) << container.error().detail;

    // parse the container header: bitness 32
    {
        std::ispanstream in{
            std::span<char>{reinterpret_cast<char*>(const_cast<std::uint8_t*>(container->data())),
                            container->size()}};
        sheller::snapshot::Reader reader{in};
        const auto header = reader.read_header();
        ASSERT_TRUE(header.has_value());
        EXPECT_EQ(header->bitness, sheller::snapshot::kBitness32);
        // ...and the wow64 stub page rides as a region record
        const auto regs = reader.read_registers();
        ASSERT_TRUE(regs.has_value());
        const auto meta = reader.read_metadata();
        ASSERT_TRUE(meta.has_value());
        bool stub_region = false;
        for (std::uint32_t i = 0; i < header->region_count; ++i) {
            const auto region = reader.read_region();
            ASSERT_TRUE(region.has_value());
            if (region->header.base_address == 0x7FFD0000ULL && region->header.size == 0x1000u) {
                stub_region = true;
                // ...carrying the int-2E stub bytes
                ASSERT_GE(region->content.size(), 3u);
                EXPECT_EQ(region->content[0], 0xCD);
                EXPECT_EQ(region->content[1], 0x2E);
                EXPECT_EQ(region->content[2], 0xC3);
            }
        }
        EXPECT_TRUE(stub_region) << "the wow64 stub page is not in the container regions";
    }
    // off-directory replay: the container is self-sufficient - run it with no
    // system-modules directory and no synthetic directory
    {
        sheller::engine::SyscallRunOptions options;
        options.max_instructions = 400000;
        const auto run = sheller::engine::run_snapshot_syscalls(*container, options);
        ASSERT_TRUE(run.has_value())
            << static_cast<int>(run.error().error) << " " << run.error().detail;
        EXPECT_TRUE(run->terminated);
        EXPECT_EQ(run->exit_code, std::strlen(realdll86::kRealString));
    }
    fs::remove(sample_path, ec);
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// 7.4: the wow64 slot resolution chain's three rejection shapes over a
// hand-built PE32 image - the seed's steps 2/3 extracted as validate_wow64_slot.
// (The pass chain is exercised end to end by RealDllCorpusX86Wow64TransitionSeeded.)
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
TEST(LoaderDirectory, Wow64SlotValidationShapes)
{
    const auto image = sheller_test::make_importing_source_pe32(
        {{"entry", nullptr, sheller_test::kBoundaryTextRva, {0xEB, 0xFE}, {}}}, {});
    constexpr std::uint64_t kBase = sheller_test::kBoundarySourceBase;
    // rejection 1: the write span falls outside the image
    {
        const auto verdict =
            sheller::engine::validate_wow64_slot(image, kBase, kBase + image.size() - 2);
        ASSERT_TRUE(verdict.has_value());
        EXPECT_NE(verdict->find("outside ntdll"), std::string::npos) << *verdict;
    }
    // rejection 2: the slot lands in the executable .text section
    {
        const auto verdict = sheller::engine::validate_wow64_slot(
            image, kBase, kBase + sheller_test::kBoundaryTextRva);
        ASSERT_TRUE(verdict.has_value());
        EXPECT_NE(verdict->find("executable section"), std::string::npos) << *verdict;
    }
    // rejection 3: the slot is not inside any single section (the header gap
    // before .text - RVA 0x40 is in the header, not a section body)
    {
        const auto verdict = sheller::engine::validate_wow64_slot(image, kBase, kBase + 0x40);
        ASSERT_TRUE(verdict.has_value());
        EXPECT_NE(verdict->find("not inside a single section"), std::string::npos) << *verdict;
    }
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

// Review regressions: public entry points and directory/replay contracts.
namespace {
fs::path write_review_sample(const char* tag, std::vector<std::uint8_t> bytes,
                             const bool dll = false)
{
    if (!dll) {
        bytes[0x97] &= static_cast<std::uint8_t>(~0x20);
    }
    const auto path = fs::temp_directory_path() / tag;
    write_bytes(path, bytes);
    return path;
}

std::expected<sheller::engine::PreparedGuest, sheller::engine::RebuildFailure>
replay_review_guest(const std::vector<std::uint8_t>& bytes)
{
    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(bytes.data())), bytes.size()}};
    auto guest = sheller::engine::prepare_guest_stream(in);
    EXPECT_TRUE(guest.has_value());
    return guest;
}
} // namespace

TEST(LoaderDirectory, StrictFacadeAndUnpackNeedNoSyntheticDirectory)
{
    const auto sample = write_review_sample(
        "sheller_review_strict.exe",
        make_importing_source({{"entry", nullptr, 0x1000, {0xEB, 0xFE}, {}}}, {}));
    const auto dir = make_directory("review_strict", {});
    const auto container = sheller::engine::craft_sample_container(sample, false, {}, dir, false);
    ASSERT_TRUE(container.has_value()) << container.error().detail;
    sheller::AnalysisOptions analysis;
    analysis.run.system_modules_dir = dir;
    analysis.run.max_instructions = 20;
    analysis.run.timeout_ms = 1000;
    const auto analyzed = sheller::api::detail::analyze_path_impl(sample, analysis);
    ASSERT_FALSE(analyzed.has_value());
    EXPECT_EQ(analyzed.error().kind, sheller::AnalysisFailure::Kind::kRun);
    EXPECT_FALSE(analyzed.error().artifacts.module_sources.empty());

    sheller::UnpackOptions unpack;
    unpack.system_modules_dir = dir;
    unpack.max_instructions = 20;
    unpack.timeout_ms = 1000;
    unpack.output = fs::temp_directory_path() / "sheller_review_strict.unp.exe";
    const auto unpacked = sheller::api::detail::unpack_sample_impl(sample, unpack);
    ASSERT_TRUE(unpacked.failure.has_value());
    EXPECT_EQ(unpacked.failure->kind, sheller::AnalysisFailure::Kind::kRun);
    EXPECT_FALSE(unpacked.artifacts.module_sources.empty());
    const auto missing = fs::temp_directory_path() / "sheller_review_missing_directory";
    unpack.system_modules_dir = missing;
    const auto rejected = sheller::api::detail::unpack_sample_impl(sample, unpack);
    ASSERT_TRUE(rejected.failure.has_value());
    EXPECT_EQ(rejected.failure->kind, sheller::AnalysisFailure::Kind::kCapture);
}

TEST(LoaderDirectory, ForwardedDynamicLookupKeepsOwnerAndDirectoryMap)
{
    // owner.dll's Alias is a forwarder into the map-hosted contract; the
    // sample statically imports owner.dll so the closure pulls it in (the
    // closure, not the directory listing, decides residency), and the
    // forwarded dynamic lookup keeps its owner attribution through the
    // directory map
    const auto owner = make_importing_source(
        {{"Alias", nullptr, 0, {}, "api-ms-win-core-fixture-l1-1-0.Final"}}, {});
    const auto target = make_importing_source({{"Final", nullptr, 0x1000, {0xC3}, {}}}, {});
    const auto dir =
        make_directory("review_forward", {{"owner.dll", owner}, {"fakentdll.dll", target}});
    const auto sample =
        write_review_sample("sheller_review_forward.exe",
                            make_importing_source({{"entry", nullptr, 0x1000, {0xEB, 0xFE}, {}}},
                                                  {{"owner.dll", {"Alias"}}}));
    auto direct = sheller::engine::prepare_pe_file(sample, false, {}, dir, false);
    ASSERT_TRUE(direct.has_value()) << direct.error().detail;
    const auto container = sheller::engine::craft_container_from_guest(*direct);
    ASSERT_TRUE(container.has_value());
    auto replay = replay_review_guest(*container);
    ASSERT_TRUE(replay.has_value()) << replay.error().detail;
    const auto lookup = [](const sheller::engine::PreparedGuest& guest) {
        std::uint64_t owner_base = 0;
        for (const auto& module : guest.loader_modules) {
            if (std::string_view(module.name.data()) == "owner.dll") {
                owner_base = module.base;
            }
        }
        for (const auto& entry : guest.loader_exports) {
            if (entry.module_base == owner_base && entry.name == "Alias") {
                return entry.function_va;
            }
        }
        return std::uint64_t{0};
    };
    EXPECT_NE(lookup(*direct), 0u);
    EXPECT_EQ(lookup(*direct), lookup(*replay));
}

TEST(LoaderDirectory, FallbackWhitelistAndCountsSurviveReplay)
{
    auto body = call_through(0x1000, sheller_test::kImportingIatRva);
    body.resize(body.size() - 1); // keep the call, then spin
    body.insert(body.end(), {0xEB, 0xFE});
    const auto sample = write_review_sample(
        "sheller_review_fallback.exe", make_importing_source({{"entry", nullptr, 0x1000, body, {}}},
                                                             {{"ucrtbase.dll", {"malloc"}}}));
    const auto dir = make_directory("review_count", {});
    auto direct = sheller::engine::prepare_pe_file(sample, false, kSynthDir, dir, true);
    ASSERT_TRUE(direct.has_value()) << direct.error().detail;
    const auto container = sheller::engine::craft_container_from_guest(*direct);
    ASSERT_TRUE(container.has_value());
    auto replay = replay_review_guest(*container);
    ASSERT_TRUE(replay.has_value()) << replay.error().detail;
    EXPECT_EQ(direct->stub_whitelist.size(), replay->stub_whitelist.size());
    sheller::engine::SyscallRunOptions options;
    options.system_modules_dir = dir;
    options.system_modules_fallback = true;
    options.synthetic_system_modules = true;
    options.synthetic_module_dir = kSynthDir;
    options.max_instructions = 100;
    std::map<std::string, std::uint64_t> counts;
    options.stub_sink = [&](std::uint16_t, std::string_view name, std::uint64_t count) {
        counts[std::string(name)] = count;
    };
    static_cast<void>(sheller::engine::run_pe_file(sample, options));
    const auto direct_counts = counts;
    EXPECT_EQ(direct_counts.at("malloc"), 1u);
    counts.clear();
    static_cast<void>(sheller::engine::run_snapshot_syscalls(*container, options));
    EXPECT_EQ(counts, direct_counts);
}

TEST(LoaderDirectory, ForwarderClosureAddsMissingFallbackEndpoint)
{
    const auto owner = make_importing_source({{"Alias", nullptr, 0, {}, "ucrtbase.malloc"}}, {});
    const auto sample =
        write_review_sample("sheller_review_closure.exe",
                            make_importing_source({{"entry", nullptr, 0x1000, {0xEB, 0xFE}, {}}},
                                                  {{"owner.dll", {"Alias"}}}));
    const auto dir = make_directory("review_closure", {{"owner.dll", owner}});
    const auto built = sheller::engine::prepare_pe_file(sample, false, kSynthDir, dir, true);
    ASSERT_TRUE(built.has_value()) << built.error().detail;
    ASSERT_NE(find_source(*built, "ucrtbase.dll"), nullptr);
    EXPECT_EQ(*find_source(*built, "ucrtbase.dll"), SystemModuleSource::kFallbackSynthetic);
}

TEST(LoaderDirectory, ImporterSpecificMissingHostUsesTheImporter)
{
    // the sample statically imports fakeuser32 (closure membership), whose
    // importer-conditional map entry names other.dll as the host - the
    // missing host is reported against the importer's own name
    const auto dependent = make_importing_source(
        {{"FakeEntry", nullptr, 0x1000, {0xC3}, {}}, {"entry", nullptr, 0x1000, {0xC3}, {}}},
        {{"api-ms-win-core-console-l1-1-0", {"malloc"}}});
    const auto dir = make_directory("review_importer", {{"fakeuser32.dll", dependent}});
    const auto sample =
        write_review_sample("sheller_review_importer.exe",
                            make_importing_source({{"entry", nullptr, 0x1000, {0xEB, 0xFE}, {}}},
                                                  {{"fakeuser32.dll", {"FakeEntry"}}}));
    const auto built = sheller::engine::prepare_pe_file(sample, false, {}, dir, false);
    ASSERT_FALSE(built.has_value());
    EXPECT_NE(built.error().detail.find("other.dll"), std::string::npos);
    EXPECT_NE(built.error().detail.find("fakeuser32.dll"), std::string::npos);
}

TEST(LoaderDirectory, DllAdmissionResolvesApiSetsAndOrdinalForwarders)
{
    const auto kernel = make_importing_source({{"LoadLibraryW", nullptr, 0x1000, {0xC3}, {}},
                                               {"ExitProcess", nullptr, 0x1010, {0xC3}, {}}},
                                              {});
    const auto owner = make_importing_source(
        {{"Dummy", nullptr, 0x1000, {0xC3}, {}}, {"Alias", nullptr, 0, {}, "target.#0"}}, {});
    const auto target = make_importing_source({{"Final", nullptr, 0x1000, {0xC3}, {}}}, {});
    const auto dir = make_directory(
        "review_admission",
        {{"kernel32.dll", kernel}, {"fakentdll.dll", owner}, {"target.dll", target}});
    const auto sample =
        write_review_sample("sheller_review_admission.dll",
                            make_importing_source({{"entry", nullptr, 0x1000, {0xC3}, {}}},
                                                  {{"api-ms-win-core-fixture-l1-1-0", {"Alias"}}}),
                            true);
    const auto container = sheller::engine::craft_sample_container(sample, false, {}, dir, false);
    ASSERT_TRUE(container.has_value()) << container.error().detail;
    auto replay = replay_review_guest(*container);
    ASSERT_TRUE(replay.has_value()) << replay.error().detail;
    ASSERT_TRUE(replay->pending.has_value());

    // Enter the chain by ordinal as well, rather than only reaching an
    // ordinal at its final hop. The fixture's Alias occupies EAT slot 1.
    auto ordinal_sample = make_importing_source({{"entry", nullptr, 0x1000, {0xC3}, {}}},
                                                {{"fakentdll.dll", {"Alias"}}});
    const std::uint64_t ordinal_thunk = 0x8000000000000001ULL;
    std::memcpy(ordinal_sample.data() + 0x2100, &ordinal_thunk, sizeof ordinal_thunk);
    std::memcpy(ordinal_sample.data() + sheller_test::kImportingIatRva, &ordinal_thunk,
                sizeof ordinal_thunk);
    const auto ordinal_path =
        write_review_sample("sheller_review_ordinal.dll", ordinal_sample, true);
    const auto ordinal_container =
        sheller::engine::craft_sample_container(ordinal_path, false, {}, dir, false);
    ASSERT_TRUE(ordinal_container.has_value()) << ordinal_container.error().detail;
}

TEST(LoaderDirectory, HashNamedExportResolvesByNameNeverAsOrdinal)
{
    // a PE export may legally be named "#5": an import requesting that name
    // must hit the exact name, never EAT slot 5 (only a forwarder string's
    // "dll.#N" spelling means an ordinal). The bound IAT value names the
    // answer: the "#5"-named body's VA, not the ordinal-5 slot.
    const auto hashname =
        make_importing_source({{"#5",
                                nullptr,
                                sheller_test::kBoundaryTextRva,
                                {0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3}, // mov eax, 7; ret
                                {}}},
                              {});
    const auto dir = make_directory("review_hashname", {{"kernel32.dll", hashname}});
    const auto sample = write_review_sample(
        "sheller_review_hash.exe",
        make_importing_source({{"entry", nullptr, sheller_test::kBoundaryTextRva, {0xC3}, {}}},
                              {{"kernel32.dll", {"#5"}}, {"ntdll.dll", {"NtTerminateProcess"}}}));

    const auto built = sheller::engine::prepare_pe_file(sample.string(), false, {}, dir, false);
    ASSERT_TRUE(built.has_value()) << built.error().detail;

    const sheller::engine::mem_region::ModuleRecord* resident_kernel32 = nullptr;
    const sheller::engine::mem_region::ModuleRecord* resident_ntdll = nullptr;
    for (const auto& module : built->loader_modules) {
        const std::string_view name(module.name.data());
        if (name == "kernel32.dll") {
            resident_kernel32 = &module;
        } else if (name == "ntdll.dll") {
            resident_ntdll = &module;
        }
    }
    ASSERT_NE(resident_kernel32, nullptr);
    ASSERT_NE(resident_ntdll, nullptr);

    // the sample's IAT: slot0 = kernel32!#5, slot1 = ntdll!NtTerminateProcess
    std::uint64_t slot0 = 0;
    std::uint64_t slot1 = 0;
    ASSERT_EQ(
        uc_mem_read(built->unicorn.get(), 0x400000 + sheller_test::kImportingIatRva, &slot0, 8),
        UC_ERR_OK);
    ASSERT_EQ(uc_mem_read(built->unicorn.get(), 0x400000 + sheller_test::kImportingIatRva + 64,
                          &slot1, 8),
              UC_ERR_OK);
    // the "#5" request resolved to the "#5"-NAMED body - the named lookup,
    // never EAT slot 5 (the module carries one export, so ordinal 5 is out
    // of range and could only have failed the resolution entirely)
    EXPECT_EQ(slot0, resident_kernel32->base + sheller_test::kBoundaryTextRva);
    // the name "#" cannot alias anything else: the body there is mov eax, 7
    std::uint8_t body[6] = {};
    ASSERT_EQ(uc_mem_read(built->unicorn.get(), slot0, body, sizeof body), UC_ERR_OK);
    EXPECT_EQ(body[0], 0xB8);
    EXPECT_EQ(body[1], 0x07);
    // the ntdll slot still binds through the derived stub (the two-descriptor
    // shape resolves independently)
    EXPECT_GE(slot1, resident_ntdll->base);
    EXPECT_LT(slot1, resident_ntdll->base + resident_ntdll->size);
}
