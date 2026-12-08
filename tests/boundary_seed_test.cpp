// Boundary description seed: the
// codegen is deterministic (same manifest in, byte-identical .inc out), the
// committed seed stays fresh (regenerated output equals the checked-in
// file - editing a manifest JSON without regenerating fails here), and the
// committed table compiles standalone with the pinned fixture binding.
// Portable by design (no unicorn, no engine link).

#include "boundary_seed.inc"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

namespace seed = sheller::engine::boundary_seed;

constexpr const char* kGenScript = BOUNDARY_GEN_SCRIPT;
constexpr const char* kManifestDir = BOUNDARY_MANIFEST_DIR;
constexpr const char* kCommittedSeed = BOUNDARY_SEED;
constexpr const char* kPython = BOUNDARY_PYTHON;

std::vector<std::uint8_t> read_file(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

int run_generator(const fs::path& out_file)
{
    const std::string cmd = std::string(kPython) + " \"" + kGenScript + "\" \"" + kManifestDir +
                            "\" \"" + out_file.string() + "\"";
    return std::system(cmd.c_str());
}

} // namespace

TEST(BoundarySeed, GenerationIsDeterministicAndFresh)
{
    const auto dir = fs::temp_directory_path() / "sheller_boundary_seed_det";
    fs::create_directories(dir);
    const auto first = dir / "first.inc";
    const auto second = dir / "second.inc";
    ASSERT_EQ(run_generator(first), 0);
    ASSERT_EQ(run_generator(second), 0);
    const auto a = read_file(first);
    const auto b = read_file(second);
    ASSERT_FALSE(a.empty());
    EXPECT_EQ(a, b) << "the same manifest must generate byte-identical output";
    const auto committed = read_file(kCommittedSeed);
    ASSERT_FALSE(committed.empty());
    EXPECT_EQ(a, committed) << "the committed boundary_seed.inc is stale - regenerate it (see the "
                               "file header for the command)";
}

TEST(BoundarySeed, CommittedTableBindsTheFixtureImage)
{
    // Selection is by (module, arch): adding x86 tables (or more builds) must
    // not shift the identity of the rows this test pins, and a fixed module
    // count would silently widen when another build is registered.
    // the fixture build for ntdll.dll/x64 (the self-made mechanism corpus):
    // its anchor is the one tests/boundary_fixture.h pins
    const seed::SeedModule* fixture = nullptr;
    const seed::SeedModule* real = nullptr;
    const seed::SeedModule* win1809 = nullptr;
    for (const auto& candidate : seed::kModules) {
        if (std::string_view(candidate.module) != "ntdll.dll" ||
            std::string_view(candidate.arch) != "x64") {
            continue;
        }
        for (std::size_t i = 0; i < candidate.image_count; ++i) {
            if (candidate.images[i].xxhash64 == 0x594c03e7cec6369aULL) {
                fixture = &candidate;
            } else if (candidate.images[i].xxhash64 == 0x10d75b5a36dbefafULL) {
                real = &candidate;
            } else if (candidate.images[i].xxhash64 == 0xabfab64c572b14f7ULL) {
                win1809 = &candidate;
            }
        }
    }
    ASSERT_NE(fixture, nullptr);
    EXPECT_STREQ(fixture->module, "ntdll.dll");
    EXPECT_STREQ(fixture->arch, "x64");
    ASSERT_EQ(fixture->export_count, 8u);
    // spot the classification kinds the derive consumes
    EXPECT_EQ(fixture->exports[0].kind, seed::kSeedSyscallStub);
    EXPECT_EQ(fixture->exports[4].kind, seed::kSeedTrap);
    EXPECT_EQ(fixture->exports[5].kind, seed::kSeedData);
    EXPECT_STREQ(fixture->exports[5].data_hex, "1020304050607080");
    // unnamed exports carry an empty name and their ordinal
    EXPECT_STREQ(fixture->exports[6].name, "");
    EXPECT_EQ(fixture->exports[6].ordinal, 5u);
    // x64 rows never carry abi.x86_cleanup
    EXPECT_EQ(fixture->exports[0].has_x86_cleanup, 0u);

    ASSERT_NE(real, nullptr);
    ASSERT_EQ(real->export_count, 2523u);
    ASSERT_NE(win1809, nullptr);
    ASSERT_EQ(win1809->export_count, 2367u);

    // the wow64 x86 manifest is registered and bound to its own anchor
    const seed::SeedModule* x86 = nullptr;
    for (const auto& candidate : seed::kModules) {
        if (std::string_view(candidate.module) == "ntdll.dll" &&
            std::string_view(candidate.arch) == "x86") {
            x86 = &candidate;
        }
    }
    ASSERT_NE(x86, nullptr);
    ASSERT_EQ(x86->image_count, 1u);
    EXPECT_EQ(x86->images[0].xxhash64, 0x919b156f5bb4479bULL);
    EXPECT_EQ(x86->export_count, 2392u);
    // x86 compat/intercept rows carry the stdcall cleanup metric; syscall and
    // trap rows do not
    std::size_t cleaned = 0;
    for (std::size_t i = 0; i < x86->export_count; ++i) {
        if (x86->exports[i].has_x86_cleanup != 0) {
            ++cleaned;
            EXPECT_TRUE(x86->exports[i].kind == seed::kSeedCompat ||
                        x86->exports[i].kind == seed::kSeedIntercept);
        }
    }
    EXPECT_EQ(cleaned, 0u); // this anchor's functions are all stub/trap/data
}
