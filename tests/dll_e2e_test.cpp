// DLL-input route end-to-end (Windows): the acceptance line, pinned against
// the CLI. capture → unpack on the packed corpus must produce a loadable
// .unp whose entry point matches the upx -d reference (0x13E4) with the DLL
// flag intact and an import table matching the same reference (same modules,
// same by-name symbol sets), and --stop xfer=1 must stop at the stub's
// post-restore jump to that entry (the OEP dump stop). The cross-process
// replay-determinism case builds its container on the constructed route
// (pinned corpus directory, no host photograph) because a captured world is
// host-sensitive by contract. The live-capture replay chain lives in
// dll_capture_e2e_test.cpp: the captured world's payload is
// machine-sensitive past the OEP (the per-process entropy family), so those
// tests run outside the shared CI runners.

#include <gtest/gtest.h>

#ifdef _WIN32
#include <sheller/snapshot.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#endif

#include "test_temp.hpp"
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#include "pe_headers.h"
#include <algorithm>
#include <cctype>
#include <map>
#include <vector>
#endif

namespace {

namespace fs = std::filesystem;

#ifdef _WIN32
constexpr std::string_view kCliCommand = SHELLER_CLI_FILE_NAME;
#else
constexpr std::string_view kCliCommand = "./" SHELLER_CLI_FILE_NAME;
#endif

std::string run_and_capture(std::string_view args)
{
    const auto out_path = sheller_test::temp_path("sheller_dll_e2e_out.txt").string();
    const auto cmd = std::format("{} {} > \"{}\" 2>&1", kCliCommand, args, out_path);
    const auto exit_code = std::system(cmd.c_str());
    std::ifstream file(out_path);
    const std::string output((std::istreambuf_iterator<char>(file)),
                             std::istreambuf_iterator<char>());
    std::error_code ec;
    fs::remove(out_path, ec);
    return std::format("{}|{}", exit_code, output);
}

#ifdef _WIN32

fs::path packed_dll()
{
    return fs::path{SHELLER_SAMPLE_PACKED_DLL_PATH};
}

// The pinned system-module corpus for the constructed route: the operator
// override wins, otherwise the tree's corpus next to the packed samples.
// An absent or incomplete corpus is a skip, never a silent fallback to a
// host-derived world - that host-sensitive face is exactly what the
// determinism test below exists to leave. The override is honoured only when
// it resolves to a directory, mirroring the CLI's own lookup; otherwise a
// stale variable would skip the case on a host whose in-tree corpus is fine.
fs::path pinned_system_module_corpus()
{
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996) // getenv is fine in a test
#endif
    const char* env = std::getenv("SHELLER_REALDLL_DIR");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    std::error_code ec;
    if (env != nullptr && *env != '\0' && fs::is_directory(env, ec) && !ec) {
        return fs::path{env};
    }
    return packed_dll().parent_path() / "corpus" / "real_dll" / "x64";
}

bool has_required_corpus_files(const fs::path& dir)
{
    for (const auto* name :
         {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll", "apiset-map.bin"}) {
        std::error_code ec;
        if (!fs::is_regular_file(dir / name, ec) || ec) {
            return false;
        }
    }
    return true;
}

// The module-source table of one behavior report as the exact sorted set of
// rendered rows. The report is one line of JSON and the table is a flat
// array of {"module":...,"source":...} objects; the scanner tracks string
// quoting and escapes so a ']' or '}' inside a name cannot truncate the
// array, and any unconsumed content fails the caller instead of letting a
// fifth row silently vanish from the compare. std::nullopt = unparseable.
std::optional<std::vector<std::string>> module_source_rows(const std::vector<std::uint8_t>& report)
{
    const std::string text(reinterpret_cast<const char*>(report.data()), report.size());
    const auto key = std::string{"\"module_sources\":["};
    const auto at = text.find(key);
    if (at == std::string::npos) {
        return std::nullopt;
    }
    const auto begin = at + key.size();
    const auto is_space = [](const char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    };
    std::vector<std::string> rows;
    auto i = begin;
    while (i < text.size()) {
        if (is_space(text[i]) || text[i] == ',') {
            ++i;
            continue;
        }
        if (text[i] == ']') {
            break; // the array closed with nothing left over
        }
        if (text[i] != '{') {
            return std::nullopt;
        }
        // One object, quote-aware; a nested object would be a shape this
        // renderer never emits and must not be silently flattened.
        const auto start = i;
        auto depth = 0;
        auto in_string = false;
        auto escaped = false;
        for (; i < text.size(); ++i) {
            const char c = text[i];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_string = false;
                }
                continue;
            }
            if (c == '"') {
                in_string = true;
            } else if (c == '{') {
                ++depth;
            } else if (c == '}') {
                --depth;
                if (depth == 0) {
                    ++i;
                    break;
                }
                if (depth < 0) {
                    return std::nullopt;
                }
            }
        }
        if (in_string || depth != 0) {
            return std::nullopt;
        }
        rows.push_back(text.substr(start, i - start));
    }
    if (i >= text.size() || text[i] != ']') {
        return std::nullopt; // the array never closed
    }
    std::sort(rows.begin(), rows.end());
    return rows;
}

std::vector<std::uint8_t> read_bytes(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::uint32_t entry_rva_of(const std::vector<std::uint8_t>& pe)
{
    const auto e_lfanew =
        static_cast<std::uint32_t>(pe[0x3C]) | (static_cast<std::uint32_t>(pe[0x3D]) << 8);
    return static_cast<std::uint32_t>(pe[e_lfanew + 40]) |
           (static_cast<std::uint32_t>(pe[e_lfanew + 41]) << 8) |
           (static_cast<std::uint32_t>(pe[e_lfanew + 42]) << 16) |
           (static_cast<std::uint32_t>(pe[e_lfanew + 43]) << 24);
}

std::uint16_t characteristics_of(const std::vector<std::uint8_t>& pe)
{
    const auto e_lfanew =
        static_cast<std::uint32_t>(pe[0x3C]) | (static_cast<std::uint32_t>(pe[0x3D]) << 8);
    return static_cast<std::uint16_t>(pe[e_lfanew + 22]) |
           static_cast<std::uint16_t>(pe[e_lfanew + 23] << 8);
}

// The acceptance: capture → unpack on the packed corpus reproduces the
// reference unpack - the entry point (0x13E4 = the real DllMain), the DLL
// flag kept, and the import table rebuilt against the upx -d reference
// (details at the assertions below; no whole-image byte compare).
TEST(DllE2E, UnpackReproducesReferenceEntryPoint)
{
    const auto dir = sheller_test::temp_path("sheller_dll_e2e");
    fs::create_directories(dir);
    const auto output = dir / "packed.dll.unp";
    const auto result = run_and_capture(
        std::format("unpack --host-system-modules \"{}\" -o \"{}\" -b 60M --timeout-ms 300000",
                    packed_dll().string(), output.string()));
    ASSERT_EQ(result.substr(0, result.find('|')), "0") << result;
    ASSERT_TRUE(fs::exists(output));
    const auto bytes = read_bytes(output);
    ASSERT_GE(bytes.size(), 0x200u);
    EXPECT_EQ(entry_rva_of(bytes), 0x13E4u);
    EXPECT_NE(characteristics_of(bytes) & 0x2000, 0); // IMAGE_FILE_DLL kept

    // The repair audit: the unpacked image region lands complete with
    // nothing failed and no uncovered import thunks - the same operational
    // criterion the packed.exe corpus pins at the repair-pipeline level.
    EXPECT_NE(result.find("OEP 0x1800013e4 (rva 0x13e4) stamped"), std::string::npos) << result;
    const auto repair_value = [&result](std::string_view field) {
        const auto at = result.find(std::format("{}=", field));
        if (at == std::string::npos) {
            return -1;
        }
        return std::atoi(result.c_str() + at + field.size() + 1);
    };
    EXPECT_GE(repair_value("complete"), 1) << result;
    EXPECT_EQ(repair_value("failed"), 0) << result;
    EXPECT_EQ(repair_value("uncovered"), 0) << result;

    // The rebuilt import table: well-formed and non-empty, and the
    // reference's non-kernel32 dependencies survive intact. (A per-symbol
    // set compare against the upx -d reference would contradict the
    // documented resolution: the repair follows the host's export forwarder
    // chains, so the reference's KERNEL32.DLL entries legitimately split
    // across kernel32/kernelbase/ntdll - e.g. DeleteCriticalSection lands
    // as ntdll!RtlDeleteCriticalSection. user32 carries no forwarders.)
    const auto reference = read_bytes(packed_dll().parent_path() / "packed.dll.unp");
    ASSERT_GE(reference.size(), 0x200u);
    std::vector<sheller::capture::PeImportThunk> produced_thunks;
    std::vector<sheller::capture::PeImportThunk> reference_thunks;
    ASSERT_EQ(sheller::capture::parse_imports(bytes.data(), bytes.size(), produced_thunks),
              sheller::capture::PeError::kNone);
    ASSERT_EQ(sheller::capture::parse_imports(reference.data(), reference.size(), reference_thunks),
              sheller::capture::PeError::kNone);
    EXPECT_FALSE(produced_thunks.empty()) << "rebuilt .unp must carry an import table";
    const auto module_symbols = [](const std::vector<sheller::capture::PeImportThunk>& thunks) {
        std::map<std::string, std::vector<std::string>> table;
        for (const auto& thunk : thunks) {
            table[thunk.module].push_back(thunk.name.empty() ? "#" + std::to_string(thunk.ordinal)
                                                             : thunk.name);
        }
        for (auto& [module, symbols] : table) {
            std::sort(symbols.begin(), symbols.end());
        }
        return table;
    };
    const auto produced_table = module_symbols(produced_thunks);
    const auto reference_table = module_symbols(reference_thunks);
    for (const auto& [module, symbols] : reference_table) {
        std::string lower = module;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lower == "kernel32.dll") {
            continue; // forwarder-host split: covered by the repair audit above
        }
        std::string key;
        for (const auto& [produced_module, produced_symbols] : produced_table) {
            std::string produced_lower = produced_module;
            std::transform(produced_lower.begin(), produced_lower.end(), produced_lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (produced_lower == lower) {
                key = produced_module;
            }
        }
        EXPECT_NE(key, "") << "rebuilt .unp lost reference module " << module;
        if (!key.empty()) {
            EXPECT_EQ(produced_table.at(key), symbols)
                << "rebuilt .unp import set drifted from the reference for " << module;
        }
    }
}

// The usable stop face on the packed DLL: --stop xfer=1 stops before the
// landing block of the stub's post-restore jump to the unpacked entry (the
// first counted transfer - the OEP dump stop). The esp faces on this stub
// are a documented silent miss (see dll_capture_e2e_test.cpp).
TEST(DllE2E, Xfer1StopsAtTheOepTransfer)
{
    const auto dir = sheller_test::temp_path("sheller_dll_e2e_xfer");
    fs::create_directories(dir);
    const auto output = dir / "xfer.dll.unp";
    const auto result = run_and_capture(std::format(
        "unpack --host-system-modules \"{}\" -o \"{}\" --stop xfer=1 -b 60M --timeout-ms"
        " 300000",
        packed_dll().string(), output.string()));
    ASSERT_EQ(result.substr(0, result.find('|')), "0") << result;
    EXPECT_NE(result.find("xfer target reached (xfers=1)"), std::string::npos) << result;
    EXPECT_NE(result.find("terminated=0"), std::string::npos) << result;
    EXPECT_TRUE(fs::exists(output)); // the OEP-face dump
}

// The constructed-world replay is a pure function of (container bytes,
// engine, options): two independent CLI processes replaying one container
// must write byte-identical reports. The container is built on the
// constructed route (pinned corpus directory + explicit fallback) rather
// than photographed from this host: capture stays host-sensitive by contract
// (issue: the captured world drifts across hosts), so cross-process identity
// is claimed only over a given container, and the container this test gives
// the two processes is pinned and host-independent. Pin discipline: no wall
// clock is set (a timeout-driven stop is a nondeterministic abort and the
// engine never arms one at 0 ms), and the compare runs only after the
// deterministic termination (terminated=1).
TEST(DllE2E, ReplayReportIsIdenticalAcrossProcesses)
{
    const auto dir = sheller_test::temp_path("sheller_dll_e2e_determinism");
    fs::create_directories(dir);
    const auto corpus = pinned_system_module_corpus();
    if (!has_required_corpus_files(corpus)) {
        GTEST_SKIP() << std::format(
            "pinned system-module corpus missing or incomplete at \"{}\" (need ntdll.dll, "
            "kernel32.dll, kernelbase.dll, ucrtbase.dll, apiset-map.bin; refresh with "
            "tools/corpus/check_corpus.py)",
            corpus.string());
    }
    const auto snap = dir / "packed_dll_v3.snap";
    // The construction: run the packed DLL against the pinned corpus and
    // save the container. --system-modules-fallback is on because the x64
    // corpus documents its user32.dll gap; the fallback row must show up
    // marked in the provenance table below.
    const auto build =
        run_and_capture(std::format("run \"{}\" --system-modules \"{}\" --system-modules-fallback "
                                    "--save-snapshot \"{}\" --guest-stdout -b 0M --timeout-ms 0",
                                    packed_dll().string(), corpus.string(), snap.string()));
    ASSERT_EQ(build.substr(0, build.find('|')), "0") << build;
    // exit=0x5a alone cannot prove DllMain ran (the runner stub never checks
    // LoadLibraryW's return value): the guest-stdout marker is the DllMain
    // evidence, and terminated=1 says the run ended on the deterministic
    // stop rather than a budget cut. Both are matched with their delimiters:
    // "exit=0x5a" would also accept "exit=0x5a0".
    EXPECT_NE(build.find("hello world from dllmain"), std::string::npos) << build;
    EXPECT_NE(build.find("terminated=1 exit=0x5a "), std::string::npos) << build;
    ASSERT_TRUE(fs::exists(snap));
    // The replays pin the same end the construction reached: two runs that
    // agree on a *different* exit code are identical to each other but not
    // the container's contract, so the anchor is asserted on each replay as
    // well as the byte compare below.
    const auto replay = [&dir, &snap](const std::string_view tag) {
        const auto report = dir / std::format("replay_{}.report.json", tag);
        const auto result =
            run_and_capture(std::format("run --from-snapshot \"{}\" --report \"{}\" --guest-stdout"
                                        " -b 0M --timeout-ms 0",
                                        snap.string(), report.string()));
        EXPECT_EQ(result.substr(0, result.find('|')), "0") << result;
        EXPECT_NE(result.find("terminated=1 exit=0x5a "), std::string::npos) << result;
        EXPECT_NE(result.find("hello world from dllmain"), std::string::npos) << result;
        return report;
    };
    const auto first = replay("a");
    const auto second = replay("b");
    ASSERT_TRUE(fs::exists(first));
    ASSERT_TRUE(fs::exists(second));
    const auto first_bytes = read_bytes(first);
    const auto second_bytes = read_bytes(second);
    EXPECT_EQ(first_bytes, second_bytes) << "cross-process replay reports differ on one container";
    // The provenance set pins the constructed route end to end: the corpus's
    // own bytes for the two resolver workhorses, the boundary-pair derived
    // stub image for ntdll, and exactly one marked fallback for the corpus's
    // user32 gap. No host-system row may appear, and no second module may
    // silently fall back.
    const std::vector<std::string> expected_rows = {
        R"({"module":"kernel32.dll","source":"directory-real-bytes"})",
        R"({"module":"kernelbase.dll","source":"directory-real-bytes"})",
        R"({"module":"ntdll.dll","source":"directory-derived"})",
        R"({"module":"user32.dll","source":"fallback-synthetic"})",
    };
    const auto rows = module_source_rows(first_bytes);
    ASSERT_TRUE(rows.has_value()) << "the report's module_sources array did not parse strictly";
    EXPECT_EQ(*rows, expected_rows)
        << "report module_sources must be exactly the pinned-corpus set";
}

#endif // _WIN32

} // namespace
