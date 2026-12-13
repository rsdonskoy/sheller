// Directory-mode replay-time file contract (design 3.3): the classification
// that refuses the replay host's own system directories. Pure path
// classification - no unicorn, no run state - over the live host's real
// system directory spellings. Windows-only by construction (the helper is
// the _WIN32-only declaration in guest_objects.h).

#include "guest_objects.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <filesystem>
#include <string>

namespace {

std::wstring system_dir_wow64_aware()
{
    wchar_t buffer[MAX_PATH] = {};
    if (const UINT length = GetSystemDirectoryW(buffer, MAX_PATH);
        length != 0 && length < MAX_PATH) {
        return std::wstring(buffer, length);
    }
    return {};
}

std::wstring syswow64_dir()
{
    wchar_t buffer[MAX_PATH] = {};
    if (const UINT length = GetSystemWow64DirectoryW(buffer, MAX_PATH);
        length != 0 && length < MAX_PATH) {
        return std::wstring(buffer, length);
    }
    return {}; // 32-bit host: no SysWOW64
}

TEST(SystemDirRefusal, RefusesFilesInsideTheSystemDirectory)
{
    const auto sys = system_dir_wow64_aware();
    ASSERT_FALSE(sys.empty());
    EXPECT_TRUE(sheller::engine::under_replay_host_system_directory(std::filesystem::path(sys) /
                                                                    L"ntdll.dll"));
    // nested components still inside the tree
    EXPECT_TRUE(sheller::engine::under_replay_host_system_directory(
        std::filesystem::path(sys) / L"drivers" / L"etc" / L"hosts"));
    // the directory itself is part of the refused tree
    EXPECT_TRUE(sheller::engine::under_replay_host_system_directory(std::filesystem::path(sys)));
}

TEST(SystemDirRefusal, ComponentBoundaryIsNotAPrefixMatch)
{
    const auto sys = system_dir_wow64_aware();
    ASSERT_FALSE(sys.empty());
    const auto base = std::filesystem::path(sys);
    // a SIBLING directory sharing the system dir's name prefix must not match
    const auto sibling = base.parent_path() / (base.filename().wstring() + L"x");
    EXPECT_FALSE(sheller::engine::under_replay_host_system_directory(sibling));
    EXPECT_FALSE(sheller::engine::under_replay_host_system_directory(sibling / L"ntdll.dll"));
}

TEST(SystemDirRefusal, CaseAndSeparatorVariationsStillClassify)
{
    const auto sys = system_dir_wow64_aware();
    ASSERT_FALSE(sys.empty());
    std::wstring flipped = sys;
    for (auto& c : flipped) {
        c = static_cast<wchar_t>(c >= L'a' && c <= L'z' ? c - L'a' + L'A' : c);
    }
    EXPECT_TRUE(
        sheller::engine::under_replay_host_system_directory(std::filesystem::path(flipped)));
    // mixed separators spell the same path
    std::wstring mixed = flipped;
    for (std::size_t i = 0; i + 1 < mixed.size(); ++i) {
        if (mixed[i] == L'\\') {
            mixed[i] = L'/';
            break;
        }
    }
    EXPECT_TRUE(sheller::engine::under_replay_host_system_directory(std::filesystem::path(mixed) /
                                                                    L"ntdll.dll"));
}

TEST(SystemDirRefusal, WindowsRootAndNonSystemPathsAreNotRefused)
{
    const auto sys = system_dir_wow64_aware();
    ASSERT_FALSE(sys.empty());
    const auto windows_dir = std::filesystem::path(sys).parent_path();
    // the Windows directory itself and non-system children are the host's
    // own files, not module-source surface - serving them is the payload's
    // business
    EXPECT_FALSE(sheller::engine::under_replay_host_system_directory(windows_dir));
    EXPECT_FALSE(
        sheller::engine::under_replay_host_system_directory(windows_dir / L"explorer.exe"));
    // the drive root
    EXPECT_FALSE(sheller::engine::under_replay_host_system_directory(windows_dir.root_path()));
    // the sample's own tree
    EXPECT_FALSE(sheller::engine::under_replay_host_system_directory(
        std::filesystem::path(L"C:\\") / L"samples" / L"packed.dll"));
}

TEST(SystemDirRefusal, SysWow64TreeIsRefusedWhenPresent)
{
    const auto wow64 = syswow64_dir();
    if (wow64.empty()) {
        GTEST_SKIP() << "no SysWOW64 on a 32-bit host";
    }
    EXPECT_TRUE(sheller::engine::under_replay_host_system_directory(std::filesystem::path(wow64) /
                                                                    L"ntdll.dll"));
}

} // namespace
