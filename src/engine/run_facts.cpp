#include "run_facts.h"

#include "diag_trace.h"
#include "rebuild_state.h"

#include "../syscalls/syscall_number_map.h"

#include <unicorn/unicorn.h>

#include <format>
#include <string>
#include <string_view>

namespace sheller::engine {
namespace {

// The captured process's own current directory: the faithful base for relative
// guest paths. PEB->ProcessParameters->CurrentDirectory is a CURDIR
// {UNICODE_STRING DosPath, HANDLE}; the snapshot route photographs it, so
// replay resolves exactly where the real process would have.
//
// Layouts (verified against a captured Win11 26300 process): x64 has
// ProcessParameters at PEB+0x20 with the CURDIR at +0x38 - its DosPath
// UNICODE_STRING {Length, MaximumLength, pad} at +0x38 and the buffer pointer
// at +0x40 (+0x48 is the CURDIR handle). x86 has ProcessParameters at PEB+0x10
// with the CURDIR at +0x20 (buffer pointer at +0x28). Any failed read or
// rejected value returns an empty path, and the caller keeps the guest's own
// base.
std::filesystem::path derived_cwd(uc_engine* const uc, const std::uint64_t peb,
                                  const GuestMode mode)
{
    if (peb == 0) {
        return {};
    }
    const bool x64 = mode != GuestMode::kX86;
    const std::uint64_t params_offset = x64 ? 0x20 : 0x10;
    const std::uint64_t len_offset = x64 ? 0x38 : 0x20;
    const std::uint64_t buffer_offset = x64 ? 0x40 : 0x28;
    std::uint64_t params = 0;
    std::uint64_t buffer = 0;
    std::uint16_t len = 0;
    if (uc_mem_read(uc, peb + params_offset, &params, sizeof params) != UC_ERR_OK || params == 0 ||
        uc_mem_read(uc, params + len_offset, &len, sizeof len) != UC_ERR_OK ||
        uc_mem_read(uc, params + buffer_offset, &buffer, sizeof buffer) != UC_ERR_OK || len < 2 ||
        len % 2 != 0) {
        return {};
    }
    // u16 (not wstring): std::u16string is a standard fs::path source on every
    // host; a wstring source compiles only on Windows and aborts the Linux
    // build.
    std::u16string wide(len / 2, u'\0');
    if (uc_mem_read(uc, buffer, wide.data(), wide.size() * sizeof(char16_t)) != UC_ERR_OK) {
        return {};
    }
    constexpr char16_t kSep = u'\\';
    if (!wide.empty() && wide.back() != kSep) {
        wide.push_back(kSep);
    }
    std::error_code ec;
    const std::filesystem::path cwd{wide};
    if (!cwd.is_absolute() || !std::filesystem::is_directory(cwd, ec)) {
        return {};
    }
    diag::emit(sheller::log::level::kDebug, diag::file_on(), "[cwd] derived \"{}\"", cwd.string());
    return cwd;
}

} // namespace

GuestFacts snapshot_guest_facts(const PreparedGuest& guest)
{
    GuestFacts facts;
    facts.relative_base = guest.relative_base;
    if (const auto cwd =
            derived_cwd(guest.unicorn.get(), guest.metadata.peb_address, guest.guest_mode);
        !cwd.empty()) {
        facts.relative_base = cwd;
    }
    for (const auto& mod : guest.loader_modules) {
        if (fold_name(std::string_view(mod.name.data())) != "ntdll") {
            continue;
        }
        // Resolve number -> Nt name once (real ntdll stubs only; synthetic
        // 0x1000+ numbers never collide). One allocation, off the hook hot path.
        for (const auto& entry :
             syscalls::enumerate_ntdll_syscalls(guest.unicorn.get(), mod.base)) {
            facts.syscall_numbers_by_name.emplace(std::string(entry.name.data()), entry.number);
        }
        for (const auto& [name, number] : facts.syscall_numbers_by_name) {
            facts.syscall_names.emplace(number, name);
        }
        break;
    }
    if (facts.syscall_numbers_by_name.empty()) {
        // Capture-route snapshots carry no loader_modules table - the tables
        // above stayed empty and every syscall event fell to the raw
        // four-register tier, losing arg5+ (the stack arguments). The region
        // map's own ntdll module record carries the same base, so the stub
        // walk resolves there instead.
        for (std::size_t i = 0; i < guest.map.module_count(); ++i) {
            const auto& module = guest.map.module(i);
            if (fold_name(std::string_view(module.name.data())) != "ntdll.dll") {
                continue;
            }
            for (const auto& entry :
                 syscalls::enumerate_ntdll_syscalls(guest.unicorn.get(), module.base)) {
                facts.syscall_numbers_by_name.emplace(std::string(entry.name.data()), entry.number);
            }
            for (const auto& [name, number] : facts.syscall_numbers_by_name) {
                facts.syscall_names.emplace(number, name);
            }
            break;
        }
    }
    for (std::size_t i = 0; i < guest.map.module_count(); ++i) {
        if (guest.map.module(i).base == guest.metadata.image_base) {
            facts.sample_image_size = guest.map.module(i).size;
            facts.sample_module_known = true;
            facts.sample_module_index = i;
            break;
        }
    }
    diag::emit(sheller::log::level::kDebug, diag::file_on(),
               "[cwd] relative_base \"{}\" peb=0x{:x}", facts.relative_base.string(),
               guest.metadata.peb_address);
    return facts;
}

} // namespace sheller::engine
