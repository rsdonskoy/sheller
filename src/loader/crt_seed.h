#pragma once

// Pinned-world CRT-init seam.
//
// The pinned loader deliberately runs no resident-module DllMain / CRT
// initialization - binding is the only writeback (see the directory-mode
// loader route). Real MSVC CRT modules compensate for the file-default
// security state at init time, and two families of those repairs are
// observable as data-only writes into image .data:
//
//  * __security_init_cookie replaces the file-default cookie sentinel
//    0x00002B992DDFA232 (complement 0xFFFFD466D2205DCD) with a per-boot
//    random value. /GS stack checks and cookie-keyed pointer-decode paths
//    read that slot; left unseeded, ucrtbase's own decode sites
//    (ror64(cookie ^ key, cookie & 63)) consume the sentinel and jump
//    through the decoded garbage - the packed.exe pinned crash of
//    2026-12-13 (rip = ror64(sentinel, 0x32) = 0xae64b77e88c8000).
//  * ucrtbase publishes its downlevel-dynamically-resolved function table
//    as cookie-encoded pointers: slot = cookie ^ rol64(F, cookie & 63),
//    decoded by ror64(cookie ^ slot, cookie & 63). The corpus ucrtbase's
//    table lives at the zero-fill .data slots listed in
//    kUcrtbaseEncodedSlots (FlsAlloc/FlsGetValue/FlsSetValue/
//    InitializeCriticalSectionEx/LCMapStringEx plus one internal
//    function); no static store targets them - only the DllMain-era CRT
//    init writes them. A decode site then jumps through the decoded F.
//
// seed_crt_globals applies both repairs deterministically to one already
// bound module image. The caller supplies an export resolver answering
// module!name with the pinned-world VA (the loader's own export
// resolution, forwarders followed, matches what the CRT init's
// GetProcAddress would have stored); a 0 answer skips that slot.
// Best-effort by design: every probe is bounds-checked and any mismatch
// silently skips - the seam never turns a loadable module into a
// rejection. Returns the number of qwords written.

#include <cstddef>
#include <cstdint>

#include "imports.h"

namespace sheller::loader {

// MSVC's file-default __security_cookie sentinel (64-bit CRT) and its
// complement, as shipped in every un-initialized CRT module's .data.
inline constexpr std::uint64_t kDefaultSecurityCookie = 0x00002B992DDFA232ULL;
inline constexpr std::uint64_t kDefaultSecurityCookieComplement =
    0xFFFFD466D2205DCDULL;

// One entry of the corpus ucrtbase's encoded function-pointer table
// (zero-fill .data). `internal_rva` nonzero: F = module.base + internal_rva;
// otherwise F = resolver(import_module, import_name). Version-pinned: the
// directory mode records every resident module's XXH64, and each write is
// guarded by a "currently zero" check, so a corpus refresh that moves the
// table turns into a skip instead of a corruption.
struct EncodedSlotSeed {
    std::uint32_t slot_rva;
    std::uint32_t internal_rva;
    const char* import_module;
    const char* import_name;
};

inline constexpr EncodedSlotSeed kUcrtbaseEncodedSlots[] = {
    {0xeb5c8, 0, "kernel32.dll", "FlsAlloc"},
    {0xeb5d8, 0, "kernel32.dll", "FlsGetValue"},
    {0xeb5e0, 0, "kernel32.dll", "FlsSetValue"},
    {0xeb640, 0, "kernel32.dll", "InitializeCriticalSectionEx"},
    {0xeb650, 0, "kernel32.dll", "LCMapStringEx"},
    {0xeb6d8, 0x23e70, nullptr, nullptr},
};

// One entry of the corpus ucrtbase's plain .data globals that the
// DllMain-era CRT init fills before any consumer reads them. Left at their
// file-default (zero-fill) state, the first malloc-family call passes a
// NULL heap handle into RtlReAllocateHeap and the CRT's own consistency
// checks take the abort path. `value_kind` 0: the caller-supplied process
// heap handle (what GetProcessHeap() answers in this world, what CRT heap
// init would have stored). `value_kind` 1: the deterministic security
// cookie itself - decode_C(cookie) == 0, i.e. an encoded NULL, which the
// signal-dispatch tables use for the default disposition (SIG_DFL): the
// raise() dispatcher decodes ror64(slot ^ cookie, cookie & 63) and calls
// the result, so a zero-filled slot decodes to garbage under every cookie;
// seeding the cookie emulates "CRT init registered the default handler
// set", turning abort() into the honest SIG_DFL exit path (exit code 3)
// instead of a jump through decoded garbage. Same version-pinning and
// "currently zero" guard as the encoded table.
struct ScalarSlotSeed {
    std::uint32_t slot_rva;
    std::uint32_t value_kind; // 0 = process heap handle, 1 = encoded null (SIG_DFL)
};

inline constexpr ScalarSlotSeed kUcrtbaseScalarSlots[] = {
    {0xeb550, 0}, // ucrtbase heap handle global: realloc/malloc read it as rcx
    // Signal-dispatch tables (SIGINT/SIGILL/SIGABRT-compat/SIGSEGV groups,
    // two qwords each): default disposition = encoded NULL = the cookie.
    {0xeb6e0, 1},
    {0xeb6e8, 1},
    {0xeb6f0, 1},
    {0xeb6f8, 1},
    {0xeb700, 1},
    {0xeb708, 1},
    {0xeb710, 1},
    {0xeb718, 1},
};

// Answers module!name with the pinned-world VA, or 0 when unresolvable.
using ExportResolver = std::uint64_t (*)(void* context, const char* module_name,
                                         const char* function_name);

std::size_t seed_crt_globals(LoadedModule& module, std::uint64_t deterministic_cookie,
                             std::uint64_t process_heap, ExportResolver resolver,
                             void* resolver_context);

} // namespace sheller::loader
