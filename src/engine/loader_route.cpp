#include "loader_route.h"

#include "../loader/boundary_derive.h"
#include "../loader/env.h"
#include "../loader/imports.h"
#include "../loader/loader.h"
#include "../syscalls/syscall_number_map.h"
#include "boundary_manifest.h"
#include "boundary_metadata.h"
#include "intercept.h"

#include <algorithm>
#include <cstring>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <set>
#include <span>

#include <sheller/log.h>
#include <xxhash.h>

namespace sheller::engine {
namespace {

// D6: the boundary pair's process attach is engine-substituted, not run.
// The constructed world binds kernel32/kernelbase exports and answers their
// API families in-engine - that layer IS their init's substitute, the same
// role the derived ntdll plays for the loader (ntdll therefore carries no
// attach leg at all: no runnable entry). Their real DllMain bodies need
// machinery the world deliberately does not provision - measured: kernel32's
// attach traps on ntdll!CsrIdentifyAlertableThread, and its init closure
// statically reaches hundreds of unprovisioned ntdll bodies (the CSRSS
// connect, ETW registration, WNF, the PE lock). The CRT family's attach is
// the state the sample's runtime actually consumes: the packed payload's
// zeroed __CxxFrameHandler4 table is filled there, and that was the gap.
constexpr bool runs_process_attach(const std::string_view folded_name)
{
    return folded_name != "kernel32.dll" && folded_name != "kernelbase.dll";
}

// The attach order is the Ldr init order: dependencies before dependents.
// The collection itself walks the sample's import table (msvcp140 before
// ucrtbase there), so the derived queue sorts by this rank after
// collection - on both routes, so their tables stay exact.
constexpr std::uint32_t attach_order_rank(const std::string_view folded)
{
    if (folded == "ntdll.dll") {
        return 0;
    }
    if (folded == "kernel32.dll") {
        return 1;
    }
    if (folded == "kernelbase.dll") {
        return 2;
    }
    if (folded == "ucrtbase.dll") {
        return 3;
    }
    if (folded == "vcruntime140.dll") {
        return 4;
    }
    if (folded == "vcruntime140_1.dll") {
        return 5;
    }
    if (folded == "msvcp140.dll") {
        return 6;
    }
    return 7;
}

// The system-module set stage's product: the resident modules, their
// guest-side map bytes (fixed base -> image), the intercepted
// (VA, handler id) pairs the import resolution registered, and - directory
// mode only - the module source table, the manifested boundary rules and
// the loaded API Set map.
struct LoadedSystemModules {
    std::vector<loader::LoadedModule> modules;
    std::vector<std::pair<std::uint64_t, std::vector<std::uint8_t>>> maps;
    std::vector<std::pair<std::uint64_t, std::uint32_t>> intercepts;
    // folded module name -> source class (the module source table)
    std::vector<std::pair<std::string, SystemModuleSource>> sources;
    // One DllInitEntry per real directory module carrying an entry point:
    // the process-attach list the run must execute before the sample's
    // entry. Collected here because the direct route has no
    // guest.loaded_modules table; the replay route derives the same list
    // from its images (attach_directory_world).
    std::vector<DllInitEntry> dll_init_entries;
    // index-parallel to modules: the whole-file hash of the bytes each
    // module came from (0 where unbound: the synthetic/host routes)
    std::vector<std::uint64_t> image_hashes;
    // folded boundary module name -> applicability-checked manifest rules
    std::map<std::string, std::vector<loader::BoundaryRule>> boundary_rules;
    // folded boundary module name -> its derivation dispositions (the
    // metadata's boundary records)
    std::map<std::string, std::vector<loader::DerivedBoundaryExport>> boundary_dispositions;
    // the directory's API Set map, anchored to its raw ntdll
    loader::ApiSetMapView api_set_map;
    // the raw apiset-map.bin bytes + anchor (the metadata embeds them)
    std::vector<std::uint8_t> apiset_file_bytes;
    std::uint64_t apiset_anchor{};
};

// The resident core modules, in load order. The fixed bases come from
// kBases64/kBases86 by index.
struct SystemModuleSpec {
    const char* file_name;
    const char* folded_name;
};
inline constexpr SystemModuleSpec kSystemModules[] = {
    {"ntdll.dll", "ntdll.dll"},
    {"kernel32.dll", "kernel32.dll"},
    {"kernelbase.dll", "kernelbase.dll"},
    // Tier 2 behavior surface: advapi32 hosts the registry-family
    // interceptions. No frozen advapi32 manifest exists yet - a missing file
    // is skipped (fail-soft).
    {"advapi32.dll", "advapi32.dll"},
    // Tier 2: user32 hosts the packed-DLL corpus's
    // second import module. Manifest frozen (user32.x64.json); a missing
    // file is skipped (fail-soft) - the DLL construction path validates the
    // modules it needs explicitly.
    {"user32.dll", "user32.dll"},
};

std::string module_stem(std::string_view folded_name)
{
    constexpr std::string_view kDllSuffix = ".dll";
    std::string stem{folded_name};
    if (stem.size() > kDllSuffix.size() &&
        stem.compare(stem.size() - kDllSuffix.size(), kDllSuffix.size(), kDllSuffix) == 0) {
        stem.resize(stem.size() - kDllSuffix.size());
    }
    return stem;
}

std::filesystem::path synthetic_module_path(const std::filesystem::path& dir,
                                            std::string_view folded_name, GuestMode mode)
{
    return dir / (module_stem(folded_name) + (mode == GuestMode::kX86 ? ".x86.dll" : ".x64.dll"));
}

// Extras continue the core trio's series: x64 upward from the third base in
// 0x100000000 steps, x86 downward from it in 0x1000000 steps.
std::uint64_t extra_module_base(const GuestMode mode, const std::size_t index)
{
    return mode == GuestMode::kX86
               ? kBases86[2] - 0x1000000ULL * static_cast<std::uint64_t>(index + 1)
               : kBases64[2] + 0x100000000ULL * static_cast<std::uint64_t>(index + 1);
}

// The synthetic module files present in the directory, split into the core
// specs (in their fixed order) and the sorted extras. Mirrors the
// construction's discovery exactly.
struct SyntheticDirectoryPlan {
    std::vector<std::size_t> core_indices;
    std::vector<std::filesystem::path> extras;
};

SyntheticDirectoryPlan plan_synthetic_directory(const GuestMode mode,
                                                const std::filesystem::path& dir)
{
    SyntheticDirectoryPlan plan;
    std::error_code ec;
    for (std::size_t i = 0; i < std::size(kSystemModules); ++i) {
        const auto module_path = synthetic_module_path(dir, kSystemModules[i].folded_name, mode);
        if (std::filesystem::exists(module_path, ec) && !ec) {
            plan.core_indices.push_back(i);
        }
    }
    const std::string suffix = mode == GuestMode::kX86 ? ".x86.dll" : ".x64.dll";
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        auto name = entry.path().filename().string();
        if (name.size() <= suffix.size() ||
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }
        name.resize(name.size() - suffix.size());
        name += ".dll";
        const bool core =
            std::any_of(std::begin(kSystemModules), std::end(kSystemModules),
                        [&name](const SystemModuleSpec& spec) { return name == spec.folded_name; });
        if (!core) {
            plan.extras.push_back(entry.path());
        }
    }
    std::sort(plan.extras.begin(), plan.extras.end());
    return plan;
}

// Interception bookkeeping shared by both source routes: a resolved import
// whose final name is in the intercept set hooks that function entry
// (VA + stable handler id). One entry per VA: the sample's and the
// residents' fixups can name the same final function, and a duplicated
// address would double-scan and double-count on the dispatch path.
void register_import_intercepts(const std::vector<loader::ImportFixup>& fixups,
                                const std::vector<loader::LoadedModule>& modules,
                                std::vector<std::pair<std::uint64_t, std::uint32_t>>& intercepts)
{
    for (const auto& fixup : fixups) {
        const auto already =
            std::any_of(intercepts.begin(), intercepts.end(),
                        [&](const auto& entry) { return entry.first == fixup.resolved; });
        if (already) {
            continue;
        }
        for (const auto& system : modules) {
            for (const auto& [name, va] : system.exports) {
                if (va == fixup.resolved) {
                    if (const auto id = intercept_id_for(name)) {
                        intercepts.emplace_back(fixup.resolved, *id);
                    }
                }
            }
        }
    }
}

// Reads one file's bytes; a read failure is a named IO rejection carrying
// the path.
std::expected<std::vector<std::uint8_t>, RebuildFailure>
read_file_bytes(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::unexpected(
            failure(RebuildError::kIoFailure, std::format("cannot read '{}'", path.string())));
    }
    return std::vector<std::uint8_t>{std::istreambuf_iterator<char>(in),
                                     std::istreambuf_iterator<char>()};
}

// The manifest's architecture spelling and the API Set map's architecture
// byte, both derived from the guest mode - one truth per mode, never a
// hard-coded x64 literal on a mode-dispatched path.
constexpr std::string_view manifest_arch(const GuestMode mode)
{
    return mode == GuestMode::kX86 ? "x86" : "x64";
}

constexpr std::uint8_t apiset_arch(const GuestMode mode)
{
    return mode == GuestMode::kX86 ? loader::kApiSetMapArchX86 : loader::kApiSetMapArchX64;
}

// The two bitness spellings a width diagnostic names, in guest/mode order.
constexpr std::uint32_t bitness_for(const GuestMode mode)
{
    return mode == GuestMode::kX86 ? loader::kBitness32 : loader::kBitness64;
}

std::expected<loader::ImageInfo, RebuildFailure>
parse_directory_member(std::span<const std::uint8_t> bytes, const std::string_view name,
                       const GuestMode mode)
{
    auto info = loader::parse_pe(bytes);
    if (!info.has_value()) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot,
                    std::format("{}: PE parse rejected: {}", name,
                                loader::load_error_message(info.error(), bytes))));
    }
    if (info->bitness != bitness_for(mode)) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot,
                    std::format("{}: {} image in a {} directory world (module is {} bits, the "
                                "world expects {})",
                                name, info->bitness == loader::kBitness32 ? "i386" : "PE32+",
                                manifest_arch(mode), info->bitness, bitness_for(mode))));
    }
    return std::move(*info);
}

// Loads one real-byte module: parse, build, relocate, index - every result
// checked, any failure a named construction rejection (no ignored-return or
// base-only comparison path). The module joins the set with its source mark.
std::expected<void, RebuildFailure>
load_real_module(const std::vector<std::uint8_t>& bytes, const std::string_view folded_name,
                 const std::uint64_t fixed_base, const SystemModuleSource source,
                 LoadedSystemModules& loaded, const GuestMode mode, const bool pi_exempt = false)
{
    const auto reject = [&](const std::string& why) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot, std::format("{}: {}", folded_name, why)));
    };
    const auto info = parse_directory_member(bytes, folded_name, mode);
    if (!info.has_value()) {
        return std::unexpected(info.error());
    }
    auto module_image = loader::build_image(bytes, *info);
    if (!module_image.has_value()) {
        return reject(std::string(loader::load_error_message(module_image.error())));
    }
    const auto delta = fixed_base - info->image_base;
    if (delta != 0 && (info->reloc_directory_rva != 0 || info->reloc_directory_size != 0)) {
        // fixups exist and the base moved: the table must be fully
        // applicable (every fixup target inside the image - the
        // "needs relocation without effective info" shape rejects here) and
        // the application must succeed.
        if (const auto valid = loader::validate_relocations(*module_image, *info);
            !valid.has_value()) {
            return reject(std::format("relocation directory (RVA 0x{:x}, {} bytes) unusable on a "
                                      "moved image",
                                      info->reloc_directory_rva, info->reloc_directory_size));
        }
        if (const auto relocated = loader::apply_relocations(*module_image, *info, delta);
            !relocated.has_value()) {
            return reject(std::string(loader::load_error_message(relocated.error())));
        }
    } else if (delta != 0 && !pi_exempt) {
        // a real directory input moved off its preferred base with no
        // relocation table: absolute fields cannot be fixed up, so this is a
        // named rejection - only images known position-independent by
        // construction (the generator's synthetic fallback modules) load
        // without a table
        return reject(
            std::format("mapped at 0x{:x} but carries no relocation directory", fixed_base));
    }
    if (folded_name.size() >= 64) {
        return reject(
            std::format("module name {} bytes exceeds the 63-byte name limit", folded_name.size()));
    }
    loader::LoadedModule module;
    module.base = fixed_base;
    module.image = std::move(*module_image);
    module.name.fill(0);
    std::memcpy(module.name.data(), folded_name.data(), folded_name.size());
    if (!loader::index_exports(module).has_value()) {
        return reject("export index failed");
    }
    loaded.sources.emplace_back(std::string(folded_name), source);
    // A real image with an entry point contributes one process-attach leg.
    // Boundary-derived modules never reach here; data-only images have
    // entry_rva == 0 and are skipped by the test; the boundary pair is
    // engine-substituted (see runs_process_attach); and synthetic fallback
    // modules carry entries but no attach semantics - only directory
    // real bytes initialise (the spec keeps the synthetic route's list
    // empty by construction).
    if (info->entry_rva != 0 && source == SystemModuleSource::kDirectoryRealBytes &&
        runs_process_attach(folded_name)) {
        loaded.dll_init_entries.push_back(
            DllInitEntry{fixed_base + info->entry_rva, fixed_base, attach_order_rank(folded_name)});
    }
    loaded.image_hashes.push_back(XXH64(bytes.data(), bytes.size(), 0));
    loaded.modules.push_back(std::move(module));
    return {};
}

// Directory mode: the strict source tiers. The
// boundary pair derives from the directory files under the committed
// manifest (ntdll required, win32u optional), every other directory DLL
// maps as real bytes, the API Set map is required and anchored to the raw
// ntdll, and the sample's module closure must resolve from the directory -
// a missing member is a named rejection, or an explicitly-marked synthetic
// fallback when the option is on. The host system directories are never
// read.
std::expected<LoadedSystemModules, RebuildFailure> load_directory_system_modules(
    const GuestMode mode, const std::filesystem::path& dir, const bool fallback_enabled,
    const std::filesystem::path& synthetic_module_dir, std::vector<std::uint8_t>& image,
    const std::span<const std::uint8_t> closure_root, const std::string_view closure_root_name)
{
    // Directory mode serves both guest modes with one strictness contract
    // (closure, named rejections, fallback marks, apiset anchor): the mode
    // selects the reserved bases, the manifest architecture and the map's
    // architecture byte - never a second, x86-only copy of this function.
    std::error_code probe_ec;
    if (!std::filesystem::is_directory(dir, probe_ec) || probe_ec) {
        return std::unexpected(
            failure(RebuildError::kIoFailure,
                    std::format("system-modules directory '{}' is not readable", dir.string())));
    }
    LoadedSystemModules loaded;
    const auto dir_file = [&dir](const std::string_view name) {
        return dir / std::filesystem::path(std::string_view(name));
    };

    // The API Set map is required and anchored to the directory's own raw
    // ntdll - the boundary derivation binds to the same hash.
    const auto map_bytes = read_file_bytes(dir_file("apiset-map.bin"));
    if (!map_bytes.has_value()) {
        return std::unexpected(
            failure(RebuildError::kIoFailure,
                    std::format("system-modules directory '{}' lacks apiset-map.bin (the API Set "
                                "map travels with the directory)",
                                dir.string())));
    }
    const auto ntdll_path = dir_file("ntdll.dll");
    auto ntdll_bytes = read_file_bytes(ntdll_path);
    if (!ntdll_bytes.has_value()) {
        return std::unexpected(
            failure(RebuildError::kIoFailure, std::format("system-modules directory mode requires "
                                                          "ntdll.dll: {}",
                                                          ntdll_bytes.error().detail)));
    }
    if (const auto info = parse_directory_member(*ntdll_bytes, "ntdll.dll", mode); !info) {
        return std::unexpected(info.error());
    }
    const auto ntdll_hash = XXH64(ntdll_bytes->data(), ntdll_bytes->size(), 0);
    auto map_view = loader::ApiSetMapView::load(*map_bytes, apiset_arch(mode), ntdll_hash);
    if (!map_view.has_value()) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot,
                    std::format("apiset-map.bin rejected: {} ({})",
                                loader::apiset_map_error_message(map_view.error().code),
                                map_view.error().detail)));
    }
    loaded.apiset_file_bytes = *map_bytes;
    loaded.apiset_anchor = ntdll_hash;
    loaded.api_set_map = std::move(*map_view);

    std::vector<std::uint8_t> root_image;
    if (!closure_root.empty()) {
        const auto info = loader::parse_pe(closure_root);
        if (!info) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot, "closure root PE malformed"));
        }
        auto built = loader::build_image(closure_root, *info);
        if (!built) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot, "closure root image malformed"));
        }
        root_image = std::move(*built);
    }

    // The boundary pair: ntdll derives at its reserved base, win32u derives
    // only when the directory carries it (a referenced-but-absent win32u is
    // the binding stage's named rejection, not a load failure). x86 worlds
    // usually carry no win32u; a PE32 one that is present derives like any
    // other boundary member - never skipped because "x86 usually lacks it".
    const auto& bases = mode == GuestMode::kX86 ? kBases86 : kBases64;
    const auto derive_boundary =
        [&](const std::string_view module_name, const std::uint64_t base,
            std::span<const std::uint8_t> bytes,
            const std::uint64_t hash) -> std::expected<void, RebuildFailure> {
        auto rules =
            BoundaryManifest::committed().rules_for(module_name, manifest_arch(mode), hash);
        if (!rules.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("{}: boundary manifest rejected: {}", module_name,
                                    boundary_manifest_error_message(rules.error()))));
        }
        auto derived = loader::derive_boundary_image(bytes, module_name, *rules, base);
        if (!derived.has_value()) {
            return std::unexpected(failure(RebuildError::kBadSnapshot,
                                           std::format("{}: boundary derivation rejected: {}",
                                                       module_name, derived.error().detail)));
        }
        loader::LoadedModule module;
        module.base = base;
        // the derivation already folded the real file, relocated it to the
        // module's base and written the whitelist slots: the bytes are the
        // guest map, same shape as every real-byte module
        module.image = std::move(derived->image);
        // the derived ntdll carries the independent mode marker in its
        // reserved DOS e_res2 slot - the derive verified the slot zero, the
        // marker write lands before any map bytes exist; the marker's
        // metadata VA names the mode-selected base (one truth with the
        // construction-side region)
        if (module_name == "ntdll.dll") {
            if (const auto marked = boundary_metadata::write_marker(
                    module.image, boundary_metadata::metadata_base_for(mode == GuestMode::kX86));
                !marked.has_value()) {
                return std::unexpected(failure(
                    RebuildError::kBadSnapshot,
                    std::format("{}: mode marker rejected: {}", module_name,
                                boundary_metadata::metadata_error_message(marked.error().code))));
            }
        }
        if (module_name.size() >= sizeof(module.name)) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("{}: module name exceeds the {}-byte name limit", module_name,
                                    sizeof(module.name) - 1)));
        }
        module.name.fill(0);
        std::memcpy(module.name.data(), module_name.data(), module_name.size());
        if (!loader::index_exports(module).has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("{}: derived export index failed", module_name)));
        }
        loaded.sources.emplace_back(std::string(module_name),
                                    SystemModuleSource::kDirectoryDerived);
        loaded.image_hashes.push_back(hash);
        loaded.boundary_rules.emplace(std::string(module_name), std::move(*rules));
        loaded.boundary_dispositions.emplace(std::string(module_name), std::move(derived->exports));
        loaded.modules.push_back(std::move(module));
        return {};
    };
    if (const auto loaded_ntdll = derive_boundary("ntdll.dll", bases[0], *ntdll_bytes, ntdll_hash);
        !loaded_ntdll.has_value()) {
        return std::unexpected(loaded_ntdll.error());
    }

    // The resident set is the dependency closure, not the directory listing:
    // ntdll derives first, then the closure loop pulls a directory DLL the
    // moment a static import names it - the four core names at their reserved
    // slots, win32u derives on its ladder slot, everything else maps as real
    // bytes on the ladder in pull order (sorted within a discovery round, so
    // the base assignment stays deterministic). Directory DLLs the closure
    // never reaches stay out entirely: not loaded, not in the source table,
    // no runtime tables.
    const constexpr auto is_core_name = [](const std::string_view folded) {
        return folded == "kernel32.dll" || folded == "kernelbase.dll" || folded == "advapi32.dll" ||
               folded == "user32.dll";
    };
    std::map<std::string, std::filesystem::path> dir_dlls;
    for (const auto& entry : std::filesystem::directory_iterator(dir, probe_ec)) {
        auto name = entry.path().filename().string();
        for (auto& c : name) {
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }
        if (name.size() <= 4 || name.compare(name.size() - 4, 4, ".dll") != 0) {
            continue;
        }
        if (name == "ntdll.dll" || name == "apiset-map.bin") {
            continue;
        }
        dir_dlls.emplace(name, entry.path());
    }
    std::size_t extra_index = 0;
    const auto load_from_dir =
        [&](const std::string& folded) -> std::expected<void, RebuildFailure> {
        const auto path_it = dir_dlls.find(folded);
        if (path_it == dir_dlls.end()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("system module missing from directory '{}': {}", dir.string(),
                                    folded)));
        }
        if (is_core_name(folded)) {
            std::size_t slot = 1;
            for (std::size_t i = 1; i < std::size(kSystemModules); ++i) {
                if (folded == kSystemModules[i].folded_name) {
                    slot = i;
                    break;
                }
            }
            auto bytes = read_file_bytes(path_it->second);
            if (!bytes.has_value()) {
                return std::unexpected(bytes.error());
            }
            return load_real_module(*bytes, folded, bases[slot],
                                    SystemModuleSource::kDirectoryRealBytes, loaded, mode);
        }
        auto bytes = read_file_bytes(path_it->second);
        if (!bytes.has_value()) {
            return std::unexpected(bytes.error());
        }
        const auto base = extra_module_base(mode, extra_index++);
        if (folded == "win32u.dll") {
            if (const auto info = parse_directory_member(*bytes, folded, mode); !info) {
                return std::unexpected(info.error());
            }
            return derive_boundary(folded, base, *bytes, XXH64(bytes->data(), bytes->size(), 0));
        }
        return load_real_module(*bytes, folded, base, SystemModuleSource::kDirectoryRealBytes,
                                loaded, mode);
    };

    // Strict closure over the FULL dependency graph: resolve the sample and
    // every resident real module; modules missing from the directory join
    // from the frozen synthetic fallback (when enabled) until the resident
    // set stops growing. An api-set name the map does not cover is the named
    // unmapped rejection; a missing member without fallback coverage is the
    // named rejection - never a silent partial world. Function-level misses
    // keep the existing recorded-tolerated semantics.
    loader::ApiSetContext api_set_ctx;
    api_set_ctx.mode = loader::ApiSetContext::Mode::kDirectoryMap;
    api_set_ctx.directory_map = &loaded.api_set_map;
    const auto resident = [&loaded](const std::string_view folded) {
        return std::any_of(loaded.modules.begin(), loaded.modules.end(),
                           [folded](const loader::LoadedModule& module) {
                               return std::string_view(module.name.data()) == folded;
                           });
    };
    std::set<std::string> missing;
    // missing module -> the resident module whose import pulled it in (for
    // the rejection wording); empty for sample-direct references
    std::map<std::string, std::string> missing_dependents;
    for (;;) {
        // resolve the sample and each resident real module against the
        // current set; collect the module-level names still missing. Delay
        // directories do NOT extend the closure (the capture corpus's
        // records: the real system leaves an unresolvable delayed dependency
        // on the file's own static failure thunks without loading its target
        // - the binding pass tolerates those misses); only static imports
        // pull members in.
        std::vector<loader::UnresolvedImport> loop_unresolved;
        std::vector<std::string> loop_dependents;
        const auto sample_checked = loader::resolve_imports(image, loaded.modules, &loop_unresolved,
                                                            api_set_ctx, {}, false);
        if (!sample_checked) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot, "sample import table malformed"));
        }
        loop_dependents.resize(loop_unresolved.size(),
                               std::string{}); // sample-direct: no depending module
        if (!root_image.empty()) {
            std::vector<loader::UnresolvedImport> root_unresolved;
            const auto checked =
                loader::resolve_imports(root_image, loaded.modules, &root_unresolved, api_set_ctx,
                                        closure_root_name, false);
            if (!checked) {
                return std::unexpected(
                    failure(RebuildError::kBadSnapshot,
                            std::format("{}: import table malformed", closure_root_name)));
            }
            for (const auto& miss : root_unresolved) {
                loop_unresolved.push_back(miss);
                loop_dependents.emplace_back(closure_root_name);
            }
        }
        for (std::size_t i = 0; i < loaded.modules.size(); ++i) {
            if (loaded.sources[i].second != SystemModuleSource::kDirectoryRealBytes &&
                loaded.sources[i].second != SystemModuleSource::kDirectoryDerived &&
                loaded.sources[i].second != SystemModuleSource::kFallbackSynthetic) {
                continue; // the synthetic/host routes carry no import table here
            }
            std::vector<loader::UnresolvedImport> module_unresolved;
            const auto checked = loader::resolve_imports(
                loaded.modules[i].image, loaded.modules, &module_unresolved, api_set_ctx,
                std::string_view(loaded.modules[i].name.data()), false);
            if (!checked) {
                return std::unexpected(failure(
                    RebuildError::kBadSnapshot,
                    std::format("{}: import table malformed", loaded.modules[i].name.data())));
            }
            const std::string depending_module(std::string_view(loaded.modules[i].name.data()));
            for (const auto& miss : module_unresolved) {
                loop_unresolved.emplace_back(miss);
                loop_dependents.emplace_back(depending_module);
            }
        }
        missing.clear();
        std::size_t entry_index = 0;
        // the importer's report spelling: a resident module names itself; the
        // sample's own imports name the sample image (never an empty slot)
        const auto importer_spelled = [](const std::string& depending_module) {
            return depending_module.empty() ? std::string{"the sample image"} : depending_module;
        };
        for (const auto& entry : loop_unresolved) {
            const auto& depending_module = loop_dependents[entry_index++];
            if (entry.unmapped_api_set) {
                return std::unexpected(
                    failure(RebuildError::kBadSnapshot,
                            std::format("api set not mapped by apiset-map.bin: {} (imported by {})",
                                        entry.missing_module, importer_spelled(depending_module))));
            }
            // The resolver carries the actual missing endpoint after API Set
            // reduction and every forwarder hop, using the original importer.
            if (entry.missing_module.empty()) {
                continue;
            } // symbol, not module, missing
            const auto folded = fold_name(entry.missing_module);
            if (folded.size() >= 64 || folded.find_first_of("/\\:") != std::string::npos ||
                folded.find("..") != std::string::npos) {
                return std::unexpected(
                    failure(RebuildError::kBadSnapshot, "path-shaped dependency: " + folded));
            }
            if (resident(folded)) {
                continue;
            }
            missing.insert(folded);
            // remember the depending module for the rejection's wording
            missing_dependents.emplace(folded, depending_module);
        }
        if (missing.empty()) {
            break; // closure stable
        }
        // the members the directory cannot supply join from the frozen
        // synthetic directory; without the option this is the named rejection
        for (const auto& name : missing) {
            if (dir_dlls.count(name) != 0) {
                if (const auto ok = load_from_dir(name); !ok) {
                    return std::unexpected(ok.error());
                }
                continue;
            }
            std::error_code missing_ec;
            const auto synth_path = synthetic_module_dir.empty()
                                        ? std::filesystem::path{}
                                        : synthetic_module_path(synthetic_module_dir, name, mode);
            const bool fallback_available = fallback_enabled && !synth_path.empty() &&
                                            std::filesystem::exists(synth_path, missing_ec) &&
                                            !missing_ec;
            if (!fallback_available) {
                auto detail = std::format("system module missing from directory '{}': {}{}",
                                          dir.string(), name,
                                          fallback_enabled ? " and no synthetic fallback covers it"
                                                           : " (the fallback option is off)");
                const auto dependent = missing_dependents.find(name);
                if (dependent != missing_dependents.end()) {
                    detail += std::format(" (imported by {})", importer_spelled(dependent->second));
                }
                return std::unexpected(failure(RebuildError::kBadSnapshot, detail));
            }
            auto bytes = read_file_bytes(synth_path);
            if (!bytes.has_value()) {
                return std::unexpected(bytes.error());
            }
            if (const auto ok =
                    load_real_module(*bytes, name, extra_module_base(mode, extra_index++),
                                     SystemModuleSource::kFallbackSynthetic, loaded, mode,
                                     /*pi_exempt=*/true);
                !ok.has_value()) {
                return std::unexpected(ok.error());
            }
        }
    }
    // Resident IAT binding: every real-byte module's own import table
    // resolves against the complete resident set (forwarder chains and the
    // API Set map included), writing the resolved VAs into its host image -
    // before any map bytes are generated, so the host image, the guest copy
    // and the container region all carry the same final IAT. A dependency
    // that fails to resolve is the named rejection: no half-bound world.
    // No resident module runs DllMain, TLS callbacks or any entry
    // initialization - binding is the only writeback.
    for (std::size_t i = 0; i < loaded.modules.size(); ++i) {
        const auto source = loaded.sources[i].second;
        if (source != SystemModuleSource::kDirectoryRealBytes &&
            source != SystemModuleSource::kDirectoryDerived &&
            source != SystemModuleSource::kFallbackSynthetic) {
            continue; // the synthetic/host routes carry no import table here
        }
        auto& module = loaded.modules[i];
        const std::string_view module_name(module.name.data());
        std::vector<loader::UnresolvedImport> resident_unresolved;
        const auto bound = loader::resolve_imports(module.image, loaded.modules,
                                                   &resident_unresolved, api_set_ctx, module_name);
        if (!bound.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("{}: resident IAT binding failed", module_name)));
        }
        if (!resident_unresolved.empty()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("{}: unresolved dependency '{}!{}'", module_name,
                                    resident_unresolved.front().dll_name,
                                    resident_unresolved.front().function_name)));
        }
        // the module's delay directory joins the same binding pass: RVA-form
        // descriptors resolve against the complete resident set and take the
        // final VAs; resolution misses tolerate (the slot keeps its file
        // bytes - the file's own static failure thunk); a VA-form or
        // out-of-range descriptor is this loop's named rejection
        auto delayed = loader::bind_delayed_imports(
            module.image, loaded.modules, &resident_unresolved, api_set_ctx, module_name, true);
        if (!delayed.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("{}: delayed import binding failed: {}", module_name,
                                    loader::load_error_message(delayed.error()))));
        }
        // Real bodies call each other's imports: a resident module's own
        // resolved imports join the interception set, so an intercepted
        // final name hooks wherever it is called from, not only from the
        // sample (the loop is idempotent - binding re-runs below re-bind to
        // the same VAs, and the registration deduplicates by VA).
        auto module_fixups = *bound;
        module_fixups.insert(module_fixups.end(), delayed->begin(), delayed->end());
        register_import_intercepts(module_fixups, loaded.modules, loaded.intercepts);
    }
    // the sample resolves once more over the complete set (idempotent -
    // already-bound slots re-bind to the same VAs)
    std::vector<loader::ImportFixup> fixups;
    {
        std::vector<loader::UnresolvedImport> sample_unresolved;
        auto resolved =
            loader::resolve_imports(image, loaded.modules, &sample_unresolved, api_set_ctx, {});
        if (resolved.has_value()) {
            auto delayed = loader::bind_delayed_imports(image, loaded.modules, &sample_unresolved,
                                                        api_set_ctx, {}, true);
            if (!delayed.has_value()) {
                return std::unexpected(
                    failure(RebuildError::kBadSnapshot,
                            std::format("sample delayed import binding failed: {}",
                                        loader::load_error_message(delayed.error()))));
            }
            fixups = std::move(*resolved);
            fixups.insert(fixups.end(), delayed->begin(), delayed->end());
        }
    }
    register_import_intercepts(fixups, loaded.modules, loaded.intercepts);
    // Bind-then-map: the map bytes are the bound final images, never a
    // pre-binding copy.
    for (const auto& module : loaded.modules) {
        loaded.maps.emplace_back(module.base, module.image);
    }
    return loaded;
}

// The world-building stage's product: the export index, the attribution
// records, and the TEB/PEB/Ldr environment the finish section assembles the
// PreparedGuest from.
struct LoaderWorld {
    std::vector<LoaderExportEntry> exports;
    std::vector<mem_region::ModuleImage> images;
    std::vector<mem_region::RegionRecord> regions;
    std::uint64_t teb_va;
    std::uint64_t peb_va;
    std::vector<std::uint64_t> module_entry_vas;
};

std::expected<LoadedSnapshot, RebuildFailure> load_snapshot_stream(std::istream& in)
{
    snapshot::Reader reader{in};
    LoadedSnapshot loaded;
    auto header = reader.read_header();
    if (!header) {
        return std::unexpected(
            header.error() == snapshot::Error::kBitnessMismatch
                ? failure(RebuildError::kBitnessUnsupported)
                : failure(RebuildError::kBadSnapshot,
                          std::string{"header: "} +
                              std::string{snapshot::error_message(header.error())}));
    }
    loaded.header = *header;
    auto registers = reader.read_registers();
    if (!registers) {
        return std::unexpected(failure(
            RebuildError::kBadSnapshot,
            std::string{"registers: "} + std::string{snapshot::error_message(registers.error())}));
    }
    loaded.registers = *registers;
    auto metadata = reader.read_metadata();
    if (!metadata) {
        return std::unexpected(failure(RebuildError::kBadSnapshot,
                                       std::string{"metadata: "} +
                                           std::string{snapshot::error_message(metadata.error())}));
    }
    loaded.metadata = *metadata;
    for (std::uint32_t i = 0; i < loaded.header.region_count; ++i) {
        auto region = reader.read_region();
        if (!region) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("region {}: {}", i, snapshot::error_message(region.error()))));
        }
        loaded.regions.push_back(std::move(*region));
    }
    // the bilateral directory-mode check runs before anything maps: a
    // damaged or one-sided container is the named rejection, a legacy
    // container keeps its route
    auto replay_metadata = inspect_replay_metadata(loaded.regions, loaded.header.bitness);
    if (!replay_metadata.has_value()) {
        return std::unexpected(replay_metadata.error());
    }
    loaded.replay_metadata = std::move(*replay_metadata);
    // v3 carries the optional pending block (same DLL route) plus exactly one
    // clock-policy block, in that order. "Absent" is the optional read's
    // nullopt; every other pending outcome - including a block that starts
    // like pending and then fails its bounds - is a named rejection. A v3
    // file without a complete clock block is not loadable. The clock block
    // may be followed by the optional module-source (provenance) block - the
    // host-capture route's recorded system-module origins - and any trailing
    // byte after it is likewise rejected.
    if (loaded.header.version == snapshot::kVersionV2) {
        auto pending = reader.read_pending();
        if (!pending) {
            return std::unexpected(failure(RebuildError::kBadSnapshot));
        }
        loaded.pending = std::move(*pending);
        char trailing = 0;
        in.read(&trailing, 1);
        if (in.gcount() != 0) {
            return std::unexpected(failure(RebuildError::kBadSnapshot));
        }
    } else if (loaded.header.version == snapshot::kVersionV3) {
        auto pending = reader.read_pending_optional();
        if (!pending) {
            return std::unexpected(failure(
                RebuildError::kBadSnapshot,
                std::string{"pending: "} + std::string{snapshot::error_message(pending.error())}));
        }
        if (pending->has_value()) {
            loaded.pending = std::move(**pending);
        }
        auto clock = reader.read_clock();
        if (!clock) {
            return std::unexpected(failure(
                RebuildError::kBadSnapshot,
                std::string{"clock: "} + std::string{snapshot::error_message(clock.error())}));
        }
        loaded.clock_policy = std::move(*clock);
        auto sources = reader.read_sources_optional();
        if (!sources) {
            return std::unexpected(failure(
                RebuildError::kBadSnapshot,
                std::string{"sources: "} + std::string{snapshot::error_message(sources.error())}));
        }
        if (sources->has_value()) {
            loaded.module_sources = std::move(**sources);
        }
        char trailing = 0;
        in.read(&trailing, 1);
        if (in.gcount() != 0) {
            return std::unexpected(failure(RebuildError::kBadSnapshot));
        }
    }
    if (loaded.registers.rip != loaded.metadata.entry_address) {
        return std::unexpected(failure(RebuildError::kInconsistent));
    }
    return loaded;
}

// Per-region rebuild order: validate alignment, map with the interpreted
// permissions, then write the content bytes the capture actually read. A
// region that fully covers the KUSER page carves that page out for the
// host-backed mapping the clock publishes through (returned; null when no
// region carries it - the fixture worlds without KUSER publish nothing).
std::expected<KuserHostPage, RebuildFailure>
map_regions(UnicornEngine& unicorn, const std::vector<snapshot::Region>& regions)
{
    KuserHostPage kuser_page;
    for (const auto& region : regions) {
        if (region.header.size == 0) {
            continue; // degenerate entry, nothing to rebuild
        }
        if (region.header.base_address % kMapAlignment != 0 ||
            region.header.size % kMapAlignment != 0) {
            return std::unexpected(failure(RebuildError::kUnalignedRegion));
        }
        const auto perms = protection_to_perms(region.header.protection);
        // Fault-based dirty tracking: writable regions lose
        // their write permission at map time; the write-prot hook re-grants
        // it page by page on the guest's first write.
        auto map_perms = perms;
        if (snapshot_protection_writable(region.header.protection)) {
            map_perms &= ~static_cast<std::uint32_t>(UC_PROT_WRITE);
        }
        // The KUSER page carve: one region, one aligned page, fully inside
        // this region. Anything else keeps the plain uc_mem_map path.
        const bool covers_kuser =
            region.header.base_address <= kLoaderKUser &&
            kLoaderKUser + kPageBytes <= region.header.base_address + region.header.size;
        if (covers_kuser && kuser_page == nullptr) {
            kuser_page = allocate_kuser_page();
            if (kuser_page == nullptr) {
                return std::unexpected(failure(RebuildError::kUnicornFailure));
            }
            const auto offset = static_cast<std::size_t>(kLoaderKUser - region.header.base_address);
            if (region.header.content == snapshot::kContentPresent &&
                region.content.size() >= offset + kPageBytes) {
                std::memcpy(kuser_page.get(), region.content.data() + offset, kPageBytes);
            }
            if (uc_mem_map_ptr(unicorn.get(), kLoaderKUser, kPageBytes, map_perms,
                               kuser_page.get()) != UC_ERR_OK) {
                return std::unexpected(failure(RebuildError::kUnicornFailure));
            }
            // The page's before/after slices of the same region keep the
            // plain mapping and the content bytes their slice carries.
            const auto map_span =
                [&](const std::uint64_t base,
                    const std::uint64_t size) -> std::expected<void, RebuildFailure> {
                if (uc_mem_map(unicorn.get(), base, static_cast<std::size_t>(size), map_perms) !=
                    UC_ERR_OK) {
                    return std::unexpected(failure(RebuildError::kUnicornFailure));
                }
                if (region.header.content == snapshot::kContentPresent &&
                    region.content.size() >= (base - region.header.base_address) + size) {
                    const auto offset = static_cast<std::size_t>(base - region.header.base_address);
                    if (uc_mem_write(unicorn.get(), base, region.content.data() + offset,
                                     static_cast<std::size_t>(size)) != UC_ERR_OK) {
                        return std::unexpected(failure(RebuildError::kUnicornFailure));
                    }
                }
                return {};
            };
            const auto before = kLoaderKUser - region.header.base_address;
            const auto after =
                region.header.base_address + region.header.size - (kLoaderKUser + kPageBytes);
            if (before != 0) {
                if (const auto mapped = map_span(region.header.base_address, before); !mapped) {
                    return std::unexpected(mapped.error());
                }
            }
            if (after != 0) {
                if (const auto mapped = map_span(kLoaderKUser + kPageBytes, after); !mapped) {
                    return std::unexpected(mapped.error());
                }
            }
            continue;
        }
        if (uc_mem_map(unicorn.get(), region.header.base_address,
                       static_cast<std::size_t>(region.header.size),
                       static_cast<std::uint32_t>(map_perms)) != UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
        if (region.header.content == snapshot::kContentPresent && !region.content.empty() &&
            uc_mem_write(unicorn.get(), region.header.base_address, region.content.data(),
                         region.content.size()) != UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
    }
    return kuser_page;
}

std::expected<void, RebuildFailure> write_registers_gdt(UnicornEngine& unicorn,
                                                        const snapshot::Registers& registers,
                                                        const snapshot::Metadata& metadata,
                                                        std::uint64_t gdt_base);

std::expected<void, RebuildFailure> write_registers(UnicornEngine& unicorn,
                                                    const snapshot::Registers& registers,
                                                    const snapshot::Metadata& metadata,
                                                    const GuestMode mode,
                                                    const std::uint64_t gdt_base = kX86GdtBase)
{
    for (std::size_t i = 0; i < gpr_count_for(mode); ++i) {
        if (uc_reg_write(unicorn.get(), gpr_register_for(mode, i), &registers.gpr[i]) !=
            UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
    }
    if (uc_reg_write(unicorn.get(), UC_X86_REG_EFLAGS, &registers.rflags) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    if (mode == GuestMode::kX86) {
        return write_registers_gdt(unicorn, registers, metadata, gdt_base);
    }
    if (uc_reg_write(unicorn.get(), UC_X86_REG_RIP, &registers.rip) != UC_ERR_OK ||
        uc_reg_write(unicorn.get(), UC_X86_REG_GS_BASE, &metadata.teb_address) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    return {};
}

// x86 segment setup for a snapshot-route rebuild: same contract as
// write_registers but the GDT page sits at a caller-chosen free slot of
// the captured address space.
std::expected<void, RebuildFailure> write_registers_gdt(UnicornEngine& unicorn,
                                                        const snapshot::Registers& registers,
                                                        const snapshot::Metadata& metadata,
                                                        const std::uint64_t gdt_base)
{
    {
        // unicorn2 UC_MODE_32 no-ops FS_BASE, and the default SS/DS
        // descriptors are 16-bit (a push truncates ESP to SP): the segment
        // bases must come from a GDT over the pinned GDT page - entry 1
        // = TEB for FS, entry 2 = flat 4GB data for SS/DS.
        std::array<std::uint8_t, 24> gdt{};
        const auto teb = metadata.teb_address;
        auto write_data_desc = [&](const std::size_t at, const std::uint64_t base) {
            gdt[at + 0] = 0xFF; // limit low word 0xFFFF
            gdt[at + 1] = 0xFF;
            gdt[at + 2] = static_cast<std::uint8_t>(base & 0xFF);
            gdt[at + 3] = static_cast<std::uint8_t>((base >> 8) & 0xFF);
            gdt[at + 4] = static_cast<std::uint8_t>((base >> 16) & 0xFF);
            gdt[at + 5] = 0x92; // data segment, writable, present
            gdt[at + 6] = 0xCF; // 4K granularity, 32-bit (B), limit high 0xF
            gdt[at + 7] = static_cast<std::uint8_t>((base >> 24) & 0xFF);
        };
        write_data_desc(8, teb); // selector 0x08: FS -> TEB
        write_data_desc(16, 0);  // selector 0x10: SS/DS -> flat 4GB
        if (uc_mem_write(unicorn.get(), gdt_base, gdt.data(), gdt.size()) != UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
        uc_x86_mmr gdtr{};
        gdtr.base = gdt_base;
        gdtr.limit = 0xFFF;
        uc_reg_write(unicorn.get(), UC_X86_REG_GDTR, &gdtr);
        const std::uint16_t fs_selector = 0x08;
        uc_reg_write(unicorn.get(), UC_X86_REG_FS, &fs_selector);
        const std::uint16_t data_selector = 0x10;
        uc_reg_write(unicorn.get(), UC_X86_REG_SS, &data_selector);
        uc_reg_write(unicorn.get(), UC_X86_REG_DS, &data_selector);
        uc_reg_write(unicorn.get(), UC_X86_REG_ES, &data_selector);
        const auto eip = static_cast<std::uint32_t>(registers.rip);
        uc_reg_write(unicorn.get(), UC_X86_REG_EIP, &eip);
        return {};
    }
}

} // namespace

// The snapshot route's module span query: the seed only needs ntdll's base
// and image extent, looked up by the folded name the Ldr walk already
// produces (the replay-side module enumeration is the same one).
struct Wow64NtdllSpan {
    std::uint64_t base{};
    std::uint64_t size{};
};

using Wow64NtdllQuery = std::function<std::optional<Wow64NtdllSpan>()>;

// Capture-route wow64 transition seed, the execution-prep partner of
// seed_wow64_transition (loader route). The captured SysWOW64 ntdll reaches
// the kernel through one of two dispatch shapes - `call fs:[0xC0]` and a
// `jmp dword ptr [Wow64Transition]` tail jump - both ultimately landing on a
// far-jump gate page the UC_MODE_32 engine cannot execute. Welding the
// three-byte int-2E stub over the gate address and pointing both dispatch
// identifiers at it routes both shapes into the engine's native answer.
//
// Placement: the preferred base is kLoaderWow64StubBase, where the int sits
// at base+0 (the hook keys its argument convention off base+2) and the
// argument window at base+0x40. A real 32-bit process may legitimately
// occupy that page (one pagefile-backed MEM_MAPPED page whose address rides
// the image layout), so the seed walks downward one page at a time, to
// kWow64StubScanFloor inclusive, and takes the first candidate that is
// either completely free (mapped fresh by the engine) or an already-seeded
// stub page (reused as-is: nothing is mapped, the pointers are merely re-welded).
// Reuse needs every one of: the region starts at the candidate, spans
// exactly one page, carries an execute right, opens with the three stub
// bytes, and the incoming TEB+0xC0 names that page. Anything else on a
// candidate - a larger mapping, a lower-base region crossing into it, other
// bytes, a page the TEB does not corroborate - is left byte for byte and the
// walk continues: the seed never overwrites captured content.
//
// The verdict depends on the region SET only - sorted by base before the
// walk - never on the file's region order or on the host, so the same
// snapshot bytes select the same page everywhere. An exhausted band is the
// named rebuild failure: nothing is mapped and no guest byte is written. A
// zero TEB+0xC0 means the world carries no wow64 transition semantics:
// early return, mapping nothing and writing nothing (raw int-2E samples
// keep their parameter window untouched).
//
// Slot location is version-free: parse ntdll's PE export directory for
// `Wow64Transition`, then accept the slot only when it lies inside the ntdll
// image and its current value matches the pre-seed TEB pointer. Any failure
// there skips the slot rewrite (the FS shape still works) - a heterogeneous
// host or a foreign corpus degrades, never aborts.
std::expected<std::optional<Wow64StubPage>, RebuildFailure> seed_wow64_transition_capture(
    UnicornEngine& unicorn, const GuestMode mode, const std::uint64_t teb_va,
    const std::span<const snapshot::Region> regions, const Wow64NtdllQuery& query_ntdll,
    const bool execution_prep, const Wow64StubOptions& options = {})
{
    if (!execution_prep || mode != GuestMode::kX86) {
        return std::nullopt;
    }
    constexpr std::uint64_t kStubPage = kLoaderWow64StubPageBytes;
    constexpr std::uint64_t kTebTransition = 0xC0;
    static const std::array<std::uint8_t, 3> kStub{0xCD, 0x2E, 0xC3}; // int 2Eh; ret

    // Zero TEB pointer first: a world without wow64 transition semantics is
    // left untouched entirely - no mapping, no placement verdict, no writes -
    // so a zero-pointer world that happens to occupy the preferred page still
    // gets the spec's unconditional zero-disturbance guarantee (the raw
    // int-2E parameter window stays readable).
    std::uint32_t original_pointer = 0;
    if (uc_mem_read(unicorn.get(), teb_va + kTebTransition, &original_pointer,
                    sizeof original_pointer) != UC_ERR_OK) {
        return std::nullopt; // no readable transition pointer: nothing to weld
    }
    if (original_pointer == 0) {
        return std::nullopt; // no wow64 transition semantics in this world
    }

    // The region set in base order (degenerate zero-size entries claim
    // nothing): the walk below reads only this, so a reordered region list
    // is the same world.
    std::vector<const snapshot::Region*> ordered;
    ordered.reserve(regions.size());
    for (const auto& region : regions) {
        if (region.header.size != 0) {
            ordered.push_back(&region);
        }
    }
    std::sort(ordered.begin(), ordered.end(),
              [](const snapshot::Region* const a, const snapshot::Region* const b) {
                  if (a->header.base_address != b->header.base_address) {
                      return a->header.base_address < b->header.base_address;
                  }
                  return a->header.size < b->header.size;
              });
    // Captured regions are page-aligned and disjoint, so a page overlaps at
    // most one of them: the one starting inside the page, or else the last
    // one starting at or below it when it reaches past the page's base.
    const auto overlapping = [&](const std::uint64_t candidate) -> const snapshot::Region* {
        const auto next =
            std::upper_bound(ordered.begin(), ordered.end(), candidate,
                             [](const std::uint64_t base, const snapshot::Region* const region) {
                                 return base < region->header.base_address;
                             });
        if (next != ordered.end() && (*next)->header.base_address < candidate + kStubPage) {
            return *next;
        }
        if (next != ordered.begin()) {
            const auto* const previous = *std::prev(next);
            if (previous->header.base_address + previous->header.size > candidate) {
                return previous;
            }
        }
        return nullptr;
    };
    // The reuse condition: an identity that only matches bytes is NOT this
    // page (a data page that opens with the three bytes would die on the
    // int-2E hook's first fetch), so the whole page, its execute right and
    // the incoming TEB pointer must all agree.
    const auto is_seeded_stub = [&](const snapshot::Region& region, const std::uint64_t candidate) {
        return region.header.base_address == candidate && region.header.size == kStubPage &&
               protection_executable(region.header.protection) &&
               region.header.content == snapshot::kContentPresent &&
               region.content.size() >= kStub.size() &&
               std::equal(kStub.begin(), kStub.end(), region.content.begin()) &&
               original_pointer == candidate;
    };
    // Free means mapped by nobody: no captured region claims the page, and
    // the engine's own pre-seed mappings (the x86 GDT page) do not either.
    std::uint8_t probe = 0;
    const auto page_is_free = [&](const std::uint64_t candidate) {
        return uc_mem_read(unicorn.get(), candidate, &probe, sizeof probe) != UC_ERR_OK;
    };

    std::uint64_t selected = 0;
    bool mapped_by_engine = true;
    bool found = false;
    const auto walk = [&](std::uint64_t candidate, const std::uint64_t floor) {
        for (;; candidate -= kStubPage) {
            const auto* const region = overlapping(candidate);
            if (region == nullptr) {
                if (page_is_free(candidate)) {
                    selected = candidate;
                    mapped_by_engine = true;
                    found = true;
                    return;
                }
            } else if (is_seeded_stub(*region, candidate)) {
                selected = candidate;
                mapped_by_engine = false;
                found = true;
                return;
            }
            if (candidate == floor) {
                return;
            }
        }
    };
    walk(kLoaderWow64StubBase, kWow64StubScanFloor);
    if (!found && options.alloc_band_fallback) {
        // The opt-in fallback (D5): a deterministic hole at the top of the
        // x86 allocation band. The page joins the reserved spans like any
        // selected page, so the allocation search steps over it and the
        // cursor keeps its normal start.
        const auto& layout = layout_for(GuestMode::kX86);
        constexpr std::uint64_t kSehBytes = 0x21000;
        walk(layout.alloc_end - kStubPage, layout.alloc_base + kSehBytes);
    }
    if (!found) {
        // Nothing was mapped and nothing was written on the way here.
        const auto* const blocker = overlapping(kLoaderWow64StubBase);
        return std::unexpected(failure(
            RebuildError::kBadSnapshot,
            std::format("wow64 transition stub page: relocation band exhausted, no free page "
                        "from 0x{:X} down to 0x{:X} (preferred page occupied by 0x{:X}+0x{:X})",
                        kLoaderWow64StubBase, kWow64StubScanFloor,
                        blocker != nullptr ? blocker->header.base_address : kLoaderWow64StubBase,
                        blocker != nullptr ? blocker->header.size : 0)));
    }

    const auto stub_base = selected;
    if (mapped_by_engine) {
        // Execute-read: the page is engine infrastructure, and that is exactly
        // what the run's engine-owned ledger record answers. A guest store
        // faults (it can no longer corrupt the identity silently), while the
        // engine's own writes - the stub bytes here, the argument-window
        // staging at run time - go through uc_mem_write, which does not
        // consult mapping permissions.
        if (uc_mem_map(unicorn.get(), stub_base, kStubPage, UC_PROT_READ | UC_PROT_EXEC) !=
            UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
    }
    if (uc_mem_write(unicorn.get(), stub_base, kStub.data(), kStub.size()) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    const auto stub_pointer = static_cast<std::uint32_t>(stub_base);
    if (uc_mem_write(unicorn.get(), teb_va + kTebTransition, &stub_pointer, sizeof stub_pointer) !=
        UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }

    // Slot rewrite: export-derived location + the bilateral value check. The
    // resolution goes through syscalls::resolve_export, whose walk rejects
    // forwarders and skips entries whose ordinal read fails - a corrupted
    // export entry cannot smuggle an arbitrary RVA in as the slot the way the
    // loose loader::index_exports indexer would. Every miss here is a
    // documented degradation to FS-shape-only coverage.
    const auto ntdll = query_ntdll();
    if (!ntdll.has_value() || ntdll->size < 4 || ntdll->size > loader::kMaxImageSize) {
        return Wow64StubPage{stub_base, mapped_by_engine};
    }
    const auto slot_va_opt =
        syscalls::resolve_export(unicorn.get(), ntdll->base, "Wow64Transition");
    if (!slot_va_opt.has_value()) {
        return Wow64StubPage{stub_base, mapped_by_engine};
    }
    const auto slot_va = *slot_va_opt;
    if (slot_va < ntdll->base || slot_va - ntdll->base > ntdll->size - sizeof(std::uint32_t)) {
        return Wow64StubPage{stub_base, mapped_by_engine};
    }
    std::uint32_t slot_value = 0;
    if (uc_mem_read(unicorn.get(), slot_va, &slot_value, sizeof slot_value) != UC_ERR_OK ||
        slot_value != original_pointer) {
        return Wow64StubPage{stub_base, mapped_by_engine};
    }
    if (uc_mem_write(unicorn.get(), slot_va, &stub_pointer, sizeof stub_pointer) != UC_ERR_OK) {
        return Wow64StubPage{stub_base, mapped_by_engine};
    }
    return Wow64StubPage{stub_base, mapped_by_engine};
}

std::expected<PreparedGuest, RebuildFailure>
prepare_guest_stream(std::istream& in, const bool execution_prep, const Wow64StubOptions& wow64)
{
    const auto loaded = load_snapshot_stream(in);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }

    const auto mode =
        loaded->metadata.bitness == snapshot::kBitness32 ? GuestMode::kX86 : GuestMode::kX64;
    uc_engine* handle = nullptr;
    if (uc_open(UC_ARCH_X86, mode == GuestMode::kX86 ? UC_MODE_32 : UC_MODE_64, &handle) !=
        UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    UnicornEngine unicorn{handle};

    auto mapped = map_regions(unicorn, loaded->regions);
    if (!mapped.has_value()) {
        return std::unexpected(mapped.error());
    }
    auto kuser_page = std::move(*mapped);
    if (mode == GuestMode::kX86) {
        // the 32-bit segment contract needs a GDT page; park it high in
        // the captured space at the first free 4KB page below 0xFFFE0000
        // (deterministic scan, skipping captured regions)
        std::uint64_t gdt_page = 0xFFFE0000ULL;
        while (gdt_page > 0x1000) {
            std::uint8_t probe = 0;
            if (uc_mem_read(handle, gdt_page, &probe, sizeof probe) != UC_ERR_OK) {
                break; // unmapped: free
            }
            gdt_page -= 0x100000;
        }
        const auto gdt_map_err = uc_mem_map(handle, gdt_page, 0x1000, UC_PROT_ALL);
        if (gdt_map_err != UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
        if (const auto written =
                write_registers(unicorn, loaded->registers, loaded->metadata, mode, gdt_page);
            !written) {
            return std::unexpected(written.error());
        }
    } else if (const auto written =
                   write_registers(unicorn, loaded->registers, loaded->metadata, mode);
               !written) {
        return std::unexpected(written.error());
    }
    // Attribute the whole address space once, at rebuild time: module
    // images from the Ldr walk, region records from the snapshot. Regions
    // double as synthesis candidates: contiguous MEM_IMAGE chains that no
    // Ldr module spans become unknown-image module records, appended after
    // the Ldr set (the sample-ordinal / arming alignment depends on that
    // order) so hand-mapped payloads get section-level attribution.
    auto images = mem_region::enumerate_guest_images(handle, mode == GuestMode::kX86,
                                                     loaded->metadata.teb_address);
    std::vector<mem_region::RegionRecord> region_records;
    region_records.reserve(loaded->regions.size());
    std::vector<mem_region::UnknownImageCandidate> candidates;
    candidates.reserve(loaded->regions.size());
    for (const auto& region : loaded->regions) {
        region_records.push_back(
            mem_region::RegionRecord{region.header.base_address, region.header.size,
                                     region.header.protection, region.header.type});
        candidates.push_back({region.header.base_address, region.header.size, region.header.type,
                              std::span<const std::uint8_t>{region.content}});
    }
    const auto unknown_images =
        mem_region::synthesize_unknown_images(images, {candidates.data(), candidates.size()});
    images.insert(images.end(), unknown_images.begin(), unknown_images.end());
    // Execution-prep wow64 transition seed: the capture world's gate address
    // is welded to the engine's int-2E stub. Only the execution path opts in -
    // the observer reads (module images, snapshot ranges, unpack repair) keep
    // the original snapshot bytes. Positioned after the region map is live
    // (conflict check) and the registers are written, before the run hooks
    // exist (the seed is event-silent by construction).
    const auto ntdll_span = [&images]() -> std::optional<Wow64NtdllSpan> {
        const auto ntdll =
            std::find_if(images.begin(), images.end(), [](const mem_region::ModuleImage& image) {
                return std::string_view(image.module.name.data()) == "ntdll.dll";
            });
        if (ntdll == images.end()) {
            return std::nullopt;
        }
        return Wow64NtdllSpan{ntdll->module.base, ntdll->module.size};
    };
    const auto seeded =
        seed_wow64_transition_capture(unicorn, mode, loaded->metadata.teb_address, loaded->regions,
                                      ntdll_span, execution_prep, wow64);
    if (!seeded.has_value()) {
        return std::unexpected(seeded.error());
    }
    // A page reused from the world is the engine's from here on: it leaves the
    // tracked region records, so neither the write ledger nor the
    // attribution map sees it as sample territory, a first-write candidate
    // or a dump span (a freshly mapped page was never in them). The ledger
    // re-registers it at run time as an engine-owned query range.
    if (seeded->has_value() && !(*seeded)->mapped_by_engine) {
        std::erase_if(region_records, [&](const mem_region::RegionRecord& record) {
            return record.base == (*seeded)->base && record.size == kLoaderWow64StubPageBytes;
        });
    }
    mem_region::MemRegionMap map(images, region_records);
    PreparedGuest guest{std::move(unicorn),          mode,
                        std::move(loaded->metadata), std::move(map),
                        std::move(images),           std::move(region_records)};
    guest.wow64_stub_page = *seeded;
    if (loaded->replay_metadata.has_value()) {
        guest.directory_metadata = std::move(*loaded->replay_metadata);
    }
    // v2 containers carry the DLL-input route's pending module: hand it to
    // the guest and rebuild the loader tables from the photographed world
    // - the synthetic load consumes both at run time.
    // the directory-mode attach runs first and needs no pending block: the
    // EXE/shellcode/DLL container types all restore their full run tables
    // before execution; a pending block on top composes (the resident-world
    // attach passes through when the tables already exist)
    if (guest.directory_metadata.has_value()) {
        if (const auto restored = attach_directory_world(guest); !restored.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::string{"directory-world attach rejected: "} +
                            std::string{syscall_run_error_message(restored.error())}));
        }
    }
    if (loaded->clock_policy.has_value()) {
        // The v3 container's pinned clock policy: the run stage answers from
        // it verbatim (a container written under one engine default keeps
        // replaying under that same clock on any engine version).
        guest.clock_policy = loaded->clock_policy;
    }
    guest.kuser_host_page = std::move(kuser_page);
    if (loaded->pending.has_value()) {
        guest.pending = std::move(loaded->pending);
        if (const auto attached = attach_resident_world(guest); !attached.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::string{"resident-world attach rejected: "} +
                            std::string{syscall_run_error_message(attached.error())}));
        }
    }
    // Last: the v3 sources block rides the snapshot; the directory attach
    // above clears module_sources for its own table, so the captured table
    // only reaches the guest when no directory world replaced it.
    if (!loaded->module_sources.empty()) {
        guest.module_sources.reserve(loaded->module_sources.size());
        for (const auto& row : loaded->module_sources) {
            if (row.source > static_cast<std::uint8_t>(SystemModuleSource::kFallbackSynthetic)) {
                return std::unexpected(failure(RebuildError::kBadSnapshot,
                                               std::string{"sources block: unknown source class "} +
                                                   std::to_string(row.source) +
                                                   std::string{" for module "} + row.name));
            }
            guest.module_sources.emplace_back(row.name,
                                              static_cast<SystemModuleSource>(row.source));
        }
    }
    return guest;
}

// Loader-route API interception:
// intercepted kernel32/Rtl entries are replaced wholesale by these built-in
// implementations - args from the x64 call registers, result in rax, return
// address popped off the stack. The uc_emu_stop + api_resume hands the leg
// back to the run loop, which re-enters at the return address.

// Loader route: build the address space
// from a PE file instead of a snapshot. Layout: bottom 64KB reserved with
// NULL-page semantics, the image at its declared base (fully RWX - section
// protections ride the metadata, never page permissions, or a shell's
// self-modification trips over them), KUSER at the fixed page, and a
// deterministic stack. The loader module does the byte work; this function
// maps it and produces the same PreparedGuest the snapshot path runs.
// Loads the resident system modules for the loader route: the core
// ntdll/kernel32/kernelbase/advapi32 set (synthetic dir first, host
// System32/SysWOW64 fallback) plus the synthetic extras, then resolves
// the sample's imports against them and registers the intercepted
// entries. Returns the module set with its guest-side map bytes and
// the intercepted (VA, handler id) pairs.
std::expected<LoadedSystemModules, RebuildFailure> load_system_modules(
    const GuestMode mode, const std::filesystem::path& synthetic_module_dir,
    std::vector<std::uint8_t>& image, const std::filesystem::path& system_modules_dir,
    const bool system_modules_fallback, const std::span<const std::uint8_t> closure_root,
    const std::string_view closure_root_name)
{
    // Directory mode: the strict source tiers, no host system directories,
    // no silent synthetic mixing.
    if (!system_modules_dir.empty()) {
        return load_directory_system_modules(mode, system_modules_dir, system_modules_fallback,
                                             synthetic_module_dir, image, closure_root,
                                             closure_root_name);
    }
    LoadedSystemModules loaded;
    // one resident module: map its bytes at the fixed base, relocate by the
    // base delta, and index the exports (resolve_imports below and the
    // interception layer's GetProcAddress/LoadLibrary both read module.exports)
    auto& system_modules = loaded.modules;
    auto& system_maps = loaded.maps;
    auto& intercepts = loaded.intercepts;
    auto& system_sources = loaded.sources;
    // system modules: real host system images
    // at fixed high addresses, RWX, relocated by their own delta. Their
    // bytes are retained host-side for import resolution and the
    // GetProcAddress index. Absent files fail the run loudly.
    // Windows-host-only: reads System32 (x64) or SysWOW64 (x86); on other
    // hosts the loader route runs import-free samples only (imports stay
    // unresolved by design).
    // system modules come from either the synthetic module dir (
    // portable - deterministic stub bodies + frozen export tables) or, on
    // Windows hosts, the real host DLLs. Without either, imports resolve to
    // nothing by design.
    const auto& bases = mode == GuestMode::kX64 ? kBases64 : kBases86;
    // one resident module: map its bytes at the fixed base, relocate by the
    // base delta, and index the exports (resolve_imports below and the
    // interception layer's GetProcAddress/LoadLibrary both read module.exports)
    const auto load_system_module =
        [&](const std::filesystem::path& dll_path, std::string_view folded_name,
            std::uint64_t fixed_base) -> std::expected<void, RebuildFailure> {
        std::ifstream dll_in(dll_path, std::ios::binary);
        if (!dll_in) {
            return std::unexpected(failure(RebuildError::kIoFailure));
        }
        std::vector<std::uint8_t> dll_bytes{std::istreambuf_iterator<char>(dll_in),
                                            std::istreambuf_iterator<char>()};
        auto module_info = loader::parse_pe(dll_bytes);
        if (!module_info) {
            return std::unexpected(failure(RebuildError::kBadSnapshot));
        }
        auto module_image = loader::build_image(dll_bytes, *module_info);
        if (!module_image) {
            return std::unexpected(failure(RebuildError::kBadSnapshot));
        }
        const auto delta = fixed_base - module_info->image_base;
        if (delta != 0) {
            // the strict relocation applier returns early on an unsupported
            // entry after applying earlier fixups - a discarded result would
            // map a half-relocated image, so a rejection is a named failure.
            if (const auto relocated =
                    loader::apply_relocations(*module_image, *module_info, delta);
                !relocated.has_value()) {
                return std::unexpected(
                    failure(RebuildError::kBadSnapshot,
                            std::format("{}: relocation directory unusable on a moved image",
                                        folded_name)));
            }
        }
        loader::LoadedModule loaded;
        loaded.base = fixed_base;
        loaded.image = std::move(*module_image);
        std::memcpy(loaded.name.data(), folded_name.data(), folded_name.size());
        static_cast<void>(loader::index_exports(loaded));
        system_sources.emplace_back(std::string(folded_name), synthetic_module_dir.empty()
                                                                  ? SystemModuleSource::kHostSystem
                                                                  : SystemModuleSource::kSynthetic);
        system_modules.push_back(std::move(loaded));
        system_maps.emplace_back(fixed_base, system_modules.back().image);
        return {};
    };
    for (std::size_t i = 0; i < std::size(kSystemModules); ++i) {
        const auto& spec = kSystemModules[i];
        // synthetic system modules take precedence: deterministic
        // stub bodies + frozen export tables replace the host's real DLLs
        std::filesystem::path dll_path;
        if (!synthetic_module_dir.empty()) {
            dll_path = synthetic_module_path(synthetic_module_dir, spec.folded_name, mode);
        } else {
#ifdef _WIN32
            char system_root[MAX_PATH] = {};
            const auto len = mode == GuestMode::kX86
                                 ? GetSystemWow64DirectoryA(system_root, sizeof system_root)
                                 : GetSystemDirectoryA(system_root, sizeof system_root);
            if (len == 0) {
                return std::unexpected(failure(RebuildError::kIoFailure));
            }
            dll_path = std::filesystem::path(system_root) / spec.file_name;
#else
            continue; // non-Windows host without synth dir: no system modules
#endif
        }
        // Tier 2 fail-soft: the synthetic route has no frozen advapi32
        // manifest yet - a missing module file there is a skip, not a run
        // failure (the route simply runs without that module and its
        // interception surface). The real-DLL route keeps its loud failure.
        // The error_code overload, not the throwing one: an engine frame
        // reports a probe failure through this same skip channel instead of
        // letting a filesystem error escape as an exception (see the no-throw
        // discipline in the root CMakeLists). A probe that fails for a reason
        // other than "absent" is indistinguishable here and takes the same
        // branch - the module stays unloaded either way.
        std::error_code probe_ec;
        const bool present = std::filesystem::exists(dll_path, probe_ec);
        if (!synthetic_module_dir.empty() && (!present || probe_ec)) {
            continue;
        }
        auto loaded_module = load_system_module(dll_path, spec.folded_name, bases[i]);
        if (!loaded_module) {
            return std::unexpected(loaded_module.error());
        }
    }

    // additional synthetic modules (the CRT / vcruntime sets): the packed
    // corpus's unpack stubs LoadLibraryA them at runtime, and their exports
    // answer both import resolution and the interception layer. Resident
    // beside the core trio at extended fixed bases, sorted-name order for
    // determinism.
    if (!synthetic_module_dir.empty()) {
        std::error_code dir_ec;
        if (!std::filesystem::is_directory(synthetic_module_dir, dir_ec) || dir_ec) {
            return std::unexpected(failure(RebuildError::kIoFailure));
        }
        const std::string suffix = mode == GuestMode::kX86 ? ".x86.dll" : ".x64.dll";
        auto plan = plan_synthetic_directory(mode, synthetic_module_dir);
        for (std::size_t i = 0; i < plan.extras.size(); ++i) {
            auto stem = plan.extras[i].filename().string();
            stem.resize(stem.size() - suffix.size());
            const auto folded = stem + ".dll";
            auto loaded_module =
                load_system_module(plan.extras[i], folded, extra_module_base(mode, i));
            if (!loaded_module) {
                return std::unexpected(loaded_module.error());
            }
        }
    }

    // Base distinctness gate: a duplicated base would double-map in
    // unicorn and die as a setup failure far from the cause. The fixed-slot
    // planner makes collisions structurally impossible (the reserved pair
    // sits off the ladder); this guard turns a future planner regression
    // into a named construction failure at the source.
    for (std::size_t i = 0; i < system_modules.size(); ++i) {
        for (std::size_t j = i + 1; j < system_modules.size(); ++j) {
            if (system_modules[i].base == system_modules[j].base) {
                return std::unexpected(failure(
                    RebuildError::kBadSnapshot,
                    std::format("synthetic module base collision: {} and {} both plan at 0x{:x}",
                                std::string_view(system_modules[i].name.data()),
                                std::string_view(system_modules[j].name.data()),
                                system_modules[i].base)));
            }
        }
    }

    // resolve the sample's imports against the system modules (sample bytes
    // are host-side here, so IAT fixups land before the mapping)
    std::vector<loader::UnresolvedImport> unresolved_imports;
    const auto fixups = loader::resolve_imports(image, system_modules, &unresolved_imports);
    // intercepted-API bookkeeping: a resolved import whose final name is in
    // the intercept set hooks that function entry (VA + stable handler id)
    if (fixups.has_value()) {
        register_import_intercepts(*fixups, system_modules, intercepts);
    }
    return loaded;
}

// Opens the unicorn instance and builds the loader route's address space:
// the NULL guard, the sample image (write-protected for the fault-based
// dirty tracking), KUSER (host-backed: the clock publishes through the
// returned buffer), the deterministic stack/heap/env regions, the
// x86 GDT page, then the resident module bytes and the sample itself,
// and the KUSER semantic fields.
std::expected<UnicornEngine, RebuildFailure>
map_loader_address_space(const GuestMode mode, const std::uint64_t base,
                         const std::uint64_t image_size, const std::vector<std::uint8_t>& image,
                         const LoadedSystemModules& loaded, KuserHostPage& out_kuser_page)
{
    const auto& layout = layout_for(mode);
    const auto& system_maps = loaded.maps;

    uc_engine* handle = nullptr;
    const auto uc_mode_selected = mode == GuestMode::kX86 ? UC_MODE_32 : UC_MODE_64;
    if (uc_open(UC_ARCH_X86, uc_mode_selected, &handle) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    UnicornEngine unicorn{handle};

    out_kuser_page = allocate_kuser_page();
    if (out_kuser_page == nullptr) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }

    const auto image_span = static_cast<std::size_t>(image_size);
    // Fault-based dirty tracking: the
    // guest-writable loader regions map without write permission - the
    // write-prot hook re-grants it page by page on the guest's first write,
    // so the dump ledger sees exactly the pages the sample touched.
    constexpr auto kNoWrite = static_cast<std::uint32_t>(UC_PROT_READ | UC_PROT_EXEC);
    if (uc_mem_map(unicorn.get(), 0, kLoaderNullBytes, UC_PROT_NONE) != UC_ERR_OK ||
        uc_mem_map(unicorn.get(), base, image_span, kNoWrite) != UC_ERR_OK ||
        uc_mem_map_ptr(unicorn.get(), kLoaderKUser, kPageBytes, UC_PROT_READ,
                       out_kuser_page.get()) != UC_ERR_OK ||
        uc_mem_map(unicorn.get(), layout.stack_base, layout.stack_size, kNoWrite) != UC_ERR_OK ||
        uc_mem_map(unicorn.get(), layout.heap_base, layout.heap_size, kNoWrite) != UC_ERR_OK ||
        uc_mem_map(unicorn.get(), layout.env_base, layout.env_block_size, kNoWrite) != UC_ERR_OK ||
        (mode == GuestMode::kX86 &&
         uc_mem_map(unicorn.get(), kX86GdtBase, kX86GdtSize, UC_PROT_ALL) != UC_ERR_OK)) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    // system module images land at their fixed bases:
    // relocated host-side above, written guest-side RWX
    for (const auto& [map_base, map_bytes] : system_maps) {
        if (uc_mem_map(unicorn.get(), map_base, map_bytes.size(), UC_PROT_ALL) != UC_ERR_OK ||
            uc_mem_write(unicorn.get(), map_base, map_bytes.data(), map_bytes.size()) !=
                UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
    }
    if (uc_mem_write(unicorn.get(), base, image.data(), image.size()) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    return unicorn;
}

// Seeds the fidelity-mode ntdll runtime globals: the process-init gate
// and the inverted function table over the resident module set plus the
// sample, version-pinned to the Windows 11 ntdll. Engine dispatch never
// consumes these - the seeding only wires up in fidelity mode.
std::expected<void, RebuildFailure>
seed_ntdll_ifnt(UnicornEngine& unicorn, const GuestMode mode, const bool fidelity_seams,
                const LoadedSystemModules& loaded, const std::vector<std::uint8_t>& image,
                const std::uint64_t base, const std::uint64_t image_size)
{
    const auto& system_modules = loaded.modules;

    // ntdll runtime globals: the disk image carries
    // pre-init process state that LdrpInitialize would fill. x64 SEH
    // dispatch needs two of those globals. The process-init gate at
    // +0x1d23c8: RtlLookupFunctionEntry only consults the inverted
    // function table when it reads 3 there, and its fallback otherwise
    // (NtQueryVirtualMemory probing) cannot produce a working unwind. The
    // inverted function table itself: DWORD count at +0x1e7430, DWORD
    // max-count at +0x1e7438, then 24-byte entries at +0x1e7440
    // ({exception directory, image base, size of image, directory size}).
    // Entry 0 is ntdll's own descriptor (excluded from the reader's binary
    // search, which instead matches it against the dedicated descriptor
    // globals); entries 1.. are searched by image base and must be sorted.
    // RVAs verified against the Windows 11 ntdll this host ships; a much
    // smaller ntdll skips the seeding and stays on the fallback path.
    // The seeding is a Windows-fidelity seam (exception dispatch via
    // real ntdll); the engine-side dispatcher never consumes it, so it only
    // wires up in fidelity mode.
    if (fidelity_seams && mode == GuestMode::kX64 && image.size() > 0x1000) {
        constexpr std::uint64_t kInitGateRva = 0x1d23c8;
        constexpr std::uint64_t kIfntCountRva = 0x1e7430;
        constexpr std::uint64_t kIfntEntriesRva = 0x1e7440;
        const auto exception_directory =
            [](const std::vector<std::uint8_t>& img) -> std::pair<std::uint32_t, std::uint32_t> {
            if (img.size() < 0x200) {
                return {};
            }
            std::uint32_t e_lfanew = 0;
            std::memcpy(&e_lfanew, img.data() + 0x3c, sizeof e_lfanew);
            if (e_lfanew + 0xa8 > img.size() ||
                std::memcmp(img.data() + e_lfanew, "PE\0\0", 4) != 0) {
                return {};
            }
            std::uint16_t magic = 0;
            std::memcpy(&magic, img.data() + e_lfanew + 0x18, sizeof magic);
            const auto dir_rva =
                magic == 0x20b ? e_lfanew + 0x18 + 0x70 + 0x18 : e_lfanew + 0x18 + 0x60 + 0x18;
            std::pair<std::uint32_t, std::uint32_t> out{};
            std::memcpy(&out.first, img.data() + dir_rva, sizeof out.first);
            std::memcpy(&out.second, img.data() + dir_rva + 4, sizeof out.second);
            return out;
        };
        const auto ntdll = std::find_if(system_modules.begin(), system_modules.end(),
                                        [](const loader::LoadedModule& m) {
                                            return std::string_view(m.name.data()) == "ntdll.dll";
                                        });
        if (ntdll != system_modules.end() && ntdll->image.size() > kIfntEntriesRva + 0x100) {
            struct IfntEntry {
                std::uint64_t directory;
                std::uint64_t image_base;
                std::uint32_t size_of_image;
                std::uint32_t directory_size;
            };
            std::vector<IfntEntry> entries;
            for (const auto& system : system_modules) {
                const auto dir = exception_directory(system.image);
                entries.push_back({system.base + dir.first, system.base,
                                   static_cast<std::uint32_t>(system.image.size()), dir.second});
            }
            const auto sample_dir = exception_directory(image);
            entries.push_back({base + sample_dir.first, base,
                               static_cast<std::uint32_t>(image_size), sample_dir.second});
            // entry 0 must be ntdll's own descriptor: the reader excludes it
            // from the search and matches ControlPc against it via the
            // descriptor globals; the rest are binary-searched by image base
            const auto ntdll_idx = std::find_if(entries.begin(), entries.end(),
                                                [ntdll_base = ntdll->base](const IfntEntry& e) {
                                                    return e.image_base == ntdll_base;
                                                }) -
                                   entries.begin();
            std::swap(entries[0], entries[ntdll_idx]);
            std::sort(
                entries.begin() + 1, entries.end(),
                [](const IfntEntry& a, const IfntEntry& b) { return a.image_base < b.image_base; });
            const std::uint32_t gate = 3;
            const std::uint32_t count = static_cast<std::uint32_t>(entries.size());
            const std::uint32_t max_count = 0xa;
            std::vector<std::uint8_t> table(0x10 + entries.size() * sizeof(IfntEntry), 0);
            std::memcpy(table.data(), &count, sizeof count);
            std::memcpy(table.data() + 8, &max_count, sizeof max_count);
            std::memcpy(table.data() + 0x10, entries.data(), entries.size() * sizeof(IfntEntry));
            if (uc_mem_write(unicorn.get(), ntdll->base + kInitGateRva, &gate, sizeof gate) !=
                    UC_ERR_OK ||
                uc_mem_write(unicorn.get(), ntdll->base + kIfntCountRva, table.data(),
                             table.size()) != UC_ERR_OK) {
                return std::unexpected(failure(RebuildError::kUnicornFailure));
            }
        }
    }
    return {};
}

// Builds the loader route's world bookkeeping: the export index feeding
// GetProcAddress/LoadLibrary, the module images and region records for
// behavior attribution (ascending-base order for the binary-searching
// readers), and the deterministic TEB/PEB/Ldr environment block.
std::expected<LoaderWorld, RebuildFailure>
build_loader_world(UnicornEngine& unicorn, const GuestMode mode, const LoadedSystemModules& loaded,
                   const std::vector<std::uint8_t>& image, const std::uint64_t base,
                   const std::uint64_t image_size, std::uint8_t* kuser_page,
                   const std::string_view arrival_name)
{
    LoaderWorld world;
    auto& loader_exports = world.exports;
    auto& images = world.images;
    auto& regions = world.regions;
    const auto& layout = layout_for(mode);
    const auto& system_modules = loaded.modules;

    // KUSER_SHARED_DATA semantic fields: fixed deterministic values. The
    // page is the host-backed mapping (always present on this route) - the
    // seed lands in the buffer the clock publishes through.
    {
        std::vector<std::uint8_t> kuser(0x1000, 0);
        loader::fill_kuser_shared_data(kuser);
        if (kuser_page != nullptr) {
            std::memcpy(kuser_page, kuser.data(), kuser.size());
        } else {
            uc_mem_write(unicorn.get(), kLoaderKUser, kuser.data(), kuser.size());
        }
    }

    // loader tables: the exports indexed at load time feed the
    // interception layer's GetProcAddress/LoadLibrary lookups. Forwarder
    // entries resolve through the resident set to their final callable VA —
    // a host calling GetProcAddress must never receive a string RVA as
    // code. Synthetic modules carry no forwarders; real directory modules
    // (real export tables) do.
    loader::ApiSetContext export_ctx;
    if (!loaded.apiset_file_bytes.empty()) {
        export_ctx.mode = loader::ApiSetContext::Mode::kDirectoryMap;
        export_ctx.directory_map = &loaded.api_set_map;
    }
    for (const auto& system : system_modules) {
        for (const auto& [name, va] : system.exports) {
            static_cast<void>(va);
            const auto resolved =
                loader::resolve_export(system_modules, std::string_view(system.name.data()), name,
                                       export_ctx, std::string_view(system.name.data()));
            if (resolved.ok) {
                loader_exports.push_back({system.base, resolved.va, name});
            }
        }
    }

    // regions + attribution: the image, system modules, KUSER, stack, heap
    // and the environment block; the loader sample joins as its own module so
    // behavior attribution and monitored windows work unchanged. The image
    // order IS the InLoadOrder chain order (main image first, then the
    // resident set): the replay side rebuilds its module list from the Ldr
    // walk, and the two lists must align member for member.

    mem_region::ModuleImage loader_image;
    loader_image.module.base = base;
    loader_image.module.size = image_size;
    const std::string module_name = "loader_image";
    std::copy(module_name.begin(), module_name.end(), loader_image.module.name.begin());
    loader_image.header_bytes.assign(image.begin(), image.begin() + 0x1000);
    images.push_back(loader_image);
    // the guest-visible Ldr spelling is the entry image's arrival name, not
    // the host attribution placeholder: the synthetic `loader_image` name
    // never enters a Ldr table entry
    const std::string entry_arrival{arrival_name.empty() ? std::string{module_name}
                                                         : std::string{arrival_name}};
    for (const auto& system : system_modules) {
        mem_region::ModuleImage system_image;
        system_image.module.base = system.base;
        system_image.module.size = system.image.size();
        std::memcpy(system_image.module.name.data(), system.name.data(), system.name.size());
        system_image.header_bytes.assign(system.image.begin(), system.image.begin() + 0x1000);
        images.push_back(std::move(system_image));
    }

    regions.push_back(mem_region::RegionRecord{base, image_size, 0x40, kMemImage});
    for (const auto& system : system_modules) {
        regions.push_back(
            mem_region::RegionRecord{system.base, system.image.size(), 0x40, kMemImage});
    }
    regions.push_back(mem_region::RegionRecord{kLoaderKUser, 0x1000, 0x02, kMemPrivate});
    regions.push_back(
        mem_region::RegionRecord{layout.stack_base, layout.stack_size, 0x04, kMemPrivate});
    regions.push_back(
        mem_region::RegionRecord{layout.heap_base, layout.heap_size, 0x04, kMemPrivate});
    regions.push_back(
        mem_region::RegionRecord{layout.env_base, layout.env_block_size, 0x04, kMemPrivate});
    // Region records are consumed by binary-searching readers (the write
    // ledger's find_region): canonical order is ascending by base. The
    // capture path produces sorted records; the loader build does not.
    std::sort(regions.begin(), regions.end(),
              [](const mem_region::RegionRecord& a, const mem_region::RegionRecord& b) {
                  return a.base < b.base;
              });

    // environment block: TEB/PEB/Ldr constructed from the module set;
    // x86 mode gets the 32-bit layout twin (wires build_environment_x86;
    // for now both modes use the x64 shape, which only x64 samples consume)
    std::vector<loader::EnvModule> env_modules;
    for (const auto& image_rec : images) {
        // the entry image's Ldr entry carries the arrival name; system
        // modules carry their own names (the host attribution placeholder
        // never reaches a guest-visible table)
        const bool is_entry = image_rec.module.base == base;
        env_modules.push_back(
            {image_rec.module.base, static_cast<std::uint32_t>(image_rec.module.size),
             is_entry ? entry_arrival : std::string(image_rec.module.name.data())});
    }
    // Three chains threaded per the real loader's shape (the capture
    // corpus's three-chain record, pinned in the crafted-world change
    // directory): load and memory both lead with the main image; the init
    // chain excludes it and starts at ntdll with kernelbase before
    // kernel32 - never one chain's order extrapolated onto another.
    const auto entry_index =
        static_cast<std::size_t>(std::find_if(images.begin(), images.end(),
                                              [base](const mem_region::ModuleImage& image_rec) {
                                                  return image_rec.module.base == base;
                                              }) -
                                 images.begin());
    loader::ChainOrders orders;
    for (std::size_t i = 0; i < env_modules.size(); ++i) {
        if (i != entry_index) {
            orders.init.push_back(i);
        }
    }
    // the record's init shape: ntdll first, kernelbase before kernel32,
    // every other module (none in the record) appended in member order
    const auto init_rank = [](const std::string& name) {
        if (name == "ntdll.dll") {
            return 0;
        }
        if (name == "kernelbase.dll") {
            return 1;
        }
        if (name == "kernel32.dll") {
            return 2;
        }
        return 3;
    };
    std::stable_sort(orders.init.begin(), orders.init.end(),
                     [init_rank, &env_modules](std::size_t a, std::size_t b) {
                         return init_rank(env_modules[a].name) < init_rank(env_modules[b].name);
                     });
    orders.load.push_back(entry_index);
    orders.memory.push_back(entry_index);
    for (std::size_t i = 0; i < env_modules.size(); ++i) {
        if (i != entry_index) {
            orders.load.push_back(i);
            orders.memory.push_back(i);
        }
    }
    // the TEB stack pair must describe the mapped stack exactly: the entry
    // rsp sits kLoaderStackTop-0x1000, and RtlDispatchException validates
    // the dispatch Rsp against [TEB.StackLimit, TEB.StackBase) - a declared
    // top below the real top makes every early fault look like a bad stack
    const auto stack_top = layout.stack_base + layout.stack_size;
    // Both modes consume the same three independently ordered chains: the
    // x86 directory world must not lose them to a mode branch (loader-env's
    // "PEB and the Ldr three chains" applies to x86 directories verbatim).
    const auto env_build =
        mode == GuestMode::kX86
            ? loader::build_environment_x86(layout.env_base, base, stack_top, layout.stack_base,
                                            layout.heap_base, env_modules, orders)
            : loader::build_environment(layout.env_base, base, stack_top, layout.stack_base,
                                        layout.heap_base, env_modules, orders);
    if (!env_build) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot,
                    std::format("ldr entry name '{}' exceeds the environment name buffer",
                                env_build.error().name)));
    }
    const auto& env = *env_build;
    if (uc_mem_write(unicorn.get(), layout.env_base, env.env.data(), env.env.size()) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    world.teb_va = env.teb_va;
    world.peb_va = env.peb_va;
    world.module_entry_vas = std::move(env.module_entry_vas);
    return world;
}

// x86 directory wow64 slot validation (the seed's steps 2 and 3): the whole
// 4-byte write span must lie inside the image and inside one non-executable
// section. Returns the named rejection detail, or nullopt when the slot is
// writable. Exposed (declared in loader_route.h) so the rejection shapes are
// unit-testable without a full directory.
std::optional<std::string> validate_wow64_slot(const std::vector<std::uint8_t>& image,
                                               const std::uint64_t module_base,
                                               const std::uint64_t slot_va)
{
    if (image.size() < sizeof(std::uint32_t) || slot_va < module_base ||
        slot_va - module_base > image.size() - sizeof(std::uint32_t)) {
        return std::format("wow64 transition: slot 0x{:x} + 4 bytes falls outside ntdll (base "
                           "0x{:x}, size 0x{:x})",
                           slot_va, module_base, image.size());
    }
    const auto slot_rva = slot_va - module_base;
    const auto parsed = loader::parse_pe(std::span<const std::uint8_t>(image));
    if (!parsed.has_value()) {
        return std::format("wow64 transition: ntdll.dll headers unparsable: {}",
                           loader::load_error_message(parsed.error()));
    }
    const auto span_lo = slot_rva;
    const auto span_hi = slot_rva + sizeof(std::uint32_t);
    bool contained = false;
    for (const auto& section : parsed->sections) {
        const auto lo = static_cast<std::uint64_t>(section.virtual_address);
        const auto size =
            static_cast<std::uint64_t>((std::max)(section.virtual_size, section.raw_size));
        if (size != 0 && span_lo < lo + size && span_hi > lo &&
            (section.characteristics & 0x20000000u) != 0) { // IMAGE_SCN_MEM_EXECUTE
            return std::format("wow64 transition: ntdll.dll slot RVA 0x{:x} overlaps an "
                               "executable section",
                               slot_rva);
        }
        contained |= span_lo >= lo && span_hi <= lo + size;
    }
    if (!contained) {
        return std::format(
            "wow64 transition: ntdll.dll slot RVA 0x{:x} is not inside a single section", slot_rva);
    }
    return std::nullopt;
}

// x86 only: welds the three-byte int-2E transition stub into the world and
// points both dispatch identifiers at it - the TEB fs:[0xC0] slot and the
// ntdll Wo64Transition slot - so every SysWOW64 service call lands in the
// engine's native int-2E answer. The arm is chosen by ntdll's
// SystemModuleSource, never by "is the fallback directory empty": with the
// fallback enabled the synthetic directory is non-empty but ntdll can still
// be directory-derived, and the two-choice inference would write the wrong
// slot.
std::expected<void, RebuildFailure> seed_wow64_transition(UnicornEngine& unicorn,
                                                          const GuestMode mode,
                                                          const LoadedSystemModules& loaded,
                                                          const std::uint64_t teb_va)
{
    const auto& system_modules = loaded.modules;

    if (mode != GuestMode::kX86) {
        return {};
    }
    constexpr std::uint64_t kWow64StubBase = kLoaderWow64StubBase;
    constexpr std::uint64_t kWow64TransitionTeb = 0xC0;
    static const std::array<std::uint8_t, 3> kWow64Stub{0xCD, 0x2E, 0xC3}; // int 2Eh; ret

    // Locate ntdll and its source class (index-parallel tables).
    const loader::LoadedModule* ntdll = nullptr;
    SystemModuleSource ntdll_source = SystemModuleSource::kHostSystem;
    for (std::size_t i = 0; i < system_modules.size(); ++i) {
        if (std::string_view(system_modules[i].name.data()) == "ntdll.dll") {
            ntdll = &system_modules[i];
            if (i < loaded.sources.size()) {
                ntdll_source = loaded.sources[i].second;
            }
            break;
        }
    }

    const auto map_and_write_stub = [&](const bool write_teb,
                                        const std::uint32_t protection =
                                            UC_PROT_ALL) -> std::expected<void, RebuildFailure> {
        if (uc_mem_map(unicorn.get(), kWow64StubBase, kLoaderWow64StubPageBytes, protection) !=
                UC_ERR_OK ||
            uc_mem_write(unicorn.get(), kWow64StubBase, kWow64Stub.data(), kWow64Stub.size()) !=
                UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
        if (write_teb) {
            const auto stub = static_cast<std::uint32_t>(kWow64StubBase);
            if (uc_mem_write(unicorn.get(), teb_va + kWow64TransitionTeb, &stub, sizeof stub) !=
                UC_ERR_OK) {
                return std::unexpected(failure(RebuildError::kUnicornFailure));
            }
        }
        return {};
    };

    switch (ntdll_source) {
    case SystemModuleSource::kHostSystem: {
        // Loader route against the host SysWOW64 ntdll: the version-pinned
        // slot RVA. The pin write and the TEB pointer write are coupled to the
        // slot guard, exactly as before this change (a missing slot keeps the
        // FS-shape-only coverage the host leg always had).
        constexpr std::uint64_t kRealWow64TransitionRva = 0x13B014;
        if (ntdll != nullptr && ntdll->image.size() > kRealWow64TransitionRva + 4) {
            if (const auto stub = map_and_write_stub(/*write_teb=*/true); !stub.has_value()) {
                return stub;
            }
            const auto stub = static_cast<std::uint32_t>(kWow64StubBase);
            if (uc_mem_write(unicorn.get(), ntdll->base + kRealWow64TransitionRva, &stub,
                             sizeof stub) != UC_ERR_OK) {
                return std::unexpected(failure(RebuildError::kUnicornFailure));
            }
        } else {
            if (const auto stub = map_and_write_stub(/*write_teb=*/false); !stub.has_value()) {
                return stub;
            }
        }
        return {};
    }
    case SystemModuleSource::kSynthetic: {
        // Frozen synthetic ntdll: the welded slot RVA, coupled to the guard
        // exactly as before.
        constexpr std::uint64_t kSynthWow64TransitionRva = 0x41000;
        if (ntdll != nullptr && ntdll->image.size() > kSynthWow64TransitionRva + 4) {
            if (const auto stub = map_and_write_stub(/*write_teb=*/true); !stub.has_value()) {
                return stub;
            }
            const auto stub = static_cast<std::uint32_t>(kWow64StubBase);
            if (uc_mem_write(unicorn.get(), ntdll->base + kSynthWow64TransitionRva, &stub,
                             sizeof stub) != UC_ERR_OK) {
                return std::unexpected(failure(RebuildError::kUnicornFailure));
            }
        } else {
            if (const auto stub = map_and_write_stub(/*write_teb=*/false); !stub.has_value()) {
                return stub;
            }
        }
        return {};
    }
    case SystemModuleSource::kDirectoryDerived:
    case SystemModuleSource::kDirectoryRealBytes:
    case SystemModuleSource::kFallbackSynthetic:
        break;
    }

    // Directory arm: resolve ntdll!Wow64Transition by NAME against ntdll's
    // own EAT (never a resident-set wide search: wow64 kernel32/kernelbase
    // also export a same-named DATA symbol). First parse, then seed: the
    // slot must resolve and pass the validation chain before the page is
    // mapped or anything is written.
    if (ntdll == nullptr) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot, "wow64 transition: ntdll is not resident"));
    }
    const auto slot_va = syscalls::resolve_export(unicorn.get(), ntdll->base, "Wow64Transition");
    if (!slot_va.has_value()) {
        return std::unexpected(failure(
            RebuildError::kBadSnapshot,
            std::format("wow64 transition: ntdll.dll!Wow64Transition does not resolve (module base "
                        "0x{:x})",
                        ntdll->base)));
    }
    // (2) the whole 4-byte write span lies inside the ntdll image, and
    // (3) it sits in one non-executable section. Extracted so the three
    // rejection shapes are unit-testable without a full directory.
    if (const auto verdict = validate_wow64_slot(ntdll->image, ntdll->base, *slot_va);
        verdict.has_value()) {
        return std::unexpected(failure(RebuildError::kBadSnapshot, *verdict));
    }

    // Passed the chain: map the page, write the stub bytes, and point both
    // identifiers at it (the directory arm always writes TEB+0xC0).
    if (const auto stub = map_and_write_stub(/*write_teb=*/true, UC_PROT_READ | UC_PROT_EXEC);
        !stub.has_value()) {
        return stub;
    }
    const auto stub_pointer = static_cast<std::uint32_t>(kWow64StubBase);
    if (uc_mem_write(unicorn.get(), *slot_va, &stub_pointer, sizeof stub_pointer) != UC_ERR_OK) {
        return std::unexpected(failure(RebuildError::kUnicornFailure));
    }
    return {};
}

std::expected<PreparedGuest, RebuildFailure>
prepare_pe_file(const std::filesystem::path& path, bool fidelity_seams,
                const std::filesystem::path& synthetic_module_dir,
                const std::filesystem::path& system_modules_dir, const bool system_modules_fallback,
                const std::string_view arrival_name,
                const std::span<const std::uint8_t> closure_root,
                const std::string_view closure_root_name)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::unexpected(failure(RebuildError::kIoFailure));
    }
    std::vector<std::uint8_t> file{std::istreambuf_iterator<char>(in),
                                   std::istreambuf_iterator<char>()};
    const auto info = loader::parse_pe(file);
    if (!info) {
        return std::unexpected(failure(RebuildError::kBadSnapshot));
    }
    const auto mode = info->bitness == loader::kBitness32 ? GuestMode::kX86 : GuestMode::kX64;
    const auto& layout = layout_for(mode);
    auto image = loader::build_image(file, *info);
    if (!image) {
        return std::unexpected(failure(RebuildError::kBadSnapshot));
    }
    // The image is remapped when its declared base cannot survive a 32-bit
    // slot (see kLoaderSampleBase); the delta repairs every relocated pointer
    // and PEB.ImageBase / metadata follow the mapped base below.
    const auto mapped_base = ((!synthetic_module_dir.empty() || !system_modules_dir.empty()) &&
                              info->image_base > 0xFFFFFFFFULL)
                                 ? kLoaderSampleBase
                                 : info->image_base;
    if (!system_modules_dir.empty() && mode == GuestMode::kX86 &&
        mapped_base + info->image_size > 0x1'0000'0000ULL) {
        return std::unexpected(failure(
            RebuildError::kBadSnapshot,
            std::format("PE32 sample image at 0x{:x} (0x{:x} bytes) exceeds the x86 address space",
                        mapped_base, info->image_size)));
    }
    const auto base_delta = mapped_base - info->image_base;
    if (const auto relocated = loader::apply_relocations(*image, *info, base_delta);
        !relocated.has_value()) {
        return std::unexpected(failure(
            RebuildError::kBadSnapshot,
            std::format("sample relocation directory unusable on a moved image (base 0x{:x})",
                        mapped_base)));
    }
    auto callbacks = loader::tls_callbacks(*image, *info, base_delta);
    if (!callbacks.has_value()) {
        callbacks = std::vector<std::uint64_t>{};
    }

    auto system_loaded =
        load_system_modules(mode, synthetic_module_dir, *image, system_modules_dir,
                            system_modules_fallback, closure_root, closure_root_name);
    if (!system_loaded.has_value()) {
        return std::unexpected(system_loaded.error());
    }
    // the directory mode's whole-interval overlap gate: modules, sample and
    // fixed regions must be pairwise disjoint, not merely distinct-based
    if (!system_modules_dir.empty()) {
        if (const auto overlap = find_directory_range_overlap(system_loaded->modules, mode,
                                                              mapped_base, info->image_size);
            overlap.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("directory-mode mapping ranges overlap: {} and {}",
                                    overlap->first, overlap->second)));
        }
    }
    auto& intercepts = system_loaded->intercepts;
    // directory-mode whitelist/trap locals: the metadata block fills them,
    // the guest handoff below consumes them
    std::vector<LoaderExportEntry> guest_stub_whitelist;
    std::vector<std::uint64_t> guest_boundary_trap_vas;
    std::map<std::uint64_t, std::tuple<std::string, std::string, std::uint32_t>>
        guest_boundary_trap_names;
    KuserHostPage kuser_page;
    auto unicorn_result = map_loader_address_space(mode, mapped_base, info->image_size, *image,
                                                   *system_loaded, kuser_page);
    if (!unicorn_result.has_value()) {
        return std::unexpected(unicorn_result.error());
    }
    UnicornEngine& unicorn = *unicorn_result;
    const auto base = mapped_base;
    if (const auto seeded = seed_ntdll_ifnt(unicorn, mode, fidelity_seams, *system_loaded, *image,
                                            mapped_base, info->image_size);
        !seeded.has_value()) {
        return std::unexpected(seeded.error());
    }
    auto world = build_loader_world(
        unicorn, mode, *system_loaded, *image, mapped_base, info->image_size, kuser_page.get(),
        arrival_name.empty() ? std::string_view{path.filename().string()} : arrival_name);
    if (!world.has_value()) {
        return std::unexpected(world.error());
    }
    const auto teb_va = world->teb_va;
    const auto peb_va = world->peb_va;
    if (const auto wow64 = seed_wow64_transition(unicorn, mode, *system_loaded, teb_va);
        !wow64.has_value()) {
        return std::unexpected(wow64.error());
    }
    // The wow64 stub page is engine infrastructure the run reaches through
    // fs:[0xC0] and the ntdll Wow64Transition slot. In directory mode the
    // page becomes an ordinary region so an x86 container is self-sufficient:
    // a replay maps the same page (the reuse predicate in x86-support's
    // "already-seeded stub page" applies idempotently). The synthetic/host
    // x86 routes keep their existing ledger treatment (no such container is
    // delivered, and their run behaviour stays byte-identical).
    if (mode == GuestMode::kX86 && !system_modules_dir.empty()) {
        world->regions.push_back(mem_region::RegionRecord{
            kLoaderWow64StubBase, static_cast<std::uint32_t>(kLoaderWow64StubPageBytes),
            0x20 /*PAGE_EXECUTE_READ*/, kMemPrivate});
        std::sort(world->regions.begin(), world->regions.end(),
                  [](const mem_region::RegionRecord& a, const mem_region::RegionRecord& b) {
                      return a.base < b.base;
                  });
    }
    // Directory mode: the versioned metadata region at its fixed base - the
    // module source table, the actual boundary dispositions, the intercept
    // registrations, the counting whitelist and the complete embedded API
    // Set map. Read-only MEM_PRIVATE region, no host paths, capacity-capped
    // at encode time. The e_res2 marker the derived ntdll carries points
    // here; the replay-side bilateral check reads both.
    if (!system_modules_dir.empty()) {
        namespace bm = boundary_metadata;
        bm::MetadataInput meta;
        // the counting whitelist (the ledger's source rules): derived compat
        // entries plus every fallback synthetic module's exports; trap
        // dispositions join the named stop points (klass 255 rows keep the
        // trap names in the record without joining the count set)
        for (const auto& [name, dispositions] : system_loaded->boundary_dispositions) {
            const auto module =
                std::find_if(system_loaded->modules.begin(), system_loaded->modules.end(),
                             [&name](const loader::LoadedModule& m) {
                                 return std::string_view(m.name.data()) == name;
                             });
            if (module == system_loaded->modules.end()) {
                continue;
            }
            for (const auto& disposition : dispositions) {
                // Every locally populated slot gets its runtime disposition on
                // this (construction) side, named or ordinal-only. The
                // counter row is name-keyed only (its version-1 encoding is
                // frozen): an ordinal-only slot's disposition rides the
                // boundary record's ordinal and is restored from there at
                // replay - see the counter restore below.
                if (disposition.kind == loader::BoundaryKind::kTrap) {
                    guest_boundary_trap_vas.push_back(module->base + disposition.body_rva);
                    guest_boundary_trap_names.emplace(
                        module->base + disposition.body_rva,
                        std::make_tuple(name, disposition.name, disposition.ordinal));
                } else if (disposition.kind == loader::BoundaryKind::kCompat) {
                    guest_stub_whitelist.push_back(
                        {module->base, module->base + disposition.body_rva, disposition.name});
                }
                if (!disposition.name.empty()) {
                    if (disposition.kind == loader::BoundaryKind::kTrap) {
                        meta.counters.push_back({name, disposition.name, 255});
                    } else if (disposition.kind == loader::BoundaryKind::kCompat) {
                        meta.counters.push_back({name, disposition.name, 0});
                    }
                }
            }
        }
        // fallback synthetic modules count under the existing synthetic rule
        // (every export); their rows re-derive at replay from the source
        // table's kFallbackSynthetic marks, so the payload stays bounded
        for (std::size_t i = 0; i < system_loaded->modules.size(); ++i) {
            if (system_loaded->sources[i].second != SystemModuleSource::kFallbackSynthetic) {
                continue;
            }
            const auto& module = system_loaded->modules[i];
            for (const auto& [export_name, va] : module.exports) {
                guest_stub_whitelist.push_back({module.base, va, export_name});
            }
        }
        meta.modules.resize(system_loaded->modules.size());
        for (std::size_t i = 0; i < system_loaded->modules.size(); ++i) {
            const auto& module = system_loaded->modules[i];
            auto& record = meta.modules[i];
            record.name = std::string(std::string_view(module.name.data()));
            record.base = module.base;
            record.size = static_cast<std::uint32_t>(module.image.size());
            record.source = static_cast<std::uint8_t>(system_loaded->sources[i].second);
            record.image_xxhash64 = system_loaded->image_hashes[i];
        }
        for (const auto& [name, dispositions] : system_loaded->boundary_dispositions) {
            const auto module =
                std::find_if(system_loaded->modules.begin(), system_loaded->modules.end(),
                             [&name](const loader::LoadedModule& m) {
                                 return std::string_view(m.name.data()) == name;
                             });
            if (module == system_loaded->modules.end()) {
                return std::unexpected(
                    failure(RebuildError::kBadSnapshot,
                            std::format("{}: boundary record lost its module", name)));
            }
            bm::BoundaryRecord record;
            record.name = name;
            record.exports.reserve(dispositions.size());
            for (const auto& disposition : dispositions) {
                record.exports.push_back({disposition.name, disposition.ordinal,
                                          static_cast<std::uint8_t>(disposition.kind),
                                          module->base + disposition.body_rva,
                                          disposition.syscall_number});
            }
            meta.boundaries.push_back(std::move(record));
        }
        meta.intercepts.reserve(system_loaded->intercepts.size());
        for (const auto& [va, id] : system_loaded->intercepts) {
            meta.intercepts.push_back({va, id});
        }
        std::sort(meta.intercepts.begin(), meta.intercepts.end(),
                  [](const bm::InterceptRecord& a, const bm::InterceptRecord& b) {
                      return a.va != b.va ? a.va < b.va : a.id < b.id;
                  });
        meta.apiset_bytes = system_loaded->apiset_file_bytes;
        meta.apiset_anchor = system_loaded->apiset_anchor;
        const auto payload = bm::encode(meta);
        if (!payload.has_value()) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("boundary metadata rejected: {} ({})",
                                    boundary_metadata::metadata_error_message(payload.error().code),
                                    payload.error().detail)));
        }
        // the region base follows the guest mode (x64 keeps the fixed
        // 4GiB-above base, x86 takes its 32-bit representable base)
        const auto metadata_base = bm::metadata_base_for(mode == GuestMode::kX86);
        if (uc_mem_map(unicorn.get(), metadata_base,
                       static_cast<std::size_t>(bm::kMetadataMaxBytes),
                       UC_PROT_READ) != UC_ERR_OK ||
            uc_mem_write(unicorn.get(), metadata_base, payload->data(), payload->size()) !=
                UC_ERR_OK) {
            return std::unexpected(failure(RebuildError::kUnicornFailure));
        }
        world->regions.push_back(mem_region::RegionRecord{
            metadata_base, static_cast<std::uint32_t>(bm::kMetadataMaxBytes), 0x02, kMemPrivate});
        // the region readers binary-search; the metadata record joins sorted
        std::sort(world->regions.begin(), world->regions.end(),
                  [](const mem_region::RegionRecord& a, const mem_region::RegionRecord& b) {
                      return a.base < b.base;
                  });
    }
    snapshot::Metadata metadata;
    metadata.entry_address = base + info->entry_rva;
    metadata.image_base = base;
    metadata.teb_address = teb_va;
    metadata.peb_address = peb_va;
    // The entry's original bytes are copied out of the image; an entry RVA
    // outside the image (or too close to its end to hold the 16-byte span)
    // must be a named bad-image rejection, never an out-of-bounds host read.
    if (static_cast<std::uint64_t>(info->entry_rva) + metadata.original_entry_bytes.size() >
        image->size()) {
        return std::unexpected(failure(
            RebuildError::kBadSnapshot,
            std::format("entry RVA 0x{:x} + {} bytes exceeds the image ({} bytes)", info->entry_rva,
                        metadata.original_entry_bytes.size(), image->size())));
    }
    const auto entry_offset = static_cast<std::size_t>(info->entry_rva);
    std::memcpy(metadata.original_entry_bytes.data(), image->data() + entry_offset,
                metadata.original_entry_bytes.size());

    // registers: natural entry state - zeroed GPRs, stack from the reserved
    // region, RIP written by the run start; GS_BASE points at the TEB
    const snapshot::Registers registers{}; // natural entry state: zeroed GPRs
    if (const auto written = write_registers(unicorn, registers, metadata, mode); !written) {
        return std::unexpected(written.error());
    }
    const std::uint64_t rsp = layout.stack_base + layout.stack_size - 0x1000;
    uc_reg_write(unicorn.get(), gpr_register_for(mode, 4), &rsp);

    std::vector<mem_region::ModuleRecord> loader_modules;
    for (const auto& image_rec : world->images) {
        loader_modules.push_back(image_rec.module);
    }

    PreparedGuest guest{std::move(unicorn),
                        mode,
                        std::move(metadata),
                        mem_region::MemRegionMap{world->images, world->regions},
                        std::move(world->images),
                        std::move(world->regions),
                        std::move(*callbacks),
                        std::move(loader_modules),
                        std::move(world->exports),
                        std::move(intercepts),
                        std::move(world->module_entry_vas)};
    guest.loader_route = true; // synthetic Ldr: LdrLoadDll misses stay answered
    // The loader route's stub page is the fixed one (the synthetic modules
    // bake base+0x30 into an immediate), always mapped by the engine.
    if (mode == GuestMode::kX86) {
        guest.wow64_stub_page = Wow64StubPage{kLoaderWow64StubBase, true};
    }
    // directory-mode world facts: empty in the synthetic/host routes
    guest.directory_mode = !system_modules_dir.empty();
    guest.kuser_host_page = std::move(kuser_page);
    // Process-attach list (direct route): the entries collected while the
    // real directory modules loaded. The sample is never an initialiser -
    // it is this run's entry.
    guest.dll_init_entries.clear();
    for (const auto& entry : system_loaded->dll_init_entries) {
        if (entry.module_base == guest.metadata.image_base) {
            continue;
        }
        guest.dll_init_entries.push_back(entry);
    }
    std::stable_sort(guest.dll_init_entries.begin(), guest.dll_init_entries.end(),
                     [](const DllInitEntry& a, const DllInitEntry& b) { return a.rank < b.rank; });
    guest.module_sources = std::move(system_loaded->sources);
    guest.boundary_rules = std::move(system_loaded->boundary_rules);
    guest.api_set_map = std::move(system_loaded->api_set_map);
    guest.stub_whitelist = std::move(guest_stub_whitelist);
    guest.boundary_trap_vas = std::move(guest_boundary_trap_vas);
    guest.boundary_trap_names = std::move(guest_boundary_trap_names);
    return guest;
}

std::expected<PreparedGuest, RebuildFailure> prepare_guest(const std::filesystem::path& path,
                                                           const bool execution_prep)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::unexpected(failure(RebuildError::kIoFailure));
    }
    return prepare_guest_stream(in, execution_prep);
}

namespace {

std::uint64_t read_u64(uc_engine* const uc, const std::uint64_t address)
{
    std::uint64_t value = 0;
    static_cast<void>(uc_mem_read(uc, address, &value, sizeof value));
    return value;
}

std::uint32_t read_u32(uc_engine* const uc, const std::uint64_t address)
{
    std::uint32_t value = 0;
    static_cast<void>(uc_mem_read(uc, address, &value, sizeof value));
    return value;
}

// Walks PEB->Ldr.InLoadOrderModuleList and records (DllBase, entry VA) in
// chain order. The environment layout puts the entry base on the
// InLoadOrderLinks node itself (env.cpp), so the node address is the handle
// LdrLoadDll hands out.
std::vector<std::pair<std::uint64_t, std::uint64_t>>
read_ldr_entries(uc_engine* const uc, const snapshot::Metadata& metadata, const GuestMode mode)
{
    std::vector<std::pair<std::uint64_t, std::uint64_t>> entries;
    const auto peb = metadata.peb_address;
    if (peb == 0) {
        return entries;
    }
    constexpr std::size_t kMaxWalk = mem_region::kMaxModuleImages;
    if (mode == GuestMode::kX86) {
        const auto ldr = static_cast<std::uint64_t>(read_u32(uc, peb + 0x0C));
        if (ldr == 0) {
            return entries;
        }
        const auto head = ldr + 0x0C;
        auto node = static_cast<std::uint64_t>(read_u32(uc, head));
        for (std::size_t i = 0; i < kMaxWalk && node != 0 && node != head; ++i) {
            const auto base = static_cast<std::uint64_t>(read_u32(uc, node + 0x18));
            entries.emplace_back(base, node);
            node = static_cast<std::uint64_t>(read_u32(uc, node));
        }
        return entries;
    }
    const auto ldr = read_u64(uc, peb + 0x18);
    if (ldr == 0) {
        return entries;
    }
    const auto head = ldr + 0x10;
    auto node = read_u64(uc, head);
    for (std::size_t i = 0; i < kMaxWalk && node != 0 && node != head; ++i) {
        const auto base = read_u64(uc, node + 0x30);
        entries.emplace_back(base, node);
        node = read_u64(uc, node);
    }
    return entries;
}

// Reads the sample image's TLS callback array from guest memory: PE data
// directory 9 -> IMAGE_TLS_DIRECTORY.AddressOfCallBacks -> NUL-terminated
// array of absolute VAs (the loader applied relocations before mapping). The
// directory variant follows the image's optional-header magic: PE32+ has
// 8-byte fields (data directories at optional+0x70, callbacks at +0x18,
// 8-byte entries) and PE32 has 4-byte fields (directories at optional+0x60,
// callbacks at +0x0C, 4-byte entries).
std::vector<std::uint64_t> read_tls_callbacks(uc_engine* const uc, const std::uint64_t image_base)
{
    std::vector<std::uint64_t> callbacks;
    std::array<std::uint8_t, 0x1000> headers{};
    if (uc_mem_read(uc, image_base, headers.data(), headers.size()) != UC_ERR_OK) {
        return callbacks;
    }
    const auto read16 = [&](const std::size_t at) {
        return static_cast<std::uint16_t>(headers[at] | (headers[at + 1] << 8));
    };
    const auto read32 = [&](const std::size_t at) {
        return static_cast<std::uint32_t>(headers[at]) |
               (static_cast<std::uint32_t>(headers[at + 1]) << 8) |
               (static_cast<std::uint32_t>(headers[at + 2]) << 16) |
               (static_cast<std::uint32_t>(headers[at + 3]) << 24);
    };
    if (read16(0) != 0x5A4D) {
        return callbacks;
    }
    const auto pe = static_cast<std::size_t>(read32(0x3C));
    if (pe + 24 > headers.size() || read32(pe) != 0x00004550) {
        return callbacks;
    }
    const auto magic = read16(pe + 24);
    const bool pe32plus = magic == 0x20B;
    if (!pe32plus && magic != 0x10B) {
        return callbacks;
    }
    const auto optional = pe + 24;
    const auto dir_base = optional + (pe32plus ? 0x70U : 0x60U);
    const auto tls_rva = read32(dir_base + 9 * 8);
    if (tls_rva == 0) {
        return callbacks;
    }
    const auto directory = image_base + tls_rva;
    const std::uint64_t callbacks_va =
        pe32plus ? read_u64(uc, directory + 0x18) : read_u32(uc, directory + 0x0C);
    if (callbacks_va == 0) {
        return callbacks;
    }
    constexpr std::size_t kMaxCallbacks = 64;
    const std::size_t stride = pe32plus ? sizeof(std::uint64_t) : sizeof(std::uint32_t);
    for (std::size_t i = 0; i < kMaxCallbacks; ++i) {
        const std::uint64_t callback = pe32plus ? read_u64(uc, callbacks_va + i * stride)
                                                : read_u32(uc, callbacks_va + i * stride);
        if (callback == 0) {
            break;
        }
        callbacks.push_back(callback);
    }
    return callbacks;
}

} // namespace

std::optional<std::pair<std::string, std::string>>
find_directory_range_overlap(const std::span<const loader::LoadedModule> modules,
                             const GuestMode mode, const std::uint64_t sample_base,
                             const std::uint64_t sample_size)
{
    // every interval the constructed world maps, whole-range: the resident
    // modules, the sample image, and the fixed environment regions (the
    // allocator bump range covers the run-time trampoline/allocations)
    struct Interval {
        std::uint64_t lo;
        std::uint64_t hi; // exclusive
        std::string name;
    };
    std::vector<Interval> intervals;
    intervals.reserve(modules.size() + 8);
    for (const auto& module : modules) {
        intervals.push_back({module.base, module.base + module.image.size(),
                             std::string(std::string_view(module.name.data()))});
    }
    intervals.push_back({sample_base, sample_base + sample_size, "<sample image>"});
    // the metadata region's base follows the guest mode; the x86 layout
    // interval table below carries the same mode
    const auto metadata_base = boundary_metadata::metadata_base_for(mode == GuestMode::kX86);
    intervals.push_back({metadata_base, metadata_base + boundary_metadata::kMetadataMaxBytes,
                         "<boundary metadata>"});
    intervals.push_back({0, kLoaderNullBytes, "<null range>"});
    intervals.push_back({kLoaderKUser, kLoaderKUser + 0x1000, "<kuser>"});
    const auto& layout = layout_for(mode);
    intervals.push_back({layout.stack_base, layout.stack_base + layout.stack_size, "<stack>"});
    intervals.push_back({layout.heap_base, layout.heap_base + layout.heap_size, "<heap>"});
    intervals.push_back(
        {layout.env_base, layout.env_base + layout.env_block_size, "<environment>"});
    // the allocator's construction-time reservation: the SEH trampoline page
    // block the run maps first (the bump range grows at run time, and the
    // fixed heap/environment sit inside the nominal range)
    intervals.push_back({layout.alloc_base, layout.alloc_base + 0x21000, "<alloc range>"});
    if (mode == GuestMode::kX86) {
        intervals.push_back({kX86GdtBase, kX86GdtBase + kX86GdtSize, "<gdt>"});
        intervals.push_back({kLoaderWow64StubBase, kLoaderWow64StubBase + 0x1000, "<wow64 stub>"});
    }
    // zero-size intervals claim nothing and cannot overlap
    intervals.erase(std::remove_if(intervals.begin(), intervals.end(),
                                   [](const Interval& i) { return i.hi <= i.lo; }),
                    intervals.end());
    std::sort(intervals.begin(), intervals.end(),
              [](const Interval& a, const Interval& b) { return a.lo < b.lo; });
    for (std::size_t i = 1; i < intervals.size(); ++i) {
        if (intervals[i].lo < intervals[i - 1].hi) {
            return std::make_pair(intervals[i - 1].name, intervals[i].name);
        }
    }
    return std::nullopt;
}

std::expected<std::optional<boundary_metadata::MetadataInput>, RebuildFailure>
inspect_replay_metadata(const std::vector<snapshot::Region>& regions, const std::uint32_t bitness)
{
    namespace bm = boundary_metadata;
    const bool x86 = bitness == snapshot::kBitness32;
    const auto metadata_base = bm::metadata_base_for(x86);
    const auto derived_ntdll_base = (x86 ? kBases86 : kBases64)[0];
    // side one: a content-present region at the mode's base (any). A legacy
    // snapshot may map ordinary bytes there (the x86 base is a 32-bit address
    // a real process could occupy); whether it is the metadata side is decided
    // below together with the marker side, so a corrupted-magic payload next
    // to a real marker still decodes and names its magic defect rather than
    // reading as "region missing".
    const snapshot::Region* base_region = nullptr;
    for (const auto& region : regions) {
        if (region.header.base_address == metadata_base &&
            region.header.content == snapshot::kContentPresent && !region.content.empty()) {
            base_region = &region;
            break;
        }
    }
    // side two: the derived ntdll's e_res2 marker (the directory world maps
    // its boundary ntdll at the mode's first reserved base)
    std::optional<std::uint64_t> marker_va;
    bool marker_side_present = false;
    for (const auto& region : regions) {
        if (region.header.base_address != derived_ntdll_base ||
            region.header.content != snapshot::kContentPresent || region.content.size() < 0x1000) {
            continue;
        }
        auto marked = bm::read_marker(std::span<const std::uint8_t>(region.content.data(), 0x1000));
        if (marked.has_value()) {
            // a value: the marked ntdll; nullopt: checked, unmarked image
            if (marked->has_value()) {
                marker_side_present = true;
                marker_va = **marked;
            }
        } else if (marked.error().code != bm::MetadataError::kBadMarker) {
            return std::unexpected(
                failure(RebuildError::kBadSnapshot,
                        std::format("replay mode marker rejected: {} ({})",
                                    bm::metadata_error_message(marked.error().code),
                                    marked.error().detail)));
        }
        break; // one region carries the ntdll's first page
    }
    const bool magic_present =
        base_region != nullptr && bm::has_payload_magic(base_region->content);
    // The metadata side is a claim only when its magic is present, OR the
    // marker side is present (a magic defect beside a real marker is a damaged
    // container to decode and reject by name, not a legacy snapshot).
    const snapshot::Region* meta_region =
        (magic_present || marker_side_present) ? base_region : nullptr;
    if (meta_region == nullptr && !marker_side_present) {
        return std::nullopt; // both sides absent: the legacy route
    }
    if (meta_region == nullptr) {
        return std::unexpected(failure(RebuildError::kBadSnapshot,
                                       "directory-mode marker present but the metadata "
                                       "region is missing"));
    }
    if (!marker_side_present) {
        return std::unexpected(failure(RebuildError::kBadSnapshot,
                                       "directory-mode metadata region present but the "
                                       "ntdll mode marker is missing"));
    }
    if (meta_region->header.content != snapshot::kContentPresent) {
        return std::unexpected(failure(RebuildError::kBadSnapshot,
                                       "directory-mode metadata region carries no record"));
    }
    if (marker_va != metadata_base) {
        return std::unexpected(
            failure(RebuildError::kBadSnapshot,
                    std::format("mode marker points at 0x{:x}, not the metadata base 0x{:x}",
                                *marker_va, metadata_base)));
    }
    auto decoded = bm::decode(meta_region->content);
    if (!decoded.has_value()) {
        return std::unexpected(failure(RebuildError::kBadSnapshot,
                                       std::format("directory-mode metadata rejected: {} ({})",
                                                   bm::metadata_error_message(decoded.error().code),
                                                   decoded.error().detail)));
    }
    return std::optional(std::move(*decoded));
}

std::vector<std::uint64_t> synthetic_world_bases(const GuestMode mode,
                                                 const std::filesystem::path& module_dir)
{
    const auto& core = mode == GuestMode::kX64 ? kBases64 : kBases86;
    // The three main bases always count: a container built with the
    // synthetic directory is recognizable even when the directory is not at
    // hand (the rebuild then reports the explicit missing-modules failure).
    std::vector<std::uint64_t> bases{core[0], core[1], core[2]};
    if (!module_dir.empty()) {
        const auto plan = plan_synthetic_directory(mode, module_dir);
        for (const auto index : plan.core_indices) {
            bases.push_back(core[index]);
        }
        for (std::size_t i = 0; i < plan.extras.size(); ++i) {
            bases.push_back(extra_module_base(mode, i));
        }
    }
    std::sort(bases.begin(), bases.end());
    bases.erase(std::unique(bases.begin(), bases.end()), bases.end());
    return bases;
}

std::size_t count_synthetic_module_pages(std::span<const mem_region::ModuleImage> images,
                                         std::span<const std::uint64_t> bases)
{
    // Exact equality only: real captures share the address bands and the
    // step, so interval or modulo membership would misfire (review P1).
    std::size_t hits = 0;
    for (const auto& image : images) {
        if (image.module.synthesized) {
            continue;
        }
        if (std::find(bases.begin(), bases.end(), image.module.base) != bases.end()) {
            ++hits;
        }
    }
    return hits;
}

// Forward: the shared table rebuild, defined after this function. The
// optional API Set context carries the directory map into forwarder-chain
// resolution (a real system module's forwarders can target api-set names).
std::expected<void, SyscallRunError>
reattach_tables_from_images(PreparedGuest& guest, const loader::ApiSetContext* api_set_ctx);

std::expected<bool, SyscallRunError>
reattach_synthetic_world(PreparedGuest& guest, const std::filesystem::path& synthetic_module_dir)
{
    // a directory-mode container sits on the same fixed bases and must never
    // be re-hooked as the synthetic world: its bilateral marks say so, and
    // its tables were already restored at rebuild time
    if (guest.directory_metadata.has_value()) {
        return false;
    }
    const auto bases = synthetic_world_bases(guest.guest_mode, synthetic_module_dir);
    // A single exact coincidence is not the synthetic world. Replay with a
    // directory present (the CLI locates one on every non-Windows run, so a
    // replayed capture container is judged against the full ~7-value set)
    // would silently graft the synthetic Ldr semantics onto a real capture
    // at roughly 1e-4 per module per replay; two distinct hits are either
    // the construction's resident core (every canonical-directory module
    // sits on the set) or a coincidence squared (~1e-8). A directory with
    // fewer than two set-resident modules has no CLI producer and cannot
    // produce a recognizable container - out of contract by construction.
    if (count_synthetic_module_pages(guest.images, bases) < 2) {
        return false;
    }
    if (synthetic_module_dir.empty()) {
        return std::unexpected(SyscallRunError::kSyntheticModulesMissing);
    }
    guest.loader_modules.clear();
    guest.loader_exports.clear();
    guest.intercepts.clear();
    guest.ldr_entry_vas.clear();
    guest.tls_callbacks.clear();
    if (const auto reattached = reattach_tables_from_images(guest, nullptr);
        !reattached.has_value()) {
        return std::unexpected(reattached.error());
    }
    guest.loader_route = true;
    return true;
}

// The shared table rebuild over the guest's own images: loader modules,
// export index (with interception registration), Ldr entry VAs and the main
// image's TLS callbacks. Callers pre-clear the tables and decide the
// route semantics (synthetic vs resident) themselves.
std::expected<void, SyscallRunError>
reattach_tables_from_images(PreparedGuest& guest, const loader::ApiSetContext* api_set_ctx)
{
    const auto uc = guest.unicorn.get();
    // Pass 1: byte-complete module views (the forwarder-capable resolver
    // reads export directories, so the tables need the bytes, not a name
    // index).
    for (const auto& image : guest.images) {
        if (image.module.synthesized) {
            continue;
        }
        loader::LoadedModule module;
        module.base = image.module.base;
        module.image.assign(static_cast<std::size_t>(image.module.size), std::uint8_t{0});
        if (uc_mem_read(uc, module.base, module.image.data(), module.image.size()) != UC_ERR_OK) {
            return std::unexpected(SyscallRunError::kUnicornFailure);
        }
        std::memcpy(module.name.data(), image.module.name.data(), module.name.size());
        if (!loader::index_exports(module).has_value()) {
            return std::unexpected(SyscallRunError::kUnicornFailure);
        }
        guest.loaded_modules.push_back(std::move(module));
        guest.loader_modules.push_back(image.module);
    }
    // Pass 2: exports resolve through forwarder chains to their final VA -
    // a GetProcAddress caller must never receive a forwarder-string RVA as
    // code. The lookup key keeps the owning module (caller-side handle),
    // the registered VA is the callable endpoint.
    // a directory context means forwarder chains can target api-set names
    // (real system modules do); the synthetic routes keep the prefix rules
    const loader::ApiSetContext synthetic_ctx{};
    const loader::ApiSetContext& ctx = api_set_ctx != nullptr ? *api_set_ctx : synthetic_ctx;
    for (const auto& module : guest.loaded_modules) {
        for (const auto& [name, unresolvered_va] : module.exports) {
            static_cast<void>(unresolvered_va);
            const auto resolved =
                loader::resolve_export(guest.loaded_modules, std::string_view(module.name.data()),
                                       name, ctx, std::string_view(module.name.data()));
            if (!resolved.ok || resolved.module == nullptr) {
                continue; // unresolvable forwarder: not callable, skip
            }
            guest.loader_exports.push_back({module.base, resolved.va, name});
            if (const auto id = intercept_id_for(name); id.has_value()) {
                guest.intercepts.emplace_back(resolved.va, *id);
            }
        }
    }
    const auto entries = read_ldr_entries(uc, guest.metadata, guest.guest_mode);
    for (const auto& module : guest.loader_modules) {
        const auto found =
            std::find_if(entries.begin(), entries.end(),
                         [&module](const std::pair<std::uint64_t, std::uint64_t>& entry) {
                             return entry.first == module.base;
                         });
        if (found == entries.end()) {
            return std::unexpected(SyscallRunError::kBadSnapshot);
        }
        guest.ldr_entry_vas.push_back(found->second);
    }
    guest.tls_callbacks = read_tls_callbacks(uc, guest.metadata.image_base);
    return {};
}

// The directory-mode replay attach: the same registration logic
// the construction used - the tables rebuild from the guest's own images
// through reattach_tables_from_images, the API Set map reloads from the
// embedded record, the source table and boundary rules restore from the
// metadata - and every restored table is verified against the record. An
// incomplete restoration is the named rejection, never a half-attached run.
std::expected<void, SyscallRunError> attach_directory_world(PreparedGuest& guest)
{
    namespace bm = boundary_metadata;
    const auto& meta = *guest.directory_metadata;
    guest.loader_modules.clear();
    guest.loader_exports.clear();
    guest.intercepts.clear();
    guest.ldr_entry_vas.clear();
    guest.tls_callbacks.clear();
    guest.loaded_modules.clear();
    // the API Set map reloads FIRST (arch + anchor bound): the forwarder
    // chains in the rebuilt export tables can target api-set names, so the
    // context must be live before the tables resolve. The architecture byte
    // and the manifest architecture come from the CONTAINER's guest mode -
    // an x86 container reloads its byte-2 map and x86 rules, never a
    // hard-coded x64 pair.
    const auto mode = guest.guest_mode;
    auto map_view =
        loader::ApiSetMapView::load(meta.apiset_bytes, apiset_arch(mode), meta.apiset_anchor);
    if (!map_view.has_value()) {
        return std::unexpected(SyscallRunError::kBadSnapshot);
    }
    guest.api_set_map = std::move(*map_view);
    const loader::ApiSetContext api_set_ctx = [&] {
        loader::ApiSetContext ctx;
        ctx.mode = loader::ApiSetContext::Mode::kDirectoryMap;
        ctx.directory_map = &guest.api_set_map;
        return ctx;
    }();
    if (const auto reattached = reattach_tables_from_images(guest, &api_set_ctx);
        !reattached.has_value()) {
        return std::unexpected(reattached.error());
    }
    // the module records must match the restored resident set (the sample
    // image joins the Ldr set but carries no metadata record)
    for (const auto& record : meta.modules) {
        const auto found = std::find_if(guest.loader_modules.begin(), guest.loader_modules.end(),
                                        [&record](const mem_region::ModuleRecord& m) {
                                            return m.base == record.base && m.size == record.size &&
                                                   fold_name(std::string_view(m.name.data())) ==
                                                       fold_name(record.name);
                                        });
        if (found == guest.loader_modules.end()) {
            sheller::log::write(
                sheller::log::level::kWarning,
                std::format("attach-directory: module record missing: {}", record.name));
            return std::unexpected(SyscallRunError::kBadSnapshot);
        }
    }
    // the recorded intercept registrations must all be covered by the
    // rebuilt table (the rebuilt set is the name-driven superset)
    for (const auto& recorded : meta.intercepts) {
        const auto found = std::find_if(
            guest.intercepts.begin(), guest.intercepts.end(), [&recorded](const auto& registered) {
                return registered.first == recorded.va && registered.second == recorded.id;
            });
        if (found == guest.intercepts.end()) {
            sheller::log::write(sheller::log::level::kWarning,
                                std::format("attach-directory: intercept missing: va={:#x} id={}",
                                            recorded.va, recorded.id));
            return std::unexpected(SyscallRunError::kBadSnapshot);
        }
    }
    // the counting whitelist and trap stop points restore from the record,
    // resolved against the rebuilt tables (a counter or trap whose export
    // no longer resolves is an incomplete restoration)
    guest.stub_whitelist.clear();
    guest.boundary_trap_vas.clear();
    guest.boundary_trap_names.clear();
    // module base -> folded name, for matching the record's rows
    std::map<std::uint64_t, std::string> module_names;
    for (const auto& module : guest.loader_modules) {
        module_names.emplace(module.base, fold_name(std::string_view(module.name.data())));
    }
    const auto boundary_ordinal_for = [&meta](const std::string& folded_module,
                                              const LoaderExportEntry& entry) {
        for (const auto& boundary : meta.boundaries) {
            if (fold_name(boundary.name) != folded_module) {
                continue;
            }
            for (const auto& exported : boundary.exports) {
                if (exported.name == entry.name && exported.va == entry.function_va) {
                    return std::optional{exported.ordinal};
                }
            }
        }
        return std::optional<std::uint32_t>{};
    };
    for (const auto& counter : meta.counters) {
        const auto folded_module = fold_name(counter.module);
        const auto entry =
            std::find_if(guest.loader_exports.begin(), guest.loader_exports.end(),
                         [&](const LoaderExportEntry& candidate) {
                             const auto owner = module_names.find(candidate.module_base);
                             return owner != module_names.end() && owner->second == folded_module &&
                                    candidate.name == counter.name;
                         });
        if (entry == guest.loader_exports.end()) {
            sheller::log::write(sheller::log::level::kWarning,
                                std::format("attach-directory: counter export missing: {}!{}",
                                            counter.module, counter.name));
            return std::unexpected(SyscallRunError::kBadSnapshot); // incomplete restoration
        }
        if (counter.klass == 255) {
            const auto ordinal = boundary_ordinal_for(folded_module, *entry);
            if (!ordinal.has_value()) {
                sheller::log::write(sheller::log::level::kWarning,
                                    std::format("attach-directory: trap record mismatch: {}!{}",
                                                counter.module, counter.name));
                return std::unexpected(SyscallRunError::kBadSnapshot);
            }
            guest.boundary_trap_vas.push_back(entry->function_va);
            guest.boundary_trap_names.emplace(
                entry->function_va, std::make_tuple(folded_module, counter.name, *ordinal));
            continue;
        }
        guest.stub_whitelist.push_back(*entry);
    }
    // Ordinal-only dispositions (empty name in the boundary record): the
    // counter rows are name-keyed, so a slot with no name is restored here by
    // (module, ordinal) from the record's VA. A trap keeps its stop point on
    // the replay side too (D15); a compat joins the whitelist.
    for (const auto& boundary : meta.boundaries) {
        const auto folded_module = fold_name(boundary.name);
        for (const auto& exported : boundary.exports) {
            if (!exported.name.empty()) {
                continue;
            }
            const bool is_trap =
                exported.kind == static_cast<std::uint8_t>(loader::BoundaryKind::kTrap);
            const bool is_compat =
                exported.kind == static_cast<std::uint8_t>(loader::BoundaryKind::kCompat);
            if (!is_trap && !is_compat) {
                continue;
            }
            const auto resolved = loader::resolve_ordinal_export(
                guest.loaded_modules, folded_module, exported.ordinal, api_set_ctx, folded_module);
            if (!resolved.ok || resolved.forwarded || resolved.module == nullptr ||
                resolved.va != exported.va) {
                sheller::log::write(
                    sheller::log::level::kWarning,
                    std::format("attach-directory: ordinal-only disposition EAT mismatch: {}#{}",
                                boundary.name, exported.ordinal));
                return std::unexpected(SyscallRunError::kBadSnapshot);
            }
            if (is_trap) {
                guest.boundary_trap_vas.push_back(exported.va);
                guest.boundary_trap_names.emplace(
                    exported.va, std::make_tuple(folded_module, std::string{}, exported.ordinal));
            } else {
                guest.stub_whitelist.push_back({resolved.module->base, exported.va, std::string{}});
            }
        }
    }
    // the source table and the boundary rules restore from the record (the
    // rules re-derive from the build-pinned manifest over the recorded
    // source-image hashes)
    guest.module_sources.clear();
    guest.boundary_rules.clear();
    for (const auto& record : meta.modules) {
        guest.module_sources.emplace_back(record.name,
                                          static_cast<SystemModuleSource>(record.source));
        auto rules = BoundaryManifest::committed().rules_for(record.name, manifest_arch(mode),
                                                             record.image_xxhash64);
        if (rules.has_value()) {
            guest.boundary_rules.emplace(record.name, std::move(*rules));
        }
    }
    // fallback synthetic modules: the source table's kFallbackSynthetic
    // marks re-derive their whitelist rows (the existing synthetic rule -
    // every export counts); they never persist in the record
    for (const auto& [name, source] : guest.module_sources) {
        if (source != SystemModuleSource::kFallbackSynthetic) {
            continue;
        }
        const auto found =
            std::find_if(guest.loader_modules.begin(), guest.loader_modules.end(),
                         [&name](const mem_region::ModuleRecord& m) {
                             return fold_name(std::string_view(m.name.data())) == fold_name(name);
                         });
        if (found == guest.loader_modules.end()) {
            return std::unexpected(SyscallRunError::kBadSnapshot);
        }
        for (const auto& entry : guest.loader_exports) {
            if (entry.module_base == found->base) {
                guest.stub_whitelist.push_back(entry);
            }
        }
    }
    guest.directory_mode = true;
    guest.loader_route = true;
    // Process-attach list (replay route): derived from the resident images the
    // attach just rebuilt. Same exclusions as the direct route - the sample,
    // and any module whose image declares no entry RVA, and the boundary
    // pair (engine-substituted attach - see runs_process_attach).
    guest.dll_init_entries.clear();
    for (const auto& module : guest.loaded_modules) {
        if (module.base == guest.metadata.image_base) {
            continue;
        }
        const auto module_info = loader::parse_pe(module.image);
        if (!module_info.has_value() || module_info->entry_rva == 0) {
            continue;
        }
        if (!runs_process_attach(std::string_view(module.name.data()))) {
            continue;
        }
        // Same source discipline as the direct route: only directory real
        // bytes initialise - synthetic fallback modules carry entries but
        // no attach semantics.
        const auto module_name = std::string_view(module.name.data());
        const auto source_it =
            std::find_if(guest.module_sources.begin(), guest.module_sources.end(),
                         [&module_name](const auto& entry) {
                             return std::string_view(entry.first) == module_name;
                         });
        if (source_it == guest.module_sources.end() ||
            source_it->second != SystemModuleSource::kDirectoryRealBytes) {
            continue;
        }
        guest.dll_init_entries.push_back(DllInitEntry{module.base + module_info->entry_rva,
                                                      module.base, attach_order_rank(module_name)});
    }
    std::stable_sort(guest.dll_init_entries.begin(), guest.dll_init_entries.end(),
                     [](const DllInitEntry& a, const DllInitEntry& b) { return a.rank < b.rank; });
    return {};
}

// DLL-input route (photographed-world container, Windows capture):
// arrives with no loader tables - the rebuild fills images only. This
// rebuilds loader_modules/loader_exports/intercepts/ldr_entry_vas from the
// photographed world itself, so the run-time assembly (synthetic load,
// GetProcAddress, heap/Ldr interception) has its substrate. Armed only for
// containers carrying a pending block; construction-attached guests pass
// through untouched (false).
std::expected<bool, SyscallRunError> attach_resident_world(PreparedGuest& guest)
{
    if (!guest.pending.has_value() || guest.pending->bytes.empty()) {
        return false;
    }
    if (!guest.loader_modules.empty() || !guest.loader_exports.empty()) {
        return false; // construction already attached its tables
    }
    if (const auto reattached = reattach_tables_from_images(guest, nullptr);
        !reattached.has_value()) {
        return std::unexpected(reattached.error());
    }
    return true;
}

} // namespace sheller::engine
