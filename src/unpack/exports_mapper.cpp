#include "exports_mapper.h"

#include <algorithm>

namespace sheller::unpack {

namespace {
// One registered export: module attribution + interval boundary in one entry.
struct Registration {
    std::string module;
    std::string function;
};
} // namespace

std::size_t ExportsMapper::add_module(const std::string& module_name, const std::uint64_t base,
                                      const std::uint8_t* image, const std::size_t size)
{
    // Walk the export directory in the buffer (section-mapped layout: RVAs
    // are offsets in this image) and register every export at
    // module_base + rva - both as an interval boundary (the loader's
    // attribution semantic) and as an exact address (the repair audit's).
    // Unnamed ordinal exports register as "#<ordinal>" so a slot bound to
    // one still resolves; a name at the same address always wins.
    // A parse failure just leaves the module unresolved.
    std::size_t registered = 0;
    const auto in_bounds = [&](const std::size_t off, const std::size_t bytes) {
        return off <= size && bytes <= size - off;
    };
    const auto read16 = [&](const std::size_t off) -> std::uint16_t {
        if (!in_bounds(off, 2)) {
            return 0;
        }
        return static_cast<std::uint16_t>(image[off]) |
               (static_cast<std::uint16_t>(image[off + 1]) << 8);
    };
    const auto read32 = [&](const std::size_t off) -> std::uint32_t {
        if (!in_bounds(off, 4)) {
            return 0;
        }
        return static_cast<std::uint32_t>(image[off]) |
               (static_cast<std::uint32_t>(image[off + 1]) << 8) |
               (static_cast<std::uint32_t>(image[off + 2]) << 16) |
               (static_cast<std::uint32_t>(image[off + 3]) << 24);
    };
    // MZ word only: the dword at 0 carries e_cblp in its high half
    // (0x00905A4D for a standard MSVC DOS stub) - a full-dword compare
    // rejects every real module and empties the map.
    if (size < 0x40 || read32(0) % 0x10000 != 0x5A4D) {
        return 0;
    }
    const auto e_lfanew = read32(0x3C);
    if (e_lfanew + 0x18 + 2 > size || read32(e_lfanew) != 0x00004550) {
        return 0;
    }
    const auto opt = e_lfanew + 0x18;
    const auto magic = read16(opt);
    if (magic != 0x010B && magic != 0x020B) {
        return 0;
    }
    const bool pe32plus = magic == 0x020B;
    const auto dd_base = opt + (pe32plus ? 0x70 : 0x60);
    const auto export_rva = read32(dd_base);
    if (export_rva == 0 || !in_bounds(export_rva, 0x28)) {
        return 0;
    }
    const auto ordinal_base = read32(export_rva + 0x10);
    auto function_count = read32(export_rva + 0x14);
    auto name_count = read32(export_rva + 0x18);
    const auto functions = read32(export_rva + 0x1C);
    const auto names = read32(export_rva + 0x20);
    const auto ordinals = read32(export_rva + 0x24);

    if (functions == 0 && names == 0) {
        return 0;
    }
    // Clamp every count to the bytes actually present: an oversized
    // NumberOfFunctions must neither allocate a huge bitmap nor drive a
    // multi-billion-iteration loop.
    if (functions < size) {
        const auto capacity = static_cast<std::uint32_t>((size - functions) / 4);
        if (function_count > capacity) {
            function_count = capacity;
        }
    } else {
        function_count = 0;
    }
    if (names != 0 && ordinals != 0 && names < size && ordinals < size) {
        const auto by_names = static_cast<std::uint32_t>((size - names) / 4);
        const auto by_ordinals = static_cast<std::uint32_t>((size - ordinals) / 2);
        const auto capacity = std::min(by_names, by_ordinals);
        if (name_count > capacity) {
            name_count = capacity;
        }
    } else {
        name_count = 0;
    }
    // Named exports register exactly as the original name-table walk did:
    // name-table order, first registration at an address wins. That keeps
    // same-address aliases resolving to the same symbol as before.
    for (std::uint32_t i = 0; i < name_count; ++i) {
        if (!in_bounds(names + 4ULL * i, 4) || !in_bounds(ordinals + 2ULL * i, 2)) {
            break;
        }
        const auto name_ptr = read32(names + 4ULL * i);
        const auto index = read16(ordinals + 2ULL * i);
        if (name_ptr == 0 || name_ptr >= size || index >= function_count) {
            continue;
        }
        if (!in_bounds(functions + 4ULL * index, 4)) {
            continue;
        }
        const auto func_rva = read32(functions + 4ULL * index);
        if (func_rva == 0 || func_rva >= size) {
            continue;
        }
        std::string name;
        for (auto p = name_ptr; p < size && image[p] != 0 && name.size() < 128; ++p) {
            name.push_back(static_cast<char>(image[p]));
        }
        if (name.empty()) {
            continue;
        }
        Resolved resolved;
        resolved.module = module_name;
        resolved.function = std::move(name);
        // Count every nametable entry (the pre-change contract); a duplicate
        // address keeps its first registration.
        exact_.emplace(base + func_rva, std::move(resolved));
        ++registered;
    }
    // Then unnamed ordinal exports: "#<ordinal>" so a slot bound to one still
    // resolves. A name at the same address registered above always wins.
    std::vector<bool> named(function_count, false);
    for (std::uint32_t i = 0; i < name_count; ++i) {
        if (!in_bounds(ordinals + 2ULL * i, 2)) {
            break;
        }
        const auto index = read16(ordinals + 2ULL * i);
        if (index < function_count) {
            named[index] = true;
        }
    }
    for (std::uint32_t index = 0; index < function_count; ++index) {
        if (named[index]) {
            continue;
        }
        if (!in_bounds(functions + 4ULL * index, 4)) {
            break;
        }
        const auto func_rva = read32(functions + 4ULL * index);
        if (func_rva == 0 || func_rva >= size) {
            continue;
        }
        const std::uint64_t ordinal_number = static_cast<std::uint64_t>(ordinal_base) + index;
        if (ordinal_number == 0 || ordinal_number > 0xFFFF) {
            continue; // not representable in the 16-bit ordinal lookup form
        }
        Resolved resolved;
        resolved.module = module_name;
        resolved.function = "#" + std::to_string(ordinal_number);
        resolved.by_ordinal = true;
        resolved.ordinal = static_cast<std::uint16_t>(ordinal_number);
        if (exact_.emplace(base + func_rva, std::move(resolved)).second) {
            ++registered;
        }
    }
    return registered;
}

std::optional<ExportsMapper::Resolved> ExportsMapper::resolve(const std::uint64_t va) const
{
    // peconv's find_exports_by_va is exact-match; the repair audit requires
    // the same - a gap VA must not borrow a neighbouring export's name.
    return resolve_exact(va);
}

std::optional<ExportsMapper::Resolved> ExportsMapper::resolve_exact(const std::uint64_t va) const
{
    const auto it = exact_.find(va);
    if (it == exact_.end()) {
        return std::nullopt;
    }
    return it->second;
}

} // namespace sheller::unpack
