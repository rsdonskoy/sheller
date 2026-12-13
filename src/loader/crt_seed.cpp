#include "crt_seed.h"

#include <cstring>
#include <string_view>
#include <vector>

namespace sheller::loader {
namespace {

// Bounds-checked little-endian view over the module image (reads anywhere,
// writes only through write64's range check).
class ImageView {
  public:
    explicit ImageView(std::vector<std::uint8_t>& bytes) : bytes_(bytes) {}

    bool u16(std::uint64_t rva, std::uint16_t& out) const
    {
        return read(rva, sizeof out, &out);
    }
    bool u32(std::uint64_t rva, std::uint32_t& out) const
    {
        return read(rva, sizeof out, &out);
    }
    bool u64(std::uint64_t rva, std::uint64_t& out) const
    {
        return read(rva, sizeof out, &out);
    }
    bool write64(std::uint64_t rva, std::uint64_t value)
    {
        if (rva > bytes_.size() || sizeof value > bytes_.size() - rva) {
            return false;
        }
        std::memcpy(bytes_.data() + rva, &value, sizeof value);
        return true;
    }

  private:
    bool read(std::uint64_t rva, std::size_t size, void* out) const
    {
        if (rva > bytes_.size() || size > bytes_.size() - rva) {
            return false;
        }
        std::memcpy(out, bytes_.data() + rva, size);
        return true;
    }

    std::vector<std::uint8_t>& bytes_;
};

struct SectionWindow {
    std::uint64_t rva;
    std::uint64_t span; // in-image bytes: max(virtual, raw), clamped to the image
    bool writable;
};

// Walks the section table directly from the image's own headers.
bool collect_sections(const ImageView& image, std::uint64_t image_size,
                      std::uint32_t section_count, std::uint64_t section_table_rva,
                      SectionWindow* out, std::size_t capacity, std::size_t& out_count)
{
    out_count = 0;
    constexpr std::uint32_t kImageScnMemWrite = 0x80000000U;
    for (std::uint32_t i = 0; i < section_count; ++i) {
        const auto header_rva = section_table_rva + 40ULL * i;
        std::uint32_t virtual_size, virtual_address, raw_size, characteristics;
        if (!image.u32(header_rva + 8, virtual_size) ||
            !image.u32(header_rva + 12, virtual_address) ||
            !image.u32(header_rva + 16, raw_size) ||
            !image.u32(header_rva + 36, characteristics)) {
            return false;
        }
        if (out_count >= capacity) {
            return false;
        }
        auto& window = out[out_count++];
        window.rva = virtual_address;
        const auto span = (virtual_size > raw_size ? virtual_size : raw_size);
        window.span =
            window.rva >= image_size ? 0 : (span > image_size - window.rva ? image_size - window.rva
                                                                           : span);
        window.writable = (characteristics & kImageScnMemWrite) != 0;
    }
    return true;
}

std::uint64_t rol64(std::uint64_t value, unsigned count)
{
    count &= 63U;
    return count == 0 ? value : (value << count) | (value >> (64U - count));
}

} // namespace

std::size_t seed_crt_globals(LoadedModule& module, const std::uint64_t deterministic_cookie,
                             const std::uint64_t process_heap, const ExportResolver resolver,
                             void* resolver_context)
{
    const std::string_view module_name(module.name.data());
    ImageView image(module.image);
    const auto image_size = static_cast<std::uint64_t>(module.image.size());

    std::uint32_t pe_offset;
    if (!image.u32(0x3c, pe_offset) || pe_offset > image_size - 24) {
        return 0;
    }
    std::uint32_t signature;
    if (!image.u32(pe_offset, signature) || signature != 0x00004550U) {
        return 0;
    }
    std::uint16_t section_count, optional_size, optional_magic;
    if (!image.u16(pe_offset + 6, section_count) || !image.u16(pe_offset + 20, optional_size) ||
        !image.u16(pe_offset + 24, optional_magic)) {
        return 0;
    }
    const bool is_pe32_plus = optional_magic == 0x20b;
    if (!is_pe32_plus && optional_magic != 0x10b) {
        return 0;
    }
    const auto optional_rva = pe_offset + 24ULL;
    const auto section_table_rva = optional_rva + optional_size;

    // 1) Deterministic security cookie: replace the file-default sentinel
    //    (and its complement) in every writable section. The pinned loader
    //    runs no DllMain, so __security_init_cookie never fires; the
    //    sentinel-shaped cookie reaches /GS checks and the cookie-keyed
    //    pointer-decode paths verbatim.
    SectionWindow sections[64];
    std::size_t section_window_count = 0;
    if (!collect_sections(image, image_size, section_count, section_table_rva, sections, 64,
                          section_window_count)) {
        return 0;
    }
    std::size_t writes = 0;
    for (std::size_t i = 0; i < section_window_count; ++i) {
        if (!sections[i].writable) {
            continue;
        }
        const auto end = sections[i].rva + sections[i].span;
        for (std::uint64_t rva = sections[i].rva; rva + 8 <= end; rva += 8) {
            std::uint64_t qword;
            if (!image.u64(rva, qword)) {
                break;
            }
            if (qword == kDefaultSecurityCookie) {
                writes += image.write64(rva, deterministic_cookie) ? 1 : 0;
            } else if (qword == kDefaultSecurityCookieComplement) {
                writes += image.write64(rva, ~deterministic_cookie) ? 1 : 0;
            }
        }
    }

    // 2) ucrtbase's encoded downlevel-resolution table (PE32+ only; the
    //    corpus ucrtbase is x64 and every slot is file-zero zero-fill
    //    .data). The DllMain-era CRT init publishes
    //    slot = cookie ^ rol64(F, cookie&63) for each dynamically resolved
    //    function; decode sites recover F with ror64(cookie ^ slot,
    //    cookie&63) and call it. The slot RVAs are version-pinned and every
    //    write is "currently zero"-guarded, so a corpus refresh that moved
    //    the table turns into a skip instead of a corruption.
    // 2b) ntdll's LDR module-name hash table (PE32+ only): 32 LIST_ENTRY
    //    buckets the loader's name lookups walk (the corpus build's table
    //    sits at the pinned RVA below). LdrpInitialize re-homes every bucket
    //    to its own address on a real boot - the file ships zero-fill, and a
    //    zero Flink reads as a bogus entry pointer whose [entry-0x70+0x108]
    //    fields the hash walk dereferences (the pinned x64_hello fault at
    //    the RtlEqualUnicodeString-neighboring hash walk, 2026-12-13). Seed
    //    only a fully zero table (both links of every bucket): a corpus
    //    refresh that moved the table and left stale nonzero data at the
    //    pinned RVA turns into a skip. A refresh that leaves fresh zeros
    //    there would still be seeded - the same pinned-RVA exposure the
    //    ucrtbase slot seams below carry.
    if (module_name == "ntdll.dll" && is_pe32_plus) {
        constexpr std::uint64_t kNtdllHashTableRva = 0x165020;
        constexpr std::size_t kNtdllHashTableBuckets = 32;
        bool all_zero = true;
        for (std::size_t bucket = 0; bucket < kNtdllHashTableBuckets && all_zero; ++bucket) {
            const std::uint64_t entry_rva =
                kNtdllHashTableRva + static_cast<std::uint64_t>(bucket) * 16;
            for (std::uint64_t link_rva = entry_rva; link_rva < entry_rva + 16; link_rva += 8) {
                std::uint64_t link = 0;
                if (!image.u64(link_rva, link) || link != 0) {
                    all_zero = false;
                    break;
                }
            }
        }
        if (all_zero) {
            for (std::size_t bucket = 0; bucket < kNtdllHashTableBuckets; ++bucket) {
                const std::uint64_t entry_rva =
                    kNtdllHashTableRva + static_cast<std::uint64_t>(bucket) * 16;
                const std::uint64_t self_va = module.base + entry_rva;
                writes += image.write64(entry_rva, self_va) ? 1 : 0;
                writes += image.write64(entry_rva + 8, self_va) ? 1 : 0;
            }
        }
    }
    if (module_name != "ucrtbase.dll" || !is_pe32_plus) {
        return writes;
    }
    for (const auto& seed : kUcrtbaseEncodedSlots) {
        std::uint64_t slot_value;
        if (!image.u64(seed.slot_rva, slot_value) || slot_value != 0) {
            continue;
        }
        std::uint64_t function_va = 0;
        if (seed.internal_rva != 0) {
            function_va = module.base + seed.internal_rva;
        } else if (resolver != nullptr) {
            function_va = resolver(resolver_context, seed.import_module, seed.import_name);
            if (function_va == 0 && std::string_view{seed.import_module} == "kernel32.dll") {
                // The CRT init resolves through a kernel32 handle whose
                // exports forward to kernelbase; a corpus kernel32 without
                // the forwarder still answers through kernelbase proper.
                function_va = resolver(resolver_context, "kernelbase.dll", seed.import_name);
            }
        }
        if (function_va == 0) {
            continue;
        }
        const std::uint64_t key =
            deterministic_cookie ^
            rol64(function_va, static_cast<unsigned>(deterministic_cookie) & 63U);
        writes += image.write64(seed.slot_rva, key) ? 1 : 0;
    }

    // 3) Plain .data globals the DllMain-era CRT init fills before first
    //    use (the ucrtbase heap-handle global read by the realloc/malloc
    //    wrappers as the Rtl heap handle). The file ships them zero-fill;
    //    CRT heap init would have stored GetProcessHeap()'s answer. The
    //    caller supplies the same deterministic handle the loader route put
    //    in PEB.ProcessHeap, so guest heap calls stay one consistent heap.
    for (const auto& seed : kUcrtbaseScalarSlots) {
        std::uint64_t current = 0;
        if (!image.u64(seed.slot_rva, current) || current != 0) {
            continue;
        }
        const std::uint64_t value = seed.value_kind == 0
                                        ? process_heap
                                        : (seed.value_kind == 1 ? deterministic_cookie : 0);
        if (value == 0) {
            continue;
        }
        writes += image.write64(seed.slot_rva, value) ? 1 : 0;
    }
    return writes;
}

} // namespace sheller::loader
