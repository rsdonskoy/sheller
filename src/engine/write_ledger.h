// Write ledger: page-granular dirty
// tracking over the snapshot's memory regions. The mem-write hook feeds
// on_write; the exit-time dump pipeline reads the dirty regions back for
// the original-bytes export. Construct-injected, hot path allocation-free.

#ifndef SHELLER_ENGINE_WRITE_LEDGER_H
#define SHELLER_ENGINE_WRITE_LEDGER_H

#include "mem_region_map.h" // mem_region::RegionRecord

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace sheller::engine {

inline constexpr std::uint64_t kLedgerPageSize = 0x1000;

// The winnt.h PAGE_* / MEM_* facts and the protection predicates live in
// mem_region_map.h (included above): the attribution map is their canonical
// home since the region classification joined.

// True when the captured page protection allows guest writes - the same
// classification map_regions maps to a write-permitted unicorn region.
// Only such regions join the fault-based dirty tracking (The
// write ledger is first-touch per page; the region stays write-protected in
// the emulator until the guest's first write faults it in).
inline constexpr bool snapshot_protection_writable(const std::uint32_t protection)
{
    if ((protection & 0x100u) != 0) { // PAGE_GUARD: never guest-writable
        return false;
    }
    switch (protection & 0xFFu) {
    case 0x04: // PAGE_READWRITE
    case 0x08: // PAGE_WRITECOPY
    case 0x40: // PAGE_EXECUTE_READWRITE
    case 0x80: // PAGE_EXECUTE_WRITECOPY
        return true;
    default:
        return false;
    }
}

// One tracked region with its dirty-page bitmap and write summary.
struct LedgerRegion {
    std::uint64_t base{};
    std::uint64_t size{};
    std::uint32_t protection{};
    std::uint32_t type{};
    std::size_t source_index{};
    bool writable{}; // guest writes allowed by the capture
    std::vector<std::uint8_t> page_dirty;
    std::uint64_t dirty_pages{};
    bool written{};
    std::uint64_t first_dirty_page{}; // guest address of the first dirty page
};

// Page-granular write ledger over the snapshot's regions. Fault-based dirty
// tracking: writable regions are mapped without write
// permission and the write-prot hook reports each page's FIRST guest write
// here; on_write marks the page bits and the hook re-grants write so the
// access retries natively. on_write is per first-touch page, no allocation
// Writes outside writable tracked regions are ignored
// (read-only regions take the invalid-write path instead).
class MemWriteLedger {
  public:
    // sample_image_size is the sample's SizeOfImage: a capture splits the
    // image into several regions by page protection, so membership is
    // decided per span, not per region base equality.
    explicit MemWriteLedger(std::span<const mem_region::RegionRecord> regions,
                            std::uint64_t sample_image_base = 0,
                            std::uint64_t sample_image_size = 0);

    void on_write(std::uint64_t address, std::uint32_t size);

    // True when the address falls inside a writable tracked region (a
    // first-touch write there belongs to the ledger).
    [[nodiscard]] bool tracks_writable(std::uint64_t address) const;

    // Writer attribution: the faulting PC counts as sample
    // code when it executes in the sample's own image or in private
    // executable memory (shellcode, unpacked code). Writes from system
    // modules (dispatch, heap machinery) are infrastructure and stay out of
    // the ledger.
    [[nodiscard]] bool writer_is_sample_code(std::uint64_t pc) const;

    // The protection the guest may write the address at: the tracked writable
    // region's captured protection, else an engine-owned range's protection,
    // or 0 when neither covers it. This is the out-parameter validation
    // answer ("may the guest legally store here?"), which is why the engine's
    // SEH transition/scratch range answers writable without joining the dirty
    // tracking.
    [[nodiscard]] std::uint32_t writable_protection_at(std::uint64_t address) const;

    // The tracked-region-only answer the FIRST-WRITE fault hook uses: engine
    // ranges never grant a first-touch write, accumulate a dirty page or join
    // the writer verdict, so the hook must not see them.
    [[nodiscard]] std::uint32_t tracked_protection_at(std::uint64_t address) const;

    // A successful protection flip over an engine range updates the answered
    // protection in place (the caller also flips the ordinary tracked
    // regions through set_writable when the span covers them).
    void set_engine_protection(std::uint64_t base, std::uint64_t size, std::uint32_t protection);

    // True when the address belongs to an engine-owned range. The first-write
    // hook uses it to keep deferred write grants off engine pages: a
    // cross-page store starting on a tracked page must not re-grant a
    // neighbouring engine page the guest never owned.
    [[nodiscard]] bool engine_owned(std::uint64_t address) const;

    // Marks the regions covering [base, base + size) guest-writable - an
    // NtProtectVirtualMemory request: subsequent first-touch
    // writes on those pages join the ledger.
    void set_writable(std::uint64_t base, std::uint64_t size);

    // Crash diagnostics: the tracked region covering the address, or an empty
    // span-like answer when untracked. Callers only read the fields.
    struct RegionView {
        std::uint64_t base{};
        std::uint64_t size{};
        std::uint32_t protection{};
        bool writable{};
    };
    [[nodiscard]] std::optional<RegionView> find_region(std::uint64_t address) const;

    // Run-time allocation (tracked: joins the dump and first-touch tracking).
    void add_region(std::uint64_t base, std::uint64_t size, std::uint32_t protection,
                    std::uint32_t type);

    // Engine-owned writable range (the x86 SEH transition/scratch block):
    // answers writable_protection_at with the given protection but never joins
    // the tracked half - no dirty page, no write-grant participation, no
    // sample-writer verdict and no dump selection.
    void add_engine_region(std::uint64_t base, std::uint64_t size, std::uint32_t protection);

    // Re-homes the writer-attribution span (DLL-input route): the
    // synthesized module becomes the sample image at load time, so writes
    // from its body count as sample code from that moment on. EXE routes
    // never call this - the construction span stays.
    void set_sample_span(std::uint64_t base, std::uint64_t size)
    {
        sample_image_base_ = base;
        sample_image_size_ = size;
    }

    // Load-transaction rollback (DLL route's FALSE/mid-construction path):
    // drops every tracked region at exactly this base. Base order holds.
    void remove_region(std::uint64_t base);

    // The current writer-attribution span (saved by the DLL load transaction
    // so a rollback can restore it).
    [[nodiscard]] std::pair<std::uint64_t, std::uint64_t> sample_span() const
    {
        return {sample_image_base_, sample_image_size_};
    }

    [[nodiscard]] std::size_t region_count() const
    {
        return regions_.size();
    }

    [[nodiscard]] const LedgerRegion& region(std::size_t index) const
    {
        return regions_[index];
    }

    // Indices of regions with at least one tracked write, in base order.
    [[nodiscard]] std::vector<std::size_t> dirty_region_indices() const;

  private:
    // An engine-owned query range: answered writable at its protection, kept
    // out of regions_ entirely (no dirty bitmap, no dump span, no writer
    // attribution). Kept sorted by base for the binary search.
    struct EngineRegion {
        std::uint64_t base{};
        std::uint64_t size{};
        std::uint32_t protection{};
        bool writable{}; // false after a successful read-only protection flip
    };

    [[nodiscard]] std::uint32_t engine_protection_at(std::uint64_t address) const;

    std::vector<LedgerRegion> regions_;
    std::vector<EngineRegion> engine_regions_;
    std::uint64_t sample_image_base_{};
    std::uint64_t sample_image_size_{};
};

} // namespace sheller::engine

#endif // SHELLER_ENGINE_WRITE_LEDGER_H
