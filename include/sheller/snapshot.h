// sheller public snapshot format header - the v1 on-disk contract between the
// Win32 capture path (producer) and the engine rebuild path (consumer).
// Standard fixed-width integers only: no Windows or unicorn headers may leak
// in here, both sides include this file on any platform.

#ifndef SHELLER_SNAPSHOT_H
#define SHELLER_SNAPSHOT_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sheller::snapshot {

// The byte layout is fully determined and little-endian; both facts are
// golden-file tested. Any change here requires a format version bump.
inline constexpr std::uint8_t kMagic[8] = {'S', 'H', 'E', 'L', 'L', 'S', 'N', 'P'};
inline constexpr std::uint32_t kVersion = 1;
// v2 = v1 layout plus one trailing pending-module block (DLL-input route).
// v1 readers reject v2 at the header version check - that is the designed
// refusal channel (a v1 reader stops after region_count regions and would
// silently ignore trailing bytes otherwise).
inline constexpr std::uint32_t kVersionV2 = 2;
// v3 = v2 layout plus one trailing clock-policy block (the deterministic
// virtual clock's container-pinned strategy). Older readers reject v3 through
// the same unknown-version channel v1 rejects v2; the new reader accepts
// v1/v2/v3 and only v3 may carry the clock block.
inline constexpr std::uint32_t kVersionV3 = 3;
inline constexpr std::uint8_t kBitness64 = 64;
inline constexpr std::uint8_t kBitness32 = 32;

inline constexpr std::size_t kGprCount = 16;
inline constexpr std::size_t kOriginalEntryBytes = 16;

// v1 byte layout, derived from field widths with sizeof so the constants stay
// honest when a field width changes under a version bump. Header:
// magic | version | bitness | 3 reserved | region_count | 4 reserved.
inline constexpr std::size_t kVersionOffset = sizeof kMagic;
inline constexpr std::size_t kBitnessOffset = kVersionOffset + sizeof(std::uint32_t);
inline constexpr std::size_t kRegionCountOffset =
    kBitnessOffset + sizeof(std::uint8_t) + 3; // 3 reserved bytes
inline constexpr std::size_t kHeaderSize = kRegionCountOffset + sizeof(std::uint32_t) + 4;
// Register block: gpr[kGprCount] | rip | rflags.
inline constexpr std::size_t kRipOffset = kGprCount * sizeof(std::uint64_t);
inline constexpr std::size_t kRflagsOffset = kRipOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kRegistersSize = kRflagsOffset + sizeof(std::uint64_t);
// Metadata block: peb | teb | image_base | entry_address | original_entry_bytes.
inline constexpr std::size_t kMetadataTebOffset = sizeof(std::uint64_t);
inline constexpr std::size_t kMetadataImageBaseOffset = 2 * sizeof(std::uint64_t);
inline constexpr std::size_t kMetadataEntryOffset = 3 * sizeof(std::uint64_t);
inline constexpr std::size_t kMetadataOriginalEntryOffset = 4 * sizeof(std::uint64_t);
inline constexpr std::size_t kMetadataSize = kMetadataOriginalEntryOffset + kOriginalEntryBytes;
// Region record: base | size | protection | type | content flag, then the
// payload bytes when the flag says present.
inline constexpr std::size_t kRegionSizeOffset = sizeof(std::uint64_t);
inline constexpr std::size_t kRegionProtectionOffset = 2 * sizeof(std::uint64_t);
inline constexpr std::size_t kRegionTypeOffset = kRegionProtectionOffset + sizeof(std::uint32_t);
inline constexpr std::size_t kRegionContentFlagOffset = kRegionTypeOffset + sizeof(std::uint32_t);
inline constexpr std::size_t kRegionRecordSize = kRegionContentFlagOffset + sizeof(std::uint8_t);

// v2 trailing pending-module block: marker | name_len (u32) | name (UTF-8) |
// bitness (u8) | 3 reserved | payload_len (u64) | payload bytes. Exactly one
// block on a v2 file; a v1 file never carries one.
inline constexpr std::uint8_t kPendingMarker[8] = {'P', 'E', 'N', 'D', 'M', 'O', 'D', '1'};
inline constexpr std::size_t kPendingNameLenOffset = sizeof kPendingMarker;
inline constexpr std::size_t kPendingNameOffset = kPendingNameLenOffset + sizeof(std::uint32_t);
// Bounds keep a corrupt file from driving huge allocations; a real DLL
// corpus sits far below them.
inline constexpr std::uint32_t kMaxPendingNameBytes = 260;
inline constexpr std::uint64_t kMaxPendingModuleBytes = 64ull * 1024 * 1024;

// v3 trailing clock-policy block: marker | policy_version (u32) |
// payload_len (u32) | base_tsc (u64) | tsc_per_block (u64) |
// blocks_per_tick (u64) | qpc_frequency (u64) | base_qpc (u64) |
// qpc_per_block (u64) | cpuid_0x15 (3 x u32) | cpuid_0x16 (3 x u32).
// Field-level little-endian, like every other block. A v3 file carries
// exactly one clock block, after the optional pending block; v1/v2 files
// never carry one. The payload length covers everything after it, so a
// future policy version appending fields is caught by the length check
// instead of silently shifted reads.
inline constexpr std::uint8_t kClockMarker[10] = {'C', 'L', 'K', 'P', 'O', 'L', 'I', 'C', 'Y', '1'};
inline constexpr std::size_t kClockVersionOffset = sizeof kClockMarker;
inline constexpr std::size_t kClockPayloadLenOffset = kClockVersionOffset + sizeof(std::uint32_t);
inline constexpr std::size_t kClockBaseTscOffset = kClockPayloadLenOffset + sizeof(std::uint32_t);
inline constexpr std::size_t kClockTscPerBlockOffset = kClockBaseTscOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kClockBlocksPerTickOffset =
    kClockTscPerBlockOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kClockQpcFrequencyOffset =
    kClockBlocksPerTickOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kClockBaseQpcOffset = kClockQpcFrequencyOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kClockQpcPerBlockOffset = kClockBaseQpcOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kClockCpuid0x15Offset =
    kClockQpcPerBlockOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kClockCpuid0x16Offset =
    kClockCpuid0x15Offset + 3 * sizeof(std::uint32_t);
inline constexpr std::size_t kClockBlockSize = kClockCpuid0x16Offset + 3 * sizeof(std::uint32_t);
// The payload length a well-formed clock block declares: everything the
// marker/version/prefix does not cover.
inline constexpr std::uint32_t kClockPayloadSize =
    static_cast<std::uint32_t>(kClockBlockSize - kClockBaseTscOffset);

// v3 trailing module-source block (the host-route provenance table):
// marker | count (u32) | count rows of { name_len (u32) | base (u64) |
// source (u8) | name (UTF-8, folded, with extension) } - the 13-byte row
// prefix (name_len, base, source) is fixed-size and precedes the name, the
// name is never interleaved into the prefix. Field-level
// little-endian, like every other block. Written by the Windows host
// capture so a photographed world's system-module provenance rides in
// the container; the last trailing block, after the clock block. The
// source byte is the producer's class spelling index - the capture
// writes 1 (host-system, the System32/SysWOW64 route) - the snapshot
// format itself stays engine-enum-free, so the reader validates shape
// and bounds only and the engine rejects a class it does not know.
inline constexpr std::uint8_t kSourcesMarker[7] = {'M', 'O', 'D', 'S', 'R', 'C', '1'};
inline constexpr std::size_t kSourcesCountOffset = sizeof kSourcesMarker;
inline constexpr std::size_t kSourcesRowNameLenOffset = 0;
inline constexpr std::size_t kSourcesRowBaseOffset =
    kSourcesRowNameLenOffset + sizeof(std::uint32_t);
inline constexpr std::size_t kSourcesRowSourceOffset =
    kSourcesRowBaseOffset + sizeof(std::uint64_t);
inline constexpr std::size_t kSourcesRowFixedSize = kSourcesRowSourceOffset + sizeof(std::uint8_t);
// Bounds keep a corrupt file from driving huge allocations; a photographed
// world's system-module set sits far below them.
inline constexpr std::uint32_t kMaxSourcesCount = 256;
inline constexpr std::uint32_t kMaxSourceNameBytes = 260;

// One photographed-world module's provenance row.
struct ModuleSource {
    std::string name{};    // folded, with extension ("ntdll.dll")
    std::uint64_t base{};  // the module's load base in the captured world
    std::uint8_t source{}; // producer class index (1 = host-system today)
};

// Producer class indices for ModuleSource::source; the engine's
// SystemModuleSource enum mirrors this order (keep both in sync - the reader
// validates against the engine enum's range).
inline constexpr std::uint8_t kModuleSourceSynthetic = 0;
inline constexpr std::uint8_t kModuleSourceHostSystem = 1;

// Canonical x64 GPR order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15.
enum class Gpr : std::uint8_t {
    kRax = 0,
    kRcx,
    kRdx,
    kRbx,
    kRsp,
    kRbp,
    kRsi,
    kRdi,
    kR8,
    kR9,
    kR10,
    kR11,
    kR12,
    kR13,
    kR14,
    kR15,
};

struct Header {
    std::uint32_t version{};
    std::uint8_t bitness{};
    std::uint32_t region_count{};

    friend constexpr bool operator==(const Header&, const Header&) = default;
};

// v1 carries the general register file only: GS_BASE is derived from the TEB
// address on the engine side, and float/debug registers join via a version
// bump when the format needs them.
struct Registers {
    std::array<std::uint64_t, kGprCount> gpr{};
    std::uint64_t rip{};
    std::uint64_t rflags{};

    friend constexpr bool operator==(const Registers&, const Registers&) = default;
};

struct Metadata {
    // 32 or 64 (kBitness32/kBitness64); v1 files carry it in the header
    // and the engine selects the guest mode from it.
    std::uint8_t bitness{kBitness64};
    std::uint64_t peb_address{};
    std::uint64_t teb_address{};
    // Base of the main image as loaded (the kernel may relocate it); the
    // engine side anchors module attribution and entry restoration on it.
    std::uint64_t image_base{};
    // Entry VA at snapshot time plus the bytes the capture path overwrote
    // with the spin patch (EB FE); the engine side restores them before
    // executing the real entry code.
    std::uint64_t entry_address{};
    std::array<std::uint8_t, kOriginalEntryBytes> original_entry_bytes{};

    friend constexpr bool operator==(const Metadata&, const Metadata&) = default;
};

// Raw PAGE_* / MEM_* values are stored as captured - facts, not
// interpretations; the engine side maps them to its own protection model.
enum ContentFlag : std::uint8_t {
    kContentAbsent = 0,
    kContentPresent = 1,
};

struct RegionHeader {
    std::uint64_t base_address{};
    std::uint64_t size{};
    std::uint32_t protection{};
    std::uint32_t type{};
    std::uint8_t content{kContentAbsent};

    friend constexpr bool operator==(const RegionHeader&, const RegionHeader&) = default;
};

struct Region {
    RegionHeader header{};
    // Empty when header.content == kContentAbsent; sized to header.size
    // otherwise.
    std::vector<std::uint8_t> content{};
};

// The DLL input route's payload: the sample DLL's raw bytes plus the arrival
// file name it was given. Carried in the v2 container's trailing block; the
// engine synthesizes the load inside the emulated world, so the sample never
// touches a real process.
struct PendingModule {
    std::string name{}; // arrival file name, UTF-8
    std::uint8_t bitness{kBitness64};
    std::vector<std::uint8_t> bytes{};

    friend constexpr bool operator==(const PendingModule&, const PendingModule&) = default;
};

// The deterministic virtual clock's strategy, carried in the v3 container's
// trailing clock block. Format type only: every guest-visible clock source is
// a pure function of the executed block count under this policy (TSC =
// base_tsc + tsc_per_block * blocks, TickCount = blocks / blocks_per_tick,
// QPC counter = base_qpc + qpc_per_block * blocks at qpc_frequency, CPUID
// time leaves pinned). The engine's numeric defaults live in
// <sheller/clock_policy.h> - this header carries no values.
struct ClockPolicy {
    std::uint32_t policy_version{};
    std::uint64_t base_tsc{};
    std::uint64_t tsc_per_block{};
    std::uint64_t blocks_per_tick{};
    std::uint64_t qpc_frequency{};
    std::uint64_t base_qpc{};
    std::uint64_t qpc_per_block{};
    // CPUID leaf 0x15 (EAX, EBX, ECX) and leaf 0x16 (EAX, EBX, ECX) answers.
    std::array<std::uint32_t, 3> cpuid_0x15{};
    std::array<std::uint32_t, 3> cpuid_0x16{};

    friend constexpr bool operator==(const ClockPolicy&, const ClockPolicy&) = default;
};

enum class Error {
    kNone = 0,
    kIoFailure,          // stream write/read failure
    kBadMagic,           // not a sheller snapshot
    kUnsupportedVersion, // newer than (or foreign to) this reader
    kBitnessMismatch,    // this reader only consumes 64-bit snapshots
    kTruncated,          // stream ended inside a block or payload
    kBadContent,         // content flag is neither absent nor present
    kBadPending,         // pending-module block invalid or out of place
    kBadClock,           // clock-policy block invalid, out of place, or repeated
    kBadSources,         // module-source block invalid, out of place, or repeated
};

std::string_view error_message(Error error);

// Streaming writer: header, registers, metadata, then one write_region call
// per region. Nothing is buffered beyond a single region payload - real
// snapshots carry hundreds of megabytes of process memory.
class Writer {
  public:
    explicit Writer(std::ostream& out);

    std::expected<void, Error> write_header(const Header& header);
    std::expected<void, Error> write_registers(const Registers& registers);
    std::expected<void, Error> write_metadata(const Metadata& metadata);
    // content may be null when region.header.content == kContentAbsent.
    std::expected<void, Error> write_region(const RegionHeader& region,
                                            const std::uint8_t* content);
    // Patches the header's region_count with the number of write_region
    // calls, so the producer can stream without counting regions up front.
    std::expected<void, Error> finalize_region_count();
    // Appends the pending-module block. Valid on a header written with
    // kVersionV2 or kVersionV3 (a v1 file must keep its exact legacy
    // layout); call once, after finalize_region_count. On v3 the clock block
    // follows (trailing block order: pending, then clock).
    std::expected<void, Error> write_pending(const PendingModule& pending);
    // Appends the clock-policy block. Only valid on a header written with
    // kVersionV3 (v1/v2 files keep their exact legacy layouts); call once,
    // after finalize_region_count and - on the engine's production paths -
    // after write_pending (trailing block order: pending, then clock).
    std::expected<void, Error> write_clock(const ClockPolicy& clock);
    // Appends the module-source (provenance) block: one row per photographed
    // system module. Only valid on kVersionV3; call once, after the clock
    // block (it is the last trailing block). An empty list is written as an
    // explicit zero-count block - "enumerated and found none", distinct from
    // a legacy container that never recorded provenance.
    std::expected<void, Error> write_sources(const std::vector<ModuleSource>& sources);

  private:
    std::expected<void, Error> write_bytes(const void* data, std::size_t size);

    std::ostream& out_;
    std::uint32_t region_count_{};
    std::uint32_t header_version_{kVersion}; // write_pending: v2/v3, write_clock: v3
    bool clock_written_{false};              // write_clock is once-per-file
    bool sources_written_{false};            // write_sources is once-per-file
};

class Reader {
  public:
    explicit Reader(std::istream& in);

    // Validates magic, version and bitness per the format contract. Accepts
    // v1, v2 and v3; anything else is kUnsupportedVersion (the older reader's
    // designed refusal channel for newer files).
    std::expected<Header, Error> read_header();
    std::expected<Registers, Error> read_registers();
    std::expected<Metadata, Error> read_metadata();
    std::expected<Region, Error> read_region();
    // Reads the trailing pending-module block. v2 files must carry exactly
    // one: a second call, or the first call on a v1 file, is kBadPending; a
    // v2 file that ends before the block is kTruncated. On a v3 file the
    // block is optional: absence is kBadPending with the stream left
    // untouched, so a clock read can follow; a present-but-malformed block
    // fails with whatever error its bytes produce.
    std::expected<PendingModule, Error> read_pending();
    // The v3 caller's spelling of the same block: distinguishes "absent"
    // (nullopt, nothing consumed - the next bytes open the clock block)
    // from "present". A first byte that opens a pending-like block commits
    // to a full strict parse: any malformed byte is a named error, never a
    // silent fall-through to the clock block.
    std::expected<std::optional<PendingModule>, Error> read_pending_optional();
    // Reads the trailing clock-policy block. v3 files must carry exactly
    // one: a second call, or the first call on a v1/v2 file, is kBadClock; a
    // v3 file that ends inside the block is kTruncated; a marker/version/
    // payload mismatch or an engine-unsafe policy (zero blocks_per_tick or
    // zero qpc_frequency) is kBadClock.
    std::expected<ClockPolicy, Error> read_clock();
    // Reads the trailing module-source block. v3 only, at most one, after
    // the clock block: nullopt (nothing consumed) when the next bytes do not
    // open a sources block - the legacy shape for every pre-provenance
    // container; a second call, or a first call on a v1/v2 file, is
    // kBadSources. A sources-like first byte commits to a full strict parse:
    // any malformed byte, out-of-range count/name, or trailing repeat is a
    // named error.
    std::expected<std::optional<std::vector<ModuleSource>>, Error> read_sources_optional();

  private:
    Error read_bytes(void* data, std::size_t size);
    // The strict pending parse shared by read_pending and
    // read_pending_optional: caller has gated header/once and committed to a
    // pending-like first byte.
    std::expected<PendingModule, Error> parse_pending_block();
    // The strict sources parse behind read_sources_optional: caller has
    // gated header/once and committed to a sources-like first byte.
    std::expected<std::vector<ModuleSource>, Error> parse_sources_block();

    std::istream& in_;
    std::uint8_t header_bitness{kBitness64}; // captured from read_header
    std::uint32_t header_version{kVersion};  // captured from read_header
    bool pending_read_{false};
    bool clock_read_{false};
    bool sources_read_{false};
};

} // namespace sheller::snapshot

#endif // SHELLER_SNAPSHOT_H
