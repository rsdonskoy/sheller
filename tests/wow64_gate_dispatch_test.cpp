// wow64-stub-page-relocation: the capture route's x86 execution-prep
// transition seed, its world-aware placement, and the selected page's
// reservation and ownership semantics.
//
// The fixture is a portable bitness=32 snapshot stream (the crafted container
// serializer is x64-only, so the snapshot writer is the only route): an RWX
// sample image, a stack page, a real SysWOW64-shaped ntdll image carrying the
// `Wow64Transition` data export and a set of Nt stubs, the gate page the
// captured TEB+0xC0 points at, and the TEB/PEB/Ldr chain the engine's
// folded-name walk consumes. The two dispatch shapes the real ntdll uses are
// both modelled: `call fs:[0xC0]` and a tail `jmp [Wow64Transition]` reached
// through the stub's own call (the same two-return-address depth the int-2E
// transition convention requires).
//
// The tests drive prepare_guest_stream directly so the seeded Unicorn instance
// is inspectable before and after the run: the three rewrite sites, the gate's
// and the occupying mapping's untouched bytes, the observer's original
// snapshot bytes, the two dispatch forms' answers (EAX, stack cleanup, the
// fifth argument's ReturnLength output), the validation-chain degradations,
// the placement rules (the preferred page, reuse of a world-carried page, the walk,
// exhaustion, the opt-in allocation-band fallback), the selected page's
// runtime reservation, its exclusion from the dump of an ordinary dirty
// region next to it, and the unseeded control groups.

#include "behavior_fact.h"
#include "loader_route.h"
#include "rebuild_probe.h"
#include "run.h"

#include "snapshot_fixture.h"

#include <sheller/events.h>
#include <sheller/snapshot.h>
#include <sheller/syscallrun.h>

#include <gtest/gtest.h>
#include <unicorn/unicorn.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <span>
#include <spanstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace engine = sheller::engine;
namespace fs = std::filesystem;
namespace snapshot = sheller::snapshot;

// Win32 protection/type ABI numbers as captured into snapshots.
constexpr std::uint32_t kPageNoaccess = 0x01;
constexpr std::uint32_t kPageReadonly = 0x02;
constexpr std::uint32_t kPageReadwrite = 0x04;
constexpr std::uint32_t kPageExecuteRead = 0x20;
constexpr std::uint32_t kPageExecuteReadwrite = 0x40;
constexpr std::uint32_t kMemMapped = 0x40000;
constexpr std::uint32_t kMemImage = 0x1000000;
constexpr std::uint32_t kMemPrivate = 0x20000;

// The preferred transition stub page, the relocation band below it, and the
// fixture world's first free page under the preferred one.
constexpr std::uint32_t kStubBase = 0x7FFD0000;
constexpr std::uint32_t kStubPage = 0x1000;
constexpr std::uint32_t kScanFloor = 0x7FF00000;
constexpr std::uint32_t kScanTop = kStubBase + kStubPage; // the band's exclusive top
constexpr std::uint32_t kBelowPreferred = kStubBase - kStubPage;
const std::array<std::uint8_t, 3> kStubBytes{0xCD, 0x2E, 0xC3}; // int 2Eh; ret

// The captured world's gate page: 32-bit ntdll base - 0x9000, carrying the
// real far-jump/jump shape the design recorded (10 nonzero bytes).
constexpr std::uint32_t kGateBase = 0x77B87000;
const std::array<std::uint8_t, 10> kGateBytes{0xEA, 0x09, 0x70, 0xB8, 0x77,
                                              0x33, 0x00, 0x41, 0xFF, 0xA7};

constexpr std::uint32_t kNtdllBase = 0x77B90000;
constexpr std::uint32_t kNtdllSize = 0x4000;
constexpr std::uint32_t kSlotRva = 0x2200;
constexpr std::uint32_t kSlotVa = kNtdllBase + kSlotRva;
constexpr std::uint32_t kQueryNumber = 0x19; // the fake NtQueryInformationProcess stub
constexpr std::uint32_t kTerminateNumber = 0x1002;

constexpr std::uint32_t kPageSize = 0x1000;

// The sample is a two-page image: a header page at the image base and the
// code page after it. The Ldr chain carries the sample's own module record,
// so the run attributes the code page's stores to the sample (the write
// ledger's writer verdict needs the module recorded at the image base).
constexpr std::uint32_t kImageBase = 0x00400000;
constexpr std::uint32_t kCodeBase = kImageBase + kPageSize;
constexpr std::uint32_t kStackBase = 0x01000000;
constexpr std::uint32_t kTebBase = 0x7EF00000;
constexpr std::uint32_t kPebBase = 0x7EF01000;
constexpr std::uint32_t kLdrBase = 0x7EF02000;
constexpr std::uint32_t kLdrEntryVa = kLdrBase + 0x200; // the ntdll entry
constexpr std::uint32_t kLdrNameVa = kLdrBase + 0x300;
constexpr std::uint32_t kLdrSampleEntryVa = kLdrBase + 0x100; // the sample's entry
constexpr std::uint32_t kLdrSampleNameVa = kLdrBase + 0x380;

// The sample image's result/argument area.
constexpr std::uint32_t kResultVa = kCodeBase + 0x200;  // eax | retlen | esp | delta
constexpr std::uint32_t kOutBufVa = kCodeBase + 0x220;  // kQueryZero's info buffer
constexpr std::uint32_t kRetLenVa = kCodeBase + 0x240;  // 5th-arg ReturnLength pointer
constexpr std::uint32_t kRawArgsVa = kCodeBase + 0x260; // raw-int-2e edx block
constexpr std::uint32_t kStackVa = kStackBase + 0x800;
constexpr std::uint32_t kTebTransition = 0xC0;
constexpr std::uint32_t kStatusInvalidParameter = 0xC000000DU;
constexpr std::uint32_t kStatusAccessViolation = 0xC0000005U;
constexpr std::uint32_t kCreateNumber = 0x1A;          // NtCreateSection's fixture stub
constexpr std::uint32_t kMapNumber = 0x1B;             // NtMapViewOfSection's fixture stub
constexpr std::uint32_t kDupNumber = 0x1C;             // NtDuplicateObject's fixture stub
constexpr std::uint32_t kProtectNumber = 0x1D;         // NtProtectVirtualMemory's fixture stub
constexpr std::uint32_t kAllocNumber = 0x1E;           // NtAllocateVirtualMemory's fixture stub
constexpr std::uint32_t kOutOfImageTargetRva = 0x8000; // past SizeOfImage, but mapped
constexpr std::uint32_t kForwarderTargetRva = 0x2090;  // inside the export directory

// The runtime-reservation program's data block (inside the code page): one
// status per phase, the section handles and sizes, the per-call argument
// blocks, and the out-parameter slots.
constexpr std::int32_t kPhaseCreate1 = 0;
constexpr std::int32_t kPhaseCreate2 = 1;
constexpr std::int32_t kPhaseViewFirst = 2; // six view phases follow
constexpr std::int32_t kPhaseDupInside = 8;
constexpr std::int32_t kPhaseDupCrossing = 9;
constexpr std::int32_t kPhaseQuery = 10;
constexpr std::int32_t kPhaseAllocInside = 11;
constexpr std::int32_t kPhaseAllocCrossing = 12;
constexpr std::int32_t kPhaseAllocOutSlot = 13;
constexpr std::int32_t kPhaseAllocImplicit = 14;
// The protection requests run last: they are ordinary calls (the engine's
// SEH transition block takes the same treatment), and the program must not
// need to fetch the page again after them.
constexpr std::int32_t kPhaseProtectInside = 15;
constexpr std::int32_t kPhaseProtectCrossing = 16;
constexpr std::int32_t kPhaseCount = 17;
constexpr std::size_t kViewCount = 6;
// One leg per engine stop the reservation program makes (seventeen syscalls
// and the first-write grants), with headroom.
constexpr std::uint64_t kReserveLegs = 32;
constexpr std::size_t kReserveFsQuery = 0x300;          // the FS-form query stub's page offset
constexpr std::uint32_t kRsStatus = kCodeBase + 0x800;  // one status per phase
constexpr std::uint32_t kRsHandle1 = kCodeBase + 0x840; // the 0x1000-byte section
constexpr std::uint32_t kRsHandle2 = kCodeBase + 0x844; // the 0x2000-byte section
// The section handler reads MaximumSize at the pointer width (eight bytes):
// the two slots sit eight bytes apart so neither folds its neighbour in.
constexpr std::uint32_t kRsMaxSize1 = kCodeBase + 0x848;
constexpr std::uint32_t kRsMaxSize2 = kCodeBase + 0x850;
constexpr std::uint32_t kRsViewSize = kCodeBase + 0x858; // the shared *ViewSize slot
constexpr std::uint32_t kRsScratch = kCodeBase + 0x85C;
constexpr std::uint32_t kRsReq = kCodeBase + 0x860;     // requested bases, one per view
constexpr std::uint32_t kRsCreate1 = kCodeBase + 0x880; // 7 dwords
constexpr std::uint32_t kRsCreate2 = kCodeBase + 0x89C; // 7 dwords
constexpr std::uint32_t kRsMap = kCodeBase + 0x8B8;     // 7 dwords per view
constexpr std::uint32_t kRsDup = kCodeBase + 0x960;     // 6 dwords per call (2)
constexpr std::uint32_t kRsProtect = kCodeBase + 0x990; // 6 dwords per call (2)
constexpr std::uint32_t kRsAlloc = kCodeBase + 0x9C0;   // 6 dwords per call (3)
// Eight-byte slots: the protection handler reads the pointer width. They
// sit past the three allocation blocks (0x9C0..0xA07).
constexpr std::uint32_t kRsProtBaseA = kCodeBase + 0xA08;
constexpr std::uint32_t kRsProtSizeA = kRsProtBaseA + 8;
constexpr std::uint32_t kRsProtBaseB = kRsProtSizeA + 8;
constexpr std::uint32_t kRsProtSizeB = kRsProtBaseB + 8;
constexpr std::uint32_t kRsAllocSlots = kCodeBase + 0xA28; // base/size slot per allocation
constexpr std::uint32_t kRsOldProtect = kCodeBase + 0xA40;
constexpr std::uint32_t kRsStatusSentinel = 0xDEADBEEFU;
// The parked *BaseAddress sight (and the allocation out-slot) inside the page.
constexpr std::uint32_t kRsParkedOffset = 0x800;
// Page-aligned (the policy's base validation must pass, so the engine's slot
// guard is what refuses) and distinct from the selected base and from zero.
constexpr std::uint32_t kRsParkedMarker = 0x7FF00000U;

// The opt-in fallback's home - the x86 allocation band's top page - and the
// band's first automatic allocation address (after the range the run maps
// ahead of every sample allocation).
constexpr std::uint32_t kAllocBandTop =
    static_cast<std::uint32_t>(engine::kLayout86.alloc_end) - kStubPage;
constexpr std::uint32_t kAllocBandFirst =
    static_cast<std::uint32_t>(engine::kLayout86.alloc_base) + 0x21000;

constexpr std::uint64_t kEflagsReservedOne = 1U << 1;
constexpr std::uint64_t kEflagsParity = 1U << 2;
constexpr std::uint64_t kEflagsZero = 1U << 6;
constexpr std::uint64_t kEflagsInterruptEnable = 1U << 9;
constexpr std::uint64_t kFixtureRflags =
    kEflagsReservedOne | kEflagsParity | kEflagsZero | kEflagsInterruptEnable;

void put_u16(std::vector<std::uint8_t>& bytes, const std::size_t offset, const std::uint16_t value)
{
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFF);
    bytes[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

void put_u32(std::vector<std::uint8_t>& bytes, const std::size_t offset, const std::uint32_t value)
{
    for (std::size_t byte = 0; byte < 4; ++byte) {
        bytes[offset + byte] = static_cast<std::uint8_t>(value >> (8 * byte));
    }
}

std::uint32_t get_u32(const std::span<const std::uint8_t> bytes, const std::size_t offset)
{
    std::uint32_t value = 0;
    for (std::size_t byte = 0; byte < 4; ++byte) {
        value |= static_cast<std::uint32_t>(bytes[offset + byte]) << (8 * byte);
    }
    return value;
}

enum class DispatchForm {
    kFsPointer,  // the ntdll stub's `call fs:[0xC0]`
    kGlobalSlot, // the stub's tail `jmp [Wow64Transition]` through its own call
    kRawInt2e,   // the synthetic edx-block convention (the unseeded control)
};

enum class SlotShape {
    kValid,            // export resolves, slot inside the image, value mutual
    kExportMissing,    // no Wow64Transition name (ntdll's stub export still present)
    kOutOfImage,       // the export's RVA points past SizeOfImage (target unmapped)
    kValueMismatch,    // the slot holds something other than the pre-seed TEB value
    kOutOfImageMapped, // out-of-image RVA, but the target page exists and matches
    kForwarder,        // the entry is a forwarder; the target bytes hold the gate value
};

// What the captured world puts on the preferred page. Only kExact with the
// incoming TEB pointer naming the page is reusable; every other shape (and
// kExact without the pointer) relocates and leaves the mapping byte for byte.
enum class StubPageShape {
    kAbsent,         // the captured world leaves the preferred page free
    kExact,          // a page at the preferred base whose prefix is the stub
    kForeign,        // a page at the preferred base with other content (executable)
    kForeignData,    // the MPRESS2 shape: a read-only MEM_MAPPED page, first dword 1
    kCrossing,       // a lower-base mapping that crosses into the preferred page
    kCrossingSeeded, // the same crossing mapping, the stub bytes at the preferred page
    kLarger,         // a two-page executable mapping from the preferred base, stub at head
    kExactData,      // stub bytes but a non-executable protection
};

enum class Program {
    kDispatch,            // the query call, the result capture, the terminate
    kDispatchDirtyNextTo, // the same, after dirtying the region below the stub page
    kReserve,             // the runtime-reservation program against the selected page
};

struct WorldOptions {
    DispatchForm form{DispatchForm::kFsPointer};
    bool zero_teb{false};
    // The incoming TEB+0xC0 and the export slot already carry a stub pointer:
    // the preferred page's with an exact page there, otherwise the page below.
    bool preseeded{false};
    StubPageShape stub_page{StubPageShape::kAbsent};
    SlotShape slot{SlotShape::kValid};
    Program program{Program::kDispatch};
    // An exact stub page one below the preferred page (reused only when the
    // incoming TEB pointer names it and the walk reaches it).
    bool seeded_below{false};
    // An occupied page one below the preferred one: the walk must skip it.
    bool block_below{false};
    // An ordinary read-write page right below the selected page, dirtied by
    // the kDispatchDirtyNextTo program.
    bool dirty_next_to{false};
    // Every page of the relocation band is occupied: the walk exhausts it.
    bool fill_band{false};
    // The regions ride the snapshot stream in reverse base order.
    bool reverse_regions{false};
    // The seed runs with the opt-in allocation-band fallback (the test passes
    // Wow64StubOptions to prepare): the selected page is the band's top one.
    bool alloc_fallback{false};
};

struct CraftedWorld {
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> gate_content;
    std::vector<std::uint8_t> teb_content;
    std::vector<std::uint8_t> ntdll_content;
    // The captured content of whatever occupies the preferred page, for the
    // byte-preservation checks. Empty when the page is free.
    std::uint64_t occupied_base{};
    std::vector<std::uint8_t> occupied_content;
    // The dirty program's store target (the region below the selected page).
    std::uint32_t dirty_base{};
};

// True when the seed reuses the world's page at the preferred address.
bool reuses_preferred_page(const WorldOptions& options)
{
    return options.stub_page == StubPageShape::kExact && options.preseeded;
}

// True when something the seed cannot reuse sits on the preferred page.
bool preferred_page_taken(const WorldOptions& options)
{
    if (options.fill_band) {
        return true; // the band filler owns the preferred page like any other
    }
    return options.stub_page != StubPageShape::kAbsent && !reuses_preferred_page(options);
}

// True when the shape on the preferred page is a lower-base mapping: it owns
// the page below the preferred one as well.
bool preferred_shape_crosses(const WorldOptions& options)
{
    return options.stub_page == StubPageShape::kCrossing ||
           options.stub_page == StubPageShape::kCrossingSeeded;
}

// The page the seed must select: the preferred page when it is free or
// reusable, otherwise the first completely free page below it - past the
// pages the world occupies there, and at a reusable one on the way.
std::uint32_t expected_stub_base(const WorldOptions& options)
{
    if (!preferred_page_taken(options)) {
        return kStubBase;
    }
    if (options.alloc_fallback) {
        return kAllocBandTop;
    }
    if (options.seeded_below) {
        return kBelowPreferred; // reused on the walk
    }
    if (options.block_below || preferred_shape_crosses(options)) {
        return kBelowPreferred - kStubPage;
    }
    return kBelowPreferred;
}

bool expected_mapped_by_engine(const WorldOptions& options)
{
    if (reuses_preferred_page(options)) {
        return false;
    }
    return !(preferred_page_taken(options) && options.seeded_below);
}

std::vector<std::uint8_t> stub_page_content()
{
    std::vector<std::uint8_t> page(kStubPage, std::uint8_t{0});
    std::copy(kStubBytes.begin(), kStubBytes.end(), page.begin());
    // A nonzero marker at the parked sight the reservation program points its
    // *BaseAddress at: a refusal there cannot be explained by the zero the
    // slot would otherwise read.
    put_u32(page, kRsParkedOffset, kRsParkedMarker);
    return page;
}

// Emits the sample program: the optional dirtying of the region below the
// stub page (dirty_address, 0 = none), the dispatch call, the result capture,
// and the terminate. The query call pushes all five arguments before the
// outer call - the two return addresses the int-2E transition convention
// expects sit between the arguments and the gate.
std::vector<std::uint8_t> craft_code_page(const DispatchForm form,
                                          const std::uint32_t dirty_address = 0)
{
    std::vector<std::uint8_t> page(kPageSize, std::uint8_t{0});
    const auto put8 = [&](const std::size_t at, const std::uint8_t value) { page[at] = value; };
    const auto put32 = [&](const std::size_t at, const std::uint32_t value) {
        put_u32(page, at, value);
    };
    // Fixed stub offsets; the entry below branches into them.
    constexpr std::size_t kFsQuery = 0x100;
    constexpr std::size_t kFsTerm = 0x120;
    constexpr std::size_t kSlotQuery = 0x140;
    constexpr std::size_t kSlotDispatch = 0x160;
    constexpr std::size_t kSlotTerm = 0x170;

    std::size_t at = 0;
    if (dirty_address != 0) {
        // mov dword ptr [dirty_address + 0x400], 0x13572468 (then +0x404): two
        // sample-code stores into the ordinary region below the stub page.
        const std::array<std::pair<std::uint32_t, std::uint32_t>, 2> stores{{
            {0x400, 0x13572468U},
            {0x404, 0x2468ACE0U},
        }};
        for (const auto& [offset, value] : stores) {
            put8(at++, 0xC7);
            put8(at++, 0x05);
            put32(at, dirty_address + offset);
            at += 4;
            put32(at, value);
            at += 4;
        }
    }

    if (form == DispatchForm::kRawInt2e) {
        // mov eax, NtTerminateProcess; mov edx, args; int 2Eh; jmp $
        put8(at++, 0xB8);
        put32(at, kTerminateNumber);
        at += 4;
        put8(at++, 0xBA);
        put32(at, kRawArgsVa);
        at += 4;
        put8(at++, 0xCD);
        put8(at++, 0x2E);
        put8(at++, 0xEB);
        put8(at++, 0xFE);
        put32(kRawArgsVa - kCodeBase, 0xFFFFFFFFu); // ProcessHandle (-1)
        put32(kRawArgsVa - kCodeBase + 4, 0x1234);  // ExitStatus
        return page;
    }

    const bool fs = form == DispatchForm::kFsPointer;
    const std::size_t query_stub = fs ? kFsQuery : kSlotQuery;
    const std::size_t term_stub = fs ? kFsTerm : kSlotTerm;

    // Entry: baseline ESP, push the five query arguments, call the stub,
    // harvest EAX / ReturnLength / the ESP delta, then terminate.
    // mov [kResultVa + 8], esp
    put8(at++, 0x89);
    put8(at++, 0x25);
    put32(at, kResultVa + 8);
    at += 4;
    // push dword ptr [kRetLenVa]   (argument 5: PLARGE_INTEGER ReturnLength)
    put8(at++, 0xFF);
    put8(at++, 0x35);
    put32(at, kRetLenVa);
    at += 4;
    // push 0x10                    (argument 4: Length)
    put8(at++, 0x6A);
    put8(at++, 0x10);
    // push kOutBufVa               (argument 3: info buffer)
    put8(at++, 0x68);
    put32(at, kOutBufVa);
    at += 4;
    // push 0                       (argument 2: info class)
    put8(at++, 0x6A);
    put8(at++, 0x00);
    // push -1                      (argument 1: process handle)
    put8(at++, 0x6A);
    put8(at++, 0xFF);
    // call query_stub
    put8(at++, 0xE8);
    put32(at, static_cast<std::uint32_t>(query_stub) - (static_cast<std::uint32_t>(at) + 4));
    at += 4;
    // add esp, 20
    put8(at++, 0x83);
    put8(at++, 0xC4);
    put8(at++, 0x14);
    // mov [kResultVa], eax
    put8(at++, 0xA3);
    put32(at, kResultVa);
    at += 4;
    // mov ecx, [kRetLenVa]; mov [kResultVa + 4], ecx
    put8(at++, 0x8B);
    put8(at++, 0x0D);
    put32(at, kRetLenVa);
    at += 4;
    put8(at++, 0x89);
    put8(at++, 0x0D);
    put32(at, kResultVa + 4);
    at += 4;
    // mov edx, esp; mov ecx, [kResultVa + 8]; sub ecx, edx
    put8(at++, 0x89);
    put8(at++, 0xE2);
    put8(at++, 0x8B);
    put8(at++, 0x0D);
    put32(at, kResultVa + 8);
    at += 4;
    put8(at++, 0x29);
    put8(at++, 0xD1);
    // mov [kResultVa + 0xC], ecx
    put8(at++, 0x89);
    put8(at++, 0x0D);
    put32(at, kResultVa + 0xC);
    at += 4;
    // push 0 (argument 2: unused); push -1 (argument 1: handle)
    put8(at++, 0x6A);
    put8(at++, 0x00);
    put8(at++, 0x6A);
    put8(at++, 0xFF);
    // call term_stub
    put8(at++, 0xE8);
    put32(at, static_cast<std::uint32_t>(term_stub) - (static_cast<std::uint32_t>(at) + 4));
    at += 4;
    // add esp, 8
    put8(at++, 0x83);
    put8(at++, 0xC4);
    put8(at++, 0x08);
    // jmp $ (the terminate handler stops the run; this is the crash-free floor)
    put8(at++, 0xEB);
    put8(at++, 0xFE);
    EXPECT_LT(at, 0x100) << "entry must not collide with the stub area";

    const auto emit_fs_stub = [&](const std::size_t stub_at, const std::uint32_t number) {
        std::size_t cursor = stub_at;
        put8(cursor++, 0xB8);
        put32(cursor, number);
        cursor += 4;
        put8(cursor++, 0x64); // fs:
        put8(cursor++, 0xFF); // call dword ptr
        put8(cursor++, 0x15);
        put32(cursor, kTebTransition);
        cursor += 4;
        put8(cursor++, 0xC3); // ret
    };
    const auto emit_slot_stub = [&](const std::size_t stub_at, const std::uint32_t number) {
        std::size_t cursor = stub_at;
        put8(cursor++, 0xB8);
        put32(cursor, number);
        cursor += 4;
        put8(cursor++, 0xE8); // call slot_dispatch (pushes its own return address)
        put32(cursor,
              static_cast<std::uint32_t>(kSlotDispatch) - static_cast<std::uint32_t>(cursor + 4));
        cursor += 4;
        put8(cursor++, 0xC3); // ret
    };

    if (fs) {
        emit_fs_stub(kFsQuery, kQueryNumber);
        emit_fs_stub(kFsTerm, kTerminateNumber);
    } else {
        emit_slot_stub(kSlotQuery, kQueryNumber);
        emit_slot_stub(kSlotTerm, kTerminateNumber);
        std::size_t cursor = kSlotDispatch;
        put8(cursor++, 0xFF); // jmp dword ptr [slot]
        put8(cursor++, 0x25);
        put32(cursor, kSlotVa);
    }

    // Data: a deliberately dirty info buffer and ReturnLength slot, so the
    // handler's writes are visible; the result block starts zero.
    for (std::size_t i = 0; i < 0x10; ++i) {
        page[kOutBufVa - kCodeBase + i] = 0xAA;
    }
    put32(kRetLenVa - kCodeBase, kRetLenVa);
    return page;
}

// The runtime-reservation program, every address relative to the selected
// stub page S: two sections (0x1000- and 0x2000-byte views), then the
// refusals and the adjacent successes. Same-site and lower-base crossing
// commits are refused, a *BaseAddress and a *ViewSize pointer parked inside
// the page are refused, the page below and the one under it commit. A handle
// duplicated into the page, and a four-byte span reaching into it from
// below, are refused. Protection requests over the page, and crossing into
// it, are refused. Allocations asking for the page, or crossing it, land
// elsewhere, and the automatic allocation still starts at the band's first
// address. One FS-form query at the end proves the page still executes.
// Raw int-2E calls with the edx argument-block convention throughout (the
// reservation regression is about the handlers' commit/writeback behavior,
// not about the stub-page transit, which the other cases pin).
std::vector<std::uint8_t> craft_reserve_code_page(const std::uint32_t stub)
{
    std::vector<std::uint8_t> page(kPageSize, std::uint8_t{0});
    const auto put8 = [&](const std::size_t at, const std::uint8_t value) { page[at] = value; };
    const auto put32 = [&](const std::size_t at, const std::uint32_t value) {
        put_u32(page, at, value);
    };

    // ---- the data block ----
    // Every status slot starts with a sentinel: a phase that never reaches its
    // store (a run that stopped early) cannot be mistaken for a success.
    for (std::int32_t phase = 0; phase < kPhaseCount; ++phase) {
        put32(kRsStatus - kCodeBase + 4 * static_cast<std::uint32_t>(phase), kRsStatusSentinel);
    }
    put32(kRsMaxSize1 - kCodeBase, kStubPage);
    put32(kRsMaxSize2 - kCodeBase, 2 * kStubPage);
    // create blocks: arg0=&handle, arg1..2=0, arg3=&maxsize, arg4=PAGE_READWRITE,
    // arg5=allocation attributes 0, arg6=file handle 0 (pagefile-backed)
    put32(kRsCreate1 - kCodeBase + 0, kRsHandle1);
    put32(kRsCreate1 - kCodeBase + 12, kRsMaxSize1);
    put32(kRsCreate1 - kCodeBase + 16, kPageReadwrite);
    put32(kRsCreate2 - kCodeBase + 0, kRsHandle2);
    put32(kRsCreate2 - kCodeBase + 12, kRsMaxSize2);
    put32(kRsCreate2 - kCodeBase + 16, kPageReadwrite);

    struct ViewPhase {
        std::uint32_t handle;
        std::uint32_t requested;
        std::uint32_t base_ptr; // 0 = the phase's own requested-base slot
        std::uint32_t size_ptr; // 0 = the shared ViewSize slot
    };
    const std::array<ViewPhase, kViewCount> views{{
        {kRsHandle1, stub, 0, 0},                                      // same site
        {kRsHandle2, stub - kStubPage, 0, 0},                          // crossing from below
        {kRsHandle1, stub - kStubPage, 0, 0},                          // adjacent below
        {kRsHandle1, stub - 2 * kStubPage, stub + kRsParkedOffset, 0}, // *BaseAddress inside
        {kRsHandle1, stub - 2 * kStubPage, 0, stub + 0x900},           // *ViewSize inside
        {kRsHandle1, stub - 2 * kStubPage, 0, 0},                      // second adjacent below
    }};
    // Map blocks: arg0=handle (patched at run time), arg1=process -1,
    // arg2=*BaseAddress, arg3=*ZeroBits, arg4=CommitSize, arg5=*SectionOffset,
    // arg6=*ViewSize.
    for (std::size_t phase = 0; phase < views.size(); ++phase) {
        const auto& view = views[phase];
        const std::size_t block = (kRsMap - kCodeBase) + 0x1C * phase;
        const std::uint32_t requested_slot = kRsReq + 4 * static_cast<std::uint32_t>(phase);
        put32(requested_slot - kCodeBase, view.requested);
        put32(block + 0, 0);
        put32(block + 4, 0xFFFFFFFFU);
        put32(block + 8, view.base_ptr != 0 ? view.base_ptr : requested_slot);
        put32(block + 12, kRsScratch);
        put32(block + 16, kRsScratch);
        put32(block + 20, kRsScratch);
        put32(block + 24, view.size_ptr != 0 ? view.size_ptr : kRsViewSize);
    }
    // Handle duplication blocks: source process -1, source handle -1, target
    // process -1, the target pointer, no desired access, no options. The
    // first target sits inside the page; the second is a four-byte span
    // reaching into it from below (the page below committed at phase 4).
    const auto emit_dup_block = [&](const std::size_t index, const std::uint32_t target) {
        const std::size_t block = (kRsDup - kCodeBase) + 0x18 * index;
        put32(block + 0, 0xFFFFFFFFU);
        put32(block + 4, 0xFFFFFFFFU);
        put32(block + 8, 0xFFFFFFFFU);
        put32(block + 12, target);
    };
    emit_dup_block(0, stub + 0x800);
    emit_dup_block(1, stub - 2);

    // Protection: process -1, *BaseAddress, *RegionSize, NewProtect,
    // *OldProtect. The handler reads the pointer width at the two pointers.
    put32(kRsProtBaseA - kCodeBase, stub);
    put32(kRsProtSizeA - kCodeBase, kStubPage);
    put32(kRsProtBaseB - kCodeBase, stub - kStubPage);
    put32(kRsProtSizeB - kCodeBase, 2 * kStubPage);
    const auto emit_protect_block = [&](const std::size_t index, const std::uint32_t base_slot,
                                        const std::uint32_t size_slot,
                                        const std::uint32_t protect) {
        const std::size_t block = (kRsProtect - kCodeBase) + 0x18 * index;
        put32(block + 0, 0xFFFFFFFFU);
        put32(block + 4, base_slot);
        put32(block + 8, size_slot);
        put32(block + 12, protect);
        put32(block + 16, kRsOldProtect);
    };
    emit_protect_block(0, kRsProtBaseA, kRsProtSizeA, kPageNoaccess);
    emit_protect_block(1, kRsProtBaseB, kRsProtSizeB, kPageReadwrite);

    // Allocation: process -1, *BaseAddress, ZeroBits, *RegionSize,
    // AllocationType (MEM_COMMIT|MEM_RESERVE), Protect. A asks for the page,
    // B crosses it from below, I passes no preference.
    put32(kRsAllocSlots - kCodeBase + 0, stub);
    put32(kRsAllocSlots - kCodeBase + 4, kStubPage);
    put32(kRsAllocSlots - kCodeBase + 8, stub - kStubPage);
    put32(kRsAllocSlots - kCodeBase + 12, 2 * kStubPage);
    put32(kRsAllocSlots - kCodeBase + 16, 0);
    put32(kRsAllocSlots - kCodeBase + 20, kStubPage);
    const auto emit_alloc_block = [&](const std::size_t index, const std::uint32_t base_slot,
                                      const std::uint32_t size_slot) {
        const std::size_t block = (kRsAlloc - kCodeBase) + 0x18 * index;
        put32(block + 0, 0xFFFFFFFFU);
        put32(block + 4, base_slot);
        put32(block + 8, 0);
        put32(block + 12, size_slot);
        put32(block + 16, 0x3000);
        put32(block + 20, kPageReadwrite);
    };
    emit_alloc_block(0, kRsAllocSlots + 0, kRsAllocSlots + 4);
    emit_alloc_block(1, kRsAllocSlots + 8, kRsAllocSlots + 12);
    // The out-slot phase asks the engine to report into the page itself.
    emit_alloc_block(2, stub + kRsParkedOffset, kRsAllocSlots + 20);
    emit_alloc_block(3, kRsAllocSlots + 16, kRsAllocSlots + 20);
    // The terminate argument block and the query's ReturnLength pointer.
    put32(kRawArgsVa - kCodeBase, 0xFFFFFFFFU);
    put32(kRawArgsVa - kCodeBase + 4, 0x1234U);
    put32(kRetLenVa - kCodeBase, kRetLenVa);

    // ---- the program ----
    std::size_t at = 0;
    const auto emit_raw_call = [&](const std::uint32_t number, const std::uint32_t block,
                                   const std::int32_t phase) {
        // mov eax, number; mov edx, block; int 2Eh; mov [status + 4*phase], eax
        put8(at++, 0xB8);
        put32(at, number);
        at += 4;
        put8(at++, 0xBA);
        put32(at, block);
        at += 4;
        put8(at++, 0xCD);
        put8(at++, 0x2E);
        put8(at++, 0xA3);
        put32(at, kRsStatus + 4 * static_cast<std::uint32_t>(phase));
        at += 4;
    };
    const auto patch_handle = [&](const std::uint32_t handle, const std::uint32_t block) {
        // mov eax, [handle]; mov [block], eax
        put8(at++, 0xA1);
        put32(at, handle);
        at += 4;
        put8(at++, 0xA3);
        put32(at, block);
        at += 4;
    };
    emit_raw_call(kCreateNumber, kRsCreate1, kPhaseCreate1);
    emit_raw_call(kCreateNumber, kRsCreate2, kPhaseCreate2);
    for (std::size_t phase = 0; phase < views.size(); ++phase) {
        const std::uint32_t block = kRsMap + 0x1C * static_cast<std::uint32_t>(phase);
        patch_handle(views[phase].handle, block);
        emit_raw_call(kMapNumber, block, kPhaseViewFirst + static_cast<std::int32_t>(phase));
    }
    emit_raw_call(kDupNumber, kRsDup, kPhaseDupInside);
    emit_raw_call(kDupNumber, kRsDup + 0x18, kPhaseDupCrossing);
    emit_raw_call(kAllocNumber, kRsAlloc, kPhaseAllocInside);
    emit_raw_call(kAllocNumber, kRsAlloc + 0x18, kPhaseAllocCrossing);
    emit_raw_call(kAllocNumber, kRsAlloc + 0x30, kPhaseAllocOutSlot);
    emit_raw_call(kAllocNumber, kRsAlloc + 0x48, kPhaseAllocImplicit);
    // One FS-form query through the transition: the five arguments, the call,
    // the cleanup, and the status capture. It runs before the protection
    // phases, which may leave the page non-executable.
    put8(at++, 0xFF); // push dword ptr [kRetLenVa]
    put8(at++, 0x35);
    put32(at, kRetLenVa);
    at += 4;
    put8(at++, 0x6A); // push 0x10
    put8(at++, 0x10);
    put8(at++, 0x68); // push kOutBufVa
    put32(at, kOutBufVa);
    at += 4;
    put8(at++, 0x6A); // push 0
    put8(at++, 0x00);
    put8(at++, 0x6A); // push -1
    put8(at++, 0xFF);
    put8(at++, 0xE8); // call kReserveFsQuery
    put32(at, static_cast<std::uint32_t>(kReserveFsQuery) - (static_cast<std::uint32_t>(at) + 4));
    at += 4;
    put8(at++, 0x83); // add esp, 20
    put8(at++, 0xC4);
    put8(at++, 0x14);
    put8(at++, 0xA3); // mov [status + 4*kPhaseQuery], eax
    put32(at, kRsStatus + 4 * static_cast<std::uint32_t>(kPhaseQuery));
    at += 4;
    emit_raw_call(kProtectNumber, kRsProtect, kPhaseProtectInside);
    emit_raw_call(kProtectNumber, kRsProtect + 0x18, kPhaseProtectCrossing);
    // Terminate: NtTerminateProcess(-1, 0x1234), the raw shape.
    put8(at++, 0xB8);
    put32(at, kTerminateNumber);
    at += 4;
    put8(at++, 0xBA);
    put32(at, kRawArgsVa);
    at += 4;
    put8(at++, 0xCD);
    put8(at++, 0x2E);
    put8(at++, 0xEB);
    put8(at++, 0xFE); // jmp $ (the terminate handler stops the run)
    EXPECT_LT(at, kReserveFsQuery) << "entry must not collide with the fs stub";
    // The FS-form query stub: mov eax, number; call fs:[0xC0]; ret
    std::size_t cursor = kReserveFsQuery;
    put8(cursor++, 0xB8);
    put32(cursor, kQueryNumber);
    cursor += 4;
    put8(cursor++, 0x64); // fs:
    put8(cursor++, 0xFF); // call dword ptr
    put8(cursor++, 0x15);
    put32(cursor, kTebTransition);
    cursor += 4;
    put8(cursor++, 0xC3); // ret
    return page;
}

// A PE32 ntdll image: headers, .text (the Nt stubs), .rdata (export
// directory, names, and the Wow64Transition data slot). Six Nt stubs in the
// wow64 call shape the number map decodes (B8...BA..FF D2); the edx immediate
// is never executed - every dispatch runs through the code page's own stubs.
std::vector<std::uint8_t> craft_ntdll_image(const SlotShape slot_shape, const bool preseeded,
                                            const std::uint32_t preseed_pointer)
{
    std::vector<std::uint8_t> image(kNtdllSize, std::uint8_t{0});
    image[0] = 'M';
    image[1] = 'Z';
    put_u32(image, 0x3C, 0x40);
    put_u32(image, 0x40, 0x00004550);
    put_u16(image, 0x44, 0x014C); // machine: i386
    put_u16(image, 0x46, 2);      // sections
    put_u16(image, 0x54, 0xE0);   // optional header bytes
    constexpr std::size_t kOptional = 0x58;
    put_u16(image, kOptional, 0x010B); // PE32
    put_u32(image, kOptional + 16, 0x1000);
    put_u32(image, kOptional + 20, 0x1000);
    put_u32(image, kOptional + 24, 0x2000);
    put_u32(image, kOptional + 28, kNtdllBase);
    put_u32(image, kOptional + 32, 0x1000);
    put_u32(image, kOptional + 36, 0x200);
    put_u32(image, kOptional + 56, kNtdllSize);
    put_u32(image, kOptional + 60, 0x400);
    put_u16(image, kOptional + 68, 3);
    put_u32(image, kOptional + 92, 16);
    constexpr std::size_t kExportRva = 0x2000;
    constexpr std::size_t kExportSize = 0x100;
    // .rdata: the export directory, then the function, name and ordinal
    // arrays, the forwarder target, and the name strings from 0x20A0.
    constexpr std::size_t kFunctions = 0x2040;
    constexpr std::size_t kNames = 0x2060;
    constexpr std::size_t kOrdinals = 0x2080;
    constexpr std::size_t kModuleNameRva = 0x21A0;
    // The export directory always stays: kExportMissing drops only the
    // Wow64Transition name entry, so the degradation is exactly "the seed
    // cannot resolve the slot" - the number map's Nt stubs survive it. (A
    // missing directory would take the whole number map down with it and the
    // FS query would lose its handler - a different world than this shape
    // means to exercise.)
    put_u32(image, kOptional + 0x60, kExportRva);
    put_u32(image, kOptional + 0x64, kExportSize);
    constexpr std::size_t kSectionTable = kOptional + 0xE0;
    const auto section = [&](const std::size_t at, const char* name, const std::uint32_t rva,
                             const std::uint32_t raw, const std::uint32_t chars) {
        std::copy_n(name, std::char_traits<char>::length(name), image.begin() + at);
        put_u32(image, at + 8, 0x1000);
        put_u32(image, at + 12, rva);
        put_u32(image, at + 16, 0x1000);
        put_u32(image, at + 20, raw);
        put_u32(image, at + 36, chars);
    };
    section(kSectionTable, ".text", 0x1000, 0x400, 0x60000020);
    section(kSectionTable + 40, ".rdata", 0x2000, 0x1400, 0x40000040);

    // The Nt stubs. The number map registers them by name, so the query and
    // the reservation program's calls all reach their builtins.
    struct NtExport {
        std::uint32_t stub_rva;
        std::uint32_t name_rva;
        const char* name;
        std::uint32_t number;
    };
    static constexpr std::array<NtExport, 6> kNtExports{{
        {0x1010, 0x20A0, "NtQueryInformationProcess", kQueryNumber},
        {0x1030, 0x20E0, "NtCreateSection", kCreateNumber},
        {0x1050, 0x2100, "NtMapViewOfSection", kMapNumber},
        {0x1070, 0x2120, "NtDuplicateObject", kDupNumber},
        {0x1090, 0x2140, "NtProtectVirtualMemory", kProtectNumber},
        {0x10B0, 0x2160, "NtAllocateVirtualMemory", kAllocNumber},
    }};
    for (const auto& nt : kNtExports) {
        std::array<std::uint8_t, 12> stub{0xB8, 0, 0, 0, 0, 0xBA, 0, 0, 0, 0, 0xFF, 0xD2};
        for (std::size_t byte = 0; byte < 4; ++byte) {
            stub[1 + byte] = static_cast<std::uint8_t>(nt.number >> (8 * byte));
        }
        std::copy(stub.begin(), stub.end(), image.begin() + nt.stub_rva);
        std::copy_n(nt.name, std::char_traits<char>::length(nt.name), image.begin() + nt.name_rva);
    }

    // Export directory: seven functions. Index 3 is the Wow64Transition slot.
    const bool slot_name_present = slot_shape != SlotShape::kExportMissing;
    put_u32(image, kExportRva + 0x0C, static_cast<std::uint32_t>(kModuleNameRva)); // Name RVA
    put_u32(image, kExportRva + 0x10, 1);                                          // Base
    put_u32(image, kExportRva + 0x14, 7);                         // NumberOfFunctions
    put_u32(image, kExportRva + 0x18, slot_name_present ? 7 : 6); // NumberOfNames
    put_u32(image, kExportRva + 0x1C, static_cast<std::uint32_t>(kFunctions));
    put_u32(image, kExportRva + 0x20, static_cast<std::uint32_t>(kNames));
    put_u32(image, kExportRva + 0x24, static_cast<std::uint32_t>(kOrdinals));
    for (std::size_t index = 0; index < kNtExports.size(); ++index) {
        const std::size_t ordinal = index < 3 ? index : index + 1;
        put_u32(image, kFunctions + 4 * ordinal, kNtExports[index].stub_rva);
        put_u32(image, kNames + 4 * ordinal, kNtExports[index].name_rva);
        put_u16(image, kOrdinals + 2 * ordinal, static_cast<std::uint16_t>(ordinal));
    }
    put_u32(image, kFunctions + 4 * 3,
            slot_shape == SlotShape::kOutOfImageMapped ? kOutOfImageTargetRva
            : slot_shape == SlotShape::kForwarder      ? kForwarderTargetRva
            : slot_shape == SlotShape::kOutOfImage     ? kOutOfImageTargetRva
                                                       : kSlotRva); // [3] slot
    put_u32(image, kNames + 4 * 3, slot_name_present ? 0x20C0 : 0);
    put_u16(image, kOrdinals + 2 * 3, 3);
    const char* slot_name = "Wow64Transition";
    std::copy_n(slot_name, std::char_traits<char>::length(slot_name), image.begin() + 0x20C0);
    const char* module_name = "ntdll.dll";
    std::copy_n(module_name, std::char_traits<char>::length(module_name),
                image.begin() + kModuleNameRva);
    // The forwarder target bytes: the four dwords a loose resolver would
    // treat as the slot hold the captured gate value, so a write that ignored
    // the forwarder skip shows up in the assertion.
    if (slot_shape == SlotShape::kForwarder) {
        put_u32(image, kForwarderTargetRva, kGateBase);
    }

    const std::uint32_t slot_value = preseeded                                 ? preseed_pointer
                                     : slot_shape == SlotShape::kValueMismatch ? kGateBase + 0x100
                                                                               : kGateBase;
    put_u32(image, kSlotRva, slot_value);
    return image;
}

// The sample image's header page: a PE32 whose single section is the code
// page (RVA 0x1000, entry there), SizeOfImage two pages.
std::vector<std::uint8_t> craft_sample_header_page()
{
    std::vector<std::uint8_t> page(kPageSize, std::uint8_t{0});
    page[0] = 'M';
    page[1] = 'Z';
    put_u32(page, 0x3C, 0x40);
    put_u32(page, 0x40, 0x00004550);
    put_u16(page, 0x44, 0x014C); // machine: i386
    put_u16(page, 0x46, 1);      // sections
    put_u16(page, 0x54, 0xE0);   // optional header bytes
    constexpr std::size_t kOptional = 0x58;
    put_u16(page, kOptional, 0x010B);             // PE32
    put_u32(page, kOptional + 16, kPageSize);     // AddressOfEntryPoint
    put_u32(page, kOptional + 20, 0x1000);        // BaseOfCode
    put_u32(page, kOptional + 28, kImageBase);    // ImageBase
    put_u32(page, kOptional + 32, 0x1000);        // SectionAlignment
    put_u32(page, kOptional + 36, 0x200);         // FileAlignment
    put_u32(page, kOptional + 56, 2 * kPageSize); // SizeOfImage
    put_u32(page, kOptional + 60, 0x400);         // SizeOfHeaders
    put_u16(page, kOptional + 68, 3);             // Subsystem: console
    put_u32(page, kOptional + 92, 16);            // NumberOfRvaAndSizes
    constexpr std::size_t kSectionTable = kOptional + 0xE0;
    const char* section_name = ".text";
    std::copy_n(section_name, std::char_traits<char>::length(section_name),
                page.begin() + kSectionTable);
    put_u32(page, kSectionTable + 12, kPageSize);  // VirtualAddress
    put_u32(page, kSectionTable + 16, kPageSize);  // SizeOfRawData
    put_u32(page, kSectionTable + 20, 0x400);      // PointerToRawData
    put_u32(page, kSectionTable + 36, 0x60000020); // code | execute | read
    return page;
}

CraftedWorld craft_world(const WorldOptions& options)
{
    CraftedWorld world;
    const std::uint32_t preseed_pointer = options.seeded_below ? kBelowPreferred : kStubBase;
    const std::uint32_t stub = expected_stub_base(options);
    // The dirty program's target: the page right below the selected one.
    world.dirty_base = options.dirty_next_to ? stub - kStubPage : 0;

    // TEB/PEB/Ldr: the folded-name module walk's minimal chain.
    std::vector<std::uint8_t> teb(kPageSize, std::uint8_t{0});
    std::vector<std::uint8_t> peb(kPageSize, std::uint8_t{0});
    std::vector<std::uint8_t> ldr(kPageSize, std::uint8_t{0});
    const std::uint32_t teb_pointer =
        options.zero_teb ? 0 : (options.preseeded ? preseed_pointer : kGateBase);
    put_u32(teb, kTebTransition, teb_pointer);
    put_u32(teb, 0x30, kPebBase);
    put_u32(peb, 0x0C, kLdrBase);
    // The load-order list: the sample's entry first, then ntdll (its Flink
    // is zero: the end of the chain).
    put_u32(ldr, 0x0C, kLdrSampleEntryVa);
    put_u32(ldr, kLdrSampleEntryVa - kLdrBase + 0x00, kLdrEntryVa); // Flink -> ntdll
    put_u32(ldr, kLdrSampleEntryVa - kLdrBase + 0x18, kImageBase);
    put_u32(ldr, kLdrSampleEntryVa - kLdrBase + 0x20, 2 * kPageSize);
    put_u16(ldr, kLdrSampleEntryVa - kLdrBase + 0x2C, 10); // "sample.exe" narrow
    put_u32(ldr, kLdrSampleEntryVa - kLdrBase + 0x30, kLdrSampleNameVa);
    const char* sample_name = "sample.exe";
    std::copy_n(sample_name, 10, ldr.begin() + (kLdrSampleNameVa - kLdrBase));
    put_u32(ldr, kLdrEntryVa - kLdrBase + 0x18, kNtdllBase);
    put_u32(ldr, kLdrEntryVa - kLdrBase + 0x20, kNtdllSize);
    put_u16(ldr, kLdrEntryVa - kLdrBase + 0x2C, 9); // "ntdll.dll" narrow
    put_u32(ldr, kLdrEntryVa - kLdrBase + 0x30, kLdrNameVa);
    const char* name = "ntdll.dll";
    std::copy_n(name, 9, ldr.begin() + (kLdrNameVa - kLdrBase));

    std::vector<std::uint8_t> gate(kPageSize, std::uint8_t{0});
    std::copy(kGateBytes.begin(), kGateBytes.end(), gate.begin());

    auto ntdll = craft_ntdll_image(options.slot, options.preseeded, preseed_pointer);
    std::vector<std::uint8_t> code;
    switch (options.program) {
    case Program::kDispatch:
        code = craft_code_page(options.form);
        break;
    case Program::kDispatchDirtyNextTo:
        code = craft_code_page(options.form, world.dirty_base);
        break;
    case Program::kReserve:
        code = craft_reserve_code_page(stub);
        break;
    }

    struct RegionSpec {
        std::uint64_t base;
        std::uint64_t size;
        std::uint32_t protection;
        std::uint32_t type;
        bool content_present{true};
        std::vector<std::uint8_t> content;
    };
    std::vector<RegionSpec> regions{
        {kImageBase, kPageSize, kPageReadonly, kMemImage, true, craft_sample_header_page()},
        {kCodeBase, kPageSize, kPageExecuteReadwrite, kMemImage, true, code},
        {kStackBase, kPageSize, kPageReadwrite, kMemPrivate, true,
         std::vector<std::uint8_t>(kPageSize, 0x5A)},
        {kGateBase, kPageSize, kPageExecuteRead, kMemImage, true, gate},
        {kNtdllBase, kNtdllSize, kPageReadonly, kMemImage, true, ntdll},
        {kTebBase, kPageSize, kPageReadwrite, kMemPrivate, true, teb},
        {kPebBase, kPageSize, kPageReadwrite, kMemPrivate, true, peb},
        {kLdrBase, kPageSize, kPageReadwrite, kMemPrivate, true, ldr},
    };
    // Whatever occupies the preferred page, recorded for the byte checks.
    const auto occupy = [&](const std::uint32_t base, std::vector<std::uint8_t> content,
                            const std::uint32_t protection, const std::uint32_t type) {
        world.occupied_base = base;
        world.occupied_content = content;
        regions.push_back({base, content.size(), protection, type, true, std::move(content)});
    };
    const auto filled = [](const std::uint32_t size, const std::uint8_t fill) {
        return std::vector<std::uint8_t>(size, fill);
    };
    switch (options.stub_page) {
    case StubPageShape::kAbsent:
        break;
    case StubPageShape::kExact:
        occupy(kStubBase, stub_page_content(), kPageExecuteRead, kMemImage);
        break;
    case StubPageShape::kForeign:
        occupy(kStubBase, filled(kStubPage, 0xCC), kPageExecuteRead, kMemImage);
        break;
    case StubPageShape::kForeignData: {
        // The MPRESS2 capture's shape: a read-only pagefile-backed mapping
        // whose first dword is 1, riding the image layout.
        auto page = filled(kStubPage, 0x00);
        put_u32(page, 0, 1);
        occupy(kStubBase, std::move(page), kPageReadonly, kMemMapped);
        break;
    }
    case StubPageShape::kCrossing:
        occupy(kStubBase - kStubPage, filled(2 * kStubPage, 0x90), kPageExecuteRead, kMemImage);
        break;
    case StubPageShape::kCrossingSeeded: {
        auto page = filled(2 * kStubPage, 0x90);
        std::copy(kStubBytes.begin(), kStubBytes.end(), page.begin() + kStubPage);
        occupy(kStubBase - kStubPage, std::move(page), kPageExecuteRead, kMemImage);
        break;
    }
    case StubPageShape::kLarger: {
        auto page = filled(2 * kStubPage, 0x00);
        std::copy(kStubBytes.begin(), kStubBytes.end(), page.begin());
        occupy(kStubBase, std::move(page), kPageExecuteRead, kMemImage);
        break;
    }
    case StubPageShape::kExactData:
        // the stub prefix on a data page: the bytes match, the execute right
        // does not - the int-2E hook would die fetching here
        occupy(kStubBase, stub_page_content(), kPageReadwrite, kMemImage);
        break;
    }
    if (options.seeded_below) {
        regions.push_back(
            {kBelowPreferred, kStubPage, kPageExecuteRead, kMemImage, true, stub_page_content()});
    }
    if (options.block_below) {
        regions.push_back({kBelowPreferred, kStubPage, kPageExecuteRead, kMemImage, true,
                           filled(kStubPage, 0xCC)});
    }
    if (options.dirty_next_to) {
        regions.push_back(
            {world.dirty_base, kStubPage, kPageReadwrite, kMemPrivate, true, filled(kStubPage, 0)});
    }
    if (options.fill_band) {
        // Every page of the relocation band, as one content-absent mapping:
        // mapped, but carrying no bytes to compare or copy.
        regions.push_back(
            {kScanFloor, kScanTop - kScanFloor, kPageNoaccess, kMemPrivate, false, {}});
    }
    if (options.slot == SlotShape::kOutOfImageMapped) {
        // the out-of-image RVA's target page: mapped, holding the gate value,
        // so "the degradation wrote there anyway" is observable
        std::vector<std::uint8_t> target(kPageSize, std::uint8_t{0});
        put_u32(target, 0, kGateBase);
        regions.push_back({kNtdllBase + kOutOfImageTargetRva, kPageSize, kPageReadwrite,
                           kMemPrivate, true, std::move(target)});
    }
    std::ranges::sort(regions, {}, &RegionSpec::base);
    if (options.reverse_regions) {
        std::reverse(regions.begin(), regions.end());
    }

    snapshot::Registers registers{};
    registers.gpr[static_cast<std::size_t>(snapshot::Gpr::kRsp)] = kStackVa;
    registers.rip = kCodeBase;
    registers.rflags = kFixtureRflags;

    snapshot::Metadata metadata{};
    metadata.bitness = snapshot::kBitness32;
    metadata.peb_address = kPebBase;
    metadata.teb_address = kTebBase;
    metadata.image_base = kImageBase;
    metadata.entry_address = kCodeBase;
    std::copy_n(code.begin(), metadata.original_entry_bytes.size(),
                metadata.original_entry_bytes.begin());

    std::ostringstream out;
    snapshot::Writer writer{out};
    bool serialized = writer
                          .write_header(snapshot::Header{.version = snapshot::kVersion,
                                                         .bitness = snapshot::kBitness32})
                          .has_value();
    serialized = writer.write_registers(registers).has_value() && serialized;
    serialized = writer.write_metadata(metadata).has_value() && serialized;
    for (const auto& region : regions) {
        const auto content_flag =
            region.content_present ? snapshot::kContentPresent : snapshot::kContentAbsent;
        serialized = writer
                         .write_region(snapshot::RegionHeader{.base_address = region.base,
                                                              .size = region.size,
                                                              .protection = region.protection,
                                                              .type = region.type,
                                                              .content = content_flag},
                                       region.content_present ? region.content.data() : nullptr)
                         .has_value() &&
                     serialized;
    }
    serialized = writer.finalize_region_count().has_value() && serialized;
    EXPECT_TRUE(serialized) << "crafted wow64 snapshot serialization failed";
    const auto text = out.str();
    world.bytes.assign(text.begin(), text.end());
    world.gate_content = std::move(gate);
    world.teb_content = std::move(teb);
    world.ntdll_content = std::move(ntdll);
    return world;
}

std::expected<engine::PreparedGuest, engine::RebuildFailure>
prepare(const std::vector<std::uint8_t>& bytes, const bool execution_prep,
        const engine::Wow64StubOptions& wow64 = {})
{
    std::ispanstream in{std::span<char>{
        reinterpret_cast<char*>(const_cast<std::uint8_t*>(bytes.data())), bytes.size()}};
    return engine::prepare_guest_stream(in, execution_prep, wow64);
}

std::uint32_t read_u32(const engine::PreparedGuest& guest, const std::uint64_t address)
{
    std::uint32_t value = 0;
    EXPECT_EQ(uc_mem_read(guest.unicorn.get(), address, &value, sizeof value), UC_ERR_OK)
        << "read at 0x" << std::hex << address;
    return value;
}

std::vector<std::uint8_t> read_bytes(const engine::PreparedGuest& guest,
                                     const std::uint64_t address, const std::size_t size)
{
    std::vector<std::uint8_t> bytes(size);
    EXPECT_EQ(uc_mem_read(guest.unicorn.get(), address, bytes.data(), bytes.size()), UC_ERR_OK)
        << "read at 0x" << std::hex << address;
    return bytes;
}

bool read_mapped(const engine::PreparedGuest& guest, const std::uint64_t address)
{
    std::uint8_t probe = 0;
    return uc_mem_read(guest.unicorn.get(), address, &probe, sizeof probe) == UC_ERR_OK;
}

std::uint32_t page_perms(const engine::PreparedGuest& guest, const std::uint64_t address)
{
    uc_mem_region* regions = nullptr;
    std::uint32_t count = 0;
    if (uc_mem_regions(guest.unicorn.get(), &regions, &count) != UC_ERR_OK) {
        return 0;
    }
    std::uint32_t perms = 0;
    for (std::uint32_t index = 0; index < count; ++index) {
        if (regions[index].begin <= address && address < regions[index].end) {
            perms = regions[index].perms;
        }
    }
    uc_free(regions);
    return perms;
}

struct EventRecord {
    sheller::EventTypeId type{};
    std::uint64_t pc{};
    std::vector<std::uint8_t> fields;

    friend bool operator==(const EventRecord&, const EventRecord&) = default;
};

struct RunOutcome {
    std::expected<engine::SyscallRunStats, engine::SyscallRunFailure> stats;
    std::vector<EventRecord> events;
    std::vector<engine::BehaviorFact> facts;

    std::size_t xfer_events() const
    {
        return static_cast<std::size_t>(
            std::count_if(events.begin(), events.end(), [](const EventRecord& event) {
                return event.type == sheller::EventTypeId::kXfer;
            }));
    }
};

RunOutcome run_world(engine::PreparedGuest& guest, const fs::path& dump_directory = {},
                     const std::uint64_t xfer_number = 0, const std::uint64_t legs = 2)
{
    engine::SyscallRunOptions options;
    // The budget is charged in legs: the run loop charges each planned leg
    // against it (leg_count = min(1M, remaining)), and every engine stop - an
    // answered syscall, a first-write grant - ends the leg it interrupted. So
    // the dispatch program needs two (the answered query mid-leg-1 consumes
    // one whole leg, the terminate leg needs a second), and the reservation
    // program one per stop it makes. The terminate stop breaks on
    // `state.terminated` ahead of the budget line, so anything above the
    // program's stop count converges; the default carries the headroom the
    // corpus budgets (multiples of 1M) have always had.
    options.max_instructions = legs * 1000000;
    options.timeout_ms = 10000;
    options.xfer_number = xfer_number;
    options.dump_directory = dump_directory;
    engine::FactChannel channel;
    RunOutcome outcome;
    options.event_sink = [&outcome](const sheller::EventTypeId type,
                                    const sheller::EventPreamble& preamble,
                                    const std::span<const std::uint8_t> fields) {
        outcome.events.push_back(
            EventRecord{.type = type, .pc = preamble.pc, .fields = {fields.begin(), fields.end()}});
    };
    channel.behavior_sink = [&outcome](const engine::BehaviorFact& fact) {
        outcome.facts.push_back(fact);
    };
    outcome.stats = engine::run_syscalls(guest, options, channel);
    if (!outcome.stats.has_value()) {
        for (const auto& event : outcome.events) {
            if (event.type == sheller::EventTypeId::kException && event.fields.size() >= 4) {
                std::uint32_t code = 0;
                std::memcpy(&code, event.fields.data(), sizeof code);
                std::printf("  EXC pc=0x%llX code=0x%X\n",
                            static_cast<unsigned long long>(event.pc), code);
            }
        }
        std::printf("DIAG error=%u blocks=%llu events=%zu\n",
                    static_cast<unsigned>(outcome.stats.error().error),
                    static_cast<unsigned long long>(outcome.stats.error().stats.blocks),
                    outcome.events.size());
        const auto shown = std::min<std::size_t>(outcome.events.size(), 40);
        for (std::size_t i = 0; i < shown; ++i) {
            std::printf("  ev[%zu] type=%u pc=0x%llX\n", i,
                        static_cast<unsigned>(outcome.events[i].type),
                        static_cast<unsigned long long>(outcome.events[i].pc));
        }
        std::uint32_t eip = 0, esp = 0, eax = 0, fsbase = 0;
        uc_reg_read(guest.unicorn.get(), UC_X86_REG_EIP, &eip);
        uc_reg_read(guest.unicorn.get(), UC_X86_REG_ESP, &esp);
        uc_reg_read(guest.unicorn.get(), UC_X86_REG_EAX, &eax);
        uc_reg_read(guest.unicorn.get(), UC_X86_REG_FS_BASE, &fsbase);
        std::printf("  final EIP=0x%X ESP=0x%X EAX=0x%X FS_BASE=0x%X\n", eip, esp, eax, fsbase);
        std::uint32_t tebc0 = 0;
        uc_mem_read(guest.unicorn.get(), fsbase + 0xC0, &tebc0, sizeof tebc0);
        std::printf("  [fs:0xC0]=0x%X stub_mapped=%d\n", tebc0, read_mapped(guest, tebc0) ? 1 : 0);
    }
    return outcome;
}

// A run's dump directory: the manifest text and every dump file by name.
struct DumpArtifacts {
    std::string manifest;
    std::map<std::string, std::vector<std::uint8_t>> files;
};

DumpArtifacts read_dump(const fs::path& directory)
{
    DumpArtifacts artifacts;
    std::ifstream manifest(directory / "manifest.txt", std::ios::binary);
    artifacts.manifest.assign(std::istreambuf_iterator<char>(manifest),
                              std::istreambuf_iterator<char>());
    if (!fs::exists(directory)) {
        return artifacts;
    }
    for (const auto& entry : fs::directory_iterator(directory)) {
        const auto name = entry.path().filename().string();
        if (name == "manifest.txt") {
            continue;
        }
        std::ifstream file(entry.path(), std::ios::binary);
        artifacts.files[name].assign(std::istreambuf_iterator<char>(file),
                                     std::istreambuf_iterator<char>());
    }
    return artifacts;
}

bool writes_seed_site(const engine::BehaviorFact& fact, const std::uint32_t stub_base)
{
    if (fact.kind != engine::BehaviorFact::Kind::kMemWrite) {
        return false;
    }
    return (fact.addr >= stub_base && fact.addr < stub_base + kStubPage) ||
           fact.addr == kTebBase + kTebTransition || fact.addr == kSlotVa;
}

void expect_no_seed_events(const RunOutcome& outcome, const std::uint32_t stub_base)
{
    for (const auto& fact : outcome.facts) {
        EXPECT_FALSE(writes_seed_site(fact, stub_base))
            << "seed site write reached the behavior ledger at 0x" << std::hex << fact.addr;
    }
}

// The selected page at `base`: the record names it, the three rewrite sites
// carry it, it is executable, the gate keeps its captured bytes, and the
// mapping the world had on the preferred page is byte for byte what the
// snapshot carried.
void expect_seeded_at(const engine::PreparedGuest& guest, const CraftedWorld& world,
                      const std::uint32_t base, const bool mapped_by_engine)
{
    ASSERT_TRUE(guest.wow64_stub_page.has_value());
    EXPECT_EQ(guest.wow64_stub_page->base, base);
    EXPECT_EQ(guest.wow64_stub_page->mapped_by_engine, mapped_by_engine);
    EXPECT_EQ(read_bytes(guest, base, kStubBytes.size()),
              std::vector<std::uint8_t>(kStubBytes.begin(), kStubBytes.end()));
    EXPECT_EQ(page_perms(guest, base) & UC_PROT_EXEC, UC_PROT_EXEC) << "the page must execute";
    EXPECT_EQ(read_u32(guest, kTebBase + kTebTransition), base);
    EXPECT_EQ(read_u32(guest, kSlotVa), base);
    EXPECT_EQ(read_bytes(guest, kGateBase, kGateBytes.size()),
              std::vector<std::uint8_t>(kGateBytes.begin(), kGateBytes.end()));
    EXPECT_EQ(read_bytes(guest, kGateBase, kPageSize), world.gate_content);
    if (!world.occupied_content.empty()) {
        EXPECT_EQ(read_bytes(guest, world.occupied_base, world.occupied_content.size()),
                  world.occupied_content)
            << "the occupying mapping must survive byte for byte";
    }
}

void expect_placed(const engine::PreparedGuest& guest, const CraftedWorld& world,
                   const WorldOptions& options)
{
    expect_seeded_at(guest, world, expected_stub_base(options), expected_mapped_by_engine(options));
}

void expect_seeded_answer(const RunOutcome& outcome, const engine::PreparedGuest& guest)
{
    ASSERT_TRUE(outcome.stats.has_value())
        << "run failed: " << static_cast<int>(outcome.stats.error().error)
        << " blocks=" << outcome.stats.error().stats.blocks
        << " unicorn=" << outcome.stats.error().unicorn_code << " events=" << outcome.events.size();
    EXPECT_TRUE(outcome.stats->terminated);
    // The behavior channel is wired: a converged run carries sample-code
    // writes, so an empty fact list means the sink lost everything - and
    // expect_no_seed_events would then pass vacuously.
    EXPECT_FALSE(outcome.facts.empty());
    EXPECT_EQ(read_u32(guest, kResultVa), 0U) << "the int-2E query must answer STATUS_SUCCESS";
    EXPECT_EQ(read_u32(guest, kResultVa + 4), 0x10U)
        << "the 5th-arg ReturnLength output must carry the queried length";
    EXPECT_EQ(read_u32(guest, kResultVa + 8 + 4), 0U) << "the caller's stack must be balanced";
    const auto info_buffer = read_bytes(guest, kOutBufVa, 0x10);
    EXPECT_EQ(info_buffer, std::vector<std::uint8_t>(0x10, 0));
    ASSERT_TRUE(guest.wow64_stub_page.has_value());
    expect_no_seed_events(outcome, static_cast<std::uint32_t>(guest.wow64_stub_page->base));
}

// The reservation program's outcome against the selected page S.
void expect_reserve_run(const engine::PreparedGuest& guest, const RunOutcome& outcome,
                        const std::uint32_t stub)
{
    ASSERT_TRUE(outcome.stats.has_value())
        << "run failed: " << static_cast<int>(outcome.stats.error().error)
        << " blocks=" << outcome.stats.error().stats.blocks << " events=" << outcome.events.size();
    EXPECT_TRUE(outcome.stats->terminated);
    // create1, create2 succeed; same-site and crossing views are refused; the
    // adjacent ones commit; the parked-pointer views are refused; the handle
    // targets are refused; the closing query succeeds; the allocations that
    // name the page (span or out-slot) are refused; the rest succeed
    // elsewhere and their size answers land; the protection requests succeed
    // - the page's protection is an ordinary call, exactly as on native and
    // as the engine's own SEH transition block takes it.
    const std::array<std::uint32_t, static_cast<std::size_t>(kPhaseCount)> expected{
        0,
        0,
        kStatusInvalidParameter,
        kStatusInvalidParameter,
        0,
        kStatusInvalidParameter,
        kStatusInvalidParameter,
        0,
        kStatusAccessViolation,
        kStatusAccessViolation,
        0,
        0,
        0,
        kStatusAccessViolation,
        0,
        0,
        0,
    };
    for (std::size_t phase = 0; phase < expected.size(); ++phase) {
        SCOPED_TRACE(phase);
        EXPECT_EQ(read_u32(guest, kRsStatus + 4 * phase), expected[phase]);
    }
    // A refusal never writes: the refused views keep their planted requests,
    // and the committed ones answer the base they asked for.
    const std::array<std::uint32_t, kViewCount> planted{
        stub,
        stub - kStubPage,
        stub - kStubPage,
        stub - 2 * kStubPage,
        stub - 2 * kStubPage,
        stub - 2 * kStubPage,
    };
    for (std::size_t phase = 0; phase < planted.size(); ++phase) {
        SCOPED_TRACE(phase);
        EXPECT_EQ(read_u32(guest, kRsReq + 4 * phase), planted[phase]);
    }
    // The allocations answered, and none of them landed on the page.
    const auto hits_stub = [&](const std::uint32_t base, const std::uint32_t size) {
        return base < stub + kStubPage && base + size > stub;
    };
    const auto base_a = read_u32(guest, kRsAllocSlots + 0);
    const auto size_a = read_u32(guest, kRsAllocSlots + 4);
    const auto base_b = read_u32(guest, kRsAllocSlots + 8);
    const auto size_b = read_u32(guest, kRsAllocSlots + 12);
    EXPECT_FALSE(hits_stub(base_a, size_a)) << "allocation A landed on the page";
    EXPECT_FALSE(hits_stub(base_b, size_b)) << "allocation B landed on the page";
    EXPECT_EQ(size_a, kStubPage);
    EXPECT_EQ(size_b, 2 * kStubPage);
    // The committed views write their sizes back through the shared slot; the
    // parked-pointer phase and the out-slot refusal never do.
    EXPECT_EQ(read_u32(guest, kRsViewSize), kStubPage);
    // The automatic allocation starts where it always starts: the selected
    // page never moved the cursor.
    EXPECT_EQ(read_u32(guest, kRsAllocSlots + 16), kAllocBandFirst);
    EXPECT_EQ(read_u32(guest, kRsAllocSlots + 20), kStubPage);
    // The page itself: the stub bytes, and none of the refused outputs.
    EXPECT_EQ(read_bytes(guest, stub, kStubBytes.size()),
              std::vector<std::uint8_t>(kStubBytes.begin(), kStubBytes.end()));
    ASSERT_TRUE(guest.wow64_stub_page.has_value());
    EXPECT_EQ(read_u32(guest, stub + kRsParkedOffset),
              guest.wow64_stub_page->mapped_by_engine ? 0U : kRsParkedMarker)
        << "the refused handle target / allocation out-slot was written";
    EXPECT_EQ(read_u32(guest, stub + 0x900), 0U) << "the refused view-size slot was written";
    // The page below committed as a view (zero-filled): the refused crossing
    // handle target there is still zero.
    EXPECT_EQ(read_u32(guest, stub - 4), 0U) << "the crossing handle target was written";

    expect_no_seed_events(outcome, stub);
}

// ---- fixture / rewrite assertions ---------------------------------------

TEST(Wow64GateDispatch, SeedLandsTheThreeSitesAndLeavesTheGate)
{
    const auto world = craft_world({});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_seeded_at(*guest, world, kStubBase, true);

    // The observer route (execution_prep=false) reads the original snapshot
    // bytes at all three sites.
    const auto teb = engine::detail::read_snapshot_range(world.bytes, kTebBase, kPageSize);
    ASSERT_TRUE(teb.has_value());
    EXPECT_EQ(*teb, world.teb_content);
    const auto gate = engine::detail::read_snapshot_range(world.bytes, kGateBase, kPageSize);
    ASSERT_TRUE(gate.has_value());
    EXPECT_EQ(*gate, world.gate_content);
    const auto slot_page =
        engine::detail::read_snapshot_range(world.bytes, kNtdllBase + 0x2000, kPageSize);
    ASSERT_TRUE(slot_page.has_value());
    EXPECT_EQ(get_u32(*slot_page, kSlotRva - 0x2000), kGateBase);

    // The ntdll image the observer reads is byte-identical to the crafted one.
    const auto images = engine::detail::read_module_images(world.bytes);
    ASSERT_TRUE(images.has_value());
    const auto ntdll = std::find_if(images->begin(), images->end(), [](const auto& image) {
        return std::string_view(image.module.name.data()) == "ntdll.dll";
    });
    ASSERT_NE(ntdll, images->end());
    EXPECT_EQ(ntdll->image, world.ntdll_content);
}

TEST(Wow64GateDispatch, FsPointerFormAnswersThroughTheGate)
{
    const auto world = craft_world({.form = DispatchForm::kFsPointer});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_seeded_at(*guest, world, kStubBase, true);
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
}

TEST(Wow64GateDispatch, GlobalSlotFormAnswersThroughTheGate)
{
    const auto world = craft_world({.form = DispatchForm::kGlobalSlot});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_seeded_at(*guest, world, kStubBase, true);
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
}

// ---- placement -----------------------------------------------------------

TEST(Wow64GateDispatch, ReseedingAnAlreadySeededWorldIsIdempotent)
{
    // A genuinely seeded capture: TEB+0xC0 AND the export slot already carry
    // the stub pointer, and the preferred page is the executable stub. The
    // page is reused as it stands (mapped by the world, not by the engine)
    // and the seed re-welds the same values.
    const auto world = craft_world(
        {.form = DispatchForm::kFsPointer, .preseeded = true, .stub_page = StubPageShape::kExact});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_seeded_at(*guest, world, kStubBase, false);
    EXPECT_EQ(read_bytes(*guest, kStubBase, kStubPage), stub_page_content())
        << "reuse must not touch the page beyond the stub";
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
}

TEST(Wow64GateDispatch, RelocatedWorldAnswersThroughTheSelectedPage)
{
    // Three shapes of a taken preferred page - other executable bytes, the
    // MPRESS2 read-only data page, a lower-base mapping crossing in - each in
    // both dispatch forms: the seed takes the first free page below, the
    // occupying mapping survives byte for byte, and the run answers through
    // the selected page exactly as the conflict-free world does.
    for (const auto shape :
         {StubPageShape::kForeign, StubPageShape::kForeignData, StubPageShape::kCrossing}) {
        SCOPED_TRACE(static_cast<int>(shape));
        for (const auto form : {DispatchForm::kFsPointer, DispatchForm::kGlobalSlot}) {
            SCOPED_TRACE(static_cast<int>(form));
            const WorldOptions options{.form = form, .stub_page = shape};
            const auto world = craft_world(options);
            auto guest = prepare(world.bytes, true);
            ASSERT_TRUE(guest.has_value()) << guest.error().detail;
            expect_placed(*guest, world, options);
            // The preferred page is still the world's own mapping, unclaimed.
            EXPECT_TRUE(read_mapped(*guest, kStubBase));
            // Nothing below the selected page was taken.
            EXPECT_FALSE(read_mapped(*guest, guest->wow64_stub_page->base - kStubPage));
            const auto outcome = run_world(*guest);
            expect_seeded_answer(outcome, *guest);
            EXPECT_EQ(outcome.xfer_events(), 0U);
            // The occupying mapping survives the run as well as the seed.
            EXPECT_EQ(read_bytes(*guest, world.occupied_base, world.occupied_content.size()),
                      world.occupied_content);
            // The same program without the conflict: the stop point and the
            // counts do not move with the page.
            const auto control_world = craft_world({.form = form});
            auto control = prepare(control_world.bytes, true);
            ASSERT_TRUE(control.has_value());
            const auto baseline = run_world(*control);
            ASSERT_TRUE(baseline.stats.has_value());
            ASSERT_TRUE(outcome.stats.has_value());
            EXPECT_EQ(outcome.stats->blocks, baseline.stats->blocks);
            EXPECT_EQ(outcome.stats->syscalls, baseline.stats->syscalls);
            EXPECT_EQ(outcome.stats->exit_code, baseline.stats->exit_code);
            EXPECT_EQ(outcome.xfer_events(), baseline.xfer_events());
        }
    }
}

TEST(Wow64GateDispatch, ShapesThatCannotBeReusedRelocateAndLeaveThePageAlone)
{
    // The five reasons a page at the preferred base is not the stub: a larger
    // mapping, a non-executable page, other bytes, an incoming pointer that
    // names another page, and a lower-base region crossing in. Each relocates
    // below and leaves the mapping byte for byte.
    const auto make = [](const StubPageShape shape, const bool preseeded) {
        WorldOptions options;
        options.stub_page = shape;
        options.preseeded = preseeded;
        return options;
    };
    const std::array<std::pair<const char*, WorldOptions>, 5> cases{{
        {"a larger mapping from the preferred base", make(StubPageShape::kLarger, true)},
        {"a non-executable page", make(StubPageShape::kExactData, true)},
        {"other bytes on the page", make(StubPageShape::kForeign, true)},
        {"the TEB pointer names another page", make(StubPageShape::kExact, false)},
        {"a lower-base region crossing in", make(StubPageShape::kCrossingSeeded, true)},
    }};
    for (const auto& [name, options] : cases) {
        SCOPED_TRACE(name);
        const auto world = craft_world(options);
        auto guest = prepare(world.bytes, true);
        ASSERT_TRUE(guest.has_value()) << guest.error().detail;
        expect_placed(*guest, world, options);
        EXPECT_EQ(guest->wow64_stub_page->mapped_by_engine, true);
        const auto outcome = run_world(*guest);
        expect_seeded_answer(outcome, *guest);
    }
}

TEST(Wow64GateDispatch, TheWalkSkipsTheOccupiedPageBelowThePreferredOne)
{
    // The preferred page is taken and so is the page below it: the walk goes
    // one page further down. The occupied page below keeps its bytes.
    {
        const WorldOptions options{.stub_page = StubPageShape::kForeignData, .block_below = true};
        const auto world = craft_world(options);
        auto guest = prepare(world.bytes, true);
        ASSERT_TRUE(guest.has_value()) << guest.error().detail;
        expect_placed(*guest, world, options);
        EXPECT_EQ(guest->wow64_stub_page->base, kBelowPreferred - kStubPage);
        EXPECT_EQ(read_bytes(*guest, kBelowPreferred, kStubPage),
                  std::vector<std::uint8_t>(kStubPage, 0xCC));
        EXPECT_FALSE(read_mapped(*guest, kBelowPreferred - 2 * kStubPage));
        const auto outcome = run_world(*guest);
        expect_seeded_answer(outcome, *guest);
    }
}

TEST(Wow64GateDispatch, TheFreePreferredPageWinsOverASeededPageBelow)
{
    // The incoming pointers name an exact stub page one below the preferred
    // one, but the preferred page itself is free: the preferred page wins,
    // the two pointers are re-welded onto it, and the page below is left as
    // captured.
    const WorldOptions options{.preseeded = true, .seeded_below = true};
    const auto world = craft_world(options);
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_placed(*guest, world, options);
    EXPECT_EQ(guest->wow64_stub_page->base, kStubBase);
    EXPECT_EQ(guest->wow64_stub_page->mapped_by_engine, true);
    EXPECT_EQ(read_bytes(*guest, kBelowPreferred, kStubPage), stub_page_content());
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
}

TEST(Wow64GateDispatch, ASeededPageBelowIsReusedWhenThePreferredPageIsTaken)
{
    // The preferred page is foreign data; the walk finds an exact stub page
    // one below, and the incoming pointer names it: reuse it - no page is
    // mapped, the pointers stay, the foreign page keeps its bytes.
    const WorldOptions options{
        .preseeded = true, .stub_page = StubPageShape::kForeignData, .seeded_below = true};
    const auto world = craft_world(options);
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_placed(*guest, world, options);
    EXPECT_EQ(guest->wow64_stub_page->base, kBelowPreferred);
    EXPECT_EQ(guest->wow64_stub_page->mapped_by_engine, false);
    EXPECT_TRUE(read_mapped(*guest, kStubBase));
    EXPECT_FALSE(read_mapped(*guest, kBelowPreferred - kStubPage))
        << "reuse must not map a page of its own";
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
}

TEST(Wow64GateDispatch, TheSelectionIgnoresTheRegionsStreamOrder)
{
    // The same world with its regions in base order and in reverse: the
    // selection is a function of the region set, never of the file's order.
    const WorldOptions sorted{.stub_page = StubPageShape::kForeignData, .block_below = true};
    auto reversed = sorted;
    reversed.reverse_regions = true;
    const auto sorted_world = craft_world(sorted);
    const auto reversed_world = craft_world(reversed);
    ASSERT_NE(sorted_world.bytes, reversed_world.bytes) << "the fixture must reorder the stream";
    auto first = prepare(sorted_world.bytes, true);
    auto second = prepare(reversed_world.bytes, true);
    ASSERT_TRUE(first.has_value()) << first.error().detail;
    ASSERT_TRUE(second.has_value()) << second.error().detail;
    expect_placed(*first, sorted_world, sorted);
    expect_placed(*second, reversed_world, reversed);
    EXPECT_EQ(first->wow64_stub_page->base, second->wow64_stub_page->base);
    EXPECT_EQ(read_u32(*first, kTebBase + kTebTransition),
              read_u32(*second, kTebBase + kTebTransition));
    EXPECT_EQ(read_u32(*first, kSlotVa), read_u32(*second, kSlotVa));
}

TEST(Wow64GateDispatch, AnExhaustedBandIsTheNamedRebuildFailure)
{
    // Every page from the preferred one down to the floor is occupied: the
    // walk has nothing to take. The failure is the rebuild rejection, and it
    // says so - the fallback below is opt-in, off by default.
    const WorldOptions options{.fill_band = true};
    const auto world = craft_world(options);
    const auto guest = prepare(world.bytes, true);
    ASSERT_FALSE(guest.has_value());
    EXPECT_EQ(guest.error().error, engine::RebuildError::kBadSnapshot);
    EXPECT_NE(guest.error().detail.find("exhausted"), std::string::npos) << guest.error().detail;
    // The band is really closed: without the filler the same world prepares.
    const auto open = craft_world({});
    EXPECT_TRUE(prepare(open.bytes, true).has_value());
}

TEST(Wow64GateDispatch, TheAllocationBandFallbackKeepsTheCursor)
{
    // The exhausted world with the fallback on: the seed takes the x86
    // allocation band's top page, the page is reserved like any other, and
    // the automatic allocation still starts at the band's first address -
    // the same address the control world answers.
    const WorldOptions options{
        .program = Program::kReserve, .fill_band = true, .alloc_fallback = true};
    const auto world = craft_world(options);
    auto guest = prepare(world.bytes, true, engine::Wow64StubOptions{.alloc_band_fallback = true});
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    expect_placed(*guest, world, options);
    EXPECT_EQ(guest->wow64_stub_page->base, kAllocBandTop);
    EXPECT_EQ(guest->wow64_stub_page->mapped_by_engine, true);
    const auto outcome = run_world(*guest, {}, 0, kReserveLegs);
    expect_reserve_run(*guest, outcome, kAllocBandTop);

    const WorldOptions control_options{.program = Program::kReserve};
    const auto control_world = craft_world(control_options);
    auto control = prepare(control_world.bytes, true);
    ASSERT_TRUE(control.has_value()) << control.error().detail;
    const auto baseline = run_world(*control, {}, 0, kReserveLegs);
    expect_reserve_run(*control, baseline, kStubBase);
    EXPECT_EQ(read_u32(*guest, kRsAllocSlots + 16), read_u32(*control, kRsAllocSlots + 16))
        << "the fallback page must not move the allocation cursor";
}

TEST(Wow64GateDispatch, StopGoalsAndEventIdentityDoNotRideTheStubAddress)
{
    // The same program, one world with the preferred page free and one with it
    // taken: the stop goals and the syscall record's own identity are
    // properties of the run, not of where the transition page sits.
    const WorldOptions control_options{.form = DispatchForm::kFsPointer};
    const WorldOptions relocated_options{.form = DispatchForm::kFsPointer,
                                         .stub_page = StubPageShape::kForeignData};

    // Two run shapes per world: the xfer stop gate armed, and the esp stop
    // goal requested. Neither program transfers nor restores a saved stack,
    // so both worlds must converge identically - differing pages must not
    // change what the stop gate sees.
    const auto run_with = [&](const WorldOptions& options, const std::uint64_t xfer_number,
                              const engine::EspStopGoal esp_goal) {
        const auto world = craft_world(options);
        auto guest = prepare(world.bytes, true);
        EXPECT_TRUE(guest.has_value()) << guest.error().detail;
        if (!guest.has_value()) {
            return RunOutcome{};
        }
        engine::SyscallRunOptions run_options;
        run_options.max_instructions = 2000000;
        run_options.timeout_ms = 10000;
        run_options.xfer_number = xfer_number;
        run_options.esp_stop_goal = esp_goal;
        engine::FactChannel channel;
        RunOutcome outcome;
        run_options.event_sink = [&outcome](const sheller::EventTypeId type,
                                            const sheller::EventPreamble& preamble,
                                            const std::span<const std::uint8_t> fields) {
            outcome.events.push_back(EventRecord{
                .type = type, .pc = preamble.pc, .fields = {fields.begin(), fields.end()}});
        };
        channel.behavior_sink = [&outcome](const engine::BehaviorFact& fact) {
            outcome.facts.push_back(fact);
        };
        outcome.stats = engine::run_syscalls(*guest, run_options, channel);
        return outcome;
    };
    const auto syscall_fields = [](const RunOutcome& outcome) {
        std::vector<std::vector<std::uint8_t>> fields;
        for (const auto& event : outcome.events) {
            if (event.type == sheller::EventTypeId::kSyscall) {
                fields.push_back(event.fields);
            }
        }
        return fields;
    };
    const auto syscall_pcs = [](const RunOutcome& outcome) {
        std::vector<std::uint64_t> pcs;
        for (const auto& event : outcome.events) {
            if (event.type == sheller::EventTypeId::kSyscall) {
                pcs.push_back(event.pc);
            }
        }
        return pcs;
    };

    for (const auto& [name, xfer_number, esp_goal] :
         std::array<std::tuple<const char*, std::uint64_t, engine::EspStopGoal>, 3>{{
             {"plain", 0, engine::EspStopGoal::kNone},
             {"xfer-armed", 1, engine::EspStopGoal::kNone},
             {"esp-goal", 0, engine::EspStopGoal::kStopAtRestore},
         }}) {
        SCOPED_TRACE(name);
        const auto control = run_with(control_options, xfer_number, esp_goal);
        const auto relocated = run_with(relocated_options, xfer_number, esp_goal);
        ASSERT_TRUE(control.stats.has_value());
        ASSERT_TRUE(relocated.stats.has_value());
        EXPECT_TRUE(control.stats->terminated);
        EXPECT_EQ(relocated.stats->terminated, control.stats->terminated);
        EXPECT_EQ(relocated.stats->exit_code, control.stats->exit_code);
        EXPECT_EQ(relocated.stats->blocks, control.stats->blocks);
        EXPECT_EQ(relocated.stats->syscalls, control.stats->syscalls);
        EXPECT_EQ(relocated.stats->xfers, control.stats->xfers);
        EXPECT_EQ(relocated.stats->xfer_stop, control.stats->xfer_stop);
        EXPECT_EQ(relocated.stats->esp_stop, control.stats->esp_stop);
        EXPECT_EQ(relocated.xfer_events(), control.xfer_events());
        // The syscall record carries no stub address: same status, same
        // arguments, same caller slot. Only the event pc moves with the page.
        EXPECT_EQ(syscall_fields(relocated), syscall_fields(control));
        const auto control_pcs = syscall_pcs(control);
        const auto relocated_pcs = syscall_pcs(relocated);
        ASSERT_EQ(relocated_pcs.size(), control_pcs.size());
        for (std::size_t index = 0; index < control_pcs.size(); ++index) {
            EXPECT_EQ(relocated_pcs[index], control_pcs[index] - (kStubBase - kBelowPreferred));
        }
    }
}

// ---- the unseeded early return and the validation chain ------------------

TEST(Wow64GateDispatch, ZeroTebWithForeignStubPageStaysUntouched)
{
    // Zero TEB pointer + an occupied preferred page: the zero-disturbance
    // early return wins - the world is left exactly as captured (no mapping,
    // no writes, no verdict about the page it never needed).
    const auto world = craft_world(
        {.form = DispatchForm::kRawInt2e, .zero_teb = true, .stub_page = StubPageShape::kForeign});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    EXPECT_FALSE(guest->wow64_stub_page.has_value());
    // The foreign page rides the snapshot regions (it is mapped), but its
    // content stays the captured bytes - the seed wrote nothing anywhere.
    EXPECT_EQ(read_bytes(*guest, kStubBase, 3), std::vector<std::uint8_t>(3, 0xCC));
    EXPECT_EQ(read_u32(*guest, kTebBase + kTebTransition), 0U);
    EXPECT_FALSE(read_mapped(*guest, kBelowPreferred));
    const auto outcome = run_world(*guest);
    ASSERT_TRUE(outcome.stats.has_value()) << static_cast<int>(outcome.stats.error().error);
    EXPECT_TRUE(outcome.stats->terminated);
    EXPECT_EQ(outcome.stats->exit_code, 0x1234U);
}

TEST(Wow64GateDispatch, OutOfImageMappedTargetDegradesWithoutWriteback)
{
    // The slot's RVA points past SizeOfImage - but the target page exists and
    // its first dword holds the captured gate value. The degradation must skip
    // the write: if a loose resolver treated the target as the slot, the
    // bilateral check would agree (the bytes match the TEB pointer) and the
    // write would flip them to the stub pointer - observable here.
    const auto world =
        craft_world({.form = DispatchForm::kFsPointer, .slot = SlotShape::kOutOfImageMapped});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    ASSERT_TRUE(guest->wow64_stub_page.has_value());
    EXPECT_EQ(guest->wow64_stub_page->base, kStubBase);
    EXPECT_EQ(read_u32(*guest, kTebBase + kTebTransition), kStubBase);
    EXPECT_EQ(read_u32(*guest, kNtdllBase + kOutOfImageTargetRva), kGateBase);
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
    EXPECT_EQ(read_u32(*guest, kNtdllBase + kOutOfImageTargetRva), kGateBase)
        << "the out-of-image target was rewritten";
}

TEST(Wow64GateDispatch, ForwarderEntryDegradesWithoutWriteback)
{
    // The Wow64Transition entry is a forwarder (its RVA sits inside the export
    // directory) and the four bytes at that RVA hold the gate value. A loose
    // indexer hands the forwarder's address over as a data slot and the
    // bilateral check would agree; the strict walk must skip it and leave the
    // bytes alone.
    const auto world =
        craft_world({.form = DispatchForm::kFsPointer, .slot = SlotShape::kForwarder});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    ASSERT_TRUE(guest->wow64_stub_page.has_value());
    EXPECT_EQ(guest->wow64_stub_page->base, kStubBase);
    EXPECT_EQ(read_u32(*guest, kTebBase + kTebTransition), kStubBase);
    EXPECT_EQ(read_u32(*guest, kNtdllBase + kForwarderTargetRva), kGateBase);
    const auto outcome = run_world(*guest);
    expect_seeded_answer(outcome, *guest);
    EXPECT_EQ(read_u32(*guest, kNtdllBase + kForwarderTargetRva), kGateBase)
        << "the forwarder target was rewritten";
}

TEST(Wow64GateDispatch, SlotValidationFailuresDegradeToTheFsShape)
{
    for (const auto slot :
         {SlotShape::kExportMissing, SlotShape::kOutOfImage, SlotShape::kValueMismatch}) {
        SCOPED_TRACE(static_cast<int>(slot));
        const auto world = craft_world({.form = DispatchForm::kFsPointer, .slot = slot});
        auto guest = prepare(world.bytes, true);
        ASSERT_TRUE(guest.has_value()) << guest.error().detail;
        ASSERT_TRUE(guest->wow64_stub_page.has_value());
        EXPECT_EQ(guest->wow64_stub_page->base, kStubBase);
        EXPECT_EQ(read_u32(*guest, kTebBase + kTebTransition), kStubBase);
        // The slot keeps its captured value (the degradation is a skip, not a
        // failure): the gate pointer, the out-of-image RVA's byte, or the
        // mismatched value.
        if (slot == SlotShape::kValueMismatch) {
            EXPECT_EQ(read_u32(*guest, kSlotVa), kGateBase + 0x100);
        } else {
            EXPECT_EQ(read_u32(*guest, kSlotVa), kGateBase);
        }
        const auto outcome = run_world(*guest);
        expect_seeded_answer(outcome, *guest);
    }
}

// ---- runtime reservation and ownership -----------------------------------

TEST(Wow64GateDispatch, RuntimeReservationTracksTheSelectedPage)
{
    // The reservation program against the preferred page, a relocated page,
    // and a world-carried page: whichever page the record names is the one every
    // consumer refuses to cross.
    WorldOptions preferred;
    preferred.program = Program::kReserve;
    auto relocated = preferred;
    relocated.stub_page = StubPageShape::kForeignData;
    auto world_carried = preferred;
    world_carried.stub_page = StubPageShape::kExact;
    world_carried.preseeded = true;
    struct Case {
        const char* name;
        WorldOptions options;
    };
    const Case cases[3]{
        {"preferred", preferred}, {"relocated", relocated}, {"world-carried", world_carried}};
    for (const auto& item : cases) {
        SCOPED_TRACE(item.name);
        const auto world = craft_world(item.options);
        auto guest = prepare(world.bytes, true);
        ASSERT_TRUE(guest.has_value()) << guest.error().detail;
        expect_placed(*guest, world, item.options);
        const auto stub = static_cast<std::uint32_t>(guest->wow64_stub_page->base);
        EXPECT_FALSE(read_mapped(*guest, stub - kStubPage));
        const auto outcome = run_world(*guest, {}, 0, kReserveLegs);
        expect_reserve_run(*guest, outcome, stub);
        // After the run: the two adjacent views committed below the page, and
        // the page between them is still the stub.
        EXPECT_TRUE(read_mapped(*guest, stub - kStubPage));
        EXPECT_TRUE(read_mapped(*guest, stub - 2 * kStubPage));
        EXPECT_EQ(read_bytes(*guest, stub, kStubBytes.size()),
                  std::vector<std::uint8_t>(kStubBytes.begin(), kStubBytes.end()));
        EXPECT_EQ(read_u32(*guest, kRsStatus + 4 * static_cast<std::uint32_t>(kPhaseQuery)), 0U)
            << "the closing query must still answer through the page";
    }
}

TEST(Wow64GateDispatch, TheSelectedPageStaysOutOfTheAdjacentDumps)
{
    const auto root = fs::path(testing::TempDir()) / "wow64_stub_adjacent_dump";
    fs::remove_all(root);
    // The dump writer's spelling: lowercase, sixteen hex digits.
    const auto hex16 = [](const std::uint32_t value) { return std::format("{:016x}", value); };
    const auto file_bytes = [](const DumpArtifacts& dump, const std::string& name) {
        return dump.files.count(name) != 0 ? dump.files.at(name) : std::vector<std::uint8_t>{};
    };
    const auto line_for = [&](const DumpArtifacts& artifacts, const std::uint32_t base) {
        std::istringstream lines(artifacts.manifest);
        std::string line;
        std::string found;
        while (std::getline(lines, line)) {
            // the manifest is written in text mode: CRLF under Windows
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (line.starts_with(hex16(base) + " ")) {
                found = line;
            }
        }
        return found;
    };
    // A one-page private read-write region: its own extent in the manifest
    // and its one touched page as the first dirty page.
    const auto dirty_line = [](const std::uint32_t base) {
        return std::format("{:016x} 0000000000001000 0000000000020000 0000000000000004 {:016x}",
                           base, base);
    };
    const auto dirty_bytes = [] {
        auto bytes = std::vector<std::uint8_t>(kStubPage, 0);
        put_u32(bytes, 0x400, 0x13572468U);
        put_u32(bytes, 0x404, 0x2468ACE0U);
        return bytes;
    };

    // The same program, dirtying the page right below the selected page, in
    // three worlds: the preferred page free, the preferred page taken by
    // foreign data, and the preferred page reused from an already-seeded
    // capture.
    WorldOptions control_options{.program = Program::kDispatchDirtyNextTo, .dirty_next_to = true};
    auto relocated_options = control_options;
    relocated_options.stub_page = StubPageShape::kForeignData;
    auto world_carried_options = control_options;
    world_carried_options.stub_page = StubPageShape::kExact;
    world_carried_options.preseeded = true;

    struct SeededRun {
        DumpArtifacts dump;
        std::uint32_t stub{};
        std::uint32_t dirty{};
        std::size_t xfers{};
    };
    const auto run_seeded = [&](const char* const name, const WorldOptions& options) {
        const auto world = craft_world(options);
        auto guest = prepare(world.bytes, true);
        EXPECT_TRUE(guest.has_value()) << guest.error().detail;
        if (!guest.has_value()) {
            return SeededRun{};
        }
        expect_placed(*guest, world, options);
        const auto dir = root / name;
        const auto outcome = run_world(*guest, dir);
        expect_seeded_answer(outcome, *guest);
        return SeededRun{.dump = read_dump(dir),
                         .stub = static_cast<std::uint32_t>(guest->wow64_stub_page->base),
                         .dirty = world.dirty_base,
                         .xfers = outcome.xfer_events()};
    };
    const auto control = run_seeded("control", control_options);
    const auto relocated = run_seeded("relocated", relocated_options);
    const auto world_carried = run_seeded("world-carried", world_carried_options);
    ASSERT_EQ(control.stub, kStubBase);
    ASSERT_EQ(relocated.stub, kBelowPreferred);
    ASSERT_EQ(world_carried.stub, kStubBase);
    EXPECT_EQ(control.dirty, kBelowPreferred);
    EXPECT_EQ(relocated.dirty, kBelowPreferred - kStubPage);
    EXPECT_EQ(world_carried.dirty, kBelowPreferred);

    // The dirty page dumps on its own: its own extent, its first dirty page
    // and bytes - and never the selected page folded into the span, whichever
    // page the seed selected.
    for (const auto* run : {&control, &relocated, &world_carried}) {
        SCOPED_TRACE(hex16(run->stub));
        EXPECT_EQ(line_for(run->dump, run->dirty), dirty_line(run->dirty));
        EXPECT_EQ(file_bytes(run->dump, hex16(run->dirty) + ".bin"), dirty_bytes());
        EXPECT_EQ(file_bytes(run->dump, hex16(run->stub) + ".bin"), std::vector<std::uint8_t>{})
            << "the selected page must never be dumped";
        EXPECT_EQ(run->xfers, 0U);
        EXPECT_NE(line_for(run->dump, kImageBase), std::string{})
            << "the sample image's dump must be there";
        EXPECT_EQ(file_bytes(run->dump, "000000007ffd0000.bin"), std::vector<std::uint8_t>{});
    }
    // The sample image dumps in every seeded world (the two-page span, the
    // code page its first dirty page); the control and the world-carried page run
    // the very same program, so their image dumps are the same bytes. (The
    // relocated world's program carries its own store target, so its image
    // differs from the control's by design.)
    constexpr const char* kSampleDump = "0000000000400000.bin";
    ASSERT_EQ(control.dump.files.count(kSampleDump), 1U);
    ASSERT_EQ(relocated.dump.files.count(kSampleDump), 1U);
    ASSERT_EQ(world_carried.dump.files.count(kSampleDump), 1U);
    EXPECT_EQ(file_bytes(world_carried.dump, kSampleDump), file_bytes(control.dump, kSampleDump));
    EXPECT_EQ(file_bytes(relocated.dump, kSampleDump).size(), 2 * kPageSize);
    const auto line_count = [](const std::string& text) {
        return static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n'));
    };
    ASSERT_NE(line_count(control.dump.manifest), 0U);
    EXPECT_EQ(line_count(relocated.dump.manifest), line_count(control.dump.manifest));
    EXPECT_EQ(line_count(world_carried.dump.manifest), line_count(control.dump.manifest));

    // Before the seed: the unseeded control (a zero-value TEB, the raw int-2E
    // convention) dirties the same page under the same preferred page. Its
    // line and its bytes match the seeded control's - the seed added nothing
    // to the world's own dump.
    WorldOptions unseeded_options{.form = DispatchForm::kRawInt2e,
                                  .zero_teb = true,
                                  .program = Program::kDispatchDirtyNextTo,
                                  .dirty_next_to = true};
    const auto unseeded_world = craft_world(unseeded_options);
    auto unseeded = prepare(unseeded_world.bytes, true);
    ASSERT_TRUE(unseeded.has_value()) << unseeded.error().detail;
    EXPECT_FALSE(unseeded->wow64_stub_page.has_value());
    const auto unseeded_dir = root / "unseeded";
    const auto unseeded_outcome = run_world(*unseeded, unseeded_dir);
    ASSERT_TRUE(unseeded_outcome.stats.has_value())
        << static_cast<int>(unseeded_outcome.stats.error().error);
    EXPECT_TRUE(unseeded_outcome.stats->terminated);
    const auto unseeded_dump = read_dump(unseeded_dir);
    EXPECT_EQ(unseeded_world.dirty_base, kBelowPreferred);
    EXPECT_EQ(line_for(unseeded_dump, kBelowPreferred), dirty_line(kBelowPreferred));
    EXPECT_EQ(file_bytes(unseeded_dump, hex16(kBelowPreferred) + ".bin"), dirty_bytes());
    EXPECT_EQ(file_bytes(unseeded_dump, "000000007ffd0000.bin"), std::vector<std::uint8_t>{});
}

// ---- unseeded controls ---------------------------------------------------

TEST(Wow64GateDispatch, ZeroTebPointerReturnsEarly)
{
    const auto world = craft_world({.form = DispatchForm::kRawInt2e, .zero_teb = true});
    auto guest = prepare(world.bytes, true);
    ASSERT_TRUE(guest.has_value()) << guest.error().detail;
    EXPECT_FALSE(guest->wow64_stub_page.has_value());
    EXPECT_FALSE(read_mapped(*guest, kStubBase));
    EXPECT_EQ(read_u32(*guest, kTebBase + kTebTransition), 0U);
    EXPECT_EQ(read_u32(*guest, kSlotVa), kGateBase);
    // The raw-int-2e world still runs its existing edx-block convention.
    const auto outcome = run_world(*guest);
    ASSERT_TRUE(outcome.stats.has_value()) << static_cast<int>(outcome.stats.error().error);
    EXPECT_TRUE(outcome.stats->terminated);
    EXPECT_EQ(outcome.stats->exit_code, 0x1234U);
}

TEST(Wow64GateDispatch, X64SnapshotIsByteIdenticalWithAndWithoutExecutionPrep)
{
    const auto& bytes = sheller_test::terminate_snapshot();
    auto control = prepare(bytes, false);
    auto prepared = prepare(bytes, true);
    ASSERT_TRUE(control.has_value());
    ASSERT_TRUE(prepared.has_value());
    EXPECT_FALSE(prepared->wow64_stub_page.has_value());
    const auto baseline = run_world(*control);
    const auto seeded = run_world(*prepared);
    ASSERT_TRUE(baseline.stats.has_value());
    ASSERT_TRUE(seeded.stats.has_value());
    EXPECT_EQ(baseline.events, seeded.events);
    EXPECT_EQ(baseline.stats->blocks, seeded.stats->blocks);
    EXPECT_EQ(baseline.stats->syscalls, seeded.stats->syscalls);
    EXPECT_EQ(baseline.stats->exit_code, seeded.stats->exit_code);
}

TEST(Wow64GateDispatch, ZeroValueX86SnapshotIsByteIdenticalWithAndWithoutExecutionPrep)
{
    const auto world = craft_world({.form = DispatchForm::kRawInt2e, .zero_teb = true});
    auto control = prepare(world.bytes, false);
    auto prepared = prepare(world.bytes, true);
    ASSERT_TRUE(control.has_value());
    ASSERT_TRUE(prepared.has_value());
    EXPECT_FALSE(control->wow64_stub_page.has_value());
    EXPECT_FALSE(prepared->wow64_stub_page.has_value());
    EXPECT_FALSE(read_mapped(*prepared, kStubBase));
    EXPECT_EQ(read_u32(*prepared, kTebBase + kTebTransition), 0U);
    const auto baseline = run_world(*control);
    const auto seeded = run_world(*prepared);
    ASSERT_TRUE(baseline.stats.has_value());
    ASSERT_TRUE(seeded.stats.has_value());
    EXPECT_EQ(baseline.events, seeded.events);
    EXPECT_EQ(baseline.stats->blocks, seeded.stats->blocks);
    EXPECT_EQ(baseline.stats->syscalls, seeded.stats->syscalls);
    EXPECT_EQ(baseline.stats->exit_code, seeded.stats->exit_code);
}

} // namespace
