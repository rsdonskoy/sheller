// NtCreateEvent / NtDuplicateObject loader builtins: the policy-layer event
// handle write-back, the engine-side pseudo-handle duplication validated on
// the write ledger, the deferred name-parsed registration, and the
// completed-call event each invocation emits. Portable: uc works on every
// platform; nothing here touches a host sample.

#include "run.h"
#include "syscall_dispatch.h"
#include "syscall_number_map.h"
#include "syscall_policy.h"
#include "write_ledger.h"

#include <sheller/events.h>

#include <unicorn/unicorn.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace engine = sheller::engine;
namespace syscalls = sheller::syscalls;
namespace mem_region = sheller::engine::mem_region;

using sheller::EventPreamble;
using sheller::EventTypeId;
using sheller::read_syscall;

using mem_region::RegionRecord;

constexpr std::uint64_t kWritePage = 0x70000000;
constexpr std::uint64_t kWritePage2 = 0x70001000;
constexpr std::uint64_t kUnregisteredPage = 0x71000000;
constexpr std::uint64_t kReadOnlyPage = 0x72000000;
constexpr std::uint64_t kGuardPage = 0x73000000;

constexpr std::uint64_t kEventHandle = 0x5ECB0001;
constexpr std::uint64_t kProcessCopyHandle = 0x5ECD0002;
constexpr std::uint64_t kThreadCopyHandle = 0x5ECD0003;

constexpr std::uint64_t kProcessPseudo32 = 0xFFFFFFFFu;
constexpr std::uint64_t kThreadPseudo32 = 0xFFFFFFFEu;
constexpr std::uint64_t kProcessPseudo64 = ~std::uint64_t{0};
constexpr std::uint64_t kThreadPseudo64 = ~std::uint64_t{1};

// Canary bytes around an output slot: a successful answer writes only the
// slot at the guest pointer width, a refused one writes nothing at all.
constexpr std::uint64_t kSentinel = 0x1122334455667788ULL;

void write_bytes(uc_engine* const uc, const std::uint64_t address,
                 const std::vector<std::uint8_t>& bytes)
{
    ASSERT_EQ(uc_mem_write(uc, address, bytes.data(), bytes.size()), UC_ERR_OK);
}

std::vector<std::uint8_t> read_bytes(uc_engine* const uc, const std::uint64_t address,
                                     const std::size_t size)
{
    std::vector<std::uint8_t> bytes(size, 0);
    EXPECT_EQ(uc_mem_read(uc, address, bytes.data(), size), UC_ERR_OK);
    return bytes;
}

class LoaderBuiltinsTest : public testing::Test {
  protected:
    void TearDown() override
    {
        if (uc_ != nullptr) {
            uc_close(uc_);
            uc_ = nullptr;
        }
    }

    // Opens the guest engine and maps the fixture pages. The two writable
    // pages track in the ledger; the unregistered page maps only in unicorn
    // (the "mapped but not registered" refusal); the read-only and guard
    // pages track as non-writable.
    void open_engine(const uc_mode mode, const bool two_write_pages = false)
    {
        ASSERT_EQ(uc_open(UC_ARCH_X86, mode, &uc_), UC_ERR_OK);
        state_.guest_mode = mode == UC_MODE_32 ? engine::GuestMode::kX86 : engine::GuestMode::kX64;
        setup_ledger_pages(two_write_pages);
    }

    // The ledger fixture pages shared by both fixtures (registration tests
    // open their own stub-ntdll engine and still need a writable slot).
    void setup_ledger_pages(const bool two_write_pages)
    {
        ASSERT_EQ(uc_mem_map(uc_, kWritePage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        if (two_write_pages) {
            ASSERT_EQ(uc_mem_map(uc_, kWritePage2, 0x1000, UC_PROT_ALL), UC_ERR_OK);
            regions_.push_back(RegionRecord{kWritePage, 0x2000, 0x04, 0x20000});
        } else {
            regions_.push_back(RegionRecord{kWritePage, 0x1000, 0x04, 0x20000});
        }
        ASSERT_EQ(uc_mem_map(uc_, kUnregisteredPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc_, kReadOnlyPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc_, kGuardPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        regions_.push_back(RegionRecord{kReadOnlyPage, 0x1000, 0x02, 0x20000});
        // PAGE_GUARD | PAGE_READWRITE: captured, but never guest-writable
        regions_.push_back(RegionRecord{kGuardPage, 0x1000, 0x104, 0x20000});
        ledger_ = std::make_unique<engine::MemWriteLedger>(regions_);
        state_.write_ledger = ledger_.get();
    }

    // Zero-es the 4 bytes before/after a slot through the given width so a
    // partial write is visible; returns the sentinel span's address.
    void arm_sentinels(const std::uint64_t slot, const std::size_t width)
    {
        const std::uint64_t pad = 8;
        write_bytes(uc_, slot - pad, std::vector<std::uint8_t>(pad, 0xAB));
        write_bytes(uc_, slot + width, std::vector<std::uint8_t>(pad, 0xCD));
    }

    void expect_sentinels(const std::uint64_t slot, const std::size_t width)
    {
        const std::uint64_t pad = 8;
        for (const auto byte : read_bytes(uc_, slot - pad, pad)) {
            EXPECT_EQ(byte, 0xAB) << "slot 0x" << std::hex << slot;
        }
        for (const auto byte : read_bytes(uc_, slot + width, pad)) {
            EXPECT_EQ(byte, 0xCD) << "slot 0x" << std::hex << slot;
        }
    }

    syscalls::SyscallFrame frame_for(const std::uint32_t number,
                                     const syscalls::BuiltinHandler builtin)
    {
        state_.policy.set_builtin(number, builtin);
        syscalls::SyscallFrame frame{};
        frame.number = number;
        return frame;
    }

    uc_engine* uc_{nullptr};
    engine::SyscallRunState state_{};
    std::vector<RegionRecord> regions_;
    std::unique_ptr<engine::MemWriteLedger> ledger_;
};

// ---- NtCreateEvent --------------------------------------------------------

TEST_F(LoaderBuiltinsTest, CreateEventWritesEightByteHandleOnX64)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x100;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);
    frame.rcx = kSlot;

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kEventHandle);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, CreateEventWritesFourByteHandleOnPe32)
{
    open_engine(UC_MODE_32);
    constexpr std::uint64_t kSlot = kWritePage + 0x100;
    write_bytes(uc_, kSlot - 8, std::vector<std::uint8_t>(8, 0xAB));
    write_bytes(uc_, kSlot + 4, std::vector<std::uint8_t>(8, 0xCD));
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);
    frame.rcx = kSlot;

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint32_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, static_cast<std::uint32_t>(kEventHandle));
    // The four bytes above the 4-byte slot stay untouched on PE32.
    expect_sentinels(kSlot, 4);
}

TEST_F(LoaderBuiltinsTest, CreateEventRefusesInvalidOutSpan)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x180;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);

    // Null pointer.
    frame.rcx = 0;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // Address-width overflow: the last byte passes the 64-bit space.
    frame.rcx = ~std::uint64_t{0} - 3;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // Unmapped span.
    frame.rcx = 0x5FF900000000;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // Tail of a mapped page with the next page unmapped: the whole span is
    // refused and none of the mapped bytes are written.
    constexpr std::uint64_t kCrossPage = kWritePage + 0x1000 - 4;
    arm_sentinels(kSlot, 8); // the canary slot stays intact across all cases
    frame.rcx = kCrossPage;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    EXPECT_EQ(read_bytes(uc_, kCrossPage, 4), std::vector<std::uint8_t>(4, 0));
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, CreateEventRefusesPe32AddressWidthOverflow)
{
    open_engine(UC_MODE_32);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);
    frame.rcx = 0xFFFFFFFEu; // 4 bytes would pass the 32-bit space
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
}

// ---- NtDuplicateObject ----------------------------------------------------

TEST_F(LoaderBuiltinsTest, DuplicateProcessPseudoHandleOnX64)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x200;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    const auto outcome = engine::dispatch_one_syscall(&state_, uc_, frame);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kProcessCopyHandle);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, DuplicateThreadPseudoHandleOnX64)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x200;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kThreadPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    const auto outcome = engine::dispatch_one_syscall(&state_, uc_, frame);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kThreadCopyHandle);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, DuplicateWritesFourByteHandlesOnPe32)
{
    open_engine(UC_MODE_32);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo32;
    frame.r8 = kProcessPseudo32;

    constexpr std::uint64_t kProcessSlot = kWritePage + 0x240;
    write_bytes(uc_, kProcessSlot - 8, std::vector<std::uint8_t>(8, 0xAB));
    write_bytes(uc_, kProcessSlot + 4, std::vector<std::uint8_t>(8, 0xCD));
    frame.rdx = kProcessPseudo32;
    frame.r9 = kProcessSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    std::uint32_t value32 = 0;
    ASSERT_EQ(uc_mem_read(uc_, kProcessSlot, &value32, sizeof value32), UC_ERR_OK);
    EXPECT_EQ(value32, static_cast<std::uint32_t>(kProcessCopyHandle));
    expect_sentinels(kProcessSlot, 4);

    constexpr std::uint64_t kThreadSlot = kWritePage + 0x280;
    write_bytes(uc_, kThreadSlot - 8, std::vector<std::uint8_t>(8, 0xAB));
    write_bytes(uc_, kThreadSlot + 4, std::vector<std::uint8_t>(8, 0xCD));
    frame.rdx = kThreadPseudo32;
    frame.r9 = kThreadSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    ASSERT_EQ(uc_mem_read(uc_, kThreadSlot, &value32, sizeof value32), UC_ERR_OK);
    EXPECT_EQ(value32, static_cast<std::uint32_t>(kThreadCopyHandle));
    expect_sentinels(kThreadSlot, 4);
}

// The ledger strips write permission from tracked pages for first-touch
// tracking; uc_mem_write still lands. The write ledger is the authority - a
// registered, granted page answers success although unicorn says read-only.
TEST_F(LoaderBuiltinsTest, DuplicateWritesThroughUnicornStrippedWritePermission)
{
    open_engine(UC_MODE_64);
    ASSERT_EQ(uc_mem_protect(uc_, kWritePage, 0x1000, UC_PROT_READ), UC_ERR_OK);
    constexpr std::uint64_t kSlot = kWritePage + 0x2C0;
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kProcessCopyHandle);
}

// A span crossing two writable pages is one write, not per-page segments.
TEST_F(LoaderBuiltinsTest, DuplicateSucceedsAcrossTwoWritablePages)
{
    open_engine(UC_MODE_64, /*two_write_pages=*/true);
    constexpr std::uint64_t kSlot = kWritePage + 0x1000 - 4; // 8 bytes cross into page 2
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kThreadPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kThreadCopyHandle);
}

TEST_F(LoaderBuiltinsTest, DuplicateRefusesUnsupportedHandleCombinations)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x300;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    // SourceProcess mismatch.
    frame.rcx = 0x1234;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    // TargetProcess mismatch, even with a valid source handle.
    frame.rcx = kProcessPseudo64;
    frame.r8 = 0x1234;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    // x64 only-low-32 match: the full-width comparison refuses it.
    frame.r8 = kProcessPseudo64;
    frame.rdx = 0x00000000FFFFFFFFULL;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    // Unknown, and the engine-issued section/file handles (stride-8 domains).
    for (const std::uint64_t handle : {0x0ULL, 0x40ULL, 0x5EC70001ULL, 0x5EC90001ULL}) {
        frame.rdx = handle;
        EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
                  syscalls::kStatusInvalidHandle)
            << "handle 0x" << std::hex << handle;
    }
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, DuplicateRefusesInvalidOutSpan)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x380;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;

    const auto expect_av = [&](const std::uint64_t target) {
        frame.r9 = target;
        EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
                  syscalls::kStatusAccessViolation)
            << "target 0x" << std::hex << target;
    };
    expect_av(0);                        // null
    expect_av(~std::uint64_t{0} - 3);    // address-width overflow
    expect_av(kUnregisteredPage + 0x40); // mapped, not registered
    expect_av(kReadOnlyPage + 0x40);     // tracked, read-only
    expect_av(kGuardPage + 0x40);        // guard page, not granted
    // A span starting in a writable page and ending in a non-writable one.
    expect_av(kWritePage + 0x1000 - 4);              // next page is unmapped/untracked
    expect_av(engine::kLoaderWow64StubBase + 0x800); // inside the reserved page
    expect_av(engine::kLoaderWow64StubBase - 4);     // crossing into it from below
    // Every refusal wrote nothing: the canaries and the slot stay as armed.
    expect_sentinels(kSlot, 8);
    EXPECT_EQ(read_bytes(uc_, kSlot, 8), std::vector<std::uint8_t>(8, 0));
}

// ---- unregistered control -------------------------------------------------

TEST_F(LoaderBuiltinsTest, UnregisteredNumberStillDefaultsToDeny)
{
    open_engine(UC_MODE_64);
    syscalls::SyscallFrame frame{};
    frame.number = 0x9999;
    EXPECT_TRUE(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).rejected);
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessDenied);
}

TEST_F(LoaderBuiltinsTest, ExistingBuiltinsAnswerUnchanged)
{
    open_engine(UC_MODE_64);
    // kOpenEvent still writes its own constant handle.
    constexpr std::uint64_t kSlot = kWritePage + 0x400;
    auto event_frame = frame_for(0x1234, syscalls::BuiltinHandler::kOpenEvent);
    event_frame.rcx = kSlot;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, event_frame, {}).status,
              syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kEventHandle);

    // kTerminateProcess(NULL) is still the pending answer.
    auto terminate_frame = frame_for(0x1234, syscalls::BuiltinHandler::kTerminateProcess);
    terminate_frame.rcx = 0;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, terminate_frame, {}).status,
              syscalls::kStatusPending);

    // kAccept still succeeds without side effects.
    auto accept_frame = frame_for(0x1234, syscalls::BuiltinHandler::kAccept);
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, accept_frame, {}).status,
              syscalls::kStatusSuccess);
}

// ---- production registration path -----------------------------------------

constexpr std::uint64_t kStubNtdllBase = 0x7FF800000000;
constexpr std::size_t kStubNtdllSize = 0x4000;

// A minimal PE32+ image whose export directory names the given stubs, each a
// canonical x64 ntdll stub (mov r10, rcx; mov eax, imm32) so the real
// enumerator decodes it. Layout: export dir at 0x2000, arrays at 0x150+,
// names at 0x200+, stubs from 0x3000 at 0x20 intervals.
std::vector<std::uint8_t>
build_stub_ntdll(const std::vector<std::pair<std::string, std::uint32_t>>& exports)
{
    std::vector<std::uint8_t> image(kStubNtdllSize, 0);
    const auto put_u16 = [&image](const std::uint64_t at, const std::uint16_t value) {
        std::memcpy(image.data() + at, &value, sizeof value);
    };
    const auto put_u32 = [&image](const std::uint64_t at, const std::uint32_t value) {
        std::memcpy(image.data() + at, &value, sizeof value);
    };
    image[0] = 'M';
    image[1] = 'Z';
    put_u32(0x3C, 0x40);
    put_u32(0x40, 0x00004550);
    put_u16(0x46, 1);
    put_u16(0x54, 240);
    constexpr std::uint64_t kOptional = 0x58;
    put_u16(kOptional, 0x20B);         // PE32+
    put_u32(kOptional + 0x70, 0x2000); // export directory RVA
    put_u32(kOptional + 0x74, 0x100);

    constexpr std::uint64_t kDir = 0x2000;
    const auto count = static_cast<std::uint32_t>(exports.size());
    put_u32(kDir + 0x0C, 0x240); // Name RVA (dll name, unused by the walk)
    put_u32(kDir + 0x10, 1);     // OrdinalBase
    put_u32(kDir + 0x14, count); // NumberOfFunctions
    put_u32(kDir + 0x18, count); // NumberOfNames
    put_u32(kDir + 0x1C, 0x150); // AddressOfFunctions
    put_u32(kDir + 0x20, 0x180); // AddressOfNames
    put_u32(kDir + 0x24, 0x1C0); // AddressOfNameOrdinals

    for (std::uint32_t i = 0; i < count; ++i) {
        const auto stub_rva = static_cast<std::uint32_t>(0x3000 + i * 0x20);
        put_u32(0x150 + 4ULL * i, stub_rva);
        put_u32(0x180 + 4ULL * i, static_cast<std::uint32_t>(0x240 + i * 0x20));
        put_u16(0x1C0 + 2ULL * i, static_cast<std::uint16_t>(i));
        std::memcpy(image.data() + 0x240 + i * 0x20, exports[i].first.data(),
                    exports[i].first.size());
        const std::uint8_t stub[8] = {0x4C,
                                      0x8B,
                                      0xD1,
                                      0xB8, // mov r10, rcx; mov eax,imm32
                                      static_cast<std::uint8_t>(exports[i].second),
                                      static_cast<std::uint8_t>(exports[i].second >> 8),
                                      static_cast<std::uint8_t>(exports[i].second >> 16),
                                      static_cast<std::uint8_t>(exports[i].second >> 24)};
        std::memcpy(image.data() + stub_rva, stub, sizeof stub);
    }
    return image;
}

syscalls::SyscallNumberEntry number_entry(const std::string_view name, const std::uint32_t number)
{
    syscalls::SyscallNumberEntry entry;
    entry.number = number;
    const auto name_bytes =
        name.size() < entry.name.size() - 1 ? name.size() : entry.name.size() - 1;
    std::memcpy(entry.name.data(), name.data(), name_bytes);
    return entry;
}

class LoaderBuiltinsRegistrationTest : public LoaderBuiltinsTest {
  protected:
    void load_stub_ntdll(const std::vector<std::pair<std::string, std::uint32_t>>& exports)
    {
        ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc_), UC_ERR_OK);
        setup_ledger_pages(/*two_write_pages=*/false);
        ASSERT_EQ(uc_mem_map(uc_, kStubNtdllBase, kStubNtdllSize, UC_PROT_ALL), UC_ERR_OK);
        const auto image = build_stub_ntdll(exports);
        ASSERT_EQ(uc_mem_write(uc_, kStubNtdllBase, image.data(), image.size()), UC_ERR_OK);
        resolved_ = syscalls::enumerate_ntdll_syscalls(uc_, kStubNtdllBase);
        engine::commit_deferred_name_builtins(state_.policy, resolved_);
    }

    std::vector<syscalls::SyscallNumberEntry> resolved_;
};

TEST_F(LoaderBuiltinsRegistrationTest, RealStubShapesBindAndDispatchOneCompletionEvent)
{
    load_stub_ntdll({{"NtCreateEvent", 0x48}, {"NtDuplicateObject", 0x3C}});
    ASSERT_EQ(resolved_.size(), 2U);

    // The policy binds the real build numbers by name (no pinned values).
    EXPECT_EQ(state_.policy.entry_for(0x48).builtin, syscalls::BuiltinHandler::kCreateEvent);
    EXPECT_EQ(state_.policy.entry_for(0x3C).builtin, syscalls::BuiltinHandler::kDuplicateObject);

    // The report's API-name join reads the same name table the enumerator
    // produces; each call must add exactly one record carrying that name and
    // the final status.
    state_.syscall_names.emplace(0x48, "NtCreateEvent");
    state_.syscall_names.emplace(0x3C, "NtDuplicateObject");
    std::vector<std::vector<std::uint8_t>> events;
    state_.event_sink = [&events](EventTypeId type, const EventPreamble&,
                                  const std::span<const std::uint8_t> payload) {
        if (type == EventTypeId::kSyscall) {
            events.emplace_back(payload.begin(), payload.end());
        }
    };

    constexpr std::uint64_t kSlot = kWritePage + 0x500;
    // NtCreateEvent: success, one event, the decoded name survives the join.
    syscalls::SyscallFrame create_frame{};
    create_frame.number = 0x48;
    create_frame.rcx = kSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, create_frame).status,
              syscalls::kStatusSuccess);
    ASSERT_EQ(events.size(), 1U);
    {
        const auto view = read_syscall(events.back());
        ASSERT_TRUE(view.has_value());
        EXPECT_EQ(view->fields.number, 0x48U);
        EXPECT_EQ(view->fields.status, syscalls::kStatusSuccess);
        EXPECT_NE(state_.syscall_names.at(view->fields.number).find("NtCreateEvent"),
                  std::string::npos);
    }

    // NtDuplicateObject: pseudo-handle self-duplication, one event with the
    // final status.
    syscalls::SyscallFrame dup_frame{};
    dup_frame.number = 0x3C;
    dup_frame.rcx = kProcessPseudo64;
    dup_frame.rdx = kThreadPseudo64;
    dup_frame.r8 = kProcessPseudo64;
    dup_frame.r9 = kSlot + 0x40;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, dup_frame).status,
              syscalls::kStatusSuccess);
    ASSERT_EQ(events.size(), 2U);
    {
        const auto view = read_syscall(events.back());
        ASSERT_TRUE(view.has_value());
        EXPECT_EQ(view->fields.number, 0x3CU);
        EXPECT_EQ(view->fields.status, syscalls::kStatusSuccess);
        EXPECT_NE(state_.syscall_names.at(view->fields.number).find("NtDuplicateObject"),
                  std::string::npos);
    }
}

TEST_F(LoaderBuiltinsRegistrationTest, OccupiedNumberKeepsExistingPolicy)
{
    state_.policy.set_builtin(0x48, syscalls::BuiltinHandler::kAccept);
    engine::commit_deferred_name_builtins(state_.policy, std::vector{syscalls::SyscallNumberEntry{
                                                             number_entry("NtCreateEvent", 0x48)}});
    EXPECT_EQ(state_.policy.entry_for(0x48).builtin, syscalls::BuiltinHandler::kAccept);
}

TEST_F(LoaderBuiltinsRegistrationTest, SharedNumberSkipsBothNewBindings)
{
    const std::vector<syscalls::SyscallNumberEntry> resolved{
        number_entry("NtCreateEvent", 0x50), number_entry("NtDuplicateObject", 0x50)};
    engine::commit_deferred_name_builtins(state_.policy, resolved);
    EXPECT_FALSE(state_.policy.contains(0x50));
    EXPECT_EQ(state_.policy.entry_for(0x50).kind, syscalls::EntryKind::kReject);
}

TEST_F(LoaderBuiltinsRegistrationTest, OtherNtNameOnTheNumberSkipsTheNewBinding)
{
    const std::vector<syscalls::SyscallNumberEntry> resolved{
        number_entry("NtCreateEvent", 0x60), number_entry("NtSomeOtherThing", 0x60)};
    engine::commit_deferred_name_builtins(state_.policy, resolved);
    EXPECT_FALSE(state_.policy.contains(0x60));
    EXPECT_EQ(state_.policy.entry_for(0x60).kind, syscalls::EntryKind::kReject);
}

TEST_F(LoaderBuiltinsRegistrationTest, UndecodableStubLeavesTheNumberUnbound)
{
    // The enumerator skips a stub whose bytes are not the canonical prefix,
    // so the resolved list simply lacks the name.
    const std::vector<syscalls::SyscallNumberEntry> resolved{
        number_entry("NtDuplicateObject", 0x3C)};
    engine::commit_deferred_name_builtins(state_.policy, resolved);
    EXPECT_TRUE(state_.policy.contains(0x3C));
    EXPECT_FALSE(state_.policy.contains(0x48));
    EXPECT_EQ(state_.policy.entry_for(0x48).kind, syscalls::EntryKind::kReject);
}

} // namespace
