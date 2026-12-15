#include "dll_loader.h"
#include "log_detail.h"
#include "write_ledger.h"
#include <cstring>
#include <gtest/gtest.h>
#include <sheller/log.h>
#include <sheller/snapshot.h>

#include <string>
#include <vector>

namespace {

// Captures the log-facade diagnostics the pending admission delivers (the
// skipped-delay-directory warning among them).
struct LogCapture {
    struct Record {
        sheller::log::level level{};
        std::string message;
    };

    LogCapture()
    {
        sheller::log::detail::set_sink_impl(
            [this](const sheller::log::level level, const std::string_view message) {
                records.push_back(Record{level, std::string{message}});
            },
            sheller::log::level::kDebug);
    }
    ~LogCapture()
    {
        sheller::log::detail::set_sink_impl({}, sheller::log::level::kWarning);
    }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;

    std::vector<Record> records;

    [[nodiscard]] std::size_t count(const std::string_view needle) const
    {
        std::size_t n = 0;
        for (const auto& record : records) {
            if (record.message.find(needle) != std::string::npos) {
                ++n;
            }
        }
        return n;
    }
};

// One malformed delay-directory shape written into a pending image. dir13 is
// the file offset of data directory [13]; the delay structures sit at
// 0x1800+ inside the image's one section (descriptor 0x1800, name 0x1840,
// INT 0x1880, IAT 0x18C0, hint/name 0x1900).
enum class PendingDelayMalform {
    kDirectoryOutOfRange, // directory(13) naming bytes past the image
    kNoTerminator,        // a thunk table with no zero terminator
    kHandleOutOfRange,    // phmod non-zero and past the image
    kBoundIatOutOfRange,  // pBoundIAT non-zero and past the image
};

void apply_pending_delay_malform(std::vector<std::uint8_t>& bytes, const PendingDelayMalform form,
                                 const std::uint32_t dir13, const unsigned thunk_bytes)
{
    const auto put16 = [&](const std::size_t p, const std::uint16_t v) {
        std::memcpy(bytes.data() + p, &v, 2);
    };
    const auto put32 = [&](const std::size_t p, const std::uint32_t v) {
        std::memcpy(bytes.data() + p, &v, 4);
    };
    const auto put64 = [&](const std::size_t p, const std::uint64_t v) {
        std::memcpy(bytes.data() + p, &v, 8);
    };
    const auto put_thunk = [&](const std::size_t p, const std::size_t v) {
        if (thunk_bytes == 8) {
            put64(p, v);
        } else {
            put32(p, static_cast<std::uint32_t>(v));
        }
    };
    const auto put_string = [&](const std::size_t p, const std::string& text) {
        std::memcpy(bytes.data() + p, text.data(), text.size());
        bytes[p + text.size()] = 0;
    };
    constexpr std::size_t kDesc = 0x1800;
    constexpr std::size_t kName = 0x1840;
    constexpr std::size_t kHint = 0x1850; // below the INT fill: the fill must not erase it
    constexpr std::size_t kInt = 0x1880;
    constexpr std::size_t kIat = 0x18C0;
    constexpr std::size_t kImageSize = 0x2000;
    if (form == PendingDelayMalform::kDirectoryOutOfRange) {
        put32(dir13, kImageSize + 0x500); // past the image: the top boundary
        put32(dir13 + 4, 32);
        return;
    }
    put32(dir13, kDesc);
    put32(dir13 + 4, 32);
    put32(kDesc, 1); // grAttrs: dlattrRva
    put32(kDesc + 4, static_cast<std::uint32_t>(kName));
    put32(kDesc + 12, static_cast<std::uint32_t>(kIat));
    put32(kDesc + 16, static_cast<std::uint32_t>(kInt));
    put_string(kName, "fakeuser.dll"); // never resolvable: misses are tolerated
    put16(kHint, 0);                   // the hint word
    put_string(kHint + 2, "Whatever");
    switch (form) {
    case PendingDelayMalform::kDirectoryOutOfRange:
        break; // handled above: the directory names bytes past the image
    case PendingDelayMalform::kNoTerminator:
        // the INT runs to the image end with no zero terminator; the walk
        // stops at the table bounds (the IAT leaves the image first at both
        // widths)
        for (std::size_t at = kInt; at + thunk_bytes <= kImageSize; at += thunk_bytes) {
            put_thunk(at, kHint);
        }
        break;
    case PendingDelayMalform::kHandleOutOfRange:
        put32(kDesc + 8, kImageSize + 0x10); // phmod non-zero, past the image
        break;
    case PendingDelayMalform::kBoundIatOutOfRange:
        put32(kDesc + 20, kImageSize - 8); // pBoundIAT non-zero: fits t=0, leaves at t=1
        for (unsigned i = 0; i < 4; ++i) {
            put_thunk(kInt + i * thunk_bytes, kHint); // non-zero lookups past the field stop
        }
        break;
    }
}

// The intended stop category per shape: the walk must stop for the structural
// reason the fixture built, never an accidental one (e.g. a fill that erased
// its own hint/name record would stop with "import name empty").
std::string_view expected_pending_category(const PendingDelayMalform form)
{
    switch (form) {
    case PendingDelayMalform::kDirectoryOutOfRange:
        return "directory RVA/size out of range";
    case PendingDelayMalform::kNoTerminator:
        // the IAT leaves the image before the INT does at both widths
        return "thunk tables out of range";
    case PendingDelayMalform::kHandleOutOfRange:
        return "descriptor handle field out of range";
    case PendingDelayMalform::kBoundIatOutOfRange:
        return "bound-IAT/unload fields out of range";
    }
    return {};
}

// A minimal PE32 pending image: one unnamed RWX section covering
// 0x1000..0x2000, no imports, no relocations - the pending route parses and
// maps it, and the malformed delay directory is the only remarkable byte set.
std::vector<std::uint8_t> make_pending_pe32_bytes()
{
    std::vector<std::uint8_t> bytes(0x2000, std::uint8_t{0});
    const auto w16 = [&](const std::size_t p, const std::uint16_t v) {
        std::memcpy(bytes.data() + p, &v, 2);
    };
    const auto w32 = [&](const std::size_t p, const std::uint32_t v) {
        std::memcpy(bytes.data() + p, &v, 4);
    };
    w16(0, 0x5A4D);
    w32(0x3C, 0x40);
    w32(0x40, 0x4550);
    w16(0x44, 0x014C); // machine i386
    w16(0x46, 1);
    w16(0x54, 0xE0); // size of optional header (PE32)
    w16(0x56, 0x0102);
    w16(0x58, 0x10B);    // PE32 magic
    w32(0x68, 0x1000);   // entry
    w32(0x74, 0x300000); // image base (unmapped in the fixture world)
    w32(0x78, 0x1000);   // section alignment
    w32(0x7C, 0x1000);   // file alignment
    w32(0x90, 0x2000);   // size of image
    w32(0x94, 0x400);    // size of headers
    w32(0xB4, 16);       // number of data directories (PE32)
    // section table at 0x58 + 0xE0 = 0x138: unnamed, RVA == raw pointer
    w32(0x140, 0x1000);     // virtual size
    w32(0x144, 0x1000);     // virtual address
    w32(0x148, 0x1000);     // raw size
    w32(0x14C, 0x1000);     // raw pointer
    w32(0x15C, 0x60000020); // characteristics
    return bytes;
}

constexpr std::uint64_t kBase = 0x180000000;
constexpr std::uint64_t kNode = 0x7F0000000000ULL - 0x100000;
constexpr std::uint64_t kLdr = 0x2002000;

// A minimal PE32+ pending image: one unnamed RWX section covering
// 0x1000..0x2000, no imports, no relocations - the pending route parses and
// maps it, and the malformed delay directory is the only remarkable byte set.
// A fresh buffer per case: a resize over an existing vector preserves its
// content, so one case's malformed fields must never survive into the next.
std::vector<std::uint8_t> make_pending_pe32plus_bytes()
{
    std::vector<std::uint8_t> bytes(0x2000, std::uint8_t{0});
    const auto w16 = [&](const std::size_t p, const std::uint16_t v) {
        std::memcpy(bytes.data() + p, &v, 2);
    };
    const auto w32 = [&](const std::size_t p, const std::uint32_t v) {
        std::memcpy(bytes.data() + p, &v, 4);
    };
    const auto w64 = [&](const std::size_t p, const std::uint64_t v) {
        std::memcpy(bytes.data() + p, &v, 8);
    };
    w16(0, 0x5A4D);
    w32(0x3C, 0x40);
    w32(0x40, 0x4550);
    w16(0x44, 0x8664); // machine AMD64
    w16(0x46, 1);
    w16(0x54, 0xF0); // size of optional header (PE32+)
    w16(0x56, 0x2022);
    w16(0x58, 0x20B);  // PE32+ magic
    w32(0x68, 0x1000); // entry
    w64(0x70, kBase);  // image base (unmapped in the fixture world)
    w32(0x78, 0x1000); // section alignment
    w32(0x90, 0x2000); // size of image
    w32(0x94, 0x400);  // size of headers
    w32(0xC4, 16);     // number of data directories (PE32+)
    // section table at 0x58 + 0xF0 = 0x148: unnamed, RVA == raw pointer
    w32(0x150, 0x1000);     // virtual size
    w32(0x154, 0x1000);     // virtual address
    w32(0x158, 0x1000);     // raw size
    w32(0x15C, 0x1000);     // raw pointer
    w32(0x16C, 0x60000020); // characteristics
    return bytes;
}

class DllLoadTransaction : public testing::Test {
  protected:
    void SetUp() override
    {
        ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc, 0x1000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc, 0x2000000, 0x4000, UC_PROT_ALL), UC_ERR_OK);
        put(0x2000060, 0x2001000);
        put(0x2001018, kLdr);
        for (std::uint64_t head : {kLdr + 0x10, kLdr + 0x20, kLdr + 0x30}) {
            put(head, head);
            put(head + 8, head);
        }
        pending.name = "fixture.dll";
        pending.bitness = 64;
        pending.bytes = make_pending_pe32plus_bytes();
        state.uc = uc;
        state.teb_base = 0x2000000;
        state.pending_module = &pending;
        state.write_ledger = &ledger;
        state.sample_module_known = true;
        state.sample_module_index = 7;
        state.dll_load.call_base_rsp = 0x1008000;
        state.dll_load.caller_rsp = 0x1008000;
        state.dll_load.caller_rip = 0x401011;
        state.dll_resume_slot = sheller::engine::kDllResumeSlotVa;
    }
    void TearDown() override
    {
        if (uc != nullptr) {
            uc_close(uc);
        }
    }
    void put(std::uint64_t a, std::uint64_t v)
    {
        ASSERT_EQ(uc_mem_write(uc, a, &v, 8), UC_ERR_OK);
    }
    std::uint64_t get(std::uint64_t a)
    {
        std::uint64_t v{};
        EXPECT_EQ(uc_mem_read(uc, a, &v, 8), UC_ERR_OK);
        return v;
    }
    void configure_tls(std::uint32_t array_rva, std::size_t count)
    {
        const std::uint32_t directory_rva = 0x1100;
        const std::uint32_t directory_size = 40;
        std::memcpy(pending.bytes.data() + 0x110, &directory_rva, 4);
        std::memcpy(pending.bytes.data() + 0x114, &directory_size, 4);
        const auto array_va = kBase + array_rva;
        std::memcpy(pending.bytes.data() + directory_rva + 0x18, &array_va, 8);
        for (std::size_t i = 0; i < count; ++i) {
            const auto callback = kBase + 0x1000;
            std::memcpy(pending.bytes.data() + array_rva + i * 8, &callback, 8);
        }
    }
    uc_engine* uc{};
    sheller::snapshot::PendingModule pending;
    sheller::engine::MemWriteLedger ledger{{}, 0x400000, 0x1000};
    sheller::engine::SyscallRunState state;
};

TEST_F(DllLoadTransaction, OccupiedNodePageSurvivesConstructionFailure)
{
    ASSERT_EQ(uc_mem_map(uc, kNode, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    put(kNode, 0x2003000);
    put(kNode + 8, 0x2003010);
    put(0x2003008, 0x1234);
    put(0x2003010, 0x5678);
    const auto failure = sheller::engine::synthesize_pending_load(state);
    ASSERT_TRUE(failure.has_value());
    EXPECT_NE(failure->find("Ldr node page"), std::string::npos);
    EXPECT_EQ(get(kNode), 0x2003000U);
    EXPECT_EQ(get(0x2003008), 0x1234U);
    EXPECT_EQ(get(0x2003010), 0x5678U);
    EXPECT_EQ(ledger.region_count(), 0U);
    EXPECT_EQ(ledger.sample_span(), (std::pair<std::uint64_t, std::uint64_t>{0x400000, 0x1000}));
    EXPECT_TRUE(state.sample_module_known);
    EXPECT_EQ(state.sample_module_index, 7U);
}

// The pending arm of the delayed-directory carve-out: the pending DLL carries
// the sample's provenance, so a malformed delay directory warns once and the
// load proceeds - the pre-change "pending module delayed import binding
// failed" rejection is gone. The four malformed shapes at both widths; the
// fixture state rebuilds per iteration (synthesize mutates it).
TEST_F(DllLoadTransaction, PendingMalformedDelayDirectoryToleratedPe32Plus)
{
    for (const auto form :
         {PendingDelayMalform::kDirectoryOutOfRange, PendingDelayMalform::kNoTerminator,
          PendingDelayMalform::kHandleOutOfRange, PendingDelayMalform::kBoundIatOutOfRange}) {
        TearDown();
        // TearDown/SetUp rebuild the engine and the pending bytes, but the
        // state struct is a fixture member: a previous iteration's completed
        // load keeps dll_load.active set, and synthesize's repeat-request
        // gate would early-return before the admission pass
        state.dll_load = {};
        state.loader_modules.clear();
        state.loader_exports.clear();
        SetUp();
        pending.bytes = make_pending_pe32plus_bytes();              // a fresh buffer per case
        apply_pending_delay_malform(pending.bytes, form, 0x130, 8); // dir[13] of the PE32+ fixture
        LogCapture capture;
        const auto failure = sheller::engine::synthesize_pending_load(state);
        EXPECT_FALSE(failure.has_value()) << static_cast<int>(form) << ": " << failure.value_or("");
        EXPECT_EQ(capture.count("delay-import directory skipped"), 1u) << static_cast<int>(form);
        EXPECT_EQ(capture.count("pending module delayed import binding failed"), 0u);
        for (const auto& record : capture.records) {
            if (record.message.find("delay-import directory skipped") == std::string::npos) {
                continue;
            }
            EXPECT_EQ(record.level, sheller::log::level::kWarning);
            EXPECT_NE(record.message.find("importer=fixture.dll"), std::string::npos);
            EXPECT_NE(record.message.find(expected_pending_category(form)), std::string::npos)
                << record.message;
        }
    }
}

TEST_F(DllLoadTransaction, PendingMalformedDelayDirectoryToleratedPe32)
{
    for (const auto form :
         {PendingDelayMalform::kDirectoryOutOfRange, PendingDelayMalform::kNoTerminator,
          PendingDelayMalform::kHandleOutOfRange, PendingDelayMalform::kBoundIatOutOfRange}) {
        TearDown();
        state.dll_load = {};
        state.loader_modules.clear();
        state.loader_exports.clear();
        SetUp();
        pending.bytes = make_pending_pe32_bytes();
        pending.bitness = 32;
        apply_pending_delay_malform(pending.bytes, form, 0x120, 4); // dir[13] of the PE32 layout
        LogCapture capture;
        const auto failure = sheller::engine::synthesize_pending_load(state);
        EXPECT_FALSE(failure.has_value()) << static_cast<int>(form) << ": " << failure.value_or("");
        EXPECT_EQ(capture.count("delay-import directory skipped"), 1u) << static_cast<int>(form);
        EXPECT_EQ(capture.count("pending module delayed import binding failed"), 0u);
        for (const auto& record : capture.records) {
            if (record.message.find("delay-import directory skipped") == std::string::npos) {
                continue;
            }
            EXPECT_EQ(record.level, sheller::log::level::kWarning);
            EXPECT_NE(record.message.find("importer=fixture.dll"), std::string::npos);
            EXPECT_NE(record.message.find(expected_pending_category(form)), std::string::npos)
                << record.message;
        }
    }
}

TEST_F(DllLoadTransaction, UnterminatedTlsArrayRollsBackBeforeScheduling)
{
    configure_tls(0x1FF0, 2);
    const auto failure = sheller::engine::synthesize_pending_load(state);
    ASSERT_TRUE(failure.has_value());
    EXPECT_NE(failure->find("missing terminator"), std::string::npos);
    EXPECT_FALSE(state.dll_load.active);
    EXPECT_TRUE(state.loader_modules.empty());
    EXPECT_TRUE(state.loader_exports.empty());
    EXPECT_EQ(ledger.region_count(), 0U);
    EXPECT_EQ(state.sample_module_index, 7U);
    for (std::uint64_t head : {kLdr + 0x10, kLdr + 0x20, kLdr + 0x30}) {
        EXPECT_EQ(get(head), head);
        EXPECT_EQ(get(head + 8), head);
    }
    std::uint8_t byte{};
    EXPECT_EQ(uc_mem_read(uc, kBase, &byte, 1), UC_ERR_READ_UNMAPPED);
    EXPECT_EQ(uc_mem_read(uc, kNode, &byte, 1), UC_ERR_READ_UNMAPPED);
}

TEST_F(DllLoadTransaction, TlsArrayBeyondCallbackLimitIsRejected)
{
    configure_tls(0x1800, 65);
    const auto failure = sheller::engine::synthesize_pending_load(state);
    ASSERT_TRUE(failure.has_value());
    EXPECT_NE(failure->find("limit exceeded"), std::string::npos);
    EXPECT_FALSE(state.dll_load.active);
    EXPECT_EQ(ledger.region_count(), 0U);
}

TEST_F(DllLoadTransaction, TerminatedTlsArrayAtCallbackLimitIsAccepted)
{
    configure_tls(0x1800, 64);
    ASSERT_FALSE(sheller::engine::synthesize_pending_load(state).has_value());
    EXPECT_EQ(state.dll_load.tls_pending.size(), 64U);
    EXPECT_EQ(state.dll_load.tls_cursor, 1U);
}

TEST_F(DllLoadTransaction, PartialLinkFailureRestoresPreviouslyLinkedHead)
{
    put(kLdr + 0x20, 0);
    ASSERT_TRUE(sheller::engine::synthesize_pending_load(state).has_value());
    EXPECT_EQ(get(kLdr + 0x10), kLdr + 0x10);
    EXPECT_EQ(get(kLdr + 0x18), kLdr + 0x10);
    EXPECT_EQ(get(kLdr + 0x20), 0U);
    EXPECT_EQ(ledger.region_count(), 0U);
}

TEST_F(DllLoadTransaction, DllMainFalseDropsDirtyImageAndAllowsRetry)
{
    ASSERT_FALSE(sheller::engine::synthesize_pending_load(state).has_value());
    ledger.on_write(kBase + 0x1000, 1);
    std::uint64_t result = 0;
    ASSERT_EQ(uc_reg_write(uc, UC_X86_REG_RAX, &result), UC_ERR_OK);
    sheller::engine::dll_load_resume(state);
    EXPECT_EQ(ledger.region_count(), 0U);
    EXPECT_TRUE(ledger.dirty_region_indices().empty());
    EXPECT_EQ(get(kLdr + 0x10), kLdr + 0x10);
    std::uint8_t byte{};
    EXPECT_EQ(uc_mem_read(uc, kBase, &byte, 1), UC_ERR_READ_UNMAPPED);
    EXPECT_EQ(uc_mem_read(uc, kNode, &byte, 1), UC_ERR_READ_UNMAPPED);
    state.dll_load.call_base_rsp = 0x1008000;
    ASSERT_FALSE(sheller::engine::synthesize_pending_load(state).has_value());
}

TEST_F(DllLoadTransaction, RuntimeModuleNotificationFollowsFalseRetryAndRebase)
{
    sheller::engine::mem_region::MemRegionMap map{{}, {}};
    state.region_map = &map;
    std::vector<std::size_t> indexes;
    std::vector<std::uint64_t> bases;
    state.module_sink = [&](std::size_t index,
                            const sheller::engine::mem_region::ModuleImage& image) {
        indexes.push_back(index);
        bases.push_back(image.module.base);
        EXPECT_STREQ(image.module.name.data(), "fixture.dll");
        EXPECT_EQ(map.module(index).base, image.module.base);
        EXPECT_FALSE(image.header_bytes.empty());
    };
    ASSERT_FALSE(sheller::engine::synthesize_pending_load(state).has_value());
    ASSERT_EQ(indexes.size(), 1U);
    EXPECT_EQ(indexes[0], state.dll_load.module_index);
    EXPECT_EQ(bases[0], kBase);
    const std::uint64_t failed = 0;
    ASSERT_EQ(uc_reg_write(uc, UC_X86_REG_RAX, &failed), UC_ERR_OK);
    sheller::engine::dll_load_resume(state);
    // Keep the preferred base occupied on the retry. Notification must
    // report its new index and actual placement, not a predicted slot/base.
    ASSERT_EQ(uc_mem_map(uc, kBase, 0x2000, UC_PROT_ALL), UC_ERR_OK);
    state.dll_load.call_base_rsp = 0x1008000;
    ASSERT_FALSE(sheller::engine::synthesize_pending_load(state).has_value());
    ASSERT_EQ(indexes.size(), 2U);
    EXPECT_NE(indexes[0], indexes[1]);
    EXPECT_EQ(indexes[1], state.dll_load.module_index);
    EXPECT_EQ(bases[1], state.dll_load.base);
    EXPECT_NE(bases[1], kBase);
}

} // namespace
