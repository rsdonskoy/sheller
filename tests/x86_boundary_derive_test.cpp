// x86 boundary derivation: the PE32 branch of the byte-level derive - the two
// wow64 stub shapes extracted by architecture (never a name prefix), the
// explicit per-shape byte floors (11 / 14-byte prefixes are shape-not-
// matching), determinism, the emitted x86 compat / intercept bodies with the
// stdcall cleanup byte count, the >32-bit compat rejection, and the moved-base
// relocation rejection. Portable by design (no Windows corpus).

#include "boundary_fixture.h"

#include "boundary_derive.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace {

using namespace sheller::loader;
using sheller_test::boundary_x86_base_check_stub;
using sheller_test::boundary_x86_gate_stub;
using sheller_test::kBoundaryTextRva;
using sheller_test::make_boundary_source_pe32;
using BoundaryExport = sheller_test::BoundaryFixtureExport;

constexpr std::uint64_t kPe32Base = 0x77000000ULL; // kBases86[0]

BoundaryRule rule(std::string name, const std::uint32_t ordinal, const BoundaryKind kind)
{
    BoundaryRule r;
    r.name = std::move(name);
    r.ordinal = ordinal;
    r.kind = kind;
    return r;
}

// The gate stub at EAT 0 (RVA 0x1000), base-check at EAT 1 (0x1040): both are
// syscallstub shapes; the derive re-reads the number from the body.
std::vector<BoundaryExport> x86_exports()
{
    return {
        {"NtGate", nullptr, kBoundaryTextRva, boundary_x86_gate_stub(0x2A, 0x08), {}},
        {"NtBaseCheck", nullptr, kBoundaryTextRva + 0x40, boundary_x86_base_check_stub(0x19, 0x14),
         {}},
    };
}

std::vector<BoundaryRule> x86_rules()
{
    return {rule("NtGate", 0, BoundaryKind::kSyscallStub),
            rule("NtBaseCheck", 1, BoundaryKind::kSyscallStub)};
}

TEST(X86BoundaryDerive, BothWow64ShapesExtractTheirNumbers)
{
    const auto source = make_boundary_source_pe32(x86_exports());
    const auto derived = derive_boundary_image(source, "ntdll.dll", x86_rules(), kPe32Base);
    ASSERT_TRUE(derived.has_value()) << derived.error().detail;
    const auto find = [&](const std::string& name) -> const DerivedBoundaryExport* {
        for (const auto& entry : derived->exports) {
            if (entry.name == name) {
                return &entry;
            }
        }
        return nullptr;
    };
    const auto* gate = find("NtGate");
    ASSERT_NE(gate, nullptr);
    EXPECT_EQ(gate->kind, BoundaryKind::kSyscallStub);
    EXPECT_EQ(gate->syscall_number, 0x2Au);
    const auto* base_check = find("NtBaseCheck");
    ASSERT_NE(base_check, nullptr);
    EXPECT_EQ(base_check->kind, BoundaryKind::kSyscallStub);
    EXPECT_EQ(base_check->syscall_number, 0x19u);
}

TEST(X86BoundaryDerive, ShortPrefixIsShapeNotMatching)
{
    // a gate stub truncated to 11 bytes (missing the FF D2 tail) must NOT be
    // accepted as a syscall stub, and a manifest syscallstub rule on it is a
    // named mismatch rather than a number read off the available prefix.
    auto exports = x86_exports();
    exports[0].body = boundary_x86_gate_stub(0x2A, 0x08);
    exports[0].body.resize(11);
    const auto source = make_boundary_source_pe32(exports);
    const auto derived = derive_boundary_image(source, "ntdll.dll", x86_rules(), kPe32Base);
    ASSERT_FALSE(derived.has_value());
    EXPECT_EQ(derived.error().code, BoundaryDeriveError::kManifestMismatch);
    EXPECT_NE(derived.error().detail.find("NtGate"), std::string::npos);
}

TEST(X86BoundaryDerive, Deterministic)
{
    const auto source = make_boundary_source_pe32(x86_exports());
    const auto first = derive_boundary_image(source, "ntdll.dll", x86_rules(), kPe32Base);
    const auto second = derive_boundary_image(source, "ntdll.dll", x86_rules(), kPe32Base);
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(first->image, second->image);
}

TEST(X86BoundaryDerive, CompatAndInterceptCarryStdcallCleanup)
{
    auto exports = x86_exports();
    exports.push_back({"CompatFn", nullptr, kBoundaryTextRva + 0x80,
                       std::vector<std::uint8_t>(8, 0x90), {}});
    exports.push_back({"InterceptFn", nullptr, kBoundaryTextRva + 0xA0,
                       std::vector<std::uint8_t>(8, 0x90), {}});
    auto rules = x86_rules();
    BoundaryRule compat;
    compat.name = "CompatFn";
    compat.ordinal = 2;
    compat.kind = BoundaryKind::kCompat;
    compat.compat_return = 0xC0000001;
    compat.x86_cleanup = 0x0C;
    compat.has_x86_cleanup = true;
    rules.push_back(compat);
    BoundaryRule intercept;
    intercept.name = "InterceptFn";
    intercept.ordinal = 3;
    intercept.kind = BoundaryKind::kIntercept;
    intercept.x86_cleanup = 0x08;
    intercept.has_x86_cleanup = true;
    rules.push_back(intercept);

    auto source = make_boundary_source_pe32(exports);
    // the fixture writes bodies for these offsets; make sure the slots are
    // free of the manifest bytes first (the space is zero-filled, body
    // overwritten by 0x90 above)
    const auto derived = derive_boundary_image(source, "ntdll.dll", rules, kPe32Base);
    ASSERT_TRUE(derived.has_value()) << derived.error().detail;

    // compat: B8 01 00 00 C0 C2 0C 00  (mov eax, 0xC0000001; ret 0x0C)
    const std::vector<std::uint8_t> expect_compat{0xB8, 0x01, 0x00, 0x00, 0xC0,
                                                  0xC2, 0x0C, 0x00};
    const auto compat_at = static_cast<std::size_t>(kBoundaryTextRva + 0x80);
    EXPECT_TRUE(std::equal(expect_compat.begin(), expect_compat.end(),
                           derived->image.begin() + static_cast<std::ptrdiff_t>(compat_at)));
    // intercept: 31 C0 C2 08 00  (xor eax, eax; ret 0x08)
    const std::vector<std::uint8_t> expect_intercept{0x31, 0xC0, 0xC2, 0x08, 0x00};
    const auto intercept_at = static_cast<std::size_t>(kBoundaryTextRva + 0xA0);
    EXPECT_TRUE(std::equal(expect_intercept.begin(), expect_intercept.end(),
                           derived->image.begin() + static_cast<std::ptrdiff_t>(intercept_at)));
}

TEST(X86BoundaryDerive, X86CompatOver32BitsIsNamedRejection)
{
    auto exports = x86_exports();
    exports.push_back({"CompatFn", nullptr, kBoundaryTextRva + 0x80,
                       std::vector<std::uint8_t>(8, 0x90), {}});
    auto rules = x86_rules();
    BoundaryRule compat;
    compat.name = "CompatFn";
    compat.ordinal = 2;
    compat.kind = BoundaryKind::kCompat;
    compat.compat_return = 0x1'00000001ULL; // exceeds 32 bits
    compat.has_x86_cleanup = true;          // presence required to reach the width check
    rules.push_back(compat);
    const auto source = make_boundary_source_pe32(exports);
    const auto derived = derive_boundary_image(source, "ntdll.dll", rules, kPe32Base);
    ASSERT_FALSE(derived.has_value());
    EXPECT_EQ(derived.error().code, BoundaryDeriveError::kBadRule);
    EXPECT_NE(derived.error().detail.find("CompatFn"), std::string::npos);
}

TEST(X86BoundaryDerive, X86CleanupOnTrapOrDataIsNamedRejection)
{
    auto exports = x86_exports();
    exports.push_back({"TrapFn", nullptr, kBoundaryTextRva + 0xC0,
                       std::vector<std::uint8_t>(8, 0x90), {}});
    auto rules = x86_rules();
    BoundaryRule trap;
    trap.name = "TrapFn";
    trap.ordinal = 2;
    trap.kind = BoundaryKind::kTrap;
    trap.has_x86_cleanup = true; // illegal on a trap
    rules.push_back(trap);
    const auto source = make_boundary_source_pe32(exports);
    const auto derived = derive_boundary_image(source, "ntdll.dll", rules, kPe32Base);
    ASSERT_FALSE(derived.has_value());
    EXPECT_EQ(derived.error().code, BoundaryDeriveError::kBadRule);
}

TEST(X86BoundaryDerive, OrdinalOnlyTrapExportCarriesItsOrdinal)
{
    // an unnamed EAT slot whose manifest rule is a trap: the derive classifies
    // it (no name), and the derived export keeps the empty name plus the true
    // ordinal - the recovery key the metadata restore uses for it (2.10/D15).
    auto exports = x86_exports();
    exports.push_back({nullptr, nullptr, kBoundaryTextRva + 0xE0,
                       std::vector<std::uint8_t>(8, 0x90), {}});
    auto rules = x86_rules();
    BoundaryRule trap;
    trap.name = ""; // ordinal-keyed rule
    trap.ordinal = 2;
    trap.kind = BoundaryKind::kTrap;
    rules.push_back(trap);
    const auto source = make_boundary_source_pe32(exports);
    const auto derived = derive_boundary_image(source, "ntdll.dll", rules, kPe32Base);
    ASSERT_TRUE(derived.has_value()) << derived.error().detail;
    bool found = false;
    for (const auto& entry : derived->exports) {
        if (entry.ordinal == 2 && entry.name.empty()) {
            found = true;
            EXPECT_EQ(entry.kind, BoundaryKind::kTrap);
        }
    }
    EXPECT_TRUE(found);
}

TEST(X86BoundaryDerive, MovedBaseOutOfImageRelocationIsRejected)
{
    // the fixture carries a valid reloc directory; erase it and move the base
    // - the derive must reject a moved image with no usable relocation table
    // rather than produce a never-relocated image.
    auto source = make_boundary_source_pe32(x86_exports());
    for (unsigned i = 0; i < 8; ++i) {
        source[0x98 + 96 + 5 * 8 + i] = 0;
    }
    const auto derived = derive_boundary_image(source, "ntdll.dll", x86_rules(), kPe32Base);
    ASSERT_FALSE(derived.has_value());
    EXPECT_EQ(derived.error().code, BoundaryDeriveError::kBadSource);
}

} // namespace
