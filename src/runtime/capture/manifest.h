// RT_MANIFEST neutralization for the capture spawn: a standard EXE whose
// embedded process manifest demands requireAdministrator cannot be spawned
// unelevated (CreateProcessW answers ERROR_ELEVATION_REQUIRED, 740). The
// capture path rewrites the single target attribute to asInvoker inside an
// equal-length copy and spawns that copy from a private staging directory; the
// original file's bytes never change.
//
// The locator walks the PE resource tree (RT_MANIFEST type 24 -> numeric ID 1
// -> the single numeric language entry), validates every declared span against
// the PE's declared file-backed ranges and the actual file length, then
// locates assembly/trustInfo/security/requestedPrivileges/
// requestedExecutionLevel@level with a namespace-aware XML validator: prefixes
// and default namespaces are resolved, unbound prefixes and namespace-invalid
// documents are malformed, entity/character references are decoded for the
// value comparison, and the edit keeps the original byte offsets.
//
// Failures are named: the tokens match the snapshot-capture requirement.
// Portable: no Win32 headers leak into the API, so the walker and the staging
// writer are unit-tested on every host (the capture pipeline itself is
// Windows-only).

#ifndef SHELLER_CAPTURE_MANIFEST_H
#define SHELLER_CAPTURE_MANIFEST_H

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sheller::capture {

enum class ManifestError : std::uint8_t {
    kInvalidDirectory,    // a traversed resource directory/node is malformed
    kTruncated,           // declared bytes not readable from the actual file
    kOutOfBounds,         // span outside the PE-declared / file-backed range
    kUnsupportedEncoding, // UTF-16 or another non-ASCII/UTF-8 encoding
    kInvalidXml,          // malformed XML under a supported encoding
    kMultipleEntries,     // more than one language data entry under ID 1
};

// The named failure token the capture result reports ("manifest-*").
std::string_view manifest_error_message(ManifestError error);

// A validated, equal-length patched image. The struct carries the full file
// bytes plus where the manifest XML and the rewritten value sit (evidence and
// test assertions only; the patch itself is the bytes).
struct ManifestPatch {
    std::vector<std::uint8_t> bytes;
    std::uint64_t xml_offset{};     // file offset of the manifest XML
    std::uint32_t xml_length{};     // its length in bytes
    std::uint64_t value_offset{};   // file offset of the rewritten value
    std::size_t old_value_length{}; // raw attribute-value byte length
    std::size_t new_value_length{}; // std::strlen("asInvoker")
    std::size_t padding_bytes{};    // equal-length fill after the closing quote
};

// Locates the ID-1 manifest and rewrites the target level in place in the
// returned copy when - and only when - it declares requireAdministrator.
// nullopt means the original path passes through unchanged (no manifest, no
// ID 1, no target attribute, or a different level).
std::expected<std::optional<ManifestPatch>, ManifestError>
neutralize_require_administrator(std::span<const std::uint8_t> file_bytes);

// One staged copy: the private per-run directory and the staged image.
struct StagedCopy {
    std::filesystem::path directory;
    std::filesystem::path file;
    struct CloseDirectory {
        void operator()(void* handle) const noexcept;
    };
    std::unique_ptr<void, CloseDirectory> directory_handle{};
};

// Test seam: empty fields select the production naming (a random private
// directory and the sample's own file name). Tests pass an explicit
// directory and/or file name to drive the failure paths.
struct StageOverrides {
    std::filesystem::path directory{};
    std::string file_name{};
};

// Writes the bytes into a fresh private directory under temp_root (empty =
// the system temp directory). The copy is created exclusively under the
// original file name (a pre-existing target fails, never an overwrite) and
// written through that handle: no rename of a freshly written image is
// needed, which an on-access scanner holding the file open would refuse. On
// failure the partial artifacts are removed and the text carries the failing
// host error (plus any cleanup failure).
std::expected<StagedCopy, std::string>
stage_sample_copy(std::span<const std::uint8_t> bytes, const std::filesystem::path& sample_path,
                  const StageOverrides& overrides = {},
                  const std::filesystem::path& temp_root = {});

// Removes a staged directory tree (the spawned process must be gone first).
// Returns the host error text on failure, nullopt on success.
std::optional<std::string> remove_staged_copy(const std::filesystem::path& directory);
std::optional<std::string> remove_staged_copy(StagedCopy& staged);

} // namespace sheller::capture

#endif // SHELLER_CAPTURE_MANIFEST_H
