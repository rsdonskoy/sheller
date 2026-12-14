// Resident cross-process determinism helper (the artifact-chain pin's
// worker). One replay per
// invocation: load the container given on argv, serialize the complete raw
// event stream through the facade's host observer (wire-encoded records
// carrying the full preamble: type, seq, tid, pc, payload), run with an
// exit dump, and repair the dumped image into a .unp through the repair
// library. The gtest side spawns two independent processes over the same
// container and byte-compares the three artifact groups; this helper holds
// no comparison logic of its own.
//
// Bounds follow the determinism-pin discipline: no instruction budget and no
// wall clock - only the run's own deterministic stop (normal exit, crash
// fallback, or a requested target) ends the replay. The stats line records
// the classified stop (`stop=exit|crash|budget|esp|xfer`) so the test can
// refuse to compare anything outside the accepted stop set, and both raw
// target flags stay visible beside it.
//
// usage: det_helper <snapshot> <work_dir>
//   <work>/events.bin      raw stream records: the wire codec's
//                          [type u16][len u16][seq u64][tid u32][pc u64][payload]
//   <work>/dump/           the run's exit dump (.bin per dirty region + manifest)
//   <work>/unpacked.unp    the repaired sample image
//   <work>/stats.txt       "terminated=<0|1> exit=0x.. blocks=.. events=.. candidates=..
//                           oep_found=<0|1> oep_rva=0x.. stop=<kind>
//                           esp_stop=<0|1> xfer_stop=<0|1> encode_skips=0"

#include "stop_classification.hpp"
#include "wiring.h"

#include "../engine/behavior_fact.h"

#include <sheller/events.h>
#include <sheller/syscallrun.h>
#include <sheller/unpack.h>

#include <array>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

// Same repaired-file spelling as the CLI unpack pipeline (the copy source is
// named after the region base in 16 hex digits).
std::string hex16(const std::uint64_t value)
{
    char buf[17] = {};
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(value));
    return std::string{buf};
}

// Buffered raw-stream writer: the observer runs per event, so bytes land in
// a flush-at-8MB buffer ahead of the file. A failed write sets the stream's
// bad bit (checked by the caller's success predicate); an oversized record
// would be dropped for both processes, which would let them agree on an
// incomplete stream, so encode failures are counted and fail the helper.
// Records ride the wire codec's encode_event: [type u16][len u16] plus the
// FULL preamble (seq, tid, pc) - a record missing the tid would let a
// cross-process thread-attribution drift pass the pin.
class StreamSink {
  public:
    explicit StreamSink(const fs::path& path) : out_(path, std::ios::binary | std::ios::trunc)
    {
        buffer_.reserve(kFlushBytes + 1024);
    }

    void record(const sheller::EventTypeId type, const sheller::EventPreamble& preamble,
                const std::span<const std::uint8_t> payload)
    {
        std::array<std::uint8_t, 1024> record{};
        const auto encoded = sheller::encode_event(record, type, preamble, payload);
        if (!encoded.has_value()) {
            ++encode_failures_;
            return;
        }
        append(record.data(), *encoded);
        if (buffer_.size() >= kFlushBytes) {
            flush();
        }
    }

    void flush()
    {
        out_.write(reinterpret_cast<const char*>(buffer_.data()),
                   static_cast<std::streamsize>(buffer_.size()));
        buffer_.clear();
    }

    bool good() const
    {
        return static_cast<bool>(out_);
    }

    std::size_t encode_failures() const
    {
        return encode_failures_;
    }

  private:
    static constexpr std::size_t kFlushBytes = 8u * 1024 * 1024;

    void append(const void* data, const std::size_t size)
    {
        const auto* bytes = static_cast<const std::uint8_t*>(data);
        buffer_.insert(buffer_.end(), bytes, bytes + size);
    }

    std::ofstream out_;
    std::vector<std::uint8_t> buffer_;
    std::size_t encode_failures_ = 0;
};

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3) {
        std::fprintf(stderr, "usage: det_helper <snapshot> <work_dir>\n");
        return 2;
    }
    const fs::path snapshot_path = argv[1];
    const fs::path work = argv[2];
    std::error_code ec;
    fs::create_directories(work, ec);
    const auto dump_dir = work / "dump";
    const auto out_dir = work / "out";
    // Clear this tool's own outputs before the run: the work paths are
    // PID-derived and reused, so a stale dump manifest or a stale .unp from
    // an earlier invocation must not be able to satisfy this invocation's
    // artefact predicate. The postcondition is checked rather than the
    // individual calls, so a clear that did not complete (a locked file, a
    // directory that could not be recreated) is a named failure instead of
    // leaving the old artefacts in place.
    fs::remove_all(dump_dir, ec);
    ec.clear();
    fs::remove_all(out_dir, ec);
    ec.clear();
    fs::remove(work / "unpacked.unp", ec);
    ec.clear();
    fs::create_directories(dump_dir, ec);
    fs::create_directories(out_dir, ec);
    if (!fs::is_empty(dump_dir, ec) || !fs::is_empty(out_dir, ec) ||
        fs::exists(work / "unpacked.unp", ec)) {
        std::fprintf(stderr, "det_helper: cannot clear the work directory %s\n",
                     work.string().c_str());
        return 2;
    }

    std::ifstream in(snapshot_path, std::ios::binary);
    std::vector<std::uint8_t> container{std::istreambuf_iterator<char>(in),
                                        std::istreambuf_iterator<char>()};
    if (container.empty()) {
        std::fprintf(stderr, "det_helper: cannot read %s\n", snapshot_path.string().c_str());
        return 2;
    }

    const auto wiring = sheller::api::detail::wire_behavior(container);
    auto names = sheller::api::detail::build_timeline_names(wiring);
    sheller::api::detail::SemanticCollector collector(names);
    sheller::behavior::EventTally tally;

    StreamSink sink{work / "events.bin"};
    std::vector<std::uint64_t> oep_candidates;
    std::uint64_t event_count = 0;
    auto observer = [&](const sheller::EventTypeId type, const sheller::EventPreamble& preamble,
                        const std::span<const std::uint8_t> payload) {
        sink.record(type, preamble, payload);
        ++event_count;
        if (type == sheller::EventTypeId::kOepCandidate &&
            payload.size() >= sizeof(std::uint64_t)) {
            oep_candidates.push_back(*reinterpret_cast<const std::uint64_t*>(payload.data()));
        }
    };
    sheller::api::detail::EventStream stream(wiring.rules.get(), tally, collector, nullptr,
                                             observer, ~std::uint64_t{0});

    sheller::engine::SyscallRunOptions run;
    run.max_instructions = 0; // the deterministic stop ends the run
    run.timeout_ms = 0;       // determinism pins carry no wall clock
    run.dump_directory = dump_dir;
    const sheller::engine::FactChannel facts =
        sheller::api::detail::install_behavior_sinks(run, stream, &names);

    const auto result =
        sheller::engine::detail::run_snapshot_syscalls_with_facts(container, run, facts);
    sink.flush();

    // One classification for both return paths. A crash-fallback or budget
    // stop is a documented deterministic stop: it carries its partial
    // statistics in the failure, the same dual form the CLI pipeline uses
    // (src/api/unpack.cpp), and it is what enables repair below.
    const auto stop = sheller_test::classify_stop(result);
    const auto run_stats = result.has_value() ? *result : result.error().stats;
    const bool terminated = run_stats.terminated;
    const std::uint32_t exit_code = run_stats.exit_code;
    const std::uint64_t blocks = run_stats.blocks;
    const bool repair_ready =
        sheller_test::accepted(stop) && fs::exists(dump_dir / "manifest.txt", ec);

    bool oep_found = false;
    std::uint64_t oep_rva = 0;
    bool unp_copied = false;
    if (repair_ready) {
        // Same repair entry the CLI unpack drives; the sample's runtime base
        // (v2 route: the synthesized module) anchors the region selection.
        const auto summary =
            sheller::unpack::repair_dump(container, dump_dir, out_dir, oep_candidates);
        if (summary.has_value()) {
            oep_found = summary->oep_found;
            oep_rva = summary->oep_rva;
            // Dual form again: the base is on the success value or on the
            // failure's partial statistics; it is never read from an absent
            // success value.
            const auto sample_base = run_stats.sample_module_base;
            const auto* best = sheller::api::detail::select_unpack_region(
                summary->regions, sample_base, sample_base != 0);
            if (best != nullptr) {
                const auto repaired =
                    out_dir / (std::string{"repaired_"} + hex16(best->base) + ".exe");
                fs::copy_file(repaired, work / "unpacked.unp", fs::copy_options::overwrite_existing,
                              ec);
                unp_copied = !ec;
            }
        }
    }

    std::ofstream stats(work / "stats.txt", std::ios::binary | std::ios::trunc);
    stats << std::format("terminated={} exit={:#x} blocks={} events={} candidates={}"
                         " oep_found={} oep_rva={:#x} stop={} esp_stop={} xfer_stop={}"
                         " encode_skips={}\n",
                         terminated ? 1 : 0, exit_code, blocks, event_count, oep_candidates.size(),
                         oep_found ? 1 : 0, oep_rva, sheller_test::stop_kind_name(stop),
                         run_stats.esp_stop ? 1 : 0, run_stats.xfer_stop ? 1 : 0,
                         sink.encode_failures());
    stats.flush();
    // Repair ran in this invocation and its copy succeeded - the outputs
    // were cleared above, so existence here is this invocation's, not a
    // stale file's from an earlier run. An incomplete raw stream fails the
    // helper: two processes must not agree on a stream either of them
    // dropped records from.
    const bool ok = sheller_test::accepted(stop) && sink.good() && sink.encode_failures() == 0 &&
                    stats.good() && unp_copied && fs::exists(work / "unpacked.unp", ec);
    return ok ? 0 : 1;
}
