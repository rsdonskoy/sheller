# Sheller

A Unicorn-based Windows user-mode emulation engine focused on PE unpacking,
shellcode extraction, and pre-payload behavior fingerprinting, running on both
Windows and Linux. Samples execute inside a controlled emulator: zero escape,
deterministic replay, and instruction-level visibility.

**If you use Sheller to analyze untrusted code, run it at your own risk.** By
design the sample should never execute its own instructions natively -
capture spawns it suspended and patched, analysis runs in emulated user mode
(details in *Safety: where samples execute* below) - but no isolation rules out
escape entirely: treat the host accordingly and use a virtual machine whenever
the sample worries you.

## Usage

Three commands cover the normal loop: snapshot a sample, replay it under
instruction-level visibility, or take one sample straight to a repaired image.

```bash
sheller capture sample.exe -o sample.snap          # Windows host; --shellcode for a blob

sheller run sample.snap --from-snapshot \
        --report report.json --dump out/ \
        --budget 200M                              # bounded run

sheller run sample.snap --from-snapshot --stop xfer=1 \
        --dump oep/                                # stop before the first transfer

sheller run sample.snap --from-snapshot --stop esp \
        -b 0M --dump oep/                          # stop at the entry stack restore

sheller unpack packed.exe                          # -> packed.exe.unp

sheller unpack packed.exe --stop esp+xfer \
        -o packed_oep.exe                          # dump at the payload boundary, entry stamped
```

`report.json` is the event artifact: one `events` object whose `detail` is a single
whole-run-ordered list of raw events and judgment events (module walks, clock probes,
SMC crossings, ...), plus exact whole-run `counts`, the `stub_calls` side table, the
`module_sources` provenance table (one row per resident system module - where its
bytes came from; `[]` outside loader worlds) and `loss`. The default level lists the
semantic types, sample-code page reads/writes
into system DLLs and low-frequency judgments; `--event-level full` adds the
window-side types (`block-exec`, `sample-code`, `smc-execute`) from the bounded
ledger window and turns `loss` into counters. The same input replays to a
byte-identical file, which is what lets the baselines in `tests/goldens/` pin the
stream. `out/` holds one raw `.bin` per region the guest wrote plus `manifest.txt`,
and `sheller unpack` feeds those regions into IAT repair, landing `packed.exe.unp`
plus one report (`--report`, default `packed.exe.unp.report.json`) and a one-line
repair verdict summary; the per-region conclusions are also structured in the
returned `UnpackOutcome`, not a report file.

The repair core selects its import-table layout from `OptionalHeader.Magic`
(PE32: data-directory base `0x60`, 4-byte thunks, ordinal bit31; PE32+: `0x70`,
8-byte, bit63) and walks the declared directory with a bounded reader - an
out-of-image read is a failure, never a zero. `complete` also requires the
repaired copy to pass a structural self-check (header/alignment,
`PointerToRawData == VirtualAddress`, table and hint/name bounds, OEP inside the
image) and a zero residual audit; a non-zero import directory that cannot be
walked is a named failure, never `complete`, and a wiped table reaches
`complete` only through a reconstructed table that passes the same check.
Ordinal-only exports resolve as `module!#n` (name precedence), and the report
carries a relocation annotation when the capture-time base differs from
`ImageBase` - the product keeps both `ImageBase` and the relocation directory,
nothing is rewritten. The stricter address-run scan (verified section ranges,
three consecutive exact exports) is PE32-only; PE32+ keeps its long-validated
whole-image scan so its output and verdicts stay byte-identical to the pre-PE32
corpora (proven on a fixed snapshot+dump pair).

x86/WOW64 KnownDll bodies: a PE32 sample's world carries the resident
KnownDll bodies, so their exports resolve from the world's own bytes and the
PE32 corpora repair `complete` (`DD[1]` walked with every thunk a name record,
`DD[3]` untouched). The capture enumerates the whole address space without
stopping at a failed query or a hole; on a WOW64 target it also records the
`MEM_RESERVE|MEM_IMAGE` 64 KiB padding between a 32-bit image's map chunks as
content-absent regions (protection 0). Without those records a module's
`SizeOfImage` is not contiguous in the rebuilt world and the export table never
registers. The padding carries no image data and reads back as zeros; the
record cost is 25 bytes per reserved span (kernel32 contributes seven), and
pre-existing snapshots keep their old behavior. On the development host
`000a1a3e` moves from `partial` 18/20 to `complete` 20/20 and `0000b871` from
3/7 to 7/7; the x64 packed corpora stay byte-identical.

`--stop xfer=<n>` stops before the landing block of the Nth execution transfer
(1-based; 0 = off) as a successful stop: the dump and report are written and the
exit code stays 0. It competes with `-b/--budget` and `--timeout-ms` by arrival,
and a wall clock crossed inside the leg the transfer ends does not turn it into a
timeout; a miss is one hint line, naming the limit that arrived first when one
did. The same option also carries the ESP-law targets `esp` (stop at the
confirmed entry stack restore) and `esp+xfer` (arm on it, stop at the next
transfer). All three targets work the same in 32-bit (WOW64) worlds and 64-bit
ones: the esp window scan reads the 32-bit batch saves (`PUSHAD`/`PUSHFD`)
alongside plain pushes, and `POPAD`/`POPFD` confirm restores like the pop chain
does. On `unpack`, `esp+xfer` is the target that restores the entry point:
the delivery transfer fires the OEP candidate the repair stamps into the
written image, while bare `esp` stops before the payload jump - the image is
dumped and its imports repaired, but the entry point stays the stub's (the OEP
is never observed). Targets never lift the limit defaults (`run` 3M instructions / 10s,
`unpack`'s wall clock alone) - pass an explicit budget when the goal lies beyond
their reach. The confirmed restore itself is a passive `stack-restore` event in
every instrumented run - the stop is only ever the goal's.

Exception for DLL inputs: UPX-class DllMain stubs open their entry with
argument-shadow stores and a reason branch before the register saves, so the
esp scan finds no contiguous push sequence there and `esp` / `esp+xfer` are a
documented silent miss - the run closes normally and the unpack still
completes. The usable stop face on a packed DLL is `--stop xfer=1`: the
stub's post-restore jump to the unpacked entry is the first counted transfer,
which is the OEP dump stop (see docs/cli.md, "Stop targets").

## Example runs

The packed.exe corpus unpacked with `--stop esp+xfer`: the report's counts line
and the tail of its `detail` list - the delivery transfer
(`packed.exe!UPX1` to `packed.exe!UPX0`), the OEP candidate the repair stamps
as the entry point, and the passive stack-restore.

![packed.exe report](docs/img/unpack_packed_exe.png)

A real-world run: a SilverFox trojan downloader (MD5
`9b512d80f5137772ce610b60f952f0d5`). The report carries rdtsc-burst anti-debug,
an RWX allocation, the hand-off from the sample into the private-exec region
(`oep-candidate` x4) and the stage-2 `peb-walk`.

![SilverFox downloader report](docs/img/9b512d80f5137772ce610b60f952f0d5.png)

The same run's dump directory: the highlighted 57,344-byte region is the RWX
allocation holding the delivered shellcode.

![delivered shellcode](docs/img/9b512d80f5137772ce610b60f952f0d5_shellcode.png)

## Hosts and execution

A sample can run without a capture host: on Linux the engine constructs a v3
container (with the clock block) from the PE bytes plus the synthetic system
modules, then replays that container through the same snapshot pipeline.
`sheller unpack` and `analyze` therefore carry the full behavior tier and module
attribution there, and the repair verdict matches the capture route (`complete`
on the packed corpus). The sample route needs the generated `synth_modules`
directory next to the CLI (the build produces it; the CLI locates it
automatically). PE32 sample input is refused on these hosts with a named
capture-class failure instead of entering the 32-bit path.

### Directory-mode system modules

`run` and `unpack` accept `--system-modules <dir>`: the resident system world
is then built strictly from the user-supplied directory - real DLL bytes for
every module except the boundary pair (`ntdll.dll`, `win32u.dll`), which is
*derived from its real file*: the source image is folded and relocated to the
module's base exactly like every real-byte module (SizeOfImage and the
section list stay the source's own), export names, ordinals, aliases and
forwarders keep their source addresses, and syscall service stubs keep their
source bytes and numbers (validated against the stub bytes, never the
`Nt`/`Zw` prefix). The boundary dispositions (syscall registration, the
four-kind classification, the counting whitelist, compat answers) ride an
address-level runtime table; image rewrites are limited to an explicit
whitelist - the reserved DOS `e_res2` marker slot, data-export slots whose
mapped bytes are free, and manifest-defined stub bodies. The host's system
directories are never read - not at construction and not at run time: a
`\KnownDlls\<name>` section view served during the run carries the world's
own resident image bytes (relocated for the view base), on every host. You
supply the DLLs; their license is your responsibility.

The directory mode serves both guest modes with one strictness contract:
x64 needs PE32+ (`0x8664`) members, x86 needs SysWOW64-shaped PE32 (`0x014C`)
members, and a member whose width disagrees with the guest mode is a named
rejection before anything maps - including the boundary pair, whose width is
checked before the manifest lookup. An explicit-directory x86 world is the
one place a PE32 executable is admitted on a non-Windows host (the directory
supplies the whole 32-bit system world); outside directory mode the host
rules are unchanged, and 32-bit **DLL** input stays a named rejection (a
PE32 runner image is a separate piece of work). "SysWOW64-shaped" only means
the width is right and the boundary ntdll is bound by its wow64 whole-file
xxhash64 anchor plus the map's architecture byte - the identity of
kernel32 / kernelbase / ucrtbase is a provisioning rule (take them from a
fixed-patch-level WinSxS directory, not the live `SysWOW64`), not a
construction-time check. The map's architecture byte is part of the anchor:
an x64 map (byte 1) in an x86 world, or an x86 map (byte 2) in an x64 world,
is a named rejection.

The x86 directory's wow64 transition slot is resolved by export name, never a
pinned RVA: the engine seeds the `CD 2E C3` stub page at `0x7FFD0000`, then
writes the page address into ntdll's `Wow64Transition` export slot (resolved
in ntdll's own EAT - wow64 kernel32/kernelbase export a same-named data symbol
that must never be written) and into `TEB+0xC0`. The slot must resolve, the
whole 4-byte write span must lie inside ntdll and fall in one non-executable
section - any failure is a named rejection with the module and slot address,
never a silent skip. Real SysWOW64 stubs reach the transition both ways (the
`call dword ptr fs:[0xC0]` shape and the `mov edx, <thunk>` / `jmp [slot]`
tail-jump shape); both land in the engine's existing int-2E answer, which
reads arguments by stack (`esp + 8 + 4*i`, two return addresses deep - `edx`
holds the thunk address, not an argument block).

Strictness is the contract: a closure member the directory lacks is a named
construction rejection, and `--system-modules-fallback` opts into pulling such
members from the synthetic directory (marked in the module source table).
Classification follows a versioned boundary manifest
(`tools/boundary_manifest/*.json`, hash-bound to the covered builds: the
fixture corpus, a local Windows build, Windows 10 1809/LTSC 2019, and the
26300-era win32u pair - x86 from a live SysWOW64 host, x64 from the WinSxS
`amd64_microsoft-windows-win32k` 10.0.26100.9974 component); an
export outside the manifest is rejected by name, an unsupported function
becomes a `boundary-trap` stop (a named diagnosis in the report, never a fake
success), manifest-declared compat stubs answer per-function and are counted,
and API Set resolution uses the directory's own `apiset-map.bin` (no
`api-ms-*` prefix guessing). The map sources (`tools/apisetmap/*.json`, two
real builds shipped) are derived with their per-contract evidence by
`tools/gen_apiset_evidence_map.py` - hosts confirmed by the build's
same-source API Set schema or recorded review, never a silent pick (see
`tools/apisetmap/README.md` for the regeneration and adjudication method).
Resident real modules bind their own IATs at construction; delayed imports
(`.didat`) bind eagerly in the same pass - resolvable slots take the final
VAs, and a slot that cannot resolve keeps its file bytes (the file's own
static failure thunk, exactly what a captured world carries there). A delay
descriptor the walk cannot proceed through (VA form, fields out of range,
unterminated tables) is a named rejection for resident modules - their bytes
are reviewed corpus, malformed is a real signal. The sample image's and a
pending module's own delay directories bind best-effort instead: a walk that
cannot proceed emits one warning diagnostic and stops, keeping the slots
already bound - a packed image's directory names bytes the unpacking stub has
not produced yet, and the real Windows loader never reads the delay directory
at load time (the guest's own delayimp helper self-resolves through the
intercepted LoadLibrary/GetProcAddress once the stub has made it valid). No
resident module runs DllMain, TLS callbacks or any entry initialization -
the supported surface is the verified no-init-dependency call paths, and
unrepaired paths may crash or misbehave (that is a compatibility limit, not
a bug). The constructed KUSER page carries a deterministic `NtSystemRoot`,
the PEB Ldr chains are threaded per the real loader's shape (load and memory
orders lead with the main image, the initialization order excludes it), the
entry image's Ldr entry carries its arrival name, and a directory-mode
container carries a versioned metadata record plus an independent mode
marker, so replay restores the full run tables without the original
directory; containers without the marks keep the synthetic route
byte-for-byte.

Inside the emulator the guest is treated as a real Windows process: syscalls answer
from a data-driven policy table with ntdll numbers resolved from the guest's own
image, catchable exceptions walk the guest's SEH and C++ EH tables, and extra guest
threads turn under a cooperative scheduler - x64 and WoW64 alike. A handful of
loader-critical names carry deterministic builtins instead of the default deny:
`NtCreateEvent` answers the constant event handle `0x5ECB0001` (the same no-state
handle `NtOpenEvent` answers), and `NtDuplicateObject` answers the pseudo-handle
self-duplication - `0x5ECD0002` for the current-process source, `0x5ECD0003` for
the current-thread source, `STATUS_INVALID_HANDLE` for anything else (access masks
and copy options are accepted but ignored). Both write at the guest pointer width
(PE32 4 bytes, x64 8 bytes) with zero write-back on refusal. `NtCreateEvent`
checks that every byte of its output span is mapped; `NtDuplicateObject` checks
the span byte-by-byte against the write ledger and, when a WoW64 stub page is
live, refuses any intersection with that reserved page. A null out-span or one
past the guest address width is refused by both.

Guest-supplied byte counts are bounded before any host buffer exists. `NtWriteFile`
reads `Length` at its declared width (a `ULONG`, four bytes in the low half of the
stack slot - an eight-byte read would fold the adjacent `ByteOffset` pointer into
the count) and refuses anything above 64 MiB with `STATUS_INVALID_PARAMETER`; a
`Buffer` span is proven mapped and readable before the host allocates anything
for it (`uc_mem_read` alone is not a permission test), and an unreadable span
answers `STATUS_ACCESS_VIOLATION`. `NtAllocateVirtualMemory` refuses a request
above 256 MiB with `STATUS_INVALID_PARAMETER` on the x64 path, which has no
address-space ceiling of its own. `NtCreateFile` sizes the host file before
reading it, refuses one past the 32 MiB section cap with `STATUS_NO_MEMORY`, and
distinguishes a short read from a concurrent truncate. The run also caps the
*sum* of retained file bytes at 64 MiB, because the file table only grows:
`NtClose` releases a file's bytes back to that budget and the slot then answers
`STATUS_INVALID_HANDLE` (the handle number is not reused), so a guest cannot
exhaust the host heap by opening in a loop. As a second gate, a
handler or applier that throws (for example `std::bad_alloc`) is contained at the
dispatch boundary - over the parse and its side effects - and answers
`STATUS_INVALID_PARAMETER` with one diagnostic record, so a guest cannot kill the
host process with an unbounded size. `SHELLER_SYSARG_TRACE=1`
with `--log-level debug` prints the parsed `NtWriteFile` argument words (the
width-corrected length and the raw slot it was read from) - the channel that made a
wide-slot read visible.

Guest
time never reads the wall clock: every clock face (KUSER_SHARED_DATA ticks, RDTSC/RDTSCP,
`NtQueryPerformanceCounter`, the CPUID 0x15/0x16 time leaves) is a pure function of
the executed block count under a fixed clock policy, so delay loops and spin
counters cost emulation time only, the answers cannot depend on how the run's legs
were partitioned, and the same container replays with the same clock on any host. A
v3 container pins its clock policy in a trailing clock block (v1/v2 containers
answer from the engine default); `SHELLER_RDTSC_TRACE=1` with `--log-level debug`
prints one line per RDTSC/RDTSCP answer for replay-vs-rerun clock comparison. A
decoder-free fast-forward collapses pure-counter spins, and a loop-native-gate
ledger (a Zydis closed-CFG scan over probe windows) records which hot loops would
ever qualify for host-CPU execution - `SHELLER_LOOP_GATE_TRACE=1` with
`--log-level debug` prints that audit.

### World diff harness (development tool)

`tools/world_diff.py` is a standalone python-stdlib harness for the crafted-route
workflow: it reads two snapshots of the same format version (a capture snapshot
and a crafted container; v1, v2 with the trailing pending-module block, or v3
with the trailing pending and clock-policy blocks - both v3 blocks are skipped,
not world content),
aligns the worlds' modules by Ldr name across differing bases, recognizes the
delay-import directory (`directory(13)`) so delayed-import slots verify by
referenced identity before relocation checks, compares the Ldr chains in
common-member order (membership differences ride the module-set classification),
and renders a
deterministic JSON report classifying every difference as expected (module set,
relocation deltas checked against the base delta, import binding checked against
each side's module spans, KUSD time fields) or as a divergence candidate
(infrastructure fields, runtime bytes, `.data/.mrdata` initialization) - the
evidence surface for why a crafted world crashes where the capture world does
not. `--interest <report.json> --interest-side capture|crafted` annotates entries
hit by a run's mem-read addresses (a full-level report details infrastructure
reads too; a semantic-level report details module reads only; a report without
per-address detail is named insufficient, never silently a no-hit).
`tools/accept_residuals.py` adjudicates a diff report against a versioned
accepted-residuals set (the equivalence gate: every candidate must fall into an
accepted class within its position bounds and scale caps, structural-shape
classes are rejected outright, and the negative cases prove the gate fails on
unaccepted classes). Same input pair, byte-identical report; the engine, CLI
and snapshot format are untouched.

### Product-level parity diff (development tool)

`tools/product_diff.py` is the product-face sibling of the world diff harness:
it diffs two image-form unpack products of the same sample (the repaired copy's
shape the capture route ships and the craft route now reaches) over the whole
image and classifies every differing aligned 8-byte slot by VERIFIED identity,
never span membership - `world-binding` only when the slot's identity and both
sides' targets correspond (standard IAT slots by normalized module/export
identity on both sides, with the tool's own OriginalFirstThunk-anchored
coverage walk so legitimate zero-thunk holes cannot truncate the slot set;
repaired name-record slots only when the record's export name - four
characters minimum, case-folded - is corroborated by at least one world's
export-name set), `recovery-content` for anything else (one-sided span hits,
same module with a different target, different modules, address-shaped
ordinary bytes including record-shaped bytes no world corroborates, known
slots bound wrong), and `cause-uncertain` when a side's identity is unreadable
(in-module value with no terminating export, or a world region with no
applicable target-mapping evidence). Image-internal positions need no
classifier branch: equal bases read equal, unequal bases fail the shape gate.
Products must be the full virtual-layout image (a size that differs from
SizeOfImage is a named rejection). Each side needs its world as a snapshot
container (parsed with the world diff reader) or an equivalent hashed module
table (JSON schema 2: explicit bases and exports, and image files bound by a
mandatory sha256 the tool verifies - a drifted source image is a named
rejection, never a silently different world). Exit 0 only when no
recovery-content and no cause-uncertain row exists and the shape checks
(image base, sizes, section table, entry point, import directory) pass; 1
otherwise; 2 on named input rejection. Per-section rows plus the explicit
header-and-gaps row make the report's identity coverage complete and
auditable.

## Input support: bitness, DLLs, shellcode

* **64-bit PE (x64)** - the mainline: captured on Windows, reconstructed into a
  container on Linux.
* **32-bit PE (PE32)** - supported on Windows through the real WOW64 loader:
  the capture reads the 32-bit PEB/TEB and the replay runs in 32-bit guest
  mode. At execution preparation the replay seeds the wow64 transition: an
  `int 2Eh` stub page is placed at the preferred `0x7FFD0000` and both
  dispatch identifiers (the captured `TEB+0xC0` pointer and the ntdll
  `Wow64Transition` export slot, located by export parsing and validated
  against the captured pointer) are pointed at it, so real SysWOW64 service
  stubs - both the `fs:[0xC0]` and the global-slot dispatch shapes - are
  answered by the engine's native int-2E path instead of dying on the wow64
  gate page. The placement is execution state, not a constant: when the
  captured world already maps the preferred page and that page is not an
  already-seeded stub, the seed walks downward one page at a time to
  `0x7FF00000` and takes the first completely free page, so a sample whose
  own layout rides over `0x7FFD0000` (the MPRESS packers do) replays with its
  mapping left byte for byte; an exhausted band is a named rebuild failure
  (an opt-in, engine-internal fallback takes the top of the x86 allocation
  band instead, never moving the allocation cursor). Every run-time consumer
  - the int-2E entry check, the argument window, the reserved spans, the
  section-view, out-parameter and handle-duplication refusals, the
  allocation search - derives from the selected page, which is engine-owned
  (no sample-writer attribution, no dump entry). The loader route keeps the
  fixed `0x7FFD0000`. The Linux sample route refuses PE32 with a named
  failure (32-bit container replay is not supported) - the exception is
  explicit directory mode, where a PE32 executable is admitted on every host
  because the directory supplies the whole 32-bit system world (see
  "Directory-mode system modules"). Directory mode also resolves the ntdll
  `Wow64Transition` slot by export name rather than the pinned RVA and
  rejects an unmapped slot by name.
  * Run-time allocation selects its span from the live mapping instead of a
    bare bump cursor. `NtAllocateVirtualMemory` reads and writes its
    `*BaseAddress` / `*RegionSize` slots at the guest pointer width (4 bytes
    zero-extended, 8 on x64), so the adjacent out-slots a 32-bit shell keeps
    side by side are neither folded into the request nor overwritten.
    Automatic placement, the intercepted `VirtualAlloc`, base-less section
    views and thread TEB/stack take the first page-aligned gap in
    `[0x08021000, 0x30000000)` that intersects neither a mapped region nor a
    reserved page (the NULL range, KUSER, the WOW64 transition page); an
    explicit preference searches upward from its own base without wrapping,
    and an unrepresentable size, a preference below `0x10000` or off page
    alignment answers a parameter error before anything is mapped. A valid
    preference whose upward search runs out of the 4GB space answers
    `STATUS_NO_MEMORY`, as does the automatic placement when the band is
    exhausted. On the x64 path an explicit base is honoured or refused, never
    relocated: a request whose whole span is already committed inside an
    earlier reservation (a commit following a reserve) is answered in place at
    the requested base, a free explicit base maps exactly there, and one that
    collides with live memory the caller does not own answers
    `STATUS_CONFLICTING_ADDRESSES`. Automatic x64 placement returns
    allocation-granularity (64 KiB) aligned bases - a silent upward relocation
    by the request size would answer a base the guest never asked for and, when
    that size is not a granularity multiple, not even 64 KiB aligned, which a
    guest decoding region bases with a 64 KiB mask (the RTL resource
    push-lock walk) reads as a hole. The engine's own SEH
    transition/scratch block `[0x08000000, 0x08021000)` is registered as
    engine-owned: its attribution and writable query answer
    `PAGE_EXECUTE_READWRITE` with an engine origin, while it stays out of
    sample-writer attribution, first-touch dirty tracking and dump selection.
* **DLLs** - supported as x64 direct input on Windows (and for replaying
  an already-captured v2/v3 container anywhere): the capture spawns a
  generated load-stub runner - base imports `kernel32!LoadLibraryW` and
  `ExitProcess`, plus one import per verified system dependency so they
  initialize normally under the real loader - and the sample bytes travel
  beside the snapshot as a pending module; the load happens inside the
  emulator - synthetic map, relocations, IAT resolution, Ldr entry, TLS
  callbacks, DllMain `DLL_PROCESS_ATTACH` - so the sample never executes
  in a real process. One sample DLL per run; dependencies are admitted
  by system-source verification (including `user32` - a same-named file
  outside the system directory does not pass), and private, path-shaped,
  or missing dependencies are rejected by name before any process
  exists. Unpack on a packed DLL reproduces the reference entry point
  and rebuilt imports (`tests/packed.dll` vs `tests/packed.dll.unp`).
  Replaying one fixed container is a pure function of its bytes: two
  independent processes produce byte-identical reports, raw event streams,
  dumps and repaired `.unp` images. That identity is scoped to the given
  container - two separate *captures* still drift by design (the live
  loader world is not a deterministic input) - so a cross-*capture* identity
  claim belongs only to the constructed route: `run <sample>
  --system-modules <pinned-corpus>` builds the container from pinned bytes
  and no host photograph, which is the route the `dll_e2e`
  cross-process pin (`DllE2E.ReplayReportIsIdenticalAcrossProcesses`) rides;
  it needs the pinned real-DLL corpus (`tools/corpus/`, skipped when the
  corpus is absent) and asserts the DllMain guest-stdout marker,
  `terminated=1 exit=0x5a`, and the exact module-source provenance set.
  The live-capture chain is pinned separately in `dll_capture_e2e`.
* **Shellcode blobs** - `--shellcode` embeds the blob in a generated minimal
  wrapper PE (x64 and x86) and rides the capture route.

Embedding the library instead of driving the CLI - six exported entries, an install
prefix consumed with `find_package(sheller CONFIG)` - is [docs/embedding.md](docs/embedding.md);
flag by flag, both event levels and the trace switches are [docs/cli.md](docs/cli.md).

## Safety: where samples execute

On Windows the pipeline touches the sample file in two places, with different
isolation:

* **`capture` spawns the sample as a real process, and the sample executes zero
  instructions of its own there.** It is created suspended
  (`CREATE_SUSPENDED`), its entry point is patched into an in-place spin
  (`EB FE`) and its TLS callback array - the other auto-run entry a PE has -
  is zeroed before the process is resumed; the resume only lets the Windows
  loader finish and the main thread spin at the entry. The photographer reads
  registers, TEB and every committed region (plus, for a WOW64 target, the
  `MEM_RESERVE|MEM_IMAGE` padding between image map chunks, recorded
  content-absent), then the process is terminated.
  `--shellcode` blobs ride the same route inside a generated minimal wrapper
  PE (one RX section, entry at its start). A standard EXE whose embedded
  `RT_MANIFEST` (numeric ID `1`, one language entry) declares
  `requestedExecutionLevel level="requireAdministrator"` would otherwise fail
  the spawn with `ERROR_ELEVATION_REQUIRED` (740) on an unelevated host; the
  capture rewrites that attribute to `asInvoker` in memory - the value and its
  closing quote are replaced, the 11-byte difference is padded with spaces so
  the file length and every byte outside the span are preserved - writes
  the complete copy under the original file name in a private
  `%TEMP%\sheller_stage_<random>\` directory, and spawns that copy. The
  original file's bytes never change. Manifests without the numeric ID 1 or
  without that level pass through untouched; unsupported encodings, malformed
  XML, multiple language entries and staging failures end the capture with a
  named `manifest-*` reason instead of spawning.
* **`run`, `unpack` and `analyze` execute the guest only inside the unicorn
  user-mode emulator** (see the emulator paragraph above). Guest syscalls are
  answered by the engine's policy table (default deny); the guest has no
  access to the host's network, registry or filesystem - its `NtWriteFile`
  bytes reach the host only through `--guest-stdout`. What lands on your disk
  is sheller's own output: the snapshot, the report, the dump regions and the
  repaired image.

Two honest caveats. The capture process still maps the sample's image and runs
the Windows loader across it, so security software on the host may flag or
quarantine the sample file - a suspended process is not a containment
boundary. A neutralized manifest copy also runs from the staging directory, so
the application directory (and therefore DLL search) moves with it, and any
Authenticode signature the original carried no longer covers the copy - the
engine does not verify signatures, but the host or EDR might. And sheller is a
user-mode analysis tool, not a hardened sandbox product: the isolation above is
the designed, tested behavior, not an escape guarantee. If the sample is
hostile enough that you would rather not bet on either, run sheller inside a
virtual machine - the snapshot, report and dumps all stay inside it.

## Build

Prerequisites: CMake >= 3.24, Ninja, MSVC 2022 / GCC 13+ / Clang 16+, `VCPKG_ROOT`.
The vcpkg manifest pulls unicorn, CLI11, xxHash and zydis.

```bash
cmake --preset windows-release      # or linux-release / linux-sanitizer
cmake --build --preset windows-release
ctest  --preset windows-release
```

A default build produces the static core (`sheller_engine`, `sheller_unpack`,
`sheller_capture`, `sheller_api`), the **shared interface library**
(`libsheller.so`; `sheller.dll` plus its import library on Windows), the `sheller`
CLI and the test binaries.

## Documentation

- [docs/cli.md](docs/cli.md) - the command line: `capture`, `run`, `unpack`, every
  flag, the report's two event levels and their shapes, the attribution and xfer
  conventions, and how determinism is held to.
- [docs/embedding.md](docs/embedding.md) - linking the library: what
  `cmake --install` delivers, the six exported entries, diagnostics, events, guest
  output, lifetime, concurrency, and the toolchain contract. The normative text for
  what crosses the boundary is `include/sheller/export.h`.
- [tests/README.md](tests/README.md) - the test map: suites and what each holds,
  fixtures, golden baselines, sanitizer presets, and the local Linux verification
  gates.
- [CONTRIBUTING.md](CONTRIBUTING.md) - one-command build, dependency policy, code
  style as CI enforces it, commit rules, and the repository layout.

## License

GPL-2.0-only - the same license as [unicorn](https://github.com/unicorn-engine/unicorn).
See [LICENSE](LICENSE).
