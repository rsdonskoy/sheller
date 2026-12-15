# Real-DLL corpus (directory mode)

The directory-mode tests and the boundary derive need **real Windows system
DLLs**. Those binaries are Microsoft's and are **not committed to this
repository** — they are runtime input, not product assets, and their
redistribution is a licensing matter. This directory instead commits a
**manifest of pinned digests** (`real_dll_corpus.json`) plus a checker
(`check_corpus.py`) so you can supply the exact bytes locally and prove they
match what the boundary manifests anchor.

This is the same policy the snapshot artifacts follow (`*.snap` under
`.gitignore`, only the synthetic golden tracked): describe the corpus in the
repo, keep the corpus itself local.

## What you supply

Two corpora, matching the two boundary manifests:

| corpus | files | boundary ntdll anchor | registered in |
|---|---|---|---|
| `x86` | `ntdll.dll` `kernel32.dll` `kernelbase.dll` `ucrtbase.dll` `apiset-map.bin` | `0x919b156f5bb4479b` | `tools/boundary_manifest/ntdll.x86.win1809.json` |
| `x64` | the same five (+ optional `msvcp140.dll` `vcruntime140.dll` `vcruntime140_1.dll`) | `0xabfab64c572b14f7` | `tools/boundary_manifest/ntdll.x64.win1809.json` |

- `x86` = the **SysWOW64** (PE32) wow64 trio; the API Set map is architecture
  byte 2. This is the corpus the x86 directory-mode tests drive.
- `x64` = the **System32** (PE32+) trio; the API Set map is architecture byte 1.

### The `user32.dll` gap (x64)

The x64 core corpus deliberately pins only the anchored four - it has **no
`user32.dll`**. Samples that import user32 (the DLL route does:
`tests/packed_dll_sample.c` imports it) therefore need
`--system-modules-fallback` on the constructed route: the loader pulls the
missing member from the synthetic directory and marks the row
`fallback-synthetic` in the container's module-source table (the other rows
stay `directory-real-bytes` / `directory-derived`). The `dll_e2e`
determinism case rides exactly this route and pins that provenance set;
expect the marked fallback row in its report. Closing the gap means adding a
reviewed user32 to the corpus manifest, not dropping the flag.

The four non-ntdll modules are checked for bitness only by the engine at
construction time; they will not be rejected for being a different patch level
(as long as they are the right bitness), so it is on you to take them from the
**same build** as the ntdll. `check_corpus.py` pins the exact digests this
corpus was reviewed against — use it rather than trusting a visual match.

## Where the files come from

Both the CLI and the tests read a *directory* you point at; nothing is read
from the live system. Take the files from the **WinSxS component directory** of
the build whose ntdll you intend to use, not from a running `System32` /
`SysWOW64` (a live directory may have been patched in place, giving a patch
level that does not match the anchor):

```
# x64 (System32 bodies)
C:\Windows\WinSxS\amd64_microsoft-windows-ntdll_*\ntdll.dll
C:\Windows\WinSxS\amd64_microsoft-windows-kernel32_*\kernel32.dll
C:\Windows\WinSxS\amd64_microsoft-windows-kernelbase_*\kernelbase.dll
C:\Windows\WinSxS\amd64_...\ucrtbase.dll

# x86 (SysWOW64 bodies)
C:\Windows\WinSxS\wow64_microsoft-windows-ntdll_*\ntdll.dll
...
```

Copy the chosen set into one directory, generate the API Set map for that
ntdll if you do not already have a matching `apiset-map.bin`
(`tools/gen_apiset_evidence_map.py` + `tools/gen_apiset_map.py`, see
`tools/apisetmap/README.md`), then verify:

```bash
python tools/corpus/check_corpus.py x86            # tests/corpus/real_dll/x86
python tools/corpus/check_corpus.py x64            # tests/corpus/real_dll/x64
python tools/corpus/check_corpus.py x86 <other-dir>   # an explicit directory
python tools/corpus/check_corpus.py x86-runtime <dir> # the PE32 unpack world
python tools/corpus/check_corpus.py x64-runtime <dir> # the PE32+ 26300 unpack world
```

Exit 0 means every pinned file is present with the reviewed size + sha256 +
xxhash64. Exit 1 names what is missing or drifted.

### The `x86-runtime` corpus (PE32 unpack world)

Unpacking real PE32 malware needs far more than the anchored core four: the
samples import VB/MFC/CRT/COM runtimes, and those runtimes resolve API Set
contracts the 105-entry corpus map does not carry. `x86-runtime` pins the
**runtime DLL set** layered on the x86 corpus: the 1809 SysWOW64 runtime DLLs
(shell32, ole32/oleaut32/combase, msvbvm60, wininet, crypt32, ...), the
anchored four, and the **generated full apiset map** (anchor still
`0x919b156f5bb4479b`; every api-ms/ext-ms contract the runtime set references,
~1000+ entries).

Assembly recipe (the directory the `--system-modules` flag points at):

```bash
mkdir runtime-dir && cp tests/corpus/real_dll/x86/* runtime-dir/
cp tests/corpus/real_dll/x86-runtime/*.dll runtime-dir/   # + winspool.drv
# the x86-runtime apiset-map.bin overrides the corpus one
cp tests/corpus/real_dll/x86-runtime/apiset-map.bin runtime-dir/
python tools/corpus/check_corpus.py x86-runtime runtime-dir
```

- Sources: 1809 SysWOW64 (WinSxS preferred, same rule as the core corpus).
  The manifest records each file's provenance; a DLL absent from every pinned
  source fails the check rather than silently mixing eras.
- Regenerating the map when the closure grows (a new runtime DLL imports an
  unlisted contract): `python tools/gen_runtime_apiset_map.py <dir>
  <out.json>` then `python tools/gen_apiset_map.py <out.json> <dir>/apiset-map.bin`,
  and re-pin the new `apiset-map.bin` digest in `real_dll_corpus.json`.
  Contracts absent from every schema go through
  `tools/corpus/runtime_apiset_candidates.<arch>.json` (ordered candidate
  hosts, per architecture; a host that fails resolution is appended to
  `runtime_apiset_failed_hosts.<arch>.txt` and the next candidate takes
  over).
- The `win32u.dll` boundary member needs its manifest:
  `tools/boundary_manifest/win32u.x86.win1809.json` (and the 26300
  `win32u.x86.json` variant) register the win32u exports the derive requires;
  `src/engine/boundary_seed.inc` is regenerated from them.

Two hard route limits this corpus cannot lift (engine, not corpus): PE32
**DLL** samples are rejected in directory mode ("DLL input is only supported
for x64 images"), and PE32 runs only ever reach the default stop face - the
xfer counter stays 0 and esp never confirms, so unpack dumps keep the stub's
entry point.

Two hard route limits this corpus cannot lift (engine, not corpus): PE32
**DLL** samples are rejected in directory mode ("DLL input is only supported
for x64 images"), and PE32 runs only ever reach the default stop face - the
xfer counter stays 0 and esp never confirms, so unpack dumps keep the stub's
entry point.

### The `x64-runtime` corpus (PE32+ unpack world, 26300)

The x64 counterpart of `x86-runtime`: the real-26300 (ntdll anchor
`0x10d75b5a36dbefaf`, WinSxS revision 10.0.**26100**.9974) 36-file module set
the x64 unpack closure actually loads. The directory is a **pinned
mixed-revision live-System32 snapshot**: it was assembled from live System32
while the servicing ladder was mid-flight, so its modules legitimately span
revisions (kernel32 .9974, shell32 .10248, version.dll .1150, ...). Modules
added later follow an explicit rule: when WinSxS has no .9974 copy, take the
copy whose content matches the 9974-era live file (the newest revision at or
below the capture era). The set: the anchored core four + apisetschema, the
runtime DLLs (user32, shell32, ole32/oleaut32/combase, wininet, ws2_32,
gdi32/gdi32full, shcore, rpcrt4, ...), the VC9 CRT `msvcr90.dll`, and the
**generated full apiset map** (anchor still `0x10d75b5a36dbefaf`; every
api-ms/ext-ms contract the directory set references, 1359 entries from a
1509-name superset).

- **`user32.dll`** (WinSxS `amd64_microsoft-windows-user32` 10.0.26100.**9818**
  — no .9974 revision exists in WinSxS, so the newest at-or-below-capture-era
  build, same rule as the sechost/shcore .9818 precedent). It is **not** a
  boundary-pair member: it loads through the plain `kDirectoryRealBytes`
  reserved slot with no manifest requirement. Its EAT spans ordinals
  1502..2820, which covers the by-ordinal user32 imports comdlg32/shell32/ole32
  carry (2707/2716/2005) — the reason the synthetic fallback user32 could not
  serve those samples. Two of its api-ms references were outside the previous
  map superset (`appinit-l1-1-0`, `memory-l1-1-3`) and grew the map; the
  expansion also surfaced a host correction (see the candidate note below).

- **Carried: `win32u.dll`** (gdi32 imports it; the x64 closure pulls it in).
  It derives against the committed x64 boundary manifest
  `tools/boundary_manifest/win32u.x64.win26300.json` (compiled into
  `boundary_seed.inc`), whose source is the WinSxS
  `amd64_microsoft-windows-win32k` component at revision 10.0.26100.9974 —
  the same generation as the anchored ntdll (the live System32 win32u has
  drifted to a later patch level; WinSxS holds the 9974 copy). 1555 exports:
  1501 syscallstub / 46 trap / 7 real / 1 data. Before this manifest landed,
  samples reaching a win32u consumer failed construction with the named
  rejection "system module missing ... win32u.dll".
- **Generation**: identical tools to x86-runtime (the generator derives
  anchor + architecture from the directory's own ntdll, so one command serves
  both):

```bash
python tools/gen_runtime_apiset_map.py <x64-runtime-dir> /tmp/x64-src.json
python tools/gen_apiset_map.py /tmp/x64-src.json <x64-runtime-dir>/apiset-map.bin
python tools/corpus/check_corpus.py x64-runtime <x64-runtime-dir>
```

- Contracts absent from every schema source go through
  `tools/corpus/runtime_apiset_candidates.x64.json` (per-architecture, never
  the x86 candidate list); a host that fails resolution is appended to
  `runtime_apiset_failed_hosts.x64.txt`. First case: `api-ms-win-core-job-l2-1-0`
  — the family fallback picked kernelbase (from `job-l1-1-0`), but the corpus
  kernelbase does not export `AssignProcessToJobObject` (the corpus kernel32
  does); the contract now carries an ordered candidate list and the failed
  host is recorded.
- The checker asserts the **full inventory** for this corpus: every file on
  disk must be pinned in `real_dll_corpus.json` and every pinned file present
  (two-way), so a post-freeze module install is named instead of silently
  widening the world.


### Default local location: `tests/corpus/real_dll/`

Put the verified files here and the checker and the tests find them with no
argument:

```
tests/corpus/real_dll/x86/{ntdll,kernel32,kernelbase,ucrtbase}.dll + apiset-map.bin
tests/corpus/real_dll/x64/{ntdll,kernel32,kernelbase,ucrtbase,...}.dll + apiset-map.bin
```

This path is **git-ignored** (`.gitignore`: `tests/corpus/real_dll/`) and sits
inside the repository tree, so it is stable across reboots and cleanups rather
than a temp directory that can vanish under you - the same durable-but-uncommitted
role `tests/packed_lin.snap` plays.

## Using a verified directory

- **Engine / CLI**: pass `--system-modules <dir>` to directory mode.
- **Tests (x86)**: set `SHELLER_REALDLL_DIR_X86=<dir>` and the
  `loader_directory` x86 real-corpus cases run; or configure with
  `-DSHELLER_X86_CORPUS_DIR=<dir>` to register `loader_directory_x86_corpus`,
  where a skip is treated as a failure (a green suite proves the cases ran).
- **Tests (x64)**: `SHELLER_REALDLL_DIR=<dir>` (the `RealDllCorpus*` cases).

## Why this is a manifest and not the DLLs

Committing the binaries would put Microsoft's code in a GPL repository's object
history, where every clone and every mirror carries it — the opposite of "local
only". A digest manifest gives the same reproducibility guarantee (the tests
either run against the exact reviewed bytes or refuse) without shipping the
bytes. `real_dll_corpus.json` is regenerated when a new build's corpus is
reviewed by hashing the verified directory.

## Adding a new build

1. Take the four DLLs + map from the new build's WinSxS components.
2. Generate the API Set map for that ntdll.
3. Register the new ntdll in a boundary manifest
   (`tools/gen_boundary_manifest.py`) and regenerate the seed
   (`tools/gen_boundary_seed.py`).
4. Hash the verified directory into `real_dll_corpus.json` (a new corpus entry,
   or replace the current one) and update the table above.
