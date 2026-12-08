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
```

Exit 0 means every pinned file is present with the reviewed size + sha256 +
xxhash64. Exit 1 names what is missing or drifted.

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
