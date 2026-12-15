# Boundary description manifest sources

One JSON file per (module, architecture) - the versioned classification
authority the directory-mode boundary derivation consumes.
`tools/gen_boundary_seed.py` compiles these
files into the committed `src/engine/boundary_seed.inc`; builds never read
the JSON. Editing a JSON without regenerating the seed fails
`boundary_seed` (the test regenerates and byte-compares).

## Schema (version 1)

```json
{
  "schema": 1,
  "module": "ntdll.dll",          // folded name, with extension
  "arch": "x64",                  // "x64" or "x86" (wow64 form)
  "images": [                     // applicability: whole-file xxhash64
    {"xxhash64": "0x21efce8c9258a643",
     "note": "where these bytes come from (build, image, tool)"}
  ],
  "exports": [                    // every export of every listed image
    {"name": "NtCreateFile", "ordinal": 0, "kind": "syscallstub"},
    {"ordinal": 5, "kind": "syscallstub"},              // unnamed export
    {"name": "Fn", "kind": "intercept"},
    {"name": "Fn", "kind": "trap"},
    {"name": "Fn", "kind": "real"},
    {"name": "Fn", "kind": "compat", "ret": "0xC0000001",
     "out": ""},                                        // reserved recipes
    {"name": "Data", "kind": "data",
     "layout": {"size": 8, "align": 8, "bytes": "1020304050607080"}},
    {"name": "Fn", "kind": "syscallstub",
     "abi": {"x86_cleanup": 0}}                         // required for x86
  ]
}
```

Field rules:

- `kind`: `syscallstub | intercept | trap | compat | data | real`. The derive
  validates a `syscallstub` against the source body's shape: `4C 8B D1 B8`
  for x64; the two wow64 shapes (`B8 <num32> BA <trans32> FF D2` gate, and
  the base-check form) for x86. The shape is the verdict; names never
  decide. Aliases (names sharing one EAT index) must carry the same kind -
  they share one derived body.
- `ret` (compat): the failure return value, decimal or `0x` hex. Required
  for `compat`, forbidden otherwise.
- `out` (compat): `;`-separated OUT-parameter recipes. Reserved for now
  (empty string = none); the runtime handler contract lands with the
  compat-stub execution work.
- `layout` (data): `size` bytes, `align` a power of two, `bytes` exactly
  `2*size` hex characters. Required for `data`, forbidden otherwise.
- `real` is a hand-reviewed promotion (typically from `trap`): the export's
  own bytes execute as mapped - no engine answer, no stop point, nothing
  written. Only a `syscall` instruction inside the body reaches the engine.
  Promote a row only after reading the actual body bytes for the anchored
  image (e.g. RtlQueryPerformanceCounter: a KUSER-shared-data read plus a
  call into a `syscallstub` row). `tools/regen_pinned_set.py` carries `real`
  rows across regenerations by (name, ordinal).
- Forwarded exports carry no entry: classification follows the chain to
  its target at bind time.
- Promoting a row to `real` is a body-length-blind classification: the derive
  cannot know where the function ends, so it cannot detect another
  disposition's export address landing inside the promoted body (the write
  at that address is the neighbour rule's own slot, allowed by construction).
  Same-address sharing IS refused (a `real` and a write disposition cannot
  alias one body RVA). The promotion review must therefore confirm no
  neighbouring export slot falls inside the promoted body.
- Architecture note: the x64 generator defaults non-stub bodies to `real`;
  the x86 (wow64) generator still defaults them to `trap` until the wow64
  gate path (the fs:[0xc0] hop into wow64cpu) is verified runnable - flip
  that default only after the same body-review discipline on the wow64
  image.
- `abi.x86_cleanup`: the stdcall cleanup byte count the generated stub's
  `ret n` carries. Required for every x86 `compat` / `intercept` rule,
  forbidden on every other kind and on every x64 manifest. The derive uses
  it to emit `B8 <imm32> C2 <n>` / `31 C0 C2 <n>` (`C3` when `n` is 0); a
  syscall stub keeps the source `ret n`, and trap/data rows generate no
  return body.

Applicability: a directory file is derived only when its whole-file
xxhash64 (seed 0) appears in `images` for its folded module name and
architecture; anything else is a named construction rejection - the
manifest never guesses across a version drift.

## Sources in this directory

| file | build | anchor (whole-file xxhash64) |
|---|---|---|
| `ntdll.x64.json` | fixture corpus (`tests/boundary_fixture.h` image) | `0x594c03e7cec6369a` |
| `ntdll.x64.real.json` | local Windows build x64 System32 ntdll (2026-11-11 patch level) | `0x10d75b5a36dbefaf` |
| `ntdll.x64.win1809.json` | Windows 10 1809/LTSC 2019 (build 17763) x64 System32 ntdll | `0xabfab64c572b14f7` |
| `ntdll.x86.win1809.json` | Windows 10 1809/LTSC 2019 (build 17763) wow64 ntdll (SysWOW64) | `0x919b156f5bb4479b` |
| `win32u.x86.win1809.json` | Windows 10 1809/LTSC 2019 (build 17763) wow64 win32u (SysWOW64) | `0x622e28c515d17e1c` |
| `win32u.x86.json` | wow64 win32u taken from a live 26300 (SysWOW64) host | `0x3605dfb88fcbc2e8` |
| `win32u.x64.win26300.json` | Windows 11 26300-era WinSxS `amd64_microsoft-windows-win32k` component 10.0.26100.9974 x64 win32u.dll (the live System32 file has drifted to a later patch level - WinSxS holds the ntdll-anchored 9974 build) | `0xd044ac2b8e618148` |

The x86 row is the **wow64** form: its source bytes are the 32-bit ntdll
taken from the WinSxS wow64 component at patch level 10.0.17763.9376 (same
build as the amd64 anchors; provenance in
`openspec/changes/x86-directory-mode/evidence/EVIDENCE.md`). It carries
2392 export rows (967 syscallstub / 1413 trap / 12 data) and every x86
compat / intercept rule would carry `abi.x86_cleanup` (this anchor's
functions are all stub/trap/data, so none do).

The three win32u rows carry their own architecture's generator shape verdicts
(x64 / x86 wow64 respectively) plus the hand-reviewed non-stub dispositions.
`win32u.x64.win26300.json`: 1555 rows =
1501 syscallstub / 46 trap / 7 real / 1 data (the 45-member
`RaiseFailFastException` IAT group at shared RVA `0x1010` plus the
tail-jumping `NtUserDeferredDesktopRotation` are trap, the seven pure
`ABI_Get_*` arg getters are real, the 4-byte `gDispatchTableValues` text
island is data; per-row evidence in the change findings of
`win32u-x64-boundary-manifest`). `win32u.x86.json`: 1554 rows = 1499
syscallstub / 54 trap / 1 data (`Wow64Transition`, engine-seeded).
`win32u.x86.win1809.json`: 1243 rows = 1241 syscallstub / 1 trap / 1 data.

File names describe the build, never the collection machine; the seed
compiler disambiguates multiple manifests per (module, arch) by the file
name's remainder after `<module>.<arch>`. Regenerate the seed after any
manifest change:
`python tools/gen_boundary_seed.py tools/boundary_manifest src/engine/boundary_seed.inc`
