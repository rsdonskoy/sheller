#!/usr/bin/env python3
"""Generate the full runtime apiset map for a PE unpack world (x86 and x64).

The runtime corpus (tools/corpus/real_dll_corpus.json "x86-runtime" /
"x64-runtime") carries a generated apiset-map.bin that covers every api-ms/
ext-ms contract the runtime DLLs reference - the committed corpus map
(tools/apisetmap/ntdll.x86.win1809.json, 104 entries; the x64 one,
ntdll.x64.win26300.json, 119 entries) only covers the anchored core set.
This tool rebuilds that map when the closure grows.

Architecture and anchor are derived from the runtime directory itself: the
tool reads <sysdlls-dir>/ntdll.dll and takes its optional-header magic
(0x10B -> x86, 0x20B -> x64) as the architecture and its whole-file
XXH64(seed 0) as the map anchor - the same digest the engine computes
(src/engine/loader_route.cpp) and compares against the map's stored anchor
(src/loader/apiset_map.cpp). Deriving both means the emitted map always
matches the directory's ntdll, which is what the engine requires.

Source selection per derived architecture (the "arch"/"anchor" output fields
carry the derived values, and the corpus map + schema order below):

| arch | 1. corpus map (in-table top) | 2. schema | 3. schema |
|---|---|---|---|
| x86 | ntdll.x86.win1809.json | apiset-schema.win1809.x86.json | apiset-schema.win26300.json |
| x64 | ntdll.x64.win26300.json | apiset-schema.win26300.json | apiset-schema.win1809.json |


Host preference order (contract -> host):
  1. the reviewed corpus map for the derived architecture - it is validated
     against the actual corpus files; kernel32's apiset forwarder loop
     (kernel32!OpenProcessToken forwards back through the same contract)
     needs the kernelbase host it pins
  2/3. the schema dumps for the derived architecture, era-ordered:
     x86: 1809 x86 schema, then the 26300 x64 schema (for newer contracts)
     x64: 26300 schema (the directory's era), then the 1809 x64 schema
     (older contracts the 26300 schema dropped, e.g.
     api-ms-win-eventing-controller-l1-1-0)
  4. explicit candidates in
     tools/corpus/runtime_apiset_candidates.<arch>.json - contracts absent
     from every schema (version merges like com-l1-1-0 -> combase.dll) and
     hosts picked by EAT evidence when a mapped host turns out not to export
     the resolved function (recorded per contract as an ordered candidate
     list; the first candidate not in runtime_apiset_failed_hosts.<arch>.txt
     wins)
  5. family fallback: the lowest-version sibling of the same contract family

The output source JSON feeds tools/gen_apiset_map.py, which emits the binary
the engine reads (anchor = the directory ntdll's whole-file xxhash64).

Usage:
    python tools/gen_runtime_apiset_map.py <sysdlls-dir> <out-source.json>
        [--extra-names <file>]
    python tools/gen_apiset_map.py <out-source.json> <sysdlls-dir>/apiset-map.bin

<sysdlls-dir> is the assembled runtime directory (corpus core files + runtime
DLLs); its DLLs are scanned for the api-ms/ext-ms name superset so newly added
runtime DLLs widen coverage on the next run. --extra-names merges one
contract name per line from <file> (e.g. the api-ms/ext-ms import union of
the samples that consume this directory) into that superset.
"""

import argparse
import json
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
CORPUS = TOOLS / "corpus"
sys.path.insert(0, str(CORPUS))
from check_corpus import xxhash64  # noqa: E402  (same digest the engine uses)

OVERRIDES = {
    "api-ms-win-core-com-l1-1-0": "combase.dll",
    "api-ms-win-core-com-l1-1-1": "combase.dll",
}
DEFAULT_CANDIDATES = ["kernelbase.dll", "kernel.appcore.dll", "ntdll.dll", "kernel32.dll"]
FAM = re.compile(r"^(api-ms|ext-ms)-(.+)-l\d+-\d+-\d+$")

# schema-dump source list per architecture, in preference order (position 1,
# the reviewed corpus map for the arch, comes first in every list)
SOURCES = {
    "x86": ["ntdll.x86.win1809.json", "apiset-schema.win1809.x86.json",
            "apiset-schema.win26300.json"],
    "x64": ["ntdll.x64.win26300.json", "apiset-schema.win26300.json",
            "apiset-schema.win1809.json"],
}
OPTIONAL_HEADER_MAGICS = {0x10B: "x86", 0x20B: "x64"}


def derive_arch_anchor(ntdll_path):
    """(arch, "0x…") from the directory's own ntdll: optional-header magic +
    whole-file XXH64(seed 0), the engine's exact anchor digest."""
    data = ntdll_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise SystemExit(f"{ntdll_path}: not a PE image")
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00" or len(data) < e_lfanew + 26:
        raise SystemExit(f"{ntdll_path}: not a PE image")
    magic = int.from_bytes(data[e_lfanew + 24:e_lfanew + 26], "little")
    arch = OPTIONAL_HEADER_MAGICS.get(magic)
    if arch is None:
        raise SystemExit(f"{ntdll_path}: unsupported optional-header magic "
                         f"0x{magic:X} (expected 0x10B/0x20B)")
    return arch, f"0x{xxhash64(data):016x}"


def family(name):
    m = FAM.match(name)
    return m.group(2) if m else None


def load_sources(arch):
    table = {}
    for src in SOURCES[arch]:
        j = json.loads((TOOLS / "apisetmap" / src).read_text(encoding="utf-8"))
        pairs = []
        if "entries" in j:
            pairs = [(e.get("contract", ""), e.get("host", "")) for e in j["entries"]]
        else:
            for contract, hosts in j["contracts"].items():
                pairs += [(contract, h.get("host", "")) for h in hosts]
        for contract, host in pairs:
            if contract and host and contract not in table:
                table[contract] = host.lower()
    return table


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("sysdir", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--extra-names", type=Path, default=None,
                        help="file with one contract name per line, merged "
                             "into the scanned name superset")
    args = parser.parse_args()

    ntdll = args.sysdir / "ntdll.dll"
    if not ntdll.exists():
        raise SystemExit(f"{ntdll}: not found (the anchor/architecture must be "
                         "derived from the directory's own ntdll)")
    arch, anchor = derive_arch_anchor(ntdll)

    # name superset actually referenced by the directory's DLLs, plus any
    # sample-side contracts supplied via --extra-names
    needed = set()
    for dll in sorted(args.sysdir.iterdir()):
        if dll.suffix.lower() not in (".dll", ".drv"):
            continue
        data = dll.read_bytes()
        for m in re.finditer(rb"(?i)((?:api-ms|ext-ms)-[a-z0-9-]+-l\d+-\d+-\d+)", data):
            needed.add(m.group(1).decode("ascii").lower())
    if args.extra_names:
        for line in args.extra_names.read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and FAM.match(line):
                needed.add(line)

    candidates = {}
    cand_file = CORPUS / f"runtime_apiset_candidates.{arch}.json"
    if cand_file.exists():
        candidates = json.loads(cand_file.read_text(encoding="utf-8"))
    failed = set()
    failed_file = CORPUS / f"runtime_apiset_failed_hosts.{arch}.txt"
    if failed_file.exists():
        failed = {tuple(l.strip().split("|", 1))
                  for l in failed_file.read_text().splitlines() if l.strip()}

    table = load_sources(arch)
    fam_index = {}
    for contract, host in table.items():
        fam_index.setdefault(family(contract), []).append((contract, host))
    for v in fam_index.values():
        v.sort()

    entries, unresolved = [], []
    for name in sorted(needed):
        if name in OVERRIDES:
            host = OVERRIDES[name]
        elif name in candidates:
            host = next((h for h in candidates[name] if (name, h) not in failed), None)
            if host is None:
                unresolved.append(name)
                continue
        elif name in table:
            host = table[name]
        else:
            cands = fam_index.get(family(name)) or []
            if cands:
                host = cands[0][1]
            else:
                unresolved.append(name)
                continue
        entries.append({"contract": name, "importer": "", "host": host})

    src_obj = {
        "schema": 1,
        "arch": arch,
        "anchor": {"xxhash64": anchor},
        "entries": sorted(entries, key=lambda e: (e["contract"], e["importer"])),
    }
    args.out.write_text(json.dumps(src_obj, indent=1), encoding="utf-8")
    print(f"[{arch}] anchor {anchor}: needed {len(needed)} contracts -> "
          f"{len(entries)} entries, {len(unresolved)} unresolved "
          "(candidates exhausted)")
    for u in unresolved[:20]:
        print("  UNRESOLVED:", u)
    return 0


if __name__ == "__main__":
    sys.exit(main())
