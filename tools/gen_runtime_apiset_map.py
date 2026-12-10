#!/usr/bin/env python3
"""Generate the full x86-runtime apiset map for the PE32 unpack world.

The runtime corpus (tools/corpus/real_dll_corpus.json "x86-runtime") carries a
generated apiset-map.bin that covers every api-ms/ext-ms contract the runtime
DLLs reference - the committed corpus map (tools/apisetmap/ntdll.x86.win1809.json,
105 entries) only covers the anchored core four. This tool rebuilds that map
when the closure grows.

Host preference order (contract -> host):
  1. the reviewed corpus map (tools/apisetmap/ntdll.x86.win1809.json) - it is
     validated against the actual corpus files; kernel32's apiset forwarder
     loop (kernel32!OpenProcessToken forwards back through the same contract)
     needs the kernelbase host it pins
  2. the 1809 x86 schema dump (tools/apisetmap/apiset-schema.win1809.x86.json)
  3. the 26300 x64 schema dump (tools/apisetmap/apiset-schema.win26300.json) -
     x64-era contracts missing from 1809, for runtime DLLs that import them
  4. explicit candidates in tools/corpus/runtime_apiset_candidates.json -
     contracts absent from every schema (version merges like com-l1-1-0 ->
     combase.dll) and hosts picked by EAT evidence when a mapped host turns
     out not to export the resolved function (recorded per contract as an
     ordered candidate list; the first candidate not in failed_hosts.txt wins)
  5. family fallback: the lowest-version sibling of the same contract family

The output source JSON feeds tools/gen_apiset_map.py, which emits the binary
the engine reads (anchor = the corpus ntdll's whole-file xxhash64).

Usage:
    python tools/gen_runtime_apiset_map.py <sysdlls-dir> <out-source.json>
    python tools/gen_apiset_map.py <out-source.json> <sysdlls-dir>/apiset-map.bin

<sysdlls-dir> is the assembled runtime directory (x86 corpus files + runtime
DLLs); its DLLs are scanned for the api-ms/ext-ms name superset so newly added
runtime DLLs widen coverage on the next run.
"""

import json
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
CORPUS = TOOLS / "corpus"
ANCHOR = "0x919b156f5bb4479b"  # corpus x86 ntdll (win1809)

OVERRIDES = {
    "api-ms-win-core-com-l1-1-0": "combase.dll",
    "api-ms-win-core-com-l1-1-1": "combase.dll",
}
DEFAULT_CANDIDATES = ["kernelbase.dll", "kernel.appcore.dll", "ntdll.dll", "kernel32.dll"]
FAILED_FILE = CORPUS / "runtime_apiset_failed_hosts.txt"
FAM = re.compile(r"^(api-ms|ext-ms)-(.+)-l\d+-\d+-\d+$")


def family(name):
    m = FAM.match(name)
    return m.group(2) if m else None


def load_sources():
    table = {}
    for src in ["ntdll.x86.win1809.json", "apiset-schema.win1809.x86.json",
                "apiset-schema.win26300.json"]:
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
    if len(sys.argv) != 3:
        print(__doc__.split("\n\n")[2], file=sys.stderr)
        return 1
    sysdir = Path(sys.argv[1])
    out_path = Path(sys.argv[2])

    # name superset actually referenced by the directory's DLLs
    needed = set()
    for dll in sorted(sysdir.iterdir()):
        if dll.suffix.lower() not in (".dll", ".drv"):
            continue
        data = dll.read_bytes()
        for m in re.finditer(rb"(?i)((?:api-ms|ext-ms)-[a-z0-9-]+-l\d+-\d+-\d+)", data):
            needed.add(m.group(1).decode("ascii").lower())

    candidates = {}
    cand_file = CORPUS / "runtime_apiset_candidates.json"
    if cand_file.exists():
        candidates = json.loads(cand_file.read_text(encoding="utf-8"))
    failed = set()
    if FAILED_FILE.exists():
        failed = {tuple(l.strip().split("|", 1)) for l in FAILED_FILE.read_text().splitlines() if l.strip()}

    table = load_sources()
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
        "arch": "x86",
        "anchor": {"xxhash64": ANCHOR},
        "entries": sorted(entries, key=lambda e: (e["contract"], e["importer"])),
    }
    out_path.write_text(json.dumps(src_obj, indent=1), encoding="utf-8")
    print(f"needed {len(needed)} contracts -> {len(entries)} entries, "
          f"{len(unresolved)} unresolved (candidates exhausted)")
    for u in unresolved[:20]:
        print("  UNRESOLVED:", u)
    return 0


if __name__ == "__main__":
    sys.exit(main())
