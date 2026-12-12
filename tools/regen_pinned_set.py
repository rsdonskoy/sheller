#!/usr/bin/env python3
"""One-command regeneration of the coupled pinned-set layers (design 3.4).

The pinned set is a three-layer coupling (findings, two-world experiment
fact 5): the corpus byte digests, the API Set map anchor, and the boundary
manifest rows. Swapping the build by hand - new ntdll into the corpus
directory, then editing each layer - is exactly how the anchor/mismatch
failure mode ("map anchor 0x... vs directory ntdll 0x...") gets recreated.
This tool regenerates all three layers from the corpus directory's bytes in
one command and proves the result self-consistent before it exits.

Layers rewritten (all paths overridable):
  1. tools/boundary_manifest/ntdll.<arch>.win1809.json
       - rows re-derived from the corpus ntdll by
         tools/gen_boundary_manifest.py (one truth, never reimplemented here)
       - hand-maintained rows the generator can never emit (kind
         intercept/compat) are carried over by (name, ordinal) while the
         export still exists; dropped ones are named on stderr
       - the images anchor is stamped with the new ntdll's xxhash64
  2. <corpus_dir>/apiset-map.bin
       - the reviewed entries source (tools/apisetmap/ntdll.<arch>.win1809.json)
         keeps its entries; only the anchor is stamped, then
         tools/gen_apiset_map.py emits the binary (one truth)
  3. tools/corpus/real_dll_corpus.json
       - size + xxhash64 + sha256 of every pinned file, including the fresh
         apiset-map.bin

Acceptance (exit 1 on any failure, after naming it):
  V1 the written boundary manifest's image anchor == xxhash64(corpus ntdll)
  V2 the emitted apiset-map.bin header anchor == xxhash64(corpus ntdll)
     (the exact mismatch the engine's bounded reader rejects)
  V3 every digest in the rewritten corpus manifest matches the corpus
     directory's bytes (the same rule check_corpus.py enforces, in-process
     so the just-written manifest is the one validated)

Usage:
    python tools/regen_pinned_set.py x64 tests/corpus/real_dll/x64 \
        --note "Windows 11 26300 x64 System32 (2026-12 patch level)"
    python tools/regen_pinned_set.py x86 D:/corpus/x86
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent

# the engine's XXH64 whole-file anchor, imported from the same module the
# other generators use - one digest implementation across tools
sys.path.insert(0, str(TOOLS / "apisetmap"))
from dump_apiset_schema import xxh64  # noqa: E402

CORPUS_JSON = TOOLS / "corpus" / "real_dll_corpus.json"
# verified when present in the corpus directory (x64-only by the README)
OPTIONAL_FILES = ("msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll")

APISET_BIN_MAGIC = b"APSMMAP1"
# struct "<8sIBxxxQIIII": magic(8) + version I(4) + arch B(1) + pad(3), then
# the u64 anchor at byte 16
APISET_BIN_ANCHOR_OFFSET = 16


def fail(message):
    print("regen_pinned_set: FAIL: %s" % message, file=sys.stderr)
    raise SystemExit(1)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_generator(argv, what):
    proc = subprocess.run([sys.executable] + [str(a) for a in argv],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        fail("%s failed (exit %d):\n%s" % (what, proc.returncode,
                                           proc.stderr.strip() or proc.stdout.strip()))
    return proc.stdout.strip()


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail("%s does not exist" % path)
    except json.JSONDecodeError as exc:
        fail("%s is not valid JSON: %s" % (path, exc))


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("arch", choices=["x64", "x86"])
    parser.add_argument("corpus_dir", type=Path)
    parser.add_argument("--note", default=None,
                        help="provenance note stamped into the manifests' anchor rows")
    parser.add_argument("--apiset-source", type=Path, default=None,
                        help="reviewed API Set entries JSON (default "
                             "tools/apisetmap/ntdll.<arch>.win1809.json)")
    parser.add_argument("--manifest", type=Path, default=None,
                        help="boundary manifest to rewrite (default "
                             "tools/boundary_manifest/ntdll.<arch>.win1809.json)")
    parser.add_argument("--corpus-manifest", type=Path, default=CORPUS_JSON)
    args = parser.parse_args()

    corpus_dir = args.corpus_dir.resolve()
    if not corpus_dir.is_dir():
        fail("corpus directory %s does not exist" % corpus_dir)
    apiset_source = (args.apiset_source or
                     TOOLS / "apisetmap" / "ntdll.%s.win1809.json" % args.arch).resolve()
    manifest_path = (args.manifest or
                     TOOLS / "boundary_manifest" / "ntdll.%s.win1809.json" % args.arch).resolve()
    note = args.note or ("regenerated by tools/regen_pinned_set.py from %s" % corpus_dir)

    corpus = load_json(args.corpus_manifest)
    block = corpus.get("corpora", {}).get(args.arch)
    if block is None:
        fail("%s has no %r block" % (args.corpus_manifest, args.arch))

    # -- layer 0: read the bytes the whole regeneration anchors to ---------
    pinned_names = list(block["files"].keys())
    for name in OPTIONAL_FILES:
        if args.arch == "x64" and (corpus_dir / name).is_file() and name not in pinned_names:
            pinned_names.append(name)
    blobs = {}
    for name in pinned_names:
        path = corpus_dir / name
        if not path.is_file():
            if name == "apiset-map.bin":
                continue  # layer 2 produces it; nothing to read beforehand
            if name in OPTIONAL_FILES:
                print("warning: optional %s absent; its pinned digest entry is left untouched"
                      % name, file=sys.stderr)
                continue
            fail("required corpus file %s is missing" % path)
        blobs[name] = path.read_bytes()

    ntdll = blobs["ntdll.dll"]
    anchor = xxh64(ntdll)
    anchor_hex = "0x%016x" % anchor
    print("ntdll anchor %s (%d bytes)" % (anchor_hex, len(ntdll)))

    # -- layer 2 first: the apiset-map.bin the corpus digest must cover ----
    apiset = load_json(apiset_source)
    if apiset.get("schema") != 1:
        fail("%s: schema must be 1" % apiset_source)
    if apiset.get("arch") != args.arch:
        fail("%s: arch %r does not match the requested %r" %
             (apiset_source, apiset.get("arch"), args.arch))
    old_anchor = apiset.get("anchor", {}).get("xxhash64")
    apiset["anchor"] = {"xxhash64": anchor_hex, "note": note}
    write_json(apiset_source, apiset)
    print("%s: anchor %s -> %s (entries unchanged: %d)"
          % (apiset_source, old_anchor, anchor_hex, len(apiset.get("entries", []))))
    apiset_bin = corpus_dir / "apiset-map.bin"
    run_generator([TOOLS / "gen_apiset_map.py", apiset_source, apiset_bin],
                  "gen_apiset_map.py")
    blobs["apiset-map.bin"] = apiset_bin.read_bytes()

    # -- layer 1: boundary manifest rows, manual upgrades carried over -----
    existing = load_json(manifest_path)
    if existing.get("schema") != 1:
        fail("%s: schema must be 1" % manifest_path)
    with tempfile.TemporaryDirectory() as tmp:
        fresh_path = Path(tmp) / "fresh.json"
        run_generator([TOOLS / "gen_boundary_manifest.py", corpus_dir / "ntdll.dll",
                       fresh_path], "gen_boundary_manifest.py")
        fresh = load_json(fresh_path)
    if fresh.get("arch") != args.arch:
        fail("corpus ntdll is arch %r, regeneration asked for %r"
             % (fresh.get("arch"), args.arch))

    # kinds the generator can never emit (engine answers / hand-reviewed
    # real-byte promotions / explicit human trap opt-outs alike) ride a
    # regeneration by (name, ordinal)
    HAND_KINDS = {"intercept", "compat", "real", "trap"}
    fresh_by_key = {(row.get("name", ""), row["ordinal"]): row
                    for row in fresh["exports"]}
    carried = 0
    dropped = []
    for row in existing.get("exports", []):
        if row.get("kind") not in HAND_KINDS:
            continue
        key = (row.get("name", ""), row["ordinal"])
        if key in fresh_by_key:
            fresh_by_key[key] = row  # the hand-maintained row wins
            carried += 1
        else:
            dropped.append(key)
    merged = [fresh_by_key[key] for key in
              sorted(fresh_by_key, key=lambda k: (k[1], k[0]))]
    for key in dropped:
        print("warning: hand-maintained row %s dropped (export gone in the new ntdll)"
              % (key,), file=sys.stderr)
    write_json(manifest_path, {
        "schema": 1,
        "module": existing.get("module", "ntdll.dll"),
        "arch": args.arch,
        "images": [{"xxhash64": anchor_hex, "note": note}],
        "exports": merged,
    })
    print("%s: %d rows (%d hand-maintained carried), anchor %s"
          % (manifest_path, len(merged), carried, anchor_hex))

    # -- layer 3: corpus digest manifest -----------------------------------
    block["ntdll_xxhash64"] = anchor_hex
    for name, data in blobs.items():
        block["files"][name] = {
            "size": len(data),
            "xxhash64": "0x%016x" % xxh64(data),
            "sha256": sha256_hex(data),
        }
    write_json(args.corpus_manifest, corpus)
    print("%s: %d file digests pinned" % (args.corpus_manifest, len(pinned_names)))

    # -- acceptance: the three self-consistency validations -----------------
    failures = []

    written = load_json(manifest_path)
    got = written.get("images", [{}])[0].get("xxhash64")
    v1 = got == anchor_hex
    if not v1:
        failures.append("V1 manifest anchor %s != ntdll %s" % (got, anchor_hex))
    print("V1 manifest anchor        %s" % ("PASS" if v1 else "FAIL"))

    v2 = False
    raw = apiset_bin.read_bytes()
    if len(raw) < APISET_BIN_ANCHOR_OFFSET + 8 or raw[:8] != APISET_BIN_MAGIC:
        failures.append("V2 %s is not an apiset-map.bin (bad magic)" % apiset_bin)
    else:
        got = "0x%016x" % struct.unpack_from("<Q", raw, APISET_BIN_ANCHOR_OFFSET)[0]
        v2 = got == anchor_hex
        if not v2:
            failures.append("V2 apiset-map.bin anchor %s != ntdll %s" % (got, anchor_hex))
    print("V2 apiset-map.bin anchor  %s" % ("PASS" if v2 else "FAIL"))

    proc_failures = []
    for name, entry in sorted(block["files"].items()):
        path = corpus_dir / name
        if not path.is_file():
            if name in OPTIONAL_FILES:
                continue  # optional files are verified when present only
            proc_failures.append("%s missing from the corpus directory" % name)
            continue
        data = path.read_bytes()
        if len(data) != entry["size"]:
            proc_failures.append("%s size %d != pinned %d" %
                                 (name, len(data), entry["size"]))
            continue
        if "0x%016x" % xxh64(data) != entry["xxhash64"]:
            proc_failures.append("%s xxhash64 drifted from the pinned digest" % name)
        if sha256_hex(data) != entry["sha256"]:
            proc_failures.append("%s sha256 drifted from the pinned digest" % name)
    v3 = not proc_failures
    failures.extend("V3 %s" % message for message in proc_failures)
    print("V3 corpus digest re-check  %s" % ("PASS" if v3 else "FAIL"))
    for message in proc_failures:
        print("  %s" % message, file=sys.stderr)

    if failures:
        for message in failures:
            print("regen_pinned_set: FAIL: %s" % message, file=sys.stderr)
        return 1
    print("all three self-consistency validations pass; review the diffs and commit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
