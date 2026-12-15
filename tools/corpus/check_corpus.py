#!/usr/bin/env python3
"""Verify a local Sheller directory-mode DLL corpus against the pinned digests.

The real Windows system DLLs are NOT committed to this repository (they are
Microsoft binaries; redistribution is a licensing matter and they are runtime
input, not product assets). This script checks that a directory you supply
locally holds exactly the bytes the boundary manifests anchor, so a test run
against it is trustworthy and a "wrong patch level" mistake is named before the
engine reports it as a confusing manifest rejection.

Usage:
    python tools/corpus/check_corpus.py x86            # default: tests/corpus/real_dll/x86
    python tools/corpus/check_corpus.py x64            # default: tests/corpus/real_dll/x64
    python tools/corpus/check_corpus.py x86 <dir>      # an explicit directory
    python tools/corpus/check_corpus.py x86 [<dir>] --quiet   # exit code only

Exit 0: every pinned file present with matching size + sha256 (+ xxhash64).
Exit 1: a mismatch, a missing required file, or an unknown corpus name.

The pinned map carries both a sha256 and the xxhash64 the engine itself uses for
its anchor, so a reader can cross-check with either tool. Optional x64 files
(msvcp140 / vcruntime140*) are verified when present but do not fail when absent.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

# xxhash64 (XXH64, seed 0) - stdlib only, no third-party dependency. This is the
# same digest the engine and tools/gen_boundary_manifest.py use for the anchor.
_P1 = 0x9E3779B185EBCA87
_P2 = 0xC2B2AE3D27D4EB4F
_P3 = 0x165667B19E3779F9
_P4 = 0x85EBCA77C2B2AE63
_P5 = 0x27D4EB2F165667C5
_M64 = 0xFFFFFFFFFFFFFFFF


def _rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & _M64


def _round(acc: int, lane: int) -> int:
    acc = (acc + lane * _P2) & _M64
    acc = _rotl(acc, 31)
    return (acc * _P1) & _M64


def _merge(acc: int, val: int) -> int:
    acc ^= _round(0, val)
    return (acc * _P1 + _P4) & _M64


def xxhash64(data: bytes, seed: int = 0) -> int:
    n = len(data)
    i = 0
    if n >= 32:
        v1 = (seed + _P1 + _P2) & _M64
        v2 = (seed + _P2) & _M64
        v3 = seed & _M64
        v4 = (seed - _P1) & _M64
        while i + 32 <= n:
            v1 = _round(v1, int.from_bytes(data[i : i + 8], "little"))
            i += 8
            v2 = _round(v2, int.from_bytes(data[i : i + 8], "little"))
            i += 8
            v3 = _round(v3, int.from_bytes(data[i : i + 8], "little"))
            i += 8
            v4 = _round(v4, int.from_bytes(data[i : i + 8], "little"))
            i += 8
        h = (_rotl(v1, 1) + _rotl(v2, 7) + _rotl(v3, 12) + _rotl(v4, 18)) & _M64
        h = _merge(h, v1)
        h = _merge(h, v2)
        h = _merge(h, v3)
        h = _merge(h, v4)
    else:
        h = (seed + _P5) & _M64
    h = (h + n) & _M64
    while i + 8 <= n:
        h ^= _round(0, int.from_bytes(data[i : i + 8], "little"))
        h = (_rotl(h, 27) * _P1 + _P4) & _M64
        i += 8
    if i + 4 <= n:
        h ^= (int.from_bytes(data[i : i + 4], "little") * _P1) & _M64
        h = (_rotl(h, 23) * _P2 + _P3) & _M64
        i += 4
    while i < n:
        h ^= (data[i] * _P5) & _M64
        h = (_rotl(h, 11) * _P1) & _M64
        i += 1
    h ^= h >> 33
    h = (h * _P2) & _M64
    h ^= h >> 29
    h = (h * _P3) & _M64
    h ^= h >> 32
    return h


REQUIRED = {
    "x86": {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll", "apiset-map.bin"},
    "x64": {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll", "apiset-map.bin"},
    # the runtime corpus layers on top of the x86 corpus: the anchored ntdll
    # and the generated full map are the two files the world cannot start
    # without; every runtime DLL is pinned so an era mismatch is named
    "x86-runtime": {"ntdll.dll", "apiset-map.bin"},
    "x64-runtime": {"ntdll.dll", "apiset-map.bin"},
}

# corpora whose directory is a closed assembly: every file present on disk
# must be pinned in the manifest and every pinned file must be present, so a
# module installed after the manifest was frozen is named instead of silently
# running against a world that no longer matches the recorded digests
FULL_INVENTORY = {"x64-runtime"}


def main(argv: list[str]) -> int:
    quiet = "--quiet" in argv
    args = [a for a in argv if a != "--quiet"]
    if len(args) < 2 or len(args) > 3:
        print(__doc__.split("\n\n")[2], file=sys.stderr)
        return 1
    corpus = args[1]
    manifest_path = Path(__file__).with_name("real_dll_corpus.json")
    doc = json.loads(manifest_path.read_text())
    if corpus not in doc["corpora"]:
        print(f"unknown corpus '{corpus}' (have: {', '.join(doc['corpora'])})", file=sys.stderr)
        return 1
    if len(args) == 3:
        directory = Path(args[2])
    else:
        # repo-root-relative default: <repo>/tests/corpus/real_dll/<corpus>/
        repo_root = Path(__file__).resolve().parents[2]
        directory = repo_root / "tests" / "corpus" / "real_dll" / corpus
    pinned = doc["corpora"][corpus]["files"]
    required = REQUIRED[corpus]

    ok = True
    full_inventory = corpus in FULL_INVENTORY
    for name, want in sorted(pinned.items()):
        path = directory / name
        if not path.exists():
            if name in required:
                print(f"MISSING  {name} (required)")
                ok = False
            elif full_inventory:
                print(f"MISSING  {name} (pinned, and this corpus asserts the full inventory)")
                ok = False
            elif not quiet:
                print(f"absent   {name} (optional)")
            continue
        data = path.read_bytes()
        size = len(data)
        sha = hashlib.sha256(data).hexdigest()
        xxh = xxhash64(data)
        problems = []
        if size != want["size"]:
            problems.append(f"size {size} != {want['size']}")
        if sha != want["sha256"]:
            problems.append(f"sha256 {sha[:16]}... != {want['sha256'][:16]}...")
        if f"0x{xxh:016x}" != want["xxhash64"]:
            problems.append(f"xxhash64 0x{xxh:016x} != {want['xxhash64']}")
        if problems:
            print(f"MISMATCH {name}: " + "; ".join(problems))
            ok = False
        elif not quiet:
            print(f"ok       {name}  {size} bytes  xxhash64=0x{xxh:016x}")

    if full_inventory:
        on_disk = {p.name for p in directory.iterdir() if p.is_file()}
        unlisted = sorted(on_disk - set(pinned))
        for name in unlisted:
            print(f"UNLISTED {name} (on disk, not pinned in the manifest)")
            ok = False

    if ok:
        if not quiet:
            print(f"\n{corpus} corpus at {directory} matches the pinned digests.")
    else:
        print(
            f"\n{corpus} corpus at {directory} does NOT match. Take the files from "
            "the WinSxS component directory of the SAME build as the boundary ntdll "
            "(see tools/corpus/README.md); do not mix patch levels.",
            file=sys.stderr,
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
