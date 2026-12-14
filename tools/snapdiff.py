#!/usr/bin/env python3
"""Region-level diff of two sheller snapshot containers (v1/v2/v3).

The instrument behind task 4.1's cross-host measurement: two hosts (or two
configurations) capturing the same sample against one pinned module
directory must produce byte-identical containers, and this is how that
claim gets checked without eyeballing file hashes. It reports *where* two
containers differ - which region, at what base, with what protection, and
how many bytes inside it - instead of the single "differs" a hash gives.

Wire layout is read from include/sheller/snapshot.h (little-endian,
field-level). The trailing blocks (v2 pending module, v3 clock policy and
module-source table) are parsed far enough to report them; unknown trailing
bytes are reported as a tail difference rather than silently ignored.

Usage:
  python -I tools/snapdiff.py A.snap B.snap [--quiet]

Exit status: 0 = identical (headers, registers, metadata, every region's
content and every trailing block), 1 = differences found and reported,
2 = the inputs could not be parsed.
"""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

# Mirror of include/sheller/snapshot.h. Kept as plain numbers on purpose:
# this tool must keep working when the engine's headers are not on the
# invoking host (the cross-host measurement runs it on both machines).
MAGIC = b"SHELLSNP"
HEADER_SIZE = 24  # magic | version | bitness | 3 reserved | region_count | 4 reserved
REGISTERS_SIZE = 16 * 8 + 8 + 8  # gpr[16] | rip | rflags
METADATA_SIZE = 4 * 8 + 16  # peb | teb | image_base | entry | original[16]
REGION_RECORD_SIZE = 8 + 8 + 4 + 4 + 1  # base | size | prot | type | content flag

CLOCK_MARKER = b"CLKPOLICY1"
SOURCES_MARKER = b"MODSRC1"
PENDING_MARKER = b"PENDMOD1"
# Engine reader bounds (src/runtime/capture/snapshot_codec.cpp): a table above
# 256 rows, or a row whose name length leaves 1..260, is a malformed block.
MAX_SOURCES_COUNT = 256
MAX_SOURCE_NAME_BYTES = 260
SOURCES_ROW_FIXED_SIZE = 13


@dataclass
class Region:
    base: int
    size: int
    protection: int
    type: int
    content_present: bool
    content: bytes


@dataclass
class Container:
    path: Path
    version: int
    bitness: int
    registers: bytes
    metadata: bytes
    regions: list[Region] = field(default_factory=list)
    pending: bytes | None = None
    clock: bytes | None = None
    sources: list[tuple[str, int, int]] | None = None
    unparsed_tail: bytes = b""

    @property
    def peb(self) -> int:
        return struct.unpack_from("<Q", self.metadata, 0)[0]

    @property
    def teb(self) -> int:
        return struct.unpack_from("<Q", self.metadata, 8)[0]

    @property
    def image_base(self) -> int:
        return struct.unpack_from("<Q", self.metadata, 16)[0]

    @property
    def entry(self) -> int:
        return struct.unpack_from("<Q", self.metadata, 24)[0]


def parse_trailing(data: bytes) -> tuple[bytes | None, bytes | None, list | None, bytes]:
    """Walks the trailing blocks in their written order.

    v2 writes the pending module, v3 appends the clock policy and then the
    module-source table. A block is recognised by its marker; anything left
    over is returned verbatim so a format change shows up as a difference
    instead of being dropped.
    """
    pending = clock = None
    sources = None
    rest = data
    if rest.startswith(PENDING_MARKER):
        name_len = struct.unpack_from("<I", rest, len(PENDING_MARKER))[0]
        name_at = len(PENDING_MARKER) + 4
        bitness_at = name_at + name_len
        payload_len_at = bitness_at + 1 + 3
        payload_len = struct.unpack_from("<Q", rest, payload_len_at)[0]
        total = payload_len_at + 8 + payload_len
        pending = rest[:total]
        rest = rest[total:]
    if rest.startswith(CLOCK_MARKER):
        payload_len = struct.unpack_from("<I", rest, len(CLOCK_MARKER) + 4)[0]
        total = len(CLOCK_MARKER) + 8 + payload_len
        clock = rest[:total]
        rest = rest[total:]
    if rest.startswith(SOURCES_MARKER):
        # The count read itself needs its four bytes: a bare marker is a
        # truncated block, not a parse failure that may escape as a
        # struct.error traceback (which would read as a DIFF verdict).
        count_at = len(SOURCES_MARKER)
        at = count_at + 4
        rows: list[tuple[str, int, int]] = []
        ok = at <= len(rest)
        count = struct.unpack_from("<I", rest, count_at)[0] if ok else 0
        if count > MAX_SOURCES_COUNT:
            ok = False
        for _ in range(count if ok else 0):
            # Row layout (include/sheller/snapshot.h): the 13-byte fixed
            # prefix {name_len u32 | base u64 | source u8} comes first, the
            # name bytes ride after the whole prefix - never between
            # name_len and base.
            if at + SOURCES_ROW_FIXED_SIZE > len(rest):
                ok = False
                break
            name_len = struct.unpack_from("<I", rest, at)[0]
            base = struct.unpack_from("<Q", rest, at + 4)[0]
            source = rest[at + 12]
            at += SOURCES_ROW_FIXED_SIZE
            if name_len == 0 or name_len > MAX_SOURCE_NAME_BYTES or at + name_len > len(rest):
                ok = False
                break
            name = rest[at : at + name_len].decode("utf-8", "replace")
            at += name_len
            rows.append((name, base, source))
        if ok:
            sources = rows
            rest = rest[at:]
    return pending, clock, sources, rest


def parse(path: Path) -> Container:
    data = path.read_bytes()
    if len(data) < HEADER_SIZE or data[:8] != MAGIC:
        raise ValueError(f"{path}: not a sheller snapshot (bad magic)")
    version = struct.unpack_from("<I", data, 8)[0]
    bitness = data[12]
    region_count = struct.unpack_from("<I", data, 16)[0]
    at = HEADER_SIZE
    registers = data[at : at + REGISTERS_SIZE]
    at += REGISTERS_SIZE
    metadata = data[at : at + METADATA_SIZE]
    at += METADATA_SIZE
    container = Container(path=path, version=version, bitness=bitness,
                          registers=registers, metadata=metadata)
    for _ in range(region_count):
        if at + REGION_RECORD_SIZE > len(data):
            raise ValueError(f"{path}: region table truncated at record {len(container.regions)}")
        base, size, protection, rtype = struct.unpack_from("<QQII", data, at)
        content_flag = data[at + 24]
        at += REGION_RECORD_SIZE
        content = b""
        if content_flag == 1:
            content = data[at : at + size]
            if len(content) != size:
                raise ValueError(f"{path}: region at {base:#x} truncated")
            at += size
        container.regions.append(Region(base, size, protection, rtype,
                                        content_flag == 1, content))
    pending, clock, sources, tail = parse_trailing(data[at:])
    container.pending = pending
    container.clock = clock
    container.sources = sources
    container.unparsed_tail = tail
    return container


def _diff_bytes(a: bytes, b: bytes) -> int:
    return sum(1 for x, y in zip(a, b) if x != y)


def report(a: Container, b: Container) -> bool:
    """Prints the differences; returns True when the containers are identical."""
    identical = True
    print(f"A: {a.path}  version={a.version} bitness={a.bitness} regions={len(a.regions)}")
    print(f"B: {b.path}  version={b.version} bitness={b.bitness} regions={len(b.regions)}")

    for label, left, right in (
        ("registers", a.registers, b.registers),
        ("metadata", a.metadata, b.metadata),
        ("pending", a.pending or b"", b.pending or b""),
        ("clock", a.clock or b"", b.clock or b""),
        ("sources", repr(a.sources).encode(), repr(b.sources).encode()),
        ("unparsed tail", a.unparsed_tail, b.unparsed_tail),
    ):
        if left == right:
            print(f"{label:14s} SAME")
            continue
        identical = False
        n = _diff_bytes(left, right) if len(left) == len(right) else -1
        where = f"{n} byte(s)" if n >= 0 else f"length {len(left)} vs {len(right)}"
        print(f"{label:14s} DIFF  {where}")
        if label == "metadata":
            for name, off in (("peb", 0), ("teb", 8), ("image_base", 16), ("entry", 24)):
                lv = struct.unpack_from("<Q", left, off)[0] if len(left) >= off + 8 else None
                rv = struct.unpack_from("<Q", right, off)[0] if len(right) >= off + 8 else None
                if lv != rv:
                    print(f"                 {name}: {lv:#x} vs {rv:#x}")

    if len(a.regions) != len(b.regions):
        print(f"region count   DIFF  {len(a.regions)} vs {len(b.regions)}")
        return False

    differing = []
    for index, (ra, rb) in enumerate(zip(a.regions, b.regions)):
        header_same = (ra.base, ra.size, ra.protection, ra.type, ra.content_present) == (
            rb.base, rb.size, rb.protection, rb.type, rb.content_present)
        if header_same and ra.content == rb.content:
            continue
        differing.append((index, ra, rb, header_same))

    if not differing:
        print(f"regions        SAME  ({len(a.regions)} of {len(a.regions)})")
    else:
        identical = False
        print(f"regions        DIFF  {len(differing)} of {len(a.regions)}")
        print(f"\n{'idx':>4} {'base':>14} {'size':>10} {'prot':>6} {'type':>9} "
              f"{'header':>6} {'bytes':>8}")
        for index, ra, rb, header_same in differing:
            n = _diff_bytes(ra.content, rb.content) if len(ra.content) == len(rb.content) else -1
            print(f"{index:4d} {ra.base:#14x} {ra.size:10d} {ra.protection:#6x} "
                  f"{ra.type:#9x} {str(header_same):>6} "
                  f"{(str(n) if n >= 0 else f'{len(ra.content)}/{len(rb.content)}'):>8}")
    return identical


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Region-level diff of two sheller snapshot containers.")
    parser.add_argument("a", type=Path, help="first container")
    parser.add_argument("b", type=Path, help="second container")
    parser.add_argument("--quiet", action="store_true",
                        help="print only the verdict line")
    args = parser.parse_args()
    try:
        left = parse(args.a)
        right = parse(args.b)
    except (OSError, ValueError) as error:
        print(f"snapdiff: {error}", file=sys.stderr)
        return 2
    identical = report(left, right)
    if args.quiet:
        print("identical" if identical else "differs")
    return 0 if identical else 1


if __name__ == "__main__":
    sys.exit(main())
