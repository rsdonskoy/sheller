#!/usr/bin/env python3
"""Generate a boundary manifest from a REAL Windows ntdll.dll (dev-time tool,
Windows host with the DLL present; the output JSON is committed and
hash-bound to the exact source build).

Coverage (must satisfy the derive's strictness — every EAT slot needs a
disposition or must be one the derive preserves ruleless):
  - every export-directory slot is walked in EAT order, named or not;
    unnamed slots carry an empty name and their true ordinal
    (export_base + EAT index), the lookup key the derive uses for them
  - EAT holes (rva 0) and forwarder slots are skipped: the derive preserves
    both ruleless, and a rule on either is a named derive rejection
  - a body matching the x64 syscall stub shape (4C 8B D1 B8 imm32,
    syscall; ret) -> syscallstub (Nt* and Zw* aliases alike; the shape
    decides, never the prefix; the derive re-reads the number from the body)
  - x64: any other .text function -> real (run the module's own bytes under
    the syscall-only north star; the engine answers only `syscall`
    instructions, and unsupported ones fail loudly). `trap` stays an
    explicit human opt-out for a body reviewed as unsafe to run
  - x86 (wow64): any other .text function -> real, same discipline. Verified
    on the win1809 wow64 image (findings 2026-12-13): all 967 syscall-class
    bodies transfer via the engine-seeded Wow64Transition pointer (call edx)
    or the fs:[0xc0] base-check variant - no sysenter/int 2e anywhere in the
    syscall class; the legacy KiFastSystemCall/KiIntSystemCall stubs (the
    only sysenter/int 2e bodies in the image) stay explicit human trap
    opt-outs. `trap` remains available for bodies reviewed as unsafe
  - a pointer outside .text is a data object: generation FAILS and names
    it — classification stays manual, never guessed.

Usage:
    python tools/gen_boundary_manifest.py C:/Windows/System32/ntdll.dll \
        tools/boundary_manifest/ntdll.x64.real.json
"""

import json
import struct
import sys
from pathlib import Path

X64_STUB_PREFIX = b"\x4c\x8b\xd1\xb8"
STUB_LEN = 11  # mov r10, rcx; mov eax, imm32; syscall; ret

# x86 wow64 shapes, mirroring src/loader/boundary_derive.cpp and
# src/syscalls/syscall_number_map.cpp (one truth): gate stub
# `B8 <num32> BA <trans32> FF D2` (12 bytes), base-check stub
# `B8 <num32> E8 .. 5A 80 7A <disp8> 4B` (15 bytes). The shape, never a name
# prefix, is the verdict. E8's rel32 displacement is NOT part of the predicate.
X86_SHAPE_BYTES = 15


def is_x86_gate(body):
    return (len(body) >= 12 and body[0] == 0xB8 and body[5] == 0xBA and
            body[10] == 0xFF and body[11] == 0xD2)


def is_x86_base_check(body):
    return (len(body) >= 15 and body[0] == 0xB8 and body[5] == 0xE8 and
            body[10] == 0x5A and body[11] == 0x80 and body[12] == 0x7A and
            body[14] == 0x4B)

# Reviewed data-object overrides (the manual classification the tool refuses
# to guess): exported .data objects with a bound known from their system
# contract, not inferred from bytes. Each entry zeroes that many bytes at
# the export's slot in the derived image.
REVIEWED_DATA_EXPORTS = {
    # the inverted-function-table head pointer: exactly one 8-byte pointer
    "KiUserInvertedFunctionTable": 8,
    # the init-block pointer the system hands the loader: one 8-byte pointer
    "LdrSystemDllInitBlock": 8,
    # NLS system data words: typed globals sized by their type contract,
    # not inferred from neighboring bytes
    "NlsAnsiCodePage": 2,     # USHORT
    "NlsMbCodePageTag": 1,    # BOOLEAN
    "NlsMbOemCodePageTag": 1, # BOOLEAN
    # allocator bookkeeping heads: one 8-byte pointer each
    "RtlAllocateMemoryBlockLookaside": 8,
    "RtlAllocateMemoryZone": 8,
    "RtlFreeMemoryBlockLookaside": 8,
    # the module's own name pointer: one 8-byte pointer
    "RtlNtdllName": 8,
    # the time-bias cell: one ULONG
    "RtlpFreezeTimeBias": 4,
    # the CFG policy head: one 8-byte pointer
    "RtlpScpCfgNtdllExports": 8,
    # the CRT float flag: one DWORD per the compiler contract
    "_fltused": 4,
    # ---- wow64 (x86) ntdll data exports (EVIDENCE.md §8) ----
    # The transition pointer slot: one 4-byte pointer the engine seeds.
    "Wow64Transition": 4,
    # The parent (64-bit) ntdll function-pointer slots: wow64.dll fills these
    # on a real host; the engine keeps them zero (honest degradation) and
    # registers them as zero-valued data slots. Reviewed, never guessed.
    "LdrpChildNtdll": 4,
    "LdrParentInterlockedPopEntrySList": 4,
    "LdrParentRtlInitializeNtUserPfn": 4,
    "LdrParentRtlResetNtUserPfn": 4,
    "LdrParentRtlRetrieveNtUserPfn": 4,
}


def fail(message):
    raise SystemExit(message)


def parse_exports(data):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[0:2] != b"MZ" or e_lfanew + 24 > len(data):
        fail("not a PE file")
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        fail("not a PE file")
    machine, num_sections = struct.unpack_from("<HH", data, e_lfanew + 4)
    magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
    if machine == 0x8664 and magic == 0x20B:
        pe32 = False
    elif machine == 0x014C and magic == 0x10B:
        pe32 = True
    else:
        fail("images must be AMD64/PE32+ or i386/PE32 (machine 0x%04X magic 0x%03X)"
             % (machine, magic))
    opt = e_lfanew + 24
    # data-directory[0] (exports) lives at optional+112 for PE32+ and
    # optional+96 for PE32; the section table follows the optional header,
    # whose size is COFF SizeOfOptionalHeader (0xF0 / 0xE0).
    dir_off = 96 if pe32 else 112
    exp_rva, exp_size = struct.unpack_from("<II", data, opt + dir_off)
    if exp_rva == 0 or exp_size == 0:
        fail("image exports nothing")
    sec_table = opt + struct.unpack_from("<H", data, e_lfanew + 20)[0]

    sections = []
    for i in range(num_sections):
        off = sec_table + i * 40
        vsize, rva, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        sections.append((rva, max(vsize, rsize), roff, bool(characteristics & 0x20000000)))

    def rva2off(rva):
        for vrva, span, roff, _exec in sections:
            if vrva <= rva < vrva + span:
                return rva - vrva + roff
        return None

    eo = rva2off(exp_rva)
    if eo is None:
        fail("export directory not in a section")
    export_base = struct.unpack_from("<I", data, eo + 0x10)[0]
    nfuncs = struct.unpack_from("<I", data, eo + 0x14)[0]
    nnames = struct.unpack_from("<I", data, eo + 0x18)[0]
    addr_rva, names_rva, ords_rva = struct.unpack_from("<III", data, eo + 0x1C)
    addr_off, names_off, ords_off = rva2off(addr_rva), rva2off(names_rva), rva2off(ords_rva)
    if None in (addr_off, names_off, ords_off):
        fail("export arrays not in a section")

    eat = []
    for i in range(nfuncs):
        eat.append(struct.unpack_from("<I", data, addr_off + 4 * i)[0])

    # EAT index -> EVERY exported name for that slot (several names may share
    # one EAT index - the alias pairs; the module of truth is the slot, so we
    # keep them all rather than the first).
    names = {}
    for i in range(nnames):
        name_rva = struct.unpack_from("<I", data, names_off + 4 * i)[0]
        name_off = rva2off(name_rva)
        if name_off is None:
            continue
        end = data.index(b"\0", name_off)
        name = data[name_off:end].decode("ascii", errors="replace")
        ordinal_index = struct.unpack_from("<H", data, ords_off + 2 * i)[0]
        if ordinal_index < nfuncs:
            names.setdefault(ordinal_index, []).append(name)

    # Executable bounds: every execute-characteristic section (ntdll carries
    # AddressOfEntryPoint 0 — it is system-mapped, not run from a file — and
    # its code lives in more than one section: .text plus the fothk thunk
    # pages the CFG machinery exports through)
    exec_spans = []
    for i in range(num_sections):
        off = sec_table + i * 40
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        if characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            vsize, rva = struct.unpack_from("<II", data, off + 8)
            exec_spans.append((rva, max(vsize, 1)))
    if not exec_spans:
        fail("no executable section - cannot bound the code range")

    def in_code(rva):
        return any(start <= rva < start + span for start, span in exec_spans)

    rows = []
    for index in range(nfuncs):
        func_rva = eat[index]
        if func_rva == 0:
            continue  # EAT hole: the derive preserves it ruleless
        if exp_rva <= func_rva < exp_rva + exp_size:
            continue  # forwarder: the derive preserves it ruleless
        # Every name this EAT slot exports, or one unnamed entry; the derive
        # keys them by (name, ordinal) and the alias-byte check ties them to
        # one body.
        slot_names = names.get(index, [])
        if not slot_names:
            slot_names = [""]
        label = slot_names[0] or "<ordinal %d>" % (export_base + index)
        if not in_code(func_rva):
            # A data object: reviewed overrides only, never guessed.
            for name in slot_names:
                if name not in REVIEWED_DATA_EXPORTS:
                    fail("export %s points outside the executable sections - classify "
                         "manually (add it to REVIEWED_DATA_EXPORTS with its "
                         "system-contract bound)" % label)
            for name in slot_names:
                size = REVIEWED_DATA_EXPORTS[name]
                # align follows the target width: x86 data objects are 32-bit
                # aligned, x64 64-bit (never reuse the other arch's assumption)
                align = 4 if pe32 else 8
                rows.append({"name": name, "ordinal": export_base + index, "kind": "data",
                             "layout": {"size": size, "align": align, "bytes": "00" * size}})
            continue
        foff = rva2off(func_rva)
        if foff is None:
            fail("export %s body not file-backed" % label)
        if pe32:
            body = data[foff:foff + X86_SHAPE_BYTES]
            kind = "syscallstub" if (is_x86_gate(body) or is_x86_base_check(body)) else "real"
        else:
            body = data[foff:foff + STUB_LEN]
            kind = "syscallstub" if (len(body) >= 8 and body[:4] == X64_STUB_PREFIX) else "real"
        for name in slot_names:
            rows.append({"name": name, "ordinal": export_base + index, "kind": kind})
    return rows, pe32


def main():
    if len(sys.argv) != 3:
        print("usage: gen_boundary_manifest.py <real ntdll.dll> <out.json>")
        return 1
    source = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    data = source.read_bytes()

    # xxhash64 built in (the engine's XXH64 whole-file anchor) - reuse the
    # implementation the schema dumper already carries, so no pip dependency.
    sys.path.insert(0, str(Path(__file__).resolve().parent / "apisetmap"))
    from dump_apiset_schema import xxh64  # noqa: E402

    rows, pe32 = parse_exports(data)
    anchor = xxh64(data)

    manifest = {
        "schema": 1,
        "module": "ntdll.dll",
        "arch": "x86" if pe32 else "x64",
        "images": [
            {"xxhash64": hex(anchor),
             "note": "real Windows build from %s" % source}
        ],
        "exports": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print("wrote %s (%d exports, anchor %s)" % (out_path, len(rows), hex(anchor)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
