#!/usr/bin/env python3
# language: Python, file: patchscope.py
"""
PatchScope — function-level patch diff for PE / ELF binaries.

Pipeline:
  load -> discover functions -> fingerprint (mnemonic 3-grams) ->
  match (exported-name first, then Jaccard over an inverted shingle index) ->
  score -> report (console / json / html / md)

deps:
  pip install capstone pefile pyelftools

usage:
  python patchscope.py diff old.dll new.dll --html report.html --json report.json
"""

import argparse
import html
import json
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_GRP_CALL
    from capstone.x86 import X86_OP_IMM
except ImportError:
    print("[!] capstone missing: pip install capstone", file=sys.stderr)
    raise SystemExit(1)

MAX_FUNC_BYTES = 16384
MAX_FUNC_INSN = 20000
PROLOGUES_64 = (b"\x55\x48\x89\xe5", b"\x48\x83\xec", b"\x48\x81\xec")
PROLOGUES_32 = (b"\x55\x89\xe5", b"\x83\xec", b"\x81\xec")


@dataclass
class Function:
    name: str
    addr: int
    size: int
    ninstr: int = 0
    exported: bool = False
    shingles: Set[int] = field(default_factory=set)
    calls: Set[int] = field(default_factory=set)


@dataclass
class Module:
    path: str
    arch: str
    base: int
    functions: List[Function]
    exports: Dict[int, str]
    imports: Set[str]


@dataclass
class Change:
    kind: str
    name: str
    old_addr: Optional[int]
    new_addr: Optional[int]
    old_size: int
    new_size: int
    old_instr: int
    new_instr: int
    similarity: float
    score: float

    def to_dict(self):
        return {
            "kind": self.kind,
            "name": self.name,
            "old_addr": None if self.old_addr is None else hex(self.old_addr),
            "new_addr": None if self.new_addr is None else hex(self.new_addr),
            "old_size": self.old_size,
            "new_size": self.new_size,
            "old_instr": self.old_instr,
            "new_instr": self.new_instr,
            "similarity": round(self.similarity, 4),
            "score": round(self.score, 2),
        }


def make_shingles(mnemonics, n=3):
    if not mnemonics:
        return set()
    if len(mnemonics) < n:
        return {hash(tuple(mnemonics))}
    return {hash(tuple(mnemonics[i:i + n])) for i in range(len(mnemonics) - n + 1)}


def collect_calls(insns, lo, hi):
    out = set()
    for insn in insns:
        if insn.group(CS_GRP_CALL):
            for op in insn.operands:
                if op.type == X86_OP_IMM and lo <= op.imm < hi:
                    out.add(op.imm)
    return out


def build_functions(data, text_va, md, candidates, exports):
    starts = sorted(candidates)
    start_set = set(starts)
    text_hi = text_va + len(data)
    functions = []
    consumed_until = -1

    for off in starts:
        if off <= consumed_until or off < 0 or off >= len(data):
            continue
        va = text_va + off
        code = data[off:off + MAX_FUNC_BYTES]
        insns = []
        for insn in md.disasm(code, va):
            rel = insn.address - text_va
            if insns and rel in start_set:
                break
            insns.append(insn)
            if insn.mnemonic in ("ret", "retf", "int3", "hlt", "ud2", "jmp"):
                break
            if len(insns) >= MAX_FUNC_INSN:
                break
        if not insns:
            continue

        size = sum(i.size for i in insns)
        consumed_until = max(consumed_until, off + size - 1)

        f = Function(
            name=exports.get(va, "sub_%X" % va),
            addr=va,
            size=size,
            ninstr=len(insns),
            exported=va in exports,
            shingles=make_shingles([i.mnemonic for i in insns]),
            calls=collect_calls(insns, text_va, text_hi),
        )
        functions.append(f)

    return functions


def _sweep_calls(md, data, text_va, text_hi, candidates):
    for insn in md.disasm(data, text_va):
        if insn.group(CS_GRP_CALL):
            for op in insn.operands:
                if op.type == X86_OP_IMM and text_va <= op.imm < text_hi:
                    candidates.add(op.imm - text_va)


def _scan_prologues(data, patterns, candidates):
    for pat in patterns:
        i = data.find(pat)
        while i != -1:
            candidates.add(i)
            i = data.find(pat, i + 1)


def load_pe(path):
    import pefile
    pe = pefile.PE(path, fast_load=False)
    is64 = pe.FILE_HEADER.Machine == 0x8664
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    md.detail = True
    base = pe.OPTIONAL_HEADER.ImageBase

    exports = {}
    try:
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.name:
                exports[sym.address + base] = sym.name.decode(errors="ignore")
    except AttributeError:
        pass

    imports = set()
    try:
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    imports.add(imp.name.decode(errors="ignore"))
    except AttributeError:
        pass

    text = None
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".text":
            text = s
            break
    if text is None:
        text = max(pe.sections, key=lambda s: s.SizeOfRawData)

    data = text.get_data()
    text_va = base + text.VirtualAddress
    text_hi = text_va + len(data)

    candidates = set()
    for va in exports:
        if text_va <= va < text_hi:
            candidates.add(va - text_va)
    _sweep_calls(md, data, text_va, text_hi, candidates)
    _scan_prologues(data, PROLOGUES_64 if is64 else PROLOGUES_32, candidates)

    functions = build_functions(data, text_va, md, candidates, exports)
    return Module(path, "x86-64" if is64 else "x86", base, functions, exports, imports)


def load_elf(path):
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        is64 = elf.elfclass == 64
        md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
        md.detail = True

        text = elf.get_section_by_name(".text")
        if text is None:
            raise SystemExit("[!] no .text section in " + path)
        data = text.data()
        text_va = text["sh_addr"]
        text_hi = text_va + len(data)

        exports = {}
        symtab = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        if symtab:
            for sym in symtab.iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                    exports[sym["st_value"]] = sym.name

        candidates = set()
        for va in exports:
            if text_va <= va < text_hi:
                candidates.add(va - text_va)
        _sweep_calls(md, data, text_va, text_hi, candidates)
        _scan_prologues(data, PROLOGUES_64 if is64 else PROLOGUES_32, candidates)

        functions = build_functions(data, text_va, md, candidates, exports)
        return Module(path, "x86-64" if is64 else "x86", 0, functions, exports, set())


def load_module(path):
    if not os.path.exists(path):
        raise SystemExit("[!] not found: " + path)
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic[:2] == b"MZ":
        return load_pe(path)
    if magic == b"\x7fELF":
        return load_elf(path)
    raise SystemExit("[!] unsupported format: " + path)


def jaccard(a, b):
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a) + len(b) - inter
    return inter / union if union else 0.0


def make_change(of, nf, sim):
    identical = (of.shingles == nf.shingles and of.size == nf.size)
    name = nf.name if nf.exported else of.name
    if identical:
        return Change("identical", name, of.addr, nf.addr, of.size, nf.size,
                      of.ninstr, nf.ninstr, sim, 0.0)
    score = (1.0 - sim) * 100.0 + min(abs(nf.size - of.size) / 8.0, 25.0)
    if nf.exported or of.exported:
        score += 15.0
    return Change("modified", name, of.addr, nf.addr, of.size, nf.size,
                  of.ninstr, nf.ninstr, sim, score)


def match(old, new, min_sim=0.55):
    changes = []
    used_old, used_new = set(), set()

    old_named = {f.name: f for f in old.functions if f.exported}
    new_named = {f.name: f for f in new.functions if f.exported}
    for name, of in old_named.items():
        nf = new_named.get(name)
        if nf is None:
            continue
        used_old.add(of.addr)
        used_new.add(nf.addr)
        changes.append(make_change(of, nf, jaccard(of.shingles, nf.shingles)))

    orest = [f for f in old.functions if f.addr not in used_old]
    nrest = [f for f in new.functions if f.addr not in used_new]

    index = defaultdict(set)
    for nf in nrest:
        for s in nf.shingles:
            index[s].add(nf.addr)
    by_addr = {nf.addr: nf for nf in nrest}

    # collect candidate pairs, then assign globally best-first so a
    # same-size match never loses to a same-shingle match of a different size.
    pairs = []
    for of in orest:
        cand = set()
        for s in of.shingles:
            cand |= index.get(s, set())
        for a in cand:
            nf = by_addr[a]
            if of.ninstr and nf.ninstr:
                ratio = nf.ninstr / of.ninstr
                if ratio < 0.25 or ratio > 4.0:
                    continue
            sim = jaccard(of.shingles, nf.shingles)
            if sim < min_sim:
                continue
            denom = max(1, of.size, nf.size)
            closeness = 1.0 - abs(nf.size - of.size) / denom
            same_addr = 1 if of.addr == nf.addr else 0
            pairs.append((sim, same_addr, closeness, of, nf))

    pairs.sort(key=lambda p: (p[0], p[1], p[2]), reverse=True)
    for sim, _same_addr, _closeness, of, nf in pairs:
        if of.addr in used_old or nf.addr in used_new:
            continue
        used_old.add(of.addr)
        used_new.add(nf.addr)
        changes.append(make_change(of, nf, sim))

    for of in old.functions:
        if of.addr not in used_old:
            changes.append(Change("removed", of.name, of.addr, None, of.size, 0,
                                  of.ninstr, 0, 0.0, 50.0 + min(of.size / 8.0, 25.0)))
    for nf in new.functions:
        if nf.addr not in used_new:
            changes.append(Change("added", nf.name, None, nf.addr, 0, nf.size,
                                  0, nf.ninstr, 0.0, 50.0 + min(nf.size / 8.0, 25.0)))

    return changes


def counts(changes):
    c = {"identical": 0, "modified": 0, "added": 0, "removed": 0}
    for ch in changes:
        c[ch.kind] += 1
    return c


def print_summary(old, new, changes, top=40):
    c = counts(changes)
    print("PatchScope")
    print("  old: %s  (%s, %d funcs, %d exports)" % (old.path, old.arch, len(old.functions), len(old.exports)))
    print("  new: %s  (%s, %d funcs, %d exports)" % (new.path, new.arch, len(new.functions), len(new.exports)))
    print("  identical %d | modified %d | added %d | removed %d"
          % (c["identical"], c["modified"], c["added"], c["removed"]))
    print()
    print("Top %d changes by score:" % top)
    shown = 0
    for ch in sorted(changes, key=lambda x: x.score, reverse=True):
        if ch.kind == "identical":
            continue
        tag = {"modified": "MOD", "added": "NEW", "removed": "GONE"}[ch.kind]
        delta = ch.new_size - ch.old_size
        print("  [%-4s] %-46s sim=%.2f dsize=%+6d score=%5.1f"
              % (tag, ch.name[:46], ch.similarity, delta, ch.score))
        shown += 1
        if shown >= top:
            break


def write_json(path, old, new, changes):
    doc = {
        "tool": "PatchScope",
        "old": {"path": old.path, "arch": old.arch, "functions": len(old.functions)},
        "new": {"path": new.path, "arch": new.arch, "functions": len(new.functions)},
        "counts": counts(changes),
        "changes": [ch.to_dict() for ch in changes],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    print("[*] json  -> " + path)


def write_md(path, old, new, changes):
    c = counts(changes)
    lines = [
        "# PatchScope report", "",
        "- old: `%s` (%s, %d funcs)" % (old.path, old.arch, len(old.functions)),
        "- new: `%s` (%s, %d funcs)" % (new.path, new.arch, len(new.functions)),
        "- identical %d | modified %d | added %d | removed %d"
        % (c["identical"], c["modified"], c["added"], c["removed"]),
        "",
        "| kind | function | old | new | size delta | similarity | score |",
        "|------|----------|-----|-----|-----------|------------|-------|",
    ]
    for ch in sorted(changes, key=lambda x: x.score, reverse=True):
        if ch.kind == "identical":
            continue
        lines.append("| %s | `%s` | %s | %s | %+d | %.2f | %.1f |" % (
            ch.kind, ch.name,
            "-" if ch.old_addr is None else hex(ch.old_addr),
            "-" if ch.new_addr is None else hex(ch.new_addr),
            ch.new_size - ch.old_size, ch.similarity, ch.score))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("[*] md    -> " + path)


def write_html(path, old, new, changes):
    c = counts(changes)
    rows = []
    for ch in sorted(changes, key=lambda x: x.score, reverse=True):
        if ch.kind == "identical":
            continue
        rows.append(
            "<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td>"
            "<td>%+d</td><td>%.2f</td><td>%.1f</td></tr>" % (
                html.escape(ch.kind), html.escape(ch.name),
                "-" if ch.old_addr is None else hex(ch.old_addr),
                "-" if ch.new_addr is None else hex(ch.new_addr),
                ch.new_size - ch.old_size, ch.similarity, ch.score))
    doc = """<!doctype html><html><head><meta charset="utf-8">
<title>PatchScope</title>
<style>
body{font-family:ui-monospace,Consolas,monospace;background:#0e1116;color:#d7dde5;margin:2rem}
h1{font-weight:600;letter-spacing:.5px}
.card{background:#161b22;border:1px solid #2a3240;border-radius:8px;padding:1rem;margin:1rem 0}
table{border-collapse:collapse;width:100%%}
th,td{padding:.4rem .6rem;border-bottom:1px solid #222b36;text-align:left;font-size:13px}
th{color:#8b98a9;font-weight:500}
td code{color:#7ee787}
</style></head><body>
<h1>PatchScope</h1>
<div class="card">
old <b>%s</b> (%s, %d funcs) — new <b>%s</b> (%s, %d funcs)<br>
identical %d | modified %d | added %d | removed %d
</div>
<table>
<thead><tr><th>kind</th><th>function</th><th>old</th><th>new</th>
<th>size delta</th><th>similarity</th><th>score</th></tr></thead>
<tbody>%s</tbody></table>
</body></html>""" % (
        html.escape(old.path), old.arch, len(old.functions),
        html.escape(new.path), new.arch, len(new.functions),
        c["identical"], c["modified"], c["added"], c["removed"],
        "\n".join(rows))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    print("[*] html  -> " + path)


def cmd_diff(args):
    if args.backend != "builtin":
        print("[!] external backend '%s' selected." % args.backend)
        print("    Diaphora : export the IDA database, run diaphora.py, then diff the two exports.")
        print("    BinDiff  : bindiff old.BinExport new.BinExport, then export the results.")
        print("    Feed the resulting function list back here once exported.")
        return 0

    old = load_module(args.old)
    new = load_module(args.new)
    changes = match(old, new, args.min_sim)
    print_summary(old, new, changes, args.top)

    if args.json:
        write_json(args.json, old, new, changes)
    if args.html:
        write_html(args.html, old, new, changes)
    if args.md:
        write_md(args.md, old, new, changes)
    return 0


def main():
    ap = argparse.ArgumentParser(prog="patchscope",
                                 description="function-level patch diff for PE/ELF")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("diff", help="diff two binaries")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--min-sim", type=float, default=0.55,
                   help="minimum Jaccard similarity to pair unnamed functions")
    d.add_argument("--top", type=int, default=40, help="rows in the console summary")
    d.add_argument("--json", help="write JSON report")
    d.add_argument("--html", help="write HTML report")
    d.add_argument("--md", help="write Markdown report")
    d.add_argument("--backend", default="builtin",
                   choices=["builtin", "diaphora", "bindiff"])
    d.set_defaults(func=cmd_diff)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
