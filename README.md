# PatchScope

Function-level patch diff for PE / ELF binaries. Point it at two versions and it tells you which functions changed, how much, and which ones to look at first.

## Install

```bash
pip install -r requirements.txt
```

`capstone` is required. `pefile` is required for PE, `pyelftools` for ELF.

## Usage

```bash
python patchscope.py diff old.dll new.dll
python patchscope.py diff old.dll new.dll --html report.html --json report.json --md report.md
```

Options:

| flag | meaning |
|------|---------|
| `--min-sim` | Jaccard threshold for pairing unnamed functions (default `0.55`) |
| `--top` | rows in the console summary |
| `--json` / `--html` / `--md` | report outputs |
| `--backend` | `builtin` (default), or external `diaphora` / `bindiff` |

## How it works

1. **Load** — parse PE (pefile) or ELF (pyelftools), grab `.text`, exports, imports.
2. **Discover** — candidate function starts = exports + direct call targets + prologue signatures (`push rbp; mov rbp,rsp`, `sub rsp, imm`). Disassemble forward to `ret` / `int3` / `jmp` / next known start.
3. **Fingerprint** — each function becomes a set of mnemonic 3-gram hashes.
4. **Match** — exported functions pair by name; the rest pair by best Jaccard over an inverted shingle index, with an instruction-count ratio filter.
5. **Score** — `(1 - similarity) * 100 + size delta + exported bonus`. Higher = more interesting.
6. **Report** — console, JSON, Markdown, HTML.

## Demo

`demo/` has two tiny DLLs' source (`v1.c`, `v2.c`) with a changed bounds check, and prebuilt `v1.dll` / `v2.dll` (clang/llvm-mingw). Rebuild on Windows with MSVC:

```bat
cd demo
build.bat
cd ..
python patchscope.py diff demo\v1.dll demo\v2.dll
```

Verified output on this machine:

```
identical 52 | modified 2 | added 1 | removed 0
[MOD ] checksum       sim=0.40 dsize=+7  score=75.9
[NEW ] newly_added    sim=0.00 dsize=+5  score=50.6
[MOD ] parse_header   sim=0.80 dsize=+11 score=36.4
```

Self-diff sanity check (`version.dll` vs itself) reports `identical 82 | modified 0`.

## Limits / next steps

- Stripped binaries without exports rely on the prologue + call-target heuristic; coverage is good but not perfect.
- No PDB ingestion yet. Add `llvm-pdbutil` or `dia2dump` to feed real symbol names for MSVC internals.
- External backends: run Diaphora / BinDiff, export the function list, then merge into the JSON schema.

## Files

| file | role |
|------|------|
| `patchscope.py` | the pipeline |
| `requirements.txt` | deps |
| `demo/v1.c`, `demo/v2.c`, `demo/build.bat` | test pair |
