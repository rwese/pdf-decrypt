# pdf-decrypt

Bulk-remove passwords from PDFs using a candidate-password list. Built on
[pikepdf](https://github.com/pikepdf/pikepdf) (a Python binding for
[qpdf](https://github.com/qpdf/qpdf)), which preserves PDF structure and
metadata far better than page-rendering alternatives.

## When to use

- You have a small set of passwords you actually know, and you don't
  remember which one applies to which file.
- You want decrypted copies in a separate directory (default), or
  overwrite originals with `--overwrite`.
- AES-128 and AES-256 PDFs are both supported.

## Project layout

```
.
├── src/pdf_decrypt/
│   ├── __init__.py
│   ├── __main__.py     # `python -m pdf_decrypt`
│   ├── cli.py          # argparse + parallel orchestration
│   └── core.py         # pure decryption logic (no I/O orchestration)
├── scripts/
│   └── make_smoke_inputs.py
├── tests/
│   ├── conftest.py     # encrypted-PDF fixtures
│   ├── test_core.py
│   └── test_cli.py
├── justfile
├── pyproject.toml
└── README.md
```

## Commands

```sh
just sync        # uv sync --extra dev (installs pikepdf, pytest, ruff)
just test        # 32 pytest cases
just lint        # ruff check src tests
just format      # ruff format (auto-fix)
just ci          # lint + format-check + test
just smoke-run   # build smoke inputs and run end-to-end
just clean       # remove build/venv/smoke artefacts
```

## Design notes

- **Three input modes, mutually exclusive**:
  - Positional `FILE [FILE ...]` (1+ files, each handled individually).
  - `--files-from PATH` (one path per line; `-` for stdin — the
    `find ... | pdf-decrypt` workflow).
  - `-i / --input-dir DIR` (bulk directory walk; mirrors tree).
  Mixing any two is an error.
- **Output resolution** (file mode, in order of preference):
  1. `--in-place` → each source atomically overwrites itself.
  2. `-o <file>` → exact file path; only valid with 1 input.
  3. `-o <dir>/` → per-file basename written under the directory.
  4. No `-o` → auto-derived `<stem>.decrypted<suffix>` next to the input.
- **Atomic writes**: every output is written to a sibling temp file, then
  renamed into place with `os.replace`. A failed decrypt leaves no partial
  output behind. Works the same for `--in-place` mode (temp file in the
  source's directory, then renamed over the source).
- **Password list**: passwords are tried in the order given. The first
  match wins.
- **Unencrypted PDFs** are copied as-is — no error, no rewriting.
- **Existing outputs** are skipped unless `--overwrite` is given.
- **Parallel**: `ProcessPoolExecutor` with `-j N` workers (default: CPU-1).
  pikepdf is C++-heavy, so process pools beat thread pools here.
- **Exit codes**: `0` = all good, `1` = at least one file failed,
  `2` = invocation error (bad args, missing files, …).
- **No PDF re-rendering**: the decrypted output preserves forms,
  annotations, attachments, and metadata.
- **Digital signatures are invalidated** by the rewrite. This is a
  pikepdf/qpdf limitation, not a bug in this tool.

## Adding a new test

Tests use the `make_pdf` fixture from `tests/conftest.py`:

```python
def test_x(make_pdf, tmp_path):
    src = make_pdf("doc.pdf", owner="opw", user="upw", aes256=True)
    ...
```

`aes256=False` selects R=4 (AES-128) to exercise the legacy path.
