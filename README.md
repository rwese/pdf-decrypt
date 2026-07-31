# pdf-decrypt

Bulk-remove passwords from PDFs by trying a list of candidate passwords.
Useful when you have a small set of passwords you actually know but can't
remember which file uses which one.

Built on [pikepdf](https://github.com/pikepdf/pikepdf) (a Python binding
for [qpdf](https://github.com/qpdf/qpdf)), so it preserves PDF structure
— forms, annotations, attachments, metadata — rather than re-rendering
pages like `pdftocairo` would.

## Install

```sh
uv sync --extra dev
```

This installs pikepdf and the test dependencies (including `ruff`) into
`.venv/`.

## Use

```sh
# Single file (positional) — output auto-derived as foo.decrypted.pdf
uv run pdf-decrypt encrypted.pdf -p 'first-guess'
uv run pdf-decrypt encrypted.pdf -o /tmp/decrypted.pdf -p 'first-guess'
uv run pdf-decrypt encrypted.pdf --in-place -p 'first-guess'

# Multiple files as positional args — each auto-derived
uv run pdf-decrypt a.pdf b.pdf c.pdf -p 'first-guess'

# List of files from stdin (the `find ... | pdf-decrypt` workflow)
find . -name '*.pdf' -print0 | xargs -0 uv run pdf-decrypt -p 'pw'
find . -name '*.pdf' | uv run pdf-decrypt --files-from - -p 'pw'
uv run pdf-decrypt --files-from list.txt -p 'pw'

# Directory (bulk) — original behaviour, unchanged
uv run pdf-decrypt -i ./encrypted/ -o ./decrypted/ \
    -p 'first-guess' -p 'second-guess'

# In-place mode (overwrite each input atomically; --output-dir forbidden)
uv run pdf-decrypt -i ./encrypted/ --in-place -p 'first-guess'

# Passwords from a file (recommended — keeps them out of shell history)
echo 'first-guess
second-guess
# lines starting with # are comments
third-guess' > passwords.txt
uv run pdf-decrypt -i ./encrypted/ -o ./decrypted/ \
    --password-file passwords.txt
```

By default:

- **Single-file mode** (positional FILE, `--files-from`, or both): each
  input gets an auto-derived `*.decrypted.pdf` next to itself. Pass
  `-o <dir>/` to send all outputs to a directory instead, or `--in-place`
  to overwrite the source.
- **Directory mode** (`-i DIR`): subdirectories are mirrored under
  `-o DIR`. Output files that already exist are **skipped** (use
  `--overwrite` to replace them).
- Unencrypted PDFs are copied as-is (no error).
- Decryption runs in parallel — default `nproc - 1` workers; override
  with `-j N`.
- **`--in-place`** replaces each input PDF atomically (temp file +
  rename); original bytes are overwritten.

`--help` shows every option.

## Exit codes

| code | meaning |
| ---- | ------- |
| 0    | every PDF was decrypted, copied, or skipped |
| 1    | at least one PDF failed (wrong password or other error) |
| 2    | invocation error (missing dir, no passwords, …) |

## Develop

```sh
just sync        # uv sync --extra dev
just test        # 32 pytest cases
just lint        # ruff check
just format      # ruff format (auto-fix)
just ci          # lint + format-check + test
just smoke-run   # build ./smoke-inputs and run end-to-end
just clean       # remove build / venv / smoke artefacts
```

## Why pikepdf, not Ghostscript / pdftk / pdftocairo?

| Tool            | AES-256 | Lossless? | Verdict |
| --------------- | ------- | --------- | ------- |
| **pikepdf**     | yes     | yes       | Used here |
| qpdf (CLI)      | yes     | yes       | Same engine; install via `brew install qpdf` |
| pdftk / pdftk-java | no (R=4 only) | mostly | Avoid for unknown inputs |
| mutool clean    | yes     | mostly    | Password must be on command line |
| Ghostscript     | yes     | **no**    | Re-renders pages; loses forms/annotations/metadata |
| pdftocairo      | yes     | **no**    | Same — produces a new PDF via rasterisation |

## Notes

- Digital signatures on input PDFs are invalidated by the rewrite —
  this is a pikepdf/qpdf limitation, not a bug here.
- A failed decrypt leaves **no partial output** (atomic temp-file +
  rename).
