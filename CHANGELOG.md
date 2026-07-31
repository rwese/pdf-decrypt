# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-01-01

### Added
- Initial release.
- `pdf-decrypt` CLI for bulk password removal using a candidate-password list.
- Three input modes: positional files, `--files-from`, `-i/--input-dir`.
- Four output-resolution modes: `--in-place`, `-o <file>`, `-o <dir>/`, auto-derived sibling.
- Parallel decryption via `ProcessPoolExecutor` (`-j N`, default `nproc - 1`).
- Atomic writes (sibling temp file + `os.replace`) for both new outputs and `--in-place`.
- Unencrypted PDFs are copied as-is; existing outputs skipped unless `--overwrite`.
- Exit codes: `0` all-good, `1` partial failure, `2` invocation error.
- `just`-driven workflow: `sync`, `test`, `lint`, `format`, `ci`, `smoke-setup`, `smoke-run`, `smoke-run-in-place`, `clean`.
- Coverage gate (`fail_under = 85`) and ruff lint/format on `src tests`.

[Unreleased]: https://github.com/rwese/pdf-decrypt/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rwese/pdf-decrypt/releases/tag/v0.1.0

<!--
Release-link footnotes are added once the corresponding git tag exists.
Until then, the URLs above are placeholders that GitHub will 404 on but
will resolve correctly after `git tag v0.1.0 && git push --tags`.
-->
