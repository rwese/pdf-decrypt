"""Command-line interface for pdf-decrypt."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from pdf_decrypt import __version__
from pdf_decrypt.core import (
    BulkReport,
    DecryptResult,
    Status,
    collect_pdfs,
    decrypt_one,
    load_passwords_from_file,
    relative_destination,
)


def _positive_int(s: str) -> int:
    """argparse type for integers >= 1."""
    try:
        n = int(s)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer, got {s!r}") from exc
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pdf-decrypt",
        description=(
            "Bulk-remove passwords from PDFs you own or are explicitly "
            "authorized to recover, by trying a list of candidate passwords. "
            "Operates in either file mode (one or more positional FILE "
            "arguments, or --files-from) or directory mode (-i/--input-dir). "
            "Output mirrors the input layout unless --in-place is given."
        ),
    )
    p.add_argument(
        "file",
        nargs="*",
        type=Path,
        default=None,
        help=(
            "one or more encrypted PDFs to decrypt (file mode). Output is "
            "auto-derived as <name>.decrypted.pdf next to each input unless "
            "-o is given or --in-place is set. Mutually exclusive with "
            "-i/--input-dir and --files-from."
        ),
    )
    p.add_argument(
        "-i",
        "--input-dir",
        type=Path,
        default=None,
        help=(
            "directory containing encrypted PDFs (directory mode). Mutually "
            "exclusive with FILE and --files-from."
        ),
    )
    p.add_argument(
        "--files-from",
        type=Path,
        default=None,
        metavar="FILE",
        help=(
            "read input file paths from FILE, one per line ('-' for stdin). "
            "Use this for very long lists from `find ... -print0` piped via "
            "`xargs -0` or for shell-driven file selection. Mutually "
            "exclusive with FILE and -i/--input-dir."
        ),
    )
    p.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=None,
        help=(
            "output location. In directory mode, this is the output directory "
            "(created if missing). In file mode with a single input, this is "
            "the output file path. In file mode with multiple inputs, this "
            "must be a directory (or --in-place). Required unless --in-place "
            "is set or every input auto-derives to an existing path."
        ),
    )
    pw = p.add_argument_group("passwords (provide at least one)")
    pw.add_argument(
        "-p",
        "--password",
        action="append",
        default=[],
        metavar="PASS",
        help="candidate password; repeat for multiple (tried in order)",
    )
    pw.add_argument(
        "--password-file",
        type=Path,
        action="append",
        default=[],
        metavar="FILE",
        help=(
            "file with one password per line (use multiple times to combine). "
            "Lines starting with '#' are comments. Reading avoids putting "
            "passwords on the command line / in shell history."
        ),
    )
    run = p.add_argument_group("run options")
    run.add_argument(
        "-j",
        "--jobs",
        type=_positive_int,
        default=max(1, (os.cpu_count() or 2) - 1),
        help="parallel workers, must be >= 1 (default: nproc - 1)",
    )
    run.add_argument(
        "--no-recursive",
        action="store_true",
        help=(
            "do not descend into subdirectories of --input-dir. Ignored in "
            "single-file mode."
        ),
    )
    run.add_argument(
        "--overwrite",
        action="store_true",
        help="overwrite an existing output file (single-file mode) or files in the output directory",
    )
    run.add_argument(
        "--in-place",
        action="store_true",
        help=(
            "overwrite the input in place after decrypting (atomic temp + "
            "rename). When set, -o/--output-dir must not be given. Originals "
            "are irreversibly replaced."
        ),
    )
    run.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "preview what would happen without writing any files. Each file "
            "is opened with each candidate password to compute an accurate "
            "outcome; only disk writes are skipped."
        ),
    )
    run.add_argument(
        "--quiet",
        action="store_true",
        help="suppress per-file progress output",
    )
    run.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="logging verbosity (default: WARNING)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _gather_passwords(args: argparse.Namespace) -> list[str]:
    """Read passwords from --password and --password-file.

    An empty list is valid: the core logic will try the password-less
    open and report any unencrypted PDFs as COPIED. Any file that is
    encrypted with a non-empty password will end up WRONG_PASSWORD
    (non-fatal). Other I/O errors (permission, encoding) propagate as
    ``OSError``.
    """
    passwords: list[str] = list(args.password)
    for path in args.password_file:
        passwords.extend(load_passwords_from_file(path))
    return passwords


def _relpath(p: Path, root: Path) -> str:
    """Best-effort relative path for display."""
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def _print_result(result: DecryptResult, input_dir: Path, quiet: bool) -> None:
    if quiet:
        return
    rel = _relpath(result.source, input_dir)
    if result.status == Status.DECRYPTED:
        suffix = f" (password={result.password_used!r})" if result.password_used else ""
        print(f"  ✓ {rel}  (decrypted{suffix})")
    elif result.status == Status.COPIED:
        print(f"  ✓ {rel}  (already unencrypted, copied)")
    elif result.status == Status.SKIPPED:
        print(f"  - {rel}  (skipped: output exists)")
    elif result.status == Status.WRONG_PASSWORD:
        print(f"  ? {rel}  (no matching password)", file=sys.stderr)
    else:
        print(f"  ✗ {rel}  ({result.status.value}: {result.error})", file=sys.stderr)


def _auto_derive_output(source: Path) -> Path:
    """Derive a default single-file output path from the input.

    Inserts ``.decrypted`` before the last suffix. ``foo.pdf`` →
    ``foo.decrypted.pdf``; ``foo.tar.gz`` → ``foo.tar.decrypted.gz``;
    ``foo`` → ``foo.decrypted``.
    """
    if source.suffix:
        return source.with_name(f"{source.stem}.decrypted{source.suffix}")
    return source.with_name(f"{source.name}.decrypted")


def _read_files_from(path: Path) -> list[Path]:
    """Read input file paths from *path* (one per line, blank lines skipped).

    Use ``Path("-")`` to read from stdin. Lines starting with ``#`` are
    treated as comments. Each non-blank, non-comment line is interpreted
    as a path (no glob expansion; the shell did that already).
    """
    if str(path) == "-":
        # Read all of stdin in one go to avoid the type/encoding dance.
        data: str = sys.stdin.read()
    else:
        data = path.read_text(encoding="utf-8")
    files: list[Path] = []
    for raw in data.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        files.append(Path(line))
    return files


def _run_worker(
    args_tuple: tuple[str, str, list[str], bool, bool, bool],
) -> DecryptResult:
    """Top-level worker for ProcessPoolExecutor (must be picklable)."""
    src_str, dst_str, passwords, overwrite, in_place, dry_run = args_tuple
    return decrypt_one(
        Path(src_str),
        Path(dst_str),
        passwords,
        overwrite=overwrite,
        in_place=in_place,
        dry_run=dry_run,
    )


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(levelname)s %(name)s: %(message)s",
    )

    # ---- Mode selection (file vs directory) ----
    has_positional = bool(args.file)
    has_input_dir = args.input_dir is not None
    has_files_from = args.files_from is not None

    sources_of_input: list[str] = [
        name
        for name, present in (
            ("FILE", has_positional),
            ("-i/--input-dir", has_input_dir),
            ("--files-from", has_files_from),
        )
        if present
    ]
    if len(sources_of_input) > 1:
        print(
            f"error: provide one of FILE, -i/--input-dir, or --files-from "
            f"(got: {', '.join(sources_of_input)})",
            file=sys.stderr,
        )
        return 2
    if not sources_of_input:
        print(
            "error: provide FILE (one or more), -i/--input-dir, or --files-from",
            file=sys.stderr,
        )
        return 2

    file_mode = has_positional or has_files_from
    in_place: bool = args.in_place

    # ---- Resolve input paths ----
    input_files: list[Path]
    if file_mode:
        try:
            if has_files_from:
                input_files = _read_files_from(args.files_from)
            else:
                input_files = list(args.file)
        except (OSError, UnicodeDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not input_files:
            print("error: no input files", file=sys.stderr)
            return 2
        # Resolve and validate each path
        resolved: list[Path] = []
        for p in input_files:
            try:
                rp = p.resolve()
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            if not rp.is_file():
                print(f"error: not a file: {rp}", file=sys.stderr)
                return 2
            resolved.append(rp)
        input_files = resolved
    else:
        try:
            input_dir_resolved = args.input_dir.resolve()
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not input_dir_resolved.is_dir():
            print(
                f"error: not a directory: {input_dir_resolved} "
                "(use FILE or --files-from for file mode)",
                file=sys.stderr,
            )
            return 2

    # ---- Resolve output ----
    output_dir: Path | None = None
    if in_place:
        if args.output_dir is not None:
            print(
                "error: --in-place and -o/--output-dir are mutually exclusive",
                file=sys.stderr,
            )
            return 2
    else:
        if args.output_dir is not None:
            try:
                output_dir = args.output_dir.resolve()
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

    if file_mode and not in_place:
        # Decide once whether output_dir is a file path or a directory.
        # An existing file is a file path; a non-existent path with a
        # filename-shaped suffix is a file path; everything else is a
        # directory. The decision is sticky: subsequent code uses
        # `output_dir_is_dir` rather than re-checking existence.
        output_dir_is_dir: bool | None = None
        if output_dir is not None:
            if output_dir.exists() and output_dir.is_file():
                output_dir_is_dir = False
            elif output_dir.exists() and output_dir.is_dir():
                output_dir_is_dir = True
            elif not output_dir.exists() and output_dir.suffix:
                # Filename-shaped: treat as a file path. This applies
                # even with multiple inputs, so we can error out below.
                output_dir_is_dir = False
            else:
                # Non-existent without a clear filename shape: directory.
                output_dir_is_dir = True

            if output_dir_is_dir is False and len(input_files) > 1:
                print(
                    f"error: -o/--output-dir ({output_dir}) looks like a "
                    f"file path but {len(input_files)} inputs were "
                    "given; use a directory for -o with multiple inputs",
                    file=sys.stderr,
                )
                return 2
            if output_dir_is_dir is False and output_dir == input_files[0]:
                print(
                    "error: input and output are the same path; use "
                    "--in-place to overwrite the source",
                    file=sys.stderr,
                )
                return 2
        # else: output_dir is None; per-file auto-derive will be computed below.

    if not file_mode and not in_place:
        # Directory mode: output_dir is required.
        if output_dir is None:
            print(
                "error: -o/--output-dir is required (or pass --in-place)",
                file=sys.stderr,
            )
            return 2
        if output_dir == input_dir_resolved:
            print(
                "error: --input-dir and --output-dir must differ",
                file=sys.stderr,
            )
            return 2

    # ---- Passwords ----
    try:
        passwords = _gather_passwords(args)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # ---- Source collection ----
    if file_mode:
        sources: list[Path] = input_files
    else:
        try:
            sources = collect_pdfs(input_dir_resolved, recursive=not args.no_recursive)
        except (NotADirectoryError, FileNotFoundError, PermissionError) as exc:
            # NotADirectoryError: path is a file, not a directory
            # FileNotFoundError: input dir does not exist
            # PermissionError: input dir not readable
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if not args.quiet:
        if file_mode:
            print(f"input:     {len(sources)} file(s)")
        else:
            print(f"input:     {input_dir_resolved}")
        if in_place:
            print("mode:      in-place (each input replaced atomically)")
        else:
            print(
                f"output:    {output_dir if output_dir else '<auto-derived per file>'}"
            )
        print(f"passwords: {len(passwords)} candidate(s)")
        print(f"jobs:      {args.jobs}")
        print(f"dry-run:   {args.dry_run}")
        print(f"found {len(sources)} PDF(s)")
        print()

    if not sources:
        if not args.quiet:
            print("no PDFs found")
        return 0

    # ---- Build (source, destination) pairs ----
    if file_mode:
        pairs: list[tuple[Path, Path]] = []
        for src in sources:
            if in_place:
                dst = src
            elif output_dir is None:
                # Per-file auto-derive: foo.pdf → foo.decrypted.pdf
                dst = _auto_derive_output(src)
            elif output_dir_is_dir:
                # output_dir is a (to-be-created) directory: each file
                # goes under it with the same basename as the source.
                dst = output_dir / src.name
            else:
                # output_dir is a single-file target.
                dst = output_dir
            pairs.append((src, dst))
    else:
        # Directory mode: mirror the input tree under output_dir (or input_dir
        # itself for in-place).
        effective_output_dir = input_dir_resolved if in_place else output_dir
        assert effective_output_dir is not None
        pairs = [
            (src, relative_destination(src, input_dir_resolved, effective_output_dir))
            for src in sources
        ]

    report = BulkReport()

    if args.dry_run:
        # Drive through the real classifier so the preview is honest.
        for src, dst in pairs:
            preview = decrypt_one(
                src,
                dst,
                passwords,
                overwrite=args.overwrite,
                in_place=in_place,
                dry_run=True,
            )
            # In file mode, display each file as its basename.
            display_root = src.parent if file_mode else input_dir_resolved
            _print_result(preview, display_root, args.quiet)
        return 0

    # Create output dir once for the directory-output case. For file mode,
    # only create a directory if we decided output_dir is a directory;
    # a file-path output is created atomically by _atomic_write below.
    if (
        not file_mode
        and not in_place
        and output_dir is not None
        or (file_mode and not in_place and output_dir is not None and output_dir_is_dir)
    ):
        output_dir.mkdir(parents=True, exist_ok=True)

    jobs_serialized = [
        (str(src), str(dst), passwords, args.overwrite, in_place, False)
        for src, dst in pairs
    ]

    # Iterate in submission order so per-file output correlates with the
    # input layout. Workers still run in parallel; we just drain results
    # deterministically.
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(_run_worker, j) for j in jobs_serialized]
        for fut, job in zip(futures, jobs_serialized, strict=True):
            try:
                result = fut.result()
            except Exception as exc:  # pragma: no cover - defensive
                src_str = job[0]
                result = DecryptResult(
                    source=Path(src_str),
                    destination=None,
                    status=Status.FAILED,
                    error=f"{type(exc).__name__}: {exc}",
                )
            report.add(result)
            src_path = Path(job[0])
            display_root = src_path.parent if file_mode else input_dir_resolved
            _print_result(result, display_root, args.quiet)

    if not args.quiet:
        print()
        print(
            f"summary: {len(report.succeeded)} decrypted, "
            f"{len(report.skipped)} skipped, "
            f"{len(report.wrong_password)} no-match, "
            f"{len(report.failed)} failed "
            f"(of {report.total} total)"
        )

    # Wrong-password is a normal outcome when the candidate list is
    # incomplete; only true I/O / processing failures should exit non-zero.
    return 0 if not report.failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
