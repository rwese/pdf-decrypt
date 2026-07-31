"""Core decryption logic — pure functions, no I/O orchestration."""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import pikepdf

log = logging.getLogger(__name__)


class Status(str, Enum):
    """Outcome of a decrypt attempt."""

    DECRYPTED = "decrypted"  # password matched, wrote unencrypted output
    COPIED = "copied"  # input was not encrypted; copied as-is
    SKIPPED = "skipped"  # output already exists; --overwrite not set
    WRONG_PASSWORD = "wrong_password"  # none of the candidate passwords worked
    FAILED = "failed"  # open/save error (corrupt PDF, I/O, etc.)


@dataclass(frozen=True)
class DecryptResult:
    """Result for a single file."""

    source: Path
    destination: Path | None  # None when nothing was written
    status: Status
    password_used: str | None = None
    error: str | None = None


def collect_pdfs(input_dir: Path, recursive: bool) -> list[Path]:
    """Return PDF files under *input_dir*, sorted for deterministic output.

    Non-recursive returns only direct children. Recursive walks subdirectories.
    Matches both ``.pdf`` and ``.PDF`` (case-insensitive) since macOS file
    systems are typically case-insensitive but Python's glob is not.
    """
    if not input_dir.is_dir():
        raise NotADirectoryError(f"input path is not a directory: {input_dir}")
    iterator = input_dir.rglob("*") if recursive else input_dir.glob("*")
    return sorted(p for p in iterator if p.is_file() and p.suffix.lower() == ".pdf")


def relative_destination(source: Path, input_dir: Path, output_dir: Path) -> Path:
    """Mirror *source*'s path relative to *input_dir* under *output_dir*.

    Both paths are resolved first so symlinks and ``..`` segments cannot be
    used to escape the input tree. Raises ``ValueError`` if *source* is
    not contained within *input_dir*.
    """
    resolved_source = source.resolve()
    resolved_input = input_dir.resolve()
    try:
        rel = resolved_source.relative_to(resolved_input)
    except ValueError as exc:
        raise ValueError(f"source is outside input directory: {source}") from exc
    return output_dir / rel


def _fsync_dir(path: Path) -> None:
    """Best-effort fsync of the directory containing *path*.

    On POSIX this ensures the rename is durable across power loss. Not all
    platforms support directory fsync (notably Windows); failures are
    swallowed so the caller can rely on the rename-on-temp guarantee
    without further error handling.
    """
    try:
        dir_fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass  # platform doesn't support directory fsync
    finally:
        os.close(dir_fd)


def _atomic_write(src_for_open: Path, dst: Path, password: str | None) -> None:
    """Write decrypted bytes to *dst* atomically and durably.

    Writes to a sibling temp file, fsyncs its contents, then renames over
    *dst* and fsyncs the parent directory. The temp+rename sequence
    guarantees concurrent readers never observe a partial file; the
    fsyncs additionally protect against power loss between the rename
    and the metadata being written to disk.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=dst.parent, prefix=f".{dst.name}.", suffix=".tmp"
    )
    os.close(fd)
    try:
        # pikepdf requires None for unencrypted input, str for encrypted
        open_kwargs: dict = {"allow_overwriting_input": False}
        if password is not None:
            open_kwargs["password"] = password
        with pikepdf.open(str(src_for_open), **open_kwargs) as pdf:
            pdf.save(str(tmp_path), encryption=False)
        # fsync the temp file's data before rename.
        with open(tmp_path, "rb") as f:
            os.fsync(f.fileno())
        os.replace(tmp_path, dst)
        # fsync the parent directory so the rename is durable.
        _fsync_dir(dst.parent)
    except Exception:
        # Clean up temp file on any failure
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_path)
        raise


def _atomic_copy(src: Path, dst: Path) -> None:
    """Copy *src* to *dst* atomically and durably.

    Same failure semantics as :func:`_atomic_write`: a partial destination
    can never be observed by readers, even on a mid-copy crash or a power
    loss between the rename and the metadata write.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=dst.parent, prefix=f".{dst.name}.", suffix=".tmp"
    )
    os.close(fd)
    try:
        shutil.copy2(src, tmp_path)
        with open(tmp_path, "rb") as f:
            os.fsync(f.fileno())
        os.replace(tmp_path, dst)
        _fsync_dir(dst.parent)
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_path)
        raise


def decrypt_one(
    source: Path,
    destination: Path,
    passwords: list[str],
    overwrite: bool = False,
    in_place: bool = False,
    dry_run: bool = False,
) -> DecryptResult:
    """Try each password in order; write decrypted (or copied) output.

    When *in_place* is True, *destination* is ignored and the decrypted
    bytes are written atomically over *source* (temp file + rename). The
    caller is responsible for ensuring this is what they want.

    When *dry_run* is True, no files are written; the function still opens
    the PDF and tries each candidate password (cheap, no save) so callers
    get an accurate status preview.

    Strategy:
    1. If destination exists and not overwrite (and not in-place) → SKIPPED.
    2. Try opening without a password. Two outcomes:
       a. pikepdf.open succeeds and pdf.is_encrypted is False → COPIED.
       b. pikepdf.open succeeds and pdf.is_encrypted is True → empty
          user password; re-save without encryption → DECRYPTED.
       c. pikepdf.open raises PasswordError → non-empty user password;
          fall through to the candidate list.
       d. Other exception → FAILED.
    3. Try each candidate password in order. First match → DECRYPTED.
    4. If no password matches → WRONG_PASSWORD.
    """
    if not in_place and destination.exists() and not overwrite:
        return DecryptResult(source=source, destination=None, status=Status.SKIPPED)

    # When in-place, write target is the source itself.
    write_target = source if in_place else destination

    # Step 1: password-less open. Detect unencrypted / empty-user-password PDFs.
    # We must close the pikepdf handle before re-opening the source for an
    # atomic write — re-opening while the read handle is still open can fail
    # on Windows due to file-sharing rules, and is wasteful elsewhere.
    empty_user_password = False
    is_unencrypted = False
    try:
        with pikepdf.open(str(source)) as pdf:
            if pdf.is_encrypted:
                empty_user_password = True
            else:
                is_unencrypted = True
    except pikepdf.PasswordError:
        pass
    except Exception as exc:  # corrupt file, I/O, etc.
        return DecryptResult(
            source=source,
            destination=None,
            status=Status.FAILED,
            error=f"{type(exc).__name__}: {exc}",
        )

    # Step 2a: not encrypted — copy verbatim (atomically).
    if is_unencrypted:
        if in_place or dry_run:
            # Nothing to write: in-place target is already unencrypted,
            # dry-run writes nothing by definition. Per DecryptResult
            # contract, destination is None when nothing was written.
            return DecryptResult(
                source=source,
                destination=None,
                status=Status.COPIED,
            )
        try:
            _atomic_copy(source, write_target)
        except Exception as exc:
            return DecryptResult(
                source=source,
                destination=None,
                status=Status.FAILED,
                error=f"{type(exc).__name__}: {exc}",
            )
        return DecryptResult(
            source=source,
            destination=write_target,
            status=Status.COPIED,
        )

    # Step 2b: empty user password — re-save without encryption.
    # Handle is closed at this point; safe to rename over source in_place.
    if empty_user_password:
        if dry_run:
            return DecryptResult(
                source=source,
                destination=None,
                status=Status.DECRYPTED,
                password_used="",
            )
        try:
            _atomic_write(source, write_target, "")
        except Exception as exc:
            return DecryptResult(
                source=source,
                destination=None,
                status=Status.FAILED,
                error=f"{type(exc).__name__}: {exc}",
            )
        return DecryptResult(
            source=source,
            destination=write_target,
            status=Status.DECRYPTED,
            password_used="",
        )

    # Step 3: try each candidate password.
    last_exc: Exception | None = None
    for pw in passwords:
        try:
            if dry_run:
                # Verify the password without writing.
                with pikepdf.open(str(source), password=pw):
                    pass
                return DecryptResult(
                    source=source,
                    destination=None,
                    status=Status.DECRYPTED,
                    password_used=pw,
                )
            _atomic_write(source, write_target, pw)
            return DecryptResult(
                source=source,
                destination=write_target,
                status=Status.DECRYPTED,
                password_used=pw,
            )
        except pikepdf.PasswordError as exc:
            last_exc = exc
            log.debug("password mismatch for %s", source)
            continue
        except Exception as exc:
            return DecryptResult(
                source=source,
                destination=None,
                status=Status.FAILED,
                error=f"{type(exc).__name__}: {exc}",
            )

    return DecryptResult(
        source=source,
        destination=None,
        status=Status.WRONG_PASSWORD,
        error=f"none of {len(passwords)} candidate password(s) matched"
        if last_exc is None
        else f"{type(last_exc).__name__}: {last_exc}",
    )


def load_passwords_from_file(path: Path) -> list[str]:
    """Read candidate passwords from *path*, one per line.

    Skips blank lines and strips surrounding whitespace. Lines starting with
    '#' are treated as comments. Passwords are returned in file order.
    """
    if not path.is_file():
        raise FileNotFoundError(f"password file not found: {path}")
    passwords: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        passwords.append(line)
    return passwords


@dataclass
class BulkReport:
    """Aggregate result of a bulk run, bucketed by outcome.

    Use :meth:`add` to classify a result; consumers should not append
    directly to the bucket lists.
    """

    succeeded: list[DecryptResult] = field(default_factory=list)
    skipped: list[DecryptResult] = field(default_factory=list)
    wrong_password: list[DecryptResult] = field(default_factory=list)
    failed: list[DecryptResult] = field(default_factory=list)

    def add(self, result: DecryptResult) -> None:
        """Classify *result* into the appropriate bucket."""
        if result.status in (Status.DECRYPTED, Status.COPIED):
            self.succeeded.append(result)
        elif result.status == Status.SKIPPED:
            self.skipped.append(result)
        elif result.status == Status.WRONG_PASSWORD:
            self.wrong_password.append(result)
        else:
            self.failed.append(result)

    @property
    def total(self) -> int:
        return (
            len(self.succeeded)
            + len(self.skipped)
            + len(self.wrong_password)
            + len(self.failed)
        )
