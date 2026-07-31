"""Generate a smoke-test directory of mixed encrypted/unencrypted PDFs.

Run: uv run python scripts/make_smoke_inputs.py <dir>
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path

import pikepdf


def _make_pdf(path: Path, encryption: pikepdf.Encryption | None) -> None:
    """Create a minimal one-page PDF, cleaning up partial files on save failure.

    Only ``pdf.save`` can leave a partial file on disk, so the cleanup guard
    is scoped to that call. Construction-time errors (e.g. typos in the
    page dictionary) should propagate untouched so the real line that
    broke is visible in the traceback.
    """
    with pikepdf.Pdf.new() as pdf:
        page = pikepdf.Page(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Page,
                MediaBox=[0, 0, 612, 792],
                Resources=pikepdf.Dictionary(
                    Font=pikepdf.Dictionary(
                        F1=pikepdf.Dictionary(
                            Type=pikepdf.Name.Font,
                            Subtype=pikepdf.Name.Type1,
                            BaseFont=pikepdf.Name.Helvetica,
                        )
                    )
                ),
                Contents=pikepdf.Stream(pdf, b"BT /F1 12 Tf 72 720 Td (Hi) Tj ET"),
            )
        )
        pdf.pages.append(page)
        try:
            pdf.save(str(path), encryption=encryption)
        except (pikepdf.PasswordError, OSError):
            # Save failed before completing: remove any partial file so a
            # subsequent run starts from a clean slate.
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)
            raise


def _safe_rel(path: Path, root: Path) -> Path:
    """Display path relative to *root*, or fall back to the absolute path."""
    try:
        return path.relative_to(root)
    except ValueError:
        return path


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    sub = out / "subdir"
    sub.mkdir(exist_ok=True)

    cases = [
        (out / "alpha.pdf", "alpha-owner", "alpha-user", True),  # AES-256 (R=6)
        (sub / "beta.pdf", "beta-owner", "beta-user", False),  # AES-128 (R=4 + aes)
        (out / "plain.pdf", None, None, False),  # unencrypted
        (sub / "gamma.pdf", "gamma-owner", "gamma-user", True),  # AES-256 (R=6), nested
    ]
    for path, owner, user, aes256 in cases:
        if owner is None:
            _make_pdf(path, None)
            print(f"plain  → {_safe_rel(path, out)}")
        else:
            _make_pdf(
                path,
                pikepdf.Encryption(
                    owner=owner,
                    user=user,
                    R=6 if aes256 else 4,
                    aes=True,  # R=4 + aes=True → AES-128; R=6 + aes=True → AES-256
                ),
            )
            algo = "AES-256" if aes256 else "AES-128"
            print(f"enc({algo}) → {_safe_rel(path, out)} (user={user!r})")


if __name__ == "__main__":
    raw = sys.argv[1] if len(sys.argv) > 1 else "./smoke-inputs"
    # Expand leading ~ to the user's home (otherwise ~/foo becomes ./~/foo).
    target = Path(os.path.expanduser(raw))
    main(target.resolve())
