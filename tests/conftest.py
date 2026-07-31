"""Pytest fixtures: in-memory encrypted and unencrypted PDFs."""

from __future__ import annotations

import contextlib
from pathlib import Path

import pikepdf
import pytest


def _make_pdf(path: Path, encryption: pikepdf.Encryption | None) -> Path:
    """Create a minimal one-page PDF (encrypted if *encryption* is given).

    Removes any partial file on save failure so test runs start from a
    clean slate. The cleanup is itself guarded so that a failure to remove
    the partial file cannot mask the original error.
    """
    try:
        with pikepdf.Pdf.new() as pdf:
            page = pikepdf.Page(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Page,
                    MediaBox=[0, 0, 612, 792],
                    Resources=pikepdf.Dictionary(),
                    Contents=pikepdf.Stream(
                        pdf,
                        b"BT /F1 12 Tf 72 720 Td (Hello, world.) Tj ET",
                    ),
                )
            )
            pdf.pages.append(page)
            # encryption is optional; pikepdf writes unencrypted when None
            pdf.save(str(path), encryption=encryption)
    except Exception:
        # Cleanup must not mask the original save error.
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)
        raise
    return path


@pytest.fixture
def make_pdf(tmp_path: Path):
    """Factory: write a PDF (optionally encrypted) and return its path.

    The file is written to *tmp_path* (or *target_dir* if given) with a
    numeric prefix so ordering is deterministic across test cases.

    Encryption algorithms exercised by the *aes256* flag:

        aes256=True  → R=6 + aes=True  → AES-256 (current spec)
        aes256=False → R=4 + aes=True  → AES-128 (legacy R=4 crypt filter)
    """
    counter = {"n": 0}

    def _factory(
        name: str = "doc.pdf",
        *,
        owner: str | None = None,
        user: str | None = None,
        aes256: bool = True,
        target_dir: Path | None = None,
    ) -> Path:
        counter["n"] += 1
        base = target_dir if target_dir is not None else tmp_path
        path = base / f"{counter['n']:02d}_{name}"
        encryption = None
        if owner is not None or user is not None:
            encryption = pikepdf.Encryption(
                owner=owner or "",
                user=user or "",
                R=6 if aes256 else 4,
                aes=True,  # R=4 + aes=True → AES-128; R=6 + aes=True → AES-256
            )
        _make_pdf(path, encryption)
        return path

    return _factory
