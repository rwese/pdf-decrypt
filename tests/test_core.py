"""Unit tests for pdf_decrypt.core."""

from __future__ import annotations

import contextlib
from pathlib import Path

import pikepdf
import pytest

from pdf_decrypt.core import (
    BulkReport,
    Status,
    collect_pdfs,
    decrypt_one,
    load_passwords_from_file,
    relative_destination,
)

# ---------- collect_pdfs ----------


def test_collect_pdfs_non_recursive(tmp_path: Path) -> None:
    (tmp_path / "a.pdf").write_bytes(b"x")
    (tmp_path / "b.PDF").write_bytes(b"x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "c.pdf").write_bytes(b"x")
    (tmp_path / "note.txt").write_text("ignore me")

    found = collect_pdfs(tmp_path, recursive=False)
    names = sorted(p.name for p in found)
    assert names == ["a.pdf", "b.PDF"]


def test_collect_pdfs_recursive(tmp_path: Path) -> None:
    (tmp_path / "a.pdf").write_bytes(b"x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.pdf").write_bytes(b"x")
    (tmp_path / "sub" / "deep").mkdir()
    (tmp_path / "sub" / "deep" / "c.pdf").write_bytes(b"x")

    found = collect_pdfs(tmp_path, recursive=True)
    rels = sorted(p.relative_to(tmp_path).as_posix() for p in found)
    assert rels == ["a.pdf", "sub/b.pdf", "sub/deep/c.pdf"]


def test_collect_pdfs_not_a_directory(tmp_path: Path) -> None:
    f = tmp_path / "single.pdf"
    f.write_bytes(b"x")
    with pytest.raises(NotADirectoryError):
        collect_pdfs(f, recursive=False)


# ---------- load_passwords_from_file ----------


def test_load_passwords_basic(tmp_path: Path) -> None:
    f = tmp_path / "pw.txt"
    f.write_text("alpha\nbeta\ngamma\n")
    assert load_passwords_from_file(f) == ["alpha", "beta", "gamma"]


def test_load_passwords_skips_comments_and_blanks(tmp_path: Path) -> None:
    f = tmp_path / "pw.txt"
    f.write_text(
        "# comment line\n"
        "\n"
        "  alpha  \n"  # whitespace stripped
        "# another comment\n"
        "beta\n"
        "\n"
    )
    assert load_passwords_from_file(f) == ["alpha", "beta"]


def test_load_passwords_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_passwords_from_file(tmp_path / "nope.txt")


# ---------- decrypt_one ----------


def test_decrypt_with_correct_password(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="owner-secret", user="user-secret")
    dst = tmp_path / "out" / "a.pdf"

    result = decrypt_one(src, dst, passwords=["wrong", "user-secret", "other"])

    assert result.status is Status.DECRYPTED
    assert result.password_used == "user-secret"
    assert result.destination == dst
    assert dst.is_file()

    # Output must be a valid, unencrypted PDF
    with pikepdf.open(str(dst)) as pdf:
        assert not pdf.is_encrypted
        assert len(pdf.pages) == 1


def test_decrypt_with_owner_password(make_pdf, tmp_path: Path) -> None:
    """Either owner or user password should open the file."""
    src = make_pdf("a.pdf", owner="owner-pw", user="user-pw")
    dst = tmp_path / "out" / "a.pdf"

    result = decrypt_one(src, dst, passwords=["owner-pw"])
    assert result.status is Status.DECRYPTED
    assert dst.is_file()


def test_decrypt_aes128(make_pdf, tmp_path: Path) -> None:
    """AES-128 (R=4) must be supported, not just AES-256."""
    src = make_pdf("old.pdf", owner="op", user="up", aes256=False)
    dst = tmp_path / "out" / "old.pdf"

    result = decrypt_one(src, dst, passwords=["up"])
    assert result.status is Status.DECRYPTED
    assert dst.is_file()


def test_decrypt_wrong_password(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="right", user="right")
    dst = tmp_path / "out" / "a.pdf"

    result = decrypt_one(src, dst, passwords=["nope", "also-nope"])

    assert result.status is Status.WRONG_PASSWORD
    assert result.destination is None
    # Critical: no partial output file should be created on failure
    assert not dst.exists()
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").iterdir())


def test_decrypt_unencrypted_is_copied(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("plain.pdf")
    dst = tmp_path / "out" / "plain.pdf"

    result = decrypt_one(src, dst, passwords=["ignored"])

    assert result.status is Status.COPIED
    assert result.destination == dst
    assert dst.is_file()
    assert dst.read_bytes() == src.read_bytes()


def test_decrypt_skips_existing_output(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="o", user="u")
    dst = tmp_path / "out" / "a.pdf"
    dst.parent.mkdir(parents=True)
    sentinel = b"already here"
    dst.write_bytes(sentinel)

    result = decrypt_one(src, dst, passwords=["u"], overwrite=False)
    assert result.status is Status.SKIPPED
    assert result.destination is None
    # Existing file must not be touched
    assert dst.read_bytes() == sentinel


def test_decrypt_overwrites_when_asked(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="o", user="u")
    dst = tmp_path / "out" / "a.pdf"
    dst.parent.mkdir(parents=True)
    dst.write_bytes(b"old junk")

    result = decrypt_one(src, dst, passwords=["u"], overwrite=True)
    assert result.status is Status.DECRYPTED
    # Content must be the actual PDF now
    assert dst.read_bytes() != b"old junk"
    with pikepdf.open(str(dst)) as pdf:
        assert not pdf.is_encrypted


def test_decrypt_atomic_no_partial_on_failure(make_pdf, tmp_path: Path) -> None:
    """A failing decryption must leave no .tmp files behind in the output dir."""
    src = make_pdf("a.pdf", owner="o", user="u")
    dst = tmp_path / "out" / "a.pdf"

    decrypt_one(src, dst, passwords=["wrong"])
    # No tmp files in the output dir
    assert (tmp_path / "out").exists() is False or not list(
        (tmp_path / "out").glob(".a.pdf.*.tmp")
    )


def test_decrypt_output_is_valid_pdf(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="o", user="u")
    dst = tmp_path / "out" / "a.pdf"

    decrypt_one(src, dst, passwords=["u"])

    # Open with both pikepdf and verify it's truly unencrypted
    with pikepdf.open(str(dst)) as pdf:
        assert not pdf.is_encrypted
        text = pdf.pages[0].Contents.read_bytes().decode("latin-1", errors="replace")
        assert "Hello, world." in text


def test_decrypt_password_search_is_ordered(make_pdf, tmp_path: Path) -> None:
    """First matching password in the list wins."""
    src = make_pdf("a.pdf", owner="o", user="user-actual")
    dst = tmp_path / "out" / "a.pdf"

    # "user-actual" appears second in the list; it should still win over "wrong".
    result = decrypt_one(src, dst, passwords=["wrong", "user-actual", "ignored"])
    assert result.password_used == "user-actual"


# ---------- in-place mode ----------


def test_decrypt_in_place_replaces_source(make_pdf, tmp_path: Path) -> None:
    """In-place decrypt writes the unencrypted bytes over the source."""
    src = make_pdf("a.pdf", owner="o", user="pw")
    original_bytes = src.read_bytes()
    # Sanity: original really is encrypted
    with pikepdf.open(str(src), password="pw") as pdf:
        assert pdf.is_encrypted

    result = decrypt_one(
        src,
        destination=src,  # ignored in in-place mode
        passwords=["pw"],
        in_place=True,
    )

    assert result.status is Status.DECRYPTED
    assert result.destination == src
    # Source bytes must have changed
    assert src.read_bytes() != original_bytes
    # ...and the new bytes must be a valid, unencrypted PDF
    with pikepdf.open(str(src)) as pdf:
        assert not pdf.is_encrypted
        assert len(pdf.pages) == 1


def test_decrypt_in_place_wrong_password_leaves_file_intact(
    make_pdf, tmp_path: Path
) -> None:
    """A failed in-place decrypt must not modify the source."""
    src = make_pdf("a.pdf", owner="o", user="right")
    original_bytes = src.read_bytes()

    result = decrypt_one(src, destination=src, passwords=["wrong"], in_place=True)

    assert result.status is Status.WRONG_PASSWORD
    # Source is byte-for-byte unchanged
    assert src.read_bytes() == original_bytes
    # No temp files left behind
    assert not list(src.parent.glob(f".{src.name}.*.tmp"))


def test_decrypt_in_place_unencrypted_is_noop(make_pdf, tmp_path: Path) -> None:
    """An already-unencrypted PDF should not be rewritten in place."""
    src = make_pdf("plain.pdf")
    original_bytes = src.read_bytes()

    result = decrypt_one(src, destination=src, passwords=["ignored"], in_place=True)

    assert result.status is Status.COPIED
    assert src.read_bytes() == original_bytes


def test_decrypt_in_place_no_tmp_files_on_failure(make_pdf, tmp_path: Path) -> None:
    """Atomic guarantee: failure leaves no .tmp sibling."""
    src = make_pdf("a.pdf", owner="o", user="right")
    decrypt_one(src, destination=src, passwords=["nope"], in_place=True)
    siblings = [p for p in src.parent.iterdir() if p.name != src.name]
    assert not any(p.name.startswith(f".{src.name}.") for p in siblings)


# ---------- empty user password ----------


def _make_encrypted_with_empty_user_pw(path: Path, *, owner_pw: str) -> Path:
    """Create a PDF with an empty user password and non-empty owner password.

    The PDF opens successfully without supplying any password, but
    ``pdf.is_encrypted`` remains True until saved without encryption.
    """
    with pikepdf.Pdf.new() as pdf:
        pdf.pages.append(
            pikepdf.Page(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Page,
                    MediaBox=[0, 0, 612, 792],
                    Resources=pikepdf.Dictionary(),
                )
            )
        )
        pdf.save(
            str(path),
            encryption=pikepdf.Encryption(owner=owner_pw, user="", R=6),
        )
    return path


def test_decrypt_empty_user_password_is_handled(tmp_path: Path) -> None:
    """PDFs with an empty user password must NOT be reported as WRONG_PASSWORD.

    The candidate list contains no candidate that matches; the file must be
    decrypted by recognising the empty-password open.
    """
    src = _make_encrypted_with_empty_user_pw(
        tmp_path / "empty-user.pdf", owner_pw="owner-pw"
    )
    dst = tmp_path / "out" / "empty-user.pdf"

    # Sanity: file opens without password but reports as encrypted.
    with pikepdf.open(str(src)) as pdf:
        assert pdf.is_encrypted

    result = decrypt_one(src, dst, passwords=["no", "match", "here"])

    assert result.status is Status.DECRYPTED
    assert result.password_used == ""
    assert dst.is_file()
    with pikepdf.open(str(dst)) as pdf:
        assert not pdf.is_encrypted


# ---------- atomic copy ----------


def test_decrypt_atomic_copy_no_partial(make_pdf, tmp_path: Path) -> None:
    """Unencrypted-copy path must not leave a partial destination on failure.

    Force copy2 to fail by making the destination directory unwritable, then
    assert that nothing appeared where the file would have been written.

    Skipped when running as a privileged user (root / CAP_DAC_OVERRIDE),
    because chmod does not actually deny writes in that case and the test
    would fail nondeterministically for the wrong reason.
    """
    import os
    import stat

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("running as root; chmod cannot deny writes")

    src = make_pdf("plain.pdf")
    out = tmp_path / "out"
    out.mkdir()
    dst = out / "plain.pdf"

    try:
        os.chmod(out, stat.S_IRUSR | stat.S_IXUSR)
    except OSError:
        pytest.skip("POSIX chmod not available")

    # Probe AFTER chmod: if the directory is still writable we are running
    # under a privilege-bypass (CAP_DAC_OVERRIDE) and the test cannot
    # meaningfully exercise the atomic-copy failure path.
    probe = out / ".permission-probe"
    try:
        probe.write_bytes(b"probe")
    except PermissionError:
        with contextlib.suppress(OSError):
            probe.unlink(missing_ok=True)
    else:
        pytest.skip("directory permissions bypassed (CAP_DAC_OVERRIDE?)")

    try:
        result = decrypt_one(src, dst, passwords=[])
        assert result.status is Status.FAILED
        # No partial file written (atomic guarantee preserved).
        assert not dst.exists()
        # No .tmp leftover in the (still-existing) directory.
        assert not list(out.glob(".plain.pdf.*.tmp"))
    finally:
        os.chmod(out, stat.S_IRWXU)


# ---------- path traversal ----------


def test_relative_destination_rejects_escape(tmp_path: Path) -> None:
    """Source paths that escape the input tree must be rejected."""
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(b"x")
    # Source that lexically lives in input_dir but resolves outside it
    sneaky = tmp_path / "input" / ".." / "outside.pdf"
    with pytest.raises(ValueError, match="outside input directory"):
        relative_destination(sneaky, tmp_path / "input", tmp_path / "out")


def test_relative_destination_allows_normal_paths(tmp_path: Path) -> None:
    src = tmp_path / "input" / "sub" / "a.pdf"
    out = tmp_path / "out"
    dst = relative_destination(src, tmp_path / "input", out)
    assert dst == out / "sub" / "a.pdf"


# ---------- BulkReport ----------


def test_bulk_report_add_classifies_by_status() -> None:
    """add() must route each Status into the correct bucket; total covers all."""
    from pdf_decrypt.core import DecryptResult

    r = BulkReport()
    cases = [
        (Status.DECRYPTED, "succeeded"),
        (Status.COPIED, "succeeded"),
        (Status.SKIPPED, "skipped"),
        (Status.WRONG_PASSWORD, "wrong_password"),
        (Status.FAILED, "failed"),
    ]
    for status, _bucket in cases:
        r.add(DecryptResult(source=Path("x"), destination=None, status=status))
    assert len(r.succeeded) == 2
    assert len(r.skipped) == 1
    assert len(r.wrong_password) == 1
    assert len(r.failed) == 1
    assert r.total == 5


# ---------- dry-run ----------


def test_decrypt_dry_run_does_not_write(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="o", user="pw")
    dst = tmp_path / "out" / "a.pdf"

    result = decrypt_one(src, dst, passwords=["pw"], dry_run=True)

    assert result.status is Status.DECRYPTED
    assert result.password_used == "pw"
    # No file written, no destination recorded.
    assert result.destination is None
    assert not dst.exists()
    assert not (tmp_path / "out").exists()


def test_decrypt_dry_run_detects_wrong_password(make_pdf, tmp_path: Path) -> None:
    src = make_pdf("a.pdf", owner="o", user="right")
    dst = tmp_path / "out" / "a.pdf"

    result = decrypt_one(src, dst, passwords=["wrong"], dry_run=True)

    assert result.status is Status.WRONG_PASSWORD
    assert not dst.exists()
    assert not (tmp_path / "out").exists()


def test_decrypt_dry_run_reports_unencrypted_as_copied(
    make_pdf, tmp_path: Path
) -> None:
    src = make_pdf("plain.pdf")
    dst = tmp_path / "out" / "plain.pdf"

    result = decrypt_one(src, dst, passwords=["ignored"], dry_run=True)

    assert result.status is Status.COPIED
    assert not dst.exists()
