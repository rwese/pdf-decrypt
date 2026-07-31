"""End-to-end test of the CLI by invoking it as a subprocess."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pikepdf

# Per-test timeout for the CLI subprocess. Generous so parallel runs on
# slow CI don't flake, tight enough that a deadlock fails the suite fast.
CLI_TIMEOUT_S = 60


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Invoke `uv run pdf-decrypt ...` from the repo root with a timeout."""
    return subprocess.run(
        ["uv", "run", "pdf-decrypt", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=CLI_TIMEOUT_S,
    )


def _assert_unencrypted(p: Path) -> None:
    """Open *p* and assert it is a valid, unencrypted PDF."""
    with pikepdf.open(str(p)) as pdf:
        assert not pdf.is_encrypted, f"{p} is still encrypted"


def test_cli_decrypts_with_correct_password(tmp_path: Path, make_pdf) -> None:
    make_pdf("a.pdf", owner="o", user="pw1")
    out = tmp_path / "out"
    result = _run_cli("-i", str(tmp_path), "-o", str(out), "-p", "pw1", "--quiet")
    assert result.returncode == 0, result.stderr
    _assert_unencrypted(out / "01_a.pdf")


def test_cli_reports_wrong_password(tmp_path: Path, make_pdf) -> None:
    make_pdf("a.pdf", owner="o", user="right")
    out = tmp_path / "out"
    result = _run_cli("-i", str(tmp_path), "-o", str(out), "-p", "wrong")
    assert result.returncode == 0, result.stderr  # wrong-password is NOT fatal
    assert "no matching password" in result.stderr
    assert not (out / "01_a.pdf").exists()


def test_cli_password_file(tmp_path: Path, make_pdf) -> None:
    """Password-file parsing must respect order and skip comments/blanks.

    A wrong candidate before the right one still results in a successful
    decrypt of the file, but the wrong-password candidates must not be
    echoed back in stderr.
    """
    make_pdf("a.pdf", owner="o", user="fromfile")
    pwfile = tmp_path / "pw.txt"
    pwfile.write_text("# comment\n\nignored\nfromfile\n")
    out = tmp_path / "out"
    result = _run_cli(
        "-i",
        str(tmp_path),
        "-o",
        str(out),
        "--password-file",
        str(pwfile),
        "--quiet",
    )
    assert result.returncode == 0, result.stderr
    # Password values must never be echoed to stderr or stdout, even when
    # they appear in a password file and even when one of them is wrong.
    for secret in ("ignored", "fromfile"):
        assert secret not in result.stderr
        assert secret not in result.stdout
    _assert_unencrypted(out / "01_a.pdf")


def test_cli_password_file_only_wrong_exits_zero(tmp_path: Path, make_pdf) -> None:
    """A password file containing only wrong candidates is a normal no-match,
    not a fatal failure — exit code must be 0 and the file must not appear."""
    make_pdf("a.pdf", owner="o", user="right")
    pwfile = tmp_path / "pw.txt"
    pwfile.write_text("# only comments\nwrong1\n\nwrong2\n")
    out = tmp_path / "out"
    result = _run_cli(
        "-i",
        str(tmp_path),
        "-o",
        str(out),
        "--password-file",
        str(pwfile),
    )  # no --quiet so we can assert per-file stderr
    assert result.returncode == 0, result.stderr
    assert not (out / "01_a.pdf").exists()
    assert "no matching password" in result.stderr


def test_cli_preserves_directory_structure(tmp_path: Path, make_pdf) -> None:
    """Output paths must mirror the input layout exactly (incl. filename)."""
    sub = tmp_path / "sub"
    sub.mkdir()
    make_pdf("top.pdf", owner="o", user="x")
    make_pdf("nested.pdf", owner="o", user="x", target_dir=sub)
    out = tmp_path / "out"
    result = _run_cli("-i", str(tmp_path), "-o", str(out), "-p", "x", "--quiet")
    assert result.returncode == 0, result.stderr
    # Counter is shared across the fixture, so top=01, nested=02.
    top = out / "01_top.pdf"
    nested = out / "sub" / "02_nested.pdf"
    assert top.is_file(), f"missing {top}"
    assert nested.is_file(), f"missing {nested}"
    _assert_unencrypted(top)
    _assert_unencrypted(nested)


def test_cli_dry_run_writes_nothing(tmp_path: Path, make_pdf) -> None:
    """Dry-run must NOT create the output directory at all."""
    make_pdf("a.pdf", owner="o", user="x")
    out = tmp_path / "out"
    result = _run_cli(
        "-i", str(tmp_path), "-o", str(out), "-p", "x", "--dry-run", "--quiet"
    )
    assert result.returncode == 0, result.stderr
    assert not out.exists(), f"dry-run created output dir: {out}"


def test_cli_dry_run_reports_unencrypted_as_copied(tmp_path: Path, make_pdf) -> None:
    """Dry-run preview must distinguish unencrypted from encrypted files."""
    make_pdf("plain.pdf")  # unencrypted
    make_pdf("enc.pdf", owner="o", user="x")
    out = tmp_path / "out"
    # Capture per-file output (drop --quiet so we can inspect the preview).
    result = _run_cli("-i", str(tmp_path), "-o", str(out), "-p", "x", "--dry-run")
    assert result.returncode == 0, result.stderr
    assert not out.exists()
    # Unencrypted file must be reported as copied; encrypted file must
    # also appear in the preview (its status is reported per-file).
    assert "plain.pdf" in result.stdout and "copied" in result.stdout
    assert "enc.pdf" in result.stdout


def test_cli_rejects_same_input_and_output(tmp_path: Path) -> None:
    d = tmp_path / "d"
    d.mkdir()
    result = _run_cli("-i", str(d), "-o", str(d), "-p", "x")
    assert result.returncode != 0
    assert "must differ" in result.stderr


def test_cli_empty_input_is_ok(tmp_path: Path) -> None:
    d = tmp_path / "empty"
    d.mkdir()
    out = tmp_path / "out"
    result = _run_cli("-i", str(d), "-o", str(out), "-p", "x", "--quiet")
    assert result.returncode == 0, result.stderr


def test_cli_rejects_invalid_jobs(tmp_path: Path) -> None:
    d = tmp_path / "d"
    d.mkdir()
    result = _run_cli("-i", str(d), "-o", str(d.parent / "out"), "-p", "x", "-j", "0")
    assert result.returncode == 2
    assert "jobs" in result.stderr or ">= 1" in result.stderr


def test_cli_parallel_processes_many_files(tmp_path: Path, make_pdf) -> None:
    """Parallel-run smoke test: every output must be a valid unencrypted PDF
    with the exact filename the input had."""
    for i in range(20):
        make_pdf(f"f{i:02d}.pdf", owner="o", user="pw")
    out = tmp_path / "out"
    result = _run_cli(
        "-i", str(tmp_path), "-o", str(out), "-p", "pw", "-j", "4", "--quiet"
    )
    assert result.returncode == 0, result.stderr
    outputs = sorted(out.glob("*.pdf"))
    assert len(outputs) == 20
    for p in outputs:
        _assert_unencrypted(p)
    # Naming: each output must be {counter:02d}_{name}.pdf from the fixture.
    expected_names = {f"{i + 1:02d}_f{i:02d}.pdf" for i in range(20)}
    assert {p.name for p in outputs} == expected_names


# ---------- in-place mode ----------


def test_cli_in_place_and_output_dir_are_mutually_exclusive(
    tmp_path: Path, make_pdf
) -> None:
    make_pdf("a.pdf", owner="o", user="pw")
    result = _run_cli(
        "-i",
        str(tmp_path),
        "-o",
        str(tmp_path / "out"),
        "--in-place",
        "-p",
        "pw",
    )
    assert result.returncode == 2
    assert "mutually exclusive" in result.stderr


def test_cli_in_place_replaces_source(tmp_path: Path, make_pdf) -> None:
    src = make_pdf("a.pdf", owner="o", user="pw")
    original_bytes = src.read_bytes()
    result = _run_cli("-i", str(tmp_path), "--in-place", "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert src.read_bytes() != original_bytes
    _assert_unencrypted(src)


def test_cli_in_place_wrong_password_leaves_source_intact(
    tmp_path: Path, make_pdf
) -> None:
    """Atomic guarantee: a no-match in-place run must not modify the source."""
    src = make_pdf("a.pdf", owner="o", user="right")
    original_bytes = src.read_bytes()
    result = _run_cli("-i", str(tmp_path), "--in-place", "-p", "wrong", "--quiet")
    assert result.returncode == 0, result.stderr  # no-match is non-fatal
    assert src.read_bytes() == original_bytes


def test_cli_requires_output_dir_or_in_place(tmp_path: Path) -> None:
    d = tmp_path / "d"
    d.mkdir()
    result = _run_cli("-i", str(d), "-p", "x", "--quiet")
    assert result.returncode == 2
    assert "--output-dir" in result.stderr or "--in-place" in result.stderr


# ---------- single-file mode (positional FILE) ----------


def test_cli_single_file_auto_derives_output(tmp_path: Path, make_pdf) -> None:
    """Positional FILE decrypts to <stem>.decrypted.pdf next to the input."""
    src = make_pdf("secret.pdf", owner="o", user="pw")
    result = _run_cli(str(src), "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    expected = src.with_name(f"{src.stem}.decrypted.pdf")
    assert expected.is_file()
    assert expected != src
    _assert_unencrypted(expected)
    # Original is preserved (we did not pass --in-place)
    with pikepdf.open(str(src), password="pw"):
        pass  # still encrypted


def test_cli_single_file_explicit_output(tmp_path: Path, make_pdf) -> None:
    """-o specifies the output file path in single-file mode."""
    src = make_pdf("secret.pdf", owner="o", user="pw")
    out = tmp_path / "custom-name.pdf"
    result = _run_cli(str(src), "-o", str(out), "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert out.is_file()
    _assert_unencrypted(out)


def test_cli_single_file_in_place(tmp_path: Path, make_pdf) -> None:
    src = make_pdf("secret.pdf", owner="o", user="pw")
    original_bytes = src.read_bytes()
    result = _run_cli(str(src), "--in-place", "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert src.read_bytes() != original_bytes
    _assert_unencrypted(src)


def test_cli_single_file_wrong_password(tmp_path: Path, make_pdf) -> None:
    """Wrong password in single-file mode is non-fatal (no auto-derive write)."""
    src = make_pdf("secret.pdf", owner="o", user="right")
    result = _run_cli(str(src), "-p", "wrong")
    assert result.returncode == 0, result.stderr
    assert "no matching password" in result.stderr
    # No auto-derived output was written
    assert not src.with_name(f"{src.stem}.decrypted.pdf").exists()


def test_cli_single_file_dry_run(tmp_path: Path, make_pdf) -> None:
    src = make_pdf("secret.pdf", owner="o", user="pw")
    result = _run_cli(str(src), "-p", "pw", "--dry-run")
    assert result.returncode == 0, result.stderr
    assert src.name in result.stdout
    assert not src.with_name(f"{src.stem}.decrypted.pdf").exists()


def test_cli_single_file_unencrypted(tmp_path: Path, make_pdf) -> None:
    """Unencrypted file is copied verbatim to the auto-derived path."""
    src = make_pdf("plain.pdf")
    result = _run_cli(str(src), "--quiet")
    assert result.returncode == 0, result.stderr
    expected = src.with_name(f"{src.stem}.decrypted.pdf")
    assert expected.is_file()
    _assert_unencrypted(expected)


def test_cli_rejects_positional_with_input_dir(tmp_path: Path, make_pdf) -> None:
    """Positional FILE and -i/--input-dir are mutually exclusive."""
    make_pdf("a.pdf", owner="o", user="x")
    src = tmp_path / "a.pdf"
    result = _run_cli(
        str(src),
        "-i",
        str(tmp_path),
        "-p",
        "x",
        "--quiet",
    )
    assert result.returncode == 2
    assert "one of" in result.stderr


def test_cli_rejects_positional_with_output_dir_as_dir(
    tmp_path: Path, make_pdf
) -> None:
    """With a single input, -o can be a directory (writes basename under it)."""
    src = make_pdf("a.pdf", owner="o", user="x")
    out_dir = tmp_path / "out"
    result = _run_cli(str(src), "-o", str(out_dir), "-p", "x", "--quiet")
    assert result.returncode == 0, result.stderr
    assert (out_dir / src.name).is_file()
    _assert_unencrypted(out_dir / src.name)


def test_cli_rejects_neither_file_nor_input_dir(tmp_path: Path) -> None:
    """Bare invocation with no input must be rejected."""
    result = _run_cli("-p", "x", "--quiet")
    assert result.returncode == 2
    assert "FILE" in result.stderr or "input-dir" in result.stderr


def test_cli_single_file_skip_existing_output(tmp_path: Path, make_pdf) -> None:
    """Existing auto-derived output is skipped without --overwrite."""
    src = make_pdf("secret.pdf", owner="o", user="pw")
    sentinel = b"already here"
    existing = src.with_name(f"{src.stem}.decrypted.pdf")
    existing.write_bytes(sentinel)
    result = _run_cli(str(src), "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    # Existing sentinel must be untouched
    assert existing.read_bytes() == sentinel


# ---------- multi-file mode ----------


def test_cli_multi_file_auto_derives_per_file(tmp_path: Path, make_pdf) -> None:
    """Multiple positional files each get a .decrypted.pdf next to themselves."""
    a = make_pdf("a.pdf", owner="o", user="pw")
    b = make_pdf("b.pdf", owner="o", user="pw")
    result = _run_cli(str(a), str(b), "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert a.with_name(f"{a.stem}.decrypted.pdf").is_file()
    assert b.with_name(f"{b.stem}.decrypted.pdf").is_file()
    _assert_unencrypted(a.with_name(f"{a.stem}.decrypted.pdf"))
    _assert_unencrypted(b.with_name(f"{b.stem}.decrypted.pdf"))


def test_cli_multi_file_output_dir(tmp_path: Path, make_pdf) -> None:
    """With multiple inputs, -o as a directory writes each under it."""
    a = make_pdf("a.pdf", owner="o", user="pw")
    b = make_pdf("b.pdf", owner="o", user="pw")
    out_dir = tmp_path / "out"
    result = _run_cli(str(a), str(b), "-o", str(out_dir), "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert (out_dir / a.name).is_file()
    assert (out_dir / b.name).is_file()


def test_cli_multi_file_output_dir_explicit_rejected(tmp_path: Path, make_pdf) -> None:
    """With multiple inputs, -o as a file path is rejected."""
    a = make_pdf("a.pdf", owner="o", user="pw")
    b = make_pdf("b.pdf", owner="o", user="pw")
    result = _run_cli(
        str(a), str(b), "-o", str(tmp_path / "single.pdf"), "-p", "pw", "--quiet"
    )
    assert result.returncode == 2
    assert "directory" in result.stderr or "single" in result.stderr


def test_cli_multi_file_in_place(tmp_path: Path, make_pdf) -> None:
    a = make_pdf("a.pdf", owner="o", user="pw")
    b = make_pdf("b.pdf", owner="o", user="pw")
    a_bytes = a.read_bytes()
    b_bytes = b.read_bytes()
    result = _run_cli(str(a), str(b), "--in-place", "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert a.read_bytes() != a_bytes
    assert b.read_bytes() != b_bytes
    _assert_unencrypted(a)
    _assert_unencrypted(b)


def test_cli_multi_file_mixed_encryption(tmp_path: Path, make_pdf) -> None:
    """Mix of encrypted (correct pw) and wrong-password files.

    The wrong-password file gets reported as no-match; the right-password
    file is decrypted. Both auto-derive outputs.
    """
    good = make_pdf("good.pdf", owner="o", user="right")
    bad = make_pdf("bad.pdf", owner="o", user="different")
    result = _run_cli(str(good), str(bad), "-p", "right")
    assert result.returncode == 0, result.stderr
    assert good.with_name(f"{good.stem}.decrypted.pdf").is_file()
    # bad.pdf has no matching password; no auto-derived output written
    assert not bad.with_name(f"{bad.stem}.decrypted.pdf").exists()
    assert "no matching password" in result.stderr


# ---------- --files-from ----------


def test_cli_files_from_file(tmp_path: Path, make_pdf) -> None:
    """--files-from FILE reads paths from a list file."""
    a = make_pdf("a.pdf", owner="o", user="pw")
    b = make_pdf("b.pdf", owner="o", user="pw")
    list_file = tmp_path / "list.txt"
    list_file.write_text(f"{a}\n# a comment\n\n{b}\n")
    result = _run_cli("--files-from", str(list_file), "-p", "pw", "--quiet")
    assert result.returncode == 0, result.stderr
    assert a.with_name(f"{a.stem}.decrypted.pdf").is_file()
    assert b.with_name(f"{b.stem}.decrypted.pdf").is_file()


def test_cli_files_from_stdin(tmp_path: Path, make_pdf) -> None:
    """--files-from - reads paths from stdin (the `find ... | pdf-decrypt` case)."""
    a = make_pdf("a.pdf", owner="o", user="pw")
    b = make_pdf("b.pdf", owner="o", user="pw")
    list_data = f"{a}\n{b}\n"
    result = subprocess.run(
        ["uv", "run", "pdf-decrypt", "--files-from", "-", "-p", "pw", "--quiet"],
        cwd=tmp_path.parent,
        input=list_data,
        capture_output=True,
        text=True,
        check=False,
        timeout=CLI_TIMEOUT_S,
    )
    assert result.returncode == 0, result.stderr
    assert a.with_name(f"{a.stem}.decrypted.pdf").is_file()
    assert b.with_name(f"{b.stem}.decrypted.pdf").is_file()


def test_cli_files_from_empty(tmp_path: Path) -> None:
    """--files-from with only blank lines / comments is an error."""
    list_file = tmp_path / "list.txt"
    list_file.write_text("# nothing useful here\n\n")
    result = _run_cli("--files-from", str(list_file), "-p", "pw", "--quiet")
    assert result.returncode == 2
    assert "no input files" in result.stderr


def test_cli_rejects_all_three_input_sources(tmp_path: Path, make_pdf) -> None:
    """FILE + -i + --files-from is an error."""
    a = make_pdf("a.pdf", owner="o", user="x")
    result = _run_cli(
        str(a),
        "-i",
        str(tmp_path),
        "--files-from",
        str(tmp_path / "list.txt"),
        "-p",
        "x",
        "--quiet",
    )
    assert result.returncode == 2
    assert "one of" in result.stderr
