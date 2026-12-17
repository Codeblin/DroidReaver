"""M7 slice 4: PDF through an installed browser, never installed by DroidReaver, offline, bounded."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from droidreaver.assessment import pdf
from droidreaver.assessment.models import OPERATOR_ACTOR
from droidreaver.assessment.pdf import PdfError, _argv, find_browser, html_to_pdf
from tests.test_client_report import FAKE_KEY, _cli, _session, cli_env, sid, store  # noqa: F401 (fixtures)

_CANDIDATES = [os.environ.get("DROIDREAVER_TEST_BROWSER"), "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome",
               shutil.which("chromium"), shutil.which("google-chrome"), shutil.which("msedge")]
REAL_BROWSER = next((Path(p) for p in _CANDIDATES if p and Path(p).is_file()), None)
needs_browser = pytest.mark.skipif(REAL_BROWSER is None, reason="no Chromium-based browser installed")


def _fake_browser(tmp_path: Path, body: str) -> Path:
    """A stand-in 'browser' script that handles --print-to-pdf=... the way the test wants."""
    if sys.platform == "win32":
        pytest.skip("fake browser is a POSIX script")
    script = tmp_path / "fakebrowser"
    script.write_text("#!/usr/bin/env python3\nimport sys\n"
                      "out = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--print-to-pdf='))\n"
                      + body, encoding="utf-8")
    script.chmod(0o755)
    return script


def test_find_browser_prefers_explicit_then_env_and_refuses_a_missing_one(tmp_path, monkeypatch) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text("x")
    b.write_text("x")
    monkeypatch.setenv(pdf.BROWSER_ENV, str(b))
    assert find_browser(str(a)) == a
    assert find_browser() == b
    monkeypatch.setenv(pdf.BROWSER_ENV, str(tmp_path / "missing"))
    with pytest.raises(PdfError, match="browser not found"):
        find_browser()


def test_find_browser_returns_none_when_nothing_is_installed(monkeypatch) -> None:
    monkeypatch.delenv(pdf.BROWSER_ENV, raising=False)
    monkeypatch.setattr(pdf.shutil, "which", lambda _n: None)
    monkeypatch.setattr(pdf, "_known_paths", lambda: [])
    assert find_browser() is None


def test_argv_is_headless_offline_with_a_throwaway_profile(tmp_path) -> None:
    argv = _argv(Path("/b/chrome"), tmp_path / "r.html", tmp_path / "r.pdf", tmp_path / "p")
    assert "--no-sandbox" not in argv
    assert "--no-sandbox" in _argv(Path("/b/chrome"), tmp_path / "r.html", tmp_path / "r.pdf", tmp_path / "p",
                                   sandbox=False)
    assert argv[0] == str(Path("/b/chrome")) and "--headless" in argv and argv[-1].startswith("file://")
    for flag in ("--disable-extensions", "--disable-sync", "--disable-background-networking", "--no-first-run"):
        assert flag in argv
    assert f"--user-data-dir={tmp_path / 'p'}" in argv and f"--print-to-pdf={tmp_path / 'r.pdf'}" in argv


def test_a_browser_that_writes_no_pdf_is_an_error(tmp_path) -> None:
    fake = _fake_browser(tmp_path, "sys.stderr.write('boom: cannot print\\n'); sys.exit(3)\n")
    with pytest.raises(PdfError, match="produced no PDF.*exit 3.*boom"):
        html_to_pdf("<p>x</p>", fake)
    fake = _fake_browser(tmp_path, "open(out, 'wb').write(b'not a pdf')\n")
    with pytest.raises(PdfError, match="produced no PDF"):
        html_to_pdf("<p>x</p>", fake)


def test_a_sandbox_crash_is_retried_once_without_the_sandbox(tmp_path, monkeypatch) -> None:
    if not sys.platform.startswith("linux"):
        pytest.skip("the retry is Linux-only")
    monkeypatch.setattr(pdf, "_sandbox_default", lambda: True)
    log = tmp_path / "calls"
    fake = _fake_browser(tmp_path, (
        f"open({str(log)!r}, 'a').write(' '.join(a for a in sys.argv if a == '--no-sandbox') + '|')\n"
        "if '--no-sandbox' not in sys.argv:\n"
        "    sys.stderr.write('No usable sandbox!\\n'); import os, signal; os.kill(os.getpid(), signal.SIGABRT)\n"
        "open(out, 'wb').write(b'%PDF-1.7 ok')\n"))
    res = html_to_pdf("<p>x</p>", fake)
    assert res.data.startswith(b"%PDF-") and res.sandboxed is False
    assert log.read_text() == "|--no-sandbox|"  # sandboxed first, then exactly one retry


def test_a_normal_failure_is_not_retried_without_the_sandbox(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(pdf, "_sandbox_default", lambda: True)
    log = tmp_path / "calls"
    fake = _fake_browser(tmp_path, f"open({str(log)!r}, 'a').write('x')\nsys.exit(3)\n")
    with pytest.raises(PdfError):
        html_to_pdf("<p>x</p>", fake)
    assert log.read_text() == "x"


def test_a_hanging_browser_is_killed(tmp_path) -> None:
    fake = _fake_browser(tmp_path, "import time; time.sleep(30)\n")
    with pytest.raises(PdfError, match="did not finish"):
        html_to_pdf("<p>x</p>", fake, timeout_s=0.5)


def test_cli_pdf_needs_output_and_a_browser(cli_env, sid, tmp_path, monkeypatch) -> None:
    r = _cli("report", sid, "--format", "pdf")
    assert r.exit_code == 2 and "--output" in r.output
    r = _cli("report", sid, "--format", "md", "--browser", "x")
    assert r.exit_code == 2 and "--format pdf" in r.output
    monkeypatch.delenv(pdf.BROWSER_ENV, raising=False)
    monkeypatch.setattr(pdf.shutil, "which", lambda _n: None)
    monkeypatch.setattr(pdf, "_known_paths", lambda: [])
    out = tmp_path / "r.pdf"
    r = _cli("report", sid, "--format", "pdf", "-o", str(out))
    assert r.exit_code == 2 and "No Edge, Chrome or Chromium" in r.output and not out.exists()


def test_cli_pdf_with_a_fake_browser_stores_the_artifact(cli_env, sid, tmp_path) -> None:
    fake = _fake_browser(tmp_path, "src = sys.argv[-1]\nopen(out, 'wb').write(b'%PDF-1.7 fake ' + src.encode())\n")
    out = tmp_path / "r.pdf"
    r = _cli("report", sid, "--format", "pdf", "--browser", str(fake), "-o", str(out))
    assert r.exit_code == 0, r.output
    assert out.read_bytes().startswith(b"%PDF-")
    with cli_env.open(sid) as st:
        [ev] = st.events(action="report.rendered")
        assert ev.data["format"] == "pdf" and ev.data["browser"] == "fakebrowser"
        assert isinstance(ev.data["browser_sandbox"], bool)
        assert st.artifact(ev.correlation_id).path.endswith("report.pdf")


@needs_browser
def test_real_browser_prints_the_client_report(cli_env, sid, tmp_path) -> None:
    with cli_env.open(sid) as st:
        _session(st, review_all=False)
        for f in st.findings():
            if f["review"] == "unreviewed":
                st.review_finding(f["id"], actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    out = tmp_path / "client.pdf"
    r = _cli("report", sid, "--format", "pdf", "--audience", "client", "--browser", str(REAL_BROWSER),
             "-o", str(out))
    assert r.exit_code == 0, r.output
    data = out.read_bytes()
    assert data.startswith(b"%PDF-") and len(data) > 5_000
    assert FAKE_KEY.encode() not in data
