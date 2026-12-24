"""PDF reports through a browser the operator already has (M7 slice 4).

DroidReaver never installs a browser and adds no Python dependency for PDF. It
looks for Microsoft Edge, Google Chrome or Chromium (or the one named with
``--browser`` / ``DROIDREAVER_BROWSER``), writes the self-contained client HTML
to a private temporary folder and asks that browser, headless, to print it.

The browser runs through the bounded runner (argv list, timeout, process tree
killed on expiry) with a fresh throwaway profile, extensions, sync and
background networking off. The HTML has no external references, so printing
it fetches nothing.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from droidreaver.assessment.proc import run_argv

BROWSER_ENV = "DROIDREAVER_BROWSER"
PDF_TIMEOUT_S = 120.0
_NAMES = ("msedge", "chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser")


class PdfError(RuntimeError):
    pass


@dataclass(frozen=True)
class PdfResult:
    data: bytes
    sandboxed: bool  # False when Chromium's sandbox could not start and the print ran without it


def _known_paths() -> list[Path]:
    if sys.platform == "win32":
        roots = [os.environ.get(k) for k in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
        rel = (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe",
               r"Chromium\Application\chrome.exe")
        return [Path(r) / p for r in roots if r for p in rel]
    if sys.platform == "darwin":
        return [Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
                Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                Path("/Applications/Chromium.app/Contents/MacOS/Chromium")]
    return []


def find_browser(explicit: str | None = None) -> Path | None:
    """The browser to print with: ``explicit``, then ``DROIDREAVER_BROWSER``, then a known install."""
    for given in (explicit, os.environ.get(BROWSER_ENV)):
        if given:
            p = Path(given).expanduser()
            if p.is_file():
                return p
            found = shutil.which(given)
            if found:
                return Path(found)
            raise PdfError(f"browser not found: {given}")
    for name in _NAMES:
        found = shutil.which(name)
        if found:
            return Path(found)
    for p in _known_paths():
        if p.is_file():
            return p
    return None


def _argv(browser: Path, html: Path, pdf: Path, profile: Path, *, sandbox: bool = True) -> list[str]:
    argv = [
        str(browser),
        "--headless",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        f"--user-data-dir={profile}",
        "--no-pdf-header-footer",
        "--generate-pdf-document-outline",  # bookmarks from the headings
        "--print-to-pdf-no-header",  # older Chromium spelling; unknown flags are ignored
        f"--print-to-pdf={pdf}",
    ]
    if not sandbox:
        argv.append("--no-sandbox")
    argv.append(html.resolve().as_uri())
    return argv


def _sandbox_default() -> bool:
    # Chromium refuses to start its sandbox as root on Linux.
    return not (sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0)


def _sandbox_failed(result) -> bool:
    """Chromium aborts at start-up when the host forbids its sandbox (e.g. Ubuntu 24.04 AppArmor
    restricting unprivileged user namespaces): a signal exit, or a sandbox message on stderr."""
    text = (result.stderr or "").lower()
    return (result.returncode is not None and result.returncode < 0) or "sandbox" in text


def _print_once(browser: Path, root: Path, src: Path, sandbox: bool, timeout_s: float):
    out = root / "report.pdf"
    out.unlink(missing_ok=True)
    result = run_argv(_argv(browser, src, out, root / "profile", sandbox=sandbox), timeout_s=timeout_s, cwd=root)
    if result.timed_out:
        raise PdfError(f"{browser.name} did not finish printing within {int(timeout_s)} s")
    data = out.read_bytes() if out.is_file() else b""
    return result, data


def html_to_pdf(html: str, browser: Path, *, timeout_s: float = PDF_TIMEOUT_S) -> PdfResult:
    """Print ``html`` to PDF with ``browser`` (headless). Raises PdfError with the browser's own message.

    On Linux, if Chromium cannot start its sandbox, the print is retried once without it.
    The page is DroidReaver's own escaped HTML with no scripts and no external references,
    loaded from a local file with networking off; the result says when this happened.
    """
    sandbox = _sandbox_default()
    with tempfile.TemporaryDirectory(prefix="droidreaver-pdf-") as tmp:
        root = Path(tmp)
        src = root / "report.html"
        src.write_text(html, encoding="utf-8")
        result, data = _print_once(browser, root, src, sandbox, timeout_s)
        if not data.startswith(b"%PDF-") and sandbox and sys.platform.startswith("linux") \
                and _sandbox_failed(result):
            sandbox = False
            result, data = _print_once(browser, root, src, sandbox, timeout_s)
        if not data.startswith(b"%PDF-"):
            detail = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise PdfError(f"{browser.name} produced no PDF (exit {result.returncode})"
                           + (": " + " | ".join(detail) if detail else ""))
        return PdfResult(data, sandboxed=sandbox)


def generate_password(nbytes: int = 12) -> str:
    """A random, URL-safe password for locking a report PDF."""
    import secrets

    return secrets.token_urlsafe(nbytes)


def encrypt_pdf(data: bytes, password: str) -> bytes:
    """Return ``data`` (a PDF) encrypted so it can only be opened with ``password``.

    Uses pypdf (the optional ``droidreaver[report]`` extra). Raises PdfError when
    pypdf is not installed or the input is not a readable PDF. AES-256 where the
    pypdf build supports it, falling back to its default algorithm otherwise.
    """
    import io

    try:
        from pypdf import PdfReader, PdfWriter
    except ImportError as e:
        raise PdfError("password-locked PDFs need pypdf: install it with `pip install droidreaver[report]` "
                       "(or `pip install pypdf`)") from e
    if not data.startswith(b"%PDF-"):
        raise PdfError("cannot lock: the input is not a PDF")
    try:
        reader = PdfReader(io.BytesIO(data))
        writer = PdfWriter()
        writer.append(reader)
        try:
            writer.encrypt(password, algorithm="AES-256")
        except Exception:  # noqa: BLE001 - AES needs `cryptography`; fall back to pypdf's built-in cipher
            writer = PdfWriter()
            writer.append(reader)
            writer.encrypt(password)
        out = io.BytesIO()
        writer.write(out)
    except PdfError:
        raise
    except Exception as e:  # noqa: BLE001 - a broken PDF or pypdf error becomes a clear PdfError
        raise PdfError(f"could not lock the PDF: {type(e).__name__}: {e}") from e
    return out.getvalue()
