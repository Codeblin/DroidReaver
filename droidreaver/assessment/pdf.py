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
from pathlib import Path

from droidreaver.assessment.proc import run_argv

BROWSER_ENV = "DROIDREAVER_BROWSER"
PDF_TIMEOUT_S = 120.0
_NAMES = ("msedge", "chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser")


class PdfError(RuntimeError):
    pass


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


def _argv(browser: Path, html: Path, pdf: Path, profile: Path) -> list[str]:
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
        "--print-to-pdf-no-header",  # older Chromium spelling; unknown flags are ignored
        f"--print-to-pdf={pdf}",
    ]
    if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        argv.append("--no-sandbox")  # Chromium refuses to start as root otherwise
    argv.append(html.resolve().as_uri())
    return argv


def html_to_pdf(html: str, browser: Path, *, timeout_s: float = PDF_TIMEOUT_S) -> bytes:
    """Print ``html`` to PDF with ``browser`` (headless). Raises PdfError with the browser's own message."""
    with tempfile.TemporaryDirectory(prefix="droidreaver-pdf-") as tmp:
        root = Path(tmp)
        src, out, profile = root / "report.html", root / "report.pdf", root / "profile"
        src.write_text(html, encoding="utf-8")
        result = run_argv(_argv(browser, src, out, profile), timeout_s=timeout_s, cwd=root)
        if result.timed_out:
            raise PdfError(f"{browser.name} did not finish printing within {int(timeout_s)} s")
        data = out.read_bytes() if out.is_file() else b""
        if not data.startswith(b"%PDF-"):
            detail = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise PdfError(f"{browser.name} produced no PDF (exit {result.returncode})"
                           + (": " + " | ".join(detail) if detail else ""))
        return data
