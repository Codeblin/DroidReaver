"""code.search against slow regular expressions: static guard, soft deadline, hard kill."""

from __future__ import annotations

import re
import sys
import textwrap
import time
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import code_tools
from droidreaver.assessment.adapters.code_tools import UnsafeRegex, check_regex
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.models import Depth, ErrorCategory, Scope, ToolStatus
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"

# The decompiled sources hold one adversarial line: a long run of "a" that
# never ends the way (a+)+$ wants, so a backtracking engine never finishes it.
FAKE_JADX = textwrap.dedent(
    """
    import sys, pathlib
    args = sys.argv[1:]
    src = pathlib.Path(args[args.index("-d") + 1]) / "sources"
    files = {
        "com/example/app/MainActivity.java": "package com.example.app;\\n\\npublic class MainActivity {\\n"
            "    String KEY = \\"sk_live_x\\";\\n    String URL = \\"https://api.example.com/v1\\";\\n}\\n",
        "com/example/app/Evil.java": "package com.example.app;\\nclass Evil {\\n    // " + "a" * 1500 + "!\\n}\\n",
        "androidx/core/Util.java": "package androidx.core;\\nclass Util { String u = \\"http://example.org\\"; }\\n",
    }
    for rel, text in files.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    """
)


@pytest.fixture
def state(tmp_path: Path):
    store = SessionStore(tmp_path / "sessions")
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.DEEP, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
        yield st


@pytest.fixture
def gw(state, tmp_path, monkeypatch) -> ToolGateway:
    script = tmp_path / "fake_jadx.py"
    script.write_text(FAKE_JADX)
    monkeypatch.setattr(code_tools, "_jadx_argv", lambda: ([sys.executable, str(script)], None))
    return ToolGateway(state, prereq_check=lambda _name: True)


@pytest.fixture
def src(state, gw) -> str:
    r = gw.invoke("code.decompile", {"apk": state.artifacts(kind="apk")[0].id})
    assert r.ok, r.summary
    return r.artifacts[0]


def _search(gw: ToolGateway, src: str, pattern: str, **kw):
    return gw.invoke("code.search", {"artifact": src, "pattern": pattern, **kw})


# -- static guard ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern, reason",
    [
        (r"(a+)+$", "nested quantifiers"),
        (r"(\w+\s?)*$", "nested quantifiers"),
        (r"(?:\.\w+)+", "nested quantifiers"),
        (r"(\d{1,3}\.)+", "nested quantifiers"),
        (r"(?=(a*)*)", "nested quantifiers"),  # inside a lookahead too
        (r"(a|a)*$", "repeated alternatives"),
        (r"(a|ab)*c", "repeated alternatives"),
        (r"(?:\w\w|_x)+", "repeated alternatives"),
        (r"(?:Ax|ab)+", "repeated alternatives"),  # overlap only when ignoring case
        (r"\w*\w*!", "adjacent"),
        (r"[a-z]+[0-9a-f]+x", "adjacent"),
        (r".*.*=", "adjacent"),
        (r"\w+\s?\w+!", "adjacent"),  # an optional item does not separate them
        (r"\w{1,500}\w{1,500}", "adjacent"),  # long bounded runs count as open-ended
        (r"(a)\1", "backreferences"),
        (r"(?P<q>['\"]).*(?P=q)", "backreferences"),
        (r"(a)?(?(1)b|c)", "conditional"),
        ("a" * (code_tools.PATTERN_MAX + 1), "longer than"),
    ],
)
def test_check_regex_rejects_backtracking_shapes(pattern, reason) -> None:
    with pytest.raises(UnsafeRegex, match=reason):
        check_regex(pattern, re.IGNORECASE)


@pytest.mark.parametrize(
    "pattern",
    [
        r"get\w+Extra",
        r"https?://[^\s\"]+",
        r"[Ss]ecret\w*\s*=\s*\"[^\"]+\"",
        r"\w+\s*=",  # adjacent but disjoint characters
        r"\w+_\w+",  # separated by a mandatory character
        r"(\d{1,3}\.){3}\d{1,3}",  # nested, but small and bounded
        r"(?:foo|bar)+",  # repeated alternatives with distinct first characters
        r"(?:http|https)://",
        r"AKIA[0-9A-Z]{16}",
        r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b",
        r"(?<=\")[A-Za-z0-9+/]{40,}={0,2}",
        r".*foo.*bar",  # legal: two runs with a mandatory literal between (the kill switch covers it)
    ],
)
def test_check_regex_accepts_common_patterns(pattern) -> None:
    check_regex(pattern, re.IGNORECASE)


def test_check_regex_case_sensitivity_matters_for_overlap() -> None:
    check_regex(r"(?:Ax|ab)+", 0)
    with pytest.raises(UnsafeRegex):
        check_regex(r"(?i)(?:Ax|ab)+", 0)  # inline flag is honoured


def test_check_regex_passes_syntax_errors_through() -> None:
    with pytest.raises(re.error):
        check_regex("(", 0)


# -- code.search ------------------------------------------------------------------------------


def test_rejected_regex_is_invalid_params_with_a_hint(gw, src) -> None:
    r = _search(gw, src, r"(a+)+$", regex=True)
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS
    assert "rejected" in r.summary and "nested quantifiers" in r.summary


def test_oversized_repeat_count_is_invalid_params(gw, src) -> None:
    r = _search(gw, src, "a{99999999999}", regex=True)
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


def test_literal_text_that_looks_like_a_bad_regex_is_still_searchable(gw, src) -> None:
    r = _search(gw, src, r"(a+)+$")  # literal mode: escaped, never checked or run as a regex
    assert r.ok and r.data["matches"] == 0 and not r.warnings


def test_regex_search_runs_in_child_and_matches(gw, src) -> None:
    r = _search(gw, src, r"https?://[\w./]+", regex=True)
    assert r.ok, r.summary
    assert r.data["matches"] == 2 and r.data["files"] == 2
    assert any(h.startswith("com/example/app/MainActivity.java:5:") for h in r.data["results"])
    assert "incomplete" not in r.data and not r.warnings

    scoped = _search(gw, src, r"sk_\w+", regex=True, prefix=PKG, ignore_case=False)
    assert scoped.ok and scoped.data["matches"] == 1 and scoped.data["prefix"] == "com/example/app"


def test_regex_and_literal_searches_agree(gw, src) -> None:
    lit = _search(gw, src, "example")
    rx = _search(gw, src, "example", regex=True)
    assert lit.ok and rx.ok
    assert (lit.data["matches"], lit.data["files"], lit.data["results"]) == (
        rx.data["matches"], rx.data["files"], rx.data["results"])


def test_soft_deadline_stops_between_lines(gw, src, monkeypatch) -> None:
    monkeypatch.setattr(code_tools, "SEARCH_TIME_S", 0.0)
    for kw in ({}, {"regex": True}):
        r = _search(gw, src, "class", **kw)
        assert r.ok and r.data["incomplete"] is True
        assert "incomplete" in r.summary and any("stopped after" in w for w in r.warnings)


def test_runaway_regex_is_killed_and_keeps_partial_results(gw, src, monkeypatch) -> None:
    # Skip the static guard to prove the kill switch works on its own.
    monkeypatch.setattr(code_tools, "check_regex", lambda *_a, **_k: None)
    monkeypatch.setattr(code_tools, "SEARCH_TIME_S", 1.0)
    monkeypatch.setattr(code_tools, "SEARCH_KILL_GRACE_S", 1.0)
    # Matches "package ..." lines quickly, then hangs on the long line in Evil.java.
    pattern = r"^package|(a+)+$"
    start = time.monotonic()
    r = _search(gw, src, pattern, regex=True, prefix=PKG)
    elapsed = time.monotonic() - start
    assert r.ok, r.summary
    assert elapsed < 15, elapsed
    assert r.data["incomplete"] is True
    assert any("killed" in w for w in r.warnings)
    assert r.data["matches"] >= 1 and all(h.startswith("com/example/app/") for h in r.data["results"])


def test_child_failure_is_reported(gw, src, monkeypatch) -> None:
    monkeypatch.setattr(code_tools, "check_regex", lambda *_a, **_k: None)
    monkeypatch.setattr(code_tools._codescan, "__file__", str(Path(code_tools.__file__).parent / "missing.py"))
    r = _search(gw, src, "x+", regex=True)
    assert r.status is ToolStatus.ERROR and "regex search failed" in r.summary
