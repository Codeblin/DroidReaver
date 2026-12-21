"""Operator instruction files reach every agent whole, or are refused."""

from __future__ import annotations

from pathlib import Path

import pytest

from droidreaver.assessment.instructions import (
    MAX_INSTRUCTION_CHARS,
    InstructionError,
    load_instructions,
    store_instructions,
)
from droidreaver.assessment.models import SessionStatus
from droidreaver.providers import ToolCall
from droidreaver.providers.mock import Reply
from tests.test_assess_cli import _cli, _finish_script, cfg_path, env  # noqa: F401
from tests.test_agent import _agent, _call, sid, state, store  # noqa: F401

LONG = "# Rules\n\n" + "- keep to the login flow\n" * 200 + "- LAST-RULE"  # well over the old 600 / 4,000 cuts


def _file(folder: Path, name: str = "rules.md", text: str = LONG) -> Path:
    p = folder / name
    p.write_text(text, encoding="utf-8")
    return p


def _texts(request) -> str:
    return "\n".join(m.content for m in request.messages)


def test_the_whole_file_reaches_the_root_and_its_workers(state, tmp_path: Path) -> None:
    store_instructions(state, load_instructions("skip intents", [_file(tmp_path)]))
    delegate = ToolCall("c1", "delegate", {"objective": "look at storage", "areas": ["identity"]})
    script = [Reply(tool_calls=(delegate,))] + [Reply(tool_calls=(_call("finish", n, summary="d"),)) for n in range(6)]
    from droidreaver.assessment.agent import AgentLimits

    agent, provider = _agent(state, script, limits=AgentLimits(max_workers=1))
    agent.run()
    assert state.workers()
    worker = [r for r in provider.requests if "Your task (" in _texts(r)]
    root = [r for r in provider.requests if "Your task (" not in _texts(r)]
    assert worker and root
    for request in (root[0], worker[0]):
        text = _texts(request)
        assert LONG in text and "[file: rules.md]" in text and "skip intents" in text
        assert text.count("LAST-RULE") == 1  # in the briefing, not injected a second time


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_files_saved_by_windows_editors_are_read(tmp_path: Path, encoding: str) -> None:
    p = tmp_path / "r.md"
    p.write_bytes("Στόχος\r\nlogin only\r\n".encode(encoding))
    [i] = load_instructions(None, [p])
    assert i.text == "Στόχος\nlogin only"


@pytest.mark.parametrize(("raw", "message"), [
    (b"", "empty"),
    (b"\xff\xd8\xff\xe0 jpeg", "UTF-8"),
    (b"a\x00b", "not a text file"),
    (b"x" * (MAX_INSTRUCTION_CHARS + 1), "limit is"),
    (b"x" * (5 * MAX_INSTRUCTION_CHARS), "too large"),
])
def test_unusable_files_are_refused(tmp_path: Path, raw: bytes, message: str) -> None:
    p = tmp_path / "r.md"
    p.write_bytes(raw)
    with pytest.raises(InstructionError, match=message):
        load_instructions(None, [p])


def test_a_changed_file_replaces_its_earlier_version(state, tmp_path: Path) -> None:
    from droidreaver.assessment.agent import _operator_instructions

    p = _file(tmp_path, text="one")
    store_instructions(state, load_instructions("typed", [p]))
    assert store_instructions(state, load_instructions("typed", [p])) == []  # unchanged: nothing new
    _file(tmp_path, text="two")
    store_instructions(state, load_instructions(None, [p]))
    assert _operator_instructions(state, "root") == ["typed", "[file: rules.md]\ntwo"]
    assert len(state.events(action="operator.instruction")) == 3  # the old version stays in the log


def test_the_limit_counts_what_the_session_already_holds(state, tmp_path: Path) -> None:
    half = "x" * (MAX_INSTRUCTION_CHARS // 2 + 1)
    p = _file(tmp_path, "a.md", half)
    store_instructions(state, load_instructions(None, [p]))
    with pytest.raises(InstructionError):
        store_instructions(state, load_instructions(None, [_file(tmp_path, "b.md", half)]))
    p.write_text("y" + half, encoding="utf-8")
    assert store_instructions(state, load_instructions(None, [p]))  # a replacement does not count twice


def _args(command: str, apk: Path) -> list[str]:
    common = ["--authorized-by", "lab", "--max-tokens", "500000", "--workers", "0", "-y"]
    if command == "engage":
        return ["engage", "-t", str(apk), "--extended", *common]
    if command == "pentest":
        return ["pentest", str(apk), "--no-device", *common]
    return ["assess", str(apk), "--package", "com.example.app", "--depth", "extended", *common]


@pytest.mark.parametrize("command", ["engage", "assess", "pentest"])
def test_run_commands_take_several_files_and_text(env, tmp_path: Path, monkeypatch, command: str) -> None:  # noqa: F811
    from droidreaver.assessment.agent import _operator_instructions

    sessions, apk, script = env
    _finish_script(script)
    monkeypatch.chdir(tmp_path)
    r = _cli(*_args(command, apk), "-I", str(_file(tmp_path, "a.md", "AAA")), "-I",
             str(_file(tmp_path, "b.md", "BBB")), "-i", "CCC")
    assert r.exit_code == 0, r.output
    [session_id] = sessions.list_ids()
    with sessions.open(session_id) as st:
        assert _operator_instructions(st, "root") == ["[file: a.md]\nAAA", "[file: b.md]\nBBB", "CCC"]


@pytest.mark.parametrize("command", ["engage", "assess", "pentest"])
def test_a_bad_file_stops_the_command_before_a_session_exists(env, tmp_path: Path, command: str) -> None:  # noqa: F811
    sessions, apk, _script = env
    r = _cli(*_args(command, apk), "-I", str(_file(tmp_path, text="x" * (MAX_INSTRUCTION_CHARS + 1))))
    assert r.exit_code == 2 and "limit is" in r.output
    assert sessions.list_ids() == []


def test_session_run_takes_a_file_but_not_on_a_finished_session(env, tmp_path: Path, monkeypatch) -> None:  # noqa: F811
    from droidreaver.assessment.agent import _operator_instructions

    sessions, apk, script = env
    monkeypatch.chdir(tmp_path)
    r = _cli("session", "init", str(apk), "--package", "com.example.app", "--authorized-by", "lab",
             "--max-tokens", "500000", "--depth", "extended", "-y")
    assert r.exit_code == 0, r.output
    [session_id] = sessions.list_ids()
    rules = str(_file(tmp_path, text="focus on storage"))
    _finish_script(script)
    r = _cli("session", "run", session_id, "-I", rules, "-y")
    assert r.exit_code == 0, r.output
    assert "rules.md (16 characters)" in r.output
    with sessions.open(session_id) as st:
        assert st.session().status is SessionStatus.COMPLETED
        assert _operator_instructions(st, "root") == ["[file: rules.md]\nfocus on storage"]
    r = _cli("session", "run", session_id, "-i", "more", "-y")
    assert r.exit_code == 2 and "cannot be run" in r.output
    with sessions.open(session_id) as st:
        assert len(st.events(action="operator.instruction")) == 1
