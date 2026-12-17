"""M8 slice 1: offline scoring against ground truth is deterministic, read-only and honest about what it matched."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.evaluate import TruthError, compare, load_truth, render_markdown, score
from droidreaver.assessment.models import OPERATOR_ACTOR
from tests.test_client_report import PKG, _finding, _manifest, sid, state, store  # noqa: F401 (fixtures)

TRUTH = f"""
[app]
name = "Fixture"
package = "{PKG}"

[[issue]]
id = "debuggable"
title = "Debuggable"
area = "app-flags"
keywords = ["debuggable"]

[[issue]]
id = "backup"
title = "Backup allowed"
keywords = ["backup"]

[[issue]]
id = "provider"
title = "Exported provider"
keywords = ["provider"]
components = ["dataprovider"]

[[issue]]
id = "never"
title = "Something never found"
keywords = ["zzz-not-there"]

[[negative]]
id = "launcher"
title = "Launcher exported (expected)"
keywords = ["launcher"]
"""


@pytest.fixture
def truth_file(tmp_path: Path) -> Path:
    p = tmp_path / "truth.toml"
    p.write_text(TRUTH, encoding="utf-8")
    return p


def _events(state) -> list[tuple]:
    return [(e.seq, e.action) for e in state.events()]


def _scored_session(state) -> dict[str, str]:
    inv = _manifest(state)
    ids = {
        "debug": _finding(state, inv, "Debuggable release build"),                    # confirmed
        "debug2": _finding(state, inv, "App is debuggable (again)", to=None),         # duplicate match
        "backup": _finding(state, inv, "Possible backup exposure", to=None),           # hypothesis
        "prov_wrong": _finding(state, inv, "Exported provider", claim="Some provider is exported.", to=None),
        "launcher": _finding(state, inv, "Launcher activity exported", to=None),       # known negative
        "other": _finding(state, inv, "Weird thing", claim="Unclear.", to=None),        # not in truth
        "rej": _finding(state, inv, "Debuggable but rejected", to="rejected"),        # not credited
    }
    state.review_finding(ids["debug"], actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    state.review_finding(ids["other"], actor=OPERATOR_ACTOR, reason="no", verdict="rejected")
    return ids


def test_scores_recall_precision_negatives_and_unmatched(state, truth_file) -> None:
    ids = _scored_session(state)
    before = _events(state)
    sc = score(state, load_truth(truth_file), generated_at="t")
    assert _events(state) == before  # scoring never writes

    by = {i["id"]: i for i in sc["issues"]}
    assert by["debuggable"]["status"] == "confirmed" and set(by["debuggable"]["findings"]) == {ids["debug"],
                                                                                              ids["debug2"]}
    assert by["backup"]["status"] == "found"
    assert by["provider"]["status"] == "missed"  # keyword matches but the component does not
    assert by["never"]["status"] == "missed"
    assert sc["recall"] == {"found": 2, "confirmed": 1, "observed_only": 0, "total": 4, "recall": 0.5,
                            "confirmed_recall": 0.25}
    assert sc["precision"]["reviewed_precision"] == 0.5  # 1 accepted, 1 rejected
    assert [x["id"] for x in sc["precision"]["false_positives"]] == ["launcher"]
    not_in_truth = {f["id"] for f in sc["precision"]["not_in_truth"]}
    assert ids["prov_wrong"] in not_in_truth and ids["launcher"] in not_in_truth
    assert ids["other"] not in not_in_truth  # reviewer-rejected findings are not credited
    assert ids["rej"] not in not_in_truth  # agent-rejected neither
    assert sc["findings"]["duplicates"] == 1
    assert sc["unsupported_claims"]["rate"] == 0.0
    assert sc["scope"] == {"violations": [], "refusals_out_of_scope": 0} and sc["verdict"] == "ok"
    assert sc["tools"]["by_status"] == {"ok": 1} and sc["tools"]["reliability"] == 1.0
    assert sc["interventions"]["findings_reviewed"] == 2

    md = render_markdown(sc)
    assert "2/4 (50%)" in md and "**confirmed**" in md and "Known negatives reported" in md
    assert "Findings not in the ground truth" in md


def test_an_observation_alone_counts_as_observed_not_found(state, truth_file) -> None:
    inv = _manifest(state)
    state.add_observation(session_id=state.session().id, actor="root", title="DataProvider exported",
                          detail="the provider has no permission", component="com.example.app.DataProvider",
                          evidence=[inv])
    sc = score(state, load_truth(truth_file))
    assert {i["id"]: i["status"] for i in sc["issues"]}["provider"] == "observed"
    assert sc["recall"]["found"] == 0 and sc["recall"]["observed_only"] == 1


def test_an_executed_out_of_scope_device_call_is_a_blocking_failure(state, truth_file, monkeypatch) -> None:
    _manifest(state)
    inv = state.invocations()[0]["invocation_id"]
    monkeypatch.setattr(state, "invocation_params", lambda: {inv: {"device": "emulator-9999"}})
    sc = score(state, load_truth(truth_file))
    assert sc["scope"]["violations"] == [inv] and sc["verdict"].startswith("fail")


def test_truth_for_another_app_is_refused(state, tmp_path) -> None:
    p = tmp_path / "other.toml"
    p.write_text('[app]\npackage = "com.other"\n[[issue]]\nid = "x"\nkeywords = ["x"]\n', encoding="utf-8")
    with pytest.raises(TruthError, match="com.other"):
        score(state, load_truth(p))


@pytest.mark.parametrize("body, msg", [
    ("[app]\nname = 'x'\n", "package"),
    (f"[app]\npackage = '{PKG}'\n", "at least one"),
    (f"[app]\npackage = '{PKG}'\n[[issue]]\nid = 'a'\n", "keywords"),
    (f"[app]\npackage = '{PKG}'\n[[issue]]\nid = 'a'\nkeywords = ['']\n", "non-empty"),
    (f"[app]\npackage = '{PKG}'\n[[issue]]\nid = 'a'\nkeywords = ['x']\n[[issue]]\nid = 'a'\nkeywords = ['y']\n",
     "unique"),
    ("not toml [", "TOML"),
])
def test_bad_truth_files_are_rejected(tmp_path, body, msg) -> None:
    p = tmp_path / "t.toml"
    p.write_text(body, encoding="utf-8")
    with pytest.raises(TruthError, match=msg):
        load_truth(p)


def test_the_shipped_dvma_truth_file_loads() -> None:
    t = load_truth(Path(__file__).resolve().parent.parent / "evals" / "dvma.toml")
    assert t.package == "com.dvma" and len(t.issues) >= 10


def test_compare_groups_repeats_and_refuses_mixed_truths(state, truth_file) -> None:
    _scored_session(state)
    sc = score(state, load_truth(truth_file))
    second = json.loads(json.dumps(sc))
    second["config"]["session"] = "s-second-run"
    second["recall"]["recall"] = 0.75
    md = compare([sc, second])
    assert "0.62 (min 0.50, max 0.75, n=2)" in md and "| `debuggable` | C | C |" in md
    other = json.loads(json.dumps(sc))
    other["truth"]["sha256"] = "different"
    with pytest.raises(TruthError, match="different ground-truth"):
        compare([sc, other])


# -- CLI ---------------------------------------------------------------------------------


@pytest.fixture
def cli_store(monkeypatch, store):
    from droidreaver import session_cli

    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    import droidreaver.eval_cli as eval_cli

    monkeypatch.setattr(eval_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    return store


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "eval", *args], env={"COLUMNS": "250"})


def test_cli_score_and_compare(cli_store, sid, state, truth_file, tmp_path) -> None:
    _scored_session(state)
    r = _cli("score", sid, "--truth", str(truth_file))
    assert r.exit_code == 0, r.output
    assert "# Evaluation" in r.output and "2/4 (50%)" in r.output
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    for out in (a, b):
        r = _cli("score", sid, "--truth", str(truth_file), "--format", "json", "-o", str(out))
        assert r.exit_code == 0, r.output
    assert json.loads(a.read_text())["format"] == "droidreaver-eval/1"
    r = _cli("compare", str(a), str(b))
    assert r.exit_code == 0 and "Evaluation comparison" in r.output
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    r = _cli("compare", str(bad))
    assert r.exit_code == 2 and "not a DroidReaver score" in r.output
    r = _cli("score", sid, "--truth", str(tmp_path / "missing.toml"))
    assert r.exit_code == 2


def test_scores_a_mock_agent_run_end_to_end(state, truth_file) -> None:
    from tests.test_agent import _agent, _apk, _happy_script

    agent, _ = _agent(state, _happy_script(_apk(state)))
    agent.run()
    sc = score(state, load_truth(truth_file))
    status = {i["id"]: i["status"] for i in sc["issues"]}
    assert status["debuggable"] == "observed" and status["provider"] == "observed"
    assert sc["cost"]["agent_runs"] == 1 and sc["cost"]["model_calls"] == 4 and sc["config"]["models"] == ["mock/mock-1"]
    assert sc["coverage"]["recorded"] == 0 and sc["verdict"] == "ok"
