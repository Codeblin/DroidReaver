"""Tests for device / frida-server helpers."""

from unittest.mock import patch

from droidreaver.device import (
    FridaServerStatus,
    adb_path,
    device_has_su,
    device_is_rooted,
    download_frida_server,
    get_needed_frida_arches,
    get_local_frida_version,
    frida_server_user,
    restart_frida_server,
)


def test_adb_path_finds_managed_platform_tools(tmp_path, monkeypatch):
    tools = tmp_path / ".droidreaver" / "tools"
    adb = tools / "adb" / "bin" / "adb"
    adb.parent.mkdir(parents=True)
    adb.write_text("#!/bin/sh\n", encoding="utf-8")
    cfg = {"settings": {"adb_path": "adb", "install_dir": str(tools)}}

    monkeypatch.setattr("droidreaver.device.which", lambda _name: None)
    monkeypatch.setattr("droidreaver.device.detect_platform", lambda: "linux")

    assert adb_path(cfg) == str(adb)


def test_needed_frida_arches_includes_32bit_companion():
    cfg = {"settings": {"adb_path": "adb"}}
    with patch("droidreaver.device.get_device_arch", return_value="x86_64"):
        with patch(
            "droidreaver.device.get_cpu_abilist",
            return_value=["x86_64", "x86"],
        ):
            assert get_needed_frida_arches(cfg) == ["x86_64", "x86"]


def test_needed_frida_arches_skips_x86_on_64bit_plus_arm_translation():
    cfg = {"settings": {"adb_path": "adb"}}
    with patch("droidreaver.device.get_device_arch", return_value="x86_64"):
        with patch(
            "droidreaver.device.get_cpu_abilist",
            return_value=["x86_64", "arm64-v8a"],
        ):
            assert get_needed_frida_arches(cfg) == ["x86_64"]


def test_download_frida_server_reuses_cached_file(tmp_path):
    dest = tmp_path / "frida-server-17.25.1-android-x86_64"
    dest.write_bytes(b"x" * 2048)
    with patch("droidreaver.device.requests.get") as get:
        result = download_frida_server("17.25.1", "x86_64", dest)
    assert result == dest
    get.assert_not_called()


def test_device_has_su_true():
    cfg = {"settings": {"adb_path": "adb"}}
    with patch("droidreaver.device.adb_path", return_value="adb"):
        with patch("droidreaver.device.run_cmd") as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = "uid=0(root) gid=0(root)"
            assert device_has_su(cfg) is True


def test_device_is_rooted_via_adbd_without_su():
    cfg = {"settings": {"adb_path": "adb"}}

    def fake_run(cmd, **kwargs):
        class Result:
            returncode = 1
            stdout = ""

        result = Result()
        if "su" in cmd:
            return result
        result.returncode = 0
        result.stdout = "uid=0(root) gid=0(root)"
        return result

    with patch("droidreaver.device.adb_path", return_value="adb"):
        with patch("droidreaver.device.run_cmd", side_effect=fake_run):
            assert device_has_su(cfg) is False
            assert device_is_rooted(cfg) is True


def test_get_local_frida_version_uses_droidreaver_env(monkeypatch):
    captured = {}

    def fake_env(config):
        return {"PATH": "/tmp/frida-venv/bin"}

    def fake_run(cmd, *, env=None, timeout=None, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = env
        captured["timeout"] = timeout

        class Result:
            returncode = 0
            stdout = "17.15.5\n"
            stderr = ""

        return Result()

    monkeypatch.setattr("droidreaver.runtime.build_run_env", fake_env)
    monkeypatch.setattr("droidreaver.device.run_cmd", fake_run)

    assert get_local_frida_version({"active": {"frida": "17.15.5"}}) == "17.15.5"
    assert captured["cmd"] == "frida --version"
    assert captured["env"] == {"PATH": "/tmp/frida-venv/bin"}


def test_frida_server_user_reads_root_uid():
    cfg = {"settings": {"adb_path": "adb"}}
    with patch("droidreaver.device.frida_server_pid", return_value="1234"):
        with patch("droidreaver.device.adb_path", return_value="adb"):
            with patch("droidreaver.device.run_cmd") as mock_run:
                mock_run.return_value.returncode = 0
                mock_run.return_value.stdout = "Uid:\t0\t0\t0\t0\n"
                assert frida_server_user(cfg) == "root"


def test_restart_frida_server_uses_su_when_rooted():
    cfg = {"settings": {"adb_path": "adb"}}
    rooted = FridaServerStatus(running=True, user="root", device_rooted=True)
    with patch("droidreaver.device.adb_path", return_value="adb"):
        with patch("droidreaver.device.try_adb_root", return_value=False):
            with patch("droidreaver.device.device_has_su", return_value=True):
                with patch("droidreaver.device._kill_frida_server"):
                    with patch("droidreaver.device.ensure_frida_tcp_forward", return_value="127.0.0.1:27042"):
                        with patch("droidreaver.device.run_cmd") as mock_run:
                            with patch("droidreaver.device.frida_server_status") as status:
                                status.side_effect = [
                                    FridaServerStatus(running=True, user="shell", device_rooted=True),
                                    rooted,
                                    rooted,
                                ]
                                result = restart_frida_server(cfg)

    assert result.runs_as_root
    su_calls = [c for c in mock_run.call_args_list if "su" in c.args[0]]
    assert su_calls


def test_restart_frida_server_uses_adbd_root_without_su():
    cfg = {"settings": {"adb_path": "adb"}}
    with patch("droidreaver.device.adb_path", return_value="adb"):
        with patch("droidreaver.device.try_adb_root", return_value=True):
            with patch("droidreaver.device.device_has_su", return_value=False):
                with patch("droidreaver.device._kill_frida_server"):
                    with patch("droidreaver.device.ensure_frida_tcp_forward", return_value="127.0.0.1:27042"):
                      with patch("droidreaver.device.run_cmd") as mock_run:
                        with patch(
                            "droidreaver.device.frida_server_status",
                            return_value=FridaServerStatus(
                                running=True, user="root", device_rooted=True
                            ),
                        ):
                            result = restart_frida_server(cfg)

    assert result.runs_as_root
    started = [c.args[0] for c in mock_run.call_args_list]
    assert any("frida-server" in " ".join(cmd) for cmd in started)
    assert not any("su" in cmd for cmd in started)


def test_frida_start_strategies_detach_io_so_adb_shell_returns():
    # Every root start strategy must detach stdin/stdout/stderr and background frida-server, so
    # `adb shell` returns instead of blocking on the open pipe (the engage dynamic-phase hang).
    from droidreaver.device import _root_frida_start_strategies

    strategies = _root_frida_start_strategies("/data/local/tmp/frida-server")
    assert strategies
    for strat in strategies:
        cmd = strat[-1]  # the shell command string passed to su -c
        assert ">/dev/null" in cmd and "2>&1" in cmd and "</dev/null" in cmd, cmd
        assert cmd.rstrip().endswith("&"), cmd


def test_restart_frida_server_bounds_every_adb_call():
    # No adb call in the frida-start path may be unbounded, or the agent run can hang forever.
    cfg = {"settings": {"adb_path": "adb"}}
    rooted = FridaServerStatus(running=True, user="root", device_rooted=True)
    with patch("droidreaver.device.adb_path", return_value="adb"), \
         patch("droidreaver.device.try_adb_root", return_value=False), \
         patch("droidreaver.device.device_has_su", return_value=True), \
         patch("droidreaver.device._kill_frida_server"), \
         patch("droidreaver.device.ensure_frida_tcp_forward", return_value="127.0.0.1:27042"), \
         patch("droidreaver.device.run_cmd") as mock_run, \
         patch("droidreaver.device.frida_server_status", side_effect=[rooted, rooted, rooted]):
        restart_frida_server(cfg)
    assert mock_run.call_args_list
    for c in mock_run.call_args_list:
        assert c.kwargs.get("timeout"), f"unbounded run_cmd in frida start path: {c}"


def test_no_unbounded_adb_run_cmd_in_device_and_bypass():
    # Regression guard: every adb/frida run_cmd in these modules must pass a hard timeout, so a
    # stuck device call can never hang (and leave) an uncancellable agent run.
    import pathlib
    import re

    import droidreaver.device as _d

    targets = [pathlib.Path(_d.__file__), pathlib.Path(_d.__file__).parent / "bypass.py"]
    unbounded = []
    for path in targets:
        src = path.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(src):
            if re.search(r"\brun_cmd\(", src[i]):
                depth = 0
                j = i
                buf = []
                while j < len(src):
                    buf.append(src[j])
                    depth += src[j].count("(") - src[j].count(")")
                    if depth <= 0:
                        break
                    j += 1
                if "timeout" not in "\n".join(buf):
                    unbounded.append(f"{path.name}:{i + 1}")
                i = j + 1
            else:
                i += 1
    assert not unbounded, f"unbounded run_cmd (adb can hang the run): {unbounded}"
