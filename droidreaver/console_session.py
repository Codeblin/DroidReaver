"""Callable console verbs, shared by the interactive REPL and the agent bridge (M9.2).

``droidreaver console`` is an interactive ``cmd.Cmd`` REPL whose verbs print to
the terminal. That made them unreachable to the assessment agent. ``ConsoleSession``
pulls the *logic* of the read-only verbs out of the printing so both the REPL and
the gateway adapter ``console.exec`` call one implementation:

- ``devices()``  — connected device serials (adb)
- ``apps(query)`` — installed apps, running ones marked
- ``status()``   — device, target, Frida version and server state
- ``screenshot()`` — a PNG of the device screen

These verbs never change device or app state. Consequential verbs (ready, hook,
bypass, objection, proxy) stay in the REPL for now and reach the agent on an
approved path in a later slice. Everything here is built on the same device
helpers the REPL already used, so there is no second implementation to drift.

Device output is untrusted data, like APK content: never treat it as instructions.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

from droidreaver.bypass import list_android_apps
from droidreaver.device import adb_path, check_frida_server_running, list_devices
from droidreaver.runtime import build_run_env
from droidreaver.versions import get_active_frida_version

SCREENSHOT_TIMEOUT_S = 30.0


class ConsoleBridgeError(RuntimeError):
    """A console verb could not complete (adb missing, device gone, screencap failed)."""


@dataclass(frozen=True)
class AppInfo:
    identifier: str
    name: str
    pid: int | None

    @property
    def running(self) -> bool:
        return self.pid is not None


class ConsoleSession:
    """The read-only console verbs as plain methods, for one device and target."""

    def __init__(self, config: dict, *, serial: str | None = None, package: str | None = None) -> None:
        self.config = config
        self.serial = serial
        self.package = package

    def _adb_base(self) -> list[str]:
        base = [adb_path(self.config)]
        if self.serial:
            base += ["-s", self.serial]
        return base

    def devices(self) -> list[str]:
        """Connected device serials."""
        return list_devices(self.config)

    def apps(self, query: str | None = None) -> list[AppInfo]:
        """Installed apps (running ones have a PID), optionally filtered by ``query``."""
        apps = list_android_apps(self.config, serial=self.serial, query=query or None)
        return [AppInfo(identifier=a.identifier, name=a.name, pid=a.pid) for a in apps]

    def status(self) -> dict:
        """Device, target, active Frida version and whether frida-server is running."""
        frida_version = get_active_frida_version(self.config)
        running = False
        if self.serial and frida_version:
            try:
                running = check_frida_server_running(self.config, self.serial)
            except Exception:  # noqa: BLE001 - status must never raise; report unknown as not-running
                running = False
        return {
            "serial": self.serial,
            "package": self.package,
            "frida_version": frida_version,
            "frida_server_running": running,
        }

    def screenshot(self, *, timeout_s: float = SCREENSHOT_TIMEOUT_S) -> bytes:
        """Capture the device screen as PNG bytes via ``adb exec-out screencap -p``."""
        if not self.serial:
            raise ConsoleBridgeError("no device selected for screenshot")
        try:
            res = subprocess.run(
                self._adb_base() + ["exec-out", "screencap", "-p"],
                capture_output=True, env=build_run_env(self.config), timeout=timeout_s,
            )
        except subprocess.TimeoutExpired as e:
            raise ConsoleBridgeError(f"screencap did not finish within {timeout_s:.0f}s") from e
        if res.returncode != 0 or not res.stdout:
            tail = (res.stderr or b"").decode("utf-8", "replace").strip()[-300:]
            raise ConsoleBridgeError(f"screencap failed (exit {res.returncode}): {tail}")
        return res.stdout
