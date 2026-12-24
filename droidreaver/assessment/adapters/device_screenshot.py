"""``device.screenshot`` - a picture of the target app's screen as report evidence.

Opt-in per session (``scope.screenshots``, ``--screenshots``) and read-only: it runs
``screencap`` and stores the PNG as an artifact. What the tool guarantees, rather than the prompt:

* It refuses when the session did not opt in, and for a device outside the scope.
* It refuses while another app, the lock screen or the notification shade is in front, checked
  before and after the capture, so other apps' content does not end up in the evidence.
* The caption is written by the agent, which never sees the picture. It is stored apart from what
  DroidReaver measured (device, foreground activity, time, size), so a report can label it.

The status bar is still part of a picture, and pixels cannot be redacted like text; reports that
redact leave pictures out unless the operator asks for them.
"""

from __future__ import annotations

import re
import struct

from droidreaver.assessment.adapters.console_bridge import _config
from droidreaver.assessment.adapters.device_tools import _check_serial, _require_online, _shell
from droidreaver.assessment.gateway import (
    OutputFile,
    ParamSpec,
    ToolContext,
    ToolFailure,
    ToolOutcome,
    ToolSpec,
    register,
)
from droidreaver.assessment.models import ErrorCategory, Risk, utc_now

VERSION = "1"
SCREENSHOT_KIND = "device-screenshot"
MAX_PER_SESSION = 40
MAX_BYTES = 20_000_000
CAPTION_MAX = 300
# A screen this well compressed is close to one flat colour, as a FLAG_SECURE window is when captured.
BLANK_BYTES_PER_PIXEL = 0.01

_FOCUS_RE = re.compile(r"mCurrentFocus=Window\{\S+ (?:u\d+ )?([^\s}]+)")
_RESUMED_RE = re.compile(r"ResumedActivity[:=]\s*ActivityRecord\{\S+ (?:u\d+ )?([^\s}]+/[^\s}]+)")
_SYSTEM_COVERS = ("NotificationShade", "StatusBar", "Keyguard")


def foreground(serial: str) -> str | None:
    """What is in front: ``package/activity``, the name of a system cover, or None when unknown."""
    m = _FOCUS_RE.search(_shell(serial, "dumpsys", "window", "displays").stdout)
    if m and ("/" in m.group(1) or m.group(1).startswith(_SYSTEM_COVERS)):
        return m.group(1)
    # A popup has no component name, and older Android does not print the focus here.
    m = _RESUMED_RE.search(_shell(serial, "dumpsys", "activity", "activities").stdout)
    return m.group(1) if m else None


def _check_foreground(ctx: ToolContext, serial: str) -> str | None:
    front = foreground(serial)
    if front is None:
        return None
    if "/" not in front:
        raise ToolFailure(f"no picture kept: the lock screen or notification shade ({front}) covers the app on "
                          f"{serial}. Ask the operator to clear it.", ErrorCategory.UNAVAILABLE)
    if not ctx.session.scope.permits_package(front.split("/", 1)[0]):
        raise ToolFailure(f"no picture kept: an app outside the scope is in front on {serial}. Bring the target app "
                          "to the front (device.start_activity) and take the picture again.", ErrorCategory.OUT_OF_SCOPE)
    return front


def png_size(data: bytes) -> tuple[int, int]:
    """Width and height of a complete PNG. Raises ToolFailure for anything else."""
    if len(data) < 45 or data[12:16] != b"IHDR" or b"IEND" not in data[-16:]:
        raise ToolFailure("the device returned an incomplete picture; try again")
    width, height = struct.unpack(">II", data[16:24])
    if not width or not height:
        raise ToolFailure("the device returned an empty picture")
    return width, height


def _screenshot(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.console_session import ConsoleBridgeError, ConsoleSession

    if not ctx.session.scope.screenshots:
        raise ToolFailure("screenshots are off for this session (the operator turns them on with --screenshots)",
                          ErrorCategory.POLICY_DENIED)
    caption = " ".join(params["caption"].split())
    if not caption or len(caption) > CAPTION_MAX:
        raise ToolFailure(f"caption must be 1..{CAPTION_MAX} characters", ErrorCategory.INVALID_PARAMS)
    if len(ctx.state.artifacts(kind=SCREENSHOT_KIND)) >= MAX_PER_SESSION:
        raise ToolFailure(f"this session already has {MAX_PER_SESSION} pictures, the limit", ErrorCategory.POLICY_DENIED)
    serial = _check_serial(params["device"])
    _require_online(serial)
    _check_foreground(ctx, serial)
    try:
        png = ConsoleSession(_config(), serial=serial).screenshot()
    except ConsoleBridgeError as e:
        raise ToolFailure(str(e)) from None
    captured_at = utc_now()
    activity = _check_foreground(ctx, serial)
    if len(png) > MAX_BYTES:
        raise ToolFailure(f"the picture is larger than {MAX_BYTES // 1_000_000} MB")
    width, height = png_size(png)

    warnings = []
    if activity is None:
        warnings.append("could not tell which app was in front; the operator should check the picture before sharing it")
    if len(png) < width * height * BLANK_BYTES_PER_PIXEL:
        warnings.append("the picture is almost blank. Android captures a window protected with FLAG_SECURE as black, "
                        "so it may show nothing")
    data = {"device": serial, "caption": caption, "activity": activity, "captured_at": captured_at,
            "mime": "image/png", "width": width, "height": height, "bytes": len(png)}
    return ToolOutcome(
        summary=f"Picture of {activity or 'the screen'} on {serial} stored ({width}x{height}).",
        data=data, warnings=warnings,
        files=[OutputFile("screenshot.png", png, kind=SCREENSHOT_KIND)])


register(ToolSpec(
    name="device.screenshot",
    version=VERSION,
    description=(
        "Take a picture of the target app's screen on an authorized device, as evidence for the report. The target "
        "app must be in front. You do not get to see the picture. It appears in the report under each finding that "
        "cites this invocation as supporting evidence."
    ),
    risk=Risk.READ_ONLY, handler=_screenshot,
    params={"device": ParamSpec("device", description="Serial of a device authorized in the session scope"),
            "caption": ParamSpec("str", description=f"What was done to reach this screen, max {CAPTION_MAX} characters")},
    requires=("adb",), timeout_s=120.0,
))
