"""Depth profiles and coverage areas (milestone M4, blueprint 05).

A depth profile is an intent setting: it tells the agent how thorough to be
and which coverage areas the operator expects an answer for. It also sets how
many steps one worker may take. It never changes scope, tools, permissions or
the budget; those are set independently.

Coverage areas are a fixed catalog. The agent records a status for an area
(covered, partial, not applicable or gap) and the report shows every expected
area, including the ones nobody looked at. Recording "gap" is a normal,
honest outcome when the available tools cannot answer the question.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from droidreaver.assessment.models import Depth


class CoverageStatus(str, Enum):
    COVERED = "covered"  # examined with the available tools; evidence cited
    PARTIAL = "partial"  # examined in part; the note says what is missing
    NOT_APPLICABLE = "not_applicable"  # does not apply to this app; evidence cited
    GAP = "gap"  # not examined; the note says why (missing tool, needs runtime, ...)


# Statuses that are claims about the app and must cite tool evidence.
EVIDENCE_REQUIRED = frozenset({CoverageStatus.COVERED, CoverageStatus.PARTIAL, CoverageStatus.NOT_APPLICABLE})


@dataclass(frozen=True)
class CoverageArea:
    id: str
    title: str
    description: str


AREAS: dict[str, CoverageArea] = {
    a.id: a
    for a in (
        CoverageArea("identity", "Package identity",
                     "Package name against scope, version, minSdk / targetSdk."),
        CoverageArea("app-flags", "Application flags",
                     "debuggable, allowBackup, usesCleartextTraffic and whether a network security config is set."),
        CoverageArea("exported-components", "Exported components",
                     "Activities, services, receivers and providers reachable by other apps, and what protects them."),
        CoverageArea("permissions", "Permissions",
                     "Requested permissions, custom permissions and their protection levels."),
        CoverageArea("package-structure", "Package structure",
                     "DEX files, assets, nested archives and framework hints from the package layout."),
        CoverageArea("signing", "Signing",
                     "Which signature schemes are present in the package."),
        CoverageArea("native-code", "Native code inventory",
                     "Native libraries per ABI."),
        CoverageArea("network-config", "Network security configuration",
                     "Content of the network security config: cleartext rules, trust anchors, pinning."),
        CoverageArea("component-code", "Code behind exported components",
                     "How exported components handle intents, extras, URIs and caller identity."),
        CoverageArea("data-storage", "Local data storage",
                     "Where the app stores data and whether sensitive data is protected."),
        CoverageArea("webviews", "WebViews",
                     "WebView settings, JavaScript bridges and the content they load."),
        CoverageArea("crypto", "Cryptography and Keystore",
                     "Algorithms, key handling and Keystore use."),
    )
}


@dataclass(frozen=True)
class DepthProfile:
    depth: Depth
    intent: str
    guidance: str
    areas: tuple[str, ...]  # coverage areas the operator expects a status for
    worker_steps: int  # most model calls one worker may make


_BASIC = ("identity", "app-flags", "exported-components", "permissions")
_EXTENDED = _BASIC + ("package-structure", "signing", "native-code", "network-config", "component-code")
_DEEP = _EXTENDED + ("data-storage", "webviews", "crypto")

# DroidReaver is an Android penetration-testing tool that hunts for exploitable bugs (bug-bounty /
# authorized exploitation), not compliance coverage. The skill is JUDGEMENT, not brute force: it does
# not check everything. It forms a plan, decides what matters, and picks the technique each lead needs -
# static analysis to work out the exact question to answer, dynamic analysis to answer it, and reverse
# engineering or patching only when a lead actually calls for it. Reverse engineering is one tool among
# many, never the default. Every depth aims at the same goal - a validated, exploitable finding with a
# proof of concept - and differs only in how far it will go. A finding is claimed only with evidence; an
# untriggered lead is an observation with a precise question, never a confirmed bug. All depths stay
# strictly within the authorized scope.
DEPTH_PROFILES: dict[Depth, DepthProfile] = {
    Depth.BASIC: DepthProfile(
        Depth.BASIC,
        "Low-hanging fruit.",
        "Hunt for the quick, high-probability exploitable issues and prove the cheap ones. Map the attack "
        "surface fast (flags, exported components that take caller input, obvious hardcoded or live secrets, "
        "cleartext traffic, world-reachable providers), then confirm the ones you can cheaply trigger. Stay "
        "mostly static and shallow: do not reverse-engineer or chase deep leads here. Stay within the "
        "authorized scope. Record coverage for each expected area so nothing is silently skipped.",
        _BASIC,
        worker_steps=20,
    ),
    Depth.EXTENDED: DepthProfile(
        Depth.EXTENDED,
        "Go a bit deeper, with a plan.",
        "Hunt harder and more deliberately. After mapping the surface, use static analysis to decide which "
        "components, deep links, providers, storage and network behaviour are worth testing and what exact "
        "question each raises, then answer the ones that matter at runtime where a device is in scope (a crafted "
        "intent, a provider query, a focused Frida hook). Drive a lead to a PoC rather than only noting it; an "
        "untriggered lead is an observation with a precise question. Do not test everything - pick what matters "
        "and think about chaining. Record coverage for every expected area; where a tool you do not have is "
        "needed, record a gap and a precise question.",
        _EXTENDED,
        worker_steps=40,
    ),
    Depth.DEEP: DepthProfile(
        Depth.DEEP,
        "Full exploitation with whatever technique the lead needs.",
        "Do the real work to find and prove a bug, choosing the method each lead calls for rather than "
        "reverse-engineering by reflex. Plan each lead: use static analysis to pin down the exact question, then "
        "answer it the cheapest way that proves impact - usually dynamic (Frida hooks and custom scripts, crafted "
        "inputs, control bypasses such as SSL pinning or root detection), and reverse engineering of native, "
        "managed or obfuscated code, or patch/repackage/re-sign, only when the lead genuinely needs it. Push the "
        "hardest and chained leads (libraries, native code) to a validated, repro-able PoC, and revisit "
        "contradictions between tool results. Deep means it will go as far as the lead requires, not that it "
        "digs everywhere. Deep does not widen scope; record coverage for every expected area and a precise "
        "question for anything that cannot be reached here.",
        _DEEP,
        worker_steps=60,
    ),
}


def profile_for(depth: Depth) -> DepthProfile:
    return DEPTH_PROFILES[depth]
