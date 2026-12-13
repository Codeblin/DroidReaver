"""Depth profiles and coverage areas (milestone M4, blueprint 05).

A depth profile is an intent setting: it tells the agent how thorough to be
and which coverage areas the operator expects an answer for. It never changes
scope, tools, permissions or resource limits; those are set independently.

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


_BASIC = ("identity", "app-flags", "exported-components", "permissions")
_EXTENDED = _BASIC + ("package-structure", "signing", "native-code", "network-config", "component-code")
_DEEP = _EXTENDED + ("data-storage", "webviews", "crypto")

DEPTH_PROFILES: dict[Depth, DepthProfile] = {
    Depth.BASIC: DepthProfile(
        Depth.BASIC,
        "Rapid triage.",
        "Establish package identity, SDK levels, security-relevant flags, permissions and exposed components, "
        "record coverage for each expected area, then finish. Do not go into detail beyond the overview.",
        _BASIC,
    ),
    Depth.EXTENDED: DepthProfile(
        Depth.EXTENDED,
        "Standard assessment.",
        "Establish the overview, then examine each exposed component and security-relevant configuration in "
        "detail, and the package structure, signing and native code. Record coverage for every expected area; "
        "where a tool you do not have is needed, record a gap and a precise question.",
        _EXTENDED,
    ),
    Depth.DEEP: DepthProfile(
        Depth.DEEP,
        "Comprehensive assessment within the available tools.",
        "Be thorough: examine every exposed component, permission and configuration detail, revisit "
        "uncertainties and contradictions between tool results, and record coverage for every expected area. "
        "Deep does not widen scope or permit other actions; record gaps and precise questions for everything "
        "that needs code-level or dynamic review.",
        _DEEP,
    ),
}


def profile_for(depth: Depth) -> DepthProfile:
    return DEPTH_PROFILES[depth]
