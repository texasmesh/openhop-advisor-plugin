"""Rules fed by context sources (Revision 3): Mesh Lens and CoreScope.

Placeholders registered so RULE_ORDER stays complete; implemented in the 0.0.2 rules task.
"""

from __future__ import annotations

from ..contracts import Finding, Snapshot


def path_id(s: Snapshot) -> list[Finding]:
    return []


def link_distance(s: Snapshot) -> list[Finding]:
    return []


def advert_history(s: Snapshot) -> list[Finding]:
    return []


def link_asymmetry(s: Snapshot) -> list[Finding]:
    return []


def heard_trend(s: Snapshot) -> list[Finding]:
    return []
