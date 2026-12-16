"""Rules: pure functions that turn a review snapshot into findings (docs/DESIGN.md "Rules").

Each rule takes the snapshot and returns zero or more findings. `run_rules` runs them all in
RULE_ORDER, turns a rule that raises into one `unknown` finding, drops any command that doesn't
match a COMMAND_TEMPLATES regex (A10), and sorts the result for the page.
"""

from __future__ import annotations

import logging
import statistics
from typing import Callable

from ..contracts import (
    COMMAND_TEMPLATES, RULE_ORDER, SEVERITY_ORDER, SOURCES, Finding, Snapshot,
    command_is_allowed,
)
from . import context, health, load, radio, settings
from .common import (
    OUTSIDE_SOURCES, clean_remote, counters, field_values, finding, fmt_version, fw_version,
    recent_neighbours,
)

__all__ = ["run_rules", "start_here", "summary"]

logger = logging.getLogger(__name__)

Rule = Callable[[Snapshot], list[Finding]]

_RULES: dict[str, Rule] = {
    "data": health.data,
    "permissions": settings.permissions,
    "repeat": settings.repeat,
    "radio-saved": settings.radio_saved,
    "noise-floor": radio.noise_floor,
    "decode-errors": load.decode_errors,
    "channel-load": load.channel_load,
    "tx-load": load.tx_load,
    "err-flags": load.err_flags,
    "busy-wait": load.busy_wait,
    "tx-queue": load.tx_queue,
    "neighbours": radio.neighbours,
    "link-margin": radio.link_margin,
    "colocated": radio.colocated,
    "prefix-collision": radio.prefix_collision,
    "txdelay": settings.txdelay,
    "direct-txdelay": settings.direct_txdelay,
    "rxdelay": settings.rxdelay,
    "flood-max": settings.flood_max,
    "flood-advert": settings.flood_advert,
    "duty-cycle": settings.duty_cycle,
    "loop-detect": settings.loop_detect,
    "agc": settings.agc,
    "battery": health.battery,
    "clock": health.clock,
    "firmware": health.firmware,
    "path-id": context.path_id,
    "link-distance": context.link_distance,
    "advert-history": context.advert_history,
    "link-asymmetry": context.link_asymmetry,
    "heard-trend": context.heard_trend,
}
assert tuple(_RULES) == RULE_ORDER, "every rule in RULE_ORDER needs exactly one function"

_RANK = {rule_id: i for i, rule_id in enumerate(RULE_ORDER)}
TITLE_MAX = 80

# C9: what a finding resting on outside data may carry. The context rules, and every finding
# whose sources include outside data (whatever its rule), are held to this here; the rules
# themselves already keep to it, this is the backstop. A finding that merges the repeater's
# own data with outside data may keep beyond it only what its rule finds on the repeater's
# data alone (the repeater wins): see ``_own_ground``.
_C9_TEMPLATES = ("set_path_hash_mode_1", "set_loop_detect", "clock_sync")


def _c9_allowed(cmd: str) -> bool:
    return any(COMMAND_TEMPLATES[k].fullmatch(cmd) for k in _C9_TEMPLATES)


def _outside_only(f: Finding) -> bool:
    sources = f.get("sources")
    return bool(sources) and all(x in OUTSIDE_SOURCES for x in sources)  # type: ignore[union-attr]


def _has_outside(f: Finding) -> bool:
    sources = f.get("sources")
    return isinstance(sources, list) and any(x in OUTSIDE_SOURCES for x in sources)


def _own_ground(rule_id: str, snapshot: Snapshot) -> tuple[bool, frozenset[str]]:
    """What ``rule_id`` finds on the repeater's own data alone (the snapshot without its
    context): whether it raises a problem, and the commands it gives. Nothing, if it fails."""
    try:
        own = _RULES[rule_id]({**snapshot, "context": None})  # type: ignore[typeddict-item]
        return (any(f["severity"] == "problem" for f in own),
                frozenset(c for f in own for c in f["commands"] if isinstance(c, str)))
    except Exception:
        return False, frozenset()


def _checked(rule_id: str, f: Finding,
             ground: Callable[[], tuple[bool, frozenset[str]]] = lambda: (False, frozenset())
             ) -> Finding:
    """A10: keep only commands that match a template; log (never show) the rest."""
    kept = []
    for cmd in f["commands"]:
        if isinstance(cmd, str) and command_is_allowed(cmd):
            kept.append(cmd)
        else:
            logger.error("rule %s produced a command outside the templates; dropped", rule_id)
    f["commands"] = kept
    if "sources" in f:
        raw = f.get("sources")
        f["sources"] = [x for x in SOURCES if isinstance(raw, list) and x in raw]  # type: ignore
    if "remote" in f:
        f["remote"] = clean_remote(f.get("remote"))  # type: ignore[typeddict-unknown-key]
    if rule_id in context.RULE_IDS or _has_outside(f):
        own_problem, own_commands = ((False, frozenset())
                                     if rule_id in context.RULE_IDS or _outside_only(f)
                                     else ground())
        if f["severity"] == "problem" and not own_problem:
            logger.error("rule %s raised a problem from outside data; made a check", rule_id)
            f["severity"] = "check"
        if not all(_c9_allowed(c) or c in own_commands for c in f["commands"]):
            logger.error("rule %s produced a command outside C9; dropped", rule_id)
            f["commands"] = [c for c in f["commands"] if _c9_allowed(c) or c in own_commands]
    if len(f["title"]) > TITLE_MAX:
        f["title"] = f["title"][:TITLE_MAX - 1] + "…"
    return f


def _run_one(rule_id: str, snapshot: Snapshot) -> list[Finding]:
    memo: list[tuple[bool, frozenset[str]]] = []

    def ground() -> tuple[bool, frozenset[str]]:
        if not memo:
            memo.append(_own_ground(rule_id, snapshot))
        return memo[0]

    try:
        kept = []
        for f in _RULES[rule_id](snapshot):
            if f["severity"] not in SEVERITY_ORDER:
                raise ValueError(f"unknown severity from {rule_id}")
            kept.append(_checked(rule_id, f, ground))
        return kept
    except Exception:
        logger.exception("rule %s failed", rule_id)
        return [finding(
            "data", "unknown", f"Rule {rule_id} could not run",
            "Part of the snapshot had a shape this check did not expect, so it was skipped."
            " The other checks still ran.", basis="rule error")]


def run_rules(snapshot: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for rule_id in RULE_ORDER:
        out.extend(_run_one(rule_id, snapshot))
    out.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], _RANK.get(f["id"], len(_RANK))))
    return out


def start_here(findings: list[Finding]) -> dict:
    for severity in ("problem", "check"):
        for f in findings:
            if f["severity"] == severity:
                return {"severity": severity, "title": f["title"], "finding_id": f["id"]}
    title = "Nothing to change"
    if any(f["severity"] == "unknown" for f in findings):
        title += ", but some of the picture is missing"
    return {"severity": "fine", "title": title, "finding_id": None}


def summary(snapshot: Snapshot) -> dict:
    noise = [v for v in field_values(snapshot, "noise_floor") if v != 0]
    rx = counters(snapshot, [], base="rx_air_s")
    tx = counters(snapshot, [], base="tx_air_s")
    recent = recent_neighbours(snapshot)
    uptime = field_values(snapshot, "uptime_s")
    v = fw_version(snapshot)
    return {
        "noise_floor_dbm": statistics.median(noise) if noise else None,
        "rx_share": round(rx["rx_air_s"].share, 4) if rx else None,
        "tx_share": round(tx["tx_air_s"].share, 4) if tx else None,
        "neighbours_recent": len(recent) if recent is not None else None,
        "firmware": fmt_version(v) if v else None,
        "uptime_s": uptime[-1] if uptime else None,
        "role": snapshot.get("role"),
    }
