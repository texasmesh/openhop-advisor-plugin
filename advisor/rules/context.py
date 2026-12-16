"""Rules fed by context sources (Revision 3): Mesh Lens and CoreScope.

Outside data is checked on every access and can only raise `check` (C9). Commands here come
only from two fixed texts and the repeater's own `loop.detect` reading. Remote names never go
into titles, meanings or commands; one cleaned name may go in the finding's `remote` field.

A rule whose source isn't "used" reports nothing, except that a source the user turned on
that failed is reported once as `unknown`: Mesh Lens on `path-id` (the first rule that reads
it), CoreScope on `link-asymmetry` (the first rule that needs it).
"""

from __future__ import annotations

import statistics
from typing import Optional

from ..contracts import Finding, Snapshot
from .common import (
    SF_LIMIT, clean_remote, dict_rows, finding, fmt_num, fw_before, haversine_km, hex_prefix,
    mesh_radio, nonneg_int, num, position, recent_neighbours, setting, setting_lost,
    settings_read, source_data, source_detail, source_state, source_tag,
)

RULE_IDS = ("path-id", "link-distance", "advert-history", "link-asymmetry", "heard-trend")

OUTSIDE_LIST_MAX = 200

# Loop detection drop table: a flood is dropped once this repeater's own path ID is already in
# its path this many times, by path ID size in bytes (MyMesh.cpp:524-526, isLooped 528-539).
DROP_TABLE: dict[str, dict[int, int]] = {
    "minimal": {1: 4, 2: 2, 3: 1},
    "moderate": {1: 2, 2: 1, 3: 1},
    "strict": {1: 1, 2: 1, 3: 1},
}
ONE_LEVEL_LOWER = {"minimal": "off", "moderate": "minimal", "strict": "moderate"}
CROWDED_1_BYTE = 3               # heuristic: active repeaters sharing a 1-byte path ID
CONFIRM_AGE_S = 86400            # C9: a collider counts if Mesh Lens has known it this long
CONFIRM_ADVERTS = 2              # ... and heard at least this many adverts from it

SAME_SITE_SNR_DB = 12            # heuristic, as `colocated`
SAME_SITE_KM = 0.3               # heuristic
NEARBY_KM = 5.0                  # heuristic: a link this short should not be below the limit

ADVERT_MISSED_FACTOR = 2         # heuristic: two flood-advert intervals without hearing it

ASYMMETRY_PAIRS = 3              # heuristic
ASYMMETRY_DB = 6                 # heuristic

HEARD_TREND_MIN = 20             # heuristic: receptions behind the medians
HEARD_TREND_DB = 3               # heuristic

SNR_RANGE = (-50.0, 50.0)        # anything outside is not an SNR reading

_ML_FAILED = {"stale": "Mesh Lens data is out of date",
              "invalid": "Mesh Lens data could not be used"}
_CS_FAILED = ("unreachable", "invalid")
_CS_REASON = {
    "timeout": "timed out", "connect": "no connection", "tls": "secure connection failed",
    "not_public": "address not allowed", "not_corescope": "not a CoreScope server",
    "too_large": "reply too large", "invalid_url": "address not valid",
    "budget": "call budget used up", "server_error": "server error",
    "review cancelled": "review cancelled",
}


# ----------------------------------------------------------------------------------------
# A failed source, reported once
# ----------------------------------------------------------------------------------------

def _meshlens_unknown(s: Snapshot) -> list[Finding]:
    title = _ML_FAILED.get(source_state(s, "meshlens"))
    if title is None:
        return []
    return [finding(
        "path-id", "unknown", title,
        "Mesh Lens is turned on but its data could not be used for this review, so path ID"
        " clashes, link distances and advert history were not checked. Everything the"
        " repeater itself reported was still checked.",
        sources=["meshlens"], basis="Mesh Lens read (C10)")]


def _corescope_unknown(s: Snapshot) -> list[Finding]:
    state = source_state(s, "corescope")
    if state not in _CS_FAILED:
        return []
    if state == "invalid":
        title = "CoreScope's reply could not be used"
    else:
        reason = _CS_REASON.get(source_detail(s, "corescope") or "")
        title = f"CoreScope didn't answer ({reason})" if reason else "CoreScope didn't answer"
    return [finding(
        "link-asymmetry", "unknown", title,
        "CoreScope is turned on but gave nothing usable for this review, so link asymmetry,"
        " the heard-by trend and CoreScope's noise, battery and clock history were not"
        " checked. Everything the repeater itself reported was still checked.",
        evidence=[f"source: {source_tag(s, 'corescope')}"],
        sources=["corescope"], basis="CoreScope fetch (C5)")]


# ----------------------------------------------------------------------------------------
# path-id
# ----------------------------------------------------------------------------------------

def _target_key(s: Snapshot) -> Optional[str]:
    return hex_prefix((s.get("target") or {}).get("pubkey"), 64)


def path_id(s: Snapshot) -> list[Finding]:
    out = _meshlens_unknown(s)
    ml = source_data(s, "meshlens")
    mine_full = _target_key(s)
    if ml is None or mine_full is None or not settings_read(s):
        return out
    if setting_lost(s, "path.hash.mode"):
        return out + [finding(
            "path-id", "unknown", "Could not read path.hash.mode",
            "The repeater did not answer `get path.hash.mode`, so path ID clashes were not"
            " checked.", sources=["repeater"], basis="no reply")]
    mode = nonneg_int(setting(s, "path.hash.mode"))
    if mode is None or mode > 2:            # CommonCLI.cpp:119 constrain(0, 2)
        return out
    size = mode + 1                         # bytes per path ID (MyMesh.cpp:1173 mode + 1)
    mine = mine_full[:2 * size]

    collisions = ml.get("collisions")
    group = collisions.get(str(size)) if isinstance(collisions, dict) else None
    nodes = ml.get("nodes") if isinstance(ml.get("nodes"), dict) else {}
    cs = source_data(s, "corescope")
    cs_seen = {hex_prefix(r.get("prefix"))
               for r in dict_rows((cs or {}).get("neighbours"), OUTSIDE_LIST_MAX)} - {None}
    taken = num(s.get("taken_at"))

    seen: set[str] = set()
    confirmed: list[tuple[str, object]] = []
    by_corescope = 0
    only_adverts = 0
    for m in dict_rows(group, OUTSIDE_LIST_MAX):
        key = hex_prefix(m.get("pubkey"))
        if (m.get("active") is not True or key is None or not key.startswith(mine)
                or key == mine_full[:12] or key in seen):
            continue
        seen.add(key)
        node = nodes.get(key)
        first = num(node.get("first_seen")) if isinstance(node, dict) else None
        adverts = nonneg_int(node.get("advert_count")) if isinstance(node, dict) else None
        lens_ok = (taken is not None and first is not None
                   and first <= taken - CONFIRM_AGE_S
                   and adverts is not None and adverts >= CONFIRM_ADVERTS)
        if lens_ok or key in cs_seen:
            confirmed.append((key, m.get("name")))
            by_corescope += 0 if lens_ok else 1
        else:
            only_adverts += 1

    ml_tag = source_tag(s, "meshlens")
    sources = ["repeater", "meshlens"] + (["corescope"] if by_corescope else [])
    k = len(confirmed)
    evidence = [f"path ID: first {size} byte(s) of the key, {mine} (path.hash.mode {mode})",
                f"other active repeaters with this path ID, confirmed: {k} {ml_tag}"]
    if confirmed:
        evidence.append("their keys start: " + ", ".join(key[:8] for key, _ in confirmed[:10]))
    if by_corescope:
        evidence.append(f"{by_corescope} of them confirmed as neighbours by"
                        f" {source_tag(s, 'corescope')}")
    if only_adverts:
        evidence.append(f"{only_adverts} more seen only in adverts, not counted {ml_tag}")
    remote = clean_remote(confirmed[0][1]) if confirmed else None
    fw_has_them = fw_before(s, (1, 14, 0)) is not True    # loop.detect, path.hash.mode

    level = setting(s, "loop.detect")
    level = level.strip().lower() if isinstance(level, str) else None
    if setting_lost(s, "loop.detect"):
        level = None
    limit = DROP_TABLE.get(level or "", {}).get(size)
    if limit is not None and fw_has_them:
        evidence.append(f"loop.detect {level} drops a flood once this path ID is already in its"
                        f" path {limit} time(s)")
    found: list[Finding] = []
    if limit is not None and fw_has_them and k >= limit:
        lower = ONE_LEVEL_LOWER[level or ""]
        meaning = (
            "Each repeater a flood passes through adds its path ID to the packet. With"
            f" loop.detect {level}, this repeater takes a flood that carries {size}-byte path IDs"
            f" for a loop, and drops it, once its own ID is already in the path {limit} time(s)."
            f" {k} other active repeater(s) use the same ID, so a flood that came through them"
            " can look like a loop and be dropped although it never passed here."
            f" One level lower ({lower}) needs more repeats before it drops.")
        if lower == "off":
            # Never suggest "off": the loop-detect rule recommends minimal, and one report must
            # not tell the operator to do both. Explain and point at longer path IDs instead.
            meaning += (" Turning it off would also let real loops through, so Advisor doesn't"
                        " suggest that; where the repeaters around it run 1.14 or later, longer"
                        " path IDs are the better fix.")
        found.append(finding(
            "path-id", "check", "Loop detection may drop good floods", meaning,
            evidence=evidence,
            commands=[] if lower == "off" else [f"set loop.detect {lower}"], sources=sources,
            remote=remote, basis="MyMesh.cpp:524-539 max_loop tables, isLooped"))
    if size == 1 and k >= CROWDED_1_BYTE and fw_has_them:
        found.append(finding(
            "path-id", "check", "1-byte path ID is crowded",
            f"{k} other active repeaters share this repeater's 1-byte path ID, so paths through"
            " any of them are ambiguous: replies can take the wrong repeater or be dropped."
            " `set path.hash.mode 1` makes the packets this repeater starts (its adverts and"
            " the replies it sends) carry 2-byte path IDs. Packets other nodes start keep their"
            " own size, so it helps most when the nodes around it do the same. Only do this"
            " where the repeaters around it run firmware 1.14 or later.",
            evidence=evidence, commands=["set path.hash.mode 1"], sources=sources,
            remote=remote, heuristic=True,
            basis="rule of thumb: 3 active repeaters on one 1-byte path ID;"
                  " path.hash.mode since 1.14.0"))
    if found:
        return out + found
    title = ("No other active repeater uses this path ID" if k == 0
             else "Path ID shared, but not enough to cause drops")
    return out + [finding(
        "path-id", "fine", title,
        "Mesh Lens shows no clash on this repeater's path ID that loop detection or path"
        " routing would trip over.", evidence=evidence, sources=sources, remote=remote,
        basis="MyMesh.cpp:524-539 max_loop tables")]


# ----------------------------------------------------------------------------------------
# link-distance
# ----------------------------------------------------------------------------------------

def link_distance(s: Snapshot) -> list[Finding]:
    ml = source_data(s, "meshlens")
    here = position(ml.get("target")) if ml else None
    nodes = ml.get("nodes") if ml else None
    if here is None or not isinstance(nodes, dict):
        return []
    radio = mesh_radio(s)
    lim = SF_LIMIT.get(radio[2]) if radio else None
    matched = []
    seen: set[str] = set()
    for r in recent_neighbours(s) or []:
        key = hex_prefix(r.get("prefix"))
        snr = num(r.get("snr_db"), *SNR_RANGE)
        if key is None or key in seen or snr is None:
            continue
        node = nodes.get(key)
        there = position(node)
        if there is None:
            continue
        seen.add(key)
        matched.append((key, snr, haversine_km(*here, *there), node.get("name")))
    if not matched:
        return []
    tag = source_tag(s, "meshlens")
    sources = ["repeater", "meshlens"]

    def line(key: str, snr: float, km: float) -> str:
        margin = f", {fmt_num(snr - lim, 1)} dB above the decode limit" if lim is not None else ""
        return f"neighbour {key[:8]}: {fmt_num(snr, 2)} dB SNR{margin}, {fmt_num(km, 2)} km {tag}"

    out: list[Finding] = []
    weak = [m for m in matched if lim is not None and m[1] - lim < 0 and m[2] < NEARBY_KM]
    if weak:
        out.append(finding(
            "link-distance", "check", "Weak link to a nearby repeater",
            "A neighbour repeater less than 5 km away (by the positions Mesh Lens has) is heard"
            " below the weakest signal this spreading factor normally decodes. A link that"
            " short should be stronger. Usual causes: an antenna low or blocked, a lossy cable"
            " or connector, or hills and buildings in between. Positions come from adverts and"
            " may be wrong.",
            evidence=[line(k, snr, km) for k, snr, km, _ in weak],
            sources=sources, remote=clean_remote(weak[0][3]), heuristic=True,
            basis="rule of thumb: below the SF limit within 5 km; RadioLibWrappers.cpp:227"))
    same = [m for m in matched if m[1] > SAME_SITE_SNR_DB and m[2] < SAME_SITE_KM]
    if same:
        out.append(finding(
            "link-distance", "fine", "Same site confirmed by position",
            "A neighbour heard very loud is also less than 300 m away by position, which"
            " confirms it is on the same site (see the nearby-repeater check).",
            evidence=[line(k, snr, km) for k, snr, km, _ in same],
            sources=sources, remote=clean_remote(same[0][3]), heuristic=True,
            basis="rule of thumb: SNR above 12 dB within 300 m"))
    if not out:
        out.append(finding(
            "link-distance", "fine", "Neighbour links fit their distances",
            "No nearby neighbour is heard weaker than its distance suggests.",
            evidence=[f"neighbours with a position: {len(matched)} {tag}"], sources=sources,
            heuristic=True, basis="rule of thumb: below the SF limit within 5 km"))
    return out


# ----------------------------------------------------------------------------------------
# advert-history
# ----------------------------------------------------------------------------------------

def advert_history(s: Snapshot) -> list[Finding]:
    ml = source_data(s, "meshlens")
    target = ml.get("target") if ml else None
    if not isinstance(target, dict) or not settings_read(s):
        return []
    last, taken = num(target.get("last_seen")), num(s.get("taken_at"))
    hours = num(setting(s, "flood.advert.interval"), 0)
    if last is None or taken is None or not hours or setting_lost(s, "flood.advert.interval"):
        return []
    gap = taken - last
    if gap < 0:
        return []
    tag = source_tag(s, "meshlens")
    evidence = [f"last advert from it heard here: {fmt_num(gap / 3600, 1)} h ago {tag}",
                f"flood.advert.interval: {fmt_num(hours)} h"]
    sources = ["repeater", "meshlens"]
    basis = "rule of thumb: two flood-advert intervals; MyMesh.cpp:1190-1192"
    if gap > ADVERT_MISSED_FACTOR * hours * 3600:
        return [finding(
            "advert-history", "check", "Its adverts aren't reaching this repeater",
            "The openHop repeater running Mesh Lens has not heard this repeater's flooded"
            " advert for more than two of its advert intervals. Its adverts may be dropped on"
            " the way (flood limits, region scopes, a weak link), or it may simply be out of"
            " reach of this openHop.", evidence=evidence, sources=sources, heuristic=True,
            basis=basis)]
    return [finding("advert-history", "fine", "Its adverts reach this repeater",
                    "Mesh Lens heard its advert within the last two advert intervals.",
                    evidence=evidence, sources=sources, heuristic=True, basis=basis)]


# ----------------------------------------------------------------------------------------
# link-asymmetry
# ----------------------------------------------------------------------------------------

def link_asymmetry(s: Snapshot) -> list[Finding]:
    out = _corescope_unknown(s)
    cs = source_data(s, "corescope")
    if cs is None:
        return out
    heard: dict[str, float] = {}
    for r in recent_neighbours(s) or []:
        key, snr = hex_prefix(r.get("prefix")), num(r.get("snr_db"), *SNR_RANGE)
        if key is not None and snr is not None:
            heard.setdefault(key, snr)
    # "X hears the target": the analytics heard-by median for X when there is one (a 7-day
    # median per observer), else the health average for X.
    pairs: dict[str, tuple[float, float, str]] = {}
    for field, value, how in (("heard_by", "median_snr_db", "heard-by median"),
                              ("observers", "snr_db", "observer average")):
        for o in dict_rows(cs.get(field), OUTSIDE_LIST_MAX):
            key, b = hex_prefix(o.get("prefix")), num(o.get(value), *SNR_RANGE)
            if key in heard and b is not None and key not in pairs:
                pairs[key] = (heard[key], b, how)
    if len(pairs) < ASYMMETRY_PAIRS:
        return out
    pairs = {key: pairs[key] for key in heard if key in pairs}     # the repeater's order
    diff = statistics.median(b - a for a, b, _ in pairs.values())
    tag = source_tag(s, "corescope")
    evidence = [f"{key[:8]}: it hears {fmt_num(a, 2)} dB, is heard at {fmt_num(b, 2)} dB"
                f" ({how}) {tag}" for key, (a, b, how) in list(pairs.items())[:10]]
    evidence.append(f"median (heard at − hears): {fmt_num(diff, 1)} dB over {len(pairs)} links")
    sources = ["repeater", "corescope"]
    basis = "rule of thumb: median 6 dB over at least 3 two-way links"
    if diff >= ASYMMETRY_DB:
        return out + [finding(
            "link-asymmetry", "check", "Receive side weaker than transmit side",
            "Neighbours hear this repeater clearly better than it hears them. Usual causes:"
            " local noise at its site, receiver gain set low, or a feedline or amplifier that"
            " passes transmit but loses on receive. The neighbours may also simply transmit"
            " with less power than this repeater, which looks the same.",
            evidence=evidence, sources=sources, heuristic=True, basis=basis)]
    return out + [finding(
        "link-asymmetry", "fine", "Receive and transmit sides match",
        "Neighbours hear this repeater about as well as it hears them.",
        evidence=evidence, sources=sources, heuristic=True, basis=basis)]


# ----------------------------------------------------------------------------------------
# heard-trend
# ----------------------------------------------------------------------------------------

def heard_trend(s: Snapshot) -> list[Finding]:
    cs = source_data(s, "corescope")
    trend = cs.get("heard_trend") if cs else None
    if not isinstance(trend, dict):
        return []
    recent = num(trend.get("recent_median_snr_db"), *SNR_RANGE)
    earlier = num(trend.get("earlier_median_snr_db"), *SNR_RANGE)
    n = nonneg_int(trend.get("count"))
    if recent is None or earlier is None or n is None or n < HEARD_TREND_MIN:
        return []
    tag = source_tag(s, "corescope")
    evidence = [f"heard by others: median {fmt_num(recent, 1)} dB SNR lately, "
                f"{fmt_num(earlier, 1)} dB before ({n} receptions) {tag}"]
    sources = ["corescope"]
    basis = "rule of thumb: 3 dB drop in median SNR over at least 20 receptions"
    if recent <= earlier - HEARD_TREND_DB:
        return [finding(
            "heard-trend", "check", "Heard less well lately",
            "Other nodes hear this repeater more weakly than they did earlier in the week."
            " Something may have changed at its site: the antenna moved or got wet, a"
            " connector is going, or new obstructions. A change in which nodes report can also"
            " shift the figure.", evidence=evidence, sources=sources, heuristic=True,
            basis=basis)]
    return [finding("heard-trend", "fine", "Heard as well as before",
                    "Other nodes hear this repeater about as well as earlier in the week.",
                    evidence=evidence, sources=sources, heuristic=True, basis=basis)]
