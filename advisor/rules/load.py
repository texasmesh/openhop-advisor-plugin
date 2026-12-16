"""Rules on traffic and airtime: channel load, transmit load, decode errors, queue, error flags."""

from __future__ import annotations

from ..contracts import (
    DUPS_SATURATE_SINCE, ERR_CAD_TIMEOUT, ERR_DIAG1, ERR_POOL_FULL, ERR_STARTRX_TIMEOUT,
    Finding, Snapshot,
)
from .common import (
    valid_af,
    MODE_BOOT, aloha_loss, as_bool, counters, field_values, finding, fmt_num, fmt_pct, fw_before,
    setting, setting_lost, settings_read, share_evidence, wilson_lower,
)

DECODE_MIN_RECEPTIONS = 100
DECODE_ERROR_LB = 0.15           # heuristic
RX_SHARE_PROBLEM = 0.50          # heuristic
RX_SHARE_CHECK = 0.25            # heuristic
ECHO_CHECK = 3.0                 # heuristic: each flood heard this many times
ECHO_MIN_UNIQUE = 20
TX_MIN_SHARE = 0.05
BUDGET_SLACK = 0.01
TX_QUEUE_CHECK = 5               # heuristic
DUPS_MAX = 0xFFFF                # u16 in the status struct


def decode_errors(s: Snapshot) -> list[Finding]:
    if not field_values(s, "recv_errors"):
        return [finding("decode-errors", "unknown", "Decode errors not reported",
                        "This firmware does not count packets it failed to decode (that arrived"
                        " in 1.12.0).", basis="STATUS_FIELDS recv_errors since 1.12.0")]
    c = counters(s, ["recv_errors"], base="recv")
    if c is None:
        return [finding("decode-errors", "unknown", "Decode errors not measured",
                        "The receive counters were missing.", basis="status struct")]
    ok, bad = int(c["recv"].value), int(c["recv_errors"].value)
    n = ok + bad
    label = c["recv"].label()
    if c["recv"].mode == MODE_BOOT:
        label += " (or since the last `clear stats`)"
    evidence = [f"{bad} failed and {ok} good receptions {label}"]
    if n < DECODE_MIN_RECEPTIONS:
        return [finding("decode-errors", "unknown", "Too few receptions to judge decode errors",
                        f"Advisor needs at least {DECODE_MIN_RECEPTIONS} receptions to judge how"
                        " many fail.", evidence=evidence, heuristic=True,
                        basis="rule of thumb: 100 receptions")]
    lb = wilson_lower(bad, n)
    evidence.append(f"failed share at least {fmt_pct(lb)} (95 % confidence lower bound)")
    if lb > DECODE_ERROR_LB:
        return [finding(
            "decode-errors", "check", "Many packets fail to decode",
            "More than 15 % of the packets the radio picked up were damaged. This is a lower"
            " bound: packets whose header was damaged are never counted. Usual causes:"
            " collisions on a busy channel, interference, or links right at the edge of range.",
            evidence=evidence, heuristic=True,
            basis="rule of thumb: 15 %; RadioLibWrappers.cpp:136-141 n_recv_errors")]
    return [finding("decode-errors", "fine", "Decode errors low",
                    "Few received packets were damaged (headers that failed are never counted).",
                    evidence=evidence, heuristic=True, basis="rule of thumb: 15 %")]


def _echo(s: Snapshot) -> tuple[float, list[str]] | None:
    """Flood echo ratio = flood receptions / unique floods, when the dup counter is usable."""
    c = counters(s, ["flood_dups"], base="recv_flood")
    if c is None:
        return None
    recv, dups = c["recv_flood"].value, c["flood_dups"].value
    unique = recv - dups
    saturating = fw_before(s, DUPS_SATURATE_SINCE) is False
    last_dups = (field_values(s, "flood_dups") or [0])[-1]
    if saturating and last_dups >= DUPS_MAX:
        return None                                  # pinned at 65535: real count unknown
    if not saturating and c["recv_flood"].mode == MODE_BOOT and recv > DUPS_MAX:
        return None                                  # may have wrapped at 65536
    if unique < ECHO_MIN_UNIQUE:
        return None
    ratio = recv / unique
    return ratio, [f"each flood packet heard {fmt_num(ratio, 1)} times on average"
                   f" ({fmt_num(recv, 0)} flood receptions, {fmt_num(unique, 0)} unique,"
                   f" {c['recv_flood'].label()})"]


def channel_load(s: Snapshot) -> list[Finding]:
    c = counters(s, [], base="rx_air_s")
    if c is None:
        return [finding("channel-load", "unknown", "Channel load not reported",
                        "This firmware does not report receive airtime (that arrived in 1.8.0).",
                        basis="STATUS_FIELDS rx_air_s since 1.8.0")]
    r = c["rx_air_s"]
    rx = r.share
    loss = aloha_loss(rx)
    evidence = [share_evidence("receiving", r),
                f"chance a packet collides at this load: about {fmt_pct(loss)}"
                " (unslotted ALOHA, 1 − e^(−2·load))"]
    meaning_tail = (" Receive airtime counts only packets that decoded, so the real load is"
                    " higher. Usual causes: overlapping repeaters, txdelay too short, or no"
                    " region scopes.")
    out: list[Finding] = []
    basis = "Dispatcher.cpp:209 rx_air_time"
    if rx > RX_SHARE_PROBLEM:
        out.append(finding(
            "channel-load", "problem", "Channel is busy more than half the time",
            "The repeater spends over half its time receiving, so many packets collide and are"
            " lost." + meaning_tail, evidence=evidence, heuristic=True,
            basis="rule of thumb: 50 %; " + basis))
    elif rx > RX_SHARE_CHECK:
        out.append(finding(
            "channel-load", "check", "Channel is busy",
            "The repeater spends over a quarter of its time receiving; collisions are becoming"
            " common." + meaning_tail, evidence=evidence, heuristic=True,
            basis="rule of thumb: 25 %; " + basis))
    echo = _echo(s)
    if echo is not None:
        evidence = evidence + echo[1]
        if echo[0] >= ECHO_CHECK:
            out.append(finding(
                "channel-load", "check", "Each flood packet is heard many times",
                "Every flooded packet reaches this repeater 3 or more times, from different"
                " repeaters passing it on. Overlapping repeaters spend airtime repeating each"
                " other.", evidence=echo[1], heuristic=True,
                basis="rule of thumb: 3 copies; SimpleMeshTables.h:42-44 flood dups"))
    if not out:
        out.append(finding("channel-load", "fine", "Channel load normal",
                           "The channel has room for more traffic.", evidence=evidence,
                           heuristic=True, basis="rule of thumb: 25 %"))
    return out


def tx_load(s: Snapshot) -> list[Finding]:
    c = counters(s, [], base="tx_air_s")
    if c is None:
        return [finding("tx-load", "unknown", "Transmit load not reported",
                        "The status reply had no transmit airtime.", basis="status struct")]
    t = c["tx_air_s"]
    tx = t.share
    evidence = [share_evidence("transmitting", t)]
    out: list[Finding] = []
    af = valid_af(setting(s, "af")) if settings_read(s) else None
    if af is not None:
        budget = 1.0 / (1.0 + af)
        evidence.append(f"airtime budget (af {fmt_num(af)}): {fmt_pct(budget)}")
        if tx > budget - BUDGET_SLACK:
            out.append(finding(
                "tx-load", "check", "Transmitting at its airtime budget",
                "The repeater is using all the transmit time its airtime budget (af) allows."
                " Once the budget is spent it holds packets back until it refills, so"
                " forwarding is delayed or dropped.", evidence=evidence,
                basis="Dispatcher.cpp:280-285 budget wait"))
    rc = counters(s, ["rx_air_s"], base="tx_air_s")
    if rc is not None:
        rx = rc["rx_air_s"].share
        evidence.append(share_evidence("receiving", rc["rx_air_s"]))
        if rc["tx_air_s"].share > rx and rc["tx_air_s"].share > TX_MIN_SHARE:
            out.append(finding(
                "tx-load", "check", "Transmits more than it hears",
                "A repeater normally passes on part of what it hears, so it should transmit"
                " less than it receives. Look at the advert intervals and anything that makes it"
                " send on its own.", evidence=evidence, heuristic=True,
                basis="rule of thumb: tx share above rx share and above 5 %"))
    if not out:
        out.append(finding("tx-load", "fine", "Transmit load normal",
                           "The repeater transmits within its budget.", evidence=evidence,
                           basis="Dispatcher.cpp:42-43"))
    return out


_FLAG_TEXT = {
    ERR_POOL_FULL: ("Packet pool ran out",
                    "The repeater had no free packet buffers, so it dropped packets. It is"
                    " receiving or queueing more than it can handle.",
                    "Dispatcher.cpp:359 ERR_EVENT_FULL"),
    ERR_CAD_TIMEOUT: ("Sent on a busy channel after 4 s",
                      "The channel looked busy for 4 seconds, so the repeater transmitted"
                      " anyway, probably over someone else.",
                      "Dispatcher.cpp:294-295 ERR_EVENT_CAD_TIMEOUT"),
    ERR_STARTRX_TIMEOUT: ("Radio stuck out of receive for over 8 s",
                          "The radio was not listening for more than 8 seconds. That points to"
                          " a radio or driver fault.",
                          "Dispatcher.cpp:82-83 ERR_EVENT_STARTRX_TIMEOUT"),
}
_STICKY = (" The flag stays set until `clear stats` or a reboot; clear it and review again to"
           " see whether it comes back.")


def _err_flags(s: Snapshot) -> int | None:
    values = field_values(s, "err_flags")
    if not values:
        return None
    flags = 0
    for v in values:
        flags |= int(v)
    return flags


def err_flags(s: Snapshot) -> list[Finding]:
    flags = _err_flags(s)
    if flags is None:
        return [finding("err-flags", "unknown", "Error flags not reported",
                        "The status reply had no error flags.", basis="status struct")]
    evidence = [f"error flags: {flags} (0x{flags:04x})"]
    out: list[Finding] = []
    for bit, (title, meaning, basis) in _FLAG_TEXT.items():
        if flags & bit:
            ev = list(evidence)
            if bit == ERR_CAD_TIMEOUT and settings_read(s):
                ev += _busy_settings(s)[2]
            out.append(finding("err-flags", "check", title, meaning + _STICKY, evidence=ev,
                               commands=["clear stats"], basis=basis))
    if flags & ERR_DIAG1:
        out.append(finding(
            "err-flags", "fine", "A CLI message had invalid text",
            "Someone sent the repeater a command with text that is not valid UTF-8. It was"
            " ignored; nothing to fix on the repeater." + _STICKY, evidence=evidence,
            commands=["clear stats"], basis="MyMesh.cpp:839 ERR_EVENT_DIAG1"))
    if not out:
        out.append(finding("err-flags", "fine", "No error flags",
                           "The repeater has not flagged any radio or buffer errors.",
                           evidence=evidence, basis="Dispatcher.h:110-113"))
    return out


CAD_SINCE = (1, 17, 0)


def _busy_settings(s: Snapshot) -> tuple[object, object, list[str]]:
    """int.thresh, cad (bool or None) and their evidence lines. Fix 4: before 1.17 cad isn't
    unknown, it doesn't exist; fix 3: a lost read says so."""
    it = None if setting_lost(s, "int.thresh") else setting(s, "int.thresh")
    cad = None if setting_lost(s, "cad") else as_bool(setting(s, "cad"))
    if setting_lost(s, "int.thresh"):
        it_text = "could not read"
    else:
        it_text = "unknown" if it is None else str(int(it))
    if fw_before(s, CAD_SINCE) is True:
        cad_text = "not in this firmware (1.17+)"
    elif setting_lost(s, "cad"):
        cad_text = "could not read"
    else:
        cad_text = "unknown" if cad is None else ("on" if cad else "off")
    return it, cad, [f"int.thresh: {it_text}", f"cad: {cad_text}"]


def busy_wait(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    flags = _err_flags(s)
    if flags is None:
        return [finding("busy-wait", "unknown", "Busy-channel errors not checked",
                        "The status reply had no error flags.", basis="status struct")]
    it, cad, evidence = _busy_settings(s)
    basis = "RadioLibWrappers.h:48-51 isReceiving; RadioLibWrappers.cpp:201-215"
    if not flags & ERR_CAD_TIMEOUT:
        return [finding("busy-wait", "fine", "No long waits for a busy channel",
                        "The repeater has not had to give up waiting for a clear channel.",
                        evidence=evidence, basis="Dispatcher.cpp:294-295")]
    commands = []
    if it is not None and int(it) > 0:
        commands.append("set int.thresh 0")
    if cad:
        commands.append("set cad off")
    if commands:
        return [finding(
            "busy-wait", "check", "Channel-busy detection may be too sensitive",
            "The repeater gave up waiting for a clear channel, and it uses an extra busy test"
            " (int.thresh or cad) on top of the normal one. If that test fires on noise it"
            " keeps the repeater waiting. Try turning it off.",
            evidence=evidence, commands=commands, basis=basis)]
    lost = [k for k in ("int.thresh", "cad") if setting_lost(s, k)]
    if lost:
        return [finding("busy-wait", "unknown", "Could not read " + ", ".join(lost),
                        "The repeater waited on a busy channel, but did not answer `get "
                        + "` / `get ".join(lost) + "`, so the extra busy test was not checked.",
                        evidence=evidence, basis="no reply")]
    if it is None and cad is None:
        return [finding("busy-wait", "unknown", "Busy-channel settings not read",
                        "The repeater waited on a busy channel, but its int.thresh and cad"
                        " settings could not be read.", evidence=evidence, basis=basis)]
    return [finding("busy-wait", "fine", "No extra busy-channel test to blame",
                    "The busy-channel waits are not caused by int.thresh or cad.",
                    evidence=evidence, basis=basis)]


def tx_queue(s: Snapshot) -> list[Finding]:
    queue = field_values(s, "tx_queue")
    if not queue:
        return [finding("tx-queue", "unknown", "Transmit queue not reported",
                        "The status reply had no queue length.", basis="status struct")]
    evidence = [f"queued packets per sample: {', '.join(str(q) for q in queue)}"]
    if max(queue) >= TX_QUEUE_CHECK:
        return [finding(
            "tx-queue", "check", "Packets pile up waiting to be sent",
            "The repeater had 5 or more packets waiting to go out, so forwarding is delayed."
            " It is waiting on a busy channel or on its airtime budget.",
            evidence=evidence, heuristic=True, basis="rule of thumb: 5 queued packets")]
    return [finding("tx-queue", "fine", "Transmit queue short",
                    "Packets go out without piling up.", evidence=evidence, heuristic=True,
                    basis="rule of thumb: 5 queued packets")]
