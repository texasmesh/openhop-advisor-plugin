"""Rules on the repeater's saved settings (need an admin login).

Each rule returns [] when settings weren't read (guest login, or the CLI phase failed); the
`permissions` rule reports that once instead of every rule saying "unknown".
"""

from __future__ import annotations

import math

from ..contracts import Finding, Snapshot
from .common import (
    valid_af,
    as_bool, band_limit, finding, fmt_num, fmt_version, fw_before, fw_version, is_admin,
    radio_tuple, setting, setting_lost, settings_read,
)

# Firmware defaults (MyMesh.cpp:1027-1047).
DEFAULT_TXDELAY = 0.5
DEFAULT_DIRECT_TXDELAY = 0.3
DEFAULT_FLOOD_MAX = 64
DEFAULT_FLOOD_MAX_ADVERT = 8
DEFAULT_FLOOD_MAX_UNSCOPED = 64
DEFAULT_FLOOD_ADVERT_INTERVAL = 47

FLOOD_MAX_LOW = 3            # heuristic: 1–3 hops is too few for most meshes
AGC_STEP_S = 4               # stored as seconds/4 (CommonCLI.h:128-129)


def _unknown(rule_id: str, key: str) -> list[Finding]:
    """A setting the rule needs didn't come back."""
    return [finding(rule_id, "unknown", f"Could not read {key}",
                    f"The repeater did not answer `get {key}`, so this was not checked.",
                    basis="no reply")]


def _read(s: Snapshot, key: str) -> object:
    """A setting's value, or None when its read was attempted and lost (fix 3)."""
    return None if setting_lost(s, key) else setting(s, key)


def _supported(s: Snapshot, since: tuple[int, int, int]) -> bool:
    """False only when the firmware is known to predate the setting."""
    before = fw_before(s, since)
    return before is not True


def permissions(s: Snapshot) -> list[Finding]:
    if not is_admin(s):
        return [finding(
            "permissions", "unknown", "Settings not checked (log in as admin)",
            "This review logged in without admin rights, so the repeater's settings (forwarding,"
            " delays, flood limits, airtime budget) were not read. Review again with \"Also check"
            " settings\" to include them.",
            evidence=[f"login role: {s.get('role')}"], basis="MyMesh.cpp:827 CLI needs admin")]
    if not settings_read(s):
        return [finding(
            "permissions", "unknown", "Settings could not be read",
            "The login was admin, but the repeater did not answer the settings commands, so the"
            " settings were not checked.", basis="no reply")]
    return [finding("permissions", "fine", "Settings read with admin login",
                    "All settings checks below ran.", basis="MyMesh.cpp:827")]


def repeat(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    value = as_bool(_read(s, "repeat"))
    if value is None:
        return _unknown("repeat", "repeat")
    if value is False:
        return [finding(
            "repeat", "problem", "Forwarding is off",
            "The repeater hears packets but passes none of them on, so it does not work as a"
            " repeater.", evidence=["repeat: off"], commands=["set repeat on"],
            basis="MyMesh.cpp:563 allowPacketForward")]
    return [finding("repeat", "fine", "Forwarding is on", "The repeater passes packets on.",
                    evidence=["repeat: on"], basis="MyMesh.cpp:563")]


def radio_saved(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    saved = radio_tuple(_read(s, "radio"))
    if saved is None:
        return _unknown("radio-saved", "radio")
    ours = radio_tuple(s.get("ours"))
    if ours is None:
        return [finding("radio-saved", "unknown", "Mesh radio settings unknown",
                        "Advisor could not read its own radio settings, so it cannot compare"
                        " them with the repeater's saved ones.", basis="SELF_INFO missing")]
    evidence = [
        "saved on the repeater: " + ",".join(fmt_num(x) for x in saved),
        "the mesh (Advisor's radio): " + ",".join(fmt_num(x) for x in ours),
    ]
    same = (abs(saved[0] - ours[0]) <= 0.001 + 1e-9 and abs(saved[1] - ours[1]) <= 0.01 + 1e-9
            and saved[2] == ours[2] and saved[3] == ours[3])
    if same:
        return [finding("radio-saved", "fine", "Saved radio settings match the mesh",
                        "The repeater will stay on the mesh's frequency after a reboot.",
                        evidence=evidence, basis="CommonRadioPrefs.cpp:55")]
    cmd = f"set radio {fmt_num(ours[0])},{fmt_num(ours[1])},{ours[2]},{ours[3]}"
    return [finding(
        "radio-saved", "problem",
        "Saved radio settings differ from the mesh: it will move at its next reboot",
        "The repeater is talking on the mesh's frequency now, but the radio settings it has"
        " saved are different. New radio settings only apply after a reboot, so at the next"
        " restart it will leave the mesh. Save the mesh's settings; it needs no reboot now.",
        evidence=evidence, commands=[cmd], basis="CommonRadioPrefs.cpp:69 \"reboot to apply\"")]


def _delay(s: Snapshot, rule_id: str, key: str, default: float, line: str) -> list[Finding]:
    if not settings_read(s):
        return []
    x = _read(s, key)
    if x is None:
        return _unknown(rule_id, key)
    x = float(x)
    cmd = f"set {key} {fmt_num(default)}"
    evidence = [f"{key}: {fmt_num(x)} (firmware default {fmt_num(default)})"]
    out: list[Finding] = []
    if x == 0:
        out.append(finding(
            rule_id, "check", f"{key} is 0: no random wait before forwarding",
            f"With {key} 0 every repeater that hears a packet forwards it at once, so neighbours"
            " transmit on top of each other. The firmware default waits a random part of the"
            f" packet's airtime ({fmt_num(default)}).",
            evidence=evidence, commands=[cmd], basis=line))
    elif x > 2 and fw_before(s, (1, 16, 0)) is not False:
        out.append(finding(
            rule_id, "check", f"{key} above 2 is cut to 2 on reboot",
            f"The firmware keeps at most 2 for {key}: at the next restart it loads {fmt_num(x)}"
            " as 2. Set the value you want to keep (the default is shown).",
            evidence=evidence, commands=[cmd], basis="CommonCLI.cpp:109-110 constrain(0, 2)"))
    if not out:
        out.append(finding(rule_id, "fine", f"{key} is set", f"{key} is in the usual range.",
                           evidence=evidence, basis=line))
    return out


def txdelay(s: Snapshot) -> list[Finding]:
    return _delay(s, "txdelay", "txdelay", DEFAULT_TXDELAY, "MyMesh.cpp:676 getRetransmitDelay")


def direct_txdelay(s: Snapshot) -> list[Finding]:
    return _delay(s, "direct-txdelay", "direct.txdelay", DEFAULT_DIRECT_TXDELAY,
                  "MyMesh.cpp:680 getDirectRetransmitDelay")


def rxdelay(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    x = _read(s, "rxdelay")
    if x is None:
        return _unknown("rxdelay", "rxdelay")
    x = float(x)
    evidence = [f"rxdelay: {fmt_num(x)}"]
    basis = "MyMesh.cpp:670 calcRxDelay"
    if 0 < x < 1:
        return [finding(
            "rxdelay", "problem", "rxdelay below 1 delays the strongest packets",
            "rxdelay is meant to hold back weak packets so strong ones go first. The wait is"
            " (rxdelay^(0.85 − score) − 1) × airtime; with a base below 1 it is positive only"
            " when the score is above 0.85, so the strongest packets are the ones delayed. Turn"
            " it off.", evidence=evidence, commands=["set rxdelay 0"], basis=basis)]
    if x == 1:
        return [finding(
            "rxdelay", "check", "rxdelay 1 does nothing",
            "1 to any power is 1, so the wait is always 0. Set it to 0 to say \"off\" plainly.",
            evidence=evidence, commands=["set rxdelay 0"], basis=basis)]
    title = "rxdelay is off" if x == 0 else "rxdelay holds back weak packets (as intended)"
    return [finding("rxdelay", "fine", title, "rxdelay works as designed.",
                    evidence=evidence, basis=basis)]


def flood_max(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    fm = _read(s, "flood.max")
    if fm is None:
        if not _supported(s, (1, 3, 0)) and not setting_lost(s, "flood.max"):
            return []
        return _unknown("flood-max", "flood.max")
    basis = "RoutingPolicy.h:15-22 isFloodHopLimitExceeded"
    out: list[Finding] = []
    fm = int(fm)
    if fm == 0:
        out.append(finding(
            "flood-max", "problem", "Forwards no flood packets (flood.max 0)",
            "flood.max is the most hops a flooded packet may already have taken for this"
            " repeater to pass it on. At 0 it passes on no flood packets at all.",
            evidence=[f"flood.max: {fm}"], commands=[f"set flood.max {DEFAULT_FLOOD_MAX}"],
            basis=basis))
    elif fm <= FLOOD_MAX_LOW:
        out.append(finding(
            "flood-max", "check", "flood.max is very low",
            f"Flood packets that have already taken {fm} hops are not passed on, so messages"
            " from further away stop here. The firmware default is 64.",
            evidence=[f"flood.max: {fm}"], commands=[f"set flood.max {DEFAULT_FLOOD_MAX}"],
            heuristic=True, basis="rule of thumb: fewer than 4 hops cuts off most meshes"))
    fma = _read(s, "flood.max.advert")
    if fma is not None and int(fma) == 0 and fw_before(s, (1, 16, 0)) is not True:
        out.append(finding(
            "flood-max", "check", "Passes on no flooded adverts (flood.max.advert 0)",
            "Adverts are how nodes learn about each other. With flood.max.advert 0 this"
            " repeater passes on none, so nodes beyond it never hear about nodes behind it.",
            evidence=[f"flood.max.advert: {int(fma)}"],
            commands=[f"set flood.max.advert {DEFAULT_FLOOD_MAX_ADVERT}"], basis=basis))
    fmu = _read(s, "flood.max.unscoped")
    if fmu is not None and int(fmu) < FLOOD_MAX_LOW:
        out.append(finding(
            "flood-max", "check", "Few hops for packets without a region scope",
            f"Flood packets with no region scope are passed on only up to {int(fmu)} hops."
            " That is right for a region-scoped mesh; elsewhere it drops most traffic."
            " The default is 64.",
            evidence=[f"flood.max.unscoped: {int(fmu)}"],
            commands=[f"set flood.max.unscoped {DEFAULT_FLOOD_MAX_UNSCOPED}"],
            heuristic=True, basis="rule of thumb: fewer than 3 hops; RoutingPolicy.h:19"))
    if not out:
        ev = [f"flood.max: {fm}"]
        ev += [f"flood.max.advert: {int(fma)}"] if fma is not None else []
        ev += [f"flood.max.unscoped: {int(fmu)}"] if fmu is not None else []
        out.append(finding("flood-max", "fine", "Flood hop limits normal",
                           "Flooded packets are passed on far enough.", evidence=ev, basis=basis))
    for key in ("flood.max.advert", "flood.max.unscoped"):
        if setting_lost(s, key):
            out += _unknown("flood-max", key)
    return out


def flood_advert(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    v = _read(s, "flood.advert.interval")
    if v is None:
        return _unknown("flood-advert", "flood.advert.interval") if _supported(
            s, (1, 4, 1)) or setting_lost(s, "flood.advert.interval") else []
    v = int(v)
    basis = "MyMesh.cpp:1190-1192 updateFloodAdvertTimer"
    if v == 0:
        return [finding(
            "flood-advert", "check", "Never floods its advert; far nodes can't find it",
            "With flood.advert.interval 0 the repeater only announces itself to its direct"
            " neighbours, so nodes further away never learn it exists. The default is every 47"
            " hours.", evidence=["flood.advert.interval: 0 h"],
            commands=[f"set flood.advert.interval {DEFAULT_FLOOD_ADVERT_INTERVAL}"], basis=basis)]
    return [finding("flood-advert", "fine", "Floods its advert periodically",
                    f"The repeater announces itself mesh-wide every {v} hours.",
                    evidence=[f"flood.advert.interval: {v} h"], basis=basis)]


def duty_cycle(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    raw = _read(s, "af")
    if raw is None:
        return _unknown("duty-cycle", "af")
    af = valid_af(raw)
    if af is None:
        return [finding("duty-cycle", "unknown", "af reading out of range",
                        "The repeater reported an airtime factor the firmware can't hold"
                        " (it allows 0 to 99), so the duty-cycle check was skipped.",
                        evidence=["af: " + str(raw)[:12]], basis="CommonRadioPrefs.cpp set af")]
    radio = radio_tuple(setting(s, "radio")) or radio_tuple(s.get("ours"))
    freq = radio[0] if radio else None
    limit = band_limit(freq)
    budget = 100.0 / (1.0 + af)
    evidence = [f"af: {fmt_num(af)} → transmit budget {fmt_num(budget, 1)} % of each hour"]
    hourly = ("Since firmware 1.14.1 af sets an hourly airtime budget (it may transmit"
              " 1/(1+af) of each hour), not a pause after each packet.")
    basis = "Dispatcher.cpp:42-43 hourly budget"
    if freq is not None:
        evidence.append(f"frequency: {fmt_num(freq)} MHz")
    if limit is None:
        return [finding("duty-cycle", "fine", "No duty-cycle band recognised",
                        "The frequency is outside the EU 863-870 MHz duty-cycle bands Advisor"
                        " knows, so the budget was not compared with a legal limit. " + hourly,
                        evidence=evidence, basis=basis)]
    evidence.append(f"band limit: {fmt_num(limit)} %")
    if budget <= limit + 0.01:
        return [finding("duty-cycle", "fine", "Airtime budget within the band limit",
                        hourly, evidence=evidence, basis=basis)]
    n = math.ceil(100.0 / limit - 1.0 - 1e-9)
    meaning = (f"The repeater may transmit up to {fmt_num(budget, 1)} % of the time, more than"
               f" the {fmt_num(limit)} % allowed on this sub-band. af {n} keeps it within"
               f" {fmt_num(limit)} %. " + hourly)
    commands = [f"set af {n}"]
    if n > 9:
        meaning += (" Firmware clamps af to 9 (a 10 % budget) when it loads its settings, so a"
                    " 1 % limit is not kept across reboots; check your local rules.")
        evidence.append("firmware keeps af at most 9 (CommonCLI.cpp:111)")
        if fw_before(s, (1, 18, 0)) is False:
            # 1.18.0+ refuses `set af` above 9 outright (CommonRadioPrefs.cpp:85-89).
            commands = []
            meaning += (f" Firmware {fmt_version(fw_version(s))} refuses af above 9, so this"
                        " budget cannot be set from the command line at all.")
        elif fw_before(s, (1, 18, 0)) is None:
            meaning += " Firmware 1.18.0 and later refuse af above 9."
    return [finding("duty-cycle", "check", "Airtime budget above the band's duty-cycle limit",
                    meaning, evidence=evidence, commands=commands,
                    basis="CommonCLI.cpp:111 constrain(af, 0, 9); Dispatcher.cpp:42")]


def loop_detect(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    if setting_lost(s, "loop.detect"):
        return _unknown("loop-detect", "loop.detect")
    if fw_before(s, (1, 14, 0)) is True:
        return []
    v = setting(s, "loop.detect")
    if v is None:
        # Unknown firmware without the setting is most likely older than 1.14.
        return _unknown("loop-detect", "loop.detect") if fw_version(s) else []
    v = str(v).strip().lower()
    basis = "MyMesh.cpp:572 allowPacketForward loop check"
    if v == "off":
        return [finding(
            "loop-detect", "check", "Loop detection is off",
            "A flood packet that comes round in a loop is passed on again each time, wasting"
            " airtime. The firmware default \"minimal\" drops such packets.",
            evidence=["loop.detect: off"], commands=["set loop.detect minimal"], basis=basis)]
    shown = v if v in ("minimal", "moderate", "strict") else "on"
    return [finding("loop-detect", "fine", "Loop detection is on",
                    "Looping flood packets are dropped.", evidence=[f"loop.detect: {shown}"],
                    basis=basis)]


def agc(s: Snapshot) -> list[Finding]:
    if not settings_read(s):
        return []
    v = _read(s, "agc.reset.interval")
    if v is None:
        return _unknown("agc", "agc.reset.interval") if _supported(
            s, (1, 7, 1)) or setting_lost(s, "agc.reset.interval") else []
    v = int(v)
    basis = "CommonCLI.h:128-129 stored as seconds/4"
    if 1 <= v < AGC_STEP_S:
        return [finding(
            "agc", "check", "agc.reset.interval below 4 rounds to off",
            "The firmware stores this interval in steps of 4 seconds, so 1-3 becomes 0 (off).",
            evidence=[f"agc.reset.interval: {v} s"],
            commands=[f"set agc.reset.interval {AGC_STEP_S}"], basis=basis)]
    text = "off" if v == 0 else f"every {v} s"
    return [finding("agc", "fine", "Receiver gain reset setting is valid",
                    f"The receiver's automatic gain is reset {text}.",
                    evidence=[f"agc.reset.interval: {v} s"], basis=basis)]
