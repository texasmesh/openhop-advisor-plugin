#!/usr/bin/env python3
"""Static check for A6: the repeater password is read in exactly one place, the login request.

    python3 scripts/check_password_use.py      exit 0 = all checks pass, 1 = a check failed

The page has one password field, held in the variable `pwInput` (ui/js/review.js). This checks,
across every file in ui/:
  1. there is exactly one password input, it is `pwInput`, and it carries the A6 attributes;
  2. `pwInput.value` is read exactly once (writes of '' to clear it don't count), and that read
     is the `password` field of the body of `api('POST', API_LOGIN, {...})`;
  3. `pwInput` is never copied into another variable or passed to a function other than h()
     (which only appends it to the page), so the value can't be read under another name;
  4. nothing reads inputs generically (FormData, .elements, querySelector on password fields),
     there is no <form> in review.js, and nothing logs to the console;
  5. the field is cleared in a `finally` and on visibilitychange.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "ui"


def main() -> int:
    files = {
        p: p.read_text(encoding="utf-8")
        for p in sorted(UI.rglob("*"))
        if p.suffix in (".js", ".html")
    }

    # Comments are documentation, not code: blank them out (keeping offsets) before scanning.
    def strip(t: str) -> str:
        return re.sub(
            r"/\*.*?\*/|^\s*//[^\n]*",
            lambda m: re.sub(r"[^\n]", " ", m.group(0)),
            t,
            flags=re.S | re.M,
        )

    js = {p: strip(t) for p, t in files.items() if p.suffix == ".js"}
    fails: list[str] = []

    def check(ok: bool, msg: str) -> None:
        print(("PASS  " if ok else "FAIL  ") + msg)
        if not ok:
            fails.append(msg)

    # 1. one password input, built as pwInput, with the A6 attributes
    pw_inputs = [
        (p, m.start())
        for p, t in files.items()
        for m in re.finditer(r"""type(?:\s*:\s*|=)['"]password['"]""", t)
    ]
    check(len(pw_inputs) == 1, "exactly one password input in ui/ (found %d)" % len(pw_inputs))
    review = UI / "js" / "review.js"
    rt = js.get(review, "")
    m = re.search(r"pwInput = h\('input', \{([^}]*)\}", rt)
    attrs = m.group(1) if m else ""
    check(
        bool(m) and "type: 'password'" in attrs,
        "the password input is created as pwInput in review.js",
    )
    for a in (
        "autocomplete: 'off'",
        "'data-lpignore': 'true'",
        "'data-1p-ignore'",
        "id: pwId",
        "name: pwId",
    ):
        check(a in attrs, "pwInput has %s" % a)
    check(
        bool(re.search(r"const pwId = 'adv-repeater-pw-' \+", rt)),
        "its id/name is unique (adv-repeater-pw-<random>)",
    )

    # 2. exactly one read of pwInput.value, inside the login body
    reads, refs = [], []
    for p, t in js.items():
        for mm in re.finditer(r"\bpwInput\b", t):
            line = t[t.rfind("\n", 0, mm.start()) + 1:t.find("\n", mm.end())]
            refs.append((p, mm.start(), line))
            after = t[mm.end():mm.end() + 40]
            if re.match(r"\.value\b(?!\s*=[^=])", after):
                reads.append((p, mm.start(), line.strip()))
    check(len(reads) == 1, "pwInput.value is read exactly once (found %d)" % len(reads))
    for p, _, line in reads:
        print("      %s: %s" % (p.relative_to(UI.parent), line))
    login_ok = len(reads) == 1 and re.search(
        r"api\('POST', API_LOGIN, \{ companion_name: [^{}]*, "
        r"pub_key: [^{}]*, password: pwInput\.value \}\)",
        reads[0][2]) is not None
    check(login_ok, "that read is the password field of api('POST', API_LOGIN, {...})")
    clears = [src for _, _, src in refs if re.search(r"pwInput\.value\s*=\s*''", src)]
    check(len(clears) >= 1, "pwInput.value is only ever written as '' (clears: %d)" % len(clears))
    bad_writes = [
        w
        for p, t in js.items()
        for w in re.findall(r"pwInput\.value\s*=(?!=)\s*([^;)]*)", t)
        if w.strip() != "''"
    ]
    check(not bad_writes, "no other writes to pwInput.value")

    # 3. no aliasing: bare pwInput only where declared, created, appended by h(), or null-checked
    allowed = (
        r"^let pwInput = null;$",
        r"pwInput = h\('input'",
        r"if \(pwInput\) pwInput\.value = ''",
    )
    aliases = []
    for p, pos, line in refs:
        t = js[p]
        nxt = t[pos + len("pwInput"):pos + len("pwInput") + 1]
        if nxt == ".":
            continue
        s = line.strip()
        if any(re.search(a, s) for a in allowed):
            continue
        if re.search(
            r"h\('div', \{ class: 'field' \}, rvEls\.pwLabel, pwInput, rvEls\.pwHint\)", s
        ):
            continue
        aliases.append("%s: %s" % (p.name, s))
    check(
        not aliases,
        "pwInput is never aliased or passed anywhere but h() (%d other uses)" % len(aliases),
    )
    for a in aliases:
        print("      " + a)

    # 4. no generic readers, no form, no console
    generic = [
        (p.name, pat)
        for p, t in js.items()
        for pat in (
            r"FormData",
            r"\.elements\b",
            r"querySelector(All)?\([^)]*password",
            r"getElementById\([^)]*adv-repeater-pw",
            r"adv-repeater-pw'?\s*\)",
        )
        if re.search(pat, t)
    ]
    check(
        not generic,
        "no FormData / .elements / selector lookups of the password field %s" % (generic or ""),
    )
    check(
        "h('form'" not in rt and "<form" not in files.get(UI / "index.html", ""),
        "no <form> around the password field",
    )
    con = [p.name for p, t in js.items() if re.search(r"\bconsole\.", t)]
    check(not con, "no console.* calls in ui/js %s" % (con or ""))
    store = [
        p.name
        for p, t in js.items()
        if re.search(r"(localStorage|sessionStorage)\.setItem\([^)]*pw", t, re.I)
    ]
    check(not store, "nothing that looks like the password goes to storage")

    # 5. cleared in finally and when the page is hidden
    check(
        bool(re.search(r"\} finally \{\s*clearPw\(\);", rt)),
        "the login call clears the field in a finally",
    )
    check(
        bool(
            re.search(
                r"visibilitychange', \(\) => \{ "
                r"if \(document\.hidden\) clearPw\(\); \}",
                rt,
            )
        ),
        "the field is cleared when the tab is hidden",
    )

    print("\n%s" % ("OK: all checks passed" if not fails else "FAILED: %d check(s)" % len(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
