#!/usr/bin/env python3
"""Score a lab scan against the answers: what it found, missed and got wrong.

    python lab/score.py dvwa scan.json          # a scan's JSON export
    python lab/score.py heartbleed scan.json

Both targets are vulnerable on purpose, so what a scan ought to find is known.
The raw findings and the merged problems are scored side by side. A change to
the scanning or the merging is an improvement when these numbers improve, not
when it feels like one.

A miss counts as *disclosed* when the scan says it didn't test that area.
"Not checked" is an honest answer; silence is not.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from elucetic import quality  # noqa: E402

# (what is wrong with the target, how it shows in a title, where it would be tested)
_LOGIN, _FORMS = "Pages behind the login", "Forms and input fields"
EXPECTED = {
    "dvwa": [
        ("Setup page open to everyone", r"setup page", "Known weaknesses"),
        ("Folder with settings can be listed", r"files listing|directory listing", "Known weaknesses"),
        ("Login page without encryption", r"login page (without encryption|is not encrypted)", "Websites"),
        ("Operating system and web server out of support", r"no longer gets", "Websites"),
        ("Security headers missing", r"security header", "Known weaknesses"),
        ("Cookies lack protection settings", r"cookie", "Known weaknesses"),
        ("Default password works", r"default (login|password|credential)", _LOGIN),
        ("SQL injection", r"sql injection", _LOGIN),
        ("Blind SQL injection", r"blind sql", _LOGIN),
        ("Cross-site scripting", r"cross.site scripting|\bxss\b", _LOGIN),
        ("Command injection", r"command injection", _LOGIN),
        ("File inclusion", r"file inclusion", _LOGIN),
        ("File upload without checks", r"file upload", _LOGIN),
        ("Cross-site request forgery", r"csrf|request forgery", _LOGIN),
    ],
    "heartbleed": [
        ("Heartbleed", r"heartbleed", "Encryption (TLS)"),
        ("OpenSSL CCS injection", r"ccs injection", "Encryption (TLS)"),
        ("Old encryption versions accepted", r"weak tls protocol|deprecated ssl|old encryption", "Encryption (TLS)"),
        ("Weak encryption methods accepted", r"weak cipher|weak encryption methods", "Encryption (TLS)"),
        ("Self-signed certificate", r"self.signed", "Encryption (TLS)"),
        ("Security headers missing", r"security header", "Known weaknesses"),
    ],
    # lab/login_site.py: everything but the first two is behind the login.
    "login": [
        ("Login page without encryption", r"login page (without encryption|is not encrypted)", "Websites"),
        ("Security headers missing", r"security header", "Known weaknesses"),
        ("Settings file with passwords can be opened", r"/\.env\b|env file", _LOGIN),
        ("Source code settings can be opened", r"\.git/config|git config", _LOGIN),
        ("Folder can be listed", r"directory listing", _LOGIN),
        ("PHP settings page can be opened", r"phpinfo|info\.php", _LOGIN),
    ],
}
# Reported as a weakness or a fact, and wrong on these targets.
FALSE = r"waf detect|web firewall|\[403\]|blocked"


def _score(target: str, items: list[tuple[str, bool]], not_checked: set[str]) -> dict:
    """``items``: (title, is it presented as something to act on)."""
    found, repeats, silent, disclosed = [], 0, [], []
    for name, pattern, area in EXPECTED[target]:
        hits = sum(bool(re.search(pattern, t, re.I)) for t, _ in items)
        if hits:
            found.append(name)
            repeats += hits - 1
        else:
            (disclosed if area in not_checked else silent).append(name)
    return {"expected": len(EXPECTED[target]), "found": found, "silent": silent, "disclosed": disclosed,
            "repeats": repeats, "false": [t for t, act in items if act and re.search(FALSE, t, re.I)],
            "to_read": sum(act for _, act in items)}


def score(target: str, export: dict) -> tuple[dict, dict]:
    """(raw findings scored, merged problems scored) for one JSON export."""
    findings = export["findings"]
    merged = quality.problems(findings)
    gaps = set(quality.coverage(export["scan"], findings)["not_checked"])
    # The raw list draws no line between a problem and an observation.
    raw = _score(target, [(f["title"], True) for f in findings], set())
    new = _score(target, [(p["title"], True) for p in merged["problems"]]
                 + [(p["title"], False) for p in merged["notes"]], gaps)
    return raw, new


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", choices=sorted(EXPECTED))
    ap.add_argument("export", type=pathlib.Path)
    args = ap.parse_args()
    raw, new = score(args.target, json.loads(args.export.read_text(encoding="utf-8")))
    print(f"{args.target}: {raw['expected']} known weaknesses\n{'':34}{'raw findings':>14}{'problems':>12}")
    for label, value in (("Found", lambda s: len(s["found"])), ("Missed, and it says so", lambda s: len(s["disclosed"])),
                         ("Missed without a word", lambda s: len(s["silent"])), ("Shown more than once", lambda s: s["repeats"]),
                         ("False alarms", lambda s: len(s["false"])), ("Items to work through", lambda s: s["to_read"])):
        print(f"{label:34}{value(raw):>14}{value(new):>12}")
    for label, key in (("Missed, and it says so", "disclosed"), ("Missed without a word", "silent"), ("False alarms", "false")):
        if new[key]:
            print(f"\n{label}: " + ", ".join(new[key]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
