"""What a scan's findings amount to: problems, how sure they are, and what was not checked.

Scanners report what each check saw, so one problem can fill a page: ten
"missing header" entries, or the same certificate from two tools. This module
turns them into something a person can act on, from fields the findings
already have. Like the compliance mapping it works at read time, so older
scans benefit and there is nothing to migrate:

  * :func:`problems` merges findings about the same thing into one problem,
    with every tool's evidence kept, and sets plain observations apart;
  * each problem says how sure it is (confirmed, likely, possible) and why;
  * each says what it means, how to fix it and how to check the fix;
  * :func:`coverage` says what the scan did not look at. "Nothing found" and
    "never got there" must not look the same.

Pure: plain dicts in, plain dicts out.
"""
from __future__ import annotations

import datetime as dt
import re
from urllib.parse import urlsplit

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONFIDENCE = {"confirmed": "Confirmed", "likely": "Likely", "possible": "Possible"}
_CONF_RANK = {c: i for i, c in enumerate(CONFIDENCE)}
_DISMISSED = {"false_positive", "resolved"}

# A page that asks for a login. Matched on the page's title or address.
LOGIN_RE = re.compile(r"\b(log[ -]?in|sign[ -]?in|log[ -]?on|authentication required)\b", re.I)
_LOGIN_PATH_RE = re.compile(r"/(log[-_]?in|sign[-_]?in|log[-_]?on)\b", re.I)


class Rule:
    """One kind of problem. ``label`` pulls the part that differs between
    findings (a header's name, a TLS version) out of the title. ``per`` is what
    counts as one problem: a ``host``, a ``service`` (host and port), or each
    ``place``, where the tool's own title is kept because it says more."""

    def __init__(self, id, match, title, means, fix, check, *, label=None, seen=False, note=False, engines=None,
                 per="service", upto=None, above_info=False, at=None):
        self.id, self.match, self.title = id, re.compile(match, re.I), title
        self.means, self.fix, self.check = means, fix, check
        self.label = re.compile(label, re.I) if label else None
        self.seen, self.note, self.engines, self.per = seen, note, engines, per
        # A note never takes in anything a tool rated above this.
        self.upto = upto or ("info" if note else "critical")
        self.above_info = above_info
        self.at = re.compile(at, re.I) if at else None  # and the address must look like this


# Specific first: the first rule whose pattern is in the finding's title wins.
# ``seen``: the tool observed this directly (a header is there or it is not),
# so it needs no second opinion. ``note``: an observation, not a problem.
RULES = [
    Rule("heartbleed", r"heartbleed", "Heartbleed: the server leaks its memory",
         "Anyone who can reach this service can read pieces of its memory. That can include passwords, session "
         "cookies and the private key of its certificate. It leaves no trace in ordinary logs.",
         "Update OpenSSL to a supported version and restart every service that uses it. Then replace the certificate "
         "and its private key, revoke the old certificate, and change passwords that were used on this service.",
         "Scan again: Heartbleed must be gone. Check that the certificate shows a new issue date.", seen=True),
    Rule("ccs", r"ccs injection", "OpenSSL CCS injection: encrypted traffic can be read",
         "Someone on the network between a visitor and this server can weaken the encryption and read or change the "
         "traffic.",
         "Update OpenSSL to a supported version and restart every service that uses it.",
         "Scan again: the finding must be gone.", seen=True),
    Rule("cert-self-signed", r"self[- ]signed", "The certificate is self-signed",
         "Visitors can't tell this server from an imposter, and they learn to click past the warning that would "
         "protect them.",
         "Install a certificate from a recognised authority, such as Let's Encrypt. For internal systems, use your own "
         "certificate authority and install it on your computers.",
         "Open the address in a browser: there must be no certificate warning.", seen=True),
    Rule("cert-expired", r"certificate.*expired|expired.*certificate", "The certificate has expired",
         "Visitors get a security warning, and may learn to ignore it.",
         "Renew the certificate, and automate the renewal so it can't lapse again.",
         "Open the address in a browser and check the certificate's end date.", seen=True),
    Rule("cert-expiring", r"certificate expires in", "The certificate expires soon",
         "After that date visitors get a security warning, and some programs refuse to connect.",
         "Renew the certificate now, and automate the renewal.",
         "Open the address in a browser and check the certificate's end date.", seen=True),
    Rule("cert-name", r"certificate hostname does not match", "The certificate is for another name",
         "Visitors get a security warning, because the certificate doesn't name this address.",
         "Install a certificate that lists this address.",
         "Open the address in a browser: there must be no certificate warning.", seen=True),
    Rule("cert-untrusted", r"certificate (chain incomplete|did not validate|is not yet valid)",
         "Browsers don't trust the certificate",
         "Visitors get a security warning. Often the server doesn't send the certificate that links its own to a "
         "recognised authority.",
         "Install the full chain your certificate authority supplied, or a new certificate.",
         "Open the address in a browser: there must be no certificate warning.", seen=True),
    Rule("robot", r"\brobot attack", "ROBOT: recorded traffic could be decrypted",
         "The way this server handles older RSA encryption can let someone decrypt traffic they recorded.",
         "Turn off cipher suites whose name starts with TLS_RSA, and update the TLS software.",
         "Scan again with sslyze: the finding must be gone.", seen=True),
    Rule("tls-old", r"weak tls protocol|deprecated (ssl/)?tls|deprecated ssl", "Old encryption versions are accepted",
         "SSL 3.0, TLS 1.0 and TLS 1.1 have known weaknesses. Someone on the network can push a visitor's connection "
         "down to one of them.",
         "Turn off SSL 3.0, TLS 1.0 and TLS 1.1 in the web server's settings, and allow only TLS 1.2 and TLS 1.3.",
         "Scan again with sslyze: only TLS 1.2 and 1.3 may be accepted.",
         label=r"((?:SSL|TLS) ?[0-9.]+)\s*$", seen=True),
    Rule("tls-ciphers", r"weak cipher|weak ssl cipher|insecure cipher", "Weak encryption methods are accepted",
         "Some of the encryption methods this server accepts are no longer considered safe.",
         "Allow only modern methods. Mozilla's SSL Configuration Generator gives settings for common servers.",
         "Scan again with sslyze: no weak methods may be listed.", label=r"\((tls-[0-9.]+)\)", seen=True),
    Rule("login-cleartext", r"login page without encryption", "The login page is not encrypted",
         "Usernames and passwords typed here cross the network as readable text. Anyone on the same network can "
         "collect them.",
         "Serve the site over HTTPS, and send every plain HTTP request on to it.",
         "Open the http:// address: it must move to https:// before the login form appears.", seen=True),
    Rule("headers", r"missing security header|x-frame-options header (is not present|missing|not set)|content security policy.*not set|anti-clickjacking|x-content-type-options header missing|strict-transport-security header (not set|missing)|permissions policy header (not set|missing)", "Security headers are missing",
         "These headers tell a browser to refuse risky behaviour, such as showing the site inside someone else's "
         "page. Missing headers are not a way in, but they make other flaws easier to use.",
         "Add the headers in the web server's settings. Start with Content-Security-Policy, X-Content-Type-Options "
         "and X-Frame-Options, and add Strict-Transport-Security once the site is on HTTPS.",
         "Open the site, press F12, choose Network, reload, and look at the page's response headers.",
         label=r"\(([\w-]+)\)\s*$", seen=True, per="host"),
    Rule("cookies", r"cookie.*(httponly|secure|samesite)", "Cookies lack protection settings",
         "Without these settings, a script on the page can read the cookie, or it can be sent over an unencrypted "
         "connection or from another site. For a login cookie that can mean a stolen session.",
         "Set HttpOnly, Secure and SameSite on session cookies. Most frameworks have one setting for each.",
         "Press F12, open Application (or Storage), choose Cookies, and check the three columns.",
         label=r"(HttpOnly|Secure|SameSite)", seen=True, per="host"),
    Rule("old-software", r"no longer gets (free )?security updates|\bend[- ]of[- ]life\b", "Software that no longer gets security updates",
         "New flaws in this version stay open. This is worked out from the version number the server shows, so check "
         "it: some suppliers sell extended support, or fix flaws without changing the number.",
         "Move to a version that is still supported. If it came with the operating system, upgrade that.",
         "Scan again: the server must show a supported version.", per="place"),
    Rule("setup-page", r"(setup|install(er|ation)?) page|exposed (setup|install)", "A setup page is open to everyone",
         "Setup pages can often reset the application, or show how it is configured, without a login.",
         "Remove the setup files once installation is done, or block the address in the web server's settings.",
         "Open the address without logging in: it must answer 403 or 404.", per="place"),
    Rule("listing", r"directory listing|directory index|files listing|index of /", "A folder's contents are public",
         "Anyone can see and open the files in this folder. Here that can include configuration files and backups.",
         "Turn off directory listing in the web server, and move files visitors don't need out of the web folder.",
         "Open the folder's address: it must not show a list of files.", per="place"),
    Rule("default-login", r"default (login|credential|password|account)", "A default password still works",
         "The password is published in the product's manual, so anyone can log in.",
         "Change it to a long, unique password now, then check the logs for logins you don't recognise.",
         "Try the default password again: it must be refused.", per="place"),
    Rule("exposed-file", r"\[20[04]\]\s*$", "A sensitive file or page can be opened",
         "The site gives this out on request. Its name is one that often holds settings, passwords or an "
         "administration page.",
         "Block it or move it out of the web folder. If it held passwords or keys, change them.",
         "Open the address: it must answer 403 or 404.", per="place", engines={"ffuf"},
         above_info=True),
    # The same file reported by Nuclei, often by several of its checks at once.
    Rule("exposed-file", r"disclos|expos|\bconfig|\benv\b|phpinfo|\bfile\b", "A sensitive file or page can be opened",
         "The site gives this out on request. Its name is one that often holds settings, passwords or an "
         "administration page.",
         "Block it or move it out of the web folder. If it held passwords or keys, change them.",
         "Open the address: it must answer 403 or 404.", per="place", engines={"nuclei"},
         above_info=True, at=r"/\.(env|git|svn|hg|aws|ssh|ht)|/(phpinfo|info)\.php$|\.(sql|bak|old|zip|tar|gz|ya?ml|ini|log|conf)$"),
    Rule("open-port", r"^open port", "A service that is risky to leave open",
         "This kind of service is a common way in when anyone can reach it.",
         "Turn it off if you don't use it. Otherwise let only the addresses that need it through the firewall.",
         "Scan again with Nmap from outside: the port must not be open.", per="place", seen=True, above_info=True),
    Rule("metadata", r"(readme|changelog|license|\.gitignore|gitignore|robots\.txt).*",
         "Project files are public",
         "Files such as README or .gitignore tell an attacker which software and version this is and how it is laid "
         "out. They are not a weakness by themselves.",
         "Delete them from the web folder, or block them in the web server's settings.",
         "Open the address: it must answer 403 or 404.",
         label=r"(readme[.\w]*|changelog[.\w]*|\.?gitignore|robots\.txt)", seen=True, note=True, per="host"),
    Rule("blocked", r"\[40[13]\]\s*$", "Addresses that exist but are blocked",
         "The server refused these addresses. That is usually correct, and many servers refuse such names whether or "
         "not the file exists.", "Nothing to fix, unless a visitor should be able to open them.", "",
         label=r"^(\S+)", engines={"ffuf"}, note=True, seen=True, per="host", upto="low"),
    # A redirect doesn't show that the address exists, whatever its name suggests.
    Rule("paths", r"\[30\d\]\s*$", "Pages found by guessing common names",
         "These addresses answered or sent the visitor on. Check that each one is meant to be public.",
         "Remove any that visitors don't need.", "",
         label=r"^(\S+)", engines={"ffuf"}, note=True, seen=True, per="host", upto="low"),
    Rule("paths", r"\[\d{3}\]\s*$", "Pages found by guessing common names",
         "These addresses answered or sent the visitor on. Check that each one is meant to be public.", "Remove any that visitors don't need.", "",
         label=r"^(\S+)", engines={"ffuf"}, note=True, seen=True, per="host"),
    Rule("waf", r"\bwaf\b|web application firewall", "A web firewall may be in front",
         "A tool saw behaviour that can come from a web firewall. If there is one, it may have hidden problems from "
         "this scan. Some ordinary servers cause the same signal.", "Nothing to fix.", "", note=True, per="host"),
    Rule("technology", r"technolog|\bdetect(ion|ed)?\b.*\b(php|apache|nginx)|^php detect|fingerprint|tls version - detect|"
         r"wappalyzer", "Software in use", "What the tools recognised on this server.",
         "Nothing to fix. Hiding version numbers makes an attacker's work slightly harder.", "",
         label=r"\(([^()]+)\)\s*$|^(\w+) detect", note=True, per="host"),
]

# Rules about one named flaw, which its finding carries the CVE of.
_CVE_RULES = {"heartbleed", "ccs", "robot"}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def is_login_page(title: str, url: str) -> bool:
    return bool(LOGIN_RE.search(title or "") or _LOGIN_PATH_RE.search(urlsplit(url or "").path))


def _rule(f: dict) -> Rule | None:
    title, severity = f.get("title") or "", f.get("severity") or "info"
    for r in RULES:
        if r.engines is not None and f.get("engine") not in r.engines or not r.match.search(title):
            continue
        if r.at is not None and not r.at.search(f.get("matched_at") or ""):
            continue
        # A finding with its own CVE is its own problem, whatever words its title uses.
        if _CVE_RE.search(f.get("cve") or "") and r.id not in _CVE_RULES:
            continue
        if _RANK.get(severity, 9) < _RANK[r.upto] or (r.above_info and severity == "info"):
            continue
        return r
    return None


# /login.php/other.php: most servers answer this with login.php itself.
_BELOW_A_FILE = re.compile(r"\.(php\d?|aspx?|jspx?|cgi|do|html?)/.", re.I)


def _place(f: dict) -> tuple[str, str]:
    """(host, host:port) a finding is about, however its tool wrote it."""
    raw = (f.get("matched_at") or f.get("target") or "").strip()
    if f.get("engine") == "nmap":  # Nmap writes a name where the other tools write the address
        raw = (f.get("evidence") or raw).split("/", 1)[0].strip() or raw
    parts = urlsplit(raw if "://" in raw else f"//{raw}")
    try:
        host, port = (parts.hostname or raw).lower(), parts.port
    except ValueError:  # not an address
        return raw.lower(), raw.lower()
    port = port or {"http": 80, "https": 443}.get(parts.scheme)
    return host, f"{host}:{port}" if port else host


def _confidence(f: dict, rule: Rule | None) -> tuple[str, str]:
    signals = (f.get("priority") or {}).get("signals") or {}
    if signals.get("exploit_confirmed"):
        return "confirmed", "Metasploit used it successfully"
    if f.get("review_status") == "confirmed":
        return "confirmed", "a reviewer confirmed it"
    if rule is not None and rule.seen:
        return "confirmed", "the tool saw this directly in the server's answer"
    if rule is not None and rule.id == "old-software":
        return "possible", "read from the version number the server shows"
    if f.get("engine") == "nuclei" and _BELOW_A_FILE.search(urlsplit(f.get("matched_at") or "").path):
        return "possible", "the address tested lies below another page, which many sites answer with that page"
    if signals.get("scan_verified"):
        return "likely", "OWASP ZAP also found serious problems at this address"
    if rule is not None and rule.id == "waf":
        return "possible", "a guess from how the server reacted"
    return "likely", "a known check matched, but nobody has verified it"


def _is_note(f: dict, rule: Rule | None) -> bool:
    if rule is not None:
        return rule.note
    return (f.get("severity") or "info") == "info" and not _CVE_RE.search(f.get("cve") or "")


def _advice(f: dict, rule: Rule | None) -> dict:
    if rule is not None:
        return {"means": rule.means, "fix": rule.fix, "check": rule.check}
    cve = _CVE_RE.search(f.get("cve") or "")
    if cve:
        return {"means": f.get("description") or "", "check": "Scan again: the finding must be gone.",
                "fix": f"Update the affected software to a version that fixes {f['cve']}. The references name it."}
    return {"means": f.get("description") or "", "check": "Scan again: the finding must be gone.",
            "fix": "Check this one by hand first, using the evidence. If it is real, update the software it names, or close "
                   "the address to visitors who don't need it."}


# The Apache version each release shipped with, and when its free security
# updates ended. Those versions never change within a release, so the number
# and the name together say which release it is.
_APACHE_ON = {
    ("debian", "2.4.10"): ("Debian 8", dt.date(2020, 6, 30)),
    ("debian", "2.4.25"): ("Debian 9", dt.date(2022, 6, 30)),
    ("debian", "2.4.38"): ("Debian 10", dt.date(2024, 6, 30)),
    ("ubuntu", "2.4.7"): ("Ubuntu 14.04", dt.date(2019, 4, 30)),
    ("ubuntu", "2.4.18"): ("Ubuntu 16.04", dt.date(2021, 4, 30)),
    ("ubuntu", "2.4.29"): ("Ubuntu 18.04", dt.date(2023, 5, 31)),
    ("ubuntu", "2.4.41"): ("Ubuntu 20.04", dt.date(2025, 5, 31)),
}
# When the makers stopped fixing a version line. 3.x of OpenSSL and newer PHP
# are left out: they still get fixes, or will need a look when they don't.
_PHP_END = {"5.6": dt.date(2018, 12, 31), "7.0": dt.date(2019, 1, 10), "7.1": dt.date(2019, 12, 1),
            "7.2": dt.date(2020, 11, 30), "7.3": dt.date(2021, 12, 6), "7.4": dt.date(2022, 11, 28),
            "8.0": dt.date(2023, 11, 26), "8.1": dt.date(2025, 12, 31), "8.2": dt.date(2026, 12, 31)}
_OPENSSL_END = {"0.9.8": dt.date(2015, 12, 31), "1.0.0": dt.date(2015, 12, 31), "1.0.1": dt.date(2016, 12, 31),
                "1.0.2": dt.date(2019, 12, 31), "1.1.0": dt.date(2019, 9, 11), "1.1.1": dt.date(2023, 9, 11)}
_APACHE_RE = re.compile(r"Apache(?: HTTP Server| httpd)?[/: ](\d+\.\d+\.\d+)", re.I)
_PHP_RE = re.compile(r"\bPHP[/: ](\d+\.\d+)", re.I)
_OPENSSL_RE = re.compile(r"\bOpenSSL[/: ](\d+\.\d+\.\d+)", re.I)


def _out_of_support(text: str, today: dt.date) -> list[str]:
    """Titles for software in ``text`` whose security updates have ended."""
    out = []
    m = _APACHE_RE.search(text)
    system = next((x for x in ("debian", "ubuntu") if x in text.lower()), "")
    if m:
        release, end = _APACHE_ON.get((system, m.group(1)), ("", None))
        if end and end < today:
            out.append(f"{release} no longer gets free security updates (since {end:%B %Y})")
        elif m.group(1).startswith("2.2."):
            out.append("Apache 2.2 no longer gets security updates (since December 2017)")
    for name, pattern, ends in (("PHP", _PHP_RE, _PHP_END), ("OpenSSL", _OPENSSL_RE, _OPENSSL_END)):
        m = pattern.search(text)
        end = ends.get(m.group(1)) if m else None
        if end and end < today:
            out.append(f"{name} {m.group(1)} no longer gets security updates (since {end:%B %Y})")
    return out


def _worked_out(findings: list[dict], today: dt.date) -> list[dict]:
    """Problems that follow from what the tools saw but none of them reports:
    a login page without encryption, and software past its support. They point
    at the finding they come from, so dismissing that one dismisses them."""
    out, seen = [], set()
    for f in findings:
        service = f.get("engine") == "httpx" and (f.get("title") or "").startswith("Web service ")
        # A scan that is logged in never lands on the sign-in page, but ffuf still finds it.
        door = f.get("engine") == "ffuf" and (f.get("title") or "").endswith("[200]") and is_login_page("", f.get("matched_at") or "")
        if not service and not door and f.get("engine") != "nmap":
            continue
        host, text = _place(f)[0], f"{f.get('title')}\n{f.get('evidence')}"
        titles = [(t, "medium") for t in _out_of_support(text, today)]
        if door and (f.get("matched_at") or "").startswith("http://"):
            titles.append(("Login page without encryption", "medium"))
        if service and _login_walls([f]) and dict(_LINE.findall(f.get("evidence") or "")).get(
                "Final URL", f.get("matched_at") or "").startswith("http://"):
            titles.append(("Login page without encryption", "medium"))
        for title, severity in titles:
            if (host, title) in seen:
                continue
            seen.add((host, title))
            made = {**f, "title": title, "severity": severity, "severity_source": "Elucetic", "cve": "", "cvss": None,
                    "description": "", "references": [], "fingerprint": f"{host}|{title}", "matched_at":
                    f"{f.get('matched_at') or ''}" if title.startswith("Login") else host}
            if "priority" in f:
                from .priority import assess

                made["priority"] = assess(made, {}, None)
            out.append(made)
    return out


def problems(findings: list[dict], *, today: dt.date | None = None) -> dict:
    """Merge findings into ``problems`` (things to fix, worst first) and
    ``notes`` (observations). Every finding ends up in exactly one of them,
    except those triaged as a false positive or resolved. Problems worked out
    from what the tools saw (see :func:`_worked_out`) come on top."""
    groups: dict[tuple, dict] = {}
    open_findings = [f for f in findings if f.get("review_status") not in _DISMISSED]
    for f in open_findings + _worked_out(open_findings, today or dt.date.today()):
        rule = _rule(f)
        host, service = _place(f)
        title = (f.get("title") or "").strip().lower()
        where = {"host": host, "service": service, "place": re.sub(r"(?<!:)//+", "/", f.get("matched_at") or service).rstrip("/")}
        if rule is not None and rule.id == "default-login":
            where["place"] += f"|{title}"
        elif rule is not None and rule.id == "old-software":  # once for each product: its name comes first
            where["place"] = f"{host}|{title.split(' ', 1)[0]}"
        key = ((rule.id, where[rule.per]) if rule is not None
               else ("", f"{f['cve'].upper()}|{service}") if _CVE_RE.search(f.get("cve") or "")
               else ("", f"{host}|{title}"))
        g = groups.setdefault(key, {"rule": rule, "items": [], "host": host})
        g["items"].append(f)

    out = []
    for (rule_id, _), g in groups.items():
        rule, items = g["rule"], sorted(g["items"], key=lambda f: _RANK.get(f.get("severity"), 9))
        lead = items[0]
        labels: list[str] = []
        for f in items if rule is not None and rule.label is not None else ():
            m = rule.label.search(f.get("title") or "")
            text = next((x for x in m.groups() if x), "") if m else ""
            if text and text.lower().lstrip(".") not in (x.lower().lstrip(".") for x in labels):
                labels.append(text)
        engines = list(dict.fromkeys(f.get("engine") or "" for f in items))
        confidence, why = min((_confidence(f, rule) for f in items), key=lambda c: _CONF_RANK[c[0]])
        if confidence == "likely" and len(engines) > 1:
            why = f"{len(engines)} tools found it independently"
        tiers = [f["priority"] for f in items if f.get("priority")]
        places = list(dict.fromkeys(re.sub(r"(?<!:)//+", "/", f.get("matched_at") or f.get("target") or "") for f in items))
        out.append({
            "kind": rule_id or "other",
            "title": rule.title if rule is not None and rule.per != "place" else
            f"A sensitive file or page can be opened: {urlsplit(places[0]).path or places[0]}" if rule_id == "exposed-file"
            else lead.get("title") or "",
            "details": labels, "severity": lead.get("severity") or "info",
            "note": all(_is_note(f, rule) for f in items),
            "confidence": confidence, "confidence_label": CONFIDENCE[confidence], "why": why,
            "engines": engines, "host": g["host"], "places": places,
            "cve": ", ".join(dict.fromkeys(f["cve"] for f in items if f.get("cve"))),
            "priority": min(tiers, key=lambda p: (p["tier"], -p["score"])) if tiers else None,
            **_advice(lead, rule),
            "finding_ids": list(dict.fromkeys(f["id"] for f in items if f.get("id"))), "findings": items,
        })
    out.sort(key=lambda p: ((p["priority"] or {}).get("tier") or "P9", _RANK.get(p["severity"], 9),
                            _CONF_RANK[p["confidence"]], p["title"]))
    return {"problems": [p for p in out if not p["note"]], "notes": [p for p in out if p["note"]],
            "findings": len(open_findings)}


# ---- what the scan did not look at ------------------------------------------

_LINE = re.compile(r"^(Final URL|Status): (.*)$", re.M)


def _login_walls(findings: list[dict]) -> list[str]:
    """Live web services that answered with a login page."""
    walls = []
    for f in findings:
        if f.get("engine") != "httpx" or not (f.get("title") or "").startswith("Web service "):
            continue
        seen = dict(_LINE.findall(f.get("evidence") or ""))
        page = (f["title"].split("]: ", 1) + [""])[1]
        if is_login_page(page, seen.get("Final URL", "")) or seen.get("Status", "").startswith("401"):
            walls.append(f.get("matched_at") or f.get("target") or "")
    return walls


def _count(text: str) -> int:
    m = re.match(r"([\d,]+)", text or "")
    return int(m.group(1).replace(",", "")) if m else 0


def coverage(scan: dict, findings: list[dict]) -> dict:
    """What a scan checked, area by area: ``state`` is ``checked``, ``partly``
    or ``not``, with the reason in plain words. ``gaps`` counts the last two."""
    runs = {r["engine"]: r for r in scan.get("runs") or []}
    options = scan.get("options") or {}
    areas: list[dict] = []

    def add(area, state, detail):
        areas.append({"area": area, "state": state, "detail": detail})

    def ended(engine):
        """'' if the tool finished; otherwise why there is no complete answer."""
        r = runs.get(engine)
        if r is None:
            return "not chosen for the scan"
        if r["status"] == "completed":
            return ""
        if r["status"] == "skipped":
            return (r.get("error") or "it was skipped").rstrip(".")
        return {"timed_out": "it ran out of time", "stopped": "it was stopped", "failed": "it failed",
                "interrupted": "it was interrupted"}.get(r["status"], "it has not finished")

    def opt(engine, name, default=None):
        return (options.get(engine) or {}).get(name, default)

    why = ended("nmap")
    if why:
        add("Open ports", "not", f"Nmap: {why}.")
    elif opt("nmap", "ports"):
        add("Open ports", "partly", f"Only TCP ports {opt('nmap', 'ports')} were checked, and no UDP ports.")
    else:
        top = int(opt("nmap", "top_ports", 1000) or 1000)
        add("Open ports", "partly", ("All 65,535 TCP ports" if top >= 65535 else f"The {top:,} most common of 65,535 TCP ports")
            + " were checked, and no UDP ports.")

    live = [f for f in findings if f.get("engine") == "httpx" and (f.get("title") or "").startswith("Web service ")]
    if live and any((f.get("title") or "").startswith("No ports responded") for f in findings if f.get("engine") == "nmap"):
        areas[0] = {"area": "Open ports", "state": "not", "detail": "Nmap got no answer although a website did answer, so "
                    "something, often a firewall, blocked it. Its result says nothing about which ports are open."}

    why = ended("httpx")
    if why:
        add("Websites", "not", f"httpx: {why}.")
    else:
        ports = opt("httpx", "ports", "80,443,8000,8080,8443")
        add("Websites", "checked", f"{len(live)} found, on ports {str(ports).replace(',', ', ')}."
            if live else f"None answered on ports {str(ports).replace(',', ', ')}.")
    no_web = not why and not live

    if not no_web:
        auth = bool((options.get("auth") or {}).get("header_count"))
        walls = _login_walls(findings)
        doors = [u for f in findings for u in (f.get("matched_at") or "", *(
            (f.get("evidence") or "").split() if f.get("engine") == "katana" else ()))
            if u.startswith("http") and is_login_page("", u)]
        if walls and auth:
            add("Pages behind the login", "not", "A login was given, but the site still answered with its login page. "
                "The login did not work or has run out, so those pages were not tested.")
        elif walls:
            add("Pages behind the login", "not", "The site asks for a login and none was given, so everything behind it "
                "was not tested. Start a new scan with a test account's login to include it.")
        elif not auth and doors:
            add("Pages behind the login", "not", f"There is a login page ({doors[0]}) and no login was given, so "
                "everything behind it was not tested. Start a new scan with a test account's login to include it.")
        elif auth:
            said = next((f.get("title") or "" for f in findings if (f.get("title") or "").startswith("Login check: ")), "")
            if "stopped working" in said:
                add("Pages behind the login", "partly", "The login worked at first but had ended by the time the scan "
                    "finished, so part of the scan only saw the sign-in page. Log in again and repeat the scan.")
            elif "not accepted" in said:
                add("Pages behind the login", "not", "The site did not accept the login you gave, so those pages were not "
                    "tested. Log in again and use the new session.")
            elif "worked to the end" in said:
                add("Pages behind the login", "checked", "The login you gave worked from start to end.")
            else:
                add("Pages behind the login", "partly", "The scan sent the login you gave, but the start page doesn't show "
                    "whether it worked.")

        why = ended("katana")
        pages = next((_count(f.get("title")) for f in findings if f.get("engine") == "katana"), 0)
        if why:
            add("Finding pages", "not", f"katana: {why}.")
        else:
            add("Finding pages", "checked" if pages > 5 else "partly",
                f"{pages:,} page{'s' if pages != 1 else ''} and files found by following links."
                + ("" if pages > 5 else " That is very few, so parts of the site may have been missed."))

        why = ended("nuclei")
        if why:
            add("Known weaknesses", "not", f"Nuclei: {why}.")
        else:
            limits = []
            if not opt("nuclei", "scan_crawled", False) and pages > 1:
                limits.append("each site was tested from its start page, not in every folder found")
            if opt("nuclei", "tags"):
                limits.append(f"only checks tagged {opt('nuclei', 'tags')} were run")
            left = [s for s in SEVERITIES if s not in (opt("nuclei", "severities") or SEVERITIES)]
            if left:
                limits.append(f"checks rated {', '.join(left)} were left out")
            add("Known weaknesses", "partly" if limits else "checked",
                ("Nuclei ran, but " + " and ".join(limits) if limits else "Nuclei ran in full") + ".")

        zap = runs.get("zap")
        zap_err = (zap or {}).get("error") or ""
        if zap is None:
            add("Forms and input fields", "not", "Flaws such as SQL injection and cross-site scripting in the site's "
                "own code are only tested by an active scan. Add OWASP ZAP to the scan to include them.")
        elif zap["status"] == "completed":
            add("Forms and input fields", "checked", "OWASP ZAP active-scanned the site's forms and parameters for "
                "flaws such as SQL injection and cross-site scripting.")
        elif "not found" in zap_err or "not installed" in zap_err:
            add("Forms and input fields", "not", "OWASP ZAP was chosen but is not installed, so forms and parameters "
                "were not tested.")
        elif zap["status"] == "skipped":
            add("Forms and input fields", "not", f"OWASP ZAP did not run: {zap_err.rstrip('.')}.")
        else:
            add("Forms and input fields", "partly", "OWASP ZAP started but did not finish, so some forms and "
                "parameters may not have been tested.")

        why = ended("ffuf")
        add("Hidden files and folders", "not" if why else "partly",
            f"ffuf: {why}." if why else "Common names were tried. Unusual names would not be found.")

    why = ended("sslyze")
    https = any((f.get("matched_at") or "").startswith("https") for f in live)
    if not why:
        add("Encryption (TLS)", "checked", "Protocols, encryption methods and the certificate were tested.")
    elif https or "sslyze" not in runs:
        add("Encryption (TLS)", "not", f"sslyze: {why}.")
    else:
        add("Encryption (TLS)", "not", "No HTTPS service was found, so there was nothing to test.")

    return {"areas": areas, "gaps": sum(a["state"] != "checked" for a in areas),
            "not_checked": [a["area"] for a in areas if a["state"] == "not"]}
