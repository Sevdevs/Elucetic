"""Did the login a scan was given work, and did it last to the end?

A site that ends the session half-way answers every later request with its
sign-in page. The tools don't notice, so the scan looks complete while most of
it only tested that page. This looks at the start page once with the login and
once without, before the web tools run and again after them.

At most three small requests per site, to the scan's own host only, and none
of them is an address that could log out.
"""
from __future__ import annotations

import html
import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .engines.base import LOGOUT, FindingData
from .quality import is_login_page

TITLE = "Login check: "
WORKED, ENDED, REFUSED, UNSURE = "worked to the end", "stopped working during the scan", "was not accepted", "could not be confirmed"
_WHY = {
    WORKED: "The start page looked different with the login than without it, before the web tools ran and after them.",
    ENDED: "At first the start page showed that the login worked. After the scan it was the page a visitor without a "
           "login sees. Part of the scan only tested that page, so its results are incomplete.",
    REFUSED: "With the login, the site still answered with its sign-in page. The login is wrong or has run out.",
    UNSURE: "The start page looks the same with and without the login, so it doesn't show whether the login worked.",
}
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title", re.I | re.S)


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).hostname != urlsplit(req.full_url).hostname or re.search(LOGOUT, newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def look(url: str, headers: list[str]) -> tuple | None:
    """What the page is: (is it a sign-in page, what tells it apart). None if it can't be opened."""
    # Lab and internal sites often have no trusted certificate, and the other tools accept that too.
    tls = ssl.create_default_context()
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls), _SameHost)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    for h in headers:
        name, _, value = h.partition(":")
        req.add_header(name.strip(), value.strip())
    try:
        try:
            r = opener.open(req, timeout=10)
        except urllib.error.HTTPError as exc:  # a 401 or 403 page is an answer too
            r = exc
        with r:
            body = r.read(300_000).decode("utf-8", "replace")
            status, final = r.status, r.url
    except (OSError, ValueError, urllib.error.URLError):
        return None
    m = _TITLE_RE.search(body)
    title = html.unescape(m.group(1)).strip() if m else ""
    path = urlsplit(final).path or "/"
    return status == 401 or is_login_page(title, final), (status, path, title, bool(re.search(LOGOUT, body)))


def start(urls: list[str], headers: list[str]) -> dict[str, dict]:
    """Before the web tools run: what each site shows with and without the login."""
    return {u: {"anon": look(u, []), "mine": look(u, headers)} for u in urls[:3]} if headers else {}


def _signed_in(mine, anon) -> bool | None:
    """True or False when the page shows it, None when it doesn't."""
    if mine is None or anon is None:
        return None
    if mine[0]:
        return False
    return True if mine[1] != anon[1] else None


def finish(before: dict[str, dict], headers: list[str]) -> list[FindingData]:
    """After the web tools: one observation per site about the login."""
    out = []
    for url, seen in before.items():
        first = _signed_in(seen["mine"], seen["anon"])
        if first is None:
            result = UNSURE
        elif first is False:
            result = REFUSED
        else:
            now = look(url, headers)
            # Unreachable is not the same as signed out.
            result = UNSURE if now is None else ENDED if now[0] or now[1] == seen["anon"][1] else WORKED
        out.append(FindingData(
            title=f"{TITLE}the login {result}", severity="info", target=urlsplit(url).hostname or url, check_id="login-check",
            category="reachability", description=_WHY[result], evidence=f"Start page: {url}", matched_at=url,
            severity_source="Elucetic"))
    return out
