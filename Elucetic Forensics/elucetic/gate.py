"""The gate in front of this app: only people who are signed in to Elucetic get past it.

Elucetic Home, on the PC itself, knows who that is. While sign-in is on and Home can't
be asked, the gate stays shut. Whether it is on, Elucetic.exe says when it starts the
app (ELUCETIC_SIGNIN), and Home says with every answer. This file is the same in
Forensics and Offense."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from http.cookies import CookieError, SimpleCookie
from urllib.parse import quote

from starlette.concurrency import run_in_threadpool

COOKIE = "elucetic_session"
HOME = "http://127.0.0.1:8760"  # as the browser sees it
ASK_AT = os.environ.get("ELUCETIC_HOME_URL", "http://host.docker.internal:8760")  # as the container sees it
APPS = {8770: "forensics", 8765: "offense"}
KEEP = 2.0  # seconds an answer is good for
OPEN = ("/healthz", "/favicon.ico")
NOT_YOURS = (b'<!doctype html><html lang="en"><meta charset="utf-8"><title>Elucetic</title>'
             b'<body style="font:17px system-ui;max-width:34em;margin:15vh auto;padding:0 20px"><h1 style="font-size:24px">Your job doesn\'t include this app</h1>'
             b"<p>An administrator can change what each job may open, in Elucetic Home under Settings, People.</p>"
             b'<p><a href="http://127.0.0.1:8760/">Back to the overview</a></p>')
LOCKED = (b'<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>Elucetic</title>'
          b'<body style="font:17px system-ui;max-width:34em;margin:15vh auto;padding:0 20px"><h1 style="font-size:24px">Elucetic can\'t check who you are</h1>'
          b"<p>Elucetic Home isn't answering, so this app stays locked. Open Elucetic.exe if it isn't running. This page tries again by itself.</p>")

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask_home(cookie: str) -> dict:
    """What Home says: {"on": bool, "person": {...} or None}. Raises when it can't be asked."""
    r = urllib.request.Request(f"{ASK_AT}/api/session", headers={"Host": "127.0.0.1:8760", **({"Cookie": f"{COOKIE}={cookie}"} if cookie else {})})
    with _opener.open(r, timeout=3) as res:
        d = json.loads(res.read(65536))
    if d.get("app") != "home" or not isinstance(d.get("on"), bool):
        raise ValueError("this is not Elucetic Home")
    return d


def cookie_of(headers: list[tuple[bytes, bytes]]) -> str:
    for k, v in headers:
        if k == b"cookie":
            try:
                m = SimpleCookie(v.decode("latin-1")).get(COOKIE)
            except CookieError:
                m = None
            if m and len(m.value) <= 200 and m.value.replace("-", "").replace("_", "").isalnum():
                return m.value
    return ""


class Gate:
    def __init__(self, app, port: int, ask=ask_home):
        self.app, self.here, self.ask, self.name = app, f"http://127.0.0.1:{port}/", ask, APPS.get(port, "")
        self.on = os.environ.get("ELUCETIC_SIGNIN", "").lower() == "on" or self.noted()
        self.kept: dict[str, tuple[float, dict]] = {}

    # Docker can start this app before Elucetic runs, with what was true when it was made.
    # So what Home said last is kept: sign-in that was on stays on until Home says otherwise.
    @staticmethod
    def _note() -> str:
        return os.path.join(os.environ.get("ELUCETIC_DATA_DIR", "/app/data"), "signin-on")

    def noted(self) -> bool:
        return os.path.exists(self._note())

    def remember(self, on: bool) -> None:
        if on == self.on and on == self.noted():
            return
        self.on = on
        try:
            if on:
                with open(self._note(), "w", encoding="utf-8") as f:
                    f.write("Elucetic Home said that sign-in is on.\n")
            elif os.path.exists(self._note()):
                os.remove(self._note())
        except OSError:
            pass

    async def who(self, cookie: str) -> tuple[bool, dict | None]:
        """(may pass, the person). Raises when Home can't be asked while sign-in is on."""
        at, d = self.kept.get(cookie, (0.0, None))
        if d is None or time.monotonic() - at > KEEP:
            try:
                d = await run_in_threadpool(self.ask, cookie)
            except Exception:
                if self.on:
                    raise
                d = {"on": False, "person": None}
            else:
                self.remember(d["on"])  # for when Home stops answering
            if len(self.kept) > 200:
                self.kept.clear()
            self.kept[cookie] = (time.monotonic(), d)
        return not d["on"] or bool(d.get("person")), d.get("person")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in OPEN or scope["path"].startswith("/static/"):
            if scope["type"] == "websocket":
                return  # there are none; never let one past
            return await self.app(scope, receive, send)
        cookie = cookie_of(scope["headers"])
        page = scope["path"] == "/" and scope["method"] in ("GET", "HEAD")
        try:
            ok, person = await self.who(cookie)
        except Exception:
            return await self.answer(send, 503, LOCKED if page else b'{"detail":"Elucetic Home isn\'t answering, so nobody can be let in."}', page)
        if not ok:
            if page:
                return await self.answer(send, 303, b"", page, [(b"location", f"{HOME}/signin?next={quote(self.here, safe='')}".encode())])
            return await self.answer(send, 401, b'{"detail":"Sign in to Elucetic first."}', page)
        if person and self.name not in (person.get("apps") or []):
            return await self.answer(send, 403, NOT_YOURS if page else b'{"detail":"Your job doesn\'t include this app."}', page)
        scope.setdefault("state", {})["person"] = person
        checked = time.monotonic()

        async def careful(message):
            """Something that lasts, such as live progress, ends once the person is signed out."""
            nonlocal checked
            if message["type"] == "http.response.body" and message.get("more_body") and time.monotonic() - checked > 5:
                checked = time.monotonic()
                try:
                    still, now = await self.who(cookie)
                    still = still and (not now or self.name in (now.get("apps") or []))
                except Exception:
                    still = False
                if not still:
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                    raise ConnectionError("signed out")
            await send(message)

        try:
            await self.app(scope, receive, careful)
        except ConnectionError:
            pass

    async def answer(self, send, status: int, body: bytes, page: bool, more=()):
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"text/html; charset=utf-8" if page else b"application/json"), (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"), (b"content-length", str(len(body)).encode()), *more]})
        await send({"type": "http.response.body", "body": body})
