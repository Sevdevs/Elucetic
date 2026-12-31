"""The gate: who gets into this app once sign-in is on. The same file in Forensics and Offense."""
import asyncio
import time

import pytest

from elucetic import gate
from elucetic.gate import Gate, cookie_of
from tests.conftest import CASE

ANN = {"id": "a", "name": "Ann", "role": "admin", "apps": ["forensics"]}


def home(cookie):
    return {"app": "home", "on": True, "person": ANN if cookie == "ann" else None}


def off(cookie):
    return {"app": "home", "on": False, "person": None}


def away(cookie):
    raise OSError("Home doesn't answer")


async def inside(scope, receive, send):
    who = (scope.get("state") or {}).get("person") or {}
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": ("inside " + who.get("name", "")).encode()})


def ask(g, path="/", cookie="", method="GET", kind="http"):
    out = {"status": 0, "body": b"", "headers": {}}

    async def send(m):
        if m["type"] == "http.response.start":
            out["status"], out["headers"] = m["status"], dict(m["headers"])
        else:
            out["body"] += m.get("body", b"")

    headers = [(b"cookie", f"x=1; elucetic_session={cookie}; y=2".encode())] if cookie else []
    asyncio.run(g({"type": kind, "method": method, "path": path, "headers": headers}, None, send))
    return out


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("ELUCETIC_SIGNIN", raising=False)


def make(how, started_on=False, app=inside):
    g = Gate(app, 8770, how)
    g.on = started_on
    return g


def test_off_lets_everybody_in():
    assert ask(make(off))["body"] == b"inside "
    assert ask(make(away))["body"] == b"inside ", "without sign-in the app works without Home"


def test_strangers_are_sent_away():
    r = ask(make(home))
    assert r["status"] == 303 and r["headers"][b"location"] == b"http://127.0.0.1:8760/signin?next=http%3A%2F%2F127.0.0.1%3A8770%2F"
    for path in ("/api/cases", "/api/docs", "/openapi.json", "/brief", "/static", "/API/cases", "//api/cases"):
        for cookie in ("", "zed"):
            r = ask(make(home), path, cookie)
            assert r["status"] == 401 and b"inside" not in r["body"], path
    assert ask(make(home), "/", "", "POST")["status"] == 401
    assert ask(make(home), "/api/x", "", kind="websocket")["body"] == b""


def test_people_who_signed_in_get_in():
    r = ask(make(home), "/api/cases", "ann")
    assert r["status"] == 200 and r["body"] == b"inside Ann"


def test_what_stays_open():
    for path in ("/healthz", "/favicon.ico", "/static/app.js"):
        assert ask(make(away, True), path)["status"] == 200


def test_locked_while_home_is_away():
    r = ask(make(away, True), "/", "ann")
    assert r["status"] == 503 and b"stays locked" in r["body"]
    assert ask(make(away, True), "/api/cases", "ann")["status"] == 503
    # It was on when Home last answered, so it stays shut although Elucetic.exe didn't say so.
    answers = [home, away]
    g = make(lambda c: answers.pop(0)(c))
    assert ask(g, "/api/cases", "ann")["status"] == 200
    g.kept.clear()
    assert ask(g, "/api/cases", "ann")["status"] == 503


def test_only_a_real_answer_counts(monkeypatch):
    class Answer:
        def __init__(self, b): self.b = b
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return self.b

    for b in (b"", b"<html>", b"{}", b'{"on": false}', b'{"app":"home","on":"no"}'):
        monkeypatch.setattr(gate._opener, "open", lambda r, timeout, b=b: Answer(b))
        with pytest.raises(ValueError):
            gate.ask_home("x")


def test_strange_cookies():
    assert cookie_of([(b"cookie", b"elucetic_session=abc-_9")]) == "abc-_9"
    for bad in (b"", b"elucetic_session=", b"elucetic_session=a b", b"elucetic_session=\"a\\r\\nX: y\"", b"elucetic_session=" + b"x" * 300, b"\xff\xfe=1", b"other=abc"):
        assert cookie_of([(b"cookie", bad)]) == ""


def test_live_progress_ends_after_signing_out(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(gate.time, "monotonic", lambda: clock[0])
    state = {"in": True}
    sent = []

    async def stream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        for i in range(10):
            clock[0] += 3
            if i == 4:
                state["in"] = False
            sent.append(i)
            await send({"type": "http.response.body", "body": str(i).encode(), "more_body": True})

    g = make(lambda c: {"app": "home", "on": True, "person": ANN if state["in"] else None}, app=stream)
    r = ask(g, "/api/stream", "ann")
    assert r["body"].startswith(b"0123") and len(sent) < 10


def test_the_app_uses_it():
    from elucetic.main import app
    assert app.user_middleware[0].cls is Gate, "nothing may come before the gate"


def test_a_job_that_doesnt_include_it():
    ben = {"id": "b", "name": "Ben", "role": "junior", "apps": ["watch"]}
    g = make(lambda c: {"app": "home", "on": True, "person": ben})
    r = ask(g, "/", "ben")
    assert r["status"] == 403 and b"include this app" in r["body"]
    assert ask(g, "/api/cases", "ben")["status"] == 403
    ben.pop("apps")
    g.kept.clear()
    assert ask(g, "/api/cases", "ben")["status"] == 403, "no answer about it is no permission"


def test_the_record_says_whose_account_it_was(app_client, monkeypatch):
    """What somebody types as the investigator is one thing; the account they used is another."""
    layer = app_client.app.middleware_stack
    while not isinstance(layer, Gate):
        layer = layer.app
    person = {"id": "s", "name": "Naledi", "role": "senior", "apps": ["forensics"]}
    monkeypatch.setattr(layer, "ask", lambda cookie: {"on": True, "person": person if cookie == "hers" else None})
    monkeypatch.setattr(layer, "on", True)
    monkeypatch.setattr(layer, "kept", {})
    body = {**CASE, "investigator": "Heinz, signed in as Heinz (me)"}
    assert app_client.post("/api/cases", json=body).status_code == 401
    r = app_client.post("/api/cases", json=body, headers={"Cookie": "elucetic_session=hers"})
    assert r.status_code == 201, r.text
    rows = app_client.get(f"/api/cases/{r.json()['id']}/custody", headers={"Cookie": "elucetic_session=hers"}).json()
    assert rows and all(x["actor"].endswith("signed in as Naledi (s)") for x in rows)
