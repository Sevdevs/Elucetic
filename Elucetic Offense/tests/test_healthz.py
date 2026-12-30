from fastapi.testclient import TestClient

from elucetic import __version__
from elucetic.main import app


def test_healthz_is_public_and_reports_version():
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        r = c.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"ok": True, "version": __version__, "line": r.json()["line"]}


def test_the_line_never_holds_up_the_health_check():
    import threading
    import time

    from elucetic.saying import Saying

    go = threading.Event()
    said = Saying(lambda: go.wait(5) and "2 scans running")
    began = time.monotonic()
    assert said.line() == "" and said.line() == "" and time.monotonic() - began < 0.5  # still being worked out
    go.set()
    for _ in range(100):
        if said.line():
            break
        time.sleep(0.02)
    assert said.line() == "2 scans running"

    def broken():
        raise RuntimeError("no database")

    bad = Saying(broken)
    bad.line()
    time.sleep(0.2)
    assert bad.line() == ""


def test_healthz_still_refuses_foreign_hosts():
    with TestClient(app, base_url="http://evil.example") as c:
        assert c.get("/healthz").status_code == 403


def test_versioned_files_are_kept_by_the_browser(app_client):
    from elucetic import __version__

    kept = app_client.get(f"/static/app.js?v={__version__}").headers["cache-control"]
    assert "immutable" in kept
    assert app_client.get("/static/app.js").headers["cache-control"] == "no-cache"
    assert app_client.get("/static/app.js?v=0.0.1").headers["cache-control"] == "no-cache"
