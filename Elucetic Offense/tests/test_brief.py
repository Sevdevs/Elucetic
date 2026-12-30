"""What Elucetic Home shows about Offense, and what its search box finds here."""
from elucetic.db import session_scope
from elucetic.models import Finding, Scan


def test_brief_and_find(app_client):
    with session_scope() as s:
        a, b = Scan(target="quagga.test", status="completed", progress=100), Scan(target="quagga.test", status="running", progress=40)
        s.add_all([a, b])
        s.flush()
        s.add_all(Finding(scan_id=x.id, engine="nmap", target="quagga.test", title="Quagga port", severity="high", finding_key="k", fingerprint=f"f{x.id}") for x in (a, b))
        ids = a.id, b.id
    try:
        r = app_client.get("/brief").json()
        assert r["running"] >= 1 and next(x for x in r["scans"] if x["id"] == ids[1])["urgent"] == 1
        items = app_client.get("/brief", params={"q": "quagga"}).json()["items"]
        assert [i["title"] for i in items].count("Quagga port") == 1, "the same problem in two scans is shown once"
        assert any(i["url"].endswith(f"#scan={ids[1]}") for i in items)
        for h in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "http://127.0.0.1:8795"}):
            assert app_client.get("/brief", headers=h).status_code == 403
    finally:
        with session_scope() as s:
            for i in ids:
                s.delete(s.get(Scan, i))
