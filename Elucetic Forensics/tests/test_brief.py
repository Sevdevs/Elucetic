"""What Elucetic Home shows about Forensics, the search, and the picture above a timeline."""
import datetime as dt

from elucetic.db import session_scope
from elucetic.forensics.models import Finding, TimelineEvent
from elucetic.models import AUTHORITY_BASES, Case, EvidenceItem

DAY = dt.datetime(2026, 12, 14, 12, tzinfo=dt.timezone.utc)


def _case(title, findings=(), events=()):
    with session_scope() as s:
        c = Case(number=f"T-{title}", title=title, investigator="A", authorised_by="B", authority_basis=list(AUTHORITY_BASES)[0])
        s.add(c)
        s.flush()
        e = EvidenceItem(case_id=c.id, label=f"{title} disk", kind="disk", original_name="d", inbox_path="d", source_device="pc", status="ready")
        s.add(e)
        s.flush()
        s.add_all(Finding(case_id=c.id, evidence_id=e.id, rule="r", title=t, severity="high", tier=tier) for t, tier in findings)
        s.add_all(TimelineEvent(case_id=c.id, evidence_id=e.id, ts=DAY + dt.timedelta(minutes=m), source="disk", kind=k, summary=f"{k} {m}") for k, m in events)
        return c.id


def test_brief_and_find(app_client):
    cid = _case("Zebra_100% case", [("Zebra malware", "P1"), ("Zebra note", "P4")])
    b = app_client.get("/brief").json()
    mine = next(c for c in b["cases"] if c["id"] == cid)
    assert mine["urgent"] == 1 and mine["findings"] == 2 and b["urgent"] >= 1
    items = app_client.get("/brief", params={"q": "ZEBRA"}).json()["items"]
    assert {i["title"] for i in items} >= {"Zebra_100% case", "Zebra malware"} and all(i["url"].endswith(f"#case/{cid}") for i in items)
    assert not app_client.get("/brief", params={"q": "zebraX100"}).json()["items"], "_ and % are letters here, not wildcards"


def test_brief_is_not_for_pages(app_client):
    for h in ({"Sec-Fetch-Site": "same-origin"}, {"Origin": "http://127.0.0.1:8795"}):
        assert app_client.get("/brief", headers=h).status_code == 403


def test_the_picture_shows_the_time_around_the_findings(app_client):
    cid = _case("Shape", events=[("artefact", -500000), ("finding", 0), ("artefact", 30), ("finding", 60), ("log_event", 70), ("artefact", 900000)])
    r = app_client.get(f"/api/cases/{cid}/timeline/shape").json()
    assert (r["total"], r["shown"], sum(r["steps"])) == (6, 4, 4), "files years away don't flatten the picture"
    assert [m["summary"] for m in r["marks"]] == ["finding 0", "finding 60"] and 0 < r["marks"][0]["at"] < r["marks"][1]["at"] < 1
    only = app_client.get(f"/api/cases/{cid}/timeline/shape", params={"kind": "artefact"}).json()
    assert only["total"] == 3 and not only["marks"] and sum(only["steps"]) == only["shown"]
    empty = app_client.get(f"/api/cases/{_case('Empty')}/timeline/shape").json()
    assert empty["total"] == 0 and empty["steps"] == []
