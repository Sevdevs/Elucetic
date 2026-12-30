"""What Elucetic Home shows about Forensics, and what its search box finds here."""
from __future__ import annotations

from sqlalchemy import func, or_, select

from .db import session_scope
from .forensics.models import Finding
from .models import Case, EvidenceItem, Job

HERE = "http://127.0.0.1:8770/#case/"
OPEN = ("open", "confirmed")


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def brief() -> dict:
    with session_scope() as s:
        cases = s.scalars(select(Case).where(Case.status == "open").order_by(Case.created_at.desc())).all()
        ids = [c.id for c in cases]
        urgent = dict(s.execute(select(Finding.case_id, func.count()).where(
            Finding.case_id.in_(ids), Finding.tier == "P1", Finding.review_status.in_(OPEN)).group_by(Finding.case_id)).all())
        total = dict(s.execute(select(Finding.case_id, func.count()).where(
            Finding.case_id.in_(ids), Finding.review_status.in_(OPEN)).group_by(Finding.case_id)).all())
        jobs = {}
        for j in s.scalars(select(Job).where(Job.case_id.in_(ids), Job.status.in_(("queued", "running"))).order_by(Job.created_at)):
            jobs.setdefault(j.case_id, j)
        out = [{"id": c.id, "number": c.number, "title": c.title, "urgent": urgent.get(c.id, 0), "findings": total.get(c.id, 0),
                "job": f"{jobs[c.id].step or 'Working'}, {jobs[c.id].progress}%" if c.id in jobs else ""} for c in cases[:4]]
    return {"open": len(ids), "urgent": sum(urgent.values()), "urgent_cases": len(urgent), "cases": out}


def find(q: str) -> list[dict]:
    like, out = _like(q), []
    with session_scope() as s:
        for c in s.scalars(select(Case).where(or_(*(func.lower(x).like(like, escape="\\") for x in (Case.number, Case.title, Case.client))))
                           .order_by(Case.created_at.desc()).limit(4)):
            out.append({"title": c.title, "sub": f"Case {c.number}, {c.status}", "url": f"{HERE}{c.id}", "need": False})
        for f in s.scalars(select(Finding).where(func.lower(Finding.title).like(like, escape="\\"), Finding.review_status.in_(OPEN))
                           .order_by(Finding.tier, Finding.score.desc()).limit(3)):
            out.append({"title": f.title, "sub": f"Finding, {f.tier}", "url": f"{HERE}{f.case_id}", "need": f.tier == "P1"})
        for e in s.scalars(select(EvidenceItem).where(or_(*(func.lower(x).like(like, escape="\\") for x in
                           (EvidenceItem.label, EvidenceItem.original_name, EvidenceItem.source_device)))).limit(3)):
            out.append({"title": e.label, "sub": "Evidence" + (f" from {e.source_device}" if e.source_device else ""), "url": f"{HERE}{e.case_id}", "need": False})
    return out
