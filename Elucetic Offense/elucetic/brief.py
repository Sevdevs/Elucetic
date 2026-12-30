"""What Elucetic Home shows about Offense, and what its search box finds here."""
from __future__ import annotations

from sqlalchemy import case, func, or_, select

from .db import session_scope
from .models import SCAN_ACTIVE, Finding, Scan

HERE = "http://127.0.0.1:8765/#"
DONE = ("false_positive", "resolved")
WORST = case({"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Finding.severity, else_=4)


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def brief() -> dict:
    with session_scope() as s:
        running = s.scalar(select(func.count()).select_from(Scan).where(Scan.status.in_(SCAN_ACTIVE))) or 0
        scans = s.scalars(select(Scan).order_by(Scan.status.in_(SCAN_ACTIVE).desc(), Scan.created_at.desc()).limit(3)).all()
        bad = dict(s.execute(select(Finding.scan_id, func.count()).where(
            Finding.scan_id.in_([x.id for x in scans]), Finding.severity.in_(("critical", "high")),
            Finding.review_status.not_in(DONE)).group_by(Finding.scan_id)).all())
        out = [{"id": x.id, "target": x.target, "status": x.status, "progress": x.progress, "urgent": bad.get(x.id, 0),
                "finished": x.finished_at.isoformat() if x.finished_at else ""} for x in scans]
    return {"running": running, "scans": out}


def find(q: str) -> list[dict]:
    like, out, seen = _like(q), [], set()
    with session_scope() as s:
        for x in s.scalars(select(Scan).where(func.lower(Scan.target).like(like, escape="\\")).order_by(Scan.created_at.desc()).limit(3)):
            out.append({"title": f"Scan of {x.target}", "sub": f"Scan, {x.status.replace('_', ' ')}", "url": f"{HERE}scan={x.id}", "need": False})
        for f in s.scalars(select(Finding).where(or_(*(func.lower(c).like(like, escape="\\") for c in (Finding.title, Finding.target, Finding.cve))),
                                                 Finding.review_status.not_in(DONE)).order_by(WORST, Finding.id.desc()).limit(20)):
            if f.finding_key in seen or len(seen) == 4:  # the same problem, seen by an earlier scan
                continue
            seen.add(f.finding_key)
            out.append({"title": f.title, "sub": f"{f.severity.capitalize()} finding on {f.target}", "url": f"{HERE}finding={f.id}",
                        "need": f.severity in ("critical", "high")})
    return out
