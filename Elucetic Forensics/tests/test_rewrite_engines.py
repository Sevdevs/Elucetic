"""Hashing, plugins side by side, and the fraud tests on large ledgers."""
import datetime as dt
import hashlib
import random
import threading
import time
from pathlib import Path

import pytest

from elucetic import hashing
from elucetic.forensics import fraud, parallel


@pytest.mark.parametrize("size", [0, 1, 999, 1000, 1001, 2000, 12_345])
def test_hashes_and_copy_are_exact(tmp_path, monkeypatch, size):
    monkeypatch.setattr(hashing, "BLOCK", 1000)
    data = random.Random(size).randbytes(size)
    (tmp_path / "a").write_bytes(data)
    seen = []
    d = hashing.digest(tmp_path / "a", copy_to=tmp_path / "b", md5=True, progress=seen.append)
    assert (d.sha256, d.md5, d.size) == (hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest(), size)
    assert (tmp_path / "b").read_bytes() == data and (not size or seen[-1] == size)
    assert hashing.digest(tmp_path / "b", from_disk=True).sha256 == d.sha256


def test_a_write_that_fails_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(hashing, "BLOCK", 1000)
    (tmp_path / "a").write_bytes(b"x" * 9000)
    monkeypatch.setattr(hashing, "_write_all", lambda out, data: (_ for _ in ()).throw(OSError("no space left")))
    with pytest.raises(OSError, match="no space left"):
        hashing.digest(tmp_path / "a", copy_to=tmp_path / "b")


def test_plugins_run_side_by_side_but_answer_in_order(monkeypatch):
    monkeypatch.setattr(parallel, "at_once", lambda: 3)
    together, most, lock = 0, 0, threading.Lock()

    def work(i):
        nonlocal together, most
        with lock:
            together += 1
            most = max(most, together)
        time.sleep(0.03 * (3 - i % 3))
        with lock:
            together -= 1
        if i == 4:
            raise ValueError("this one failed")
        return i * 10

    done = []
    out = parallel.run_all(range(7), work, lambda n, item: done.append((n, item)))
    assert [x for x in out if not isinstance(x, Exception)] == [0, 10, 20, 30, 50, 60] and isinstance(out[4], ValueError)
    assert most == 3 and [n for n, _ in done] == list(range(1, 8)) and {i for _, i in done} == set(range(7))


def test_a_large_ledger_does_not_take_minutes():
    day = dt.datetime(2026, 1, 1)
    # One payee, thousands of payments just under a limit, all on consecutive invoices.
    txns = [fraud.Txn(row=i, date=day + dt.timedelta(hours=i), amount=9_900.0 + i % 90, payee="Acme", account=f"62{i % 4000:09d}",
                      reference=f"INV{10_000 + i}") for i in range(20_000)]
    txns += [fraud.Txn(row=50_000 + i, date=day, amount=10.5, payee=f"P{i}", account=f"62{i:09d}") for i in range(4000)]
    t = time.monotonic()
    found, _ = fraud.evaluate(txns)
    assert time.monotonic() - t < 15 and any(f["rule"].startswith("split") for f in found) and any(f["rule"].startswith("shared") for f in found)


def test_look_alike_names():
    from elucetic.forensics.rules import one_apart

    def distance(a, b):  # optimal string alignment, the slow way
        d = [[i + j if not i * j else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
        for i in range(1, len(a) + 1):
            for j in range(1, len(b) + 1):
                d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] != b[j - 1]))
                if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                    d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
        return d[-1][-1]

    r = random.Random(3)
    for _ in range(40_000):
        a = "".join(r.choice("abc") for _ in range(r.randrange(7)))
        b = "".join(r.choice("abc") for _ in range(r.randrange(7)))
        assert one_apart(a, b) == (distance(a, b) == 1), (a, b)
    assert one_apart("scvhost.exe", "svchost.exe") and one_apart("lsas.exe", "lsass.exe") and not one_apart("svchost.exe", "svchost.exe")


def test_two_analyses_at_once_leave_one_set_of_findings(app_client, case, inbox, monkeypatch):
    """Adding employees and payments together starts two; every finding was there twice."""
    from elucetic.config import get_settings
    from sqlalchemy import select

    from elucetic.forensics import reviews
    from elucetic.forensics.models import Transaction
    from elucetic.forensics.fraud_job import run_fraud_analysis
    from elucetic.models import Job
    from elucetic.db import session_scope

    if not get_settings().database_url.startswith("postgresql"):
        pytest.skip("SQLite, used only for tests, can't do two at once")
    name = "race.csv"
    (inbox / name).write_bytes((Path(__file__).parent / "data/fraud/supplier-payments-2026.csv").read_bytes())
    ev = app_client.post(f"/api/cases/{case['id']}/evidence",
                         json={"inbox_path": name, "label": "Payments", "kind": "transactions", "analyse": False}).json()
    eid = ev.get("id") or ev["evidence"]["id"]
    found = lambda: [f["title"] for f in app_client.get(f"/api/cases/{case['id']}/findings").json()]  # noqa: E731
    restore = reviews.restore
    monkeypatch.setattr(reviews, "restore", lambda *a: (time.sleep(0.3), restore(*a))[1])  # both are saving now
    for n in range(2):
        with session_scope() as s:
            for k in "ab":
                s.add(Job(id=f"race{n}{k}", case_id=case["id"], evidence_id=eid, kind="fraud_analysis"))
        ts = [threading.Thread(target=run_fraud_analysis, args=(f"race{n}{k}", eid)) for k in "ab"]
        [t.start() for t in ts]
        [t.join() for t in ts]
        titles = found()
        assert titles and len(titles) == len(set(titles))
        with session_scope() as s:
            rows = s.scalars(select(Transaction.row).where(Transaction.evidence_id == eid)).all()
        assert len(rows) == len(set(rows))
