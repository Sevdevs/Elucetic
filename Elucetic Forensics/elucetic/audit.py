"""Append-only audit trail. Every event is later sealed into the custody chain
(see integrity.py), so this log is the chain of custody."""

from __future__ import annotations

from contextvars import ContextVar

from sqlalchemy.orm import Session

from .models import AuditEvent


# The account that sent this request, as Elucetic Home knows it. Names in a form are what
# somebody typed; this isn't, so the record can't be written in another person's name.
account: ContextVar[str] = ContextVar("account", default="")


def record(session: Session, action: str, *, case_id: int | None = None, actor: str = "",
           entity: str = "", entity_id: str = "", details: str = "") -> None:
    if who := account.get():  # not in details: integrity.py compares some of those
        actor = f"{actor[:100]}, signed in as {who}" if actor else f"signed in as {who}"
    session.add(AuditEvent(
        action=action[:80], case_id=case_id, actor=actor[:200],
        entity=entity[:40], entity_id=str(entity_id)[:64], details=details[:4000],
    ))
