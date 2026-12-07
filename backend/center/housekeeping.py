"""Bounded backups and per-round summaries; no remote writes or LLM calls."""

import asyncio

from sqlalchemy import func, select

from .config import clock, settings
from .db import DB, Document, Flag, now
from .maintenance import backup_database
from .operations import event

pending = set()


def tick():
    cfg, current = settings(), clock()
    if cfg.emergency or not current["running"] or current.get("stale"):
        return
    rid = current["round"]
    with DB.begin() as db:
        session = cfg.start
        key = f"{cfg.mode}:{session}:{rid}"
        record = db.scalar(select(Document).where(Document.kind == "round-summaries", Document.name == key))
        counts = dict(
            db.execute(
                select(Flag.status, func.count())
                .where(Flag.mode == cfg.mode, Flag.round == rid - 1)
                .group_by(Flag.status)
            ).all()
        )
        if not record:
            db.add(
                Document(
                    kind="round-summaries",
                    name=key,
                    body={
                        "mode": cfg.mode,
                        "started_round": rid,
                        "previous_round": rid - 1,
                        "flags": counts,
                        "created": now(),
                        "source": current.get("source"),
                    },
                )
            )
        interval = cfg.backup_interval_rounds
        if not interval or (rid - 1) % interval:
            return
        previous = db.scalar(
            select(Document).where(Document.kind == "automatic-backups", Document.name == key)
        )
        if previous:
            return
        job = Document(
            kind="automatic-backups",
            name=key,
            body={"mode": cfg.mode, "round": rid, "status": "Running", "started": now()},
        )
        db.add(job)
        db.flush()
        jid = job.id

    async def perform():
        try:
            filename = await asyncio.to_thread(backup_database)
            state = {"status": "Succeeded", "filename": filename}
            event("automatic-backup", f"Round {rid}: consistent database snapshot created")
        except Exception as exc:
            state = {"status": "Failed", "error": type(exc).__name__}
            event("automatic-backup", f"Round {rid}: backup failed", level="error")
        with DB.begin() as db:
            doc = db.get(Document, jid)
            if doc:
                doc.body = {**doc.body, **state, "ended": now()}

    task = asyncio.create_task(perform())
    pending.add(task)
    task.add_done_callback(pending.discard)


async def finish():
    # Let bounded, already-running SQLite backups finish to avoid partial snapshots.
    await asyncio.gather(*list(pending), return_exceptions=True)
