"""Bounded background dispatch; polls are coalesced, never accumulated in a queue."""

import asyncio

from sqlalchemy import select

from .config import settings
from .db import DB, Document, now
from .network import gate
from .operations import event, health

last = {}
pending = {}


def monitor_tick():
    cfg = settings()
    if cfg.emergency or cfg.mode != "live":
        return
    jobs = []
    if cfg.auto_sync_seconds:
        from .config import clock

        current = clock(cfg)
        poll = 1 if current.get("stale") or current.get("remaining", 0) <= 2 else cfg.auto_sync_seconds
        jobs.append(("official", poll, None))
    with DB() as db:
        services = list(db.scalars(select(Document).where(Document.kind == "services")))
    for service in services:
        interval = service.body.get("health_interval_seconds", 0)
        if isinstance(interval, (int, float)) and interval >= 10:
            jobs.append((f"health:{service.id}", interval, service))
    for key, interval, service in jobs:
        if (key in pending and not pending[key].done()) or now() - last.get(key, 0) < interval:
            continue
        last[key] = now()

        async def perform(job=key, target=service):
            task = asyncio.current_task()
            gate.active.add(task)
            try:
                if target is None:
                    from .adapter import sync_official

                    await sync_official()
                    with DB.begin() as db:
                        db.add(
                            Document(
                                kind="api-state",
                                name="connection",
                                body={"connected": True, "checked": now()},
                            )
                        )
                else:
                    await health(target)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if target is None:
                    with DB.begin() as db:
                        db.add(
                            Document(
                                kind="api-state",
                                name="connection",
                                body={"connected": False, "checked": now()},
                            )
                        )
                event("monitor", f"{job}: {type(exc).__name__}", level="error")
            finally:
                gate.active.discard(task)

        pending[key] = asyncio.create_task(perform())
