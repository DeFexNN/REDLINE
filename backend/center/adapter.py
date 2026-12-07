"""Normalized official checker ingestion; mapping and network policy live in the adapter."""

import math

from sqlalchemy import select

from .config import clock, settings
from .db import DB, Document, Event, Metric, now
from .operations import event


async def sync_official(actor="official-api"):
    from .network import official_request

    cfg = settings()
    result = {}
    if "round" in cfg.endpoints:
        from .competition import record_round

        data = await official_request("round")
        record_round(data, cfg)
        result["round"] = True
    # Mapping is configured to normalized schemas documented in docs/API.md.
    if "scoreboard" in cfg.endpoints:
        data = await official_request("scoreboard")
        try:
            score, rank = float(data["score"]), int(data["rank"])
            if not math.isfinite(score) or rank < 1:
                raise ValueError("Invalid scoreboard value")
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Map scoreboard response to {score:number, rank:positive integer}") from exc
        with DB.begin() as db:
            db.add(
                Document(
                    kind="scoreboard",
                    name="official",
                    body={
                        "score": score,
                        "rank": rank,
                        "checked": now(),
                        "source": "official-checker",
                    },
                )
            )
        result["scoreboard"] = True
    if "sla" in cfg.endpoints:
        data = await official_request("sla")
        if not isinstance(data, list):
            raise ValueError("Map SLA response to an array")
        with DB.begin() as db:
            for entry in data[:100]:
                external_id = str(entry["service_id"])
                sid = cfg.service_id_map.get(external_id, int(external_id) if external_id.isdecimal() else -1)
                sla = (
                    float(entry["sla"]) * cfg.official_sla_multiplier
                    if entry.get("sla") is not None
                    else None
                )
                entry = {**entry, "state": str(entry["state"]).upper()}
                if (sla is not None and not 0 <= sla <= 100) or entry["state"] not in (
                    "UP",
                    "DOWN",
                    "DEGRADED",
                    "UNKNOWN",
                ):
                    raise ValueError("Invalid official metric")
                service = db.get(Document, sid)
                if not service or service.kind != "services":
                    raise ValueError("Unknown live service ID")
                previous = db.scalar(
                    select(Metric)
                    .where(Metric.service_id == sid, Metric.source == "official-checker")
                    .order_by(Metric.id.desc())
                    .limit(1)
                )
                if previous and previous.sla != sla:
                    db.add(
                        Event(
                            action="sla-change",
                            message=f"Service #{sid}: SLA changed to {sla}",
                            actor="official-api",
                            level="warning",
                        )
                    )
                if entry["state"] == "DOWN":
                    db.add(
                        Event(
                            action="service-down",
                            message=f"Service #{sid}: official checker DOWN",
                            actor="official-api",
                            level="error",
                        )
                    )
                db.add(
                    Metric(
                        service_id=sid,
                        mode="live",
                        source="official-checker",
                        state=entry["state"],
                        sla=sla,
                        latency=None,
                        round=clock(cfg)["round"],
                    )
                )
        result["sla"] = True
    event("api-sync", "Official metrics synchronized", actor)
    return result
