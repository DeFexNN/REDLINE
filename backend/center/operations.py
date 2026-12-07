import asyncio
import json
import re

import regex
from sqlalchemy import select

from .config import clock, settings
from .db import DB, Document, Event, Metric, now
from .network import ScopeError, gate, official_request
from .runner import runner


def event(action, message, actor="system", level="info"):
    from .redaction import redact

    message = redact(message)
    with DB.begin() as db:
        db.add(Event(action=action, message=message[:1000], actor=actor, level=level))


async def health(service):
    cfg = settings()
    start = now()
    state = "DOWN"
    try:
        if service.body.get("tcp") and not service.body.get("url"):
            from .network import validate_address

            target = service.body["tcp"]
            validate_address(target["host"], int(target["port"]), "health", cfg)
            await gate.reserve(cfg)
            task = asyncio.current_task()
            gate.active.add(task)
            try:
                async with asyncio.timeout(cfg.timeout):
                    _, writer = await asyncio.open_connection(target["host"], int(target["port"]))
                    writer.close()
                    await writer.wait_closed()
                state = "UP"
            finally:
                gate.active.discard(task)
        else:
            status, _ = await gate.request("GET", service.body.get("url", ""))
            state = "UP" if status == service.body.get("expected_status", 200) else "DEGRADED"
    except ScopeError:
        state = "UNKNOWN"
    except Exception:
        state = "DOWN"
    with DB.begin() as db:
        metric = Metric(
            service_id=service.id,
            mode=cfg.mode,
            source="local-health",
            state=state,
            sla=None,
            latency=round((now() - start) * 1000, 2),
            round=clock(cfg)["round"],
        )
        db.add(metric)
    if state == "DOWN":
        event("service-down", f"Service #{service.id} local health is DOWN", level="error")
    event(
        "health",
        f"{service.name}: {state}; local health, not official SLA",
        level="error" if state == "DOWN" else "info",
    )
    return {"service": service.name, "state": state, "source": "local-health"}


SUPPORTED_NODES = [
    "manual",
    "round",
    "timer",
    "webhook",
    "script",
    "json",
    "regex",
    "filter",
    "condition",
    "transform",
    "deduplicate",
    "database",
    "api",
    "health",
    "notification",
    "log",
    "backup",
    "approval",
    "flags",
]


class Workflows:
    def __init__(self):
        self.tasks = {}

    def validate(self, body):
        nodes, edges = body.get("nodes", []), body.get("edges", [])
        if (
            not isinstance(nodes, list)
            or not isinstance(edges, list)
            or not nodes
            or len(nodes) > 50
            or len(edges) > 100
        ):
            raise ValueError("Workflow requires 1–50 nodes, at most 100 edges")
        for i, node in enumerate(nodes):
            if (
                not isinstance(node, dict)
                or not isinstance(node.get("id"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", node["id"])
                or not isinstance(node.get("data"), dict)
            ):
                raise ValueError("Workflow node requires a safe string id and data object")
            node.setdefault("type", "operator")
            node.setdefault("position", {"x": i * 200, "y": 100})
        if any(
            not isinstance(e, dict)
            or not isinstance(e.get("source"), str)
            or not isinstance(e.get("target"), str)
            for e in edges
        ):
            raise ValueError("Workflow edges require source and target ids")
        ids = [n["id"] for n in nodes]
        if len(set(ids)) != len(ids):
            raise ValueError("Node IDs must be unique")
        for node in nodes:
            if node.get("data", {}).get("kind") not in SUPPORTED_NODES:
                raise ValueError("Unsupported workflow node")
        for edge in edges:
            if edge["source"] not in ids or edge["target"] not in ids:
                raise ValueError("Edge refers to missing node")
        # Kahn sort; cycles are rejected before execution.
        remaining = set(ids)
        order = []
        while remaining:
            ready = [
                i
                for i in ids
                if i in remaining and not any(e["target"] == i and e["source"] in remaining for e in edges)
            ]
            if not ready:
                raise ValueError("Cycles are not supported")
            order.extend(ready)
            remaining.difference_update(ready)
        return order

    def authorize(self, document, user):
        from .security import allowed

        for node in document.body.get("nodes", []):
            kind = node.get("data", {}).get("kind")
            permission = {
                "script": "scripts",
                "api": "settings",
                "backup": "settings",
                "health": "services",
                "flags": "flags",
            }.get(kind, "workflows")
            if (
                kind == "script"
                and node.get("data", {}).get("network_enabled")
                and not allowed(user, "network")
            ):
                raise ValueError("Script node requires scoped network permission")
            if not allowed(user, permission):
                raise ValueError(f"Workflow node requires {permission} permission")

    def launch(self, document, input_data=None):
        if settings().emergency:
            raise ValueError("Emergency Stop is active")
        self.validate(document.body)
        if len(self.tasks) >= 3:
            raise ValueError("Workflow concurrency limit reached")
        with DB.begin() as db:
            execution = Document(
                kind="executions",
                name=document.name,
                body={"workflow_id": document.id, "status": "Running", "steps": []},
            )
            db.add(execution)
            db.flush()
            eid = execution.id
        body = {
            **document.body,
            "nodes": [
                {
                    **n,
                    "data": {
                        **n["data"],
                        **(
                            {"input": input_data}
                            if input_data is not None
                            and n["data"]["kind"] in ("manual", "round", "timer", "webhook")
                            else {}
                        ),
                    },
                }
                for n in document.body["nodes"]
            ],
        }
        task = asyncio.create_task(self.execute(body, eid))
        self.tasks[eid] = task
        task.add_done_callback(lambda _: self.tasks.pop(eid, None))
        return eid

    def update(self, eid, **kwargs):
        with DB.begin() as db:
            doc = db.get(Document, eid)
            doc.body = {**doc.body, **kwargs}

    async def execute(self, body, eid):
        steps, outputs = [], {}
        spawned = []
        try:
            async with asyncio.timeout(300):
                for nid in self.validate(body):
                    if settings().emergency:
                        raise ValueError("Emergency Stop is active")
                    node = next(n for n in body["nodes"] if n["id"] == nid)
                    data = node["data"]
                    incoming = [e for e in body.get("edges", []) if e["target"] == nid]

                    def active_edge(edge):
                        if edge["source"] not in outputs:
                            return False
                        source_node = next(n for n in body["nodes"] if n["id"] == edge["source"])
                        if source_node["data"]["kind"] == "condition" and edge.get("sourceHandle") in (
                            "true",
                            "false",
                        ):
                            return outputs[edge["source"]].get("branch") == edge["sourceHandle"]
                        return True

                    if incoming and not any(active_edge(e) for e in incoming):
                        steps.append({"node": nid, "status": "Skipped"})
                        continue
                    inputs = [outputs[e["source"]] for e in incoming if active_edge(e)]
                    value = inputs[-1] if inputs else data.get("input", {})
                    kind = data["kind"]
                    try:
                        if kind in ("manual", "round", "timer", "webhook"):
                            result = value
                        elif kind == "script":
                            with DB() as db:
                                script = db.get(Document, int(data["script_id"]))
                                if not script or script.kind != "scripts":
                                    raise ValueError("Script not found")
                            payload = json.dumps(value, separators=(",", ":"))
                            if len(payload) > 2048 or "PRIVATE KEY" in payload:
                                raise ValueError("Script node input exceeds 2 KiB or contains a private key")
                            rid = runner.launch(
                                script,
                                {
                                    "timeout": max(1, min(120, int(data.get("timeout", 30)))),
                                    "env": {"ADCC_INPUT_JSON": payload},
                                    "network_enabled": bool(data.get("network_enabled", False)),
                                },
                            )
                            spawned.append(rid)
                            task = runner.tasks[rid]
                            await asyncio.shield(task)
                            from .db import Run

                            with DB() as db:
                                run = db.get(Run, rid)
                                if run.status != "Succeeded":
                                    raise ValueError("Script failed")
                                result = {"stdout": run.output, "run_id": rid}
                        elif kind == "json":
                            result = json.loads(
                                value.get("stdout", "") if isinstance(value, dict) else str(value)
                            )
                        elif kind == "regex":
                            result = {
                                "matches": [
                                    m.group(0)
                                    for m in regex.finditer(
                                        data["pattern"], json.dumps(value)[:262144], timeout=0.05
                                    )
                                ][:1000]
                            }
                        elif kind in ("filter", "condition"):
                            found = isinstance(value, dict) and value.get(data.get("field")) == data.get(
                                "equals"
                            )
                            if kind == "filter" and not found:
                                steps.append({"node": nid, "status": "Filtered"})
                                continue
                            result = (
                                value
                                if kind == "filter"
                                else {**value, "branch": "true" if found else "false"}
                            )
                        elif kind == "transform":
                            result = (
                                {key: value.get(source) for key, source in data.get("mapping", {}).items()}
                                if isinstance(value, dict)
                                else value
                            )
                        elif kind == "deduplicate":
                            items = value.get("matches", []) if isinstance(value, dict) else value
                            result = {"matches": list(dict.fromkeys(str(v) for v in items))}
                        elif kind == "flags":
                            from .flags import ingest

                            result = ingest(value.get("matches", []), f"workflow:{eid}")
                        elif kind == "health":
                            with DB() as db:
                                service = db.get(Document, int(data["service_id"]))
                                if not service or service.kind != "services":
                                    raise ValueError("Service not found")
                            result = await health(service)
                        elif kind == "api":
                            result = await official_request(data["endpoint"], value)
                        elif kind == "database":
                            with DB.begin() as db:
                                db.add(
                                    Document(
                                        kind="workflow-data",
                                        name=f"workflow:{eid}:{nid}",
                                        body={"value": value},
                                    )
                                )
                            result = value
                        elif kind in ("notification", "log"):
                            event(kind, data.get("message", f"Workflow {eid} reached {nid}"))
                            result = value
                        elif kind == "backup":
                            from .maintenance import backup_database

                            result = {"backup": backup_database()}
                        elif kind == "approval":
                            self.update(eid, status="WaitingApproval", approval_node=nid, steps=steps)
                            while True:
                                await asyncio.sleep(1)
                                with DB() as db:
                                    execution = db.get(Document, eid)
                                    decision = execution.body.get("approval")
                                if decision == "reject":
                                    raise ValueError("Manual approval rejected")
                                if decision == "approve":
                                    break
                            self.update(eid, status="Running", approval=None)
                            result = value
                        else:
                            raise ValueError("Node unavailable")
                        outputs[nid] = result
                        steps.append({"node": nid, "kind": kind, "status": "Succeeded"})
                    except Exception as exc:
                        steps.append({"node": nid, "status": "Failed", "error": type(exc).__name__})
                        if not data.get("continue_on_error", False):
                            raise
                    self.update(eid, steps=steps)
                self.update(eid, status="Succeeded", steps=steps)
        except asyncio.CancelledError:
            self.update(eid, status="Cancelled", steps=steps)
        except Exception as exc:
            self.update(eid, status="Failed", steps=steps, error=type(exc).__name__)
        finally:
            await asyncio.gather(*(runner.stop(rid) for rid in spawned if rid in runner.tasks))
            event("task-complete", f"Workflow execution #{eid} finished")

    async def stop_all(self):
        tasks = list(self.tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


workflows = Workflows()


async def scheduler_tick():
    cfg = settings()
    if cfg.emergency:
        return
    current = clock(cfg)
    with DB() as db:
        schedules = list(db.scalars(select(Document).where(Document.kind == "schedules")))
    for schedule in schedules:
        b = schedule.body
        if not b.get("enabled") or b.get("mode", "live") != cfg.mode:
            continue
        trigger = b.get("trigger", "interval")
        last = b.get("last_run", 0)
        due = trigger == "interval" and now() - last >= max(10, b.get("interval", 60))
        due |= trigger == "round" and current["running"] and b.get("last_round") != current["round"]
        due |= (
            trigger == "round_end"
            and current["running"]
            and current["remaining"] < 3
            and b.get("last_round") != current["round"]
        )
        actions = {
            "sla_change": "sla-change",
            "service_down": "service-down",
            "patch_applied": "patch-applied",
            "task_complete": "task-complete",
            "event": b.get("event_action", ""),
        }
        if trigger in actions and now() - last >= 10:
            with DB() as db:
                matching = db.scalar(
                    select(Event)
                    .where(Event.id > b.get("last_event", 0), Event.action == actions[trigger])
                    .order_by(Event.id.desc())
                    .limit(1)
                )
            if matching:
                due = True
                b = {**b, "last_event": matching.id}
        if not due:
            continue
        # Persist dispatch decision first; no catch-up storms after restart.
        with DB.begin() as db:
            db.get(Document, schedule.id).body = {**b, "last_run": now(), "last_round": current["round"]}
        try:
            with DB() as db:
                target = db.get(Document, int(b["target_id"]))
            if not target:
                raise ValueError("Target missing")
            if target.kind == "scripts":
                if any(not t.done() for rid, t in runner.tasks.items()):
                    continue
                runner.launch(target, {"timeout": min(120, b.get("timeout", 30))})
            elif target.kind == "workflows":
                if workflows.tasks:
                    continue
                from .db import User

                with DB() as db:
                    owner = db.get(User, b.get("owner_id", -1))
                if not owner:
                    raise ValueError("Schedule owner is missing")
                workflows.authorize(target, owner)
                workflows.launch(target)
            else:
                raise ValueError("Unsupported schedule target")
            event("schedule", f"{schedule.name}: dispatched")
        except Exception as exc:
            event("schedule", f"{schedule.name}: {type(exc).__name__}", level="error")
