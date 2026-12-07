import asyncio
import hashlib

import regex
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .config import clock, settings
from .db import DB, Document, Flag, now
from .network import BudgetExhausted, OfficialHTTPError, official_request
from .security import decrypt, encrypt

submission_lock = asyncio.Lock()
_dispatch_loop = None
_dispatch_event = None


def wake_dispatcher():
    if _dispatch_loop is not None and _dispatch_event is not None:
        _dispatch_loop.call_soon_threadsafe(_dispatch_event.set)


def valid_flag(value, pattern):
    if not pattern or len(value) > 4096:
        return False
    try:
        return regex.fullmatch(pattern, value, timeout=0.02) is not None
    except TimeoutError:
        return False


def ingest(values, source, round_no=None):
    cfg = settings()
    if not cfg.flag_pattern:
        raise ValueError("Configure flag_pattern first")
    if len(values) > 1000:
        raise ValueError("Maximum 1000 flags per batch")
    current = clock(cfg)
    assigned_round = round_no if round_no is not None else (-1 if current.get("stale") else current["round"])
    result = {"new": 0, "duplicate": 0, "invalid": 0}
    for value in values:
        value = value.strip()
        if not valid_flag(value, cfg.flag_pattern):
            result["invalid"] += 1
            continue
        try:
            with DB.begin() as db:
                db.add(
                    Flag(
                        digest=hashlib.sha256(value.encode()).hexdigest(),
                        value=encrypt(value),
                        mode=cfg.mode,
                        round=assigned_round,
                        source=source,
                        next_attempt=0,
                        response="Waiting for authoritative round" if assigned_round < 0 else "",
                    )
                )
            result["new"] += 1
        except IntegrityError:
            result["duplicate"] += 1
    if result["new"]:
        wake_dispatcher()
    return result


def extract(output, source, round_no=None, pattern=None):
    cfg = settings()
    if not cfg.flag_pattern:
        return {"matches": 0, "new": 0, "duplicate": 0, "invalid": 0}
    try:
        from itertools import islice

        values = [
            m.group(0)
            for m in islice(regex.finditer(pattern or cfg.flag_pattern, output[:262144], timeout=0.05), 1000)
        ]
        if values:
            return {"matches": len(values), **ingest(values, source, round_no)}
    except (TimeoutError, ValueError, regex.error):
        return {"matches": 0, "new": 0, "duplicate": 0, "invalid": 0, "parser_error": 1}
    return {"matches": 0, "new": 0, "duplicate": 0, "invalid": 0}


async def submit_batch():
    cfg = settings()
    if cfg.emergency:
        raise ValueError("Emergency Stop is active")
    current = clock(cfg)
    if current.get("stale") or not current["running"]:
        return []
    with DB() as db:
        state = db.scalar(select(Document).where(Document.kind == "submission-state"))
        if state and state.body.get("resume_after", 0) > now():
            return []
    async with submission_lock:
        with DB() as db:
            ids = list(
                db.scalars(
                    select(Flag.id)
                    .where(Flag.mode == cfg.mode, Flag.status == "New", Flag.next_attempt <= now())
                    .order_by(Flag.received, Flag.id)
                    .limit(20)
                )
            )
        results = []
        for fid in ids:
            latest = settings()
            current = clock(latest)
            if latest.emergency or latest.mode != cfg.mode or current.get("stale"):
                break
            with DB.begin() as db:
                flag = db.get(Flag, fid)
                if not flag or flag.status != "New":
                    continue
                if flag.round < 0:
                    # Translate the server's round boundary to local receipt time.
                    local_start = now() - (current["server_time"] - current["starts_at"])
                    if flag.received < local_start:
                        flag.status, flag.response = "Expired", "Received before the current official round"
                        continue
                    flag.round = current["round"]
                if current["round"] - flag.round >= cfg.flag_ttl_rounds:
                    flag.status = "Expired"
                    continue
                flag.status, flag.attempts = "Pending", flag.attempts + 1
                value = decrypt(flag.value)
            state, message, status, next_attempt = "Error", "Response unknown; no automatic retry", None, 0
            try:
                with DB.begin() as db:
                    db.get(Flag, fid).status = "Submitted"
                ep = cfg.endpoints.get("submit")
                if not ep or ep.method != "POST":
                    raise ValueError("Configure POST submit endpoint")
                answer = await official_request("submit", {ep.flag_field: value})
                if ep.detect_verdict:
                    from .competition import explicit_verdict

                    answer = explicit_verdict(answer)
                verdict = str(answer)
                state = (
                    "Accepted"
                    if verdict in ep.accepted
                    else "Rejected"
                    if verdict in ep.rejected
                    else "Error"
                )
                message = (
                    "Mapped official response"
                    if state != "Error"
                    else "Unknown verdict; review response mapping"
                )
            except BudgetExhausted as exc:
                # The local gate guarantees no network request was made.
                state, message = "New", "Waiting for local API budget; not dispatched"
                next_attempt = now() + exc.retry_after
            except OfficialHTTPError as exc:
                status = exc.status
                message = f"HTTP {status}; no automatic retry without a documented idempotency guarantee"
            except asyncio.CancelledError:
                with DB.begin() as db:
                    flag = db.get(Flag, fid)
                    if flag:
                        flag.status, flag.response = "Error", "Interrupted during dispatch; receipt unknown"
                raise
            except Exception as exc:
                message = f"{type(exc).__name__}; no automatic retry"
            with DB.begin() as db:
                flag = db.get(Flag, fid)
                flag.status, flag.response, flag.next_attempt, flag.last_http_status = (
                    state,
                    message,
                    next_attempt,
                    status,
                )
                if state == "New":
                    flag.attempts = max(0, flag.attempts - 1)
            results.append({"id": fid, "status": state})
            if state == "Error":
                # Pause the stream of other flags too; never spend the whole budget
                # on an invalid token or an undocumented response mapping.
                with DB.begin() as db:
                    control = db.scalar(select(Document).where(Document.kind == "submission-state"))
                    body = {"resume_after": now() + 30, "reason": message, "http_status": status}
                    if control:
                        control.body = body
                    else:
                        db.add(Document(kind="submission-state", name="Dispatch backoff", body=body))
                    if status in (401, 403) or message == "Unknown verdict; review response mapping":
                        config = db.scalar(select(Document).where(Document.kind == "config"))
                        if config:
                            config.body = {**config.body, "auto_submit": False}
                from .operations import event

                event("submission-paused", message + "; queue cooldown 30 seconds", level="error")
            if state in ("Error", "New"):
                break
        return results


def expire_new():
    cfg = settings()
    current = clock(cfg)
    if current.get("finished"):
        with DB.begin() as db:
            db.execute(
                update(Flag).where(Flag.mode == cfg.mode, Flag.status == "New").values(status="Expired")
            )
        return
    if current.get("stale"):
        return
    threshold = current["round"] - cfg.flag_ttl_rounds
    with DB.begin() as db:
        db.execute(
            update(Flag)
            .where(Flag.mode == cfg.mode, Flag.status == "New", Flag.round >= 0, Flag.round <= threshold)
            .values(status="Expired")
        )


async def automatic_dispatcher():
    global _dispatch_loop, _dispatch_event
    _dispatch_loop, _dispatch_event = asyncio.get_running_loop(), asyncio.Event()
    try:
        while True:
            cfg = settings()
            current = clock(cfg)
            if cfg.auto_submit and not cfg.emergency and current["running"] and not current.get("stale"):
                await submit_batch()
            try:
                await asyncio.wait_for(_dispatch_event.wait(), 0.25)
            except TimeoutError:
                pass
            _dispatch_event.clear()
    finally:
        _dispatch_loop, _dispatch_event = None, None
