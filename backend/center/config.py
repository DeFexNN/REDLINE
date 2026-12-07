import ipaddress
import secrets
import time
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

import regex
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select

from .db import DB, Document

CLOCK_EPOCH = secrets.token_hex(12)


class Endpoint(BaseModel):
    path: str = ""
    method: Literal["GET", "POST"] = "GET"
    origin: str = ""
    query: str = Field(default="", max_length=2048)
    result_path: str = ""
    flag_field: str = "flag"
    request_template: dict | list | None = None
    field_map: dict[str, str] = {}
    accepted: list[str] = ["accepted"]
    rejected: list[str] = ["rejected"]
    detect_verdict: bool = False

    @field_validator("query")
    @classmethod
    def safe_query(cls, value):
        if any(ord(c) < 32 for c in value) or "#" in value:
            raise ValueError("Invalid endpoint query")
        return value

    @field_validator("path")
    @classmethod
    def safe_path(cls, v):
        if v and (
            not v.startswith("/")
            or v.startswith("//")
            or any(c in v for c in ["\\", "?", "#", "%", "..", "\r", "\n"])
        ):
            raise ValueError("Endpoint must be a plain absolute path")
        return v


class Address(BaseModel):
    host: str
    port: int = Field(ge=1, le=65535)
    purpose: Literal["ssh", "health", "automation"] = "health"

    @field_validator("host")
    @classmethod
    def ip_literal(cls, value):
        ipaddress.ip_address(value)
        return value


class GameService(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    protocol: Literal["http", "https", "tcp"]
    port: int = Field(ge=1, le=65535)


class Settings(BaseModel):
    mode: Literal["live"] = "live"
    start: str = "2026-12-09T09:05:00+02:00"
    end: str = "2026-12-09T16:00:00+02:00"
    round_seconds: int = Field(default=300, ge=5, le=3600)
    flag_pattern: str = Field(default="", max_length=500)
    flag_ttl_rounds: int = Field(default=1, ge=1, le=100)
    allowed_cidrs: list[str] = []
    allowed_origins: list[str] = []
    allowed_tcp: list[Address] = []
    game_services: list[GameService] = []
    backup_interval_rounds: int = Field(default=0, ge=0, le=100)
    protected_cidrs: list[str] = []
    official_origins: list[str] = []
    official_cidrs: list[str] = []
    official_requests_per_minute: int = Field(default=120, ge=1, le=300)
    official_min_interval_ms: int = Field(default=100, ge=50, le=5000)
    network_requests_per_run: int = Field(default=30, ge=1, le=120)
    api_timestamp_unit: Literal["seconds", "milliseconds", "iso8601"] = "seconds"
    clock_source: Literal["local", "official"] = "official"
    official_clock_max_age: int = Field(default=30, ge=5, le=300)
    base_url: str = ""
    auth: Literal["none", "bearer", "header"] = "none"
    token_secret: str = ""
    auth_header: str = Field(default="Authorization", pattern=r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
    timeout: int = Field(default=5, ge=1, le=20)
    requests_per_minute: int = Field(default=30, ge=1, le=120)
    endpoints: dict[str, Endpoint] = {}
    docs_url: str = ""
    ai_enabled: bool = False
    ai_external: bool = False
    ai_endpoint: str = ""
    ai_token_secret: str = ""
    ai_model: str = ""
    api_verified: bool = False
    service_id_map: dict[str, int] = {}
    official_sla_multiplier: float = Field(default=1, gt=0, le=100)
    emergency: bool = False
    auto_submit: bool = False
    auto_sync_seconds: int = Field(default=0, ge=0, le=3600)

    @field_validator("start", "end")
    @classmethod
    def aware_datetime(cls, value):
        if datetime.fromisoformat(value).tzinfo is None:
            raise ValueError("Timestamp requires timezone")
        return value

    @field_validator("flag_pattern")
    @classmethod
    def valid_pattern(cls, value):
        if value:
            try:
                regex.compile(value)
            except regex.error as exc:
                raise ValueError("Invalid flag regular expression") from exc
        return value

    @field_validator("allowed_cidrs", "official_cidrs", "protected_cidrs")
    @classmethod
    def valid_cidrs(cls, values):
        for value in values:
            ipaddress.ip_network(value, strict=True)
        return values

    @field_validator("allowed_origins")
    @classmethod
    def valid_origins(cls, values):
        for value in values:
            p = urlsplit(value)
            if (
                p.scheme not in ("http", "https")
                or p.path not in ("", "/")
                or p.username
                or p.password
                or p.query
                or p.fragment
            ):
                raise ValueError("Scope origins must be http(s) origins")
            ipaddress.ip_address(p.hostname or "")
        return [v.rstrip("/") for v in values]

    @model_validator(mode="after")
    def dates(self):
        if self.auth_header.lower() in {
            "host",
            "content-length",
            "connection",
            "cookie",
            "proxy-authorization",
            "transfer-encoding",
        }:
            raise ValueError("Unsafe authentication header")
        if len(self.model_dump_json()) > 65536:
            raise ValueError("Configuration exceeds 64 KiB")
        if datetime.fromisoformat(self.end) <= datetime.fromisoformat(self.start):
            raise ValueError("End must follow start")
        from .policy import ai_allowed, competition_mode

        if competition_mode() and self.flag_ttl_rounds != 1:
            raise ValueError("Competition flags are valid only in their current round")
        if self.ai_enabled and not ai_allowed():
            raise ValueError("AI is disabled by competition deployment policy")
        if len({s.name for s in self.game_services}) != len(self.game_services):
            raise ValueError("Game service names must be unique")
        api_origins = self.official_origins or self.allowed_origins
        for origin in self.official_origins:
            p = urlsplit(origin)
            if (
                p.scheme not in ("http", "https")
                or not p.hostname
                or p.username
                or p.password
                or p.path not in ("", "/")
                or p.query
                or p.fragment
            ):
                raise ValueError("Official origins must be exact HTTP(S) origins")
        if self.base_url and self.base_url.rstrip("/") not in api_origins:
            raise ValueError("Base URL must exactly match an allowed official origin")
        for endpoint in self.endpoints.values():
            if endpoint.origin and endpoint.origin.rstrip("/") not in api_origins:
                raise ValueError("Endpoint origin is not in the official API allowlist")
        if self.auto_sync_seconds and self.auto_sync_seconds < 10:
            raise ValueError("Automatic API sync must be at least 10 seconds apart")
        if (
            self.mode == "live"
            and self.auto_sync_seconds
            and (not self.api_verified or not self.docs_url or not self.base_url)
        ):
            raise ValueError("Automatic sync requires a verified adapter")
        if self.mode == "live" and self.auto_submit:
            ep = self.endpoints.get("submit")
            if (
                not self.api_verified
                or not self.docs_url
                or not self.base_url
                or not self.flag_pattern
                or not ep
                or not ep.path
                or ep.method != "POST"
            ):
                raise ValueError(
                    "Automatic live submission requires a verified, configured POST adapter and flag pattern"
                )
        return self


def settings():
    with DB() as db:
        doc = db.scalar(select(Document).where(Document.kind == "config"))
        if not doc:
            return Settings()
        body = dict(doc.body)
        from .policy import ai_allowed

        if not ai_allowed():
            body["ai_enabled"] = False
        return Settings.model_validate(body)


def save_settings(value):
    with DB.begin() as db:
        doc = db.scalar(select(Document).where(Document.kind == "config"))
        if not doc:
            db.add(Document(kind="config", name="settings", body=value.model_dump()))
        else:
            doc.body = value.model_dump()


def local_clock(cfg=None, timestamp=None):
    from .db import now

    cfg = cfg or settings()
    timestamp = timestamp if timestamp is not None else now()
    start = datetime.fromisoformat(cfg.start).timestamp()
    end = datetime.fromisoformat(cfg.end).timestamp()
    elapsed = max(0, min(timestamp, end) - start)
    running = start <= timestamp < end
    round_no = (
        min(
            int(elapsed // cfg.round_seconds) + 1,
            max(1, int((end - start + cfg.round_seconds - 1) // cfg.round_seconds)),
        )
        if timestamp >= start
        else 0
    )
    return {
        "starts_at": start + max(0, round_no - 1) * cfg.round_seconds,
        "ends_at": min(end, start + round_no * cfg.round_seconds) if round_no else start,
        "round_seconds": cfg.round_seconds,
        "round": round_no,
        "remaining": cfg.round_seconds - elapsed % cfg.round_seconds if running else 0,
        "elapsed": elapsed,
        "total_remaining": max(0, end - timestamp),
        "running": running,
        "finished": timestamp >= end,
        "server_time": timestamp,
    }


def clock(cfg=None, timestamp=None):
    from .db import now

    cfg = cfg or settings()
    if cfg.mode != "live" or cfg.clock_source != "official":
        result = local_clock(cfg, timestamp)
        return {**result, "source": "local", "stale": False}
    with DB() as db:
        record = db.scalar(
            select(Document).where(Document.kind == "official-round").order_by(Document.id.desc()).limit(1)
        )
    current = now() if timestamp is None else timestamp
    if not record:
        return {
            **local_clock(cfg, timestamp),
            "source": "official",
            "stale": True,
            "running": False,
            "remaining": 0,
        }
    value = record.body
    age = max(0, current - value["received"])
    wrong_epoch = value.get("clock_epoch") != CLOCK_EPOCH
    if not wrong_epoch:
        age = max(age, max(0, time.monotonic() - value["monotonic"]))
    server = value["server_time"] + age
    stale = wrong_epoch or age > cfg.official_clock_max_age or server >= value["ends_at"]
    return {
        "source": "official",
        "starts_at": value["starts_at"],
        "ends_at": value["ends_at"],
        "stale": stale,
        "round": value["round"],
        "round_seconds": value["ends_at"] - value["starts_at"],
        "remaining": max(0, value["ends_at"] - server),
        "elapsed": max(0, server - value["competition_start"]),
        "total_remaining": max(0, value["competition_end"] - server),
        "running": not stale and value.get("running", True),
        "finished": server >= value["competition_end"],
        "server_time": server,
        "synced_at": value["received"],
    }
