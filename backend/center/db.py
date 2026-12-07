import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import JSON, Float, Integer, String, Text, UniqueConstraint, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATA = Path(os.environ.get("CENTER_DATA", "./data")).resolve()
DATA.mkdir(parents=True, exist_ok=True, mode=0o700)


def now():
    return datetime.now(timezone.utc).timestamp()


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    password: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(80), default="Observer")


class Session(Base):
    __tablename__ = "sessions"
    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer)
    expires: Mapped[float] = mapped_column(Float)


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    name: Mapped[str] = mapped_column(String(200))
    body: Mapped[dict] = mapped_column(JSON, default=dict)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    updated: Mapped[float] = mapped_column(Float, default=now)


class Version(Base):
    __tablename__ = "versions"
    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int] = mapped_column(Integer, index=True)
    revision: Mapped[int] = mapped_column(Integer)
    body: Mapped[dict] = mapped_column(JSON)
    author: Mapped[str] = mapped_column(String(80))
    created: Mapped[float] = mapped_column(Float, default=now)


class Flag(Base):
    __tablename__ = "flags"
    __table_args__ = (UniqueConstraint("digest", "mode"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    digest: Mapped[str] = mapped_column(String(64))
    value: Mapped[str] = mapped_column(Text)
    mode: Mapped[str] = mapped_column(String(20))
    round: Mapped[int] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(20), default="New")
    received: Mapped[float] = mapped_column(Float, default=now)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    response: Mapped[str] = mapped_column(Text, default="")
    next_attempt: Mapped[float] = mapped_column(Float, default=0, server_default="0")
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30), default="Queued")
    output: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    started: Mapped[float] = mapped_column(Float, default=now)
    ended: Mapped[float | None] = mapped_column(Float, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Metric(Base):
    __tablename__ = "metrics"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(Integer, index=True)
    mode: Mapped[str] = mapped_column(String(20))
    source: Mapped[str] = mapped_column(String(30))
    state: Mapped[str] = mapped_column(String(20))
    sla: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency: Mapped[float | None] = mapped_column(Float, nullable=True)
    round: Mapped[int] = mapped_column(Integer)
    created: Mapped[float] = mapped_column(Float, default=now)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    level: Mapped[str] = mapped_column(String(20))
    action: Mapped[str] = mapped_column(String(80))
    message: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(80))
    created: Mapped[float] = mapped_column(Float, default=now)


engine = create_engine(
    f"sqlite:///{DATA / 'center.db'}", connect_args={"check_same_thread": False, "timeout": 15}
)
with engine.connect() as conn:
    conn.exec_driver_sql("PRAGMA journal_mode=WAL")
    conn.exec_driver_sql("PRAGMA foreign_keys=ON")
DB = sessionmaker(engine, expire_on_commit=False)


def serialize(obj):
    return {col.name: getattr(obj, col.name) for col in obj.__table__.columns}


def migrate():
    """Retain accounts, vault and real work; retire explicitly synthetic records."""
    Base.metadata.create_all(engine)
    with engine.connect() as conn:
        version = conn.exec_driver_sql("PRAGMA user_version").scalar()
    if version < 3:
        import sqlite3

        backup_dir = DATA / "backups"
        backup_dir.mkdir(mode=0o700, exist_ok=True)
        target = backup_dir / f"before-live-migration-{int(now())}.db"
        with sqlite3.connect(DATA / "center.db") as source, sqlite3.connect(target) as dest:
            source.backup(dest)
        target.chmod(0o600)
    with engine.begin() as conn:
        columns = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(flags)")}
        if "next_attempt" not in columns:
            conn.exec_driver_sql("ALTER TABLE flags ADD COLUMN next_attempt FLOAT NOT NULL DEFAULT 0")
        if "last_http_status" not in columns:
            conn.exec_driver_sql("ALTER TABLE flags ADD COLUMN last_http_status INTEGER")
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS flags_ready ON flags(mode, status, next_attempt, received)"
        )
        from .policy import competition_mode

        if competition_mode():
            import json

            rows = conn.exec_driver_sql(
                "SELECT id, body FROM documents WHERE kind IN ('config', 'live-config')"
            ).fetchall()
            for did, encoded in rows:
                value = json.loads(encoded)
                value["flag_ttl_rounds"] = 1
                value["ai_enabled"] = False
                conn.exec_driver_sql("UPDATE documents SET body=? WHERE id=?", (json.dumps(value), did))
    if version < 3:
        from sqlalchemy import delete, select

        with DB.begin() as db:
            config = db.scalar(select(Document).where(Document.kind == "config"))
            previous = db.scalar(select(Document).where(Document.kind == "live-config"))
            if config:
                body = dict(config.body)
                if body.get("mode") == "simulation":
                    body = dict(previous.body) if previous else {}
                    body.update(emergency=True, auto_submit=False, auto_sync_seconds=0)
                body["mode"] = "live"
                for key in list(body):
                    if key.startswith("simulation_"):
                        body.pop(key)
                config.body = body
            docs = list(db.scalars(select(Document)))
            synthetic_services = {d.id for d in docs if d.kind == "services" and d.body.get("simulation")}
            retired = []
            for doc in docs:
                if (
                    doc.kind == "live-config"
                    or doc.id in synthetic_services
                    or doc.body.get("mode") == "simulation"
                    or (doc.kind == "service-files" and int(doc.name.split(":", 1)[0]) in synthetic_services)
                    or (
                        doc.kind in ("patches", "backups", "integrity")
                        and doc.body.get("service_id") in synthetic_services
                    )
                    or (
                        doc.kind == "scripts"
                        and doc.name == "Offline round-cycle training"
                        and "local-training:" in doc.body.get("code", "")
                    )
                ):
                    retired.append(doc.id)
                    db.delete(doc)
            if retired:
                db.execute(delete(Version).where(Version.document_id.in_(retired)))
                db.execute(delete(Run).where(Run.document_id.in_(retired)))
            db.execute(delete(Flag).where(Flag.mode != "live"))
            db.execute(delete(Metric).where(Metric.mode != "live"))
        with engine.begin() as conn:
            conn.exec_driver_sql("PRAGMA user_version=3")
