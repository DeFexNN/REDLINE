import hashlib

from sqlalchemy import select

from center.config import Settings, settings
from center.db import DATA, DB, Document, Flag, User, engine, migrate
from center.security import encrypt


def test_retiring_legacy_simulation_preserves_owner_key_and_real_projects(captain):
    key_hash = hashlib.sha256((DATA / "vault.key").read_bytes()).hexdigest()
    with DB.begin() as db:
        owner = db.scalar(select(User).where(User.name == "captain"))
        owner_id, owner_hash = owner.id, owner.password
        real = Document(kind="scripts", name="real-project", body={"language": "python", "code": "print(42)"})
        old = Document(kind="services", name="legacy-synthetic", body={"simulation": True})
        db.add_all([real, old])
        db.flush()
        real_id, old_id = real.id, old.id
        live = Settings().model_dump()
        live["allowed_cidrs"] = ["10.91.0.0/24"]
        db.add(Document(kind="live-config", name="before old simulator", body=live))
        db.add(
            Document(
                kind="config", name="settings", body={**live, "mode": "simulation", "simulation_started": 123}
            )
        )
        db.add(
            Flag(
                digest="a" * 64,
                value=encrypt("old synthetic row"),
                mode="simulation",
                round=1,
                source="legacy",
            )
        )
        db.add(
            Flag(digest="b" * 64, value=encrypt("real captured row"), mode="live", round=1, source="operator")
        )
    with engine.begin() as conn:
        conn.exec_driver_sql("PRAGMA user_version=2")
    migrate()
    with DB() as db:
        owner = db.get(User, owner_id)
        assert owner.name == "captain" and owner.password == owner_hash
        assert db.get(Document, real_id).name == "real-project"
        assert db.get(Document, old_id) is None
        assert len(list(db.scalars(select(Flag)))) == 1
    assert hashlib.sha256((DATA / "vault.key").read_bytes()).hexdigest() == key_hash
    assert settings().mode == "live" and settings().emergency
    assert settings().allowed_cidrs == ["10.91.0.0/24"]
    assert list((DATA / "backups").glob("before-live-migration-*.db"))
