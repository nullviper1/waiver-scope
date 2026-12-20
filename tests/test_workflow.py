import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests import test_service
from tests.test_service import Session
from waivers import migrations
from waivers.commands import sample
from waivers.domain import ROLES
from waivers.receipts import verify
from waivers.service import BASE, SERVICE, Principal, Service, generate, open_db, provision

session = test_service.session


@pytest.fixture
def env(session: Session) -> Session:
    for role in ROLES:
        session.enroll(role, role)
    return session


def call(s: Session, principal: str, op: str, status: int = 200, /, **kw: Any) -> dict[str, Any]:
    return s.post("call", s.authorize(op, kw, actor=principal), status)


def register(s: Session, version: int = 1, build: str = "b", **kw: Any) -> str:
    data = sample(s.clock.now)
    data.update(version=version, build=build * 64, **kw)
    response = call(s, "collector", "register", **data)
    assert response["decision"] == "registered"
    return str(response["reference"])


def setup(s: Session) -> dict[str, Any]:
    reference = register(s)
    prop = call(s, "requester", "propose", reference=reference)["reference"]
    assert call(s, "reviewer", "approve", proposal=prop)["decision"] == "approved"
    return dict(proposal=prop, reference=reference, previous=None)


def test_state_machine(env: Session) -> None:
    data = sample(env.clock.now)
    ref = register(env)
    assert call(env, "collector", "register", **data)["decision"] == "duplicate"
    assert call(env, "reader", "status")["version"] == 1
    call(env, "reader", "propose", 403, reference=ref)
    assert call(env, "requester", "propose", reference="f" * 64)["decision"] == "block"
    prop = call(env, "requester", "propose", reference=ref)["reference"]
    call(env, "requester", "approve", 403, proposal=prop)
    assert call(env, "requester", "propose", reference=ref)["decision"] == "block"
    assert call(env, "reader", "review", proposal=prop)["candidate"]["cluster"] == "staff"
    assert (
        call(env, "operator", "release", proposal=prop, reference=ref, previous=None)["reason"]
        == "review_required"
    )
    register(env, 2)
    assert call(env, "reviewer", "approve", proposal=prop)["decision"] == "block"
    assert call(env, "collector", "register", **data)["reason"] == "stale_register"
    assert call(env, "collector", "register", **dict(data, cluster="other"))["decision"] == "block"
    assert call(env, "collector", "register", unexpected=True)["decision"] == "invalid"


def test_parallel_release(env: Session) -> None:
    args = setup(env)
    requests = [env.authorize("release", args, actor="operator") for _ in range(4)]
    with ThreadPoolExecutor(4) as pool:
        responses = list(pool.map(lambda req: env.post("call", req), requests))
    assert sorted(r["decision"] for r in responses) == ["block"] * 3 + ["released"]
    outcome = next(r for r in responses if r["decision"] == "released")
    head = outcome["reference"]
    pin = env.store.signer.public_key().public_bytes_raw().hex()
    assert verify(outcome["receipt"], pin) == head
    outcome["receipt"]["body"]["operator"] = "other"
    with pytest.raises(ValueError):
        verify(outcome["receipt"], pin)
    assert call(env, "operator", "confirm", reference=head)["decision"] == "ok"
    env.clock.now += 60
    assert call(env, "operator", "confirm", reference=head)["decision"] == "block"


@pytest.mark.parametrize("who", ["reviewer", "requester", "collector"])
def test_revoked_participant(env: Session, who: str) -> None:
    args = setup(env)
    first = call(env, "operator", "release", **args)
    call(env, "admin", "revoke", **{"actor": who})
    assert call(env, "operator", "confirm", reference=first["reference"])["decision"] == "block"


def test_partial_reduction_cannot_regrow(env: Session) -> None:
    args = setup(env)
    args["previous"] = call(env, "operator", "release", **args)["reference"]
    args["reference"] = register(env, 2, "d", tickets=sample(env.clock.now)["tickets"][:1])
    second = call(env, "operator", "release", **args)
    assert second["report"]["effective"]["retained_by_other"]
    args.update(previous=second["reference"], reference=register(env, 3, "e"))
    assert call(env, "operator", "release", **args)["rules"] == ["R1"]


def test_rollback_is_a_new_decision(env: Session) -> None:
    args = setup(env)
    assert call(env, "operator", "rollback", **args)["decision"] == "block"
    first = call(env, "operator", "release", **args)
    args.update(previous=first["reference"], reference=register(env, 2, "d"))
    second = call(env, "operator", "release", **args)
    args.update(previous=second["reference"], reference=register(env, 3, "e"))
    assert call(env, "operator", "rollback", **args)["reason"] == "rollback_evidence"
    changed = sample(env.clock.now)["resources"]
    changed[0]["owner"] = "other"
    args.update(reference=register(env, 4, resources=changed))
    assert "R3" in call(env, "operator", "rollback", **args)["rules"]
    args.update(reference=register(env, 5))
    third = call(env, "operator", "rollback", **args)
    assert third["decision"] == "rolled_back"
    call(env, "admin", "withdraw", proposal=args["proposal"])
    assert call(env, "operator", "confirm", reference=third["reference"])["decision"] == "block"


def test_isolation(env: Session) -> None:
    args = setup(env)
    env.enroll("external", "reader", "south")
    op = "review"
    request = env.authorize(op, {"proposal": args["proposal"]}, actor="external", tenant="south")
    assert env.post("call", request)["decision"] == "block"
    env.store.enroll(
        Principal(tenant="north", actor="another", role="reviewer", audience="other"),
        generate(env.root / "north-another.key"),
    )
    assert call(env, "another", "review", proposal=args["proposal"])["decision"] == "block"


def test_recovery_clears_authority(env: Session) -> None:
    args = setup(env)
    call(env, "operator", "release", **args)
    backup = env.root / "backup"
    backup.touch()
    with closing(open_db(env.store.path)) as reader, closing(open_db(backup)) as target:
        reader.backup(target)
    path = env.root / "after.db"
    provision(path, backup)
    with closing(open_db(path)) as db:
        assert db.execute("SELECT COUNT(*) FROM releases").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM proposals WHERE withdrawn=0").fetchone()[0] == 0
        assert not db.execute("SELECT 1 FROM heads").fetchone()
        assert not db.execute("SELECT 1 FROM inventory").fetchone()


def legacy(root: Path) -> Path:
    path = root / "legacy.db"
    path.touch()
    generate(root / "legacy.db.key")
    with closing(open_db(path)) as db:
        db.executescript(BASE + migrations.V1)
        db.execute("INSERT INTO config VALUES(?,?,0)", ("x" * 43, SERVICE))
        db.execute("INSERT INTO audit VALUES(1,1,'shop','owner','approve','approved','auditref')")
        db.execute("INSERT INTO pending VALUES('unused','ticket','shop','owner','proof',1000)")
    return path


def test_upgrade_with_verified_backup(tmp_path: Path) -> None:
    path = legacy(tmp_path)
    backup = tmp_path / "before"
    with pytest.raises(ValueError):
        Service(path)
    assert migrations.upgrade(path, backup) == migrations.CURRENT
    assert migrations.upgrade(path, backup) == migrations.CURRENT
    assert Service(path).generation == "x" * 43
    with closing(open_db(backup)) as old, closing(open_db(path)) as new:
        assert migrations.version(old) == 1
        assert (
            old.execute("SELECT * FROM audit").fetchall()
            == new.execute("SELECT * FROM audit").fetchall()
        )
        assert old.execute("SELECT 1 FROM pending").fetchone()
        assert not new.execute("SELECT 1 FROM pending").fetchone()


def test_failed_migration_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = legacy(tmp_path)
    monkeypatch.setitem(migrations.UPGRADES, 2, ("CREATE TABLE partial(n INTEGER)", "INVALID DDL"))
    with pytest.raises(sqlite3.Error):
        migrations.upgrade(path, tmp_path / "before")
    with closing(open_db(path)) as db:
        assert migrations.version(db) == 1
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='partial'").fetchone()
        db.execute("PRAGMA user_version=1000")
    with pytest.raises(ValueError):
        migrations.upgrade(path, tmp_path / "future")
    assert not (tmp_path / "future").exists()


def test_gate_is_bound_to_live_release(env: Session) -> None:
    from waivers.receipts import validate_gate

    args = setup(env)
    first = call(env, "operator", "release", **args)
    ref = first["reference"]
    pin = env.store.signer.public_key().public_bytes_raw().hex()
    live = call(env, "operator", "confirm", reference=ref)
    expected = dict(
        tenant="north",
        cluster="staff",
        operator="operator",
        generation=env.store.generation,
        build="b" * 64,
        inventory=args["reference"],
    )
    validate_gate(live, pin, ref, env.clock.now, **expected)
    for field in expected:
        with pytest.raises(ValueError):
            validate_gate(live, pin, ref, env.clock.now, **{**expected, field: "wrong"})
    with pytest.raises(ValueError):
        validate_gate(live, pin, ref, env.clock.now + 60, **expected)
    with pytest.raises(ValueError):
        validate_gate({"decision": "block"}, pin, ref, env.clock.now, **expected)
    live.update(reference="0" * 64)
    with pytest.raises(ValueError):
        validate_gate(live, pin, "0" * 64, env.clock.now, **expected)
