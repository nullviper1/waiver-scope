"""Exception review and release decisions within one serialized service transaction."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .engine import MAX_AGE, assess, fresh
from .receipts import Record, sign
from .schema import Digest, Model, Snapshot, canonical, sha

ROLES = {"admin", "collector", "requester", "reviewer", "operator", "reader"}
PERMISSIONS = {
    "register": "collector",
    "propose": "requester",
    "approve": "reviewer",
    "release": "operator",
    "rollback": "operator",
    "withdraw": "admin",
    "confirm": "operator",
}
type Response = dict[str, Any]


class Pointer(Model):
    reference: Digest


class Review(Model):
    proposal: Digest


class Finalize(Pointer, Review):
    previous: Digest | None


def reset_after_restore(db: sqlite3.Connection) -> None:
    db.execute("UPDATE proposals SET withdrawn=1")
    db.execute("DELETE FROM heads")
    db.execute("DELETE FROM inventory")


def stop(reason: str, reference: str = "") -> Response:
    return {
        "decision": "block",
        "reason": reason,
        "reference": reference,
        "rules": ["R5"],
        "risk": 70,
    }


def active(db: sqlite3.Connection, scope: tuple[str, str], *actors: str) -> bool:
    return all(
        db.execute(
            "SELECT 1 FROM identities WHERE tenant=? AND audience=? AND actor=? AND active=1",
            (*scope, actor),
        ).fetchone()
        for actor in set(actors)
    )


@dataclass(frozen=True)
class Context:
    """State read once per operation, inside the caller's transaction."""

    db: sqlite3.Connection
    scope: tuple[str, str]
    actor: str
    now: int
    key: Ed25519PrivateKey
    generation: str
    inventory: sqlite3.Row | None
    head: sqlite3.Row | None

    @property
    def previous(self) -> str | None:
        return self.head["reference"] if self.head else None

    @property
    def catalog(self) -> str | None:
        return self.inventory["reference"] if self.inventory else None


@dataclass(frozen=True)
class Target:
    """The proposal an operation refers to, plus what the caller pinned."""

    proposal: str
    final: Finalize | None = None
    receipt: Response | None = None


def load(
    db: sqlite3.Connection,
    user: sqlite3.Row,
    now: int,
    key: Ed25519PrivateKey,
    generation: str,
) -> Context:
    scope = (user["tenant"], user["audience"])
    inventory = db.execute(
        "SELECT * FROM inventory WHERE tenant=? AND audience=?", scope
    ).fetchone()
    head = db.execute(
        """SELECT r.* FROM releases r JOIN heads h ON r.reference=h.current
        WHERE h.tenant=? AND h.audience=?""",
        scope,
    ).fetchone()
    return Context(db, scope, user["actor"], now, key, generation, inventory, head)


def status(ctx: Context, current: Snapshot | None, data: Response) -> Response:
    Model.model_validate(data)
    return {
        "decision": "status",
        "reference": ctx.catalog or "",
        "previous": ctx.previous,
        "version": current.version if current else 0,
        "rollback_target": ctx.head["previous"] if ctx.head else None,
    }


def register(ctx: Context, current: Snapshot | None, data: Response) -> Response:
    submitted = Snapshot.model_validate(data)
    ref = submitted.fingerprint()
    if submitted.cluster != ctx.scope[1] or not fresh(submitted, ctx.now):
        return stop("invalid_scope_or_age", ref)
    if ref == ctx.catalog:
        return {"decision": "duplicate", "reference": ref}
    if current and (submitted.version <= current.version or submitted.captured < current.captured):
        return stop("stale_register", ref)
    ctx.db.execute(
        "INSERT OR REPLACE INTO inventory VALUES(?,?,?,?,?)",
        (*ctx.scope, ref, ctx.actor, canonical(submitted.model_dump())),
    )
    return {"decision": "registered", "reference": ref}


def withdraw(ctx: Context, data: Response) -> Response:
    target = Review.model_validate(data).proposal
    if not ctx.db.execute(
        "UPDATE proposals SET withdrawn=1 WHERE tenant=? AND audience=? AND id=? AND withdrawn=0",
        (*ctx.scope, target),
    ).rowcount:
        return stop("inactive_proposal", target)
    return {"decision": "withdrawn", "reference": target}


def propose(ctx: Context, current: Snapshot, data: Response) -> Response:
    assert ctx.inventory is not None  # nosec B101
    if Pointer.model_validate(data).reference != ctx.catalog:
        return stop("inventory_changed")
    report = assess(current, current, ctx.now)
    if report["decision"] != "allow":
        return report
    collector = ctx.inventory["collector"]
    proposal = sha(canonical([ctx.generation, *ctx.scope, ctx.catalog, collector, ctx.actor]))
    if not ctx.db.execute(
        "INSERT OR IGNORE INTO proposals VALUES(?,?,?,?,?,?,NULL,0)",
        (proposal, *ctx.scope, ctx.inventory["snapshot"], collector, ctx.actor),
    ).rowcount:
        return stop("already_proposed", proposal)
    return {"decision": "proposed", "reference": proposal, "report": report}


def locate(ctx: Context, op: str, data: Response) -> Target | Response:
    """Resolve the proposal named by the request, or the block that applies."""
    if op == "confirm":
        pointer = Pointer.model_validate(data)
        if not ctx.head or pointer.reference != ctx.previous:
            return stop("head_changed")
        receipt = json.loads(ctx.head["receipt"])
        body = receipt["body"]
        if (
            body["inventory"] != ctx.catalog
            or ctx.now >= body["until"]
            or body["operator"] != ctx.actor
            or body["generation"] != ctx.generation
        ):
            return stop("reconfirm_required")
        return Target(body["proposal"], receipt=receipt)
    if op in {"release", "rollback"}:
        final = Finalize.model_validate(data)
        if final.reference != ctx.catalog or final.previous != ctx.previous:
            return stop("revision_conflict")
        return Target(final.proposal, final=final)
    return Target(Review.model_validate(data).proposal)


def release_block(ctx: Context, current: Snapshot, proposal: str) -> Response | None:
    last = ctx.db.execute(
        """SELECT snapshot FROM releases WHERE proposal=?
         ORDER BY rowid DESC LIMIT 1""",
        (proposal,),
    ).fetchone()
    if last:
        check = assess(Snapshot.model_validate_json(last["snapshot"]), current, ctx.now)
        if check["decision"] != "allow":
            return check
    if ctx.head and ctx.head["previous"]:
        earlier = ctx.db.execute(
            "SELECT proposal,snapshot FROM releases WHERE reference=?", (ctx.head["previous"],)
        ).fetchone()
        if (
            earlier["proposal"] == proposal
            and Snapshot.model_validate_json(earlier["snapshot"]).build == current.build
            and ctx.head["proposal"] != proposal
        ):
            return stop("use_rollback", proposal)
    return None


def rollback_block(ctx: Context, current: Snapshot, proposal: str) -> Response | None:
    target_row = ctx.db.execute(
        "SELECT * FROM releases WHERE tenant=? AND audience=? AND reference=?",
        (*ctx.scope, ctx.head["previous"] if ctx.head else None),
    ).fetchone()
    if not target_row or target_row["proposal"] != proposal:
        return stop("rollback_target_mismatch", proposal)
    prior = Snapshot.model_validate_json(target_row["snapshot"])
    if prior.build != current.build or not active(
        ctx.db, ctx.scope, json.loads(target_row["receipt"])["body"]["collector"]
    ):
        return stop("rollback_evidence", proposal)
    check = assess(prior, current, ctx.now)
    if check["decision"] != "allow":
        return check
    return None


def record(
    ctx: Context,
    op: str,
    current: Snapshot,
    target: Target,
    row: sqlite3.Row,
    report: Response,
) -> Response:
    """Sign the release or rollback receipt and move the head to it."""
    assert ctx.inventory is not None and target.final is not None  # nosec B101
    until = min(ctx.now + 60, current.captured + MAX_AGE, report["first_expiry"] or ctx.now + 60)
    signed = sign(
        Record(
            schema_version="1",
            tenant=ctx.scope[0],
            cluster=ctx.scope[1],
            generation=ctx.generation,
            action="release" if op == "release" else "rollback",
            proposal=target.proposal,
            operator=ctx.actor,
            reviewer=row["reviewer"],
            requester=row["requester"],
            collector=ctx.inventory["collector"],
            previous=ctx.previous,
            build=current.build,
            inventory=target.final.reference,
            report=sha(canonical(report)),
            issued=ctx.now,
            until=until,
        ),
        ctx.key,
    )
    identifier = sha(canonical(signed))
    ctx.db.execute(
        "INSERT INTO releases VALUES(?,?,?,?,?,?,?)",
        (
            identifier,
            *ctx.scope,
            target.proposal,
            ctx.inventory["snapshot"],
            canonical(signed),
            ctx.previous,
        ),
    )
    ctx.db.execute("INSERT OR REPLACE INTO heads VALUES(?,?,?)", (*ctx.scope, identifier))
    return {
        "decision": "released" if op == "release" else "rolled_back",
        "reference": identifier,
        "receipt": signed,
        "report": report,
    }


def decide(ctx: Context, op: str, current: Snapshot, data: Response) -> Response:
    """Operations on an existing proposal. Policy is re-assessed every time."""
    target = locate(ctx, op, data)
    if not isinstance(target, Target):
        return target
    proposal = target.proposal
    row = ctx.db.execute(
        "SELECT * FROM proposals WHERE tenant=? AND audience=? AND id=? AND withdrawn=0",
        (*ctx.scope, proposal),
    ).fetchone()
    if not row or not active(
        ctx.db, ctx.scope, row["requester"], row["collector"], row["reviewer"] or ctx.actor
    ):
        return stop("inactive_approval", proposal)
    approved = Snapshot.model_validate_json(row["baseline"])
    report = assess(approved, current, ctx.now)
    if op == "review":
        return {
            "decision": "review",
            "reference": proposal,
            "report": report,
            "requester": row["requester"],
            "reviewer": row["reviewer"],
            "approved_scope": approved.model_dump(),
            "candidate": current.model_dump(),
            "previous": ctx.previous,
        }
    if report["decision"] != "allow":
        return report
    if op == "approve":
        if row["reviewer"] or approved.fingerprint() != ctx.catalog:
            return stop("review_changed", proposal)
        ctx.db.execute("UPDATE proposals SET reviewer=? WHERE id=?", (ctx.actor, proposal))
        return {"decision": "approved", "reference": proposal}
    if not row["reviewer"]:
        return stop("review_required", proposal)
    if op == "confirm" and target.receipt is not None:
        if target.receipt["body"]["report"] != sha(canonical(report)):
            return stop("decision_changed", proposal)
        return {"decision": "ok", "reference": ctx.previous, "receipt": target.receipt}
    if target.final is None or op not in {"release", "rollback"}:
        return {"decision": "refused"}
    if ctx.head and current.version <= Snapshot.model_validate_json(ctx.head["snapshot"]).version:
        return stop("already_released", proposal)
    check = release_block if op == "release" else rollback_block
    blocked = check(ctx, current, proposal)
    if blocked is not None:
        return blocked
    return record(ctx, op, current, target, row, report)


def dispatch(
    db: sqlite3.Connection,
    user: sqlite3.Row,
    op: str,
    data: Response,
    now: int,
    key: Ed25519PrivateKey,
    generation: str,
) -> Response:
    if op not in {"status", "review"} and PERMISSIONS.get(op) != user["role"]:
        return {"decision": "refused"}
    ctx = load(db, user, now, key, generation)
    current = Snapshot.model_validate_json(ctx.inventory["snapshot"]) if ctx.inventory else None
    if op == "status":
        return status(ctx, current, data)
    if op == "register":
        return register(ctx, current, data)
    if op == "withdraw":
        return withdraw(ctx, data)
    if (
        current is None
        or ctx.inventory is None
        or not fresh(current, now)
        or not active(db, ctx.scope, ctx.inventory["collector"])
    ):
        return stop("fresh_inventory_required")
    if op == "propose":
        return propose(ctx, current, data)
    return decide(ctx, op, current, data)
