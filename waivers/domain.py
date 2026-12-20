"""Exception review and release decisions within one serialized service transaction."""

from __future__ import annotations

import json
import sqlite3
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


def dispatch(
    db: sqlite3.Connection,
    user: sqlite3.Row,
    op: str,
    data: Response,
    now: int,
    key: Ed25519PrivateKey,
    generation: str,
) -> Response:
    scope = (user["tenant"], user["audience"])
    actor = user["actor"]
    if op not in {"status", "review"} and PERMISSIONS.get(op) != user["role"]:
        return {"decision": "refused"}
    inventory = db.execute(
        "SELECT * FROM inventory WHERE tenant=? AND audience=?", scope
    ).fetchone()
    head = db.execute(
        """SELECT r.* FROM releases r JOIN heads h ON r.reference=h.current
        WHERE h.tenant=? AND h.audience=?""",
        scope,
    ).fetchone()
    previous = head["reference"] if head else None
    catalog = inventory["reference"] if inventory else None
    current = Snapshot.model_validate_json(inventory["snapshot"]) if inventory else None
    if op == "status":
        Model.model_validate(data)
        return {
            "decision": "status",
            "reference": catalog or "",
            "previous": previous,
            "version": current.version if current else 0,
            "rollback_target": head["previous"] if head else None,
        }
    if op == "register":
        submitted = Snapshot.model_validate(data)
        ref = submitted.fingerprint()
        if submitted.cluster != scope[1] or not fresh(submitted, now):
            return stop("invalid_scope_or_age", ref)
        if ref == catalog:
            return {"decision": "duplicate", "reference": ref}
        if current and (
            submitted.version <= current.version or submitted.captured < current.captured
        ):
            return stop("stale_register", ref)
        db.execute(
            "INSERT OR REPLACE INTO inventory VALUES(?,?,?,?,?)",
            (*scope, ref, actor, canonical(submitted.model_dump())),
        )
        return {"decision": "registered", "reference": ref}
    if op == "withdraw":
        target = Review.model_validate(data).proposal
        if not db.execute(
            "UPDATE proposals SET withdrawn=1 WHERE tenant=? AND audience=? AND id=? AND withdrawn=0",
            (*scope, target),
        ).rowcount:
            return stop("inactive_proposal", target)
        return {"decision": "withdrawn", "reference": target}
    if current is None or not fresh(current, now) or not active(db, scope, inventory["collector"]):
        return stop("fresh_inventory_required")
    if op == "propose":
        if Pointer.model_validate(data).reference != catalog:
            return stop("inventory_changed")
        report = assess(current, current, now)
        if report["decision"] != "allow":
            return report
        proposal = sha(canonical([generation, *scope, catalog, inventory["collector"], actor]))
        if not db.execute(
            "INSERT OR IGNORE INTO proposals VALUES(?,?,?,?,?,?,NULL,0)",
            (proposal, *scope, inventory["snapshot"], inventory["collector"], actor),
        ).rowcount:
            return stop("already_proposed", proposal)
        return {"decision": "proposed", "reference": proposal, "report": report}
    final = None
    receipt = None
    if op == "confirm":
        pointer = Pointer.model_validate(data)
        if not head or pointer.reference != previous:
            return stop("head_changed")
        receipt = json.loads(head["receipt"])
        body = receipt["body"]
        if (
            body["inventory"] != catalog
            or now >= body["until"]
            or body["operator"] != actor
            or body["generation"] != generation
        ):
            return stop("reconfirm_required")
        proposal = body["proposal"]
    elif op in {"release", "rollback"}:
        final = Finalize.model_validate(data)
        if final.reference != catalog or final.previous != previous:
            return stop("revision_conflict")
        proposal = final.proposal
    else:
        proposal = Review.model_validate(data).proposal
    row = db.execute(
        "SELECT * FROM proposals WHERE tenant=? AND audience=? AND id=? AND withdrawn=0",
        (*scope, proposal),
    ).fetchone()
    if not row or not active(
        db, scope, row["requester"], row["collector"], row["reviewer"] or actor
    ):
        return stop("inactive_approval", proposal)
    approved = Snapshot.model_validate_json(row["baseline"])
    report = assess(approved, current, now)
    if op == "review":
        return {
            "decision": "review",
            "reference": proposal,
            "report": report,
            "requester": row["requester"],
            "reviewer": row["reviewer"],
            "approved_scope": approved.model_dump(),
            "candidate": current.model_dump(),
            "previous": previous,
        }
    if report["decision"] != "allow":
        return report
    if op == "approve":
        if row["reviewer"] or approved.fingerprint() != catalog:
            return stop("review_changed", proposal)
        db.execute("UPDATE proposals SET reviewer=? WHERE id=?", (actor, proposal))
        return {"decision": "approved", "reference": proposal}
    if not row["reviewer"]:
        return stop("review_required", proposal)
    if op == "confirm" and receipt is not None:
        if receipt["body"]["report"] != sha(canonical(report)):
            return stop("decision_changed", proposal)
        return {"decision": "ok", "reference": previous, "receipt": receipt}
    if final is None or op not in {"release", "rollback"}:
        return {"decision": "refused"}
    if head and current.version <= Snapshot.model_validate_json(head["snapshot"]).version:
        return stop("already_released", proposal)
    if op == "release":
        last = db.execute(
            """SELECT snapshot FROM releases WHERE proposal=?
             ORDER BY rowid DESC LIMIT 1""",
            (proposal,),
        ).fetchone()
        if last:
            check = assess(Snapshot.model_validate_json(last["snapshot"]), current, now)
            if check["decision"] != "allow":
                return check
        if head and head["previous"]:
            earlier = db.execute(
                "SELECT proposal,snapshot FROM releases WHERE reference=?", (head["previous"],)
            ).fetchone()
            if (
                earlier["proposal"] == proposal
                and Snapshot.model_validate_json(earlier["snapshot"]).build == current.build
                and head["proposal"] != proposal
            ):
                return stop("use_rollback", proposal)
    if op == "rollback":
        target_row = db.execute(
            "SELECT * FROM releases WHERE tenant=? AND audience=? AND reference=?",
            (*scope, head["previous"] if head else None),
        ).fetchone()
        if not target_row or target_row["proposal"] != proposal:
            return stop("rollback_target_mismatch", proposal)
        prior = Snapshot.model_validate_json(target_row["snapshot"])
        if prior.build != current.build or not active(
            db, scope, json.loads(target_row["receipt"])["body"]["collector"]
        ):
            return stop("rollback_evidence", proposal)
        check = assess(prior, current, now)
        if check["decision"] != "allow":
            return check
    until = min(now + 60, current.captured + MAX_AGE, report["first_expiry"] or now + 60)
    signed = sign(
        Record(
            schema_version="1",
            tenant=scope[0],
            cluster=scope[1],
            generation=generation,
            action="release" if op == "release" else "rollback",
            proposal=proposal,
            operator=actor,
            reviewer=row["reviewer"],
            requester=row["requester"],
            collector=inventory["collector"],
            previous=previous,
            build=current.build,
            inventory=final.reference,
            report=sha(canonical(report)),
            issued=now,
            until=until,
        ),
        key,
    )
    identifier = sha(canonical(signed))
    db.execute(
        "INSERT INTO releases VALUES(?,?,?,?,?,?,?)",
        (identifier, *scope, proposal, inventory["snapshot"], canonical(signed), previous),
    )
    db.execute("INSERT OR REPLACE INTO heads VALUES(?,?,?)", (*scope, identifier))
    return {
        "decision": "released" if op == "release" else "rolled_back",
        "reference": identifier,
        "receipt": signed,
        "report": report,
    }
