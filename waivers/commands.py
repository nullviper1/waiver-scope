"""Offline review and administration. Exit 1 is a policy block, 2 an input error."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from .engine import RULES, assess
from .migrations import upgrade
from .receipts import verify
from .report import dump, render, sarif
from .schema import Snapshot, unique


def configure(commands: argparse._SubParsersAction[Any]) -> None:
    p = commands.add_parser("check", help="preview policy, no release authority")
    p.add_argument("approved", type=Path)
    p.add_argument("candidate", type=Path)
    p.add_argument(
        "--pin", required=True, help="approved snapshot fingerprint from protected configuration"
    )
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--at", type=int, help="historical replay only, Unix seconds")
    p = commands.add_parser("verify", help="authenticate a historical receipt")
    p.add_argument("receipt", type=Path)
    p.add_argument("pin")
    p = commands.add_parser("upgrade", help="offline upgrade, creates a pre-upgrade backup")
    p.add_argument("db", type=Path)
    p.add_argument("backup", type=Path)
    commands.add_parser("schema")
    p = commands.add_parser("gate", help="live, pinned decision for a protected downstream job")
    for argument in (
        "tenant",
        "cluster",
        "actor",
        "generation",
        "pin",
        "reference",
        "build",
        "inventory",
    ):
        p.add_argument(argument)
    p.add_argument("key", type=Path)
    p.add_argument("--port", type=int, default=8791)
    commands.add_parser("digest").add_argument("snapshot", type=Path)


def read(path: Path) -> dict[str, Any]:
    with path.open("rb") as source:
        raw = source.read(4194305)
    if len(raw) > 4194304:
        raise ValueError("document exceeds byte limit")
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("object required")
    return data


def export(report: dict[str, Any], out: Path) -> None:
    out.mkdir(exist_ok=True, parents=True)
    rows = [
        ("Decision", report["decision"].upper()),
        ("Risk", str(report["risk"])),
        ("Inventory SHA-256", report["reference"]),
        ("Earliest expiry (UTC epoch)", str(report["first_expiry"])),
    ]
    rows.extend((code, RULES[code]) for code in report["rules"])
    for ticket in report["exceptions"]:
        rows.append(
            (
                ticket["ticket"],
                f"{ticket['members']} in scope. +{len(ticket['added'])} / -{len(ticket['removed'])}",
            )
        )
        for field in ("added", "removed"):
            rows.extend((field, name) for name in ticket[field])
    for category, items in report["effective"].items():
        for item in items:
            rows.append(
                (
                    category.replace("_", " "),
                    item["control"]
                    + " / "
                    + item["resource"]
                    + " / remaining "
                    + (", ".join(item["remaining"]) or "none"),
                )
            )
    files = {
        "decision.json": dump(report),
        "review.html": render("Waiver Scope", rows),
        "decision.sarif": dump(sarif("waiver-scope", [report], RULES)),
    }
    for name, content in files.items():
        (out / name).write_bytes((content + "\n").encode())


def execute(args: argparse.Namespace) -> None:
    match args.op:
        case "gate":
            from .receipts import validate_gate
            from .service import Identity, client

            response = client(
                args.port,
                Identity(tenant=args.tenant, actor=args.actor),
                args.key,
                args.generation,
                "confirm",
                {"reference": args.reference},
            )
            validate_gate(
                response,
                args.pin,
                args.reference,
                int(time.time()),
                tenant=args.tenant,
                cluster=args.cluster,
                operator=args.actor,
                generation=args.generation,
                build=args.build,
                inventory=args.inventory,
            )
            print(dump(response))
        case "upgrade":
            print(upgrade(args.db, args.backup))
        case "schema":
            print(dump(Snapshot.model_json_schema()))
        case "digest":
            print(Snapshot.model_validate(read(args.snapshot)).fingerprint())
        case "verify":
            print(verify(read(args.receipt), args.pin))
        case "check":
            baseline = Snapshot.model_validate(read(args.approved))
            if args.pin != baseline.fingerprint():
                raise ValueError("baseline pin mismatch")
            candidate = Snapshot.model_validate(read(args.candidate))
            now = int(time.time()) if args.at is None else args.at
            report = assess(baseline, candidate, now)
            report["approved"] = args.pin
            report["evaluated_at"] = now
            report["historical_replay"] = args.at is not None
            export(report, args.out)
            print(dump(report))
            if report["decision"] != "allow":
                raise SystemExit(1)
        case _:
            raise ValueError("unknown command")


def sample(now: int, cluster: str = "staff") -> dict[str, Any]:
    boundary = dict(namespace="payments", kind="Deployment", apiVersion="apps/v1")
    resource = dict(
        **boundary,
        name="ledger",
        labels={"team": "cash", "lane": "blue"},
        owner="cash",
        evidence="e" * 64,
    )
    ticket = dict(
        **boundary,
        ticket="EX-17",
        control="run-as",
        policy="a" * 64,
        owner="cash",
        issued=now - 60,
        expires=now + 3600,
        selector={"matchLabels": {"team": "cash"}},
        max_members=3,
        justification="c" * 64,
    )
    return dict(
        schema_version="1",
        cluster=cluster,
        build="b" * 64,
        version=1,
        captured=now,
        complete=True,
        policies={"run-as": "a" * 64},
        resources=[resource],
        tickets=[
            ticket,
            {**ticket, "ticket": "EX-18", "selector": {"matchLabels": {"lane": "blue"}}},
        ],
    )


def demo() -> None:
    now = 1800000000
    start = sample(now)
    changed = sample(now)
    changed["version"] = 2
    changed["tickets"].pop()
    changed["resources"][0]["name"] = "settlement"
    report = assess(Snapshot.model_validate(start), Snapshot.model_validate(changed), now)
    print(
        dump(
            {
                "decision": report["decision"],
                "risk": report["risk"],
                "rules": report["rules"],
                "ticket": report["exceptions"][0],
            }
        )
    )
