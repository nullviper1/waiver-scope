"""Offline release checks on committed schemas, selectors, replay cases and CLI exports."""

import json
import re
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import jsonschema
from pydantic import ValidationError

from waivers.commands import export, read
from waivers.engine import assess
from waivers.schema import Snapshot, sha


def check(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def replay(baseline: Snapshot, row: dict[str, Any]) -> list[str]:
    try:
        current = Snapshot.model_validate(row["candidate"])
    except ValidationError:
        return ["invalid"]
    return list(assess(baseline, current, 1800000000)["rules"])


def main() -> None:
    metadata = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    package = metadata["project"]
    for filename, expected in [
        ("requirements.txt", package["dependencies"]),
        (
            "requirements-dev.txt",
            package["dependencies"]
            + package["optional-dependencies"]["dev"]
            + metadata["build-system"]["requires"],
        ),
    ]:
        lock = Path(filename).read_text(encoding="utf-8")
        pinned = set(re.findall(r"^([A-Za-z0-9_.-]+==[^\s]+)", lock, re.M))
        check(set(expected) <= pinned, filename + " is stale")
    image = package["name"] + ":" + package["version"]
    check(
        image in Path("docker-compose.yml").read_text()
        and package["name"] + "==" + package["version"] in Path("Dockerfile").read_text(),
        "image version drift",
    )
    snapshot = Snapshot.model_validate(read(Path("fixtures/approved.json")))
    schema = read(Path("docs/snapshot-v1.schema.json"))
    check(schema == Snapshot.model_json_schema(), "contract changed")
    jsonschema.Draft202012Validator.check_schema(schema)
    check(snapshot.fingerprint() == Path("fixtures/approved.sha256").read_text().strip(), "pin")
    cases = json.loads(Path("fixtures/benchmark_data.json").read_bytes())
    check(len(cases) == 20, "control suite")
    for row in cases:
        check(replay(snapshot, row) == row["expect"], row["title"])
    report = read(Path("reports/benchmark.json"))
    check(
        report["sources_sha256"] == sha(Path("fixtures/sources.json").read_bytes()),
        "source manifest",
    )
    for key in ("earlier", "holdout", "all"):
        m = report[key]
        check(
            not m["membership_errors"]
            and m["decisions"] == sum(m["waiver_scope"][x] for x in ("tp", "fp", "tn", "fn")),
            key,
        )
    check(
        report["all"]["decisions"]
        == report["earlier"]["decisions"] + report["holdout"]["decisions"],
        "sum",
    )
    with TemporaryDirectory() as td:
        decision = assess(
            snapshot, Snapshot.model_validate(read(Path("fixtures/replacement.json"))), 1800000000
        )
        decision.update(
            approved=snapshot.fingerprint(), evaluated_at=1800000000, historical_replay=True
        )
        export(decision, Path(td))
        for file in Path(td).iterdir():
            check(
                file.read_bytes() == Path("reports/example" + file.suffix).read_bytes(), file.name
            )
    print("Snapshot contract, 20 controls, source manifest, metric totals and 3 exports verified.")


if __name__ == "__main__":
    main()
