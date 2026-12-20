import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from scripts.evaluate import metric
from scripts.sources import project
from scripts.verify import main, replay
from waivers import cli
from waivers.commands import read, sample
from waivers.engine import assess, compare
from waivers.schema import Selector, Snapshot

NOW = 1800000000


@pytest.mark.parametrize(
    "case", json.loads(Path("fixtures/benchmark_data.json").read_bytes()), ids=lambda r: r["title"]
)
def test_control(case: dict[str, Any]) -> None:
    assert replay(Snapshot.model_validate(sample(NOW)), case) == case["expect"]


def test_overlap_is_per_control() -> None:
    data = sample(NOW)
    start = Snapshot.model_validate(data)
    data["version"] = 2
    data["tickets"].pop()
    report = assess(start, Snapshot.model_validate(data), NOW)
    assert len(report["effective"]["retained_by_other"]) == 1
    assert report["effective"]["retained_by_other"][0]["remaining"] == ["EX-17"]
    assert not report["effective"]["lost"]
    data = sample(NOW)
    data["tickets"][0]["control"] = "isolate"
    data["policies"]["isolate"] = "a" * 64
    start = Snapshot.model_validate(data)
    data["version"] = 2
    data["tickets"].pop()
    impact = assess(start, Snapshot.model_validate(data), NOW)["effective"]
    assert len(impact["lost"]) == 1 and not impact["retained_by_other"]


@pytest.mark.parametrize(
    ("age", "expected"), [(0, []), (899, []), (900, ["R5"]), (3600, ["R4", "R5"])]
)
def test_clock_boundary(age: int, expected: list[str]) -> None:
    baseline = Snapshot.model_validate(sample(NOW))
    assert assess(baseline, baseline, NOW + age)["rules"] == expected


@pytest.mark.parametrize(
    "selector",
    [
        {"matchExpressions": [dict(key="tier", operator="Exists", values=[""])]},
        {"matchExpressions": [dict(key="tier", operator="In")]},
        {"matchExpressions": [dict(key="tier", operator="Like")]},
        {"matchLabels": {"Bad.Prefix/x": "y"}},
        {"matchLabels": {"//name": "y"}},
        {"matchLabels": {"key": "a" * 64}},
        {"matchLabels": {"key": "bad!"}},
        {"extra": 1},
    ],
)
def test_invalid_selector(selector: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Selector.model_validate(selector)


@pytest.mark.parametrize(
    ("op", "values", "expected"),
    [
        ("In", [""], {"empty"}),
        ("NotIn", [""], {"missing", "ok"}),
        ("DoesNotExist", [], {"missing"}),
        ("Exists", [], {"empty", "ok"}),
    ],
)
def test_selector_semantics(op: str, values: list[str], expected: set[str]) -> None:
    match = Selector.model_validate(
        dict(
            matchLabels={"team": "a"},
            matchExpressions=[{"key": "key", "operator": op, "values": values}],
        )
    )
    before, after, delta = compare(
        match,
        {},
        {
            "missing": {"team": "a"},
            "empty": {"team": "a", "key": ""},
            "ok": {"key": "a", "team": "a"},
            "other": {},
        },
    )
    assert not before and after == delta == expected


def test_boundaries() -> None:
    data = sample(NOW)
    data["tickets"][0]["expires"] = NOW - 60 + 86400 * 90 + 1
    with pytest.raises(ValidationError):
        Snapshot.model_validate(data)
    data = sample(NOW)
    data["resources"] = [dict(data["resources"][0], name=f"acct-{i}") for i in range(2501)]
    s = Snapshot.model_validate(data)
    report = assess(s, s, NOW)
    assert report["reasons"]["scope_limit"] == ["R5"] and not report["effective"]


def test_missing_members_and_weight_cap() -> None:
    data = sample(NOW)
    data.update(resources=[], complete=False)
    s = Snapshot.model_validate(data)
    assert assess(s, s, NOW + 3600)["risk"] == 100


@pytest.mark.parametrize(("name", "exitcode"), [("replacement", 1), ("reduction", 0)])
def test_cli_gate(
    name: str, exitcode: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = [
        "waiver-scope",
        "check",
        "fixtures/approved.json",
        f"fixtures/{name}.json",
        "--pin",
        Path("fixtures/approved.sha256").read_text().strip(),
        "--out",
        str(tmp_path),
        "--at",
        str(NOW),
    ]
    monkeypatch.setattr(sys, "argv", args)
    if exitcode:
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 1
    else:
        cli.main()
    assert read(tmp_path / "decision.json")["decision"] == ("block" if exitcode else "allow")
    assert read(tmp_path / "decision.sarif")["version"] == "2.1.0"
    args[5] = "0" * 64
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2


def test_duplicate_fields(tmp_path: Path) -> None:
    f = tmp_path / "bad.json"
    f.write_text('{"x":1,"x":2}')
    with pytest.raises(ValueError):
        read(f)


def test_evaluation_and_schema() -> None:
    main()
    assert metric([True, True, False, False], [True, False, True, False])["fpr"] == 0.5
    assert metric([], [])["recall"] is None
    counts: Counter[str] = Counter()
    buckets = project(
        b"kind: Secret\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: svc\n", counts
    )
    assert len(buckets) == 1 and counts["excluded_kind"] == 1
