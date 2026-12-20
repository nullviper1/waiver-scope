"""Independent selector replay on adjacent releases. Run at the checkout root."""

import argparse
import itertools
import json
import platform
import statistics
import subprocess  # nosec B404
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from math import ceil
from pathlib import Path
from time import perf_counter_ns
from typing import Any

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.sources import Buckets, load
from waivers.engine import Population, compare
from waivers.report import dump
from waivers.schema import Expression, Selector, canonical, sha


@dataclass
class Case:
    split: str
    pair: str
    selector: Selector
    old: Population
    new: Population


def selectors(pop: Population) -> Iterator[Selector]:
    pairs = sorted({(k, v) for labels in pop.values() for k, v in labels.items()})
    for key, value in pairs:
        yield Selector(matchLabels={key: value})
        for op in ("In", "NotIn"):
            yield Selector(matchExpressions=[Expression(key=key, operator=op, values=[value])])
    for key in sorted({k for k, v in pairs} | {"study.invalid/absent"}):
        for op2 in ("Exists", "DoesNotExist"):
            yield Selector(matchExpressions=[Expression(key=key, operator=op2)])


def cases(data: Path, fetch: bool, counts: Counter[str]) -> Iterator[Case]:
    previous: dict[str, tuple[str, Buckets]] = {}
    for project, tag, split, resources in load(data, fetch, counts):
        counts["releases"] += 1
        if project in previous:
            prior, buckets = previous[project]
            counts["release_pairs"] += 1
            for scope, pop in sorted(buckets.items()):
                for selector in selectors(pop):
                    yield Case(
                        split,
                        f"{project} {prior} -> {tag}",
                        selector,
                        pop,
                        resources.get(scope, {}),
                    )
        previous[project] = (tag, resources)


def oracle(batch: tuple[Case, ...]) -> list[list[str]]:
    queries = b"\n".join(
        canonical({"selector": c.selector.model_dump(), "resources": pop})
        for c in batch
        for pop in (c.old, c.new)
    )
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt=no-new-privileges",
        "waiver-oracle:1",
    ]
    output = subprocess.run(command, input=queries, stdout=subprocess.PIPE, check=True, timeout=240)  # nosec B603
    answers = [json.loads(line) for line in output.stdout.splitlines()]
    if len(answers) != len(batch) * 2:
        raise RuntimeError("incomplete reference")
    return answers


def metric(truth: list[bool], pred: list[bool]) -> dict[str, Any]:
    counts = Counter(
        ("t" if a == b else "f") + ("p" if b else "n") for a, b in zip(truth, pred, strict=True)
    )
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))

    def ratio(n: int, d: int) -> float | None:
        return round(n / d, 6) if d else None

    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
        fpr=ratio(fp, fp + tn),
    )


def summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    truth = [r["actual"] for r in rows]
    times = sorted(r["ns"] / 1000 for r in rows)
    return {
        "decisions": len(rows),
        "distinct_pair_and_member_transitions": len({r["transition"] for r in rows}),
        "same_count_growth": sum(r["replacement"] for r in rows),
        "membership_errors": sum(r["error"] for r in rows),
        "median_us": round(statistics.median(times), 3),
        "p95_us": round(times[ceil(len(times) * 0.95) - 1], 3),
        **{
            k: metric(truth, [r[k] for r in rows])
            for k in ("waiver_scope", "count_growth", "any_bucket_change")
        },
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("data", type=Path)
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--out", type=Path, default=Path("benchmark.json"))
    args = p.parse_args()
    counts: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    for batch in itertools.batched(cases(args.data, args.fetch, counts), 6000):
        answers = oracle(batch)
        for i, c in enumerate(batch):
            before, after = map(set, answers[2 * i : 2 * i + 2])
            if not before:
                counts["no_prior_match"] += 1
                continue
            start = perf_counter_ns()
            a, b, gain = compare(c.selector, c.old, c.new)
            elapsed = perf_counter_ns() - start
            rows.append(
                dict(
                    split=c.split,
                    actual=bool(after - before),
                    waiver_scope=bool(gain),
                    error=a != before or b != after,
                    ns=elapsed,
                    count_growth=len(after) > len(before),
                    replacement=len(after) == len(before) and bool(after - before),
                    any_bucket_change=c.old != c.new,
                    transition=sha(canonical([c.pair, sorted(before), sorted(after)])),
                )
            )
    report: dict[str, Any] = {
        "schema_version": "1",
        "python": platform.python_version(),
        "host": platform.system(),
        "oracle": "k8s.io/apimachinery v0.34.1",
        "counts": dict(counts),
        "sources_sha256": sha(Path("fixtures/sources.json").read_bytes()),
        "all": summary(rows),
        **{
            split: summary([r for r in rows if r["split"] == split])
            for split in ("earlier", "holdout")
        },
    }
    print(dump(report))
    args.out.write_text(dump(report) + "\n", encoding="utf-8")
    if report["all"]["membership_errors"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
