"""Detect drift after updating the Kubernetes matcher or data projection."""

import sys
from pathlib import Path

from scripts.evaluate import Case, oracle, selectors
from waivers.commands import read
from waivers.engine import compare


def main() -> None:
    population = {"alpha": {"tier": "web", "account": ""}, "beta": {"tier": "db"}, "new": {}}
    cases = tuple(
        Case("ci", "tiny", s, population, {"beta": {"tier": "web"}}) for s in selectors(population)
    )
    answers = oracle(cases)
    for i, c in enumerate(cases):
        a, b, _ = compare(c.selector, c.old, c.new)
        if answers[i * 2 : i * 2 + 2] != [sorted(a), sorted(b)]:
            raise ValueError("upstream mismatch")
    print("Kubernetes compatibility checks", len(cases))
    if len(sys.argv) > 1:
        left = read(Path("reports/benchmark.json"))
        right = read(Path(sys.argv[1]))
        for item in (left, right):
            for field in ("python", "host"):
                item.pop(field)
            for split in ("all", "earlier", "holdout"):
                item[split].pop("p95_us")
                item[split].pop("median_us")
        if left != right:
            raise ValueError("inspect reference metrics before releasing")
        print("Reference results reproduced")


if __name__ == "__main__":
    main()
