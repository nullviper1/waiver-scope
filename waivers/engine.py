"""Set-based exception review. No network calls and no writes to Kubernetes."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .schema import Resource, Selector, Snapshot, Ticket

RULES = {
    "R1": "A ticket would cover new identities or exceed its limit",
    "R2": "Terms, policy or control evidence changed",
    "R3": "Resource ownership does not match the accountable team",
    "R4": "The approved time window is closed",
    "R5": "Inventory, identity or control evidence is incomplete or inconsistent",
}
WEIGHTS = dict(R1=60, R2=45, R3=40, R4=55, R5=70)
MAX_AGE = 900
type Population = dict[str, dict[str, str]]
type Pair = tuple[str, str]


def members(selector: Selector, population: Population) -> set[str]:
    return {key for key, labels in population.items() if selector.matches(labels)}


def compare(
    selector: Selector, old: Population, new: Population
) -> tuple[set[str], set[str], set[str]]:
    before = members(selector, old)
    after = members(selector, new)
    return before, after, after - before


def fresh(snapshot: Snapshot, now: int) -> bool:
    return snapshot.complete and 0 <= now - snapshot.captured < MAX_AGE


def population(t: Ticket, s: Snapshot) -> Population:
    return {r.identity: r.labels for r in s.resources if r.bucket == t.bucket}


def evidence(t: Ticket, r: Resource, prior: Resource | None) -> set[str]:
    reasons = set()
    if r.evidence is None or r.owner is None:
        reasons.add("R5")
    if r.owner != t.owner:
        reasons.add("R3")
    if prior and prior.evidence != r.evidence:
        reasons.add("R2")
    return reasons


def assess(approved: Snapshot, candidate: Snapshot, now: int) -> dict[str, Any]:
    reference = candidate.fingerprint()
    flags: dict[str, set[str]] = defaultdict(set)
    if not fresh(candidate, now) or not approved.complete or candidate.cluster != approved.cluster:
        flags["inventory"].add("R5")
    if (
        candidate.version < approved.version
        or candidate.captured < approved.captured
        or (candidate.version == approved.version and approved.fingerprint() != reference)
    ):
        flags["sequence"].add("R5")
    old = {t.ticket: t for t in approved.tickets}
    current = {t.ticket: t for t in candidate.tickets}
    before = {r.identity: r for r in approved.resources}
    after = {r.identity: r for r in candidate.resources}
    prior: dict[Pair, set[str]] = defaultdict(set)
    coverage: dict[Pair, set[str]] = defaultdict(set)
    changes = []
    budget = 10000
    for name in sorted(old.keys() | current.keys()):
        left, right = old.get(name), current.get(name)
        reasons = set()
        if left and right and left != right:
            reasons.add("R2")
        if right and not left:
            reasons.add("R1")
        if left and right and left == right:
            a, b, added = compare(
                left.selector, population(left, approved), population(right, candidate)
            )
        else:
            a = members(left.selector, population(left, approved)) if left else set()
            b = members(right.selector, population(right, candidate)) if right else set()
            added = b - a
        budget -= len(a) + len(b)
        if budget < 0:
            flags["scope_limit"].add("R5")
            return verdict(flags, reference, [], {}, None)
        if left:
            for identity in a:
                prior[left.control, identity].add(name)
                reasons.update(evidence(left, before[identity], None))
            if not a or approved.policies.get(left.control) != left.policy:
                reasons.add("R5")
        if right:
            if not right.issued <= now < right.expires:
                reasons.add("R4")
            if right.control not in candidate.policies:
                reasons.add("R5")
            elif candidate.policies[right.control] != right.policy:
                reasons.add("R2")
            if added or len(b) > right.max_members:
                reasons.add("R1")
            for identity in b:
                coverage[right.control, identity].add(name)
                reasons.update(evidence(right, after[identity], before.get(identity)))
        if reasons:
            flags["ticket/" + name] = reasons
        changes.append(
            {
                "ticket": name,
                "added": sorted(added),
                "removed": sorted(a - b),
                "members": len(b),
                "retired": not right,
                "rules": sorted(reasons),
            }
        )

    def rows(keys: set[Pair]) -> list[dict[str, Any]]:
        return [
            {
                "control": c,
                "resource": i,
                "previous": sorted(prior.get((c, i), set())),
                "remaining": sorted(coverage.get((c, i), set())),
            }
            for c, i in sorted(keys)
        ]

    retained = {k for k in prior.keys() & coverage.keys() if prior[k] - coverage[k]}
    overlaps = {k for k in coverage if len(coverage[k]) > 1}
    impact = {
        "gained": rows(coverage.keys() - prior.keys()),
        "lost": rows(prior.keys() - coverage.keys()),
        "retained_by_other": rows(retained),
        "overlapping": rows(overlaps),
    }
    expiry = min((t.expires for t in candidate.tickets), default=None)
    return verdict(flags, reference, changes, impact, expiry)


def verdict(
    flags: dict[str, set[str]],
    reference: str,
    changes: list[dict[str, Any]],
    impact: dict[str, Any],
    expiry: int | None,
) -> dict[str, Any]:
    codes = sorted({code for group in flags.values() for code in group})
    return {
        "schema_version": "1",
        "decision": "block" if flags else "allow",
        "reference": reference,
        "rules": codes,
        "risk": min(100, sum(WEIGHTS[k] for k in codes)),
        "weights": {k: WEIGHTS[k] for k in codes},
        "exceptions": changes,
        "effective": impact,
        "first_expiry": expiry,
        "reasons": {k: sorted(v) for k, v in flags.items()},
    }
