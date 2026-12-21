# Waiver Scope

[![CI](https://github.com/nullviper1/waiver-scope/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/waiver-scope/actions/workflows/ci.yml)

**Which workloads will inherit this exception if we ship?**

A Kubernetes release can change who is exempt from a policy without changing a single ticket. Waiver Scope checks each ticket against the proposed workloads and shows which exemptions would survive retirement through another ticket. It runs on a private runner, with no cluster credentials.

[Run a five-minute review](#try-it) · [Sample decision](reports/example.json) · [Benchmark](docs/benchmark.md) · [Operator guide](docs/operations.md) · [Upgrade guide](docs/maintenance.md)

![waiver-scope blocking a release where ticket EX-17 moved from the ledger deployment to the settlement deployment](docs/demo.png)

*Drawn from the real output of the second command under Try it.*

## A release that looks unchanged

In kube-prometheus v0.9.0, a selector for the alert router matched the ServiceMonitor `alertmanager`. In v0.10.0, it matched `alertmanager-main`. A count of one in both releases conceals the change. [Reproduce the comparison](docs/benchmark.md).

The same problem applies to removal. If two tickets cover one workload for the same control, retiring the first ticket leaves the second exemption in place. [Giant Swarm's engineering RFC](https://handbook.giantswarm.io/docs/rfcs/kyverno-pss-policy-exceptions/) describes how exception matching combines. Keep your existing [Kyverno](https://kyverno.io/docs/guides/exceptions/) or [policy exception workflow](https://docs.nirmata.io/docs/control-hub/policy-hub/policy-exceptions/). Use this check when a release reviewer needs a concrete list of changes and an independently verifiable decision.

## Try it

Python 3.12, from a clean checkout in a virtual environment. No API keys or database setup required.

~~~sh
python -m pip install --require-hashes -r requirements.txt
python -m pip install --no-deps .
waiver-scope demo
~~~

Actual offline demo output for a replacement under EX-17.

~~~json
{
  "decision": "block",
  "risk": 60,
  "rules": [
    "R1"
  ],
  "ticket": {
    "added": [
      "payments|apps/v1|Deployment|settlement"
    ],
    "members": 1,
    "removed": [
      "payments|apps/v1|Deployment|ledger"
    ],
    "retired": false,
    "rules": [
      "R1"
    ],
    "ticket": "EX-17"
  }
}
~~~

Compare two historic cases. The first succeeds and identifies the remaining ticket. The second exits 1. Open `out/change/review.html` for a local report. `decision.json` and `decision.sarif` are also written.

~~~sh
PIN=6f076ef3fbc5d1060b6bbf224a240608481de0601b3ce21e0350c43f53594488
waiver-scope check fixtures/approved.json fixtures/reduction.json --pin "$PIN" --at 1800000000 --out out/reduction
waiver-scope check fixtures/approved.json fixtures/replacement.json --pin "$PIN" --at 1800000000 --out out/change
~~~

Use `check` for previews. Exit 0 means allow, 1 means policy block, 2 means input or operational failure. Protect the baseline fingerprint separately from the change. Use fresh output directories and discard old results on failure. Use `gate` in a protected promotion job. It checks the live release, pinned signer and actual build. [Run the complete Compose scenario](docs/operations.md#full-disposable-acceptance-test).

## Architecture

~~~mermaid
flowchart LR
  A[Trusted inventory exporter] --> B[Versioned snapshot]
  B --> C[Selector and membership diff]
  C --> D[Per-ticket changes]
  C --> E[Effective coverage by control]
  D --> F[Policy decision]
  E --> F
  F --> G[CLI review and SARIF]
  F --> H[FastAPI approval service]
  I[Independent signing roles] --> H
  H <--> J[(SQLite ledger)]
  H --> K[Signed decision]
  K --> L[Live CI gate]
  L --> M[Customer deployment job]
~~~

~~~mermaid
stateDiagram-v2
  [*] --> Registered
  Registered --> Proposed: requester freezes scope
  Proposed --> Approved: independent review
  Approved --> Held: policy or inventory drift
  Held --> Proposed: renewed evidence
  Approved --> Released: exact previous head
  Released --> Confirmed: live check
  Released --> Released: current evidence for rollback
  Released --> Held: stale or revoked
  Approved --> Withdrawn: admin
  Confirmed --> [*]
~~~

The five rules block independently. Risk is the sum of distinct triggered weights, capped at 100. It is a prioritization score, not a probability. Membership compares canonical namespaced identities and the [Kubernetes label selector subset](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/).

| Rule | Weight | Review action |
|---|---:|---|
| R1 | 60 | Reapprove new members, new tickets or growth above a cap |
| R2 | 45 | Review changed terms, evidence or policy content |
| R3 | 40 | Resolve a resource owner mismatch |
| R4 | 55 | Replace an expired or future-dated exception |
| R5 | 70 | Supply missing evidence, resolve inconsistent state or refresh the inventory |

## Evidence

| Measurement | Result |
|---|---:|
| Public release artifacts / adjacent comparisons | 47 / 44 |
| Projected resource observations | 1,778 |
| Eligible generated selector checks | 12,769 |
| Distinct release-pair and membership transitions | 4,512 |
| Expansions confirmed by Kubernetes apimachinery | 806 |
| Missed by count growth alone | 29 |
| Membership disagreements | 0 |
| Median / p95 comparison time | 22.9 / 49.6 µs |

Measured locally on CPython 3.12.16. Precision, recall and F1 were each 1.0 for **scope expansion on this replay**. The observed false-positive rate was 0/11,963. These are generated contracts on real manifests, with a separate kube-prometheus holdout. No timing claim covers HTTP or deployment. [Method, baselines and limitations](docs/benchmark.md) · [Raw metrics](reports/benchmark.json) · [Source hashes](fixtures/sources.json).

## Threat model and limits

| Failure | Control | Remaining dependency |
|---|---|---|
| Wrong resource inherits a waiver | Exact per-ticket set comparison, owner and evidence checks | Trusted complete exporter and stable identity |
| Overlapping waiver survives retirement | Report remaining tickets per resource and control | Export every relevant ticket |
| Concurrent promotions | Serialized update of prior head and inventory revision | Single service and serialized CI runner |
| Reused signed command | Expiring server challenge and single-use scoped ticket | Local transport and protected private keys |
| Approval withdrawn after signoff | Online confirmation rechecks authority and time | A completed external deployment cannot be recalled |
| Backup resurrects trust | Restore rotates generation and signing key and disables old grants | Independent backups and trust distribution |

This is a self-hosted release control for a bounded namespaced inventory. It does not translate arbitrary Kyverno policies, watch a cluster, mutate deployments, provide high availability or prove compliance. Start in review-only mode and compare with a platform owner's own decisions. [Snapshot contract](docs/snapshot-v1.schema.json) · [Operations](docs/operations.md) · [Maintenance](docs/maintenance.md) · [Change history](CHANGELOG.md) · [PolyForm Noncommercial](LICENSE).

## Commercial use

The code is free for personal, research, educational and other noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Using it inside a company, a paid product or a paid service needs a commercial licence: message [@nullviperad](https://x.com/nullviperad) on X. Earlier releases stay under MIT.
