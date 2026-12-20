# Release-to-release replay

## What changed

In the kube-prometheus [v0.9.0 manifests](https://github.com/prometheus-operator/kube-prometheus/tree/v0.9.0/manifests) and [v0.10.0 manifests](https://github.com/prometheus-operator/kube-prometheus/tree/v0.10.0/manifests), select the `monitoring.coreos.com/v1` ServiceMonitor objects in `monitoring` with `app.kubernetes.io/component=alert-router`. The match goes from `alertmanager` to `alertmanager-main`. Both inventories have one match. A ticket naming the original object has acquired a new subject. This is a rename observed in public data. No upstream project is alleged to have had such an exception.

## Method

[All 47 source commits and file digests](../fixtures/sources.json) are pinned. Earlier projects are Argo CD and Argo Rollouts. kube-prometheus was reserved as a separate project. We compared 44 consecutive release pairs within projects. The Argo input is each release's install manifest. For kube-prometheus only direct `manifests/*.yaml` members are read from the archive without extracting to disk. Upstream code and workloads never run. The three source projects use Apache-2.0. The dataset manifest contains identifiers and hashes only.

Out of 2,398 Kubernetes documents, 620 were excluded by kind. The remaining 1,778 are repeated resource observations, including resources unchanged across versions. No other contract exclusions occurred. Metadata uses namespace `sample` if omitted. No Secret objects, cluster-scoped kinds, annotations, data values or pod specs are part of the comparison. Import code in `scripts/sources.py` is for these pinned public inputs only. Never project an unsupported production object away silently.

Partition by namespace, API version and kind. Within each prior partition take every unique (key, value) pair and generate equality, In and NotIn requests. For each distinct key plus `study.invalid/absent` generate Exists and DoesNotExist. Do not derive selectors from later releases. The independent [Kubernetes matcher](../oracle/main.go) evaluates both inventories. Exclude 2,187 requests without prior matches. An expansion is any later identity outside the reference set. Compare all before and after identities as well as the binary decision. Real inputs have **generated selectors**. Several selectors can describe identical changes. There are 4,512 distinct (release pair, old set, new set) combinations. Do not interpret 12,769 checks as independent incidents.

## Results

The current comparison uses Kubernetes apimachinery v0.38.0. We also ran the same source projection against [v0.34.1](../reports/benchmark-v0.34.1.json). All membership results and classification counts matched. The older run recorded a median of 25.2 µs and a p95 of 56.8 µs. Timing differences between local runs do not imply an optimization.

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Exact identities | 806 | 0 | 0 | 11,963 | 1 | 1 | 1 | 0 |
| Member count increased | 777 | 0 | 29 | 11,963 | 1 | .964020 | .981680 | 0 |
| Review any changed partition | 806 | 6,540 | 0 | 5,423 | .109720 | 1 | .197743 | .546686 |

Of the 29 misses, 27 kept the same member count. All 29 occurred in the 6,710 held-out checks. Of those, 612 had additions. Full identity comparisons had zero mismatches on both groups. The reference uses the same projected labels. A shared error in projection, identity choice or completeness would escape this test. No client workload, delivery savings or live incident rate is inferred.

The timed section runs `waivers.engine.compare` once per eligible case, excluding parsing, indexing, reference computation, HTTP, signatures and disk. Windows, CPython 3.12.16, median 22.9 µs, nearest-rank p95 49.6 µs overall and 56.6 µs on the holdout. No warmup was discarded. Timing varies by machine. See [machine-readable results](../reports/benchmark.json). The 20 synthetic controls in [benchmark_data.json](../fixtures/benchmark_data.json) exercise ownership, approval evidence, malformed records and time separately from this benchmark.

## Reproduce

Use Python 3.12, Docker with Linux containers and a clean checkout. Run from the repository root.

~~~sh
python -m pip install --require-hashes -r requirements-dev.txt
docker build -t waiver-oracle:1 oracle
python scripts/evaluate.py ../waiver-data --fetch --out ../observed.json
python -m scripts.reference ../observed.json
~~~

The last command first runs a small independent compatibility test and then compares all results except timings and host metadata. The first run needs public network access for source and build downloads. Drop `--fetch` to replay the cached inputs. Hash mismatches stop the run, including archive compression changes. Investigate any difference against the pinned commits before changing the digest. On pushes CI runs the independent compatibility check and offline controls. A manual invocation of the verify workflow also fetches and compares the entire corpus.
