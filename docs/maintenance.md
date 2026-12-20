# Upgrade and patch guide

## Compatibility boundary

Use a stable checkout per installation. Snapshot schema 1 has a [published definition](snapshot-v1.schema.json), regression fixtures and a canonical digest. Strict readers reject extra fields. Changes to required fields, selector meaning, key encodings, signing bytes or policy decisions require an explicit migration or parallel version and release notes. Never reinterpret signed history. Introduce a new reader before changing writers. Dual-run a new policy in a separate staging service and compare the candidate lists with the existing engine before promotion.

Keep patch releases compatible with the existing API, database and normal decision semantics. Document emergency stricter denials. Use minor releases for additive commands and supported migrations, major releases for removals or incompatible behavior. Database versions are independent of release versions. SQLite revision 1 in tests is an internal compatibility fixture. This first published release uses revision 2. It cannot read arbitrary existing exception products.

## Patch one dependency

1. On a maintenance branch update only the intended direct pin in `pyproject.toml`, or select an existing transitive package for refresh. Dependabot proposes reviewed changes for Python, actions, both Docker base images and the isolated Go reference. No automatic merges. Reconcile both locks for every Python change.
2. Using uv 0.13.15, regenerate with hashes. Add `--upgrade-package NAME` to both compile commands for a targeted transitive update. Inspect the entire diff and review new sources before installation.
3. In a fresh environment run the checks below. Version selection, protected runner policy, secrets, backup retention and final promotion are operator responsibilities.

~~~sh
uv pip compile pyproject.toml --python-version 3.12 --generate-hashes --universal -o requirements.txt
uv pip compile pyproject.toml --extra dev --python-version 3.12 --generate-hashes --universal -o requirements-dev.txt
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation .
python -m pip check
ruff check .
ruff format --check .
mypy --strict
bandit -q -r waivers scripts
python -m pytest --cov=waivers --cov-fail-under=80
python -m scripts.verify
~~~

Run [reference replay](benchmark.md) and the disposable [Compose test](operations.md). A Kubernetes library update requires changing the version in the benchmark runner and recomputing results after reviewing the old oracle against the new one. Keep the previous reference report. The Go module is never in the service image. Rebuild both stages with a reviewed digest for base-image patches. Bump package, Dockerfile install version, Compose image tag and CI smoke image together. Publish checksums and retain the previous wheel, image and schema in the customer's trusted registry.

## Maintenance window

Stop the deployment queue. Record release head, inventory version, actor list, service generation, signing pin and last audit sequence. Back up the database to a new file, copy it to independent encrypted storage and separately protect the existing signing key. Test recovery on a different host. Stop the API and keep the original volume untouched until recovery has been rehearsed. Reuse the same Compose project and volume when replacing the image.

~~~sh
docker compose exec -T api waiver-scope backup /state/app.db /state/before-patch.db
docker compose stop api
docker compose build --pull api
docker compose run --rm -T --no-deps api waiver-scope upgrade /state/app.db /state/before-schema.db
docker compose up -d --no-build --wait
docker compose exec -T api waiver-scope info /state/app.db
docker compose exec -T api waiver-scope pin /state/app.db
~~~

Use unique backup names each time. `upgrade` returns the existing revision unchanged on a no-op. For a migration it takes a writer lock, checks integrity, writes and validates a separate backup before the first DDL statement, advances one revision at a time inside a transaction, and invalidates pending proofs. A failed step rolls back. Unknown versions are refused. Add new migrations to `UPGRADES` in numerical order. Preserve `V1` and past steps. Test a prior fixture, a mid-migration failure, a future database, second execution and a fresh install.

Check the pin and generation against the saved values and replay an approved and denied case on staging. Do not run the disposable smoke command on production. For an unchanged schema, roll back by selecting the prior verified image. For a committed schema migration never run the old binary against newer data. Restore the pre-migration backup to **a new volume** with the matching previous release's restore routine. Rotate trust and reconcile post-backup revocations and audit events before reopening writes. A restored database deliberately has no live identities, inventory, approvals or release head. Keep the failed volume for reconciliation. A database restore and a policy rollback are different operations.
