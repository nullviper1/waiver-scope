# Operating a protected release check

## Install and isolate

One instance supports a single trusted host. Use a dedicated, access-controlled runner per client. Docker group members and the host administrator can read service state. The Compose service listens on loopback, also reachable by containers on its private network. Do not join unrelated workloads. No Kubernetes credentials or internet access are required at runtime. Deny outbound traffic in the surrounding environment. The HTTP protocol assumes local trusted transport. Use a protected host and an authenticated tunnel for remote administration. Never expose the service directly.

~~~sh
docker compose build
docker compose run --rm -T --no-deps api waiver-scope init /state/app.db
docker compose up -d --no-build --wait
docker compose exec -T api waiver-scope info /state/app.db
docker compose exec -T api waiver-scope pin /state/app.db
curl --fail http://127.0.0.1:8791/healthz
~~~

Run `init` once on an empty volume. Save the returned generation and the separate signer public key returned by `pin` in the protected job configuration. The volume holds plain SQLite data, a WAL and the service signing key. Use encrypted host storage, restrictive file ACLs, encrypted backups and out-of-band pin distribution. Protect signing keys from the checkout and from untrusted pull request code.

### Full disposable acceptance test

Install the development dependencies in [benchmark.md](benchmark.md). The following shell session builds a **separate** project, generates disposable client keys and exercises both sides of the decision. It restarts the service and tests backup and restore. Use a fresh Compose project name starting with `waivers-check-`.

~~~sh
export COMPOSE_PROJECT_NAME=waivers-check-trial
export APP_PORT=28791
docker compose build
docker compose run --rm -T --no-deps api waiver-scope init /state/app.db
docker compose up -d --no-build --wait
python -m scripts.smoke
docker compose down
~~~

The volume persists. Destroy only disposable volumes after inspection. `scripts/smoke.py` is an executable integration example. In a real deployment separate the role keys and signing jobs.

## Trust and inputs

The system consumes normalized snapshots from a **trusted** inventory exporter. Use the [versioned contract](snapshot-v1.schema.json) and [sample](../fixtures/approved.json). Never accept a self-asserted `complete` from an untrusted change. Independently reconcile pagination, expected namespaces, current control digests, live exception register, proposed resources, ownership directory and exclusions. Provide the entire relevant population for one audience. If the source is partial, unsupported or unavailable stop the pipeline. A rejected import does not erase the previous valid snapshot. The protected job must require a successful fresh import and its exact reference for this deployment.

- `cluster` is the enrolled audience. `version` strictly increases within tenant and cluster. `captured` is UTC epoch seconds. Use a reliable clock. Fresh means 0–899 seconds old. The high-water clock prevents backwards writes. Repair clock drift before resuming.
- `build` is the SHA-256 of the actual release artifact, supplied independently to the final gate. `policy` hashes the control definition. `evidence` hashes the reviewed compensating-control evidence for one resource. `justification` hashes the approval rationale. Use lowercase hex with no prefix. Keep source documents and personal data out of the register.
- A ticket binds an immutable namespace, exact API version, kind, owner, control, policy digest, lifetime, justification, member cap and nonempty selector. The policy map must resolve each active control. Unknown owner or evidence for a matched object blocks the release. Inert tickets cannot become a new approval. The matching key is namespace, API version, kind, name. For recreation under a reused name bind UID and relevant resource fields into `evidence`.
- Only the [allowlisted namespaced kinds](../waivers/schema.py) and DNS names are supported. The selector implements matchLabels and conjunctive In, NotIn, Exists and DoesNotExist expressions. NotIn matches an absent key. No wildcards, generated policy translations, namespace selectors or arbitrary Kyverno preconditions. Validate the normalization against the customer's actual admission policy before enabling a gate.
- Maximum 4 MiB HTTP body including envelope, 5,000 resources, 100 tickets and 10,000 combined before/after membership edges. Narrow the installation's scope explicitly. Never truncate a population or split overlapping tickets across independent gates.

## Roles and calls

Use an independent protected account per role. Each actor is unique within a tenant, and public keys are unique across the instance. Have each signer generate their own key outside the repository. Only transfer the printed public key to the host administrator.

~~~sh
umask 077
waiver-scope keygen "$HOME/collector.key"
docker compose exec -T api waiver-scope enroll /state/app.db shop ingest collector prod "$PUBLIC_HEX"
waiver-scope call -- shop ingest register "$HOME/collector.key" "$GENERATION" < current.json
~~~

Place `--port 18791` or any other non-default port before the `--` separator. This also accepts legacy generation identifiers starting with a dash.

Repeat enrollment for the other roles. The CLI reads one JSON object on stdin. Read the exact returned `decision` before progressing. `review` can contain a nested block. The SDK signs a 30-second server challenge over service, tenant, actor, generation, operation, nonce, deadline and canonical payload digest. A 45-second single-use random ticket is stored as a hash. The three JSON POST endpoints are `/v1/challenge`, `/v1/exchange` and `/v1/call`. See [request models and SDK](../waivers/service.py). Active identity checks, consumption, application decision, audit and head update run under SQLite writer serialization. Invalid envelopes return 400, refused access 403 and unavailable state 503. A policy denial is a structured response with HTTP 200.

| Operation | Role | Required input and expected effect |
|---|---|---|
| status | any enrolled | `{}` returns latest inventory reference, version, previous head and rollback target |
| register | collector | snapshot → registered reference. Exact retry returns duplicate |
| propose | requester | `reference` of current snapshot → immutable proposal reference |
| review | any enrolled | `proposal` → both snapshots, approval status, union impact and comparison |
| approve | reviewer | `proposal` after inspecting the exact frozen snapshot. Any later inventory requires a new proposal before approval |
| release | operator | `proposal`, current inventory `reference`, `previous` head or null for the first release → receipt and new head |
| rollback | operator | same fields, with the immediately preceding target's proposal and a **fresh** inventory for its build. Re-evaluates against approved and actually released scope |
| confirm | original operator | `reference` of current release. Rechecks approval, participants, current inventory, effective report and time |
| withdraw | admin | `proposal` invalidates further use of the approval, including confirmation |
| revoke | admin | `actor` disables another identity across the tenant. Enroll a new name and new key for rotation |
| audit | admin | `after` sequence defaults to 0, returns up to 100 tenant events excluding audit reads |

A proposal authorizes a reviewed scope across builds. A release checks for growth against both approval and the latest release under that proposal. The review comparison itself describes the approved baseline. A new release can require a stricter decision. Retired tickets must be reapproved for reintroduction through normal release. A rollback can restore earlier scope under the still-active prior approval. The ledger tracks decisions, not actual cluster state. No automatic cluster rollback occurs. If a response is lost, inspect `status` and `audit` before retrying. Do not advance on ambiguous completion.

## Final promotion

Bind the gate to the exact independently known inputs, in a protected step immediately before the deployment command. Block on every nonzero exit, including service downtime or absent output. Never select `--at` for live enforcement. The console accepts `--port` for isolated runners.

~~~sh
waiver-scope gate -- shop prod deploy "$GENERATION" "$SIGNER_PIN" "$HEAD" "$BUILD_SHA" "$INVENTORY_SHA" "$HOME/operator.key"
~~~

The operator key must belong to `deploy` in this example. The gate performs live confirmation and verifies the Ed25519 signature, receipt digest, tenant, cluster, operator, generation, artifact, inventory and validity window. Confirmation ends at the earliest of 60 seconds, ticket expiry or inventory expiry. Re-register and finalize a new revision after timeout. `waiver-scope verify receipt.json "$SIGNER_PIN"` authenticates a historical receipt only. It never confirms a promotion.

Serialize deployment and register changes at the runner. A revocation after confirmation cannot recall an external deployment. Export decision reports and audit pages to the customer's append-only storage. Alert on failed imports, repeated blocks, clock errors, low disk space and backup age. The database grows with releases and events. Set retention and capacity budgets before onboarding. There is no automatic pruning of history.

## Recovery

Use [maintenance](maintenance.md) for verified backups and upgrades. In an outage, freeze release writers. Mount a trusted standalone backup read-only in a fresh installation, then run `waiver-scope restore /state/app.db /backup/app.db` in place of init with a matching schema. Never overwrite the old store. Restore creates a new generation and signing key, invalidates all identities and pending credentials, clears inventory and live heads, and withdraws all proposals. History remains for reconciliation. Use new actor names and new keypairs. Repin after independent verification, reconcile changes since backup, import fresh evidence and obtain a new approval. Historical receipt signatures require the old public pin.
