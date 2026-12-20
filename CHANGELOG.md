# Release history

## 1.0.1

Use this release for pilots. The original tag failed the CLI acceptance step. New generation identifiers start with a letter. The documented CLI uses an explicit argument separator to support all older generation identifiers. The wire format and schema do not change. The gate test reports subprocess diagnostics on failure. Go 1.27 and Kubernetes apimachinery v0.38.0 are used only for the independent reference. The full replay reproduced every classification from v0.34.1.

## 1.0.0

Initial source tag. The offline selector comparison and the authenticated promotion service share the same rule engine. Snapshot format 1, HTTP protocol v1, receipt format 1 and SQLite schema 2 are versioned independently. Database schema 1 is a compatibility fixture for migration tests. No earlier public release is implied.

Updates must record data migrations, compatibility changes, control changes, benchmark differences, and a recovery procedure here. See [maintenance](docs/maintenance.md).
