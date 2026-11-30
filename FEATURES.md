# Requested feature coverage

| # | Feature | Implementation and entry point |
| --- | --- | --- |
| 1 | Filesystem discovery | `engine.inventory`, `scan <root>` |
| 2 | Streaming SHA-256 and BLAKE3 | `hashing.hash_file` |
| 3 | Chunk digest maps | Manifest `chunks`, `--chunk-size` |
| 4 | JSON/YAML AIBOM | `scan --export <manifest.json/yaml>` |
| 5 | Digest-linked lineage | `.aibom.json` parents, `lineage`, dashboard |
| 6 | Dataset fingerprints | `inspectors.dataset`, schema/content digests and disk-backed row fingerprints |
| 7 | Header identification | `inspectors.format_of` inspects binary/archive signatures |
| 8 | Duplicates and differences | Manifest duplicate groups, shared-chunk candidates, `diff <left> <right>` |
| 9 | SQLite state | `Store`, state.sqlite3 |
| 10 | Unique identities | Run UUIDs, `sha256:` artifact IDs |
| 11 | Ed25519/RSA keys | `keygen`, `rotate`, private-key permission enforcement |
| 12 | Manifest signing | `sign`, canonical payloads, local trust verification |
| 13 | Detached bundles | `sign --out`, `verify-signature` |
| 14 | Byte tampering | `verify`, changed chunk offsets, streamed exact `diff` |
| 15 | Config and metadata drift | `differences`, semantic field hashes, provenance comparison |
| 16 | Revocation and expiry | `trust`, `revoke`, expiry and revocation checks |
| 17 | Canonical serialization | `common.canonical`, JSON/YAML normalized manifest signing |
| 18 | Archive auditing | Zip/tar member digests, paths, links, special members, limits |
| 19 | Modification blocker | Signed `gate`, verified staging and `promote` |
| 20 | Signed attestations | `--attestation <path> --key <path>` |
| 21 | Static pickle inspection | `pickletools` opcodes/globals, standalone and archive pickle members |
| 22 | Safetensors integrity | Header/shape/dtype/offset/payload validation |
| 23 | Embedded executables | Magic bytes, scripts, archive members and nested archive findings |
| 24 | Credential patterns | Streamed scans with overlap and redacted diagnostics |
| 25 | Path and symlink guards | `contained`, portable manifest paths, blocked links/junctions |
| 26 | Dataset integrity and anomalies | Empty/malformed/schema/duplicate/window-mean checks |
| 27 | Dependency declarations | Requirements pins and local wheel hashes, structural lockfile checks |
| 28 | License and provenance | Package/release `license`, `source`, `build` rules |
| 29 | Size/type guards | Built-in size rule, configurable allowed-format rules |
| 30 | CLI gate exit codes | `gate`, exit 0/pass, 1/block, 2/error |
| 31 | Declarative policies | JSON/YAML rules and stage overrides |
| 32 | Rule traces | Run `traces`, dashboard gate inspector |
| 33 | Controlled waivers | `waive`, digest/rule/reviewer/justification/expiry records |
| 34 | Waiver expiry | Current-time evaluation, active/expired dashboard statuses |
| 35 | Git hooks | `install-hooks`, pre-commit/pre-push, Git index snapshots |
| 36 | Pipeline stages | Ingest, train, package, release policy evaluation |
| 37 | Append-only audit | SQLite mutation triggers and JSONL event mirror |
| 38 | Hash chain | Previous-entry hashes, `audit-verify`, explicit mirror recovery |
| 39 | Failure diagnostics | Changed files/chunks/config fields, expected/actual hashes, rule reasons |
| 40 | Deterministic verification | `--deterministic`, repeated inventory comparison |
| 41 | Local dashboard and CLI | `serve --root`, bundled assets, loopback-only HTTP |
| 42 | Artifact and lineage explorer | Path/hash/status filters, digest details and parent-child view |
| 43 | Gate and waiver inspector | Trace table, baseline differences, exception forms/history |
| 44 | Actual metrics | Outcome trend, median latency/distribution, per-format findings from SQLite |
| 45 | On-demand scans | CLI `scan`, dashboard scan form and `/api/scan` |
| 46 | Core unit tests | `tests/test_core.py`, real temporary files and crypto |
| 47 | Tamper integration tests | Signed baseline mutation, exit codes, persisted blocked runs, promotion |
| 48 | Persistence integrity tests | Schema version, foreign keys, unique runs, lineage, concurrency, audit tamper |
| 49 | CLI/dashboard contracts | `tests/test_contracts.py`, subprocess CLI and live HTTP endpoints |
| 50 | Reproducible tests and demo | `.\run.ps1 -Demo`, temporary sample generator, signed tamper cycle, dashboard |

The README documents inspection budgets, anomaly thresholds, the trust model, and recovery behavior.

## Dashboard additions

The dashboard now includes a monochrome layout with a text-only name, a shared run selector, searchable history, readable artifact properties and drift summaries, and AIBOM/report downloads. The run comparison page compares stored inventories, including scans with different chunk sizes. Governance pages expose paginated audit records, chain verification, and signing-key expiry/revocation metadata. Python API tests and Node.js tests cover these additions through `.\run.ps1 -Test`.

Five additional controls provide CSV inventory downloads, artifact sorting by path/size/format, format filtering combined with search/status, full-hash clipboard copying, and local page links that restore the selected page and run. CSV files use UTF-8, quote special characters, and prefix spreadsheet-formula filenames with an apostrophe. Local links refer to the same workspace and its recorded run IDs.

The Tests page adds suite execution, live progress, saved SQLite test history, per-case failure diagnostics, and failed-only reruns. Integration coverage in `tests/test_test_runner.py` launches real pytest and Node test subprocesses against fresh temporary projects, verifies exact rerun selection, checks timeouts/shutdown, exercises the HTTP API, and confirms schema migration and concurrent-run blocking.

## Verification and delivery additions

The AI workspace adds local model-generated scan analysis, regeneration, and scan-specific chat with persisted history. Each request uses a fresh sampling seed and bounded scan metadata. AI analyses appear in downloaded JSON reports with model, source timestamp, evidence digest, and generation metadata. Ollama and llama.cpp loopback providers are supported, with explicit provider errors instead of substitute answers. CLI commands provide analysis, chat, and model readiness. Integration tests cover provider requests, isolation, redaction, persistence, API security, and failure handling; an opt-in live test exercises actual local model inference.

Saved scans export SARIF 2.1.0 and JUnit XML, and saved test runs export JUnit/JSON evidence. The Policy lab previews rules against recorded inventories with audited policy digests and source timestamps. Health checks inspect local runtimes, SQLite, and audit integrity. CLI commands expose all of these operations.

Three GitHub Actions workflows cover the cross-platform test matrix, security analysis, and manually gated draft package releases. Build verification checks archive paths, wheel RECORD hashes, dashboard assets, command entry points, and metadata versions. Installed-wheel smoke tests exercise the app outside the source checkout. Workflow actions use immutable commit pins. Reports, policy previews, package corruption, release inputs, and workflow contracts have dedicated regression tests.
