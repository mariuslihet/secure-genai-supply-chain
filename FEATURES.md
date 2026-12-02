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

## AI analysis extensions

AI workspace supports run-to-run comparisons with new and resolved blockers, exact artifact-focused analysis and chat, an inspectable evidence preview and saved snapshots, Markdown analysis/conversation downloads, and saved-response integrity verification against audit-bound content digests. Scope-specific conversation isolation prevents unrelated scan, baseline, or artifact chat turns from entering a new prompt. Older unbound responses are labeled explicitly. CLI and local HTTP endpoints expose each capability.

## Finding review workflow

The Findings workspace adds prioritized evidence-derived queues, persistent ownership and review notes, new/changed/persistent/absent finding comparisons, atomic bulk review updates, and filtered spreadsheet-safe CSV exports. Review identity binds exact artifact bytes and finding state, resets for changed bytes or waiver state, and never changes security gates. Ask AI connects a finding to artifact-scoped chat. CLI/API operations, migration from schema 3, invalid bulk atomicity, audit failures, and carry-forward boundaries have dedicated integration tests.

## AI quality and conversation controls

Question-aware evidence ranking, structured model-generated observations/recommendations/limitations, request-specific source-reference constraints and validation, separate persistent chat conversations, audited answer regeneration, plain-text copy controls, inference/token metadata, and bounded conversation memory extend the AI workspace. Source validation checks reference existence, not the truth of generated claims. Regeneration preserves originals and excludes later conversation turns. Integration tests cover malformed output, invalid citations, sensitive text redaction, conversation isolation, prompt budgets, API/CLI controls, and real structured GPU inference for blocked and passed scans.

## Goal-directed AI analysis

Security, data-quality, release-readiness, and remediation objectives guide model analysis and isolate conversation context. Evidence includes integrity check status, aggregate outcomes, and bounded dataset counts/schema fingerprints. Remediation steps require cited evidence and verification criteria; unsafe execution suggestions receive review warnings and are never executed. Audited answer feedback preserves original response digests and excludes answers marked incorrect from later prompts. Model availability/loading status and an audited warm-up control help local inference readiness. CLI, API, report exports, integration tests, and live GPU tests cover these features.

## Evidence-aware answer review

- Context coverage counts reflect final prompt selection and trimming, with included and omitted artifact/check totals.
- Safe scanner-rule semantics help distinguish static signals from unsupported behavioral claims.
- Answer-specific local-model follow-ups preserve the original scope and audited parent relationship.
- Narrative and structured advice receive execution/deletion review warnings with basic negation handling.
- Flagged or incorrectly rated answers are excluded from ordinary future chat memory; originals remain available for review.
## Finding work management

Manual review deadlines with UTC overdue tracking, bulk keep/set/clear date controls, owner clearing, exact-owner and assignment queues, deadline filters, filtered CSV deadline exports, and paginated per-finding review history extend the Findings page. Updates preserve scan verdicts and append to the existing audit chain. CLI/API equivalents and regression tests cover persistence, validation, atomic failures, unchanged-scan carry-forward, changed-identity isolation, authorization, exports, and history pagination.
## Comparison investigation and exports

Saved scan comparison includes byte/artifact totals, unique changed-path counts, finding-change summaries, root/policy/stage warnings, ambiguity-aware same-content path move candidates, kind/path/digest filters, CSV and escaped Markdown downloads, a CLI compare command, and an AI-workspace handoff preserving the selected scan pair. Comparison remains read-only and does not infer rename intent or remediation from absent findings.
