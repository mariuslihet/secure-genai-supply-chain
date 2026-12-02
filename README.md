# secure-genai-supply-chain

A local Python toolkit for AI artifact inventories, streamed SHA-256 and BLAKE3 digests, signed AIBOMs, static security inspection, policy gates, SQLite history, and a loopback dashboard. Runtime code uses local files and loopback HTTP. Dashboard assets are bundled and use system fonts.

## Setup and local development

Use Python 3.12+, Node.js for dashboard tests, and Git for hook integration. Run the commands from the project directory. All paths are relative to that directory and can be replaced with your own locations.

Create a virtual environment.

```sh
python -m venv .venv
```

Activate it in your shell. In PowerShell use the following command.

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux or macOS use the following command.

```sh
. .venv/bin/activate
```

With the environment activated, install the pinned dependencies and run the tests.

```sh
python -m pip install -r requirements.lock
python -m pytest -q
node --test tests/dashboard.test.mjs
```

Start the dashboard for your artifact directory.

```sh
python -m sgsc --state ./state serve --root ./artifacts
```

Run the automated tests with the PowerShell helper.

```powershell
.\run.ps1 -Test
```

The PowerShell setup command is `.\run.ps1 -Setup`. Setup downloads the versions in `requirements.lock`. Dashboard logic tests use Node.js and its built-in test runner. Once dependencies are installed, scans, tests, and the dashboard operate offline. An offline installation can use a previously prepared wheel directory with `python -m pip install --no-index --find-links <wheel-directory> -r requirements.lock`. `python -m pip install -e .` additionally installs the `sgsc` executable. The commands below use `python -m sgsc` with the virtual environment activated.

## Scan and sign your files

Keep state, baseline manifests, signatures, and attestations outside the artifact directory. The tool rejects state inside the scan root to prevent recursive state ingestion. The `.git` directory is excluded. Every other regular file is inventoried, including hidden files. Symlinks and Windows junctions are recorded as blocking findings and are never followed during inventory.

Use `./artifacts` for your artifact directory and `./state` for verification state, or substitute your preferred paths. These directories must remain separate.

```sh
python -m sgsc --state ./state scan ./artifacts --export ./state/baseline.json --deterministic
python -m sgsc --state ./state keygen
# Use the returned private_key path in the following command.
python -m sgsc --state ./state sign ./state/baseline.json --key "<private-key-path>" --out ./state/baseline.sig.json
python -m sgsc --state ./state --output-format table gate ./artifacts --stage release --manifest ./state/baseline.json --signature ./state/baseline.sig.json
python -m sgsc --state ./state serve --root ./artifacts --manifest ./state/baseline.json --signature ./state/baseline.sig.json
```

Exit status `0` means the operation succeeded and its gate passed. Status `1` means a recorded gate or integrity check blocked. Status `2` means invalid input or an operational error. Scan commands persist blocked outcomes as well as passed outcomes. `--output-format json` is the default. Global options precede the subcommand. Run `python -m sgsc --help` for command discovery.

Use `verify` for explicit signed verification. Both `--manifest` and `--signature` are required. `gate` can evaluate an unsigned ingest/train inventory. Package and release stages always require a trusted signed baseline. Release checks reject added and missing files, raw-byte changes, and provenance changes. JSON/YAML signing canonicalizes the manifest representation. Model configuration files retain exact signed byte integrity, and their diagnostics independently show whether parsed values changed. Reformatting a config therefore reports a byte change with unchanged semantic fields.

## Provenance and lineage

Place `.aibom.json` in the artifact root. Set global defaults and path-specific overrides. The file itself is inventoried and signed. Actual licenses and source references must be supplied by the artifact owner.

```json
{
  "defaults": {
    "license": "Apache-2.0",
    "source": "local:training-run-2026-11-29",
    "build": {"tool": "my-training-pipeline", "revision": "record-the-real-revision"}
  },
  "artifacts": {
    "adapter.safetensors": {
      "parents": ["replace-with-the-real-64-character-base-sha256"]
    }
  }
}
```

Parent references must be lowercase SHA-256 digests. Cycles and self-reference fail inventory construction. External ancestors can be referenced by digest. `lineage --digest <sha256>` walks recorded ancestors across runs. Artifact IDs use `sha256:<digest>`, and each scan/verification has a distinct UUID.

## Policies and exceptions

Policies accept JSON or YAML. `policies/strict.yaml` provides a strict policy configuration. Global `rules` apply at every stage. Rules under `stages.ingest`, `stages.train`, `stages.package`, and `stages.release` apply to that stage. Custom rules support `max`, `min`, `equals`, `in`, `present`, and `no_finding` operations over dotted artifact fields. Use `severity: warning` for advisory findings. A custom rule with an existing ID replaces that rule, except protected integrity rules.

```yaml
rules:
  - id: artifact_size
    field: size
    op: max
    value: 1073741824
    severity: error
stages:
  train:
    - id: training_formats
      field: format
      op: in
      value: [json, jsonl, csv, parquet, safetensors]
      severity: error
```

Every evaluated artifact/rule pair records input, severity, outcome, reason, and any waiver ID. Rule failures block on `error` severity. Built-in rules cover static findings, file size, and provenance completeness. Empty inventories block.

```sh
python -m sgsc --state ./state waive --digest "<artifact-sha256>" --rule executable --approver "<reviewer>" --justification "<review-reason>" --expires "<future-ISO-8601-timestamp>"
```

Waivers bind an exact digest and rule ID. Every evaluation checks expiry against the current UTC time. Signature, baseline, inventory, path escape, symlink, archive escape, and audit checks cannot be waived. The dashboard displays both active and expired waivers and supports recording justified exceptions.

## Keys, attestations, and promotion

`keygen --algorithm ed25519` is the default. `keygen --algorithm rsa` generates a 3072-bit RSA key using PSS/SHA-256 signatures. Private keys are owner-only on POSIX. On Windows the application removes inherited ACLs and verifies that only the current user, SYSTEM, and Administrators can access the file. Existing private keys undergo the same permission checks before signing. Generated keys are unencrypted local PKCS#8 PEM files protected by these filesystem permissions.

`trust <public.pem> --expires <timestamp>` imports a trusted public key. `revoke <fingerprint>` permanently revokes it. `rotate <fingerprint>` creates a fresh key and revokes the old key. Revoked keys cannot be re-trusted. Both expiry and revocation are enforced during signature verification.

Add `--attestation <path> --key <private-key>` to a scan or gate to export a signed record containing timestamps, verification key, policy/manifest digests, artifact hashes, status, and rule traces. Use `verify-signature <payload> <bundle>` to verify detached payloads. An attestation stores its payload and signature in separate members of one JSON envelope.

`promote <root> <new-destination> --manifest <baseline> --signature <bundle> [--policy <policy>]` verifies the release gate, copies files into a temporary staging directory, rehashes copied bytes, verifies the staged inventory, and renames the staging directory to the new destination. Existing destinations are rejected. A changed source or staged file blocks publication.

## Git integration

`install-hooks <repo> --manifest <baseline> --signature <bundle> [--policy <policy>]` installs executable pre-commit and pre-push hooks. Existing hook files are preserved by refusing to overwrite them. Hooks export the Git index into a temporary directory and verify those exact staged bytes. Both hooks evaluate the index. For a release branch, run the release gate on the exact checkout being packaged as well. Baselines should describe tracked artifact files in that index. Private keys are unnecessary for hook verification.

## Inspection boundaries

Hashes stream raw files using configurable chunks (`--chunk-size` bytes, default 1 MiB). Chunk changes report index, offset, and length. With both file versions available, `diff <left> <right>` streams exact differing byte ranges. It retains up to 1,000 ranges and indicates truncation. Near-duplicate candidates share at least half their chunks. Lower chunk sizes improve sensitivity for small files.

CSV, JSONL, and Parquet inspection computes structural schema fingerprints, ordered content hashes, disk-backed row duplicate counts, numeric summaries, and means over 100-row windows. Duplicate ratios above 50% for datasets of at least 10 rows and numeric mean shifts above five times the previous window magnitude produce findings. These are explicit heuristics that can be adjusted with policies and waivers. Row fingerprints feed the ordered content digest and on-disk duplicate counter. Raw dataset rows and matched credentials are excluded from scan records. Config fields are persisted as per-field hashes.

Pickle streams are parsed with `pickletools` and never deserialized. Object construction, callable references, extensions, and persistent ID opcodes are flagged. Stack-global names are best-effort static references. Safetensors checks cover header limits, duplicate names, supported dtype widths, shapes, offsets, overlap, gaps, and total payload length. Unknown tensor dtypes fail inspection. No model inference or training framework is loaded.

Zip and tar members are audited without extraction. Paths, links, device members, duplicate member paths, digests, nested archives, scripts, and pickle members are inspected. Nested archives block and require separate inventory. Archive inspection has a total 32 MiB decompression budget and 10,000-member limit. Pickle and config inspection have 32 MiB budgets. Safetensors headers have a 16 MiB limit. Exceeding limits records blocking findings. Credential detection uses bounded pattern scanning with overlap and retains positions and pattern names. It is heuristic.

Requirements files are checked for exact pins and SHA-256 syntax. Where hashes are supplied, matching local wheels must be present and their digests must match. Pipfile, Poetry, and uv lockfiles receive structural pin checks. Local distributions referenced by Poetry and uv hashes are checked when present. This verifies locally available declarations and distributions without registry access during scans.

## Audit storage and recovery

SQLite stores schema version, runs, artifacts, lineage, trust records, waivers, and an append-only audit table. Audit entries include previous-entry hashes. SQLite triggers reject audit updates and deletion through normal SQL. Cross-process locks serialize writes and JSONL export. Read APIs query SQLite directly.

Each mutation verifies the existing SQLite audit chain and its JSONL mirror. A committed SQLite change is followed by a flushed, synced JSONL append. A process crash between these operations can leave the mirror stale and causes subsequent mutations to fail closed. Inspect the database and log, then run `audit-repair` to explicitly regenerate the JSONL mirror from a valid database chain using atomic replacement. Repair itself records an event. A corrupted database chain cannot be repaired this way. `audit-verify` checks both copies.

The chain makes changes detectable relative to retained state. A filesystem administrator can replace the entire database, log, and trust store. Preserve signed attestations or external copies when independent historical evidence is required.

## Dashboard

The server binds `127.0.0.1` and permits scan roots only inside the directory approved by `serve --root`. It uses bundled HTML/CSS/JavaScript, host validation, a strict content security policy, same-origin checks, and a session token for mutations. The black-and-white interface uses a text-only name, keyboard focus management, responsive layouts, and twelve views. These cover scan history, filtered artifact details, policy gates, finding reviews, policy previews, AI analysis and chat, run comparison, lineage, tests, waivers, audit events, and signing-key trust status. Outcome charts, latency distributions, and format findings come from actual database rows. An empty database starts with empty views.

Choose a run from the selector to inspect its artifacts and download its AIBOM or full report. The comparison page checks two stored inventories without rescanning disk. It shows added, removed, modified, and metadata changes. Different chunk sizes are identified explicitly and their offsets are omitted. The audit page paginates actual events and can reverify the chain. The trust-store view displays fingerprints and active, expired, or revoked status.

The local API additionally exposes `GET /api/compare?baseline=<run-id>&current=<run-id>`, `GET /api/runs/<run-id>/manifest`, `GET /api/runs/<run-id>/report`, `GET /api/audit/events?limit=25&offset=0`, and `GET /api/keys`. Audit page sizes are bounded to 1–200 events. Download responses use generated filenames. The key endpoint returns metadata only.

## Reports, policy previews, and health checks

Saved scans can be exported as SARIF 2.1.0 or JUnit XML from the dashboard or CLI. SARIF includes failing/advisory rules, artifact URIs, stable fingerprints, and accepted waiver suppressions. JUnit records blocking checks as failures and waived/advisory checks as skipped cases. Test-run JUnit exports include runner errors and interrupted/incomplete status, alongside individual case diagnostics.

```sh
python -m sgsc --state ./state report <scan-run-id> --format sarif --out ./reports/scan.sarif
python -m sgsc --state ./state report <scan-run-id> --format junit --out ./reports/scan.xml
python -m sgsc --state ./state test-report <test-run-id> --out ./reports/tests.xml
python -m sgsc --state ./state doctor --require-tests
python -m sgsc --state ./state policy-preview <scan-run-id> --policy policies/strict.yaml --stage release
```

The Policy lab evaluates a JSON policy against the selected run's saved inventory. It records the policy digest, source timestamp, current applicable waivers, and preview outcome in the audit log. Preview results preserve the original scan evidence. Run a fresh signed gate to verify files and signatures at the current time.

Environment checks inspect the Python version, required modules, SQLite structure/foreign keys, audit integrity, and test/runtime availability. `doctor` exits nonzero for required failures. `--require-tests` makes unavailable test runtimes blocking. The Audit log page provides the same health check interactively.

The report endpoints are `GET /api/runs/<id>/sarif`, `GET /api/runs/<id>/junit`, `GET /api/tests/<id>/junit`, and `GET /api/tests/<id>/report`. Health is exposed at `GET /api/health`. `POST /api/policy-preview` accepts `run`, a `policy` object, and an optional `stage`, with the existing local request-token protection.

## Finding triage and review

Open **Findings** for a saved scan to see failed and waived checks in priority order. P0 contains blocking protected integrity checks, P1 other blockers, P2 advisory checks, and P3 waived findings. Filter by finding state or review status, and search paths, rules, digests, reasons, owners, or notes. Counts describe the full saved scan; the table and CSV reflect active filters.

Select a baseline to classify current findings as new, changed, or persistent and list checks absent from the current scan. A changed artifact digest, severity, or finding state counts as changed. Different roots, policies, and pipeline stages are identified. An absent check may reflect a changed policy or scope and is not proof that the underlying issue was fixed.

Assign an owner and review note, then set selected findings to **Open**, **In progress**, or **Reviewed**. Up to 50 findings can be updated atomically. Blank owner/note fields in the dashboard preserve existing values. CLI/API callers can explicitly send empty strings to clear them. Review data persists in SQLite and each update enters the audit chain. Review status never changes scan evidence, waivers, or gate verdicts.

A review carries forward only when root, path, artifact SHA-256, policy digest, rule, severity, and finding state remain identical. Changed bytes, policies, or waiver states start with an open review. Checks without an artifact digest are bound to one scan. **Ask AI** prefills a scan-grounded question and selects the relevant artifact; you choose when to submit it.

**Download findings CSV** exports filtered rows with scan/baseline IDs, recorded verdict, finding fingerprint, priority, rule, digest, review status, owner, note, and reason. Spreadsheet formula prefixes are escaped in text cells.

```sh
python -m sgsc --state ./state findings <scan-run-id> --baseline <baseline-run-id>
python -m sgsc --state ./state findings <scan-run-id> --review open --finding-state blocking
python -m sgsc --state ./state findings <scan-run-id> --search "owner-or-path" --csv ./reports/findings.csv
python -m sgsc --state ./state review-findings <scan-run-id> --finding <fingerprint> --status in_progress --owner "Reviewer" --note "Source review started"
```

The API exposes `GET /api/findings?run=<id>&baseline=<id>&state=blocking&review=open&q=<search>`, `GET /api/findings.csv` with the same filters, and token-protected `POST /api/findings/review` with `run`, a `findings` array of fingerprints, `status`, and optional `owner`/`note`. Unknown findings, duplicate fingerprints, invalid states, and oversized updates are rejected before any review is changed. Owner and note limits are 80 and 2,000 characters.

## Local AI analysis and chat

The AI workspace uses an actual local language model to interpret the selected scan and answer follow-up questions. Each Generate fresh analysis or Send question action performs a new inference request with a fresh sampling seed and temperature 0.75. Wording can vary; identical evidence can still support the same conclusions. The recorded security verdict remains authoritative. Model-generated advice can be incorrect and requires review.

On Windows, start the installed local runtime with the following command. The first installation downloads the official Ollama runtime and a quantized Qwen 3B model, verifies SHA-256 checksums, and imports the model. The runtime binds loopback and disables Ollama cloud features. NVIDIA GPUs are discovered automatically. The 4 GB RTX A500 was used for local verification.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start_ai.ps1 -Install
python -m sgsc ai-status
```

Subsequent starts use `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start_ai.ps1`. This applies only to that helper process and does not change the system execution policy. On other platforms, install [Ollama](https://ollama.com/download), import or pull your chosen model, and set `SGSC_AI_MODEL` to its exact name before starting the dashboard. The default is `qwen2.5-3b-instruct` at `http://127.0.0.1:11434`. Provider settings come from the server environment: `SGSC_AI_PROVIDER=ollama` or `llamacpp`, `SGSC_AI_URL` for the loopback origin, and `SGSC_AI_MODEL` for the model. The llama.cpp provider uses its `/v1/chat/completions` endpoint and defaults to port 8081. Remote AI origins are rejected.

Start the dashboard normally, select a scan, and open **AI workspace**. Generate an analysis, ask follow-up questions, or regenerate an analysis. Each scan keeps its own saved conversation. The Download report JSON includes saved AI analyses alongside the unchanged scan evidence. The CLI provides the same analysis and chat actions.

```sh
python -m sgsc --state ./state analyze <scan-run-id>
python -m sgsc --state ./state chat <scan-run-id> "Which findings should I address first?"
```

The model receives bounded, redacted metadata: scan ID and timestamp, verdict, formats, artifact paths/digests/sizes, finding codes, and failed rule IDs. Raw files, matched credentials, dataset rows, configuration values, and the absolute scan root are excluded. Large inventories are explicitly marked as truncated. Filenames and conversation text are treated as untrusted evidence. The model has no tools and cannot execute commands, modify files, or change gates. Answers render as plain text. A missing model, empty output, or provider error produces an explicit error and saves no substitute answer.

AI responses persist in SQLite with the scan ID, model/provider, sampling seed, source timestamp, evidence digest, and generation finish reason. Generation records enter the audit chain. APIs are `GET /api/ai/status`, `GET /api/runs/<id>/ai`, `POST /api/ai/analyze` with `{"run":"<id>"}`, and `POST /api/ai/chat` with `{"run":"<id>","question":"..."}`. POST endpoints require the existing local request token and same-origin checks. Generation is serialized per server and has a 180-second request timeout. Chat includes the last four turns from the selected scan.

AI analysis also supports a comparison baseline and an exact artifact focus. Select these in AI workspace before generating or asking questions. Comparisons include added, removed, modified, and provenance changes plus newly blocking and resolved checks. Comparisons across different roots are explicitly identified. Artifact-focused requests include that artifact and global scan checks; the recorded verdict still describes the whole scan. Chat histories are isolated by scan, comparison baseline, and artifact focus.

**Inspect model evidence** displays the redacted scan JSON used for the selected scope. Each newly generated response additionally stores its exact evidence snapshot. **Verify saved response** checks the response and evidence digest against the audit chain. Responses created before content binding are explicitly identified as older, unbound records. This verifies saved record integrity; it does not reverify current files or establish the correctness of AI advice.

**Download AI report** exports analyses and conversations as Markdown with scan, model, source timestamp, scope, and evidence digest. Generated HTML and Markdown control syntax are escaped in exports. These operations are also available through the CLI:

```sh
python -m sgsc --state ./state analyze <current-run-id> --baseline <baseline-run-id>
python -m sgsc --state ./state analyze <scan-run-id> --artifact "weights.bin"
python -m sgsc --state ./state chat <scan-run-id> "What should I inspect?" --artifact "weights.bin"
python -m sgsc --state ./state ai-evidence <scan-run-id> --baseline <baseline-run-id>
python -m sgsc --state ./state ai-verify <scan-run-id> <response-id>
python -m sgsc --state ./state ai-report <scan-run-id> --out ./reports/ai.md
```

AI POST requests accept optional `baseline` and `artifact` fields. Evidence is exposed at `GET /api/runs/<id>/ai/evidence?baseline=<id>&artifact=<path>`, Markdown at `GET /api/runs/<id>/ai/report.md`, and saved-response verification at `GET /api/ai/verify?run=<id>&response=<id>`. A comparison baseline must be a different saved scan, and an artifact focus must exactly match a path in the current inventory. No path supplied to these endpoints is opened on disk.

Automated integration tests exercise the provider protocol, scan isolation, fresh requests, persisted reports, bounded/redacted evidence, errors, and API protection without downloading model weights in CI. To additionally test real local model inference, start the model server and run:

```powershell
$env:SGSC_LIVE_AI = "1"
python -m pytest -q tests/test_ai.py
Remove-Item Env:SGSC_LIVE_AI
```

The provider protocol follows the official [Ollama chat API](https://docs.ollama.com/api/chat). Local model weights are stored under the ignored `.local-ai` directory and excluded from distributions.

### Evidence-aware answers and conversation controls

Chat now prioritizes saved artifacts and failed checks whose paths or rule names match the current question. This lets a question bring relevant artifacts into the bounded prompt even when they fall outside the default inventory window. An explicit artifact focus still limits the scope. Evidence previews use the draft question, while each saved response retains its exact evidence snapshot.

**Structured answers with source references** is enabled in the dashboard and applies to both analyses and chat. The local model generates observations, recommendations, and evidence limitations in a schema-constrained response. Source IDs refer to the scan summary (`S0`), selected artifacts (`A1`, etc.), failed checks (`F1`, etc.), or comparison (`C1`). The provider schema restricts references to sources actually present in that request, and the server independently validates the output. Invalid structure or references produce an explicit error and save no substitute answer. Turn the option off for narrative responses.

Source-reference validation proves that a cited source exists, not that the model's interpretation is correct. Newly generated structured observations also receive heuristic review warnings for unsupported malicious-behavior language, conflicting referenced byte sizes, or a contradictory scan verdict. These warnings preserve the model's text, appear in Markdown exports alongside referenced evidence, are not a complete fact checker, and can require human interpretation. The interface separates observations from recommendations, displays referenced evidence, and continues to require review of AI advice. Narrative answers also show missing or unknown source references when applicable.

Use **New conversation** to start a separate chat within the selected scan, baseline, and artifact scope. Previous conversations remain available in the selector and are preserved in SQLite and the audit history. Selecting a conversation does not merge its turns with another. The browser remembers the selected conversation locally; the server validates conversation UUIDs. No previous conversation is deleted.

**Regenerate answer** makes another model request using the saved question, scope, conversation, and response format. It preserves the original response and records the relationship. Regeneration uses only chat turns that preceded the original response, and refuses responses whose audited content has been modified. **Copy answer** copies the generated answer as plain text.

Response cards show elapsed inference time and provider-reported token counts when available. Saved records also include a prompt digest and the number of prior turns retained. Prompts are bounded to 16,000 UTF-8 bytes: older chat turns are removed first, then lower-ranked evidence is trimmed and marked as truncated. These are byte budgets, not exact tokenizer counts.

```sh
python -m sgsc --state ./state analyze <scan-run-id> --structured
python -m sgsc --state ./state chat <scan-run-id> "Which checks failed?" --structured --conversation <conversation-uuid>
python -m sgsc --state ./state ai-regenerate <scan-run-id> <response-id>
```

AI generation endpoints accept optional `structured` (boolean) and `conversation` (`default` or a UUID) fields. `POST /api/ai/regenerate` accepts `run` and `response` IDs under the existing token/origin checks. Evidence previews accept an optional `q` query parameter. Existing API clients retain narrative mode unless they request structured output. Structured generation follows the official [Ollama structured-output protocol](https://docs.ollama.com/capabilities/structured-outputs) and [llama.cpp server response-format protocol](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md).

### Analysis objectives, remediation, and feedback

Choose **Security triage**, **Data quality**, **Release readiness**, or **Remediation plan** in AI workspace. The objective changes the model's task and evidence prioritization. Data-quality analysis prioritizes dataset artifacts and checks. Release-readiness analysis includes recorded signature, baseline, determinism, policy, and stage evidence; it does not convert an ingest result into release approval. Histories and browser conversation selections are isolated by objective as well as scan, baseline, and artifact.

AI evidence now includes aggregate check outcomes, explicit checked/not-checked integrity results, public signing-key/policy fingerprints, and bounded dataset row counts, duplicate counts, and schema hashes. Raw dataset rows, numeric column values, configuration values, and matched credentials remain excluded. Comparisons identify differing pipeline stages and policy digests. Source `I1` points to integrity evidence.

**Remediation plan** requires structured output. Each model-generated step must cite supplied evidence and include a verification criterion. The interface displays it as a future check, not an attested result. Plans are advisory: the application does not run commands, execute artifacts, modify files, or change gate verdicts. Heuristic review warnings also flag suggestions to run a flagged script or deserialize an untrusted artifact. Review all proposed actions and verification steps before using them.

Expand **Answer feedback** to mark a response Helpful, Needs review, or Incorrect and add an optional note. Feedback is an append-only audited event; it does not rewrite the original response or invalidate its content digest. The latest rating is displayed. Responses marked Incorrect are excluded from future conversation memory; Needs review remains visible without automatically excluding it. Changing a rating changes future context selection. This is feedback-aware context, not model training, and notes are not sent to the model. Feedback appears in AI Markdown reports and scan JSON exports when present.

The model status now distinguishes installed/available models from models loaded in memory, and shows provider-reported model VRAM usage when available. **Warm model** preloads an installed Ollama model with an empty prompt and a requested ten-minute keep-alive. It does not create an assistant answer or download weights. The llama.cpp provider reports its already-loaded model instead. Warm-up is serialized with inference and records an audit event. It can consume GPU memory and does not guarantee a particular response time.

```sh
python -m sgsc --state ./state analyze <scan-run-id> --structured --objective remediation
python -m sgsc --state ./state chat <scan-run-id> "Assess dataset quality" --structured --objective data_quality
python -m sgsc --state ./state ai-evidence <scan-run-id> --objective release_readiness --question "Are signatures checked?"
python -m sgsc --state ./state ai-feedback <scan-run-id> <response-id> --rating incorrect --note "Unsupported interpretation"
python -m sgsc --state ./state ai-warmup
```

Generation endpoints accept `objective` with the four fixed values above. `GET /api/runs/<id>/ai/feedback` returns the latest ratings. Token-protected `POST /api/ai/feedback` accepts `run`, `response`, `rating`, and optional `note` (at most 1,000 characters). `POST /api/ai/warmup` accepts an empty JSON object. Warm-up and running-model status use the official [Ollama generation](https://docs.ollama.com/api/generate) and [running-model](https://docs.ollama.com/api/ps) APIs. No schema migration is required for feedback because it uses the existing append-only audit log.

## CI/CD workflows

Three GitHub Actions workflows support the repository's existing GitHub remote.

| Workflow | Checks and outputs |
| --- | --- |
| [Cross-platform CI](.github/workflows/ci.yml) | Python 3.12/3.13 on Linux, Windows, and macOS, Node 22/24 dashboard tests, JUnit/coverage artifacts, signed tamper and recovery checks, and verified distribution builds. |
| [Security analysis](.github/workflows/security.yml) | Python/JavaScript CodeQL analysis plus dedicated cryptography, archive, audit, and tamper regression checks. Runs on pull requests, main/master pushes, manual dispatch, and a weekly schedule. |
| [Gated package release](.github/workflows/release.yml) | Manual dispatch for an existing version tag. Validates the tag against package metadata, runs the reusable CI workflow, and optionally creates a draft GitHub release containing verified packages and checksums. |

CI enforces an 80% combined line/branch coverage threshold. Jobs retain test evidence for 14 days. Package builds run after both the Python matrix and dashboard jobs pass. Verification checks every wheel RECORD hash, archive member paths, package resources, CLI entry point, and package versions, then writes SHA-256 checksums. An installed-wheel smoke test runs the CLI, scanner, health checks, and local dashboard from a temporary directory outside the checkout.

All external actions are pinned to exact commits. Checkout credentials are not persisted. Workflow tokens default to read-only repository contents. CodeQL receives code-scanning write access, and only the optional draft-release job receives release write access. CodeQL requires repository code-scanning support. Release inputs enter shell steps through environment variables. The `publish` input defaults to false. A draft release is created only after an operator explicitly selects it and all gates pass.

Local equivalents for the main checks are below. The build and coverage tools are pinned in `requirements.lock`.

```sh
python -m pytest -q --cov=sgsc --cov-branch --cov-report=term-missing --cov-fail-under=80
node --test tests/dashboard.test.mjs
python -m build --no-isolation
python scripts/verify_dist.py dist --version 0.1.0
```

Run `python scripts/smoke_install.py <built-wheel-path>` to exercise a built wheel. `scripts/release_check.py <version-tag>` validates release metadata. GitHub's hosted operating-system matrix and CodeQL require execution on GitHub after the workflow files are pushed. Local workflow validation uses the official [Actionlint tool](https://github.com/rhysd/actionlint). Action configuration follows the official [GitHub Actions repositories](https://github.com/actions) and [CodeQL action documentation](https://github.com/github/codeql-action).

## Evidence coverage and answer follow-ups

Each new answer records how many artifacts and failed checks from the selected scope reached the model, including omissions after prompt trimming. The dashboard and Markdown export show these counts. This measures context coverage, not model accuracy or how much the scanner inspected. Selected failed checks include bounded explanations of scanner semantics; raw source, credential matches, and dataset rows remain excluded.

Open **Ask about this answer** under an analysis or chat response to request a fresh model assessment of that specific answer. The server preserves its scan, baseline, artifact, objective, structured mode, and conversation. It supplies the saved answer as unverified text and excludes later conversation turns. Follow-ups require an intact, audit-bound response and reject answers marked incorrect. Originals remain unchanged, and each reply records its parent ID. Regeneration preserves this relationship.

```sh
python -m sgsc --state ./state ai-followup <scan-run-id> <response-id> "Which claims are supported by scan evidence?"
```

Token-protected `POST /api/ai/followup` accepts exactly `run`, `response`, and `question`. Questions have the same 2,000-character limit as chat. Both narrative and structured output now receive heuristic review warnings for execution and deletion advice and for wording that confuses omitted prompt evidence with missing scanner inspection. Simple negated advice such as “do not run the script” is handled separately. Answers with review warnings are excluded from ordinary future chat memory; explicit follow-ups can still examine them. Incorrect feedback continues to block their use. These checks do not prove an answer correct, cover every wording or language, or execute remediation.

## Finding deadlines, assignment, and history

The Findings page supports exact, case-insensitive owner filtering, assigned/unassigned queues, and deadline filters. Bulk review updates can keep, set, or clear a due date and clear an owner. Due dates are calendar dates in `YYYY-MM-DD` form; an unfinished review becomes overdue after the due date ends in UTC. Reviewed findings have a completed review task even if their recorded deadline is past. Review completion does not change the security verdict. Deadlines are manual work tracking, with no background notifications.

Expand **Inspect finding → Review history** to see paginated, newest-first audit entries with status, owner, note, deadline, and source scan. An unchanged artifact finding retains its identity and history across scans of the same root and policy. Changed bytes or policy create a new identity; run-level findings remain specific to their scan. History requires a valid audit chain and an exact finding from the selected scan. CSV exports use the active filters and include deadline state and due date.

```sh
python -m sgsc --state ./state review-findings <scan-run-id> --finding <fingerprint> --status in_progress --owner "Reviewer" --due 2027-01-15
python -m sgsc --state ./state findings <scan-run-id> --assignment unassigned --due overdue
python -m sgsc --state ./state findings <scan-run-id> --owner "Reviewer" --csv ./reports/assigned.csv
python -m sgsc --state ./state finding-history <scan-run-id> <fingerprint> --limit 25 --offset 0
```

`GET /api/findings` and `/api/findings.csv` additionally accept `owner`, `assignment` (`all`, `assigned`, `unassigned`), and `due` (`all`, `overdue`, `scheduled`, `none`, `completed`). The existing token-protected `POST /api/findings/review` accepts optional `due`: omit it to preserve the date, supply a valid date to set it, or an empty string to clear it. An empty `owner` clears assignment. `GET /api/findings/history` requires `run` and `finding`, with optional `limit` (1–200) and `offset`. Existing schema version 4 records continue working without migration.

## Comparison reports and investigation

Run comparison now includes artifact/byte totals, unique changed and unchanged path counts, recorded finding changes, and warnings for different roots, policies, or stages. An absent finding does not prove remediation. These are comparisons of saved snapshots, with no reread of current artifact files or new signature verification.

Filter change records by kind or search paths and SHA-256 digests, then download the matching CSV or Markdown report. Inventory and finding totals describe the full comparison; visible move candidates follow the active filters. CSV/Markdown exports include paths, digests and sizes but omit raw provenance values. The existing JSON comparison and detailed dashboard metadata views retain provenance differences. CSV text is escaped for spreadsheet formulas, and Markdown escapes artifact-supplied markup.

Same-content path move candidates require one occurrence of the SHA-256 in each full inventory, a missing old path, an added new path, and the same root. Duplicate-content ambiguity and different roots suppress candidates. This establishes matching recorded bytes, not rename intent, and preserves the original added/missing records.

**Ask AI about this comparison** opens the current scan with the selected baseline and a prepared question. You can edit and submit it for fresh local-model analysis; clicking the handoff does not start inference. Comparing a scan with itself remains supported, with the AI comparison handoff disabled.

```sh
python -m sgsc --state ./state compare <baseline-run-id> <current-run-id>
python -m sgsc --state ./state compare <baseline-run-id> <current-run-id> --kind modified --search weights --csv ./reports/changes.csv
python -m sgsc --state ./state compare <baseline-run-id> <current-run-id> --markdown ./reports/comparison.md
```

`GET /api/compare`, `/api/compare.csv`, and `/api/compare.md` require one `baseline` and one `current`. Optional `kind` is `all`, `added`, `missing`, `modified`, or `metadata`; optional `q` searches paths/digests and is limited to 200 characters. Reports are read-only and use the selected filters. No schema migration or new dependency is required.

## Test reliability and focused regression checks

Pytest rejects unknown configuration options and unregistered markers and reports the ten slowest tests. The standard suite discovers the focused signing and model-transport regressions automatically. The security workflow also runs them explicitly and uploads `reports/reliability.xml`, keeping them independent of its existing keyword-filtered smoke checks.

```sh
python -m pytest -q -ra tests/test_signing_failures.py tests/test_ai_transport.py
node --test tests/dashboard.test.mjs
```

Signing tests use actual Ed25519 and RSA signatures, including forged payloads with recomputed hashes, altered bundles, revocation, expiry, unsupported keys and failed-generation cleanup. Model-transport tests use disposable loopback HTTP servers for malformed/oversized responses, redirect refusal, failed-request recovery, unavailable catalogs, invalid VRAM metadata, proxy isolation and failed warm-ups. These tests require no model weights or external network. Dashboard checks include exhaustive trace-state combinations, filter/sort composition, malicious route text and deterministic latency samples.

Real-model generation tests remain opt-in with `SGSC_LIVE_AI=1`; passing transport fixtures does not establish real-model factual accuracy. Windows ACL tests run only on Windows; POSIX mode/ownership checks run on Linux/macOS. The existing symlink test can skip when the account lacks creation privileges.

## Feature map

The Tests page adds five functional test workflows. Start the Python suite, dashboard suite, or both. Watch completed cases and counts update while the suite runs. Review saved test runs after restarting the server. Inspect individual assertion, collection, setup, teardown, and skip diagnostics. Use **Rerun failed tests** to execute only failed/error cases from a completed run, preserving the original result and linking the new run to it.

The runner executes fixed local project commands. Python requires pytest and the checkout's `tests` directory. Dashboard tests require Node.js and `tests/dashboard.test.mjs`. Unavailable suites are disabled in the UI. HTTP requests can select a suite or saved run ID. The server applies its existing local mutation token and origin checks. Only one run can be active per state directory, including across server instances.

SQLite schema version 4 adds finding reviews and preserves existing scan, test, AI response, and audit records. Start/finish/recovery events enter the audit chain. Progress updates refresh a heartbeat. Runs with a heartbeat older than 30 seconds become interrupted when history is inspected. Normal server shutdown stops owned test subprocesses. Each suite has a five-minute execution limit, an 8 MiB output limit, and a 32 MiB progress-event limit. Reports retain the final 64 KB of runner output and up to 12 KB of detail per case. Python case progress is streamed during execution. Dashboard case results are parsed from Node's JUnit report when that short suite finishes.

The test API uses `GET /api/tests` for history and availability, `GET /api/tests/<id>` for full progress/results, and `POST /api/tests` with either `{"suite":"python"}`, `{"suite":"dashboard"}`, `{"suite":"all"}`, or `{"rerun":"<saved-test-run-id>"}`. A successful start returns 202 and a conflicting active run returns 409. Reruns retain their source run ID and reject references outside the trusted project test directory.

The full mapping of the requested 50 features is in [FEATURES.md](FEATURES.md). Tests use fresh temporary directories and actual artifact bytes. `tests/test_core.py` covers hashing, signing, static parsing, datasets, policies, persistence, lineage, concurrency, tampering, audit integrity, and promotion. `tests/test_contracts.py` covers CLI outputs/exit codes, hooks, key rotation, and live loopback dashboard endpoints.
