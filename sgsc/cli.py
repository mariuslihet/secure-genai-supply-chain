import argparse
import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from .common import load, now, timestamp, write
from .engine import Engine
from .hashing import byte_diff
from .signing import generate_key, revoke, trust, verify_signature
from .store import Store


def parser():
    command = argparse.ArgumentParser(prog="sgsc", description="Offline AI artifact supply-chain toolkit")
    command.add_argument("--state", default=".sgsc", help="State directory outside the artifact root")
    command.add_argument("--output-format", choices=("json", "table"), default="json")
    subs = command.add_subparsers(dest="command", required=True)
    for name in ("scan", "gate", "verify", "promote", "hook"):
        sub = subs.add_parser(name)
        sub.add_argument("root")
        sub.add_argument("--stage", choices=("ingest", "train", "package", "release"), default="ingest")
        sub.add_argument("--policy")
        sub.add_argument("--manifest")
        sub.add_argument("--signature")
        sub.add_argument("--chunk-size", type=int, default=1024 * 1024)
        sub.add_argument("--deterministic", action="store_true")
        sub.add_argument("--export", help="Write AIBOM JSON or YAML outside the artifact root")
        sub.add_argument("--attestation")
        sub.add_argument("--key")
        if name == "promote":
            sub.add_argument("destination")
    sub = subs.add_parser("keygen")
    sub.add_argument("--algorithm", choices=("ed25519", "rsa"), default="ed25519")
    sub.add_argument("--expires")
    sub = subs.add_parser("rotate")
    sub.add_argument("fingerprint")
    sub.add_argument("--algorithm", choices=("ed25519", "rsa"), default="ed25519")
    sub = subs.add_parser("trust")
    sub.add_argument("public_key")
    sub.add_argument("--expires")
    subs.add_parser("keys")
    sub = subs.add_parser("revoke")
    sub.add_argument("fingerprint")
    sub = subs.add_parser("sign")
    sub.add_argument("manifest")
    sub.add_argument("--key", required=True)
    sub.add_argument("--out", required=True)
    sub = subs.add_parser("verify-signature")
    sub.add_argument("payload")
    sub.add_argument("signature")
    sub = subs.add_parser("waive")
    for name in ("digest", "rule", "approver", "justification", "expires"):
        sub.add_argument("--" + name, required=True)
    for name in ("runs", "waivers", "audit-verify", "audit-repair"):
        subs.add_parser(name)
    sub = subs.add_parser("run")
    sub.add_argument("id")
    sub = subs.add_parser("lineage")
    sub.add_argument("--digest")
    sub = subs.add_parser("diff")
    sub.add_argument("left")
    sub.add_argument("right")
    sub = subs.add_parser('compare', help='Compare two saved scans and export a filtered report')
    sub.add_argument('baseline')
    sub.add_argument('current')
    sub.add_argument('--kind', choices=('all', 'added', 'missing', 'modified', 'metadata'), default='all')
    sub.add_argument('--search', default='')
    exports = sub.add_mutually_exclusive_group()
    exports.add_argument('--csv')
    exports.add_argument('--markdown')
    sub = subs.add_parser("install-hooks")
    sub.add_argument("repo")
    sub.add_argument("--manifest", required=True)
    sub.add_argument("--signature", required=True)
    sub.add_argument("--policy")
    sub = subs.add_parser("serve")
    sub.add_argument("--root", required=True)
    sub.add_argument("--port", type=int, default=8765)
    sub.add_argument("--policy")
    sub.add_argument("--manifest")
    sub.add_argument("--signature")
    sub = subs.add_parser("report")
    sub.add_argument("id")
    sub.add_argument("--format", choices=("sarif", "junit"), required=True)
    sub.add_argument("--out", required=True)
    sub = subs.add_parser("test-report")
    sub.add_argument("id")
    sub.add_argument("--out", required=True)
    sub = subs.add_parser("policy-preview")
    sub.add_argument("id")
    sub.add_argument("--policy", required=True)
    sub.add_argument("--stage", choices=("ingest", "train", "package", "release"))
    sub = subs.add_parser("doctor")
    sub.add_argument("--require-tests", action="store_true")
    sub = subs.add_parser("analyze", help="Generate fresh local AI analysis for a saved scan")
    sub.add_argument("id")
    sub.add_argument('--baseline')
    sub.add_argument('--artifact')
    sub.add_argument('--structured', action='store_true')
    sub.add_argument('--objective', choices=('security', 'data_quality', 'release_readiness', 'remediation'), default='security')
    sub = subs.add_parser("chat", help="Ask the local AI about a saved scan")
    sub.add_argument("id")
    sub.add_argument("question")
    sub.add_argument('--baseline')
    sub.add_argument('--artifact')
    sub.add_argument('--structured', action='store_true')
    sub.add_argument('--objective', choices=('security', 'data_quality', 'release_readiness', 'remediation'), default='security')
    sub.add_argument('--conversation', default='default')
    sub = subs.add_parser('ai-regenerate', help='Generate a fresh answer for an intact saved AI response')
    sub.add_argument('id')
    sub.add_argument('response')
    sub = subs.add_parser('ai-followup', help='Ask a fresh question about an intact saved answer, preserving its scope')
    sub.add_argument('id')
    sub.add_argument('response')
    sub.add_argument('question')
    subs.add_parser("ai-status")
    subs.add_parser('ai-warmup')
    sub = subs.add_parser('ai-feedback')
    sub.add_argument('id')
    sub.add_argument('response')
    sub.add_argument('--rating', choices=('helpful', 'needs_review', 'incorrect'), required=True)
    sub.add_argument('--note', default='')
    sub = subs.add_parser('ai-evidence', help='Show the bounded evidence provided to the model')
    sub.add_argument('id')
    sub.add_argument('--baseline')
    sub.add_argument('--artifact')
    sub.add_argument('--question')
    sub.add_argument('--objective', choices=('security', 'data_quality', 'release_readiness', 'remediation'), default='security')
    sub = subs.add_parser('ai-report', help='Export saved AI analyses and conversations as Markdown')
    sub.add_argument('id')
    sub.add_argument('--out', required=True)
    sub = subs.add_parser('ai-verify', help='Verify an AI response against its audited content digest')
    sub.add_argument('id')
    sub.add_argument('response')
    sub = subs.add_parser('findings', help='List, filter, compare, or export saved scan findings')
    sub.add_argument('id')
    sub.add_argument('--baseline')
    sub.add_argument('--finding-state', choices=('all', 'blocking', 'advisory', 'waived'), default='all')
    sub.add_argument('--review', choices=('all', 'open', 'in_progress', 'reviewed'), default='all')
    sub.add_argument('--search', default='')
    sub.add_argument('--csv')
    sub.add_argument('--owner', help='Exact owner name, case-insensitive')
    sub.add_argument('--assignment', choices=('all', 'assigned', 'unassigned'), default='all')
    sub.add_argument('--due', choices=('all', 'overdue', 'scheduled', 'none', 'completed'), default='all')
    sub = subs.add_parser('finding-history', help='Inspect paginated audit history for an exact finding')
    sub.add_argument('id')
    sub.add_argument('finding')
    sub.add_argument('--limit', type=int, default=25)
    sub.add_argument('--offset', type=int, default=0)
    sub = subs.add_parser('review-findings', help='Record audited review status for 1–50 exact findings')
    sub.add_argument('id')
    sub.add_argument('--finding', action='append', required=True)
    sub.add_argument('--status', choices=('open', 'in_progress', 'reviewed'), required=True)
    sub.add_argument('--owner')
    sub.add_argument('--note')
    sub.add_argument('--due', help='YYYY-MM-DD deadline; empty string clears it, omission preserves it')
    return command


def install_hooks(args, store):
    repo = Path(args.repo).resolve(strict=True)
    hook_path = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "--git-path", "hooks"], text=True).strip()
    hooks = Path(hook_path)
    if not hooks.is_absolute():
        hooks = repo / hooks
    hooks.mkdir(parents=True, exist_ok=True)
    destinations = [hooks / "pre-commit", hooks / "pre-push"]
    if any(p.exists() for p in destinations):
        raise ValueError("Existing Git hooks must be preserved. Integrate sgsc hook manually or move them first.")
    entry = Path(__file__).resolve().parent / "_hook_entry.py"
    call = [sys.executable, str(entry), "--state", str(store.directory), "hook", str(repo), "--manifest", str(Path(args.manifest).resolve()), "--signature", str(Path(args.signature).resolve())]
    if args.policy:
        call += ["--policy", str(Path(args.policy).resolve())]
    script = "#!/bin/sh\nexec " + " ".join(shlex.quote(x.replace("\\", "/")) for x in call) + "\n"
    for destination in destinations:
        destination.write_text(script, encoding="utf-8", newline="\n")
        destination.chmod(0o755)
    store.mutate("hooks_install", {"repository": str(repo)})
    return {"hooks": [str(p) for p in destinations]}


def execute(args):
    store = Store(args.state)
    engine = Engine(store)
    name = args.command
    if name in {'findings', 'review-findings', 'finding-history'}:
        from .findings import FindingService, findings_csv
        service = FindingService(store)
        if name == 'review-findings':
            return service.update(args.id, args.finding, args.status, args.owner, args.note, args.due), 0
        if name == 'finding-history':
            return service.history(args.id, args.finding, args.limit, args.offset), 0
        result = service.queue(args.id, args.baseline, args.finding_state, args.review, args.search, args.owner, args.assignment, args.due)
        if args.csv:
            destination = Path(args.csv)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(findings_csv(result))
            return {'output': str(destination), 'summary': result['summary']}, 0
        return result, 0
    if name in {"analyze", "chat", "ai-status", 'ai-evidence', 'ai-report', 'ai-verify', 'ai-regenerate', 'ai-followup', 'ai-warmup', 'ai-feedback'}:
        from .ai import AIService
        service = AIService(store)
        if name == "ai-status":
            result = service.status()
            return result, 0 if result['ready'] else 1
        if name == 'ai-warmup':
            return service.warmup(), 0
        if name == 'ai-feedback':
            return service.feedback(args.id, args.response, args.rating, args.note), 0
        if name == 'ai-evidence':
            return service.context(args.id, args.baseline, args.artifact, args.question, args.objective), 0
        if name == 'ai-regenerate':
            return service.regenerate(args.id, args.response), 0
        if name == 'ai-followup':
            return service.followup(args.id, args.response, args.question), 0
        if name == 'ai-verify':
            result = service.verify_response(args.id, args.response)
            return result, 0 if result['status'] == 'verified' else 1
        if name == 'ai-report':
            from .ai import markdown_report
            destination = Path(args.out)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(markdown_report(store.run(args.id), service.history(args.id), service.feedback_history(args.id)))
            return {'output': str(destination)}, 0
        return service.generate(args.id, args.question if name == 'chat' else None, args.baseline, args.artifact,
                                args.conversation if name == 'chat' else 'default', args.structured, objective=args.objective), 0
    if name == "doctor":
        from .health import health_check
        result = health_check(store, args.require_tests)
        return result, 0 if result["status"] == "passed" else 1
    if name == "policy-preview":
        result = engine.preview_policy(args.id, load(args.policy), args.stage)
        return result, 0 if result["status"] == "passed" else 1
    if name in {"report", "test-report"}:
        from .reports import scan_sarif, scan_junit, test_junit
        destination = Path(args.out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if name == "test-report":
            destination.write_bytes(test_junit(store.test_run(args.id)))
        else:
            run = store.run(args.id)
            if args.format == "sarif":
                write(destination, scan_sarif(run))
            else:
                destination.write_bytes(scan_junit(run))
        return {"output": str(destination)}, 0
    if name in {"scan", "gate", "verify", "promote", "hook"}:
        policy = load(args.policy) if args.policy else None
        baseline = load(args.manifest) if args.manifest else None
        bundle = load(args.signature) if args.signature else None
        if name in {"verify", "promote", "hook"} and (baseline is None or bundle is None):
            raise ValueError("This command requires --manifest and --signature")
        if args.export and Path(args.export).resolve().is_relative_to(Path(args.root).resolve()):
            raise ValueError("Export manifests outside the artifact root")
        if args.attestation and not args.key:
            raise ValueError("--attestation requires --key")
        if name == "promote":
            result = engine.promote(args.root, args.destination, baseline, bundle, policy)
        elif name == "hook":
            with tempfile.TemporaryDirectory(prefix="sgsc-index-") as temporary:
                prefix = Path(temporary).as_posix() + "/"
                subprocess.run(["git", "-C", str(Path(args.root).resolve()), "checkout-index", "--all", "--prefix=" + prefix], check=True, capture_output=True)
                result = engine.scan(temporary, "release", policy, baseline, bundle, args.chunk_size, args.deterministic)
        else:
            result = engine.scan(args.root, args.stage, policy, baseline, bundle, args.chunk_size, args.deterministic)
        if args.export:
            write(args.export, result["manifest"])
        if args.attestation:
            write(args.attestation, engine.attestation(result, args.key))
        return result, 1 if result["status"] == "blocked" else 0
    if name == "keygen":
        return generate_key(store, args.algorithm, args.expires), 0
    if name == "rotate":
        with store.connect() as db:
            if not db.execute("SELECT 1 FROM trust WHERE fingerprint=? AND revoked=0", (args.fingerprint,)).fetchone():
                raise ValueError("Rotation requires an active trusted key")
        result = generate_key(store, args.algorithm)
        revoke(store, args.fingerprint)
        return result, 0
    if name == "trust":
        return {"fingerprint": trust(store, Path(args.public_key).read_text(encoding="utf-8"), args.expires)}, 0
    if name == "keys":
        with store.connect() as db:
            return [dict(row) for row in db.execute("SELECT fingerprint,revoked,expires,created FROM trust")], 0
    if name == "revoke":
        revoke(store, args.fingerprint)
        return {"revoked": args.fingerprint}, 0
    if name == "sign":
        bundle = engine.sign_manifest(load(args.manifest), args.key)
        write(args.out, bundle)
        return bundle, 0
    if name == "verify-signature":
        return {"fingerprint": verify_signature(store, load(args.payload), load(args.signature)), "valid": True}, 0
    if name == "waive":
        return store.add_waiver(args.digest, args.rule, args.approver, args.justification, args.expires), 0
    if name == "waivers":
        return [{**w, "active": timestamp(w["expires"]) > timestamp(now())} for w in store.waivers()], 0
    if name == "runs":
        return store.runs(), 0
    if name == "run":
        return store.run(args.id), 0
    if name == "lineage":
        return store.lineage(args.digest), 0
    if name == "audit-verify":
        valid = store.audit_valid()
        return {"valid": valid}, 0 if valid else 1
    if name == "audit-repair":
        store.mutate("audit_repair", {"reason": "Explicit regeneration of JSONL from SQLite chain"}, repair=True)
        return {"valid": store.audit_valid()}, 0
    if name == "diff":
        return byte_diff(args.left, args.right), 0
    if name == 'compare':
        from .comparison import compare_runs, comparison_csv, comparison_markdown
        result = compare_runs(store, args.baseline, args.current, args.kind, args.search)
        if args.csv or args.markdown:
            destination = Path(args.csv or args.markdown)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(comparison_csv(result) if args.csv else comparison_markdown(result))
            return {'output': str(destination), 'filtered_count': result['filtered_count']}, 0
        return result, 0
    if name == "install-hooks":
        return install_hooks(args, store), 0
    if name == "serve":
        from .web import serve
        serve(store, args.root, args.port, load(args.policy) if args.policy else None,
              load(args.manifest) if args.manifest else None, load(args.signature) if args.signature else None)
        return {}, 0
    raise ValueError("Unsupported command")


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result, code = execute(args)
        if args.output_format == "json":
            print(json.dumps(result, ensure_ascii=False, allow_nan=False))
        elif isinstance(result, dict) and "traces" in result:
            print(f"{result['id']}  {result['status'].upper()}  {result['duration']:.3f}s")
            print("PATH\tRULE\tSTATUS\tREASON")
            for trace in result["traces"]:
                status = "PASS" if trace["passed"] else "WAIVED" if trace["waived"] else trace["severity"].upper()
                print(f"{trace['path']}\t{trace['rule']}\t{status}\t{trace['reason']}")
        else:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        return code
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(json.dumps({"error": str(exc) or type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
