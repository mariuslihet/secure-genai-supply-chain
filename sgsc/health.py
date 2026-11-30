import importlib.util
import shutil
import sys

from .common import now
from .test_runner import TestRunner


def health_check(store, require_tests=False):
    checks = []
    def check(identifier, operation, severity="error"):
        try:
            passed, detail = operation()
        except Exception as exc:
            passed, detail = False, str(exc) or type(exc).__name__
        checks.append({"id": identifier, "passed": bool(passed), "severity": severity, "detail": detail})

    check("python", lambda: (sys.version_info >= (3, 12), sys.version.split()[0]))
    for module in ("cryptography", "blake3", "yaml", "pyarrow"):
        check("dependency_" + module, lambda module=module: (importlib.util.find_spec(module) is not None, module))
    def database():
        with store.connect() as db:
            result = db.execute("PRAGMA quick_check").fetchall()
            foreign = db.execute("PRAGMA foreign_key_check").fetchall()
        return len(result) == 1 and result[0][0] == "ok" and not foreign, "SQLite structure and foreign keys checked"
    check("database", database)
    check("audit", lambda: (store.audit_valid(), "SQLite audit chain and JSONL mirror compared"))
    availability = TestRunner(store).availability()
    for suite, available in availability.items():
        check("tests_" + suite, lambda suite=suite, available=available: (available, suite + " test suite and runtime"), "error" if require_tests else "warning")
    check("git", lambda: (shutil.which("git") is not None, "Git hook integration"), "warning")
    return {"time": now(), "status": "blocked" if any(not c["passed"] and c["severity"] == "error" for c in checks) else "passed", "checks": checks}
