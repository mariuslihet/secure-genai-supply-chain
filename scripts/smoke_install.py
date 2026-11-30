"""Install a wheel into an isolated target and exercise it outside the checkout."""
import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def smoke(wheel):
    wheel = Path(wheel).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="sgsc-wheel-smoke-") as temporary:
        root = Path(temporary)
        target = root / "installed"
        subprocess.run([sys.executable, "-m", "pip", "install", "--no-index", "--no-deps", "--no-compile", "--target", str(target), str(wheel)], check=True)
        script = '''
import http.client, json, os, threading
from pathlib import Path
import sgsc
from sgsc.store import Store
from sgsc.engine import Engine
from sgsc.web import make_server
from sgsc.health import health_check
assert Path(sgsc.__file__).resolve().is_relative_to(Path(os.environ["SGSC_INSTALLED_TARGET"]))
root = Path.cwd() / "artifacts"
root.mkdir()
(root / "weights.bin").write_bytes(os.urandom(64))
store = Store(Path.cwd() / "state")
result = Engine(store).scan(root, deterministic=True)
assert result["status"] == "passed"
assert health_check(store)["status"] == "passed"
server = make_server(store, root, 0)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    for path in ("/", "/app.js", "/dashboard-model.mjs", "/api/health"):
        client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        client.request("GET", path)
        response = client.getresponse()
        assert response.status == 200
        assert response.read()
        client.close()
finally:
    server.shutdown()
    server.server_close()
    thread.join()
print(json.dumps({"installed_package": str(Path(sgsc.__file__).resolve()), "scan": "passed", "dashboard": "passed"}))
'''
        environment = {**os.environ, "PYTHONPATH": str(target), "SGSC_INSTALLED_TARGET": str(target)}
        subprocess.run([sys.executable, "-m", "sgsc", "--help"], cwd=root, env=environment, check=True, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, "-c", script], cwd=root, env=environment, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("wheel")
    smoke(parser.parse_args().wheel)
