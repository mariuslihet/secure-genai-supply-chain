import csv
import io
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path

import pytest

from sgsc.common import write
from sgsc.engine import Engine
from sgsc.signing import generate_key, revoke
from test_contracts import dashboard


def test_run_downloads_preserve_stored_payloads(dashboard):
    root, store, request = dashboard
    run = Engine(store).scan(root)
    for resource, expected in (("manifest", run["manifest"]), ("report", run)):
        status, body, headers = request("GET", f"/api/runs/{run['id']}/{resource}")
        assert status == 200
        assert json.loads(body) == expected
        assert headers["Content-Disposition"] == f'attachment; filename="{resource}-{run["id"]}.json"'
        assert headers["Cache-Control"] == "no-store"
    assert request("GET", f"/api/runs/{run['id']}/unknown")[0] == 404
    assert request("GET", "/api/runs/unknown/manifest")[0] == 400
    assert store.audit_valid()


def test_compare_recorded_content_and_added_removed_files(dashboard):
    root, store, request = dashboard
    config = root / "config.json"
    write(config, {"learning_rate": .001})
    deleted = root / "removed.txt"
    deleted.write_text(uuid.uuid4().hex)
    engine = Engine(store)
    before = engine.scan(root, chunk_size=32)
    write(config, {"learning_rate": .002})
    deleted.unlink()
    (root / "added.txt").write_text(uuid.uuid4().hex)
    after = engine.scan(root, chunk_size=32)
    status, body, _ = request("GET", f"/api/compare?baseline={before['id']}&current={after['id']}")
    comparison = json.loads(body)
    assert status == 200
    assert comparison["same_root"]
    assert comparison["summary"] == {"modified": 1, "missing": 1, "added": 1}
    modified = next(change for change in comparison["changes"] if change["kind"] == "modified")
    assert modified["config_fields"] == ["learning_rate"]
    assert modified["chunk_maps_comparable"]
    assert modified["chunks"]
    assert modified["expected_size"] == before["artifacts"][next(i for i, a in enumerate(before["artifacts"]) if a["path"] == "config.json")]["size"]
    assert json.loads(request("GET", f"/api/compare?baseline={after['id']}&current={after['id']}")[1])["changes"] == []


def test_different_chunk_sizes_do_not_claim_changed_offsets(dashboard):
    root, store, request = dashboard
    engine = Engine(store)
    before = engine.scan(root, chunk_size=32)
    with (root / "weights.bin").open("r+b") as stream:
        original = stream.read(1)
        stream.seek(0)
        stream.write(bytes([original[0] ^ 255]))
    after = engine.scan(root, chunk_size=64)
    response = request("GET", f"/api/compare?baseline={before['id']}&current={after['id']}")
    change = json.loads(response[1])["changes"][0]
    assert change["chunk_maps_comparable"] is False
    assert "chunks" not in change
    assert change["expected"] != change["actual"]


@pytest.mark.parametrize("query", ["", "?baseline=unknown", "?baseline=a&current=b", "?baseline=a&baseline=b&current=c", "?baseline=a&current=b&other=c"])
def test_compare_rejects_missing_unknown_and_ambiguous_runs(dashboard, query):
    root, store, request = dashboard
    assert request("GET", "/api/compare" + query)[0] == 400


def test_audit_event_pagination_and_hash_references(dashboard):
    root, store, request = dashboard
    for _ in range(28):
        store.mutate("local_check", {"reference": uuid.uuid4().hex})
    first = json.loads(request("GET", "/api/audit/events?limit=25&offset=0")[1])
    second = json.loads(request("GET", "/api/audit/events?limit=25&offset=25")[1])
    assert first["total"] == second["total"] == 28
    assert len(first["events"]) == 25
    assert len(second["events"]) == 3
    assert first["events"][-1]["previous"] == second["events"][0]["hash"]
    assert {event["sequence"] for event in first["events"]}.isdisjoint(event["sequence"] for event in second["events"])
    assert store.audit_valid()


@pytest.mark.parametrize("query", ["limit=0", "limit=201", "offset=-1", "limit=invalid", "limit=", "limit=1&limit=2", "unknown=1"])
def test_invalid_audit_pagination_is_rejected(dashboard, query):
    root, store, request = dashboard
    assert request("GET", "/api/audit/events?" + query)[0] == 400


def test_trust_view_tracks_expiry_and_revocation_without_key_material(dashboard):
    root, store, request = dashboard
    assert json.loads(request("GET", "/api/keys")[1]) == []
    key = generate_key(store)
    trusted = json.loads(request("GET", "/api/keys")[1])[0]
    assert trusted["status"] == "trusted"
    assert trusted["fingerprint"] == key["fingerprint"]
    assert set(trusted) == {"fingerprint", "revoked", "expires", "created", "status"}
    with store.connect() as db:
        expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        db.execute("UPDATE trust SET expires=? WHERE fingerprint=?", (expired, key["fingerprint"]))
    assert json.loads(request("GET", "/api/keys")[1])[0]["status"] == "expired"
    revoke(store, key["fingerprint"])
    assert json.loads(request("GET", "/api/keys")[1])[0]["status"] == "revoked"


class DashboardHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.navigation = []
        self.headings = []
        self.brand = ""
        self.in_brand = False
        self.brand_tags = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if "data-view" in attributes:
            self.navigation.append(attributes)
        if tag == "h1":
            self.headings.append(attributes)
        if tag == "a" and attributes.get("class") == "brand":
            self.in_brand = True
        elif self.in_brand:
            self.brand_tags.append(tag)

    def handle_endtag(self, tag):
        if tag == "a":
            self.in_brand = False

    def handle_data(self, data):
        if self.in_brand:
            self.brand += data


def test_dashboard_navigation_accessibility_and_text_only_brand(dashboard):
    root, store, request = dashboard
    status, html, headers = request("GET", "/")
    parsed = DashboardHTML()
    parsed.feed(html.decode("utf-8-sig"))
    assert parsed.brand == "Supply Chain Observatory"
    assert parsed.brand_tags == ["br"]
    assert len(parsed.ids) == len(set(parsed.ids))
    assert len(parsed.headings) == 1
    assert len(parsed.navigation) == 11
    assert sum(button.get("aria-current") == "page" for button in parsed.navigation) == 1
    assert {button["data-view"] for button in parsed.navigation} <= set(parsed.ids)
    assert b'Skip to workspace' in html
    assert b'type="module"' in html
    app = request("GET", "/app.js")[1].decode("utf-8-sig")
    assert set(re.findall(r"\$\('([\w-]+)'\)", app)) <= set(parsed.ids)
    assert request("GET", "/dashboard-model.mjs")[0] == 200
    assert request("GET", "/../../state.sqlite3")[0] == 404


def test_monochrome_palette(dashboard):
    root, store, request = dashboard
    css = request("GET", "/style.css")[1].decode("utf-8-sig")
    colors = re.findall(r"#([0-9a-fA-F]{3,6})\b", css)
    assert colors
    for color in colors:
        expanded = ''.join(character * 2 for character in color) if len(color) == 3 else color
        assert expanded[:2] == expanded[2:4] == expanded[4:]


def test_csv_download_matches_real_inventory(dashboard):
    root, store, request = dashboard
    (root / 'comma,name.txt').write_text(uuid.uuid4().hex)
    (root / '=formula.txt').write_text(uuid.uuid4().hex)
    run = Engine(store).scan(root)
    status, body, headers = request('GET', f'/api/runs/{run["id"]}/inventory.csv')
    assert status == 200
    assert headers['Content-Type'].startswith('text/csv')
    assert headers['Content-Disposition'] == f'attachment; filename="inventory-{run["id"]}.csv"'
    rows = list(csv.DictReader(io.StringIO(body.decode('utf-8-sig'))))
    assert len(rows) == len(run['artifacts'])
    for artifact, row in zip(run['artifacts'], rows):
        expected = "'" + artifact['path'] if artifact['path'].startswith('=') else artifact['path']
        assert row['path'] == expected
        assert row['sha256'] == artifact['sha256']
        assert int(row['size_bytes']) == artifact['size']
    assert request('GET', '/api/runs/missing/inventory.csv')[0] == 400


def test_csv_empty_inventory_has_headers():
    from sgsc.web import inventory_csv
    rows = list(csv.reader(io.StringIO(inventory_csv({'artifacts': []}).decode('utf-8-sig'))))
    assert rows == [['path', 'format', 'size_bytes', 'sha256', 'blake3']]
