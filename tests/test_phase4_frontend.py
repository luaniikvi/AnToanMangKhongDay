"""HTTP/UI delivery contracts against the real local app, never a traffic benchmark.

Browser interaction evidence is recorded separately in the Phase 4 progress log.
No mocked prediction, seeded alert or training operation is used here.
"""

import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from backend.app.core.inference import artifact_checksums
from backend.app.core.awid_mapping import feature_mapping, mapping_checksum
from backend.app.main import create_app
from backend.app.server_config import ServerConfig

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "backend" / "app" / "static"


class Document(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.assets, self.routes, self.scripts = [], [], []
        self.feed(text)

    def handle_starttag(self, tag, pairs):
        attrs = dict(pairs)
        if tag == "script":
            self.scripts.append(attrs)
        if tag == "script" and "src" in attrs:
            self.assets.append(attrs["src"])
        if tag == "link" and "href" in attrs:
            self.assets.append(attrs["href"])
        if tag == "a" and "data-route" in attrs:
            self.routes.append(attrs["data-route"])


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    app = create_app(ServerConfig(runtime_dir=tmp_path_factory.mktemp("phase4")))
    before = artifact_checksums()
    with TestClient(app, base_url="http://127.0.0.1:8000") as current:
        yield current
    assert artifact_checksums() == before
    assert not app.state.runtime.db._thread.is_alive()
    assert not app.state.runtime.jobs._thread.is_alive()


def test_root_serves_local_dashboard_and_all_eight_routes(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    doc = Document(response.text)
    assert set(doc.routes) == {"dashboard", "live", "analysis", "alerts", "history", "model", "reports", "settings"}
    assert all(url.startswith("/static/") and not urlsplit(url).netloc for url in doc.assets)
    assert all("src" in script for script in doc.scripts)  # Strict CSP: no inline scripts.
    for url in doc.assets:
        asset = client.get(url)
        assert asset.status_code == 200, url
    assert client.get("/api").json()["phase"] >= 4
    assert client.get("/api/health").json()["features"]["frontend"]


def test_self_hosted_module_graph_and_local_svg_css(client):
    modules = list((STATIC / "js").rglob("*.js"))
    assert len(modules) >= 12
    for path in modules:
        url = "/static/" + path.relative_to(STATIC).as_posix()
        response = client.get(url)
        assert response.status_code == 200
        assert "javascript" in response.headers["content-type"]
        for imported in re.findall(r"(?:\bfrom\s+|\bimport\s*\(\s*)['\"]([^'\"]+)['\"]", path.read_text(encoding="utf8")):
            target = (path.parent / imported).resolve()
            assert imported.startswith(".") and target.is_relative_to(STATIC)
            assert target.is_file(), (path, imported)
    stylesheet = client.get("/static/app.css")
    assert stylesheet.status_code == 200 and "text/css" in stylesheet.headers["content-type"]
    for url in re.findall(r"url\(['\"]?([^)'\"]+)", stylesheet.text):
        assert url.startswith("/static/") and client.get(url).status_code == 200
    assert client.get("/static/icons.svg").headers["content-type"].startswith("image/svg+xml")


def test_vendor_chart_integrity_and_license(client):
    provenance = json.loads((STATIC / "vendor" / "PROVENANCE.json").read_text(encoding="utf8"))
    # SHA verified independently from the registry-integrity-checked package.
    chart = client.get("/static/vendor/chart.umd.4.6.2.js")
    assert hashlib.sha256(chart.content).hexdigest() == "3f288f4f26882c26b58931fb586a9b4f30370b5de38d69dc005b0bd05b08e113"
    assert provenance["version"] == "4.6.2"
    assert b"MIT License" in client.get("/static/vendor/Chart.js-LICENSE.md").content


@pytest.mark.parametrize("path", ["/", "/static/js/app.js", "/api/model/insights", "/api/health"])
def test_ui_security_headers_and_origin_boundaries(client, path):
    response = client.get(path)
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp and "ws://127.0.0.1:8000" in csp
    assert "https:" not in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert client.get(path, headers={"Origin": "https://untrusted.example"}).status_code == 403


@pytest.mark.parametrize("path", [
    "/saved_models/wifi_ids_lgbm.pkl", "/static/saved_models/model_features.pkl",
    "/static/%2e%2e/main.py", "/static/%2e%2e/%2e%2e/%2e%2e/saved_models/wifi_ids_lgbm.pkl",
    "/api/model/visuals/wifi_ids_lgbm.pkl", "/api/model/visuals/unknown",
])
def test_model_and_source_paths_are_not_served(client, path):
    assert client.get(path).status_code == 404


def test_insights_are_actual_ordered_mapping_and_read_only(client):
    before = artifact_checksums()
    result = client.get("/api/model/insights").json()
    engine = client.app.state.runtime.engine
    assert result["features"] == list(feature_mapping(engine.schema))
    assert len(result["features"]) == 75
    assert result["mapping_checksum"] == mapping_checksum()
    assert result["independent_capture_parity"] == "pending"
    for visual in result["visuals"]:
        assert visual["available"] and "not independent" in visual["source"]
        response = client.get(visual["url"])
        assert response.status_code == 200 and response.headers["content-type"] == "image/png"
        assert response.content.startswith(b"\x89PNG\r\n\x1a\n")
        assert len(response.content) == visual["bytes"]
        assert hashlib.sha256(response.content).hexdigest() == visual["sha256"]
    assert client.get("/api/dashboard/stats").json()["samples"] == 0
    assert client.get("/api/alerts").json()["total"] == 0
    assert client.get("/api/capture/status").json()["active"] is False
    assert artifact_checksums() == before
