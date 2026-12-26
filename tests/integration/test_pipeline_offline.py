"""
End-to-end pipeline tests with every external dependency faked.

The real phase modules, parsers, ORM queries, change detector, risk scorer and
report generator run. Only three things are replaced:
  * subprocess.run     -> canned output per wrapped tool (FakeTools.run)
  * urllib urlopen     -> canned HTTP responses (FakeTools.urlopen)
  * PostgreSQL         -> in-memory SQLite (sqlite_db fixture)

Nothing leaves the process; the autouse guard in conftest.py fails the test if
anything tries. All hosts are reserved documentation names (example.com,
192.0.2.0/24).
"""

import json
from pathlib import Path

import pytest

from backend.models.models import (
    Alert, Change, JsIntelligence, LiveHost, Port, RiskScore, Scan, Screenshot,
    Subdomain, Target, Vulnerability,
)

DOMAIN = "example.com"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"   # AWS documentation example key

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      {ports}
      <port protocol="tcp" portid="8081"><state state="filtered"/></port>
    </ports>
  </host>
</nmaprun>"""

NMAP_PORT = (
    '<port protocol="tcp" portid="{port}"><state state="open"/>'
    '<service name="{name}" product="{product}" version="{version}"/></port>'
)

APP_JS = f"""
const cfg = {{ accessKeyId: "{AWS_KEY}", region: "us-east-1" }};
fetch("/api/v1/users");
const panel = "/admin/login";
"""

INDEX_HTML = '<html><head><title>Example API</title><script src="/static/app.js"></script></head></html>'


class _Completed:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, "", returncode


class _Response:
    status = 200
    headers = {"Content-Type": "text/html"}

    def __init__(self, body: str):
        self._body = body.encode()

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeTools:
    """Stands in for the wrapped binaries and for HTTP."""

    def __init__(self):
        self.calls = []        # (tool, argv, stdin)
        self.requests = []     # (url, body)
        self.open_ports = [(22, "ssh", "OpenSSH", "8.9"), (443, "https", "nginx", "1.24")]
        self.extra_subdomains = []

    # -- subprocess.run ------------------------------------------------------
    def run(self, cmd, input=None, **kwargs):
        tool = Path(cmd[0]).name
        self.calls.append((tool, list(cmd), input))
        handler = getattr(self, f"_{tool}", None)
        if handler is None:
            raise FileNotFoundError(tool)   # tool not installed
        return _Completed(handler(cmd, input))

    def _subfinder(self, cmd, stdin):
        hosts = ["api.example.com", "API.example.com", "evil-example.com",
                 "example.com.attacker.net", *self.extra_subdomains]
        return "\n".join(json.dumps({"host": h}) for h in hosts)

    def _assetfinder(self, cmd, stdin):
        return "www.example.com\nnotexample.com\n"

    def _amass(self, cmd, stdin):
        return ""

    # findomain is deliberately absent: exercises the "binary not found" path.

    def _httpx(self, cmd, stdin):
        rows = [
            {"url": "https://api.example.com", "status_code": 200, "title": "Example API",
             "webserver": "nginx", "host_ip": "192.0.2.10", "time": "120ms", "tech": ["Nginx"]},
            {"url": "https://www.example.com", "status_code": 403, "title": "Forbidden",
             "host_ip": "192.0.2.10", "cdn": True, "cdn_name": "cloudflare", "cdn_type": "waf"},
        ]
        return "\n".join(json.dumps(r) for r in rows) + "\nnot json\n"

    def _naabu(self, cmd, stdin):
        return "\n".join(json.dumps({"ip": "192.0.2.10", "port": p[0]}) for p in self.open_ports)

    def _nmap(self, cmd, stdin):
        ports = "".join(
            NMAP_PORT.format(port=p, name=n, product=prod, version=v)
            for p, n, prod, v in self.open_ports
        )
        return NMAP_XML.format(ports=ports)

    def _nuclei(self, cmd, stdin):
        finding = {
            "template-id": "git-config",
            "matched-at": "https://api.example.com/.git/config",
            "info": {"name": "Exposed Git config", "severity": "CRITICAL",
                     "classification": {"cve-id": ["cve-2099-0001"], "cvss-score": "9.1"}},
        }
        return json.dumps(finding) + "\n" + json.dumps({"template-id": "", "matched-at": ""}) + "\n{broken\n"

    def _gau(self, cmd, stdin):
        return "https://www.example.com/static/app.js?v=1\nhttps://cdn.example.net/lib.js\n"

    # -- urllib.request.urlopen ---------------------------------------------
    def urlopen(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        self.requests.append((url, getattr(req, "data", None)))
        if "crt.sh" in url:
            return _Response(json.dumps([{"name_value": "*.example.com\ndev.example.com"},
                                         {"name_value": "mail.example.org"}]))
        if "api.telegram.org" in url:
            return _Response(json.dumps({"ok": True}))
        if url.endswith(".js"):
            return _Response(APP_JS)
        return _Response(INDEX_HTML)

    # -- helpers -------------------------------------------------------------
    def argv(self, tool):
        return [c[1] for c in self.calls if c[0] == tool]

    def stdin(self, tool):
        return [c[2] for c in self.calls if c[0] == tool]


@pytest.fixture
def fake_tools(monkeypatch):
    from backend.core.config import settings
    from backend.modules.screenshots import ScreenshotEngine

    fake = FakeTools()
    monkeypatch.setattr("subprocess.run", fake.run)
    monkeypatch.setattr("urllib.request.urlopen", fake.urlopen)
    monkeypatch.setattr("time.sleep", lambda s: None)
    # No screenshot binary: the engine falls back to its HTTP preview.
    monkeypatch.setattr(ScreenshotEngine, "_has_tool", staticmethod(lambda name: False))
    monkeypatch.setattr(ScreenshotEngine, "_find_chrome", staticmethod(lambda: None))
    monkeypatch.setattr(settings, "notifications", {})
    # Not root: the root-only nmap UDP pass stays off wherever the suite runs.
    monkeypatch.setattr("os.getuid", lambda: 1000)
    return fake


@pytest.fixture
def tools(fake_tools, sqlite_db):
    """Fake tools plus a working (SQLite) database."""
    return fake_tools


def _rows(sqlite_db, model):
    with sqlite_db() as db:
        rows = db.query(model).all()
        db.expunge_all()
        return rows


def _assert_first_scan_stored(sqlite_db, tools):
    """What a full scan of the fake estate must leave in the database."""
    subs = {s.subdomain: s.source for s in _rows(sqlite_db, Subdomain)}
    assert set(subs) == {"api.example.com", "www.example.com", "dev.example.com", "example.com"}
    assert subs["api.example.com"] == "subfinder"
    assert subs["dev.example.com"] == "crt.sh"

    # httpx was fed exactly the in-scope names, nothing that merely contains the domain
    (httpx_in,) = tools.stdin("httpx")
    assert set(httpx_in.splitlines()) == set(subs)

    hosts = {h.url: h for h in _rows(sqlite_db, LiveHost)}
    assert set(hosts) == {"https://api.example.com", "https://www.example.com"}
    assert hosts["https://api.example.com"].server_header == "nginx"
    assert hosts["https://api.example.com"].response_time_ms == 120
    assert hosts["https://www.example.com"].waf_detected == "cloudflare"

    ports = {p.port: p for p in _rows(sqlite_db, Port)}
    assert set(ports) == {22, 443}            # the filtered 8081 is not stored
    assert ports[22].is_sensitive is True and ports[443].is_sensitive is False
    assert ports[22].service_version == "OpenSSH 8.9"
    # nmap is only pointed at the address and ports naabu reported
    (nmap_argv,) = tools.argv("nmap")
    assert nmap_argv[-1] == "192.0.2.10"
    assert nmap_argv[nmap_argv.index("-p") + 1] == "22,443"

    (vuln,) = _rows(sqlite_db, Vulnerability)
    assert (vuln.template_id, vuln.severity, vuln.cve_id) == ("git-config", "critical", "CVE-2099-0001")
    assert float(vuln.cvss_score) == 9.1
    (nuclei_in,) = tools.stdin("nuclei")
    assert set(nuclei_in.splitlines()) == set(hosts)

    js = _rows(sqlite_db, JsIntelligence)
    by_type = {j.finding_type: j for j in js}
    assert {"aws_access_key", "api_endpoint", "admin_endpoint"} <= set(by_type)
    # app.js is found via gau and via the <script> tag of both live hosts;
    # the third-party cdn.example.net script from gau is out of scope.
    assert {j.source_url for j in js} == {
        "https://api.example.com/static/app.js", "https://www.example.com/static/app.js",
    }
    key = by_type["aws_access_key"]
    assert key.finding_value == "AKIAIO" + "*" * 14
    assert AWS_KEY not in (key.context or "")
    assert by_type["api_endpoint"].finding_value == "/api/v1/users"


class TestCliPipeline:
    def test_full_scan_then_rescan_detects_changes(self, tools, sqlite_db, _isolated_data_dir, monkeypatch):
        import reconxp
        from backend.core.config import settings

        reconxp.run_scan(DOMAIN, "full")

        (target,) = _rows(sqlite_db, Target)
        (scan,) = _rows(sqlite_db, Scan)
        assert target.domain == DOMAIN
        assert (scan.status, scan.scan_type) == ("completed", "full")
        assert scan.end_time is not None
        _assert_first_scan_stored(sqlite_db, tools)

        # first run is the baseline: no changes
        assert _rows(sqlite_db, Change) == []
        snapshot = json.loads((_isolated_data_dir / "data/snapshots/example.com_latest.json").read_text())
        assert {(p["host"], p["port"]) for p in snapshot["ports"]} == {("192.0.2.10", 22), ("192.0.2.10", 443)}

        # risk: 1 critical (40) + 1 sensitive port (20) + JS findings (capped at 40)
        # + 1 host without WAF (10)
        scores = _rows(sqlite_db, RiskScore)
        (overall,) = [s for s in scores if s.asset_type == "scan"]
        assert overall.asset_id == scan.id
        assert overall.score == 100
        assert overall.score_factors == {
            "vulnerabilities": 40, "sensitive_ports": 20, "js_intelligence": 40,
            "no_waf": 10, "significant_changes": 0,
        }

        # screenshots fell back to the HTTP preview
        shots = _rows(sqlite_db, Screenshot)
        assert {s.tool_used for s in shots} == {"html-preview"}
        assert {s.page_title for s in shots} == {"Example API"}

        # HTML + JSON reports
        (report,) = (_isolated_data_dir / "data/reports").glob("example.com_*.html")
        html = report.read_text()
        assert "Exposed Git config" in html
        assert "100/100" in html
        assert AWS_KEY not in html
        unified = json.loads((_isolated_data_dir / "data/outputs/example.com_report.json").read_text())
        assert AWS_KEY not in json.dumps(unified)

        # nothing was sent anywhere: no channel is enabled
        assert not [u for u, _ in tools.requests if "telegram" in u]
        assert _rows(sqlite_db, Alert)[0].status == "pending"

        # ── second scan: Redis appears and a new subdomain shows up ──────────
        tools.open_ports.append((6379, "redis", "Redis", "7.0"))
        tools.extra_subdomains.append("staging.example.com")
        monkeypatch.setattr(settings, "notifications", {
            "telegram": {"enabled": True, "bot_token": "TEST-TOKEN", "chat_id": "42"},
        })
        reconxp.run_scan(DOMAIN, "full")

        changes = {(c.change_type, c.asset_identifier): c for c in _rows(sqlite_db, Change)}
        assert set(changes) == {
            ("new_sensitive_port", "192.0.2.10:6379"),
            ("new_subdomain", "staging.example.com"),
        }
        assert changes[("new_sensitive_port", "192.0.2.10:6379")].is_significant is True
        assert changes[("new_subdomain", "staging.example.com")].is_significant is False
        assert len(_rows(sqlite_db, Scan)) == 2 and len(_rows(sqlite_db, Target)) == 1

        # the alert went to the (fake) Telegram endpoint and names the change
        (sent,) = [(u, b) for u, b in tools.requests if "telegram" in u]
        assert sent[0] == "https://api.telegram.org/botTEST-TOKEN/sendMessage"
        payload = json.loads(sent[1])
        assert payload["chat_id"] == "42"
        assert "192.0.2.10:6379" in payload["text"]
        assert AWS_KEY not in payload["text"]
        assert sorted(a.status for a in _rows(sqlite_db, Alert)) == ["pending", "sent"]

    def test_passive_mode_runs_discovery_only(self, tools, sqlite_db):
        import reconxp

        reconxp.run_scan(DOMAIN, "passive")

        assert {c[0] for c in tools.calls} == {"subfinder", "assetfinder", "amass", "findomain"}
        (scan,) = _rows(sqlite_db, Scan)
        assert (scan.status, scan.scan_type) == ("completed", "passive")
        assert len(_rows(sqlite_db, Subdomain)) == 4
        assert _rows(sqlite_db, LiveHost) == []

    @pytest.mark.parametrize("bad", ["http://example.com", "-iL/etc/passwd", "192.0.2.1", "example.com/x"])
    def test_cli_refuses_a_target_that_is_not_a_domain(self, tools, sqlite_db, bad):
        from click.testing import CliRunner
        import reconxp

        result = CliRunner().invoke(reconxp.main, ["--no-banner", "--", bad])
        assert result.exit_code == 2
        assert tools.calls == [] and tools.requests == []
        assert _rows(sqlite_db, Target) == []


class TestWithoutDatabase:
    def test_scan_completes_and_writes_files_when_the_database_is_down(self, fake_tools, _isolated_data_dir):
        """conftest makes every session raise OperationalError unless sqlite_db is requested."""
        import reconxp

        reconxp.run_scan(DOMAIN, "full")

        data = _isolated_data_dir / "data"
        subdomains = (data / "subdomains/example.com.txt").read_text()
        assert "dev.example.com" in subdomains and "notexample.com" not in subdomains
        assert "HOST: 192.0.2.10" in (data / "ports/example.com.txt").read_text()
        vulns = (data / "vulnerabilities/example.com.txt").read_text()
        assert "git-config" in vulns and "https://api.example.com/.git/config" in vulns
        report = json.loads((data / "outputs/example.com_report.json").read_text())
        assert len(report["live_hosts"]) == 2
        assert len(list((data / "reports").glob("example.com_*.html"))) == 1
        assert (data / "snapshots/example.com_latest.json").exists()


class TestSchedulerPipeline:
    def test_execute_scan_registers_and_completes_a_scan(self, tools, sqlite_db):
        from backend.modules.scheduler import ScanScheduler

        score = ScanScheduler()._execute_scan(DOMAIN, "full")

        assert score == 100
        (scan,) = _rows(sqlite_db, Scan)
        assert scan.status == "completed"
        _assert_first_scan_stored(sqlite_db, tools)

    def test_failed_phase_marks_the_scan_failed(self, tools, sqlite_db, monkeypatch):
        from backend.modules.scheduler import ScanScheduler

        def boom(self, hosts, mode="full"):
            raise RuntimeError("boom")

        monkeypatch.setattr("backend.modules.port_scan.PortScanner.run", boom)
        with pytest.raises(RuntimeError):
            ScanScheduler()._execute_scan(DOMAIN, "full")
        (scan,) = _rows(sqlite_db, Scan)
        assert scan.status == "failed"

    def test_invalid_target_from_targets_file_is_not_scanned(self, tools, sqlite_db):
        from backend.modules.scheduler import ScanScheduler
        from backend.utils.scope import InvalidDomain

        with pytest.raises(InvalidDomain):
            ScanScheduler()._execute_scan("-iL /etc/passwd", "full")
        assert tools.calls == []


class TestApiToCeleryPipeline:
    def test_scan_triggered_over_http_runs_and_is_readable(self, tools, sqlite_db, monkeypatch):
        """POST /targets -> POST /scans (Celery in eager mode) -> GET results."""
        from fastapi.testclient import TestClient
        from backend.main import app
        from backend.utils.cache import cache_clear_all
        from backend.utils.rate_limit import read_rate_limiter, scan_rate_limiter

        # Progress updates go to the Redis result backend, which is not there.
        monkeypatch.setattr("backend.tasks.scan_tasks._progress", lambda *a, **k: None)
        cache_clear_all()
        read_rate_limiter.reset()
        scan_rate_limiter.reset()
        with TestClient(app) as client:
            assert client.post("/api/v1/targets", json={"domain": DOMAIN}).status_code == 201
            r = client.post("/api/v1/scans", json={"domain": DOMAIN, "mode": "full"})
            assert r.status_code == 202, r.text
            assert r.json()["dispatched_via"] == "celery"
            scan_id = r.json()["scan_id"]

            _assert_first_scan_stored(sqlite_db, tools)

            status = client.get(f"/api/v1/scans/{scan_id}").json()
            assert status["status"] == "completed"

            results = client.get(f"/api/v1/scans/{scan_id}/results").json()
            assert results["summary"] == {
                "subdomains": 4, "live_hosts": 2, "ports": 2, "vulns": 1,
                "js_findings": len(_rows(sqlite_db, JsIntelligence)),
                "by_severity": {"critical": 1},
            }
            summary = client.get(f"/api/v1/targets/{DOMAIN}/summary").json()
            assert summary["last_risk_score"] == 100
            assert summary["critical_vulns"] == 1
            top = client.get("/api/v1/dashboard/top-risks").json()
            assert top[0]["domain"] == DOMAIN and top[0]["risk_label"] == "CRITICAL"
        cache_clear_all()

        (scan,) = _rows(sqlite_db, Scan)
        assert scan.stats["subdomains_found"] == 4
        assert scan.stats["open_ports"] == 2
        assert scan.stats["vulnerabilities"] == 1

    def test_background_fallback_reuses_the_scan_row(self, tools, sqlite_db):
        """Without Celery the endpoint runs the scheduler pipeline on the row it created."""
        from backend.api.scans import _run_scan_bg

        with sqlite_db() as db:
            target = Target(domain=DOMAIN)
            db.add(target)
            db.flush()
            scan = Scan(target_id=target.id, scan_type="quick", status="pending")
            db.add(scan)
            db.commit()
            scan_id = scan.id

        _run_scan_bg(DOMAIN, "quick", scan_id)

        (stored,) = _rows(sqlite_db, Scan)
        assert (stored.id, stored.status) == (scan_id, "completed")
        assert {s.scan_id for s in _rows(sqlite_db, Subdomain)} == {scan_id}
        assert len(_rows(sqlite_db, LiveHost)) == 2
        assert tools.argv("nmap") == []        # quick mode stops after live-host probing
