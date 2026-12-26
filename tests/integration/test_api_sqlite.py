"""
API tests against a real schema.

Unlike test_api_routers.py, nothing here mocks the session: every router runs
its actual SQLAlchemy queries against in-memory SQLite (the `sqlite_db`
fixture), so a column the ORM does not have fails the test.
"""

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from backend.models.models import (
    Change, JsIntelligence, LiveHost, Port, RiskScore, Scan, Subdomain, Target,
    Vulnerability,
)


@pytest.fixture
def client(sqlite_db):
    from backend.main import app
    from backend.utils.cache import cache_clear_all
    from backend.utils.rate_limit import read_rate_limiter, scan_rate_limiter

    cache_clear_all()
    read_rate_limiter.reset()
    scan_rate_limiter.reset()
    with TestClient(app) as c:
        yield c
    cache_clear_all()


@pytest.fixture
def seeded(sqlite_db):
    """One target with one completed scan and a finding of every kind."""
    with sqlite_db() as db:
        target = Target(domain="example.com", organization="Example Corp")
        db.add(target)
        db.flush()
        scan = Scan(target_id=target.id, scan_type="full", status="completed",
                    start_time=datetime(2026, 1, 1, 10, 0), end_time=datetime(2026, 1, 1, 10, 5))
        db.add(scan)
        db.flush()
        db.add_all([
            Subdomain(scan_id=scan.id, target_id=target.id, subdomain="api.example.com", source="subfinder"),
            Subdomain(scan_id=scan.id, target_id=target.id, subdomain="www.example.com", source="crt.sh"),
            LiveHost(scan_id=scan.id, url="https://api.example.com", status_code=200, title="API",
                     server_header="nginx", waf_detected="cloudflare"),
            LiveHost(scan_id=scan.id, url="https://www.example.com", status_code=403),
            Port(scan_id=scan.id, ip_address="192.0.2.10", port=22, protocol="tcp",
                 service_name="ssh", is_sensitive=True),
            Vulnerability(scan_id=scan.id, vulnerability_name="Exposed .git", severity="critical",
                          template_id="git-config", matched_at="https://api.example.com/.git/config"),
            Vulnerability(scan_id=scan.id, vulnerability_name="Missing header", severity="info",
                          template_id="missing-csp", matched_at="https://www.example.com"),
            JsIntelligence(scan_id=scan.id, source_url="https://www.example.com/app.js",
                           finding_type="api_endpoint", finding_value="/api/v1/users"),
            Change(scan_id=scan.id, target_id=target.id, change_type="new_sensitive_port",
                   asset_type="port", asset_identifier="192.0.2.10:22", severity="high",
                   is_significant=True),
            RiskScore(target_id=target.id, asset_type="scan", asset_id=scan.id, score=85),
        ])
        db.commit()
        return {"target_id": target.id, "scan_id": scan.id}


class TestHealth:
    def test_health_reports_database_up(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["database"] is True


class TestTargets:
    def test_create_then_fetch(self, client):
        r = client.post("/api/v1/targets", json={
            "domain": "Example.COM", "program": "Example VDP", "notes": "in scope: *.example.com",
        })
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["domain"] == "example.com"
        assert body["program"] == "Example VDP"
        assert body["notes"] == "in scope: *.example.com"
        assert body["status"] == "active"

        r = client.get("/api/v1/targets/example.com")
        assert r.status_code == 200
        assert r.json()["program"] == "Example VDP"

    def test_duplicate_is_409_regardless_of_case(self, client):
        assert client.post("/api/v1/targets", json={"domain": "example.com"}).status_code == 201
        assert client.post("/api/v1/targets", json={"domain": "EXAMPLE.com"}).status_code == 409

    @pytest.mark.parametrize("bad", [
        "http://example.com", "example.com/path", "-oG/tmp/x", "exa mple.com",
        "example", "192.0.2.1", "a..example.com", "example.com;id",
    ])
    def test_rejects_values_that_are_not_a_domain(self, client, bad):
        r = client.post("/api/v1/targets", json={"domain": bad})
        assert r.status_code == 422, r.text
        assert client.get("/api/v1/targets").json() == []

    def test_update_and_delete(self, client, seeded):
        r = client.patch("/api/v1/targets/example.com", json={"status": "paused", "notes": "hold"})
        assert r.status_code == 200
        assert r.json()["status"] == "paused"
        assert r.json()["notes"] == "hold"
        assert client.patch("/api/v1/targets/example.com", json={"status": "bogus"}).status_code == 400

        assert client.delete("/api/v1/targets/example.com").status_code == 204
        assert client.get("/api/v1/targets/example.com").status_code == 404
        # cascade: the scan and its findings went with the target
        assert client.get("/api/v1/scans").json() == []
        assert client.get("/api/v1/vulns").json() == []

    def test_summary_counts_findings_through_scans(self, client, seeded):
        r = client.get("/api/v1/targets/example.com/summary")
        assert r.status_code == 200, r.text
        s = r.json()
        assert s["total_scans"] == 1
        assert s["subdomain_count"] == 2
        assert s["live_host_count"] == 2
        assert s["vuln_count"] == 2
        assert s["critical_vulns"] == 1
        assert s["last_risk_score"] == 85
        assert s["last_scan"].startswith("2026-01-01T10:00")


class TestScans:
    def test_list_get_results(self, client, seeded):
        scans = client.get("/api/v1/scans", params={"domain": "example.com"}).json()
        assert [s["id"] for s in scans] == [seeded["scan_id"]]
        assert scans[0]["target_domain"] == "example.com"
        assert scans[0]["completed_at"].startswith("2026-01-01T10:05")

        r = client.get(f"/api/v1/scans/{seeded['scan_id']}/results")
        assert r.status_code == 200, r.text
        res = r.json()
        assert res["domain"] == "example.com"
        assert res["ports"] == [{"host": "192.0.2.10", "port": 22, "service": "ssh"}]
        assert res["summary"]["by_severity"] == {"critical": 1, "info": 1}
        assert res["summary"]["js_findings"] == 1

    def test_trigger_requires_registered_target(self, client):
        r = client.post("/api/v1/scans", json={"domain": "example.com", "mode": "quick"})
        assert r.status_code == 404

    def test_trigger_rejects_unknown_mode(self, client, seeded):
        r = client.post("/api/v1/scans", json={"domain": "example.com", "mode": "nuke"})
        assert r.status_code == 422

    def test_trigger_creates_pending_scan_and_dispatches(self, client, seeded, monkeypatch):
        calls = []
        monkeypatch.setattr(
            "backend.api.scans._dispatch_scan",
            lambda domain, mode, scan_id, bg: calls.append((domain, mode, scan_id)) or "celery",
        )
        r = client.post("/api/v1/scans", json={"domain": "example.com", "mode": "quick"})
        assert r.status_code == 202, r.text
        scan_id = r.json()["scan_id"]
        assert calls == [("example.com", "quick", scan_id)]
        assert client.get(f"/api/v1/scans/{scan_id}").json()["status"] == "pending"

    def test_delete_scan(self, client, seeded):
        assert client.delete(f"/api/v1/scans/{seeded['scan_id']}").status_code == 204
        assert client.get(f"/api/v1/scans/{seeded['scan_id']}").status_code == 404


class TestFindings:
    def test_subdomains_and_live_hosts(self, client, seeded):
        subs = client.get("/api/v1/subdomains/target/example.com").json()
        assert sorted(s["subdomain"] for s in subs) == ["api.example.com", "www.example.com"]
        assert all(s["discovered_at"] for s in subs)

        only_crt = client.get("/api/v1/subdomains", params={"domain": "example.com", "source": "crt.sh"}).json()
        assert [s["subdomain"] for s in only_crt] == ["www.example.com"]

        r = client.get("/api/v1/subdomains/target/example.com/live")
        assert r.status_code == 200, r.text
        hosts = {h["url"]: h for h in r.json()}
        assert set(hosts) == {"https://api.example.com", "https://www.example.com"}
        assert hosts["https://api.example.com"]["server"] == "nginx"
        assert hosts["https://api.example.com"]["waf"] == "cloudflare"

        forbidden = client.get("/api/v1/subdomains/target/example.com/live", params={"status_code": 403}).json()
        assert [h["url"] for h in forbidden] == ["https://www.example.com"]

    def test_vulnerabilities(self, client, seeded):
        r = client.get("/api/v1/vulns", params={"domain": "example.com", "severity": "critical"})
        assert r.status_code == 200, r.text
        (v,) = r.json()
        assert v["vulnerability_name"] == "Exposed .git"
        assert v["target_domain"] == "example.com"
        assert v["discovered_at"]

        assert client.get(f"/api/v1/vulns/{v['id']}").json()["template_id"] == "git-config"
        assert len(client.get("/api/v1/vulns/target/example.com").json()) == 2
        assert client.get("/api/v1/vulns/target/other.example").status_code == 404

        stats = client.get("/api/v1/vulns/stats").json()
        assert stats["total"] == 2
        assert stats["critical"] == 1
        assert stats["by_target"] == {"example.com": 2}

    def test_findings_of_another_target_are_not_mixed_in(self, client, seeded, sqlite_db):
        with sqlite_db() as db:
            other = Target(domain="example.org")
            db.add(other)
            db.flush()
            scan = Scan(target_id=other.id, scan_type="quick", status="completed")
            db.add(scan)
            db.flush()
            db.add(Vulnerability(scan_id=scan.id, vulnerability_name="Other", severity="high",
                                 matched_at="https://example.org"))
            db.add(LiveHost(scan_id=scan.id, url="https://example.org", status_code=200))
            db.commit()

        assert len(client.get("/api/v1/vulns/target/example.com").json()) == 2
        assert len(client.get("/api/v1/vulns/target/example.org").json()) == 1
        assert len(client.get("/api/v1/subdomains/target/example.org/live").json()) == 1
        assert client.get("/api/v1/targets/example.org/summary").json()["vuln_count"] == 1


class TestDashboard:
    def test_overview(self, client, seeded):
        r = client.get("/api/v1/dashboard/overview")
        assert r.status_code == 200, r.text
        o = r.json()
        assert (o["total_targets"], o["total_scans"], o["total_subdomains"]) == (1, 1, 2)
        assert (o["total_live_hosts"], o["total_vulns"], o["critical_vulns"]) == (2, 2, 1)
        assert o["avg_risk_score"] == 85.0

    def test_average_risk_uses_latest_score_of_each_target(self, client, seeded, sqlite_db):
        # Two targets whose latest scores are equal must both count (the old
        # code de-duplicated by score value), and an older score must not.
        with sqlite_db() as db:
            other = Target(domain="example.org")
            db.add(other)
            db.flush()
            db.add(RiskScore(target_id=other.id, asset_type="scan", asset_id="s-old", score=5,
                             calculated_at=datetime(2020, 1, 1)))
            db.add(RiskScore(target_id=other.id, asset_type="scan", asset_id="s-new", score=85,
                             calculated_at=datetime(2031, 1, 1)))
            db.add(RiskScore(target_id=seeded["target_id"], asset_type="scan", asset_id="s-prev",
                             score=15, calculated_at=datetime(2020, 1, 1)))
            db.commit()
        assert client.get("/api/v1/dashboard/overview").json()["avg_risk_score"] == 85.0

    def test_recent_changes(self, client, seeded):
        r = client.get("/api/v1/dashboard/recent-changes")
        assert r.status_code == 200, r.text
        assert r.json()[0]["asset_id"] == "192.0.2.10:22"
        assert r.json()[0]["domain"] == "example.com"

    def test_top_risks(self, client, seeded):
        r = client.get("/api/v1/dashboard/top-risks")
        assert r.status_code == 200, r.text
        assert r.json() == [{
            "domain": "example.com", "risk_score": 85, "risk_label": "CRITICAL",
            "vuln_count": 2, "critical_vulns": 1,
        }]

    def test_activity(self, client, seeded):
        r = client.get("/api/v1/dashboard/activity", params={"days": 3})
        assert r.status_code == 200, r.text
        points = r.json()
        assert len(points) == 3
        assert points[-1]["scans"] == 1
        assert points[-1]["vulns_found"] == 2
