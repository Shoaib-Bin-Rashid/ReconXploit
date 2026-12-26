"""
cli.py (target management and result display) against real SQLite tables.
"""

import json

import pytest
from click.testing import CliRunner

import cli as cli_module
from backend.models.models import Change, LiveHost, Port, Scan, Target, Vulnerability


@pytest.fixture
def run(sqlite_db, _isolated_data_dir, monkeypatch):
    # cli.py resolves data/targets.txt next to itself; keep it out of the checkout.
    monkeypatch.setattr(cli_module, "TARGETS_FILE", _isolated_data_dir / "data" / "targets.txt")
    runner = CliRunner()

    def _run(*args):
        result = runner.invoke(cli_module.cli, list(args), catch_exceptions=False)
        return result

    return _run


@pytest.fixture
def findings(sqlite_db):
    """A scan with findings that are linked to the scan only, as the pipeline stores them."""
    with sqlite_db() as db:
        target = Target(domain="example.com")
        db.add(target)
        db.flush()
        scan = Scan(target_id=target.id, scan_type="full", status="completed")
        db.add(scan)
        db.flush()
        db.add_all([
            LiveHost(scan_id=scan.id, url="https://api.example.com", status_code=200),
            Port(scan_id=scan.id, ip_address="192.0.2.10", port=6379, protocol="tcp",
                 state="open", service_name="redis", is_sensitive=True),
            Vulnerability(scan_id=scan.id, vulnerability_name="Exposed Git config", severity="critical",
                          matched_at="https://api.example.com/.git/config", status="new"),
            Vulnerability(scan_id=scan.id, vulnerability_name="Old TLS", severity="low",
                          matched_at="https://api.example.com", status="new"),
            Change(scan_id=scan.id, target_id=target.id, change_type="new_sensitive_port",
                   asset_type="port", asset_identifier="192.0.2.10:6379", severity="high",
                   is_significant=True),
        ])
        db.commit()


def test_add_list_remove_target(run, sqlite_db, _isolated_data_dir):
    targets_file = _isolated_data_dir / "data" / "targets.txt"

    assert run("add-target", "Example.COM", "--org", "Example Corp").exit_code == 0
    assert run("add-target", "example.com.au").exit_code == 0
    with sqlite_db() as db:
        assert sorted(t.domain for t in db.query(Target)) == ["example.com", "example.com.au"]
        assert db.query(Target).filter_by(domain="example.com").one().organization == "Example Corp"
    assert "example.com | Example Corp" in targets_file.read_text()

    assert "example.com" in run("list-targets").output

    # removing example.com must not take example.com.au with it
    assert run("remove-target", "example.com", "--confirm").exit_code == 0
    with sqlite_db() as db:
        assert [t.domain for t in db.query(Target)] == ["example.com.au"]
    lines = [l for l in targets_file.read_text().splitlines() if l and not l.startswith("#")]
    assert len(lines) == 1 and lines[0].startswith("example.com.au |")


@pytest.mark.parametrize("bad", ["http://example.com", "192.0.2.1", "example.com/x"])
def test_add_target_rejects_non_domains(run, sqlite_db, bad):
    result = run("add-target", bad)
    assert result.exit_code == 2
    with sqlite_db() as db:
        assert db.query(Target).count() == 0


def test_show_results_reads_findings_through_the_scan(run, findings):
    summary = run("show-results", "example.com").output
    assert "Live Hosts:  1" in summary
    assert "Critical: 1" in summary
    assert "Significant Changes: 1" in summary

    vulns = json.loads(run("show-results", "example.com", "-t", "vulns", "--json").output)
    assert {v["name"] for v in vulns} == {"Exposed Git config", "Old TLS"}

    critical = json.loads(run("show-results", "example.com", "-t", "vulns", "-s", "critical", "--json").output)
    assert [v["matched_at"] for v in critical] == ["https://api.example.com/.git/config"]

    ports = json.loads(run("show-results", "example.com", "-t", "ports", "--json").output)
    assert ports == [{"ip": "192.0.2.10", "port": 6379, "service": "redis", "version": None}]

    changes = json.loads(run("show-results", "example.com", "-t", "changes", "--json").output)
    assert changes[0]["asset"] == "192.0.2.10:6379"
