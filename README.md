# ReconXploit

[![CI](https://github.com/Shoaib-Bin-Rashid/ReconXploit/actions/workflows/ci.yml/badge.svg)](https://github.com/Shoaib-Bin-Rashid/ReconXploit/actions/workflows/ci.yml)

ReconXploit runs a fixed reconnaissance pipeline against one domain. It calls
existing open-source tools (subfinder, httpx, naabu, nmap, nuclei and others),
parses their output, stores the results in PostgreSQL and in text files,
compares each scan with the previous one, and computes a risk score. The same
pipeline can be started from a command line, from a FastAPI REST API, or from a
Celery task.

It does not contain scanning or exploitation logic of its own beyond HTTP
fetching and regular expressions for JavaScript files. What it adds is the
orchestration, parsing, storage, diffing and scoring around those tools.

## Authorized targets only

Most steps of a scan send traffic to the target: HTTP probing, TCP port
scanning with service detection, and nuclei templates. Run it only against
systems you own or have written permission to test, and stay inside the scope
you were given. Port scanning is aimed at the IP addresses that the target's
hostnames resolve to; on shared hosting or a CDN those addresses belong to
someone else. You are responsible for how you use it.

## What a scan does

A full scan runs nine steps in order. The code numbers them as phases 1 to 8,
with alerting as 7b.

| # | Step | Tools called | What it does |
|---|------|--------------|--------------|
| 1 | Subdomain discovery | subfinder, assetfinder, amass (`-passive`), findomain, and an HTTPS query to crt.sh | Collects hostnames from third-party sources. A name is kept only if it is the target domain or a subdomain of it. No traffic goes to the target. |
| 2 | Live host probing | httpx | Probes each name on 9 web ports and records URL, status code, title, server header, IP, detected technologies and CDN/WAF flag. |
| 3 | Port scan | naabu, nmap | naabu checks 41 TCP ports on the IPs from step 2; nmap (`-sV -sC`) then fingerprints the open ones. If naabu is missing or finds nothing, nmap scans the same list directly. A UDP pass over 16 ports and OS detection run only as root. Ports on a list of 28 sensitive services (SSH, databases, Redis, Docker and so on) are flagged. |
| 4 | Vulnerability scan | nuclei | Runs templates tagged `cve,misconfig,exposure,default-login,takeover` at severities critical, high and medium, and stores template id, name, severity, matched URL, CVE and CVSS. |
| 5 | JavaScript analysis | gau, falling back to waybackurls; built-in HTTP fetch | Collects URLs from archives and from the HTML of up to 20 live hosts, downloads in-scope `.js` files (2 MB cap each), and applies 16 regular expressions for secrets and 8 for endpoints. Secret values are redacted before they are stored. |
| 6 | Change detection | none | Compares the scan with a JSON snapshot of the previous one (subdomains, live hosts, ports, vulnerabilities, JS findings) and records typed changes such as `new_sensitive_port` or `waf_removed`. The first scan only saves the baseline. |
| 7 | Risk score | none | Adds fixed weights for vulnerabilities, sensitive ports, JS findings, hosts without a WAF and significant changes. Each category is capped and the total is capped at 100. |
| 7b | Alerts | Telegram, Discord or Slack webhooks | Sends one summary message per scan to the channels enabled in `config/settings.yaml`, when the score is 40 or more or there is a significant change, a critical vulnerability or a JS secret. All channels are off by default. |
| 8 | Screenshots | gowitness, else headless Chrome, else built-in HTTP fetch | Captures up to 200 live URLs. With neither browser tool available it saves a text preview (status, title, first 2 KB of HTML) instead of an image. |

After the last step the command-line scanner writes `data/outputs/<domain>_report.json`
and a single-file HTML report in `data/reports/`. Each step also appends a text
file under `data/<step>/<domain>.txt`.

### External tools

All eleven binaries are optional at run time: when one is missing, the step logs
a warning and returns nothing. In practice a scan is only useful with subfinder
(or another discovery tool) and httpx, because every later step works on the
hosts those two find.

| Tool | Used in | Without it |
|------|---------|------------|
| subfinder, assetfinder, amass, findomain | 1 | Fewer sources; crt.sh is still queried |
| httpx (ProjectDiscovery) | 2 | No live hosts, so steps 3, 4, 5 and 8 have no input |
| naabu | 3 | nmap scans the port list directly (slower) |
| nmap | 3 | No port results |
| nuclei | 4 | No vulnerability results |
| gau, waybackurls | 5 | Only scripts linked from the live hosts' HTML are analysed |
| gowitness, or Chrome/Chromium | 8 | Text preview instead of screenshots |

`scripts/install_tools.sh` installs the Go-based ones with `go install`. nmap
and findomain have to be installed separately.

The Python `httpx` package (a test dependency) installs a command that is also
called `httpx`. If it comes first on `PATH`, point the tool at the
ProjectDiscovery binary with `tools.httpx` in `config/settings.yaml` or the
`RECON_TOOL_HTTPX` environment variable.

### Scan modes

| Mode | Steps |
|------|-------|
| `passive` | 1 only |
| `quick` | 1 and 2 |
| `full` (default) | all |
| `deep` | currently identical to `full` |
| `auto` | scheduler loop over the targets in `data/targets.txt`, each in its own mode (`full` unless the file says otherwise); a target whose last score was 60 or more is rescanned sooner |

## Technology

- Python 3.11
- Click and Rich for the two command-line programs
- FastAPI and Pydantic 2 for the REST API (28 routes under `/api/v1`, plus `/health`)
- SQLAlchemy 2 with PostgreSQL (14 tables)
- Celery with Redis for queued scans (optional)
- Jinja2 for the HTML report
- pytest for the tests; GitHub Actions for CI

## Install

```bash
git clone https://github.com/Shoaib-Bin-Rashid/ReconXploit.git
cd ReconXploit
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt

bash scripts/install_tools.sh        # optional; read it first
```

Configuration lives in `config/settings.yaml`. Every value read from it can be
overridden with an environment variable prefixed `RECON_` (for example
`RECON_DB_PASSWORD`, `RECON_DB_HOST`, `RECON_TOOL_NMAP`) or in a `.env` file.

PostgreSQL is needed for the API, for `cli.py` and for stored history:

```bash
createdb reconxploit
python cli.py init-db                # creates the tables
python cli.py health                 # database, Redis and tool check
```

Without a database, `reconxp.py` still runs: each step logs that it could not
store its rows and the text files, snapshot and reports are written as usual.

## Run

Run everything from the repository root.

```bash
# One scan from the command line
python reconxp.py example.com                  # full
python reconxp.py example.com --mode quick
python reconxp.py example.com --mode passive

# Scheduler loop over data/targets.txt (Ctrl+C to stop)
python reconxp.py --mode auto --interval 1800
python reconxp.py --status

# Targets and stored results (needs PostgreSQL)
python cli.py add-target example.com --org "Example Corp"
python cli.py list-targets
python cli.py show-results example.com
python cli.py show-results example.com -t vulns --severity critical
python cli.py show-results example.com -t ports --json
python cli.py remove-target example.com
```

The target must be a plain domain name. URLs, paths, IP addresses and anything
starting with `-` are rejected before any tool is started.

REST API:

```bash
uvicorn backend.main:app --port 8000           # interactive docs at /docs

curl -X POST localhost:8000/api/v1/targets -H 'content-type: application/json' \
     -d '{"domain": "example.com"}'
curl -X POST localhost:8000/api/v1/scans -H 'content-type: application/json' \
     -d '{"domain": "example.com", "mode": "quick"}'
curl localhost:8000/api/v1/scans/<scan_id>/results
```

`POST /api/v1/scans` tries to hand the scan to Celery and, if that raises,
runs it as a FastAPI background task in the API process.

```bash
celery -A backend.tasks.celery_app worker --loglevel=info
celery -A backend.tasks.celery_app beat          # optional: fires due scheduled scans
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The suite needs no recon tool, no PostgreSQL, no Redis and no network. A fixture
in `tests/conftest.py` fails any test that opens a socket, resolves a name or
starts a process, makes the database unreachable unless a test asks for the
in-memory SQLite one, and redirects everything written under `data/` to a
temporary directory.

What the tests cover:

- `tests/integration/test_pipeline_offline.py` runs the whole pipeline through
  the command-line scanner, the scheduler and the API-to-Celery path, with
  canned tool output in place of the binaries and SQLite in place of PostgreSQL,
  and checks the stored rows, the scope filter, the change detection on a second
  scan, the risk score, the alert payload and the reports.
- `tests/integration/test_api_sqlite.py` and `test_cli_sqlite.py` run the
  routers' and `cli.py`'s real queries against SQLite.
- `tests/unit/test_scope.py` covers target validation and scope matching.
- The remaining unit tests cover the parsers (httpx JSON, naabu, nmap XML,
  nuclei JSONL), the secret and endpoint patterns, de-duplication, the diff
  engine, risk scoring, the scheduler state, the retry wrapper, the cache and
  the rate limiter. Many of the older ones mock the database session.

CI runs this suite on every push to `main` and on every pull request.

## Limits

- **The real tools are never run in the tests or in CI.** Parsers are tested
  against output written in the format the code expects, not against captured
  output of current tool versions. Flags and output formats of those tools
  change between releases.
- **The API has no authentication.** Anyone who can reach it can register
  targets, read findings and start scans. Keep it on localhost or behind your
  own access control. Its rate limiter is in memory and trusts
  `X-Forwarded-For`.
- Targets are single domains. There are no IP or CIDR targets and no exclusion
  list for out-of-scope subdomains.
- `deep` mode does the same as `full`. The wider port range and the intrusive
  nuclei profile that exist in the modules are not reachable from any entry
  point. `--force` only prints a message.
- `python cli.py scan` queues a Celery task; if the broker is unreachable it
  falls back to running subdomain discovery only.
- The Celery task is tested in eager mode only. It has not been run in CI
  against a real Redis broker or worker.
- The secret detection is regular expressions over downloaded JavaScript, so it
  produces false positives and misses anything obfuscated.
- Most of `config/settings.yaml` is not read. Only the `database`, `redis`,
  `tools`, `notifications` (telegram, discord, slack) and two `scanning` keys
  are used. The alert rules, risk weights, wordlists, e-mail, storage cleanup,
  logging, security, feature flag, performance and scheduler blocks have no
  effect; the risk weights come from `backend/modules/risk_scoring.py`.
- The scheduler keeps its state in `data/scheduler_state.json`, loaded once at
  start. The `/api/v1/scheduler` endpoints edit that file from the API process
  and a scheduler already running in another process does not see the change.
- `cli.py` and the scheduler disagree on the columns of `data/targets.txt`
  (after the domain, `cli.py` writes organization, description, status and date;
  the scheduler expects program, mode, status and interval). Targets added with
  `cli.py` are therefore scheduled as full scans every 24 hours.
- There are no database migrations; tables are created with
  `Base.metadata.create_all`. Live hosts, ports and findings are linked to their
  scan but not to individual subdomain or host rows.
- The HTML report loads Tailwind, Chart.js and fonts from public CDNs when it
  is opened.
- Files under `data/` contain the findings of your scans. The directory is
  git-ignored; treat it as sensitive.
- `frontend/` is an unfinished Next.js dashboard prototype. Its API client was
  never committed, so it does not build, and it is not built in CI. See
  `frontend/README.md`.
- `Dockerfile` and `docker-compose.yml` are provided but are not built or tested
  in CI.
- `docs/ARCHITECTURE.md` is the original design document and describes planned
  features that were not built.

## Layout

```
reconxp.py              scanner command line (single scan, scheduler loop)
cli.py                  target management and result display
backend/
  modules/              one module per pipeline step, plus the scheduler
  api/                  FastAPI routers
  tasks/                Celery app and tasks
  models/               SQLAlchemy models and session handling
  utils/                tool runner with retries, scope checks, de-duplication,
                        text-file writers, HTML report, cache, rate limiter
  core/config.py        settings (YAML plus RECON_* environment variables)
config/settings.yaml    configuration
scripts/install_tools.sh
tests/                  unit and integration tests (offline)
frontend/               unfinished dashboard prototype
```
