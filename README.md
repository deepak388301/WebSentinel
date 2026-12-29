# 🛡 WebSentinel

**Intelligent Web Attack Investigation Platform**

WebSentinel is a lightweight security monitoring platform that sits in front of a web application as a reverse proxy and WAF-style inspection layer. It watches incoming requests, detects common web attacks, scores their severity, and presents the findings through a live dashboard.

Unlike active scanners such as Burp Suite or OWASP ZAP, WebSentinel passively inspects live traffic and answers practical questions such as:

- Is someone attacking the site right now?
- What type of attack is it?
- Which endpoint is being targeted?
- How serious is the activity?
- What remediation should be applied?

The current implementation focuses on request inspection, logging, incident creation, and automatic blocking of high-severity attacks.

---

## ✨ Features

| Feature | Description |
|---|---|
| 📊 Live Request Monitoring | Every incoming HTTP request is logged in real time |
| 🚨 Attack Detection | SQL Injection, XSS, Path Traversal, Brute Force, Directory Enumeration, Command Injection, NoSQL Injection, SSRF, XXE |
| 📊 Attack Coverage Report | Per-class detection rate on a 157-payload corpus (real payloads from PayloadsAllTheThings/SecLists/fuzzdb), with documented blind spots — [docs/attack-coverage.md](docs/attack-coverage.md) |
| 📝 Automatic Incident Creation | Suspicious requests become structured, trackable incidents |
| 📈 Risk Scoring | Each finding receives a 0–100 score and a severity classification |
| 📋 CVSS / VAPT Reporting | Indicative CVSS v3.1 estimates, evidence, remediation, and references in downloadable reports ([scoring notes](docs/cvss-scoring.md)) |
| 🎯 MITRE ATT&CK Mapping | Incidents include a relevant MITRE technique ID |
| 💡 Explainability | Findings include evidence and remediation guidance |
| 📊 Analytics Dashboard | The UI displays attack trends and summary statistics |
| 🛡️ Automatic Blocking | Critical and High severity findings are blocked before reaching the backend |
| 🔐 Dashboard Authentication | Single-admin login with rate-limiting, CSRF protection, and secure session cookies |
| 🛡️ CSP Nonces | Per-request Content Security Policy nonces on all inline scripts and styles |
| 📧 Email Alerting | Optional SMTP alerting for Critical/High incidents with per-IP cooldown |

---

## 🏗 How it works

The request lifecycle is straightforward:

1. A client sends a request to the WebSentinel proxy.
2. The app collects request metadata such as IP address, method, URL, headers, payload, and user agent.
3. The detection engine runs the payload through multiple detector modules.
4. If a detector matches, the risk engine scores the finding and creates an incident.
5. If the finding is Critical or High severity, the request is blocked (403 Forbidden). Otherwise, it is forwarded to the backend.
6. The dashboard reads the stored data to show recent activity and analytics.

```text
Client → WebSentinel Proxy → Inspect request → Run detectors → Score risk → Save incident → Forward/Block → Dashboard
```

---

## 🧰 Tech Stack

| Technology | Category | Purpose |
|---|---|---|
| Python | Language | Backend logic and detection rules |
| Flask | Web Framework | Routes, request handling, and templates |
| Flask-SQLAlchemy | ORM | Database models and persistence |
| Flask-Migrate / Alembic | Migrations | Schema versioning and migration management |
| PostgreSQL | Database | Stores requests and incidents (via Docker Compose) |
| HTML / Bootstrap | Frontend | Dashboard UI |
| JavaScript | Frontend | Basic dashboard interactivity |
| Chart.js | Charting | Analytics visuals |
| pytest | Testing | Regression tests for core logic |

---

## 📂 Project Structure

```text
WebSentinel/
├── proxy_app.py                # Main Flask app and proxy logic
├── start_websentinel.sh        # Starts the app (migrations + Gunicorn)
├── Dockerfile                  # Container image (runs as non-root)
├── docker-compose.yml          # App + PostgreSQL stack
├── requirements.txt            # Runtime dependencies
├── requirements-dev.txt        # Runtime + test/documentation dependencies
├── detectors/                  # Attack detection modules
│   ├── __init__.py
│   ├── sql.py
│   ├── xss.py
│   ├── traversal.py
│   ├── brute_force.py
│   ├── enumeration.py
│   ├── command_injection.py
│   ├── nosql_injection.py
│   ├── ssrf.py
│   └── xxe.py
├── database/
│   ├── models.py               # Request and Incident SQLAlchemy models
│   └── init_db.py              # Database initialization/reset/seeding
├── utils/
│   ├── risk_engine.py          # Risk scoring and severity mapping
│   ├── cvss.py                 # CVSS v3.1 base scoring and attack-type estimates
│   ├── alerting.py             # Email alerts via Gmail API (OAuth)
│   ├── ip_blocklist.py         # Blocked-IP management + auto-blocking
│   ├── rate_limit.py           # In-memory per-IP rate limiting
│   └── reference_helpers.py    # MITRE / OWASP reference lookups
├── templates/                  # Dashboard HTML templates
│   ├── base.html
│   ├── login.html
│   ├── home.html
│   ├── live_monitor.html
│   ├── incidents.html
│   ├── analytics.html
│   ├── blocklist.html
│   └── settings.html
├── static/                     # Bootstrap/Chart.js vendor assets
├── migrations/                 # Alembic migrations (flask db upgrade)
├── tests/                      # Regression tests
│   ├── conftest.py
│   └── test_*.py
└── docs/
   ├── architecture-diagram.svg
   └── cvss-scoring.md
```

---

## 🌐 Deployment Model

The current implementation is a Flask-based reverse proxy that inspects all traffic and automatically blocks Critical and High severity attacks. Medium and Low severity findings are logged and forwarded.

### Important note

This project currently focuses on local development and lightweight deployment. It does not implement TLS termination inside the Flask app by itself. In production, you should place it behind a reverse proxy or run it behind a TLS-terminating layer such as Nginx, Traefik, or Gunicorn with certificates.

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10+
- pip
- Docker and Docker Compose

### Installation

```bash
git clone https://github.com/deepak388301/WebSentinel.git
cd WebSentinel
pip install -r requirements-dev.txt
```

### Start the full stack (Docker Compose)

```bash
docker compose up -d
```

This starts both PostgreSQL and the WebSentinel app in containers. The app
runs database migrations automatically on startup. The dashboard is
available at `http://127.0.0.1:8080/websentinel/`.

> **Targeting a service on your host machine?** Inside a container,
> `127.0.0.1` refers to the container itself, not the host. Use
> `host.docker.internal` (Mac/Windows) or `--network=host` (Linux) as
> `WEBSENTINEL_TARGET`. Docker Compose already maps `host.docker.internal`
> for you via `extra_hosts` in the compose file.

### Initialize the database

Local runs default to a SQLite file (`instance/websentinel.db`) with no
setup required. If you want to manage the schema manually, or use
PostgreSQL outside Docker:

```bash
python database/init_db.py            # run all migrations
python database/init_db.py --reset    # downgrade to base, then re-apply
python database/init_db.py --seed     # insert sample data for the dashboard
```

### Run tests

```bash
pytest -q
```

### Run the app locally

1. Copy the example environment file and adjust it for your setup:

```bash
cp .env.example .env
```

2. Make sure the target site is already running. WebSentinel must forward requests to a real upstream application. For a quick local test, start any simple site first:

```bash
mkdir -p /tmp/websentinel-target && cd /tmp/websentinel-target && python -m http.server 9000
```

3. Start WebSentinel:

```bash
./start_websentinel.sh
```

The script applies database migrations automatically and serves the proxy
and dashboard on a single port (`http://localhost:8080`). You can also run
it directly with the Flask dev server:

```bash
python proxy_app.py
```

Required environment variables:

```bash
WEBSENTINEL_ADMIN_PASS=<strong-password>       # REQUIRED — the app refuses to start without it
WEBSENTINEL_SECRET_KEY=<random-secret>         # REQUIRED — used to sign dashboard sessions
WEBSENTINEL_TARGET=http://127.0.0.1:9000       # upstream target
```

Optional environment variables (with defaults):

```bash
WEBSENTINEL_PORT=8080                  # proxy + dashboard port
WEBSENTINEL_DB_URI=                    # default: SQLite (instance/websentinel.db); docker-compose sets PostgreSQL
WEBSENTINEL_SECRET_KEY=                # REQUIRED — no fallback in production
```

> The app loads these from `.env` automatically (python-dotenv) whenever the
> file is present, so `cp .env.example .env` + editing it is enough.

Email alerting via the Gmail API (optional — one email per attacker IP per cooldown):

```bash
WEBSENTINEL_ALERT_ENABLED=false                # set true to enable
WEBSENTINEL_ALERT_EMAIL=you@gmail.com          # the Gmail account that receives alerts
WEBSENTINEL_ALERT_COOLDOWN_MINUTES=60          # suppress repeat alerts for this long
```

**No SMTP, no app passwords.** Alerts are sent through the Gmail API using
OAuth. Two files are needed:

1. **`credentials.json`** — an OAuth client of type *Desktop app* from
   [Google Cloud Console](https://console.cloud.google.com/apis/credentials)
   (see "One-time setup" below). Drop it in the WebSentinel directory.
2. **`token.json`** — created by the one-time login (see below). It's a
   secret — `.gitignore`d — so back it up if you move machines.

### One-time setup (Gmail API)

1. Go to [Google Cloud Console](https://console.cloud.google.com/) → create
   a project (or pick one).
2. **APIs & Services → Library** → search for *Gmail API* → **Enable**.
3. **APIs & Services → OAuth consent screen** → External → add your email as
   a test user (the app only needs `gmail.send`, so no verification is
   required for personal use).
4. **APIs & Services → Credentials → Create Credentials → OAuth client ID →
   Desktop app** → download the JSON and save it as `credentials.json` in the
   WebSentinel directory.
5. Enable alerting (`WEBSENTINEL_ALERT_ENABLED=true`) and run the one-time
   login — this opens the browser, signs you into the Gmail account that
   receives alerts, and writes `token.json`:

   ```bash
   python -m utils.alerting authorize
   ```

6. (Optional) Confirm delivery without waiting for an attack:

   ```bash
   python -m utils.alerting send-test --email you@gmail.com
   ```

> **First-run behavior:** if `token.json` is missing, an alert tries to run
> the browser login itself, which only works on a machine with a browser and
> blocks the request until the login completes. Prefer step 5's command.
> If `credentials.json` is missing, the failure is reported clearly in the
> server log **and** shown as a warning on the dashboard Settings page —
> it is never silently dropped.

The token's refresh token expires if unused for ~7 days; just delete
`token.json` and run `python -m utils.alerting authorize` again.

### Running in Docker

The OAuth login must run **locally first** (it needs a browser). Complete
the one-time setup above on your host, then reuse the resulting
`credentials.json` + `token.json` in the container by mounting them:

```yaml
# docker-compose.yml — add to the `app` service:
volumes:
  - ./credentials.json:/app/credentials.json:ro
  - ./token.json:/app/token.json:ro
```

(Optional: the paths are configurable via `WEBSENTINEL_GOOGLE_CREDENTIALS`
and `WEBSENTINEL_GOOGLE_TOKEN` if you mount them elsewhere.)

Then open:

- http://localhost:8080/websentinel/

### Target Management

The backend target that WebSentinel forwards traffic to can be managed from
the dashboard (**Targets** page under `/websentinel/targets`) instead of
editing source code or environment configuration.

Flow:

```text
Client → WebSentinel → active protected target → response → WebSentinel → Client
```

Key points:

- **Only one target is ever active at a time.** The Targets page lets you
  add, edit, enable/disable, delete, and *Test* many configured targets, and
  **Set Active** promotes one enabled target to the active slot — clearing
  `active` on every other row in a single database update. The proxy forwards
  every request to that single active target. There is **no** simultaneous
  multi-target routing (no host- or path-based routing).
- **On first startup**, if the `targets` table is empty, WebSentinel
  auto-creates one row from `WEBSENTINEL_TARGET` (falling back to
  `DEFAULT_TARGET_URL`), marked both enabled and active. After that one-time
  bootstrap the database is the sole source of truth for the active target;
  the environment variable only seeds the initial row and is not re-read on
  every request. If the table is empty for any other reason (e.g. the only
  target was deleted), the proxy falls back to
  `WEBSENTINEL_TARGET`/`DEFAULT_TARGET_URL` directly and logs a clear warning.
- **Security model — informational notice, not a hard block.** Target URLs
  are validated server-side (absolute `http`/`https` only, hostname required,
  no embedded credentials, trailing slashes stripped, no exact duplicates).
  A target that points at a loopback/private/link-local address (for example
  `http://127.0.0.1:9000` or `http://localhost:5173`) is **accepted** — such
  internal backends are a legitimate, common deployment — and the UI shows a
  "Private/internal" badge asking you to confirm the choice. The same
  IP-classification logic as the SSRF detector (`detectors/ssrf.py`) is used,
  so the notice never disagrees with the detector. The optional **Test**
  action uses the already-validated stored URL with a short timeout and
  `allow_redirects=False` (a redirect to an internal address would be a
  classic SSRF bypass), and never affects proxy behavior.
- Every management action requires the dashboard admin login and is a
  CSRF-protected POST; deletion requires explicit confirmation.

Rate limiting (proxy traffic, not the dashboard):

```bash
WEBSENTINEL_RATE_LIMIT=100                 # requests per window per client IP (0 disables)
WEBSENTINEL_RATE_LIMIT_WINDOW=60           # window in seconds
```

Exceeding the limit returns **429 Too Many Requests** with a `Retry-After`
header; the IP is allowed again once the window slides past the oldest
request. Rate limiting is a *temporary throttle* — it never writes to the
blocklist (403 auto-blocks come only from the attack detectors), and the
login endpoint has its own separate throttle. The limiter is in-memory, so
keep a single Gunicorn worker per instance (the default).

Client IP detection: WebSentinel uses the raw socket peer and ignores
client-supplied `X-Forwarded-For` (it rewrites it on the way out), so IPs
can't be spoofed. If you run behind a **single trusted reverse proxy**
(Nginx, Traefik, Cloudflare, ...), set `WEBSENTINEL_TRUST_PROXY=true` — the
real client IP is then read from the right-most `X-Forwarded-For` entry
(the one your trusted proxy appends), so each real client gets its own
rate-limit bucket.

### Test the setup

You can generate a sample suspicious request with:

```bash
curl "http://127.0.0.1:8080/search?q=<script>alert(1)</script>"
```

Then visit the dashboard to review the stored request and incident.

---

## 🔍 Detected Attack Types

| Attack Type | Detection Method | MITRE Technique |
|---|---|---|
| SQL Injection | Keyword and regex matching for UNION SELECT, tautologies, comments, and other common patterns | T1190 |
| Cross-Site Scripting (XSS) | Script tag and JavaScript event-handler pattern matching | T1059.007 |
| Path Traversal | `../` sequences and sensitive path patterns | T1083 |
| Brute Force | Repeated failed authentication activity tracking | T1110 |
| Directory Enumeration | Scanner-style path probing such as `.env`, `.git`, and admin paths | T1595.003 |
| Command Injection | Shell metacharacter and command separator pattern matching | T1059 |
| NoSQL Injection | MongoDB-specific operator injection patterns (`$where`, `$ne`, `$gt`) | T1190 |
| SSRF | Internal IP, cloud metadata URI, and dangerous scheme detection | T1190 |
| XXE | XML external entity patterns in XML-typed request bodies | T1190 |

---

## ⚠️ Current Limitations
# Polish Fix Commands — 8 Remaining Items

Run these in order. Each is self-contained; skip any you don't want. All are PowerShell, run from the repo root.

---

## Quick wins first (1–2 min each)

### #22 — Elevate `information_schema` / `drop table` to Very High

```powershell
@'
from pathlib import Path
p = Path("detectors/sql.py")
s = p.read_text(encoding="utf-8")

fixes = [
    ('(re.compile(r"(\\binformation_schema\\b)", re.IGNORECASE), "information_schema enumeration attempt detected", "High"),',
     '(re.compile(r"(\\binformation_schema\\b)", re.IGNORECASE), "information_schema enumeration attempt detected", "Very High"),'),
    ('(re.compile(r"(\\bdrop\\b\\s+\\btable\\b)", re.IGNORECASE), "DROP TABLE keyword detected", "High"),',
     '(re.compile(r"(\\bdrop\\b\\s+\\btable\\b)", re.IGNORECASE), "DROP TABLE keyword detected", "Very High"),'),
]
for old, new in fixes:
    if old in s:
        s = s.replace(old, new, 1); print("elevated:", old[:60])
    else:
        print("NOT FOUND:", old[:60])
p.write_text(s, encoding="utf-8")
'@ | Set-Content -Encoding UTF8 fix_22.py
.\venv\Scripts\python.exe fix_22.py; Remove-Item fix_22.py
```

### #34 — Guard `request_to_dict` timestamp for None

```powershell
@'
from pathlib import Path
p = Path("proxy_app.py")
s = p.read_text(encoding="utf-8")
old = '"timestamp": _utc_to_ist(req.timestamp).strftime("%Y-%m-%d %H:%M:%S"),'
new = '"timestamp": _utc_to_ist(req.timestamp).strftime("%Y-%m-%d %H:%M:%S") if req.timestamp else None,'
if old in s:
    p.write_text(s.replace(old, new, 1), encoding="utf-8"); print("FIXED request_to_dict timestamp guard")
else:
    print("NOT FOUND — inspect request_to_dict manually")
'@ | Set-Content -Encoding UTF8 fix_34.py
.\venv\Scripts\python.exe fix_34.py; Remove-Item fix_34.py
```

### #31 — Limit `api_incidents_export` unbounded `.all()`

```powershell
@'
from pathlib import Path
p = Path("proxy_app.py")
s = p.read_text(encoding="utf-8")
old = 'incidents = _filter_incidents_query().order_by(Incident.id.desc()).all()'
new = 'incidents = _filter_incidents_query().order_by(Incident.id.desc()).limit(10000).all()'
if old in s:
    p.write_text(s.replace(old, new, 1), encoding="utf-8"); print("FIXED export limit (10000)")
else:
    print("NOT FOUND — inspect api_incidents_export manually")
'@ | Set-Content -Encoding UTF8 fix_31.py
.\venv\Scripts\python.exe fix_31.py; Remove-Item fix_31.py
```

---

## Medium items (5–15 min)

### #17 — Segment-match `_is_login_endpoint`

Replace substring matching with path-segment matching. `auth` will no longer match `author`/`oauth`; `admin` will no longer match `/administrator`.

```powershell
@'
from pathlib import Path
p = Path("detectors/brute_force.py")
s = p.read_text(encoding="utf-8")

old = '''def _is_login_endpoint(url: str) -> bool:
    login_markers = _get_login_paths()
    url_lower = url.lower()
    return any(marker in url_lower for marker in login_markers)'''

new = '''def _is_login_endpoint(url: str) -> bool:
    """True when any path segment contains a configured login marker.

    Segment matching (not substring) so 'auth' doesn't match /author/123
    or /oauth/token, and 'admin' doesn't match /administrator. Query
    strings are ignored — only the path is checked.
    """
    login_markers = _get_login_paths()
    path_only = url.lower().split("?", 1)[0]
    segments = [seg for seg in path_only.split("/") if seg]
    return any(marker in seg for marker in login_markers for seg in segments)'''

if old in s:
    p.write_text(s.replace(old, new, 1), encoding="utf-8"); print("FIXED _is_login_endpoint (segment match)")
else:
    print("NOT FOUND — inspect _is_login_endpoint manually")
'@ | Set-Content -Encoding UTF8 fix_17.py
.\venv\Scripts\python.exe fix_17.py; Remove-Item fix_17.py
```

> **Note:** this still uses `marker in seg` (substring within a segment), so `login` matches `/user-login` (segment `user-login` contains `login`). That's intentional — `login-page`, `my-login`, etc. are legit. If you want strict segment equality instead, change `marker in seg` to `marker == seg`.

### #18 — Extract shared `_make_finding()` for brute force

Both `detect()` and `proxy()`'s repeat-offender branch build the same dict. Extract it.

**Step 1 — add the helper to `detectors/brute_force.py`:**

```powershell
@'
from pathlib import Path
p = Path("detectors/brute_force.py")
s = p.read_text(encoding="utf-8")

# Insert the helper before detect().
old = 'def detect(data: dict):'
new = '''def make_finding(ip: str, count: int) -> dict:
    """Build the Brute Force finding dict. Shared by detect() and the
    proxy's repeat-offender pre-block path so the wording can't drift."""
    return {
        "attack_type": "Brute Force",
        "confidence": "Very High",
        "evidence": f"{count} failed login attempts from {ip} "
                    f"within {TIME_WINDOW_SECONDS} seconds",
        "mitre_technique": "T1110",
        "recommendation": (
            "Implement account lockout or exponential backoff after repeated "
            "failures, add CAPTCHA after N attempts, and enforce rate limiting "
            "per IP on authentication endpoints."
        ),
    }


def detect(data: dict):'''

if old in s and "def make_finding(" not in s:
    p.write_text(s.replace(old, new, 1), encoding="utf-8"); print("added make_finding()")
else:
    print("NOT FOUND or already present")

# Replace the inline dict in detect() with a call.
old_detect = '''    if count >= FAILURE_THRESHOLD:
        return {
            "attack_type": "Brute Force",
            "confidence": "Very High",
            "evidence": f"{count} failed login attempts from {ip} "
                        f"within {TIME_WINDOW_SECONDS} seconds",
            "mitre_technique": "T1110",
            "recommendation": (
                "Implement account lockout or exponential backoff after repeated "
                "failures, add CAPTCHA after N attempts, and enforce rate limiting "
                "per IP on authentication endpoints."
            ),
        }
    return None'''

new_detect = '''    if count >= FAILURE_THRESHOLD:
        return make_finding(ip, count)
    return None'''

s = p.read_text(encoding="utf-8")
if old_detect in s:
    p.write_text(s.replace(old_detect, new_detect, 1), encoding="utf-8"); print("detect() now calls make_finding()")
else:
    print("NOT FOUND — inspect detect() tail manually")
'@ | Set-Content -Encoding UTF8 fix_18a.py
.\venv\Scripts\python.exe fix_18a.py; Remove-Item fix_18a.py
```

**Step 2 — replace the inline dict in `proxy_app.py`:**

```powershell
@'
from pathlib import Path
p = Path("proxy_app.py")
s = p.read_text(encoding="utf-8")

old = '''        if brute_force_repeat_offender and not should_block:
            findings = findings + [calculate_risk({
                "attack_type": "Brute Force",
                "confidence": "High",
                "evidence": f"Repeat offender: {data['ip']} already exceeded the "
                             f"failed-login threshold on this endpoint",
                "mitre_technique": "T1110",
                "recommendation": (
                    "Implement account lockout or exponential backoff after repeated "
                    "failures, add CAPTCHA after N attempts, and enforce rate limiting "
                    "per IP on authentication endpoints."
                ),
            })]'''

new = '''        if brute_force_repeat_offender and not should_block:
            repeat_finding = brute_force.make_finding(data["ip"], brute_force.FAILURE_THRESHOLD)
            repeat_finding["confidence"] = "High"
            repeat_finding["evidence"] = (
                f"Repeat offender: {data['ip']} already exceeded the "
                f"failed-login threshold on this endpoint"
            )
            findings = findings + [calculate_risk(repeat_finding)]'''

if old in s:
    p.write_text(s.replace(old, new, 1), encoding="utf-8"); print("proxy() now uses brute_force.make_finding()")
else:
    print("NOT FOUND — inspect repeat-offender branch manually")
    print("  Select-String -Path proxy_app.py -Pattern 'Repeat offender:' -Context 8,8")
'@ | Set-Content -Encoding UTF8 fix_18b.py
.\venv\Scripts\python.exe fix_18b.py; Remove-Item fix_18b.py
```

> **One nuance:** the repeat-offender path used `confidence: "High"` (not `"Very High"` as `detect()` does), so the shared helper produces `"Very High"` and we override to `"High"` for repeat-offenders. Preserved exactly.

### #36 — Clarify `persist_request_and_incidents` double-scoring

The current code re-scores findings inside `persist` even though `_should_block` already scored them on the 403 path. Make it explicit: document the invariant, and drop the `dict(f)` copy in `proxy()` (which was there to guard against mutation, but `calculate_risk` is now documented pure).

```powershell
@'
from pathlib import Path
p = Path("proxy_app.py")
s = p.read_text(encoding="utf-8")

# 1. Document the purity invariant on persist's re-score guard.
old = '''    persisted = []
    for idx, finding in enumerate(findings):
        if "risk_score" not in finding:
            finding = calculate_risk(finding)'''

new = '''    persisted = []
    for idx, finding in enumerate(findings):
        # calculate_risk is pure (returns a new dict, never mutates). Callers
        # may pass either raw findings (from run_pre_forward_detectors) or
        # already-scored findings (from the 403 path); scoring is idempotent.
        if "risk_score" not in finding:
            finding = calculate_risk(finding)'''

if old in s:
    s = s.replace(old, new, 1); print("documented persist scoring invariant")
else:
    print("NOT FOUND — persist loop anchor")

# 2. Drop the defensive dict(f) copy — calculate_risk is documented pure.
old2 = '    scored_findings = [calculate_risk(dict(f)) for f in findings]'
new2 = '    scored_findings = [calculate_risk(f) for f in findings]'
if old2 in s:
    s = s.replace(old2, new2, 1); print("dropped defensive dict(f) copy")
else:
    print("NOT FOUND — scored_findings line")

p.write_text(s, encoding="utf-8")
'@ | Set-Content -Encoding UTF8 fix_36.py
.\venv\Scripts\python.exe fix_36.py; Remove-Item fix_36.py
```

> **Prerequisite:** this assumes `utils/risk_engine.calculate_risk` is pure (returns a new dict). Verify before dropping `dict(f)`:
> ```powershell
> Select-String -Path utils\risk_engine.py -Pattern 'def calculate_risk' -Context 0,20
> ```
> If `calculate_risk` **mutates** its input and returns the same dict, keep the `dict(f)` copy (it's load-bearing). In that case only apply the docstring/comment change from part 1 and skip part 2.

### #27 — Short TTL cache on `api_stats`

```powershell
@'
from pathlib import Path
p = Path("proxy_app.py")
s = p.read_text(encoding="utf-8")

# Insert a tiny module-level cache after the imports block — pick the
# SCORE_WINDOW_HOURS constant as an anchor.
anchor = 'SCORE_WINDOW_HOURS = 24'
addition = '''SCORE_WINDOW_HOURS = 24

# api_stats() is polled every few seconds by the live-refresh JS and runs
# 5 full-table queries per call. A short TTL cache cuts that dramatically
# with negligible staleness. Keyed by nothing (single tenant); invalidate by
# TTL only — the dashboard doesn't need sub-5s freshness.
_STATS_CACHE = {"payload": None, "expires_at": 0.0}
_STATS_TTL_SECONDS = 5.0


def _stats_cache_get():
    import time as _time
    if _STATS_CACHE["payload"] is not None and _time.monotonic() < _STATS_CACHE["expires_at"]:
        return _STATS_CACHE["payload"]
    return None


def _stats_cache_set(payload):
    import time as _time
    _STATS_CACHE["payload"] = payload
    _STATS_CACHE["expires_at"] = _time.monotonic() + _STATS_TTL_SECONDS'''

if anchor in s and "_STATS_CACHE" not in s:
    s = s.replace(anchor, addition, 1); print("added _STATS_CACHE")
else:
    print("NOT FOUND or already present")

# Wrap api_stats body: check cache first, compute on miss, store before return.
old_body = '''    total_requests = RequestModel.query.count()
    total_incidents = Incident.query.count()

    # Single grouped query instead of 5+ separate COUNT queries.
    severity_rows = (
        db.session.query(Incident.severity, func.count(Incident.id))
        .group_by(Incident.severity)
        .all()
    )
    severity_counts = {row[0]: row[1] for row in severity_rows}

    # Guarantee every severity key is present even when its count is zero,
    # so frontend code never has to null-check or default these keys.
    critical = severity_counts.get("Critical", 0)
    high = severity_counts.get("High", 0)
    medium = severity_counts.get("Medium", 0)
    low = severity_counts.get("Low", 0)

    blocked = Incident.query.filter_by(status="Blocked").count()

    # Rolling-window score: only incidents from the last 24 hours count.
    security_score = compute_security_score()

    return jsonify({'''

new_body = '''    cached = _stats_cache_get()
    if cached is not None:
        return jsonify(cached)

    total_requests = RequestModel.query.count()
    total_incidents = Incident.query.count()

    # Single grouped query instead of 5+ separate COUNT queries.
    severity_rows = (
        db.session.query(Incident.severity, func.count(Incident.id))
        .group_by(Incident.severity)
        .all()
    )
    severity_counts = {row[0]: row[1] for row in severity_rows}

    # Guarantee every severity key is present even when its count is zero,
    # so frontend code never has to null-check or default these keys.
    critical = severity_counts.get("Critical", 0)
    high = severity_counts.get("High", 0)
    medium = severity_counts.get("Medium", 0)
    low = severity_counts.get("Low", 0)

    blocked = Incident.query.filter_by(status="Blocked").count()

    # Rolling-window score: only incidents from the last 24 hours count.
    security_score = compute_security_score()

    payload = {'''

if old_body in s:
    s = s.replace(old_body, new_body, 1); print("wrapped api_stats (cache check)")
else:
    print("NOT FOUND — api_stats body anchor")
    print("  Select-String -Path proxy_app.py -Pattern 'def api_stats' -Context 0,50")

# Rewrite the dict literal into a variable and return via cache.
old_ret = '''        "last_updated": _utc_to_ist(datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S"),
    })'''

new_ret = '''        "last_updated": _utc_to_ist(datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S"),
    }
    _stats_cache_set(payload)
    return jsonify(payload)'''

if old_ret in s:
    s = s.replace(old_ret, new_ret, 1); print("wrapped api_stats (cache set + return)")
else:
    print("NOT FOUND — api_stats return anchor")

p.write_text(s, encoding="utf-8")
'@ | Set-Content -Encoding UTF8 fix_27.py
.\venv\Scripts\python.exe fix_27.py; Remove-Item fix_27.py
```

> **Note:** the cache is per-process. With `--preload` + multiple workers, each worker has its own cache — fine (worst case: 5s of double-querying across N workers, still massively less than before). If you later run a single-worker dashboard, this is fully effective. Clear the cache on settings changes / blocklist mutations if 5s staleness matters — probably not.

### #25 — Split `requirements.txt` into dev + alerting

This is more of a manual review than a script — the categorization matters.

**Step 1 — inspect what's actually used where:**

```powershell
# What imports CairoSVG/pillow?
Select-String -Path *.py,utils\*.py,tests\*.py -Pattern 'cairosvg|CairoSVG|import PIL|from PIL' -Context 1,1

# What imports google-* / oauth?
Select-String -Path *.py,utils\*.py -Pattern 'google\.|oauthlib|requests_oauthlib' -Context 1,1
```

**Step 2 — create the split files** (adjust the categories based on step 1):

```powershell
@'
# requirements-dev.txt — development / test / docs-only dependencies.
# Install with: pip install -r requirements-dev.txt
-r requirements.txt
pytest==7.4.4
pytest-cov==4.1.0
coverage==7.16.0
CairoSVG==2.9.0
cairocffi==1.7.1
cssselect2==0.10.1
defusedxml==0.7.1
pillow==12.3.0
tinycss2==1.5.1
webencodings==0.6.1
'@ | Set-Content -Encoding UTF8 requirements-dev.txt

@'
# requirements-alerting.txt — optional Gmail API alerting dependencies.
# Only needed when WEBSENTINEL_ALERT_ENABLED=true.
# Install with: pip install -r requirements-alerting.txt
-r requirements.txt
google-api-core==2.34.0
google-api-python-client==2.198.0
google-auth==2.56.2
google-auth-httplib2==0.4.2
google-auth-oauthlib==1.4.0
googleapis-common-protos==1.75.2
httplib2==0.32.0
oauthlib==3.3.1
proto-plus==1.28.4
protobuf==7.36.1
pyasn1==0.6.4
pyasn1_modules==0.4.2
requests-oauthlib==2.0.0
uritemplate==4.2.0
'@ | Set-Content -Encoding UTF8 requirements-alerting.txt
```

**Step 3 — trim those packages out of `requirements.txt`:**

```powershell
@'
from pathlib import Path

p = Path("requirements.txt")
lines = p.read_text(encoding="utf-8").splitlines()
remove_prefixes = (
    "pytest", "pytest-cov", "coverage",
    "CairoSVG", "cairocffi", "cssselect2", "defusedxml", "pillow",
    "tinycss2", "webencodings",
    "google-api-core", "google-api-python-client", "google-auth",
    "google-auth-httplib2", "google-auth-oauthlib",
    "googleapis-common-protos", "httplib2", "oauthlib", "proto-plus",
    "protobuf", "pyasn1", "pyasn1_modules", "requests-oauthlib", "uritemplate",
)
kept = [ln for ln in lines if not any(ln.startswith(pref) for pref in remove_prefixes)]
removed = [ln for ln in lines if any(ln.startswith(pref) for pref in remove_prefixes)]
p.write_text("\n".join(kept) + "\n", encoding="utf-8")
print(f"removed {len(removed)} lines:")
for ln in removed:
    print("  -", ln)
print(f"kept {len(kept)} lines")
'@ | Set-Content -Encoding UTF8 fix_25.py
.\venv\Scripts\python.exe fix_25.py; Remove-Item fix_25.py
```

**Step 4 — verify the runtime requirements still install and tests pass:**

```powershell
# Fresh venv test is overkill; just verify imports work
.\venv\Scripts\python.exe -c "import flask, sqlalchemy, flask_migrate, flask_wtf, psycopg, gunicorn, requests, dotenv, jinja2, werkzeug; print('runtime imports OK')"

# And that the app still boots
$env:WEBSENTINEL_ADMIN_PASS='testpass123'; $env:WEBSENTINEL_SECRET_KEY='test-secret-key-for-testing'
.\venv\Scripts\python.exe -c "import proxy_app; print('app imported OK')"
```

**Step 5 — update CI** so the test job still installs `requirements-dev.txt` (which `-r` chains to `requirements.txt`):

```powershell
@'
from pathlib import Path
p = Path(".github/workflows/ci.yml")
s = p.read_text(encoding="utf-8")
old = "run: pip install -r requirements.txt"
new = "run: pip install -r requirements-dev.txt"
if old in s:
    p.write_text(s.replace(old, new, 1), encoding="utf-8"); print("CI now installs requirements-dev.txt")
else:
    print("NOT FOUND — inspect install step in ci.yml")
'@ | Set-Content -Encoding UTF8 fix_25_ci.py
.\venv\Scripts\python.exe fix_25_ci.py; Remove-Item fix_25_ci.py
```

> **Important:** `requirements-alerting.txt` is **not** installed in CI — so any test that imports `utils.alerting` will fail unless the import is guarded. Verify:
> ```powershell
> Select-String -Path utils\alerting.py -Pattern 'import google|from google|import oauthlib' -Context 2,2
> ```
> If those imports are top-level (not inside a function or `try/except`), either:
> - (a) leave the google-* deps in `requirements.txt` for now, or
> - (b) move the import inside the function that uses it (`lazy import`), or
> - (c) add `requirements-alerting.txt` to the CI install too.
>
> **Safest:** do (c) for now — add `pip install -r requirements-alerting.txt` to the CI test step — and do (b) as a later cleanup. The split still saves image weight if you build a Docker image without alerting, but CI keeps working.

**Step 6 — if you want the Docker image lean too**, edit `Dockerfile` (not shown here) to `pip install -r requirements.txt` only, and document that alerting needs the extra file:

```dockerfile
# In Dockerfile, keep:
RUN pip install -r requirements.txt
# and document: for alerting, add `-r requirements-alerting.txt`
```

---

## Verify Everything

After all patches:

```powershell
$env:WEBSENTINEL_ADMIN_PASS='testpass123'
$env:WEBSENTINEL_SECRET_KEY='test-secret-key-for-testing'
.\venv\Scripts\python.exe -m pytest -q 2>&1 | Tee-Object pytest_full.txt
Select-String -Path pytest_full.txt -Pattern 'passed|failed|skipped|^FAILED'
```

Expected: **519 passed, 16 skipped, 0 failed**.

Also verify the polish fixes didn't break specific behavior:

```powershell
# #17 — segment matching
.\venv\Scripts\python.exe -c "from detectors.brute_force import _is_login_endpoint; assert _is_login_endpoint('/login'); assert _is_login_endpoint('/user-login'); assert not _is_login_endpoint('/author/123'); assert not _is_login_endpoint('/oauth/token'); assert not _is_login_endpoint('/administrator'); print('login endpoint segment matching OK')"

# #18 — shared finding helper
.\venv\Scripts\python.exe -c "from detectors.brute_force import make_finding; f=make_finding('1.2.3.4', 5); assert f['attack_type']=='Brute Force'; assert '5 failed' in f['evidence']; print('make_finding OK')"

# #22 — SQL severity elevation
.\venv\Scripts\python.exe -c "from detectors.sql import detect; r=detect({'payload':'select * from information_schema.tables'}); assert r['confidence']=='Very High'; r2=detect({'payload':'drop table users'}); assert r2['confidence']=='Very High'; print('SQL severity elevation OK')"
```

---

## Suggested Order

1. **#22, #34, #31** (tiny, 5 min total) — then run the suite once.
2. **#17, #18, #36** (medium, 25 min total) — re-run suite.
3. **#27** (15 min) — re-run suite.
4. **#25** (15 min + verification) — re-run suite **plus** the fresh-venv import check.
5. Full suite → 519/519.
6. Git reconnect (from the previous message).

---

## One Command to Run the Quick Batch (Steps 1–3 of the order above)

```powershell
# All the quick ones in sequence
@'
from pathlib import Path

# #22
p = Path("detectors/sql.py"); s = p.read_text(encoding="utf-8")
for old, new in [
    ('"information_schema enumeration attempt detected", "High")',
     '"information_schema enumeration attempt detected", "Very High")'),
    ('"DROP TABLE keyword detected", "High")',
     '"DROP TABLE keyword detected", "Very High")'),
]:
    s = s.replace(old, new, 1)
p.write_text(s, encoding="utf-8"); print("#22 applied")

# #34
p = Path("proxy_app.py"); s = p.read_text(encoding="utf-8")
s = s.replace(
    '"timestamp": _utc_to_ist(req.timestamp).strftime("%Y-%m-%d %H:%M:%S"),',
    '"timestamp": _utc_to_ist(req.timestamp).strftime("%Y-%m-%d %H:%M:%S") if req.timestamp else None,',
    1)
# #31
s = s.replace(
    'incidents = _filter_incidents_query().order_by(Incident.id.desc()).all()',
    'incidents = _filter_incidents_query().order_by(Incident.id.desc()).limit(10000).all()',
    1)
p.write_text(s, encoding="utf-8"); print("#34, #31 applied")
'@ | Set-Content -Encoding UTF8 fix_quick.py
.\venv\Scripts\python.exe fix_quick.py; Remove-Item fix_quick.py

$env:WEBSENTINEL_ADMIN_PASS='testpass123'; $env:WEBSENTINEL_SECRET_KEY='test-secret-key-for-testing'
.\venv\Scripts\python.exe -m pytest -q 2>&1 | Select-String -Pattern 'passed|failed'
```

Paste the result and I'll confirm, then we move to #17/#18/#36.
- Detection is rule-based rather than machine-learning-based
- False positives can still occur for some edge-case legitimate input

---

## 🔮 Future Enhancements

- [ ] AI-assisted anomaly detection
- [ ] Honeypot-style decoy endpoints
- [ ] Better correlation across IPs, endpoints, and time windows
- [ ] Redis-backed rate limiting
- [ ] More advanced WAF rule generation
- [ ] Cloud deployment (AWS)
- [ ] Raspberry Pi network sensor mode (IDS appliance)

---

