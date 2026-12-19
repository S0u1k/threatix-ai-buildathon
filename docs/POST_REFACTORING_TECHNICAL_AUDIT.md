# Threatix AI — Post-Refactoring Technical Hygiene Audit

**Audit Date:** 2026-12-18  
**Project Root:** `D:\Url checker\CyberShield-AI-Scam-Analyzer-Module-main\CyberShield-AI-Scam-Analyzer-Module-main`  
**Audit Scope:** Dependency hygiene (`dnspython`), database path consistency, API authentication & rate-limit audit, blockchain test availability, and full post-fix regression verification.

---

## Task 1 — Dependency Audit (`dnspython`)

### Findings
- `backend/app/services/dns/service.py` executes raw DNS queries via Python's built-in `socket` + `struct` modules and does **not** import `dnspython`.
- `backend/app/services/nexus/email_auth.py` (line 171, `EmailAuthenticationService._query_dns_txt()`) dynamically imports `import dns.resolver` inside a `try ... except Exception: pass` block to resolve live SPF (`v=spf1`) and DMARC (`_dmarc.<domain>`) DNS TXT records when `Received-SPF` / `Authentication-Results` headers are omitted.
- **Root Gap:** `dnspython` was missing from `backend/requirements.txt` and was **not installed** in the local Python 3.11 environment (`ModuleNotFoundError: No module named 'dns'`), causing live email DNS TXT SPF/DMARC lookups to silently fall back to `[]`.

### Modification & Verification
- Added `dnspython>=2.6.0` to [backend/requirements.txt](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/backend/requirements.txt).
- Installed `dnspython-2.9.2` via `python -m pip install "dnspython>=2.6.0"`.
- Verified `import dns.resolver; dns.__version__ == '2.9.2'` and confirmed all FastAPI imports and backend tests succeed with zero regressions.

---

## Task 2 — Database Path Consistency

### Investigation of Existing `.db` Files (Read-Only Inspection)
Three `cybershield.db` files exist on disk due to historical executions from different working directories:

| Path | Size | Row Counts Across All 8 Tables | Cause |
|---|---:|---|---|
| `D:\Url checker\cybershield.db` | 126,976 B | `0` rows in all tables | Created when Python/Uvicorn was invoked from parent workspace directory `D:\Url checker` |
| `...\CyberShield-AI-Scam-Analyzer-Module-main\cybershield.db` | 126,976 B | `0` rows in all tables | Created when Python/PyTest was invoked from repository root |
| `...\backend\cybershield.db` | 5,070,848 B | `threat_reports: 361`, `scans: 1,147`, `intelligence_results: 465`, `risk_reports: 1,147`, `scan_events: 2,760`, `threat_entities: 313`, `community_threat_reports: 0`, `threat_relationships: 162` | **Active database** written by `start.bat` (`-WorkingDirectory $backendDir`) & `backend/start_server.cmd` |

### Startup Method Behavior (Before Fix)
- `start.bat` & `backend/start_server.cmd`: Run with CWD = `backend/` -> used `backend/cybershield.db`.
- `backend/README.md` (`python -m uvicorn backend.app.main:app` from repo root) & `RUN_TESTS.bat` (`cd /d "%PROJECT_ROOT%"` + `pytest backend\tests`): Resolved relative `sqlite:///./cybershield.db` against repository root -> hit the empty root `cybershield.db`.
- `.github/workflows/ci.yml`: Runs in `backend/` with `DATABASE_URL="sqlite:///./cybershield_test.db"`.

### Modification & Verification
- Updated [backend/app/database/session.py](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/backend/app/database/session.py) so any relative file-based SQLite URL starting with `sqlite:///./` (when not in Vercel/Lambda `/tmp` fallback mode) is anchored deterministically to `Path(__file__).resolve().parent.parent.parent` (`backend/`):
  - `sqlite:///:memory:`, absolute SQLite URLs, PostgreSQL URLs, and serverless `/tmp/cybershield.db` remain unaffected.
- **Preservation:** All three existing `.db` files were preserved untouched without deletion, schema modification, or overwriting.
- **Verified Across 3 CWDs:** Running `from app.database.session import db_url` from `D:\Url checker`, repository root, and `backend/` now uniformly resolves to `sqlite:///D:/Url checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/backend/cybershield.db`.

---

## Task 3 — API Security Audit (Read-Only Analysis; No Auth Behavior Changed)

### Current Authentication State (`backend/app/api/v1/router.py` & `app/core/security.py`)

| Endpoint Group | Current Auth | Details |
|---|---|---|
| `POST /api/v1/scans/url`, `/scans/message`, `/scans/qr`, `/scans/email` | **Public (None)** | Executes full analysis and writes `Scan`, `RiskReport`, `ScanEvent`, and `ThreatEntity` rows to DB without credentials |
| `GET /api/v1/scans` | **Public (None)** | Lists persisted scan targets, verdicts, timestamps, and hashes |
| `GET /api/v1/scans/{scan_id}` | **Conditional** | Returns full scan/report if `scan_id` exists in `Scan` or `ThreatReportModel` **without auth**; only checks for `Authorization`/`X-API-Key` if `scan_id` is **not found** |
| `GET /api/v1/reports/{report_id}`, `POST /api/v1/reports/{report_id}/verify`, `POST /api/v1/reports/verify` | **Public (None)** | Retrieves report summary/evidence/hash and runs verification |
| `POST/GET /api/v1/nexus/*` (including `/nexus/community/submit`, `/nexus/graph`, `/nexus/domain/intel`, `/nexus/qr/analyze`, `/nexus/upi/analyze`, `/nexus/email/authenticate`, `/nexus/golden-hour/generate`, `/nexus/privacy/redact`, `/nexus/security-posture/assess`) | **Public (None)** | All 11 Nexus endpoints are unauthenticated; `/nexus/community/submit` writes to `community_threat_reports` (requires `user_consent=True` boolean only) |
| `POST/GET /api/v1/session/sync` | **Public (None)** | In-memory cross-device QR handoff keyed only by client-generated `session_id` |
| `GET /api/v1/history` | **`require_api_auth`** | Requires `X-API-Key` or `Authorization: Bearer` matching `settings.api_auth_key` |
| `POST /api/v1/reports` | **`require_api_auth`** | Persists `UnifiedThreatReport` |
| `POST /api/v1/reports/investigate` | **`require_api_auth`** | Executes M1 full URL pipeline + DB persistence |
| `POST /api/v1/reports/register` | **`require_api_auth`** | Commits report hash on-chain (prevents unauthorized gas spend) |

### Key Security Findings & Abuse Risks
1. **Unauthenticated LLM & External Quota Exhaustion:** Public `POST /api/v1/scans/message` triggers Groq/Gemini/OpenAI API calls (when keys are configured), and `/scans/url`, `/nexus/domain/intel`, and `/investigate/*` trigger outbound DNS/HTTP/TLS/RDAP/crt.sh probes, creating DoS and API billing abuse vectors.
2. **Asymmetric History/Report Protection (`IDOR` / Leak via `/scans` & `/scans/{scan_id}`):** `/api/v1/history` is locked behind `require_api_auth`, yet `GET /api/v1/scans` and `GET /api/v1/scans/{scan_id}` expose stored targets, summaries, and evidence publicly without credentials.
3. **Unauthenticated DB Writes via `/nexus/community/submit` & `/scans/*`:** Attackers can flood SQLite/PostgreSQL storage or poison the `community_threat_reports` feed and `ThreatEntity` graph without rate limits or identity checks.
4. **No Rate-Limiting Middleware Exists:** Repository search confirmed zero HTTP rate limiting (`slowapi` or token-bucket middleware is absent).
5. **Dev Auth Fallback Risk:** `settings.api_auth_key` defaults to `"cybershield-auth-key-2026"` unless `ENVIRONMENT=production` (note `security.py` explicitly rejects that default key in `production`).

### Recommended Authentication, Rate-Limiting & Input Validation Policy
- **Intended Public Endpoints (Interactive Demo & Read-Only Verification):**
  - Keep `/`, `/health`, `/api/v1/health`, `/api/v1/system/status`, `/api/v1/stats`, `/api/v1/reports/verify`, and stateless preview utilities (`/nexus/golden-hour/*`, `/nexus/privacy/redact`) public—protected by IP/route rate limiting.
  - Note: Keeping `/scans/{url,message,qr,email}` and `/scans` public for the interactive React SPA requires careful impact planning before adding `require_api_auth`, because [frontend/src/services/api.ts](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/frontend/src/services/api.ts) only sends `X-API-Key` if manually saved by a user in `Settings.tsx`.
- **Recommended Auth Enforcement (Requires Explicit Approval Before Enabling):**
  - Keep `/history`, `/reports`, `/reports/investigate`, `/reports/register` behind `require_api_auth`.
  - Add `require_api_auth` (or per-user session tokens once auth/Geniffy is introduced) to `GET /api/v1/scans`, `GET /api/v1/scans/{scan_id}` (for all scans, not just 404s), `POST /api/v1/nexus/community/submit`, and consider session-bound tokens or stricter quotas on `/scans/*`.
- **Rate-Limiting Requirements:**
  - Heavy outbound/LLM endpoints (`/scans/url`, `/scans/message`, `/scans/email`, `/investigate/*`, `/nexus/domain/intel`): `10–20 req/min` per IP/key.
  - Community submissions & session sync (`/nexus/community/submit`, `/session/sync`): `5 req/min` per IP.
  - Read endpoints (`/scans`, `/stats`, `/system/status`): `60 req/min` per IP.
- **Input Validation Status:** Pydantic bounds are enforced on master schemas (`URLScanRequest` max `2048`, `MessageScanRequest` max `50000`, `EmailScanMasterRequest` max `100000`, `QRScanMasterRequest` max `10000`), `URLNormalizer` rejects control chars & malformed schemes (`422`), and SSRF Guard blocks internal IPs before outbound connections. **Gap:** `SessionSyncRequest.session_id` and `image_preview` lack explicit `max_length` constraints in `router.py`, posing memory-exhaustion risk in `_DEVICE_SYNC_SESSIONS`.

---

## Task 4 — Blockchain Verification

- **Configuration Inspected:**
  - [blockchain/package.json](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/blockchain/package.json) declares `devDependencies`: `hardhat@^2.29.1`, `@nomicfoundation/hardhat-toolbox@^6.1.2`. `package-lock.json` is present.
  - [blockchain/hardhat.config.js](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/blockchain/hardhat.config.js) targets Solidity `0.8.24` (`optimizer: 200`), Hardhat/localhost (`chainId: 31337`), and optional Sepolia (`chainId: 11155111`).
  - Smart contracts (`ThreatReportRegistry.sol`) and deployment scripts (`scripts/deploy.js`) remain unmodified and intact.
- **Exact Dependency Installation Requirement:**
  - `npm.cmd --prefix blockchain ls --depth=0` confirmed `blockchain/node_modules` is **not installed** locally (`UNMET DEPENDENCY hardhat@^2.29.1`, `@nomicfoundation/hardhat-toolbox@^6.1.2`).
  - Exact install & run command required: `cd blockchain && npm ci && npx hardhat test` (and `node test/hash_consistency.mjs`).
- **Execution Status:** Hardhat tests were **not executed locally** because `blockchain/node_modules` is absent and no unnecessary package installation was performed in `blockchain/`. Python-side blockchain canonical hashing and simulation tests inside `backend/tests/test_blockchain_m3.py` and `test_database_blockchain.py` **did execute and pass** inside the pytest run below.

---

## Task 5 — Final Regression Verification

| Verification Check | Command | Result | Comparison vs. 556 Baseline |
|---|---|---|---|
| **Backend PyTest Suite** | `python -m pytest tests -q --tb=short` (in `backend/`) | **556 passed, 0 failed, 11 warnings** (`83.99s`) | **Matches baseline 556/556 (0 regressions)**; 11 warnings remain existing Starlette `HTTP_422_UNPROCESSABLE_ENTITY` deprecations |
| **FastAPI App, Route & `dnspython` Check** | `python -c "import dns.resolver; from app.main import app; from app.api.v1.router import router; ..."` | **PASS** — `dnspython: 2.9.2`, `37` `/api/v1` routes, `39` OpenAPI paths | Confirmed active & complete |
| **DB Path Consistency Check** | `from app.database.session import db_url` from `D:\Url checker`, repo root, & `backend/` | **PASS** — all 3 resolve to `backend/cybershield.db` | Eliminates CWD DB drift |
| **Frontend Production Build** | `npm.cmd run build` (`tsc && vite build` in `frontend/`) | **PASS** — `✓ 2243 modules transformed`, exit code `0` (`7.39s`) | Clean compilation |
| **Blockchain Hardhat Tests** | `npx.cmd hardhat test` | **NOT RUN** — `blockchain/node_modules` not installed | Historical baseline: 29/29 in CI / `docs/TEST_RESULTS.md` |

---

## Remaining Unresolved Issues (Honest Summary)

1. **Unauthenticated Public Scan & `/scans` Routes + Zero Rate Limiting:** Documented in Task 3; intentionally left unchanged pending explicit approval to avoid breaking unauthenticated UI/demo requests.
2. **`SessionSyncRequest` Payload Bounds:** `session_id` and `image_preview` in `_DEVICE_SYNC_SESSIONS` lack string size bounds in `router.py`.
3. **Orphaned Empty SQLite Files:** `D:\Url checker\cybershield.db` (126 KB, 0 rows) and `<repo_root>\cybershield.db` (126 KB, 0 rows) remain on disk per the non-deletion rule; they are ignored by `.gitignore` and no longer written by default startup.
4. **Hardhat Local Dependencies Missing:** `blockchain/node_modules` is absent locally, preventing offline execution of `ThreatReportRegistry.test.js` until `npm ci` is run in `blockchain/`.
5. **Geniffy Integration Pending:** Backend Geniffy SDK (`geniffy`) and `/api/v1/memory/*` routes remain unimplemented (`backend/app/services/memory/__init__.py` is reserved only).
