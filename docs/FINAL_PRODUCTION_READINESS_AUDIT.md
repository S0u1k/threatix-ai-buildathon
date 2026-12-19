# Threatix AI — Final Production Readiness Audit

**Audit Date:** 2026-12-18  
**Project Root:** `D:\Url checker\CyberShield-AI-Scam-Analyzer-Module-main\CyberShield-AI-Scam-Analyzer-Module-main`  
**Overall Readiness Verdict:**
- **Buildathon / Local Demo Readiness:** **READY (PASS WITH CAVEATS)** — Local backend (`:8000`) and Vite frontend (`:5173`) run end-to-end with offline heuristic analysis, deterministic risk scoring, local SQLite persistence, and SHA-256 tamper verification.
- **Public Production / Vercel Release Readiness:** **NOT READY (`FAIL` / Critical Blockers Present)** — Missing `backend/vercel.json` and `backend/api/index.py` on disk, no distributed rate limiting (Upstash/Redis/Edge WAF unconfigured), no PostgreSQL or API keys configured in `.env`, and multi-user scan/report isolation (`GET /scans`, `GET /scans/{scan_id}`) lacks ownership/access control.

---

## 1. End-to-End Functional Workflow Matrix

Verified across source code (`frontend/src/*`, `backend/app/*`) and an isolated `TestClient` + in-memory SQLite E2E execution against real FastAPI route handlers:

| Workflow | Status | Verified Behavior | Actual Gaps / Caveats |
|---|---|---|---|
| **1. URL Scanning** (`Dashboard`, `Scanner` -> `POST /api/v1/scans/url`) | **PASS (Local / Synthetic)** | Input normalized, SSRF blocked (`http://127.0.0.1:8000/admin` -> `95 Critical`), malformed URL rejected (`ht!tp://::not-valid` -> `422`), synthetic malware matched (`90 Critical`), DB persisted (`Scan`, `RiskReport`, `ThreatReportModel`), errors displayed safely. | Live cloud URLhaus/PhishTank feeds unconfigured (`UNSET`); live external site scans depend on target network reachability. |
| **2. SMS / Message Analysis** (`Dashboard`, `Scanner`, `MessageAnalyzer` -> `POST /api/v1/scans/message`) | **PASS (Heuristic Mode)** | Min length checked (`>= 3` API, `>= 5` `MessageAnalyzer`), `PIIRedactor` masks PII locally, `ScamMessageAnalyzer` detects UPI PIN/cashback (`97 Critical` via `offline_heuristic_engine`), SHA-256 hashed & persisted. | Cloud LLM tiers (Groq/Gemini/OpenAI) are `UNSET` locally; live LLM behavior is **NOT VERIFIED** without keys. |
| **3. Email Phishing Analysis** (`Dashboard`, `Scanner`, `EmailAuthenticator` -> `POST /api/v1/scans/email`, `/nexus/email/authenticate`) | **PASS (Content + Parser)** | Accepts `{ subject, body }` and/or raw RFC 5322 `content`; classifies KYC scam (`High`, `FAKE`), distinguishes absent headers cleanly (`sender_verified=False`). | `dnspython` `2.9.2` is now installed for DNS TXT SPF/DMARC lookups, though live external DNS TXT behavior against public domains requires online network execution. |
| **4. QR Code Scanning** (`Dashboard`, `Scanner`, `QRAnalyzer` -> `POST /api/v1/scans/qr`, `/nexus/qr/analyze`) | **PASS** | Client-side Canvas + `jsQR` decodes PNG/JPEG/WebP/GIF/BMP `<= 10 MB`; `http://login-bank-verify.test/otp?id=12` returns `59 High`; persisted & rendered. | Chrome automated camera/file-picker UI interaction could not be driven in this environment (remote Chrome DevTools unavailable). |
| **5. UPI ID Analysis** (`Dashboard`, `Scanner`, `QRAnalyzer` -> `POST /api/v1/nexus/upi/analyze`, `/scans/qr` w/ `mode='upi_id'`) | **PASS** | Validates VPA syntax, scores lures/impersonation, and explicitly marks `verification_status: "UNVERIFIED"` with notice that live bank PSP ownership is not checked. | Standalone `/nexus/upi/analyze` does not persist history records directly (only `/scans/qr` persists to DB). |
| **6. Threat Intelligence Lookup** (`URLhausProvider`, `PhishTankProvider`, `/system/status`) | **PARTIAL** | Synthetic fixtures work deterministically, `.test`/`.example` skip cleanly, and `/system/status` accurately reports `not_configured` when keys are `UNSET`. | `URLHAUS_AUTH_KEY` and `PHISHTANK_APP_KEY` are `UNSET`; **live third-party API calls are NOT VERIFIED**. |
| **7. Scan History & Detail** (`History.tsx`, `Dashboard.tsx`, `ReportDetail.tsx` -> `GET /scans`, `GET /scans/{scan_id}`) | **PARTIAL** | `GET /scans` returns `200` with pagination/search/filters. `GET /scans/{scan_id}` returns `200` with core report, evidence, recommendations, providers, and events. | **UI Fidelity Gap:** `Dashboard.tsx` navigates to `/report/{scan_id}` after scanning, and `GET /api/v1/scans/{scan_id}` omits `message_indicators`, `domain`, `analysis_engine`, `email_analysis`, and `qr_analysis` (leaving `ReportDetail.tsx` message indicator breakdown empty). |
| **8. Threat Report & Tamper Verification** (`VerificationCard` -> `POST /reports/{id}/verify`) | **PASS** | Verified `is_valid=True` on clean report and `is_valid=False` when `simulated_tampered_summary` is passed. | None for local RFC 8785 SHA-256 verification. |
| **9. Blockchain Report Verification** (`blockchain/ThreatReportRegistry.sol`, `blockchain_verifier.py`) | **PARTIAL / NOT VERIFIED (On-Chain)** | Runs cleanly in local `simulation_mode` / `locally_hashed`. Python M3 serialization/adapter tests pass inside PyTest. | `REGISTRY_CONTRACT_ADDRESS` & RPC live node inactive; `blockchain/node_modules` missing locally so `npx hardhat test` is **NOT VERIFIED** locally. |
| **10. Cross-Device Session Sync** (`CrossDeviceHandoffModal`, `MobileUploadPortal` -> `/session/sync`) | **PARTIAL** | `POST /session/sync` (`200 ready`) and `GET /session/sync/{id}` (`200 ready`) verified with strict `session_id` regex and `1000`-session cap. | Volatile process-local dict (`_DEVICE_SYNC_SESSIONS`); **FAILS across multiple serverless instances** (Vercel/multi-worker) without Redis. |
| **11. Dashboard Statistics** (`Dashboard.tsx` -> `GET /api/v1/stats`) | **PASS** | Returns live counts and risk distribution from SQLite rendered in KPI cards and Recharts pie chart. | Derived directly from unauthenticated shared DB (`cybershield.db`). |
| **12. Authentication** (`Settings.tsx` -> `require_api_auth`) | **PARTIAL** | `GET /api/v1/history`, `/reports`, `/reports/investigate`, `/reports/register` enforce `401`/`403`. | Public `/scans`, `/scans/{id}`, `/reports/{id}`, and `/nexus/community/submit` have no user auth or tenant ownership isolation. |

---

## 2. Upload and Request Size Compatibility

- **Result:** **PASS (Compatible Under Current Design; Caveat Noted)**
- **Trace Verification:**
  - `frontend/src/utils/qrDecoder.ts` enforces `file.size <= 10 MB` and raster image MIME checks (`PNG`, `JPEG`, `WebP`, `GIF`, `BMP`), decodes the QR bitmap locally via HTML5 `<canvas>` + `jsQR`, and emits **only the decoded text string** (`decoded`).
  - `Dashboard.tsx`, `Scanner.tsx`, `QRAnalyzer.tsx`, and `MobileUploadPortal.tsx` send ONLY the decoded text string inside `payload` (`<= 10,000` chars in `/scans/qr` / `/nexus/qr/analyze`, `<= 100,000` chars in `/session/sync`). `MobileUploadPortal.tsx` creates an object URL strictly in local browser memory and omits `image_preview`.
  - Therefore, legitimate up-to-10 MB QR images are **NOT** blocked by backend `MAX_REQUEST_BODY_BYTES = 1_048_576` (`1 MB`).
- **Architectural Caveat:** If raw images or Base64 `image_preview` strings exceeding ~750 KB (which expand >`1 MB` in Base64 JSON) were sent to `/session/sync`, both `image_preview max_length=150000` (`422`) and the `1 MB` middleware (`413`) would reject them. Keep raw QR decoding client-side, or add a dedicated `multipart/form-data` endpoint / compressed thumbnail pipeline if server-side image upload is ever introduced.

---

## 3. Rate Limiting Readiness

- **Result:** **FAIL (For Multi-Instance / Serverless Production)**
- **Verified Reality:**
  - Neither **Upstash Redis** (`UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` / `REDIS_URL`), `slowapi`, nor a **Vercel Edge Firewall** configuration file (`vercel.json` rules) exists or is configured in the repository or environment.
  - Because `backend` is intended for serverless deployment, in-memory Python rate limiting was intentionally **not** added as a false global control.
- **Required Deployment Implementation Before Public Launch:**
  1. Configure **Vercel Attack Challenge / Edge Rate Limiting** in the Vercel Project Firewall for `/api/v1/*`.
  2. Provision **Upstash Redis** (`UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`) and implement a sliding-window dependency in FastAPI (`app/core/rate_limit.py`) enforcing `15 req/min` on URL/domain scans, `20 req/min` on LLM/email scans, `5 req/min` on `/nexus/community/submit`, and `60 req/min` on reads.

---

## 4. Authentication and Authorization Assessment

- **Verified Controls (`PASS`):**
  - `require_api_auth` rejects missing (`401`) and wrong (`403`) tokens on `/api/v1/history`, `/reports`, `/reports/investigate`, `/reports/register`, and refuses the default dev key when `ENVIRONMENT=production`.
  - CORS is restricted to explicit `settings.cors_origins`, `GET/POST/DELETE/OPTIONS`, and `Content-Type/Authorization/X-API-Key`.
- **Critical Gaps (`FAIL` / `PARTIAL`):**
  1. **No User Ownership / Tenant Isolation:** There is no user model, JWT/OAuth login, or `user_id` column on `scans` or `threat_reports`. All users share one global scan pool (`GET /api/v1/scans`, `GET /api/v1/stats`).
  2. **Guessable / Enumerable Report Access (`IDOR` Exposure):** `GET /api/v1/scans` publicly returns all recent `scan_id`s, and `GET /api/v1/scans/{scan_id}` & `GET /api/v1/reports/{report_id}` return full scan details without authentication for existing IDs (bypassing the auth boundary on `/api/v1/history`).
  3. **Unauthenticated Community Write:** `POST /api/v1/nexus/community/submit` requires only `user_consent=True` (no auth or rate limit), exposing `community_threat_reports` to spam/poisoning.
  4. **Cross-Device Session Isolation:** `_DEVICE_SYNC_SESSIONS` uses a 7-char random lowercase alphanumeric suffix (`cs_` + ~36 bits entropy from `Math.random()`, non-CSPRNG) and fails across multiple serverless workers. Replace `Math.random()` with `crypto.randomUUID()` / `crypto.getRandomValues()` and move state to Redis for multi-instance production.

---

## 5. Deployment Verification (Local vs. Production Comparison)

| Component / Setting | Local Status | Production Requirement & Gap | Status |
|---|---|---|---|
| **Frontend Vercel Config** | `frontend/vercel.json` & `.vercelignore` present; Vite `dist/` compiles cleanly | Set `VITE_API_BASE_URL` to production backend URL during Vercel build | **PASS (Config Ready)** |
| **Backend Vercel Entrypoint** | `backend/vercel.json` = **MISSING**; `backend/api/index.py` = **MISSING** | Docs reference these files, **but they do not exist on disk.** Must be created before `vercel deploy` in `backend/` | **FAIL (Missing Files)** |
| **Database Persistence** | Anchored SQLite `backend/cybershield.db` works locally (`5.07 MB`) | On Vercel, SQLite falls back to ephemeral `/tmp/cybershield.db` and **loses data** across cold starts; managed PostgreSQL `DATABASE_URL` required (`UNSET`) | **FAIL (For Serverless Prod)** |
| **Production Secrets / Env** | No `.env` files exist; AI & Threat Intel keys all `UNSET` | Configure `ENVIRONMENT=production`, strong `API_AUTH_KEY`, `DATABASE_URL`, `CORS_ORIGINS`, `GROQ_API_KEY`/`GEMINI_API_KEY`, `URLHAUS_AUTH_KEY`, `PHISHTANK_APP_KEY` in Vercel Env Vars | **PARTIAL / UNSET** |
| **Blockchain RPC** | Local Simulation Mode (SHA-256) active; Hardhat `node_modules` missing | Deploy `ThreatReportRegistry.sol` or keep explicit local cryptographic proof mode (`REGISTRY_CONTRACT_ADDRESS` blank) | **PARTIAL (Simulation Ready)** |

---

## 6. Testing Breakdown (Mocked vs. Local vs. Live)

| Test Category | What Ran | Result | Scope & Honest Classification |
|---|---|---|---|
| **Backend Regression & Security PyTest Suite** | `python -m pytest tests -q --tb=short` (verified at `561 passed`) | **561 passed, 0 failed, 11 warnings** | **Local / Unit + Mocked Integration:** External HTTP feeds, DNS, and LLMs are mocked in unit/integration tests; Starlette `HTTP_422_UNPROCESSABLE_ENTITY` deprecation emits 11 warnings |
| **Isolated In-Memory E2E Workflow Script** | Exercised all 12 core API workflows via FastAPI `TestClient` (this audit) | **12 workflows exercised** | **Local Synthetic E2E:** Verified synthetic URL/SSRF/`422`, message, email, QR, UPI, `/scans`, `/scans/{id}` (`has_msg_ind=False` gap observed), `/reports/{id}/verify`, `/stats`, `/system/status`, `/session/sync`, `/history` (`401`/`200`) |
| **Live Local Server Availability** | HTTP probe to `127.0.0.1:8000/api/v1/health` & `127.0.0.1:5173/` | **Both HTTP 200** | Local Uvicorn + Vite processes running cleanly |
| **Frontend Build (`tsc && vite build`)** | Verified `npm.cmd run build` (`2243` modules) | **PASS (`0` errors)** | Compiles cleanly with QR upload size/MIME validation |
| **Live Cloud LLMs & Live Threat Feeds** | Inspected env vars (`UNSET`) | **NOT VERIFIED** | Groq, Gemini, OpenAI, URLhaus, and PhishTank keys are unset locally; live API calls were not tested |
| **Blockchain Hardhat JS Suite** | `blockchain/node_modules` check | **NOT VERIFIED** | `node_modules` absent locally; requires `cd blockchain && npm ci && npx hardhat test` |
| **Live Chrome Automated Browser E2E** | Earlier Chrome DevTools check | **NOT VERIFIED** | Remote Chrome DevTools / Playwright unavailable |

---

## 7. Remaining Risks Summary

1. **Deployment Blocker:** Missing `backend/vercel.json` and `backend/api/index.py` prevents serverless backend deployment until restored.
2. **Ephemeral Persistence & State:** Local SQLite `/tmp` and in-memory `_DEVICE_SYNC_SESSIONS` / `ProviderHealthRegistry` fail across multi-instance serverless workers without PostgreSQL + Redis.
3. **Access Control & Abuse:** Unauthenticated `GET /scans`, `GET /scans/{scan_id}`, `POST /nexus/community/submit`, weak PRNG (`Math.random()`) on mobile sync IDs, and absent global rate limiting.
4. **Dashboard Dossier Fidelity Gap:** `Dashboard` -> `/report/{scan_id}` loses `message_indicators`, `domain`, `email_analysis`, and `qr_analysis` because `GET /scans/{scan_id}` does not reconstruct those fields from persisted DB data.
5. **Geniffy Not Integrated:** `backend/app/services/memory/` is a structural placeholder (`GENIFFY_INTEGRATED = False`).

---

## 8. Exact Actions Required Before Public Production Release

1. **Restore Backend Serverless Files (If Deploying to Vercel):** Create `backend/api/index.py` exporting `app` and `backend/vercel.json` routing requests to `/api/index.py`.
2. **Provision Managed Stateful Infrastructure:** Configure managed PostgreSQL (`DATABASE_URL`) and Upstash Redis (`UPSTASH_REDIS_REST_URL` / `_TOKEN`), and move mobile sync sessions + distributed rate limiting to Redis.
3. **Enable Production Secrets & Keys:** Set `ENVIRONMENT=production`, a high-entropy `API_AUTH_KEY`, production `CORS_ORIGINS`, `VITE_API_BASE_URL`, AI provider keys, and URLhaus/PhishTank keys in deployment secrets (never commit `.env`).
4. **Enforce Rate Limiting & Auth Policy:** Enable Vercel Firewall / Redis rate limiting per the Section 3 matrix, lock down `/scans`, `/scans/{id}`, and `/nexus/community/submit` with user/session auth, and replace `Math.random()` in `CrossDeviceHandoffModal.tsx` with `crypto.randomUUID()`.
5. **Fix `ReportDetail` Hydration:** Persist/return structured `message_indicators`, `domain`, `email_analysis`, and `qr_analysis` in `GET /api/v1/scans/{scan_id}` (or pass/render consistently) so scans launched from `Dashboard` show full indicators.
6. **Verify Live Integrations & Hardhat:** Run `cd blockchain && npm ci && npx hardhat test`, run full live-browser smoke tests on Chrome, and test live LLM/URLhaus/PhishTank keys against staging before public announcement.
