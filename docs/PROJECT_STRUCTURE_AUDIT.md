# Threatix AI — Project Structure Audit

**Audit Date:** 2026-12-18  
**Project Root:** `D:\Url checker\CyberShield-AI-Scam-Analyzer-Module-main\CyberShield-AI-Scam-Analyzer-Module-main`  
**User-Facing Brand:** Threatix AI (Internal/Legacy Core Engine: CyberShield AI)

---

## 1. Original Structure (Pre-Refactoring)

The repository is organized as a multi-tier monorepo separating frontend, backend, blockchain, CI/CD, and documentation:

- **Root:** `start.bat`, `end.bat`, `RUN_TESTS.bat`, `LICENSE`, `README.md`, `.env.example`, `.gitignore`, `.github/workflows/ci.yml`, `CYBERSHIELD_COMPLETE_FUNCTIONAL_AUDIT.md`, plus runtime `cybershield.db` and `.cybershield_pids.json`.
- **Frontend (`frontend/`):** React 18 + TypeScript + Vite SPA (`src/pages/`, `src/components/`, `src/services/`, `src/types/`, `src/utils/`, `src/assets/`).
- **Backend (`backend/`):** FastAPI (`app/main.py`, `app/api/v1/router.py`, `app/core/`, `app/database/`, `app/models/`, `app/schemas/`, `app/services/`), standalone threat-intel module (`threat_intel/`), root-level shims (`main.py`, `config.py`, `database.py`), nested compatibility directory (`backend/backend/`), duplicate (`app/services/threat_intel_m4/`), and 37 `test_*.py` test suites (`tests/`).
- **Blockchain (`blockchain/`):** Solidity smart contract (`contracts/ThreatReportRegistry.sol`), Hardhat configuration/deployment (`hardhat.config.js`, `scripts/deploy.js`, `deployment.json`), smart contract tests (`test/`), and a standalone Next.js route (`app/api/blockchain/route.ts` + `lib/blockchain/threatReport.ts`).
- **Documentation (`docs/`):** 37 markdown reports, `CyberShield_AI_Pitch_Deck.pptx`, and `screenshot.png`.

---

## 2. Problems Identified

1. **Unused Duplicate Threat-Intel Package (`backend/app/services/threat_intel_m4/`):**
   - Full duplicate of `backend/threat_intel/` with **zero imports** across Python, TypeScript, documentation, CI workflows, or scripts.
2. **Divergent Duplicate AI Engine (`backend/backend/services/ai_engine/`):**
   - `backend/backend/services/` acted as a thin compatibility wrapper (`scanner.py`, `message_analyzer.py`, `blockchain_verifier.py`), **except** `backend/backend/services/ai_engine/` held an outdated 23.8 KB copy of `scam_analyzer.py` and 5 sibling modules instead of re-exporting `app.services.ai_engine` (52.0 KB).
   - Running `pytest` inside `backend/` (as `.github/workflows/ci.yml` does) caused tests importing `from backend.services.ai_engine import ...` (such as `tests/test_member4_comprehensive.py`) to execute the stale duplicate instead of the authoritative engine.
3. **Fragile Internal Imports Across `app/` and `threat_intel/`:**
   - `backend/app/models/__init__.py` imported `from backend.models.scan import ...` instead of `from app.models.scan import ...`.
   - `backend/app/services/ai_engine/llm_client.py` and `backend/threat_intel/config.py` imported `from backend.config import settings` instead of `from app.core.config import settings`.
   - `backend/threat_intel/services/normalizer.py` imported `from backend.schemas.scan import ProviderResultSchema` instead of `from app.schemas.scan import ProviderResultSchema`.
4. **Missing Reserved Module for Long-Term Memory:**
   - Frontend already contained `frontend/src/pages/Memory.tsx`, `frontend/src/services/memoryService.ts`, and `frontend/src/types/memory.ts` targeting `/api/v1/memory/*`, while the backend lacked a reserved `backend/app/services/memory/` package.
5. **Environment Template & `.gitignore` Drift:**
   - Root `.env.example` listed variable names (`APP_ENV`, `APP_DEBUG`, `CYBERSHIELD_API_KEY`, `AI_PRIMARY_PROVIDER`, `PHISHTANK_API_KEY`, `WEB3_PROVIDER_URI`, `REGISTRAR_PRIVATE_KEY`) that did not match the actual `os.getenv(...)` keys read by `backend/app/core/config.py` and `blockchain/hardhat.config.js`.
   - `.gitignore` did not ignore `.cybershield_pids.json`, `cybershield.db`, `cybershield_test.db`, or `.venv/`.
6. **Legacy / Unmounted Frontend Visual Modules (Intentionally Left Untouched):**
   - `frontend/src/pages/CinematicExperience.tsx` and `frontend/src/components/{3d,audio,experience,hud,robot}/` are not referenced by `App.tsx` (Vite automatically tree-shakes them out of `dist/`, leaving only an empty `three-vendor` chunk). They were left untouched to preserve existing showcase code safely.
7. **Multiple SQLite DB Locations:**
   - Relative `DATABASE_URL=sqlite:///./cybershield.db` resolves relative to the process CWD, leaving `.db` copies in `D:\Url checker\`, repo root, and `backend/`. Left untouched to avoid disturbing local history data.

---

## 3. Dependency Findings

- **Frontend (`frontend/package.json`):** React `18.2`, React Router DOM `6.22`, Axios `1.6`, Tailwind CSS `3.4`, Recharts `2.12`, `jsqr` `1.4`, `qrcode` `1.5`, `lucide-react` `0.359`, plus `three` `0.187` (used only by unmounted 3D components).
- **Backend (`backend/requirements.txt`):** FastAPI `>=0.110.0` (verified `0.143.0` installed), Uvicorn, Pydantic v2, HTTPX, `python-dotenv`, SQLAlchemy 2, `psycopg2-binary`, `web3`. Note: `dnspython` is imported opportunistically inside `dns/service.py` and `nexus/email_auth.py` with fallback behavior when absent, and is not listed in `requirements.txt`.
- **Geniffy SDK:** Not present in `backend/requirements.txt` or `frontend/package.json`.
- **Blockchain (`blockchain/package.json`):** Hardhat `2.29.1`, `@nomicfoundation/hardhat-toolbox` `6.1.2`. Local `blockchain/node_modules/` is not currently installed in this workspace.
- **No Circular Dependencies Found:** `app/api/v1/router.py` -> `services/*` -> `schemas/*` & `database/*` flows strictly top-down (with deferred service imports inside route handlers where needed).

---

## 4. Proposed & Applied Target Structure

The existing multi-package separation (`frontend/`, `backend/`, `blockchain/`, `docs/`) was preserved rather than forcing everything into a generic `src/{memory,app,server}` layout:

```text
Threatix AI Root/
├── .github/workflows/ci.yml
├── docs/                                  # Architecture, audits, pitch deck, verification reports
├── frontend/src/                          # React + TypeScript + Vite UI
│   ├── assets/contributors/
│   ├── components/
│   ├── pages/                             # HeroLanding, Dashboard, Scanner, History, Memory, Description, Contributors, Nexus pages
│   ├── services/                          # api.ts + dormant memoryService.ts
│   ├── types/
│   └── utils/
├── backend/
│   ├── app/
│   │   ├── api/v1/router.py               # 37 API v1 endpoints (39 OpenAPI paths total)
│   │   ├── core/{config.py,security.py}
│   │   ├── database/{models.py,repository.py,session.py}
│   │   ├── schemas/
│   │   └── services/
│   │       ├── ai_engine/                 # Authoritative 3-tier LLM + heuristic scam engine
│   │       ├── memory/                    # [NEW] Structural placeholder reserved for Geniffy
│   │       ├── nexus/                     # QR/UPI, Email Auth, Domain Intel, Graph, Golden Hour, Privacy, Community
│   │       ├── url_investigation/, dns/, redirects/, tls_analysis/, security_headers/
│   │       └── risk_engine/, evidence/, severity/, report_generator/, blockchain/
│   ├── threat_intel/                      # Active URLhaus/PhishTank providers, URLNormalizer, health registry
│   ├── backend/                           # Thin backward-compatibility shims re-exporting app.*
│   └── tests/                             # 37 pytest suites (556 tests)
└── blockchain/                            # ThreatReportRegistry.sol, Hardhat scripts & tests
```

---

## 5. Actual Modifications Summary

- **Removed:** Unused `backend/app/services/threat_intel_m4/` and 6 stale duplicate `.py` files under `backend/backend/services/ai_engine/`.
- **Converted to Shim:** `backend/backend/services/ai_engine/__init__.py` now re-exports directly from `app.services.ai_engine`.
- **Fixed Internal Imports:** Updated 4 files in `app/` and `threat_intel/` to import cleanly from `app.core.config`, `app.models.scan`, and `app.schemas.scan` instead of `backend.*`.
- **Reserved Memory Module:** Created `backend/app/services/memory/__init__.py` (`GENIFFY_INTEGRATED = False`).
- **Config Alignment:** Synchronized `.env.example`, `backend/.env.example`, and `.gitignore` with actual codebase configuration keys and runtime artifacts.
- **Documentation:** Created `docs/PROJECT_STRUCTURE_AUDIT.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/REFACTORING_CHANGELOG.md`, and updated root `README.md` to **Threatix AI**.
