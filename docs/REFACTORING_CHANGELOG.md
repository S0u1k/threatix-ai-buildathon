# Threatix AI — Refactoring Changelog

**Date:** 2026-12-18  
**Scope:** Safe structural cleanup, import normalization, config alignment, Geniffy module reservation, and architecture documentation across the existing Threatix AI codebase.

---

## 1. Files Created

| File | Purpose |
|---|---|
| `backend/app/services/memory/__init__.py` | Structural placeholder package reserved for upcoming server-side Geniffy long-term memory integration (`GENIFFY_INTEGRATED = False`). Contains zero fake SDK or API logic. |
| `docs/PROJECT_STRUCTURE_AUDIT.md` | Complete repository structure audit, dependency findings, and refactored layout documentation. |
| `docs/PROJECT_ARCHITECTURE.md` | End-to-end architecture specification covering frontend, backend, database, threat intel, blockchain, and planned memory integration. |
| `docs/REFACTORING_CHANGELOG.md` | This changelog documenting all structural changes, removals, reasons, and verification outcomes. |

## 2. Files Modified

| File | Reason & Change |
|---|---|
| `backend/backend/services/ai_engine/__init__.py` | Replaced duplicate package init with a clean re-export shim delegating to the authoritative `app.services.ai_engine` module so `from backend.services.ai_engine import ...` always runs the latest engine regardless of working directory. |
| `backend/app/models/__init__.py` | Changed `from backend.models.scan import ...` -> `from app.models.scan import ...` so `app/` no longer depends on the `backend/backend/` compatibility shim. |
| `backend/app/services/ai_engine/llm_client.py` | Changed `from backend.config import settings` -> `from app.core.config import settings` to eliminate CWD-dependent config imports inside `app/`. |
| `backend/threat_intel/config.py` | Changed `from backend.config import settings` -> `from app.core.config import settings` so `threat_intel/` resolves configuration directly from `app.core.config`. |
| `backend/threat_intel/services/normalizer.py` | Changed `from backend.schemas.scan import ProviderResultSchema` -> `from app.schemas.scan import ProviderResultSchema`. |
| `.env.example` | Aligned environment variable names (`ENVIRONMENT`, `DEBUG`, `API_AUTH_KEY`, `DATABASE_URL`, `AI_PROVIDER`, `URLHAUS_AUTH_KEY`, `PHISHTANK_APP_KEY`, `BLOCKCHAIN_RPC_URL`, `BLOCKCHAIN_PRIVATE_KEY`, etc.) with actual `os.getenv(...)` keys read by `backend/app/core/config.py` and `blockchain/hardhat.config.js`. |
| `backend/.env.example` | Aligned backend template keys (`DEBUG`, `URLHAUS_AUTH_KEY`, `PHISHTANK_APP_KEY`, `AI_PROVIDER`, `GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`) with `app/core/config.py`. |
| `.gitignore` | Added `.cybershield_pids.json`, `cybershield.db`, `cybershield_test.db`, and `.venv/` to prevent runtime/database clutter in Git. |
| `README.md` | Updated branding to **Threatix AI**, documented accurate repository structure, verified setup/test commands, honest Geniffy status (UI shell + structural placeholder only; backend NOT integrated), and known limitations. |

## 3. Files Moved or Renamed

- **None.** All frontend/backend/blockchain directory boundaries, routes, and database schemas were preserved without risky file moves.

## 4. Files Removed

| Removed Path | Evidence & Impact |
|---|---|
| `backend/app/services/threat_intel_m4/` (entire directory: `config.py`, `normalization.py`, `schemas.py`, `providers/`, `services/`) | **Zero references** found anywhere in Python, TypeScript, tests, CI workflows, scripts, or docs. Superseded by `backend/threat_intel/`. Removal had zero runtime or test impact. |
| `backend/backend/services/ai_engine/{evidence_validator.py, indicator_extractor.py, llm_client.py, prompts.py, scam_analyzer.py, schemas.py}` (plus `__pycache__/`) | Stale duplicate copies of `backend/app/services/ai_engine/`. Replaced by re-exporting from `app.services.ai_engine` via `backend/backend/services/ai_engine/__init__.py`. Eliminates drift between `app` and `backend` import paths. |

## 5. Intentionally Unchanged Modules

- `frontend/src/pages/CinematicExperience.tsx` & `frontend/src/components/{3d,audio,experience,hud,robot}/`: Legacy 3D/HUD visual components are already tree-shaken out of production Vite builds; preserved untouched to avoid accidental deletion of reusable visual assets.
- `backend/config.py`, `backend/database.py`, `backend/main.py`, and remaining thin wrappers in `backend/backend/`: Retained for backward compatibility with existing tests importing `backend.main`, `backend.config`, and `backend.services.*`.
- `blockchain/` contracts, scripts, tests, and standalone `app/api/blockchain/route.ts`: Preserved intact.
- Database schemas (`backend/app/database/models.py`), `cybershield.db` filename, and all 39 FastAPI OpenAPI routes: Preserved 100% compatible.
