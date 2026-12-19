# Threatix AI — System Architecture

**Application Name:** Threatix AI (Underlying Backend Core: CyberShield AI API)  
**Architecture Style:** Decoupled SPA Frontend + Modular FastAPI REST Backend + Optional EVM Blockchain Anchoring

---

## 1. Frontend Architecture (`frontend/`)

- **Stack:** React 18.2, TypeScript 5.2, Vite 5.4, Tailwind CSS 3.4, React Router DOM 6.22, Axios, Recharts, `jsqr`, `qrcode`, `lucide-react`.
- **Entry & Routing:** [frontend/src/main.tsx](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/frontend/src/main.tsx) -> [App.tsx](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/frontend/src/App.tsx).
  - Hero & Command Center: `/`, `/dashboard`, `/overview`, `/experience` render `HeroLanding.tsx` (binary-subdivision mouse-scrubbed robot video/canvas + `requestAnimationFrame` scroll-driven fade/translate reveal of `<Dashboard />`).
  - Core Investigation Views: `/scanner` (`Scanner.tsx`), `/history` (`History.tsx`), `/report/:id` (`ReportDetail.tsx`), `/description` (`Description.tsx`), `/contributors` (`Contributors.tsx`), `/memory` (`Memory.tsx`), `/settings` (`Settings.tsx`).
  - Specialized Nexus Views: `/qr`, `/email`, `/message-analyzer`, `/domain`, `/graph` (`/intelligence`), `/golden-hour` (`/protection`), `/community`.
- **API Communication:**
  - `frontend/src/services/api.ts`: Centralized Axios instance defaulting to `/api/v1` (proxied to `http://127.0.0.1:8000` in Vite dev mode or configured via `VITE_API_BASE_URL`). Attaches `X-API-Key` from `localStorage` (`cybershield_api_key`) when configured.
  - `frontend/src/services/memoryService.ts`: Geniffy-ready service client targeting `/api/v1/memory/*` with safe graceful fallback when backend memory routes are absent.
  - Client-Side Utilities: `frontend/src/utils/qrDecoder.ts` decodes uploaded QR bitmaps locally via `jsqr` before transmitting decoded strings to the backend.

---

## 2. Backend Architecture (`backend/`)

- **Entry Point:** [backend/app/main.py](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/backend/app/main.py) creates the FastAPI app, initializes SQLAlchemy tables via `init_db()`, configures CORS and sanitized HTTP/Validation/500 handlers, exposes `/` and `/health`, and mounts `api_v1_router` under `/api/v1` (37 v1 routes, 39 total OpenAPI paths).
- **Core (`backend/app/core/`):**
  - `config.py`: `Settings` (Pydantic BaseModel + `python-dotenv`, cached via `@lru_cache`) with uppercase attribute aliases for compatibility.
  - `security.py`: `require_api_auth` validating `X-API-Key` or Bearer tokens (fails closed if missing or using dev key in `production`). Applied to `/history`, `/reports`, `/reports/investigate`, and `/reports/register`.
- **Core Investigation & Forensic Services (`backend/app/services/`):**
  - **URL Pipeline (`scanner.py` + `url_investigation/` + `technical_investigation.py`):**
    - `URLNormalizer.normalize_target()` validates syntax/schemes (`http`/`https`) and rejects malformed inputs (`422`) before network execution.
    - `ssrf_guard` blocks loopback, RFC 1918 private networks, CGNAT, and cloud metadata IPs/hostnames (`169.254.169.254`).
    - `dns/`, `redirects/` (IP-pinned, max 5 hops), `tls_analysis/`, `security_headers/` run live technical audits.
  - **Message/SMS Pipeline (`message_analyzer.py` + `ai_engine/`):**
    - `PIIRedactor.redact()` masks phone numbers, emails, cards, and UPI VPAs locally before cloud dispatch.
    - `ScamMessageAnalyzer` runs prompt-injection detection, indicator extraction, multi-provider LLM failover (**Groq -> Gemini -> OpenAI**) via `LLMClient` or deterministic offline heuristics (`HEURISTIC_RULES` + `LEGIT_TRUST_RULES`), and `EvidenceValidator` verbatim substring grounding.
    - `PIIRedactor.restore_evidence()` restores authorized local excerpts in displayed evidence.
  - **Deterministic Risk & Evidence Engine (`evidence/`, `severity/`, `risk_engine/`, `report_generator/`):**
    - Normalizes heterogeneous module outputs into `EvidenceCollection` and evaluates deterministic 5-tier verdicts (`evaluate_risk`), preventing unverified/unavailable services from producing false clean scores.
  - **Nexus Innovation Modules (`app/services/nexus/`):**
    - `qr_upi_analyzer.py`: NPCI `upi://pay` parser, standalone VPA syntax + heuristic risk scorer (explicitly marks PSP ownership `UNVERIFIED`), and combined-signal QR URL phishing analyzer.
    - `email_auth.py`: RFC 5322 header inspection, optional DNS TXT lookup for SPF/DMARC, and combined subject/body phishing rules (`REAL` / `FAKE` / `INCONCLUSIVE`).
    - `domain_intelligence.py`: RDAP registration age, `crt.sh` CT log lookup, and homoglyph/brand-mimicry detection.
    - `graph_service.py`: Multi-hop entity correlation graph (`ThreatEntity`, `ThreatRelationship`).
    - `golden_hour.py`, `security_posture.py`, `pii_redactor.py`, `community_repo.py`, `coverage_matrix.py`.
  - **Legacy Shims (`backend/backend/`):** Thin compatibility re-exports (`main.py`, `config.py`, `database.py`, `models/scan.py`, `schemas/scan.py`, `services/{scanner,message_analyzer,blockchain_verifier,ai_engine/__init__}.py`) preserving support for legacy `backend.*` test imports regardless of CWD.

---

## 3. Database Architecture (`backend/app/database/`)

Configured via `DATABASE_URL` (defaults to `sqlite:///./cybershield.db`; supports `/tmp/cybershield.db` on Vercel/Lambda and connection-pooled PostgreSQL):

1. **Document Threat Report Table:** `threat_reports` (`ThreatReportModel`) — stores serialized `UnifiedThreatReport`, `canonical_hash`, `retrieval_count`, and on-chain registration metadata.
2. **Relational Investigation Tables:**
   - `scans` (`Scan`) -> `1:N` `intelligence_results` (`IntelligenceResult`), `1:1` `risk_reports` (`RiskReport`), `1:N` `scan_events` (`ScanEvent`).
3. **Nexus Tables:**
   - `threat_entities` (`ThreatEntity`) and `threat_relationships` (`ThreatRelationship`) for Threat Relationship Graph queries.
   - `community_threat_reports` (`CommunityThreatReport`) for PII-redacted, defanged community threat submissions (`user_consent=True` required).

---

## 4. Threat Intelligence Architecture (`backend/threat_intel/` + `app/services/threat_intelligence/`)

- **Providers (`backend/threat_intel/providers/`):** `URLhausProvider` and `PhishTankProvider` execute async HTTPX lookups with strict `3.5s` timeouts. Both explicitly skip RFC 2606/6761 reserved domains (`.example`, `.test`, `.invalid`, `.localhost`) and honor synthetic regression hosts (`test-malware.cyber`, `test-phish.cyber`).
- **Health Tracking (`backend/threat_intel/health.py`):** `ProviderHealthRegistry` stores thread-safe in-memory outcomes (key-fingerprinted, no secrets exposed) from real lookups so `GET /api/v1/system/status` accurately reports `not_configured`, `configured_unverified`, `operational`, `auth_failed`, `disabled`, or `unavailable` without issuing external probes on status checks.
- **Offline Corpus (`app/services/threat_intelligence/service.py`):** Checks curated local fixture corpus (`KNOWN_THREAT_CORPUS`) and optional `URLHAUS_API_KEY` / `SAFE_BROWSING_API_KEY`.

---

## 5. Blockchain Architecture (`blockchain/` + `backend/app/services/blockchain/`)

- **Smart Contract ([ThreatReportRegistry.sol](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/blockchain/contracts/ThreatReportRegistry.sol)):** Solidity `0.8.24` contract storing ONLY `reportId`, Keccak-256 `reportHash`, registrar address, and timestamp under namespace `"CYBERSHIELD_REPORT_V1"`.
- **Canonical Hashing & Verification (`canonical_hash.py`, `report_hash.py`, `blockchain_verifier.py`):** Produces RFC 8785 deterministic canonical JSON + SHA-256 hashes. When `REGISTRY_CONTRACT_ADDRESS` and a registrar private key are absent, the platform runs seamlessly in local cryptographic verification (`locally_hashed` / `simulation_mode`).
- **Standalone Utility (`blockchain/app/api/blockchain/route.ts`):** Independent Next.js API handler left intact in `blockchain/`, separate from the production Vite + FastAPI stack.

---

## 6. Memory Integration Architecture (Prepared for Geniffy)

- **Current Status:** **NOT INTEGRATED on backend.**
  - Frontend contains [Memory.tsx](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/frontend/src/pages/Memory.tsx), [memoryService.ts](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/frontend/src/services/memoryService.ts), and [types/memory.ts](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/frontend/src/types/memory.ts) which automatically fall back to local database scan verdicts until backend `/api/v1/memory/*` routes exist.
  - Backend now provides the reserved package [backend/app/services/memory/__init__.py](file:///D:/Url%20checker/CyberShield-AI-Scam-Analyzer-Module-main/CyberShield-AI-Scam-Analyzer-Module-main/backend/app/services/memory/__init__.py) (`GENIFFY_INTEGRATED = False`).
- **Planned Integration Boundary:** Backend `app/services/memory/` will host the server-side Geniffy client (`GENIFFY_API_KEY` read strictly on backend), per-user space isolation, pre-persistence `PIIRedactor` scrubbing (never storing OTPs, PINs, passwords, or keys), briefing retrieval, and space deletion endpoints (`DELETE /api/v1/memory/spaces/{user_id}`).

---

## 7. Cross-Module Request Flow

```text
React Page (Scanner / Dashboard / History / Nexus)
  └─> frontend/src/services/api.ts (Axios -> /api/v1 proxy)
        └─> backend/app/api/v1/router.py
              ├─> URL: ScannerService -> URLNormalizer -> SSRF Guard -> Technical Forensics + URLhaus/PhishTank -> RiskEngine -> DB + Hash
              ├─> Message: MessageAnalyzerService -> PIIRedactor -> ScamMessageAnalyzer (Groq/Gemini/OpenAI or Heuristics) -> EvidenceValidator -> DB + Hash
              ├─> QR/UPI: QRUPIAnalyzer -> URLNormalizer / NPCI UPI Parser -> Static + TI Signals -> DB + ThreatGraph + Hash
              ├─> Email: EmailAuthenticationService -> RFC 5322 + DNS TXT + Content Heuristics -> DB + ThreatGraph + Hash
              └─> Memory (Future): memoryService.ts -> /api/v1/memory/* -> app/services/memory -> Geniffy SDK
```
