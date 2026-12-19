<p align="center">
  <img src="https://www.buildathon.studio1hq.com/brand-kit/readme-banner.jpg" alt="Buildathon 2026 by Studio1" width="100%" />
</p>

<h1 align="center">Threatix AI</h1>

<p align="center">Memory-first cybersecurity URL &amp; scam analyzer that remembers each user's threat history, flagged phishing domains, and trusted overrides across sessions.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Buildathon-2026-2f8cff?style=flat-square" alt="Buildathon 2026" />
  <img src="https://img.shields.io/badge/Problem%20statement-PS--06-f26a1b?style=flat-square" alt="Problem statement PS-06" />
  <img src="https://img.shields.io/badge/Memory-Geniffy-17b26a?style=flat-square" alt="Built with Geniffy" />
</p>

<p align="center">
  <a href="#demo">Demo</a> ·
  <a href="#the-problem">Problem</a> ·
  <a href="#how-geniffy-is-used">Geniffy</a> ·
  <a href="#run-it-locally">Run it</a> ·
  <a href="#team">Team</a>
</p>

---

## Demo

| | |
| --- | --- |
| Video (3 minutes) | [YouTube Demo](https://www.youtube.com/watch?v=C13_qp09RsE) ([repo MP4](demo_output/Threatix_AI_Demo_3min.mp4)) |
| Live app | https://threatix-ai-buildathon.vercel.app |
| Slides (PDF) | [docs/slides.pdf](docs/slides.pdf) · [Google Drive PPT](https://drive.google.com/file/d/1iBUxuGcevsH4Zy5I31M0UrDJoejnN0WL/view?usp=drive_link) · [editable PPTX](docs/Threatix_AI_Buildathon_2026_Deck.pptx) |
| Problem statement | PS-06 · Open Innovation ([all statements](https://www.buildathon.studio1hq.com/problem-statements)) |

## The problem

Everyday students, freelancers, and small teams receive suspicious links and scam messages across SMS, WhatsApp, and email. Standard URL checkers are completely stateless: every scan starts from zero, forgetting which lookalike domains the user already encountered, which false positives they whitelisted, and which phishing campaigns keep targeting them.

## What we built

**Threatix AI** is a full-stack cybersecurity inspection platform with **Geniffy** as its persistent per-user memory layer. Users can:
1. **Scan URLs, Messages, QR/UPI & Emails** with SSRF protection, DNS/TLS/header forensics, and multi-tier AI scam analysis.
2. **Persist & Recall Threat Decisions** per user (`user_<id>`)—marking domains as **Trusted / Safe** or **Flag Phishing** right on scan results.
3. **Inspect, Correct & Erase Memory** via the Memory dashboard (`What do you remember?` powered by `context()`, inline `memories.correct()`, and `Forget Me` powered by `forget_space()`).

## How Geniffy is used

| Step | What happens | Code |
| --- | --- | --- |
| Save | Persists user URL/message scan outcomes (PII-redacted) and manual Trust/Phishing decisions into `user_<id>` via `memories.add()` | [backend/app/services/memory/memory.py](backend/app/services/memory/memory.py) |
| Return | User returns in a new session or switches user spaces via `X-Threatix-User` header | [frontend/src/services/api.ts](frontend/src/services/api.ts), [frontend/src/pages/Memory.tsx](frontend/src/pages/Memory.tsx) |
| Retrieve | Calls `briefing(cue=...)` before URL/message evaluation, `context()` for "What do you remember?", and `search()` for memory entries | [backend/app/services/memory/memory.py](backend/app/services/memory/memory.py), [backend/app/api/v1/router.py](backend/app/api/v1/router.py) |
| Continue | Surfaces recalled threat context in the **Geniffy Memory Recall** banner and scan evidence before the user acts | [backend/app/services/scanner.py](backend/app/services/scanner.py), [frontend/src/pages/Scanner.tsx](frontend/src/pages/Scanner.tsx) |

- **Spaces:** One isolated Geniffy space per user (`user_<user_id>`), never shared across users.
- **Data:** Test/consented data only; PII is redacted via `PIIRedactor` before saving; raw AI guesses are never saved; **"What do you remember?"**, **"Correct"**, and **"Forget Me"** (`forget_space()`) are all supported.
- **Security:** `GENIFFY_API_KEY` is read strictly on the backend from environment variables and never exposed to the browser.

### Pre-Existing Work Disclosure (Rulebook Section 6)
- **Pre-existing base:** Threatix AI builds on our earlier *CyberShield AI* URL/message forensics engine (`backend/threat_intel`, `backend/app/services/scanner.py`, `frontend/` UI).
- **Built during Buildathon (12–19 Dec 2026):** Full server-side Geniffy SDK integration (`memory.py`), `/api/v1/memory/*` endpoints, core-flow `briefing()` + `memories.add()` in URL & message scans, per-user space isolation, "What do you remember?" / "Correct" / "Forget Me" UI, `tests/test_geniffy_memory.py`, and full-stack Vercel deployment (`vercel.json`, `api/index.py`).

## Impact

- **Eliminates repeated false-positive checks:** Whitelisted internal/corporate domains and previously flagged phishing lookalikes are remembered across sessions.
- **Zero-stateless cold starts:** Even on serverless deployments (Vercel), Geniffy preserves each user's security context across restarts.

## How it works

![Architecture](docs/architecture.png)

1. **Frontend (React + Vite):** Sends `X-Threatix-User` on every API call so each user maps to their own `user_<id>` space.
2. **Backend (FastAPI on Vercel Serverless):** Calls `recall(user_id, cue=...)` (`briefing()`) before scoring, wraps recalled notes in `<memory>...</memory>` tags, and saves factual outcomes via `remember(user_id, ...)` (`memories.add()`).
3. **Memory (Geniffy):** Stores isolated per-user threat history, supports `context()`, `search()`, `memories.correct()`, and `forget_space()`.

### Project structure

```text
.
├── README.md                  # Buildathon documentation & Geniffy links
├── .env.example               # Environment template (no real keys)
├── .gitignore                 # Ignores .env, .venv, node_modules, *.db
├── vercel.json                # Full-stack Vercel routing (frontend + /api/*)
├── requirements.txt           # Root Python dependencies for Vercel serverless
├── api/
│   └── index.py               # Vercel ASGI wrapper for FastAPI backend
├── docs/
│   ├── slides.pdf             # Official Buildathon 2026 deck (PDF)
│   ├── Threatix_AI_Buildathon_2026_Deck.pptx
│   └── architecture.png       # System architecture diagram
├── demo_output/
│   └── Threatix_AI_Demo_3min.mp4  # Narrated demo (<3 min, live UI captures)
├── backend/
│   ├── app/
│   │   ├── api/v1/router.py   # Scan + /api/v1/memory/* endpoints
│   │   ├── core/config.py     # Server-side GENIFFY_API_KEY & settings
│   │   └── services/
│   │       ├── memory/        # The ONLY module talking to Geniffy SDK
│   │       └── scanner.py     # URL scanner with Geniffy recall & remember
│   └── tests/
│       └── test_geniffy_memory.py
└── frontend/
    └── src/
        ├── pages/Scanner.tsx  # Geniffy Memory Recall banner & Trust/Flag actions
        ├── pages/Memory.tsx   # Space switcher, context(), correct(), Forget Me
        └── services/          # api.ts & memoryService.ts
```

## Run it locally

```bash
git clone https://github.com/S0u1k/threatix-ai-buildathon.git
cd threatix-ai-buildathon
cp .env.example .env    # Add GENIFFY_API_KEY=gnf_live_... (server-side only)

# 1. Backend
cd backend
python -m venv .venv
.venv\Scripts\activate  # Windows (or: source .venv/bin/activate)
pip install -r requirements-dev.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# 2. Frontend (new terminal)
cd frontend
npm install
npm run dev
```

Run tests:
```bash
cd backend && python -m pytest tests/test_geniffy_memory.py -v
cd frontend && npm run build
```

Never commit `.env`. Keep `GENIFFY_API_KEY` in server code only.

## Tech stack

| Layer | Choice |
| --- | --- |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS |
| Backend | Python, FastAPI, SQLAlchemy, Vercel Serverless |
| AI model | Multi-provider failover (Groq / Gemini / OpenAI) + deterministic heuristics |
| Memory | **Geniffy** (`geniffy` Python SDK, per-user spaces) |

## Team

| Name | Role | GitHub |
| --- | --- | --- |
| Souvik Saha | Full-Stack, Geniffy Integration & Deployment | [@S0u1k](https://github.com/S0u1k) |
| Rupanjan Dutta | Security Forensics & Architecture | [@RupanjanDutta2006](https://github.com/RupanjanDutta2006) |

### Contributors

- **Souvik Saha** ([@S0u1k](https://github.com/S0u1k)) — Full-Stack, Geniffy Integration & Deployment
- **Rupanjan Dutta** ([@RupanjanDutta2006](https://github.com/RupanjanDutta2006)) — Security Forensics & Architecture

## Submission checklist

- [x] The demo shows save, return, retrieve and continue
- [x] Geniffy is used in the core flow, with links to the files above
- [x] The 3-minute video and the slides (PDF) are linked
- [x] `.env.example` is included and no keys are committed
- [ ] The developer feedback form is submitted ([link](https://docs.google.com/forms/d/e/1FAIpQLSdjuxR8QEwLHJf4RnheYPH38iHXO8CaIFsq5JQQLSJNv1jL6Q/viewform))

<p align="center">Built at <a href="https://www.buildathon.studio1hq.com">Buildathon 2026</a> by Studio1 · Memory by <a href="https://geniffy.com">Geniffy</a></p>