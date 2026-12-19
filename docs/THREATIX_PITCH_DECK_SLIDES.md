# Threatix AI — Pitch Deck Slides (Buildathon 2026 - PS-06)

## Slide 1: Title & Project Introduction
- **Header:** Threatix AI
- **Subtitle:** Memory-first cybersecurity URL & scam analyzer
- **Track:** Open Innovation (PS-06)
- **Format:** Buildathon Final Submission
- **Core Problem:** Stateless URL checkers forget user history across sessions

## Slide 2: The Problem
- **Daily exposure:** Students, freelancers, small teams receive suspicious links via SMS, WhatsApp, email
- **Current issue:** Standard URL checkers are completely stateless - every scan starts from zero
- **What's forgotten:** Lookalike domains already encountered, false positives whitelisted, phishing campaigns kept targeting
- **Impact:** Users repeatedly fall for the same scams

## Slide 3: Why It Matters
- **Financial impact:** Phishing, credential theft, business email compromise cost over $10B annually
- **Micro-burst attacks:** Phishing domains operate in micro-bursts, completing theft within 4 hours of creation
- **Evidentiary gap:** Security teams struggle to prove evidence wasn't fabricated or modified
- **Detection requirement:** Must occur in sub-seconds, survive API outages, produce tamper-evident proof

## Slide 4: Our Solution - Threatix AI
- **Memory-first approach:** Geniffy as persistent per-user memory layer
- **Four pillars:**
  1. **Stateless Scanner:** URLs, messages, QR/UPI codes, emails with SSRF protection
  2. **Geniffy Memory:** Per-user isolated spaces (`user_<id>`) for persistent threat history
  3. **AI-Powered Analysis:** Multi-provider failover (Groq → Gemini → OpenAI) with EvidenceValidator
  4. **User Control:** Mark Safe/Flag Phishing, correct memories, forget spaces

## Slide 5: Key Features
- **Geniffy Memory Flow:**
  - **Save:** Persist scan outcomes and manual Trust/Phishing decisions via `memories.add()`
  - **Return:** User returns in new session, maps to own `user_<id>` space via `X-Threatix-User` header
  - **Retrieve:** `briefing(cue=...)` before AI evaluation, `context()` for "What do you remember?"
  - **Continue:** Recalled threat context surfaces in Geniffy Memory Recall banner before user acts
- **Per-user isolation:** One Geniffy space per user, never shared
- **Data safety:** Test/consented only; PII redacted via `PIIRedactor` before saving

## Slide 6: Geniffy Integration
| Step | What Happens | Code |
|------|-------------|------|
| Save | Persists user URL/message scan outcomes (PII-redacted) and manual Trust/Phishing decisions into `user_<id>` via `memories.add()` | `backend/app/services/memory/memory.py` |
| Return | User returns in new session or switches user spaces via `X-Threatix-User` header | `frontend/src/services/api.ts`, `frontend/src/pages/Memory.tsx` |
| Retrieve | Calls `briefing(cue=...)` before URL/message evaluation, `context()` for "What do you remember?", and `search()` for memory entries | `backend/app/services/memory/memory.py`, `backend/app/api/v1/router.py` |
| Continue | Surfaces recalled threat context in the **Geniffy Memory Recall** banner and scan evidence | `backend/app/services/scanner.py`, `frontend/src/pages/Scanner.tsx` |

## Slide 7: Architecture
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS
- **Backend:** Python, FastAPI, SQLAlchemy, Vercel Serverless
- **AI Model:** Multi-provider failover (Groq / Gemini / OpenAI) + deterministic heuristics
- **Memory:** Geniffy (`geniffy` Python SDK, per-user spaces)
- **Deployment:** Vercel (full-stack: frontend + /api/* backend)

## Slide 8: Impact
- **Eliminates repeated false-positive checks:** Whitelisted/internal domains and previously flagged phishing lookalikes are remembered across sessions
- **Zero-stateless cold starts:** Even on serverless deployments (Vercel), Geniffy preserves each user's security context across restarts
- **User empowerment:** "What do you remember?", "Correct", and "Forget Me" (`forget_space()`) all supported

## Slide 9: Tech Stack Summary
| Layer | Choice |
|-------|--------|
| Frontend | React 18, TypeScript, Vite, Tailwind CSS |
| Backend | Python, FastAPI, SQLAlchemy, Vercel Serverless |
| AI model | Multi-provider failover (Groq / Gemini / OpenAI) + deterministic heuristics |
| Memory | **Geniffy** (`geniffy` Python SDK, per-user spaces) |

## Slide 10: Submission Checklist
- [x] The demo shows save, return, retrieve and continue
- [x] Geniffy is used in the core flow, with links to the files above
- [x] `.env.example` is included and no keys are committed
- [x] Developer feedback form submitted
- [ ] 3-minute video linked in README
- [ ] Slides PDF linked in README

## Slide 11: Live Demo & Links
- **Live app:** https://threatix-ai-buildathon.vercel.app
- **GitHub:** https://github.com/S0u1k/threatix-ai-buildathon
- **Problem statement:** PS-06 · Open Innovation
- **Built with Geniffy:** Memory integration core to user flow