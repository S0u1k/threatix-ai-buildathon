import React from 'react';
import { Link } from 'react-router-dom';
import {
  Shield,
  Globe,
  MessageSquare,
  QrCode,
  Mail,
  Cpu,
  Database,
  Lock,
  Layers,
  Server,
  Sparkles,
  CheckCircle2,
  ArrowRight,
  Radar,
} from 'lucide-react';

export const Description: React.FC = () => {
  const modules = [
    {
      title: '1. URL / Domain Checker',
      icon: Globe,
      endpoint: 'POST /api/v1/scans/url',
      summary:
        'Performs SSRF preflight validation, URL normalization, DNS resolution (A, AAAA, MX, TXT, NS), multi-hop redirect tracing, TLS certificate inspection, defensive HTTP header evaluation, and threat-feed correlation.',
    },
    {
      title: '2. Message / SMS Checker',
      icon: MessageSquare,
      endpoint: 'POST /api/v1/scans/message',
      summary:
        'Analyzes SMS, WhatsApp, email bodies, and job-offer texts for credential harvesting, advance-fee fraud, urgency manipulation, and prompt-injection patterns with reversible local PII redaction and verbatim evidence grounding.',
    },
    {
      title: '3. QR Code & UPI Checker',
      icon: QrCode,
      endpoint: 'POST /api/v1/scans/qr & /api/v1/nexus/upi/analyze',
      summary:
        'Decodes QR images locally (jsqr) or via mobile handoff, parses NPCI upi://pay parameters, validates standalone UPI ID syntax, flags scan-to-receive lures and brand impersonation, and reports honest unverified PSP ownership status.',
    },
    {
      title: '4. Email Authenticator',
      icon: Mail,
      endpoint: 'POST /api/v1/scans/email & /api/v1/nexus/email/authenticate',
      summary:
        'Inspects RFC 5322 headers (From, Reply-To, Return-Path, Received-SPF, DKIM-Signature, Authentication-Results), checks DNS SPF/DMARC alignment, and classifies email Subject and Body content into REAL, FAKE, or INCONCLUSIVE.',
    },
  ];

  const workflowSteps = [
    'Target input (URL, message, QR/UPI ID, or email subject/headers/body) is submitted from the React UI through the Vite /api/v1 proxy to FastAPI.',
    'Input passes through deterministic safety validation (SSRF guard for URLs, reversible local PII masking for messages, VPA syntax checks for UPI).',
    'Specialized investigation pipelines run DNS/TLS/redirect checks, heuristic & AI scam scoring, and threat-intel lookups.',
    'Results are aggregated into a deterministic risk score (0–100), risk level (Low, Medium, High, Critical), evidence list, and mitigation recommendations.',
    'Every scan is persisted in SQLite/SQLAlchemy with a canonical SHA-256 report hash (and optional EVM smart contract anchoring) viewable in History and Report Dossiers.',
  ];

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8 font-sans">
      {/* Page Header */}
      <div className="bg-[#141416] text-white rounded-3xl p-7 sm:p-10 border border-[#27272a] shadow-xl">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#ff5500]/20 border border-[#ff5500]/40 text-[#ff8a3d] text-xs font-bold uppercase tracking-wider font-mono mb-4">
          <Shield size={14} /> Project Documentation
        </div>
        <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight">
          About Threatix AI
        </h1>
        <p className="mt-3 text-sm sm:text-base text-[#dedad2] max-w-3xl leading-relaxed">
          Threatix AI is a unified web threat detection and digital trust intelligence platform designed to inspect suspicious URLs, phishing messages, fraudulent QR/UPI payment targets, and spoofed emails with deterministic, verifiable evidence.
        </p>
        <div className="mt-6 flex flex-wrap gap-3">
          <Link
            to="/scanner"
            className="px-5 py-2.5 rounded-xl bg-[#ff5500] hover:bg-[#e04b00] text-white text-xs font-bold font-mono inline-flex items-center gap-2 transition-colors"
          >
            Open Scanner Workspace <ArrowRight size={14} />
          </Link>
          <Link
            to="/dashboard"
            className="px-5 py-2.5 rounded-xl bg-white/10 hover:bg-white/20 text-white border border-white/15 text-xs font-bold font-mono inline-flex items-center gap-2 transition-colors"
          >
            View Command Center
          </Link>
        </div>
      </div>

      {/* Problem Statement & Objectives */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono">
            Problem Statement
          </h2>
          <p className="text-sm text-[#52504c] leading-relaxed">
            Everyday users and organizations frequently encounter phishing links, urgent KYC/lottery SMS lures, scan-to-receive UPI payment scams, and spoofed emails. Existing tools are fragmented across separate utilities, rarely protect user PII before AI evaluation, and seldom provide tamper-evident audit trails.
          </p>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono">
            Project Objectives
          </h2>
          <ul className="space-y-2 text-xs sm:text-sm text-[#52504c]">
            <li className="flex items-start gap-2">
              <CheckCircle2 size={15} className="text-emerald-600 shrink-0 mt-0.5" />
              <span>Inspect suspicious URLs safely without executing malicious payloads or exposing internal networks.</span>
            </li>
            <li className="flex items-start gap-2">
              <CheckCircle2 size={15} className="text-emerald-600 shrink-0 mt-0.5" />
              <span>Combine deterministic rules with resilient multi-provider AI failover grounded strictly in verbatim evidence.</span>
            </li>
            <li className="flex items-start gap-2">
              <CheckCircle2 size={15} className="text-emerald-600 shrink-0 mt-0.5" />
              <span>Report honest verification boundaries for UPI IDs and unauthenticated email content.</span>
            </li>
            <li className="flex items-start gap-2">
              <CheckCircle2 size={15} className="text-emerald-600 shrink-0 mt-0.5" />
              <span>Preserve every report with a reproducible SHA-256 canonical hash for tamper verification.</span>
            </li>
          </ul>
        </div>
      </div>

      {/* All Four Scanning Modules */}
      <div className="space-y-4">
        <h2 className="text-lg font-extrabold text-[#141416] tracking-tight">
          All Four Scanning Modules
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {modules.map((mod) => {
            const Icon = mod.icon;
            return (
              <div
                key={mod.title}
                className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 rounded-xl bg-[#ff5500]/10 text-[#ff5500] border border-[#ff5500]/20">
                      <Icon size={18} />
                    </div>
                    <h3 className="text-sm font-bold text-[#141416]">{mod.title}</h3>
                  </div>
                  <span className="text-[10px] font-mono font-semibold text-[#52504c] bg-[#f7f5f0] px-2 py-1 rounded border border-[#dedad2]">
                    {mod.endpoint}
                  </span>
                </div>
                <p className="text-xs sm:text-sm text-[#52504c] leading-relaxed">{mod.summary}</p>
              </div>
            );
          })}
        </div>
      </div>

      {/* How the System Works */}
      <div className="bg-white border border-[#dedad2] rounded-2xl p-6 sm:p-8 shadow-sm space-y-4">
        <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
          <Radar size={16} className="text-[#ff5500]" /> How the System Works
        </h2>
        <ol className="space-y-3">
          {workflowSteps.map((step, idx) => (
            <li key={idx} className="flex items-start gap-3 text-xs sm:text-sm text-[#52504c]">
              <span className="w-6 h-6 rounded-full bg-[#141416] text-white text-xs font-bold font-mono flex items-center justify-center shrink-0">
                {idx + 1}
              </span>
              <span className="pt-0.5 leading-relaxed">{step}</span>
            </li>
          ))}
        </ol>
      </div>

      {/* AI Integration & Threat Intelligence */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
            <Sparkles size={16} className="text-[#ff5500]" /> AI Integration &amp; Resilience
          </h2>
          <p className="text-xs sm:text-sm text-[#52504c] leading-relaxed">
            The AI engine (<code className="font-mono text-[#141416]">LLMClient</code> + <code className="font-mono text-[#141416]">ScamMessageAnalyzer</code>) implements a 3-tier cloud failover chain:
          </p>
          <ul className="space-y-1.5 text-xs font-mono text-[#141416] bg-[#f7f5f0] p-3.5 rounded-xl border border-[#dedad2]">
            <li>Tier 1: Groq Cloud (Llama-3.3-70b-versatile)</li>
            <li>Tier 2: Google Gemini (gemini-1.5-flash)</li>
            <li>Tier 3: OpenAI (gpt-4o-mini)</li>
            <li>Tier 4: Offline Deterministic Heuristic Engine (automatic fallback)</li>
          </ul>
          <p className="text-xs text-[#52504c]">
            All LLM outputs pass through <code className="font-mono">EvidenceValidator</code> to require verbatim quotes from the input and eliminate fabricated claims.
          </p>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
            <Server size={16} className="text-[#ff5500]" /> Threat Intelligence Sources
          </h2>
          <ul className="space-y-2 text-xs sm:text-sm text-[#52504c]">
            <li><strong className="text-[#141416]">URLhaus (abuse.ch):</strong> Malware distribution URL and payload reputation queries.</li>
            <li><strong className="text-[#141416]">PhishTank:</strong> Community phishing URL verification lookups.</li>
            <li><strong className="text-[#141416]">DNS, RDAP &amp; CT Logs:</strong> Domain registration age checks, SPF/DMARC TXT records, certificate transparency, and homoglyph brand impersonation inspection.</li>
            <li><strong className="text-[#141416]">Community Threat Feed:</strong> Opt-in, PII-scrubbed threat indicator repository stored in the backend database.</li>
          </ul>
        </div>
      </div>

      {/* Technology Stack & Architecture */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
            <Cpu size={16} className="text-[#ff5500]" /> Technology Stack
          </h2>
          <div className="space-y-2 text-xs sm:text-sm text-[#52504c]">
            <p>
              <strong className="text-[#141416]">Frontend:</strong> React 18, TypeScript, Vite, Tailwind CSS, React Router v6, Axios, Recharts, Lucide Icons, <code className="font-mono">jsqr</code>, and <code className="font-mono">qrcode</code>.
            </p>
            <p>
              <strong className="text-[#141416]">Backend:</strong> Python 3.11, FastAPI, Pydantic v2, Uvicorn, HTTPX, SQLAlchemy 2.0, SQLite (with PostgreSQL support via <code className="font-mono">DATABASE_URL</code>), and optional <code className="font-mono">web3</code> EVM integration.
            </p>
          </div>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
            <Layers size={16} className="text-[#ff5500]" /> Backend &amp; Frontend Architecture
          </h2>
          <div className="space-y-2 text-xs text-[#52504c] font-mono">
            <div className="p-2.5 bg-[#f7f5f0] rounded-lg border border-[#dedad2]">
              <strong className="text-[#141416]">Frontend:</strong> pages/ (Dashboard, Scanner, History, ReportDetail, Description, Contributors) &rarr; services/api.ts &rarr; /api/v1 proxy
            </div>
            <div className="p-2.5 bg-[#f7f5f0] rounded-lg border border-[#dedad2]">
              <strong className="text-[#141416]">Backend:</strong> app/api/v1/router.py &rarr; services/ (scanner, message_analyzer, nexus/*, risk_engine, blockchain) &rarr; database/models.py
            </div>
          </div>
        </div>
      </div>

      {/* Security Features & Key Highlights */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
            <Lock size={16} className="text-[#ff5500]" /> Security Features
          </h2>
          <ul className="space-y-2 text-xs sm:text-sm text-[#52504c]">
            <li>&bull; <strong className="text-[#141416]">SSRF Security Guard:</strong> Blocks loopback, private, and link-local IP targets before outbound network calls.</li>
            <li>&bull; <strong className="text-[#141416]">Prompt Injection Defense:</strong> Encapsulates untrusted messages in strict data tags and detects override attempts.</li>
            <li>&bull; <strong className="text-[#141416]">Reversible PII Redaction:</strong> Masks phone numbers, OTPs, and VPAs locally prior to external LLM inference.</li>
            <li>&bull; <strong className="text-[#141416]">Report Integrity Proof:</strong> Computes canonical SHA-256 report hashes with tamper-detection verification (<code className="font-mono">/reports/&#123;id&#125;/verify</code>).</li>
          </ul>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm space-y-3">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono flex items-center gap-2">
            <Database size={16} className="text-[#ff5500]" /> Key Highlights
          </h2>
          <ul className="space-y-2 text-xs sm:text-sm text-[#52504c]">
            <li>&bull; Zero-config local SQLite persistence and offline heuristic fallback so core scanning works without paid keys.</li>
            <li>&bull; Cross-device phone QR handoff and local image QR decoding via <code className="font-mono">jsqr</code>.</li>
            <li>&bull; Honest reporting: explicitly marks unverified UPI ownership and headerless email sender identity rather than guessing.</li>
            <li>&bull; One-click Windows launcher (<code className="font-mono">start.bat</code> / <code className="font-mono">end.bat</code>) for local development.</li>
          </ul>
        </div>
      </div>
    </div>
  );
};

export default Description;
