import React, { useEffect, useState, useRef } from 'react';
import axios from 'axios';
import { Link, useNavigate } from 'react-router-dom';
import {
  Shield,
  Search,
  AlertTriangle,
  CheckCircle,
  Clock,
  ArrowRight,
  TrendingUp,
  Server,
  QrCode,
  Mail,
  Globe,
  ExternalLink,
  Sparkles,
  ArrowUpRight,
  Image as ImageIcon,
  Smartphone,
} from 'lucide-react';
import { decodeQRFromImage } from '../utils/qrDecoder';
import { CrossDeviceHandoffModal } from '../components/CrossDeviceHandoffModal';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import {
  getStats,
  getSystemStatus,
  getScans,
  scanUrl,
  scanMessage,
  scanQRMaster,
  scanEmailMaster,
} from '../services/api';
import { StatsOverviewResponse, SystemStatusResponse, ScanListItem } from '../types';
import { RiskBadge } from '../components/RiskBadge';

const RISK_COLORS: Record<string, string> = {
  Critical: '#dc2626',
  High: '#ea580c',
  Medium: '#d97706',
  Low: '#16a34a',
  Unknown: '#52504c',
};

type LauncherTab = 'url' | 'message' | 'qr' | 'email';

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState<StatsOverviewResponse | null>(null);
  const [system, setSystem] = useState<SystemStatusResponse | null>(null);
  const [recentScans, setRecentScans] = useState<ScanListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Unified Investigation Launcher state
  const [activeTab, setActiveTab] = useState<LauncherTab>('url');
  const [inputVal, setInputVal] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [handoffOpen, setHandoffOpen] = useState(false);
  const [decodingPhoto, setDecodingPhoto] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const activeRequestIdRef = useRef<number>(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      activeRequestIdRef.current += 1;
      abortControllerRef.current?.abort();
    };
  }, []);

  const switchTab = (nextTab: LauncherTab) => {
    if (nextTab === activeTab) return;
    activeRequestIdRef.current += 1;
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setActiveTab(nextTab);
    setInputVal('');
    setEmailSubject('');
    setScanError(null);
    setScanning(false);
    setDecodingPhoto(false);
    setHandoffOpen(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const samplesByTab: Record<LauncherTab, { label: string; payload: string }[]> = {
    url: [
      { label: 'Synthetic Phish Login', payload: 'https://test-phish.cyber/banking/auth' },
      { label: 'Synthetic Malware C2', payload: 'https://test-malware.cyber/payload.exe' },
      { label: 'Legitimate Domain', payload: 'https://example.com' },
    ],
    message: [
      {
        label: 'Urgent Bank KYC Lure',
        payload:
          'URGENT: Your SBI bank account will be blocked within 24 hours due to missing KYC. Click here immediately to update your PAN: https://sbi-kyc-update.xyz and avoid suspension.',
      },
      {
        label: 'Benign Meeting Invitation',
        payload:
          'Hi team, let us meet on Google Meet tomorrow at 10:00 AM to review the project architecture. Thanks, Rahul.',
      },
    ],
    qr: [
      {
        label: 'UPI ID: rahul@okaxis',
        payload: 'rahul@okaxis',
      },
      {
        label: 'UPI ID: sbi-refund-scam@fakebank',
        payload: 'sbi-refund-scam@fakebank',
      },
      {
        label: 'Scan-to-Receive Fraud Lure',
        payload:
          'upi://pay?pa=refund-support@okhdfcbank&pn=Paytm+Helpdesk&am=4500&cu=INR&tn=Scan+QR+to+receive+cashback',
      },
      {
        label: 'Benign Merchant Coffee',
        payload: 'upi://pay?pa=blue-tokai@icici&pn=Blue+Tokai+Coffee&am=240&cu=INR&tn=Invoice+10492',
      },
    ],
    email: [
      {
        label: 'Display Name Spoof & DMARC Fail',
        payload: `From: "PayPal Account Security" <spoofed-support@paypal-alert.xyz>
Reply-To: phisher-inbox@attacker-domain.cc
Subject: Urgent: Unauthorized login detected from Lagos, Nigeria
To: victim@company.com

Dear Customer, we noticed an unusual login attempt. Please confirm your identity immediately.`,
      },
      {
        label: 'Legitimate Domain Alignment',
        payload: `From: Google Cloud Support <cloud-noreply@google.com>
Reply-To: cloud-noreply@google.com
Subject: Your Google Cloud invoice is available
To: user@example.com

Your billing statement for this cycle is ready to view in the Cloud Console.`,
      },
    ],
  };

  useEffect(() => {
    const fetchData = async () => {
      setLoadError(null);
      try {
        const [statsData, sysData, scansData] = await Promise.all([
          getStats(),
          getSystemStatus(),
          getScans({ limit: 6 }),
        ]);
        setStats(statsData);
        setSystem(sysData);
        setRecentScans(scansData.items || []);
      } catch (err: any) {
        setLoadError(
          err?.response?.data?.detail || 'Unable to reach backend telemetry endpoints.'
        );
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  const launchScanWithPayload = async (
    targetPayload: string,
    preferredTab?: LauncherTab,
    explicitSubject?: string
  ) => {
    const trimmedPayload = targetPayload.trim();
    const trimmedSubject = (explicitSubject ?? '').trim();
    let tab = preferredTab || activeTab;
    if (!preferredTab) {
      const isBareUpi = /^[^\s@]+@[^\s@.]+$/.test(trimmedPayload);
      if (trimmedPayload.startsWith('upi://') || trimmedPayload.includes('pa=') || isBareUpi) {
        tab = 'qr';
        setActiveTab('qr');
      } else if (
        trimmedPayload.startsWith('http://') ||
        trimmedPayload.startsWith('https://') ||
        !trimmedPayload.includes(' ')
      ) {
        tab = 'url';
        setActiveTab('url');
      }
    }

    activeRequestIdRef.current += 1;
    const requestId = activeRequestIdRef.current;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setInputVal(targetPayload);
    setScanning(true);
    setScanError(null);

    try {
      let res;
      if (tab === 'url') {
        res = await scanUrl(trimmedPayload, controller.signal);
      } else if (tab === 'message') {
        res = await scanMessage(trimmedPayload, controller.signal);
      } else if (tab === 'qr') {
        const lower = trimmedPayload.toLowerCase();
        const isQRProtocol =
          lower.startsWith('upi://') ||
          lower.startsWith('http://') ||
          lower.startsWith('https://') ||
          lower.startsWith('hxxp://') ||
          lower.startsWith('hxxps://') ||
          trimmedPayload.toUpperCase().startsWith('WIFI:') ||
          trimmedPayload.toUpperCase().includes('BEGIN:VCARD');
        const mode = !isQRProtocol && !trimmedPayload.includes(' ') ? 'upi_id' : undefined;
        res = await scanQRMaster(trimmedPayload, controller.signal, mode);
      } else {
        const emailPayload = trimmedSubject
          ? { subject: trimmedSubject, body: trimmedPayload }
          : { content: trimmedPayload };
        res = await scanEmailMaster(emailPayload, controller.signal);
      }

      if (requestId !== activeRequestIdRef.current) return;

      if (res?.scan_id) {
        navigate(`/report/${res.scan_id}`);
      }
    } catch (err: any) {
      if (
        requestId !== activeRequestIdRef.current ||
        axios.isCancel(err) ||
        err?.code === 'ERR_CANCELED' ||
        err?.name === 'CanceledError' ||
        err?.name === 'AbortError'
      ) {
        return;
      }
      setScanError(
        err?.response?.data?.detail ||
          'Investigation failed. Please check target syntax or try again.'
      );
      setScanning(false);
    }
  };

  const handlePhotoFileSelected = async (file: File) => {
    setDecodingPhoto(true);
    setScanError(null);
    try {
      const decoded = await decodeQRFromImage(file);
      await launchScanWithPayload(decoded);
    } catch (err: any) {
      setScanError(
        err?.message ||
          'No readable QR code found in this photo. Please ensure the QR code is clearly visible.'
      );
    } finally {
      setDecodingPhoto(false);
    }
  };

  const handleUnifiedLaunch = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const query = inputVal.trim();
    const subj = emailSubject.trim();
    if (!query && !(activeTab === 'email' && subj)) return;
    await launchScanWithPayload(query, activeTab, activeTab === 'email' ? subj : undefined);
  };

  const chartData = stats?.risk_distribution
    ? Object.entries(stats.risk_distribution).map(([name, value]) => ({
        name,
        value,
      }))
    : [];

  const operationalCount =
    system?.providers.filter((x) => x.status === 'operational').length ?? 0;

  return (
    <div className="space-y-8 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 font-sans">
      {/* Quick Investigation Launcher */}
      <div className="rounded-3xl bg-[#141416] border border-[#27272a] p-6 sm:p-8 shadow-xl text-white">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-6">
          <div>
            <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
              Threatix AI Command Center
            </h1>
            <p className="mt-1 text-[#dedad2] text-xs sm:text-sm">
              Check URLs, phishing messages, QR/UPI codes, and email headers with deterministic evidence.
            </p>
          </div>
          <Link
            to="/scanner"
            className="self-start sm:self-auto text-xs font-bold text-[#ff8a3d] hover:text-white flex items-center gap-1 font-mono transition-colors shrink-0"
          >
            Full Scanner Workspace <ArrowUpRight size={13} />
          </Link>
        </div>

        {/* Channel Switcher */}
        <div className="flex flex-wrap gap-1 p-1 bg-[#1c1a17] rounded-xl border border-[#3f3e3a] mb-4">
          <button
            type="button"
            onClick={() => switchTab('url')}
            className={`flex-1 min-w-[110px] py-2 px-3 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-1.5 cursor-pointer ${
              activeTab === 'url'
                ? 'bg-[#ff5500] text-white shadow-md'
                : 'text-[#a8a29e] hover:text-white hover:bg-white/5'
            }`}
          >
            <Globe size={13} /> URL / Domain
          </button>
          <button
            type="button"
            onClick={() => switchTab('message')}
            className={`flex-1 min-w-[110px] py-2 px-3 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-1.5 cursor-pointer ${
              activeTab === 'message'
                ? 'bg-[#ff5500] text-white shadow-md'
                : 'text-[#a8a29e] hover:text-white hover:bg-white/5'
            }`}
          >
            <Sparkles size={13} /> Message / SMS
          </button>
          <button
            type="button"
            onClick={() => switchTab('qr')}
            className={`flex-1 min-w-[110px] py-2 px-3 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-1.5 cursor-pointer ${
              activeTab === 'qr'
                ? 'bg-[#ff5500] text-white shadow-md'
                : 'text-[#a8a29e] hover:text-white hover:bg-white/5'
            }`}
          >
            <QrCode size={13} /> QR &amp; UPI
          </button>
          <button
            type="button"
            onClick={() => switchTab('email')}
            className={`flex-1 min-w-[110px] py-2 px-3 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-1.5 cursor-pointer ${
              activeTab === 'email'
                ? 'bg-[#ff5500] text-white shadow-md'
                : 'text-[#a8a29e] hover:text-white hover:bg-white/5'
            }`}
          >
            <Mail size={13} /> Email Headers
          </button>
        </div>

        {/* Hidden File Picker + Cross-Device Handoff */}
        <input
          type="file"
          ref={fileInputRef}
          accept="image/*"
          className="hidden"
          onChange={(e) => {
            if (e.target.files?.[0]) {
              handlePhotoFileSelected(e.target.files[0]);
            }
          }}
        />
        <CrossDeviceHandoffModal
          isOpen={handoffOpen}
          onClose={() => setHandoffOpen(false)}
          onPayloadReceived={(payload) => launchScanWithPayload(payload)}
        />

        {/* Launcher Form */}
        <form onSubmit={handleUnifiedLaunch} className="space-y-3">
          {activeTab === 'url' ? (
            <div className="relative">
              <Search className="absolute left-4 top-1/2 -translate-y-1/2 text-[#787570] w-5 h-5" />
              <input
                type="text"
                placeholder="Enter URL or domain (e.g. https://example.com)"
                value={inputVal}
                onChange={(e) => setInputVal(e.target.value)}
                disabled={scanning}
                className="w-full pl-12 pr-36 py-3.5 bg-white border border-[#dedad2] rounded-xl text-[#141416] placeholder-[#787570] text-sm focus:outline-none focus:border-[#ff5500] focus:ring-2 focus:ring-[#ff5500]/20 font-mono transition-all shadow-inner"
              />
              <button
                type="submit"
                disabled={scanning || !inputVal.trim()}
                className="absolute right-2 top-1/2 -translate-y-1/2 px-5 py-2 bg-[#ff5500] hover:bg-[#e04b00] disabled:bg-[#dedad2] disabled:text-[#787570] text-white text-xs font-bold rounded-lg transition-all flex items-center gap-1.5 shadow-sm font-mono cursor-pointer"
              >
                {scanning ? (
                  <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                ) : (
                  <Shield size={14} />
                )}
                <span>{scanning ? 'Scanning...' : 'Scan URL'}</span>
              </button>
            </div>
          ) : (
            <div className="space-y-2.5">
              {activeTab === 'email' && (
                <input
                  type="text"
                  placeholder="Optional Email Subject (or paste raw RFC headers below)"
                  value={emailSubject}
                  onChange={(e) => setEmailSubject(e.target.value)}
                  disabled={scanning}
                  className="w-full px-3.5 py-2.5 bg-white border border-[#dedad2] rounded-xl text-[#141416] placeholder-[#787570] text-xs focus:outline-none focus:border-[#ff5500] focus:ring-2 focus:ring-[#ff5500]/20 font-mono transition-all shadow-inner"
                />
              )}
              <textarea
                rows={activeTab === 'email' ? 4 : 3}
                placeholder={
                  activeTab === 'message'
                    ? 'Paste SMS, WhatsApp lure, or email body to analyze psychological coercion, URLs, and phone numbers...'
                    : activeTab === 'qr'
                    ? 'Enter a UPI ID (e.g. rahul@okaxis) or decoded QR/UPI payment URI...'
                    : 'Paste email body text or raw RFC 5322 headers with From, Reply-To, and Subject lines...'
                }
                value={inputVal}
                onChange={(e) => setInputVal(e.target.value)}
                disabled={scanning}
                className="w-full p-3.5 bg-white border border-[#dedad2] rounded-xl text-[#141416] placeholder-[#787570] text-xs focus:outline-none focus:border-[#ff5500] focus:ring-2 focus:ring-[#ff5500]/20 font-mono transition-all shadow-inner resize-none"
              />
              <div className="flex justify-end mt-2">
                <button
                  type="submit"
                  disabled={scanning || (!inputVal.trim() && !(activeTab === 'email' && emailSubject.trim()))}
                  className="px-6 py-2.5 bg-[#ff5500] hover:bg-[#e04b00] disabled:bg-[#dedad2] disabled:text-[#787570] text-white text-xs font-bold rounded-lg transition-all flex items-center gap-2 shadow-sm font-mono cursor-pointer"
                >
                  {scanning ? (
                    <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                  ) : (
                    <Shield size={14} />
                  )}
                  <span>{scanning ? 'Auditing...' : 'Analyze Target'}</span>
                </button>
              </div>
            </div>
          )}

          {scanError && (
            <div className="p-3 rounded-xl bg-red-950/80 border border-red-800 text-red-200 text-xs font-medium font-mono">
              {scanError}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-bold text-[#a8a29e] uppercase font-mono">
                Samples:
              </span>
              {samplesByTab[activeTab].map((sample, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => setInputVal(sample.payload)}
                  className="px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 border border-white/10 text-white text-[11px] font-mono transition-colors cursor-pointer"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 font-mono">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={decodingPhoto}
                className="px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 text-white border border-white/10 text-[11px] font-bold flex items-center gap-1.5 cursor-pointer"
              >
                <ImageIcon size={12} className="text-[#ff5500]" />
                <span>{decodingPhoto ? 'Reading...' : 'Upload QR Image'}</span>
              </button>
              <button
                type="button"
                onClick={() => setHandoffOpen(true)}
                className="px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 text-white border border-white/10 text-[11px] font-bold flex items-center gap-1.5 cursor-pointer"
              >
                <Smartphone size={12} className="text-[#ff5500]" />
                <span>Phone QR</span>
              </button>
            </div>
          </div>
        </form>
      </div>

      {loadError && (
        <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs font-medium flex items-center gap-2">
          <AlertTriangle size={16} className="shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {/* Telemetry Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="bg-white border border-[#dedad2] rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-[#52504c]">
            <span className="text-xs font-bold uppercase tracking-wider">Total Scans</span>
            <div className="p-2 rounded-lg bg-[#f7f5f0] text-[#141416] border border-[#dedad2]">
              <TrendingUp size={16} />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-[#141416] font-mono">
              {loading ? '—' : stats?.total_scans ?? 0}
            </span>
            <span className="text-xs font-medium text-[#52504c]">recorded</span>
          </div>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-[#52504c]">
            <span className="text-xs font-bold uppercase tracking-wider">Critical / High</span>
            <div className="p-2 rounded-lg bg-red-50 text-red-600 border border-red-200">
              <AlertTriangle size={16} />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-red-600 font-mono">
              {loading ? '—' : stats?.malicious_count ?? 0}
            </span>
            <span className="text-xs font-semibold text-red-700">malicious</span>
          </div>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-[#52504c]">
            <span className="text-xs font-bold uppercase tracking-wider">Suspicious</span>
            <div className="p-2 rounded-lg bg-amber-50 text-amber-700 border border-amber-200">
              <Clock size={16} />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-amber-700 font-mono">
              {loading ? '—' : stats?.suspicious_count ?? 0}
            </span>
            <span className="text-xs font-semibold text-amber-800">flagged</span>
          </div>
        </div>

        <div className="bg-white border border-[#dedad2] rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-[#52504c]">
            <span className="text-xs font-bold uppercase tracking-wider">Clean / Benign</span>
            <div className="p-2 rounded-lg bg-emerald-50 text-emerald-700 border border-emerald-200">
              <CheckCircle size={16} />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-emerald-700 font-mono">
              {loading ? '—' : stats?.benign_count ?? 0}
            </span>
            <span className="text-xs font-semibold text-emerald-800">verified</span>
          </div>
        </div>
      </div>

      {/* Risk Chart & Backend Providers */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm">
          <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider mb-4 font-mono">
            Risk Distribution
          </h2>
          <div className="h-52 w-full flex items-center justify-center">
            {chartData.length > 0 && stats?.total_scans ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartData}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={80}
                    paddingAngle={5}
                    dataKey="value"
                  >
                    {chartData.map((entry) => (
                      <Cell
                        key={`cell-${entry.name}`}
                        fill={RISK_COLORS[entry.name] || '#52504c'}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#141416',
                      borderColor: '#27272a',
                      borderRadius: '8px',
                      color: '#ffffff',
                      fontSize: '12px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="text-center text-[#52504c] text-xs font-medium">
                Run a scan above to populate risk distribution.
              </div>
            )}
          </div>
          <div className="grid grid-cols-2 gap-2 pt-4 border-t border-[#dedad2] text-xs font-semibold text-[#52504c]">
            {['Critical', 'High', 'Medium', 'Low'].map((level) => (
              <div key={level} className="flex items-center gap-1.5 font-mono">
                <span
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: RISK_COLORS[level] }}
                />
                <span>{level}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-2 bg-white border border-[#dedad2] rounded-2xl p-6 flex flex-col justify-between shadow-sm">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider flex items-center gap-2 font-mono">
                <Server size={16} className="text-[#ff5500]" /> System &amp; Threat Providers
              </h2>
              <Link
                to="/settings"
                className="text-xs font-bold text-[#ff5500] hover:text-[#e04b00] flex items-center gap-1 font-mono"
              >
                System Details <ArrowRight size={12} />
              </Link>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              {system?.providers.map((p) => (
                <div
                  key={p.provider_name}
                  className="p-3.5 rounded-xl bg-[#f7f5f0] border border-[#dedad2] flex items-start justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-[#141416] font-mono truncate">
                      {p.provider_name}
                    </div>
                    <div className="text-[11px] text-[#52504c] mt-0.5 line-clamp-1 font-medium">
                      {p.details}
                    </div>
                  </div>
                  <span
                    className={`text-[10px] px-2.5 py-0.5 rounded-full font-bold uppercase tracking-wider shrink-0 font-mono ${
                      p.status === 'operational'
                        ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                        : p.status === 'standby' || p.status === 'simulation_mode'
                        ? 'bg-amber-50 text-amber-800 border border-amber-200'
                        : 'bg-red-50 text-red-700 border border-red-200'
                    }`}
                  >
                    {p.status.replace(/_/g, ' ')}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-[#dedad2] flex items-center justify-between text-xs text-[#52504c] font-mono">
            <span>Database: {system?.database_connected ? 'Connected' : 'Unavailable'}</span>
            <span className="text-[#141416] font-semibold">
              {operationalCount} / {system?.providers.length ?? 0} Operational
            </span>
          </div>
        </div>
      </div>

      {/* Recent Scans */}
      <div className="bg-white border border-[#dedad2] rounded-2xl p-6 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-sm font-bold text-[#141416] uppercase tracking-wider font-mono">
              Recent Investigations
            </h2>
            <p className="text-xs text-[#52504c] font-medium">
              Latest targets analyzed by Threatix AI.
            </p>
          </div>
          <div className="flex items-center gap-4">
            <Link
              to="/memory"
              className="text-xs font-bold text-[#141416] hover:text-[#ff5500] flex items-center gap-1 font-mono"
            >
              Security Memory <ArrowRight size={13} />
            </Link>
            <Link
              to="/history"
              className="text-xs font-bold text-[#ff5500] hover:underline flex items-center gap-1 font-mono"
            >
              All History <ArrowRight size={13} />
            </Link>
          </div>
        </div>

        {recentScans.length > 0 ? (
          <div className="divide-y divide-[#dedad2]/70 font-mono">
            {recentScans.map((item) => (
              <div
                key={item.id}
                className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-[#faf8f4] px-2 rounded-lg transition-colors"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <RiskBadge level={item.risk_level} size="sm" />
                  <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-[#f7f5f0] text-[#141416] border border-[#dedad2]">
                    {item.scan_type}
                  </span>
                  <span className="text-xs font-medium text-[#141416] truncate max-w-md">
                    {item.target}
                  </span>
                </div>

                <div className="flex items-center gap-3 self-end sm:self-auto shrink-0 text-xs">
                  <span className="text-[11px] text-[#52504c]">
                    {new Date(item.created_at).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </span>
                  <Link
                    to={`/report/${item.id}`}
                    className="text-[#ff5500] hover:text-[#e04b00] font-bold text-xs flex items-center gap-1"
                  >
                    Dossier <ExternalLink size={12} />
                  </Link>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="py-8 text-center text-xs text-[#52504c] font-medium">
            No investigations recorded yet. Run a scan above to begin.
          </div>
        )}
      </div>
    </div>
  );
};
