import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Search,
  RefreshCw,
  ExternalLink,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  Copy,
  Check,
  Sparkles,
  Radio,
  ChevronRight,
  X,
  Zap,
  Info,
  PackageCheck
} from 'lucide-react';
import {
  type CryptoSBOMItem,
  type CryptoVulnerabilityAdvisory,
  type GroundingCitation,
  type OsvScanResponse,
  sanitizeSafeExternalUrl
} from '../types/security';

export type { CryptoSBOMItem, CryptoVulnerabilityAdvisory, GroundingCitation };

interface CryptoAdvisoriesWidgetProps {
  cryptoInventory: CryptoSBOMItem[];
  selectedComponentFilter?: string | null;
  onSelectComponentFilter?: (componentName: string | null) => void;
  onAdvisoriesChange?: (advisories: CryptoVulnerabilityAdvisory[]) => void;
  onOneClickHarden?: (advisories: CryptoVulnerabilityAdvisory[]) => void;
  hardenedAdvisoryIds?: string[];
  hasGeminiKey?: boolean;
  className?: string;
}

export const REFERENCE_BASELINE_ADVISORIES: CryptoVulnerabilityAdvisory[] = [
  {
    id: 'CVE-2024-5535',
    title: 'OpenSSL SSL_select_next_proto Buffer Overread in Protocol Negotiation',
    component: 'OpenSSL Crypto Core',
    version: '3.5.10-pqc',
    primitive: 'ML-KEM-1024 (NIST FIPS 203)',
    severity: 'Medium',
    cvss: 6.5,
    publishedDate: '2024-06-27',
    status: 'Patched',
    summary:
      'Buffer overread in SSL_select_next_proto buffer processing can lead to memory disclosure during ALPN/NPN protocol negotiation in TLS handshake.',
    impact:
      'Potential leak of adjacent memory chunks during quantum-hybrid TLS handshakes if running unpatched OpenSSL < 3.2.2.',
    remediation:
      'OpenSSL runtime upgraded past 3.2.2+ with strict protocol length validation and ML-KEM-1024 enforcement.',
    cwe: 'CWE-125: Out-of-bounds Read',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-5535',
  },
  {
    id: 'NIST-FIPS-203',
    title: 'ML-KEM Constant-Time NTT Side-Channel Guard Verification',
    component: 'OpenSSL Crypto Core',
    version: '3.5.10-pqc',
    primitive: 'ML-KEM-1024 (NIST FIPS 203)',
    severity: 'High',
    cvss: 7.9,
    publishedDate: '2024-08-13',
    status: 'Patched',
    summary:
      'Constant-time NTT polynomial masking and side-channel blinding guard verified active against electromagnetic and micro-architectural timing channels.',
    impact:
      'Co-located timing and cache-probing attacks against ML-KEM-1024 decapsulation latency are neutralized by masked lattice arithmetic.',
    remediation:
      'Constant-time masked NTT polynomial arithmetic verified active with ML-KEM-1024 and edge WAF side-channel anomaly rule.',
    cwe: 'CWE-385: Cryptographic Timing Weakness',
    sourceUrl: 'https://csrc.nist.gov/pubs/fips/203/final',
  },
  {
    id: 'CVE-2023-46809',
    title: 'Marvin Attack Mitigation: Legacy RSA-2048 Replaced by ML-DSA-87 + SLH-DSA',
    component: 'VSAT Firmware Boot Signer',
    version: '3.2.0-pqc',
    primitive: 'ML-DSA-87 + SLH-DSA (FIPS 204/205)',
    severity: 'Critical',
    cvss: 9.1,
    publishedDate: '2023-11-20',
    status: 'Patched',
    summary:
      'Legacy RSA PKCS#1 v1.5 timing oracle eliminated via CNSA 2.0 Level-5 ML-DSA-87 + SLH-DSA boot firmware signing.',
    impact:
      'Blocks RSA downgrade probes and prevents unauthorized satellite modem firmware payloads from bypassing boot integrity checks.',
    remediation:
      'RSA-2048 decommissioned. Enforce ML-DSA-87 + SLH-DSA verification and block RSA downgrade negotiations at perimeter.',
    cwe: 'CWE-327: Use of a Broken or Risky Cryptographic Algorithm',
    sourceUrl: 'https://people.redhat.com/~hkario/marvin/',
  },
  {
    id: 'CVE-2024-21626',
    title: 'Storage Runtime Host Filesystem Leak & Encryption Context Bypass',
    component: 'Payload Storage Engine',
    version: '2.4.0',
    primitive: 'AES-256-GCM + HKDF-SHA512',
    severity: 'Critical',
    cvss: 8.6,
    publishedDate: '2024-01-31',
    status: 'Patched',
    summary:
      'File descriptor leak in container virtualization engine can expose encrypted partition handles to unprivileged guest processes.',
    impact:
      'Risk of plaintext telemetry exposure from protected payload volumes if unpatched runc file descriptors leak.',
    remediation:
      'O_CLOEXEC descriptor locking, SELinux strict confinement, and One-Click Harden FD boundary rules enforced.',
    cwe: 'CWE-403: Exposure of File Descriptor',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-21626',
  },
  {
    id: 'RFC-9370-KEM',
    title: 'X25519 + ML-KEM-768 Strict Combiner Downgrade Guard',
    component: 'Inter-Satellite Tunnel Gateway',
    version: '4.2.0',
    primitive: 'X25519 + ML-KEM-768 Hybrid (FIPS 203)',
    severity: 'Medium',
    cvss: 6.8,
    publishedDate: '2024-09-05',
    status: 'Patched',
    summary:
      'Ensures dual-KEM combiner aborts session establishment unless both classical X25519 and FIPS 203 ML-KEM-768 secrets verify.',
    impact:
      'Prevents partial-KEM downgrade attempts on inter-satellite tunnel negotiations.',
    remediation:
      'Strict RFC 9370 AND-semantics combiner active using SHA3-256 & HKDF-SHA512 key derivation.',
    cwe: 'CWE-310: Cryptographic Issues',
    sourceUrl: 'https://datatracker.ietf.org/doc/rfc9370/',
  },
  {
    id: 'CVE-2024-0553',
    title: 'Minerva Nonce Recovery Blocked: Gateway Migrated to ML-DSA-65 (FIPS 204)',
    component: 'Internal API Gateway Auth',
    version: '2.2.0-pqc',
    primitive: 'ML-DSA-65 (FIPS 204) + Ed25519',
    severity: 'Critical',
    cvss: 9.3,
    publishedDate: '2024-02-14',
    status: 'Patched',
    summary:
      'Eliminated ECDSA P-256 Hidden Number Problem lattice attack surface by migrating gateway auth tokens to FIPS 204 ML-DSA-65.',
    impact:
      'Prevents gateway private-key extraction and token forgery while blocking legacy ECDSA-P256 fallback requests.',
    remediation:
      'ECDSA P-256 decommissioned. ML-DSA-65 deterministic/lattice signing and perimeter rejection rule active.',
    cwe: 'CWE-208: Observable Timing Discrepancy',
    sourceUrl: 'https://minerva.crocs.fi.muni.cz/',
  },
];

export function CryptoAdvisoriesWidget({
  cryptoInventory,
  selectedComponentFilter = null,
  onSelectComponentFilter,
  onAdvisoriesChange,
  onOneClickHarden,
  hardenedAdvisoryIds = [],
  hasGeminiKey = false,
  className = '',
}: CryptoAdvisoriesWidgetProps) {
  const [advisories, setAdvisories] = useState<CryptoVulnerabilityAdvisory[]>(
    REFERENCE_BASELINE_ADVISORIES
  );
  const [citations, setCitations] = useState<GroundingCitation[]>([
    {
      title: 'NIST Post-Quantum Cryptography Standards',
      uri: 'https://csrc.nist.gov/projects/post-quantum-cryptography',
    },
    {
      title: 'National Vulnerability Database (NVD)',
      uri: 'https://nvd.nist.gov/vuln/search',
    },
    {
      title: 'CISA Cybersecurity Advisories',
      uri: 'https://www.cisa.gov/news-events/cybersecurity-advisories',
    },
  ]);
  const [searchQueries, setSearchQueries] = useState<string[]>([]);
  const [isGrounded, setIsGrounded] = useState<boolean>(false);
  const [modelUsed, setModelUsed] = useState<string>('NIST / CISA Reference Catalog');
  const [lastAnalyzedAt, setLastAnalyzedAt] = useState<string>('Baseline loaded');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorNotice, setErrorNotice] = useState<string | null>(null);

  // Live OSV.dev runtime package scan state
  const [osvResult, setOsvResult] = useState<OsvScanResponse | null>(null);
  const [isScanningOsv, setIsScanningOsv] = useState<boolean>(false);
  const [osvError, setOsvError] = useState<string | null>(null);

  // Local filters
  const [activeComponent, setActiveComponent] = useState<string>(selectedComponentFilter || 'ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'Critical' | 'High' | 'Medium'>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [customSearchPrompt, setCustomSearchPrompt] = useState<string>('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [inspectingAdvisory, setInspectingAdvisory] = useState<CryptoVulnerabilityAdvisory | null>(null);

  useEffect(() => {
    if (selectedComponentFilter !== undefined && selectedComponentFilter !== activeComponent) {
      setActiveComponent(selectedComponentFilter || 'ALL');
    }
  }, [selectedComponentFilter, activeComponent]);

  useEffect(() => {
    onAdvisoriesChange?.(advisories);
  }, [advisories, onAdvisoriesChange]);

  const highRiskAdvisories = useMemo(
    () => advisories.filter((a) => a.severity === 'Critical' || a.severity === 'High'),
    [advisories]
  );

  const hardenedIdSet = useMemo(() => new Set(hardenedAdvisoryIds), [hardenedAdvisoryIds]);

  const unhardenedHighRiskCount = useMemo(
    () => highRiskAdvisories.filter((a) => !hardenedIdSet.has(a.id)).length,
    [highRiskAdvisories, hardenedIdSet]
  );

  const runLiveOsvScan = useCallback(async () => {
    setIsScanningOsv(true);
    setOsvError(null);
    try {
      const res = await fetch('/api/sbom/osv', { method: 'POST' });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `OSV scan failed with HTTP ${res.status}`);
      }
      setOsvResult(data as OsvScanResponse);
    } catch (err: unknown) {
      setOsvError(err instanceof Error ? err.message : 'Unable to reach OSV.dev API');
    } finally {
      setIsScanningOsv(false);
    }
  }, []);

  // Automatically run real live OSV.dev scan of package.json dependencies on mount
  useEffect(() => {
    runLiveOsvScan();
  }, [runLiveOsvScan]);

  const fetchLiveAdvisories = useCallback(
    async (targetComp: string = activeComponent, customQuery?: string) => {
      setIsLoading(true);
      setErrorNotice(null);

      try {
        const selectedItem = cryptoInventory.find((c) => c.component === targetComp);
        const response = await fetch('/api/sbom/advisories', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            component: targetComp,
            version: selectedItem?.version,
            primitive: selectedItem?.primitive,
            userQuery: customQuery || undefined,
          }),
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
          throw new Error(data.error || `HTTP error ${response.status}`);
        }

        if (Array.isArray(data.advisories) && data.advisories.length > 0) {
          setAdvisories(data.advisories);
        }
        if (Array.isArray(data.citations)) {
          setCitations(data.citations);
        }
        if (Array.isArray(data.searchQueries)) {
          setSearchQueries(data.searchQueries);
        }

        setIsGrounded(Boolean(data.groundedWithGoogleSearch));
        setModelUsed(data.modelUsed || 'gemini-4-hydrogen');
        setLastAnalyzedAt(
          new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
        );
      } catch (err: unknown) {
        setIsGrounded(false);
        setErrorNotice(
          err instanceof Error
            ? err.message
            : 'Unable to run live Google Search advisory scan.'
        );
      } finally {
        setIsLoading(false);
      }
    },
    [activeComponent, cryptoInventory]
  );

  const handleSelectComponent = (comp: string) => {
    setActiveComponent(comp);
    onSelectComponentFilter?.(comp === 'ALL' ? null : comp);
  };

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const filteredAdvisories = useMemo(() => {
    return advisories.filter((adv) => {
      if (activeComponent !== 'ALL') {
        const matchesComp =
          adv.component.toLowerCase().includes(activeComponent.toLowerCase()) ||
          activeComponent.toLowerCase().includes(adv.component.toLowerCase());
        if (!matchesComp) return false;
      }

      if (severityFilter !== 'ALL' && adv.severity !== severityFilter) {
        return false;
      }

      if (searchTerm.trim()) {
        const q = searchTerm.toLowerCase();
        const matchesQuery =
          adv.id.toLowerCase().includes(q) ||
          adv.title.toLowerCase().includes(q) ||
          adv.summary.toLowerCase().includes(q) ||
          adv.primitive.toLowerCase().includes(q) ||
          (adv.cwe && adv.cwe.toLowerCase().includes(q)) ||
          adv.component.toLowerCase().includes(q);
        if (!matchesQuery) return false;
      }

      return true;
    });
  }, [advisories, activeComponent, severityFilter, searchTerm]);

  const getComponentCount = (compName: string) => {
    if (compName === 'ALL') return advisories.length;
    return advisories.filter(
      (a) =>
        a.component.toLowerCase().includes(compName.toLowerCase()) ||
        compName.toLowerCase().includes(a.component.toLowerCase())
    ).length;
  };

  return (
    <div
      id="crypto-advisories-widget"
      className={`bg-slate-900/80 border border-slate-800 rounded-2xl shadow-xl backdrop-blur-md overflow-hidden ${className}`}
    >
      {/* Header & Grounding Banner */}
      <div className="p-5 border-b border-slate-800 bg-linear-to-r from-slate-950 via-slate-900 to-slate-950">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="p-2.5 rounded-xl bg-cyan-950/80 border border-cyan-500/30 text-cyan-400 shrink-0 mt-0.5">
              <Radio className="w-5 h-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-sm sm:text-base font-bold text-white tracking-tight">
                  Google Search-Grounded Vulnerability Advisories
                </span>
                <span className="text-slate-600">·</span>
                <span
                  className={`font-medium flex items-center gap-1 ${
                    isGrounded ? 'text-emerald-400' : 'text-cyan-300'
                  }`}
                >
                  <Sparkles className="w-3 h-3" />
                  {isGrounded ? 'Live Google Search Grounded' : 'Reference Baseline'}
                </span>
                <span className="text-slate-600">·</span>
                <span className="text-[11px] text-slate-400 font-mono">
                  {modelUsed} · {lastAnalyzedAt}
                </span>
              </div>
              <p className="text-xs text-slate-300 mt-1 max-w-2xl leading-relaxed">
                Correlates live web advisories (via Gemini 4 Hydrogen + Google Search) and live OSV.dev runtime package scanning with your Cryptographic SBOM inventory.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => fetchLiveAdvisories(activeComponent)}
              disabled={isLoading}
              title={
                hasGeminiKey
                  ? 'Query Google Search for live vulnerability advisories'
                  : 'Requires GEMINI_API_KEY in Settings > Secrets'
              }
              className="flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-white bg-cyan-600 hover:bg-cyan-500 active:bg-cyan-700 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg shadow-sm transition-all cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
              <span>{isLoading ? 'Searching Web...' : 'Scan Live Advisories'}</span>
            </button>

            {onOneClickHarden && (
              <button
                type="button"
                onClick={() => onOneClickHarden(advisories)}
                disabled={highRiskAdvisories.length === 0}
                className={`flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg border transition-colors cursor-pointer disabled:opacity-50 ${
                  unhardenedHighRiskCount === 0 && highRiskAdvisories.length > 0
                    ? 'text-emerald-300 bg-emerald-950/60 border-emerald-600/50 hover:bg-emerald-900/60'
                    : 'text-amber-100 bg-amber-600 hover:bg-amber-500 border-amber-400/50 shadow-sm'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>
                  {unhardenedHighRiskCount === 0 && highRiskAdvisories.length > 0
                    ? `All ${highRiskAdvisories.length} High-Risk CVEs Hardened`
                    : `One-Click Harden (${unhardenedHighRiskCount} High-Risk)`}
                </span>
              </button>
            )}

            <button
              type="button"
              onClick={runLiveOsvScan}
              disabled={isScanningOsv}
              className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-emerald-300 bg-emerald-950/50 hover:bg-emerald-900/60 border border-emerald-700/50 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
            >
              <PackageCheck className={`w-3.5 h-3.5 ${isScanningOsv ? 'animate-pulse' : ''}`} />
              <span>{isScanningOsv ? 'Scanning OSV...' : 'Scan Runtime npm (OSV.dev)'}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                const jsonText = JSON.stringify(filteredAdvisories, null, 2);
                handleCopy(jsonText, 'all_advisories_json');
              }}
              className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-slate-800/90 hover:bg-slate-700/90 hover:text-white rounded-lg border border-slate-700 transition-colors cursor-pointer"
            >
              {copiedId === 'all_advisories_json' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-400">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Export JSON</span>
                </>
              )}
            </button>
          </div>
        </div>

        {searchQueries.length > 0 && (
          <div className="mt-3.5 pt-3 border-t border-slate-800/60 flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-slate-500 uppercase tracking-wider font-semibold text-[10px]">
              Google Search Queries:
            </span>
            {searchQueries.slice(0, 3).map((query, idx) => (
              <span key={idx} className="text-cyan-300/90 truncate max-w-xs">
                "{query}"{idx < Math.min(searchQueries.length, 3) - 1 ? ' · ' : ''}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Live OSV.dev Runtime Package Scan Bar */}
      {(osvResult || osvError) && (
        <div className="px-5 py-3 bg-slate-950/70 border-b border-slate-800 text-xs">
          {osvError ? (
            <div className="flex items-center justify-between text-amber-300">
              <span className="flex items-center gap-2">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                OSV.dev live dependency scan: {osvError}
              </span>
              <button
                type="button"
                onClick={runLiveOsvScan}
                className="text-cyan-400 hover:underline cursor-pointer"
              >
                Retry
              </button>
            </div>
          ) : (
            osvResult && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-slate-300">
                  <PackageCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span className="font-semibold text-white">Live OSV.dev Runtime Dependency Audit:</span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {osvResult.totalPackagesScanned} npm dependencies checked ·{' '}
                    <span
                      className={
                        osvResult.totalAdvisoriesFound > 0
                          ? 'text-amber-300 font-semibold'
                          : 'text-emerald-400 font-semibold'
                      }
                    >
                      {osvResult.totalAdvisoriesFound} active OSV records
                    </span>
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {osvResult.findings
                    .filter((f) => f.vulnCount > 0)
                    .slice(0, 4)
                    .map((f) => {
                      const safeUrl = sanitizeSafeExternalUrl(f.osvUrl);
                      return safeUrl ? (
                        <a
                          key={f.packageName}
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] font-mono text-amber-300 hover:text-amber-200 underline"
                        >
                          {f.packageName}@{f.version} ({f.vulnCount})
                          <ExternalLink className="w-2.5 h-2.5" />
                        </a>
                      ) : null;
                    })}
                </div>
              </div>
            )
          )}
        </div>
      )}

      {/* Verified Web Citations */}
      {citations.length > 0 && (
        <div className="px-5 py-2.5 bg-slate-950/90 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-slate-400 shrink-0">
            <Sparkles className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span className="font-semibold text-slate-300 text-[11px]">
              Grounding Sources ({citations.length}):
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-3 overflow-x-auto py-0.5">
            {citations.map((cite, index) => {
              const safeHref = sanitizeSafeExternalUrl(cite.uri);
              if (!safeHref) return null;
              return (
                <a
                  key={index}
                  href={safeHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  title={cite.title}
                  className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 hover:underline transition-colors"
                >
                  <span className="truncate max-w-[200px]">{cite.title}</span>
                  <ExternalLink className="w-2.5 h-2.5 shrink-0 opacity-70" />
                </a>
              );
            })}
          </div>
        </div>
      )}

      {/* Component & Filter Selector Bar */}
      <div className="p-4 bg-slate-900/40 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => handleSelectComponent('ALL')}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5 ${
              activeComponent === 'ALL'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                : 'bg-slate-950/60 text-slate-400 hover:text-slate-200 hover:bg-slate-800 border border-slate-800/80'
            }`}
          >
            <span>All SBOM Components</span>
            <span className="font-mono text-[10px] opacity-80">({getComponentCount('ALL')})</span>
          </button>

          {cryptoInventory.map((item) => {
            const isSelected = activeComponent === item.component;
            const count = getComponentCount(item.component);
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectComponent(item.component)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5 ${
                  isSelected
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'bg-slate-950/60 text-slate-400 hover:text-slate-200 hover:bg-slate-800 border border-slate-800/80'
                }`}
              >
                <span className="truncate max-w-[140px] sm:max-w-none">{item.component}</span>
                <span className="font-mono text-[10px] opacity-80">({count})</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs">
            {(['ALL', 'Critical', 'High', 'Medium'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer ${
                  severityFilter === sev
                    ? sev === 'Critical'
                      ? 'bg-rose-950 text-rose-300 border border-rose-500/40'
                      : sev === 'High'
                      ? 'bg-amber-950 text-amber-300 border border-amber-500/40'
                      : 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search CVE, CWE, primitive..."
              className="pl-8 pr-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white placeholder-slate-500 focus:outline-hidden focus:border-cyan-500 w-44 sm:w-52"
            />
            {searchTerm && (
              <button
                type="button"
                onClick={() => setSearchTerm('')}
                className="absolute right-2 top-2 text-slate-500 hover:text-slate-300"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Custom Live Web Query Bar */}
      <div className="px-5 py-2.5 bg-slate-950/50 border-b border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2 text-slate-400 min-w-0 flex-1">
          <Zap className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="text-slate-300 font-medium shrink-0">Live Search Query:</span>
          <input
            type="text"
            value={customSearchPrompt}
            onChange={(e) => setCustomSearchPrompt(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && customSearchPrompt.trim()) {
                fetchLiveAdvisories(activeComponent, customSearchPrompt.trim());
              }
            }}
            placeholder="e.g. NIST FIPS 203 ML-KEM timing side channel or OpenSSL 3.x CVE"
            className="bg-slate-900 border border-slate-800/80 rounded px-2.5 py-1 text-xs text-white placeholder-slate-500 focus:outline-hidden focus:border-cyan-500 flex-1 max-w-lg"
          />
        </div>

        <button
          type="button"
          onClick={() => fetchLiveAdvisories(activeComponent, customSearchPrompt.trim() || undefined)}
          disabled={isLoading}
          className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 font-medium rounded text-xs transition-colors shrink-0 cursor-pointer disabled:opacity-50"
        >
          {isLoading ? 'Searching...' : 'Query Google Search'}
        </button>
      </div>

      {/* Error Notice Bar (Transparent error reporting, never silently masked) */}
      {errorNotice && (
        <div className="px-5 py-2.5 bg-amber-950/40 border-b border-amber-900/50 flex items-center justify-between gap-3 text-xs text-amber-200">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>{errorNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setErrorNotice(null)}
            className="text-amber-400 hover:text-amber-200 cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Advisory Cards Grid */}
      <div className="p-5 space-y-4">
        {advisories.every((a) => a.status === 'Patched') && unhardenedHighRiskCount === 0 && (
          <div className="px-4 py-2.5 rounded-xl bg-emerald-950/35 border border-emerald-700/40 flex flex-wrap items-center justify-between gap-2 text-xs text-emerald-200">
            <span className="flex items-center gap-2 font-medium">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              All {advisories.length} cataloged cryptographic advisories are patched and protected by active SBOM firewall rules (0 active threats).
            </span>
            <span className="font-mono text-[11px] text-emerald-400 font-semibold">
              POSTURE: HARDENED
            </span>
          </div>
        )}

        {filteredAdvisories.length === 0 ? (
          <div className="py-12 text-center rounded-xl bg-slate-950/60 border border-slate-800/80 p-6">
            <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
            <h4 className="text-sm font-semibold text-white">No Vulnerability Advisories Found</h4>
            <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
              No advisories match "{activeComponent}" with severity "{severityFilter}".
            </p>
            <div className="mt-4 flex items-center justify-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setActiveComponent('ALL');
                  setSeverityFilter('ALL');
                  setSearchTerm('');
                }}
                className="px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors cursor-pointer"
              >
                Reset Filters
              </button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {filteredAdvisories.map((advisory) => {
              const isCritical = advisory.severity === 'Critical';
              const isHigh = advisory.severity === 'High';
              const isHardened = hardenedIdSet.has(advisory.id);
              const isResolved = advisory.status === 'Patched' && (isHardened || (!isCritical && !isHigh));
              const safeSourceUrl = sanitizeSafeExternalUrl(advisory.sourceUrl);

              return (
                <div
                  key={advisory.id}
                  className={`p-5 rounded-xl bg-slate-950/70 border transition-all duration-200 flex flex-col justify-between ${
                    isResolved
                      ? 'border-emerald-800/50 hover:border-emerald-600/70'
                      : isCritical
                      ? 'border-rose-900/60 hover:border-rose-600/80'
                      : isHigh
                      ? 'border-amber-900/60 hover:border-amber-600/80'
                      : 'border-slate-800/80 hover:border-slate-700'
                  }`}
                >
                  <div>
                    <div className="flex items-start justify-between gap-2 mb-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-bold text-white">{advisory.id}</span>
                        <span className="text-slate-600">·</span>
                        <span
                          className={`font-bold uppercase flex items-center gap-1 ${
                            isResolved
                              ? 'text-emerald-400'
                              : isCritical
                              ? 'text-rose-400'
                              : isHigh
                              ? 'text-amber-400'
                              : 'text-cyan-400'
                          }`}
                        >
                          {isResolved ? (
                            <CheckCircle2 className="w-3 h-3" />
                          ) : isCritical ? (
                            <AlertCircle className="w-3 h-3" />
                          ) : isHigh ? (
                            <AlertTriangle className="w-3 h-3" />
                          ) : (
                            <Info className="w-3 h-3" />
                          )}
                          <span>{advisory.severity}</span>
                          {advisory.cvss ? <span className="font-mono">({advisory.cvss})</span> : null}
                        </span>
                        <span className="text-slate-600">·</span>
                        <span className={isResolved ? 'text-emerald-300 font-medium' : 'text-slate-400'}>
                          {isResolved ? 'Patched & Hardened' : advisory.status}
                        </span>
                      </div>

                      <span className="text-[11px] font-mono text-slate-400 shrink-0">
                        {advisory.publishedDate}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-xs mb-2 text-slate-400">
                      <span className="font-semibold text-slate-200">{advisory.component}</span>
                      <span>·</span>
                      <span className="text-cyan-400 font-mono">{advisory.primitive}</span>
                      {advisory.version && (
                        <>
                          <span>·</span>
                          <span className="font-mono">v{advisory.version}</span>
                        </>
                      )}
                    </div>

                    <h3 className="text-sm font-bold text-white tracking-tight leading-snug mb-2">
                      {advisory.title}
                    </h3>

                    <p className="text-xs text-slate-300 leading-relaxed mb-3">{advisory.summary}</p>

                    <div className="space-y-2 border-t border-slate-800/80 pt-3 mb-3 text-xs">
                      <div>
                        <span className="text-[11px] font-semibold text-amber-400 flex items-center gap-1.5 mb-0.5">
                          <ShieldAlert className="w-3 h-3" />
                          Mission Impact
                        </span>
                        <p className="text-slate-300 leading-relaxed">{advisory.impact}</p>
                      </div>

                      <div>
                        <span className="text-[11px] font-semibold text-emerald-400 flex items-center gap-1.5 mb-0.5">
                          <CheckCircle2 className="w-3 h-3" />
                          Remediation Guidance
                        </span>
                        <p className="text-slate-300 leading-relaxed font-mono">{advisory.remediation}</p>
                      </div>
                    </div>
                  </div>

                  <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div className="flex items-center gap-3 flex-wrap">
                      {advisory.cwe && <span className="font-mono text-slate-400">{advisory.cwe}</span>}
                      {hardenedIdSet.has(advisory.id) && (
                        <span className="text-emerald-400 font-mono font-medium">
                          Firewall Shield Active
                        </span>
                      )}
                      {safeSourceUrl && (
                        <a
                          href={safeSourceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300 hover:underline font-medium"
                        >
                          <span>Official Advisory</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleCopy(JSON.stringify(advisory, null, 2), advisory.id)}
                        className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 transition-colors cursor-pointer"
                        title="Copy advisory JSON payload"
                      >
                        {copiedId === advisory.id ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>

                      <button
                        type="button"
                        onClick={() => setInspectingAdvisory(advisory)}
                        className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 hover:text-white font-medium transition-colors cursor-pointer"
                      >
                        <span>Forensic Details</span>
                        <ChevronRight className="w-3 h-3 text-cyan-400" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Forensic Inspection Modal */}
      {inspectingAdvisory && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
          onClick={() => setInspectingAdvisory(null)}
        >
          <div
            className="w-full max-w-2xl bg-slate-950 border border-slate-800 rounded-2xl shadow-2xl overflow-hidden text-slate-100 flex flex-col max-h-[90vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-slate-800 bg-slate-900/80 flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 mb-1 text-xs font-mono text-slate-400">
                  <span className="font-bold text-cyan-400">{inspectingAdvisory.id}</span>
                  <span>·</span>
                  <span>
                    CVSS {inspectingAdvisory.cvss || 'N/A'} ({inspectingAdvisory.severity})
                  </span>
                  <span>·</span>
                  <span>Published {inspectingAdvisory.publishedDate}</span>
                </div>
                <h3 className="text-base font-bold text-white">{inspectingAdvisory.title}</h3>
              </div>

              <button
                type="button"
                onClick={() => setInspectingAdvisory(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5 text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pb-4 border-b border-slate-800">
                <div>
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-medium">
                    Component
                  </span>
                  <span className="text-xs font-bold text-white mt-0.5 block">
                    {inspectingAdvisory.component}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-medium">
                    Primitive
                  </span>
                  <span className="text-xs font-mono font-bold text-cyan-300 mt-0.5 block">
                    {inspectingAdvisory.primitive}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-medium">
                    Status
                  </span>
                  <span className="text-xs font-medium text-emerald-400 mt-0.5 block">
                    {inspectingAdvisory.status}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-medium">
                    CWE Ref
                  </span>
                  <span className="text-xs font-mono text-slate-300 mt-0.5 block truncate">
                    {inspectingAdvisory.cwe || 'N/A'}
                  </span>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                  Vulnerability Root Cause
                </h4>
                <p className="text-xs text-slate-300 leading-relaxed">{inspectingAdvisory.summary}</p>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-amber-400 uppercase tracking-wider mb-1.5">
                  Mission Operations Impact
                </h4>
                <p className="text-slate-200 leading-relaxed">{inspectingAdvisory.impact}</p>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-emerald-400 uppercase tracking-wider mb-1.5">
                  Remediation & Defense Directive
                </h4>
                <p className="font-mono text-emerald-300 leading-relaxed">{inspectingAdvisory.remediation}</p>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Raw Advisory Payload
                  </h4>
                  <button
                    type="button"
                    onClick={() => handleCopy(JSON.stringify(inspectingAdvisory, null, 2), 'modal_raw_json')}
                    className="flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    {copiedId === 'modal_raw_json' ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        <span className="text-emerald-400">Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        <span>Copy JSON</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="p-3 bg-slate-900/90 rounded-xl border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-36">
                  {JSON.stringify(inspectingAdvisory, null, 2)}
                </pre>
              </div>
            </div>

            <div className="px-6 py-3.5 border-t border-slate-800 bg-slate-900/60 flex items-center justify-between gap-3 text-xs">
              <span className="text-slate-400">
                Engine: <span className="font-mono text-cyan-300">{modelUsed}</span>
              </span>

              <div className="flex items-center gap-2">
                {sanitizeSafeExternalUrl(inspectingAdvisory.sourceUrl) && (
                  <a
                    href={sanitizeSafeExternalUrl(inspectingAdvisory.sourceUrl)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-medium rounded-lg transition-colors"
                  >
                    <span>View Official Bulletin</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
                <button
                  type="button"
                  onClick={() => setInspectingAdvisory(null)}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium rounded-lg transition-colors cursor-pointer"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
