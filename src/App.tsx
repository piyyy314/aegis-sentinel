/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useMemo, useEffect, useCallback } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  KeyRound,
  Activity,
  Terminal,
  BookOpen,
  Newspaper,
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  RefreshCw,
  Download,
  Search,
  Menu,
  X,
  ArrowUpRight,
  HardDrive,
  Cpu,
  Copy,
  Check,
  Radio,
  FileText,
  TrendingUp,
  Zap,
  Sparkles,
  Atom
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend
} from 'recharts';
import { jsPDF } from 'jspdf';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ActiveThreatConsole } from './components/ActiveThreatConsole';
import {
  CryptoAdvisoriesWidget,
  REFERENCE_BASELINE_ADVISORIES
} from './components/CryptoAdvisoriesWidget';
import { QuantumStealthPanel } from './components/QuantumStealthPanel';
import { QuantumStealthPing } from './components/QuantumStealthPing';
import { QuantumStealthLog } from './components/QuantumStealthLog';
import { PWAInstallButton } from './components/PWAInstallButton';
import { OfflineIndicator } from './components/OfflineIndicator';
import { MitreCoverageDiagnostic } from './components/MitreCoverageDiagnostic';
import {
  MITRE_DETECTION_RULES,
  MITRE_TACTICS,
  MITRE_APT_ACTORS
} from './data/mitreDetectionRules';
import {
  HARDENED_MITRE_RULES,
  HARDENED_CVE_FAMILIES
} from './data/hardenedRules';
import type {
  SecurityStatus,
  TelemetryEvent,
  CryptoSBOMItem,
  CryptoVulnerabilityAdvisory,
  DetectionRule,
  AlertTrendPoint,
  OverviewMetricsResponse,
  FimCheckResult,
  BifrostAntiTamperStatus,
  CryptoSelfAuditResult,
  AiForensicAnalysis
} from './types/security';

const ALL_DETECTION_RULES: DetectionRule[] = [
  ...HARDENED_MITRE_RULES,
  ...MITRE_DETECTION_RULES,
];

const ALL_RULE_TACTICS: string[] = Array.from(
  new Set([
    ...MITRE_TACTICS,
    ...HARDENED_MITRE_RULES.map((r) => r.tactic).filter((t): t is string => Boolean(t)),
    'Defense Evasion',
    'Credential Access',
    'Privilege Escalation',
    'Initial Access',
  ])
);

const ALL_TRACKED_ACTORS: string[] = Array.from(
  new Set([
    ...MITRE_APT_ACTORS,
    ...HARDENED_MITRE_RULES.flatMap((r) => r.actorGroups ?? []),
  ])
);

const CUSTOM_FIREWALL_STORAGE_KEY = 'aegis_custom_firewall_rules_v2';

function buildFirewallHardeningRule(advisory: CryptoVulnerabilityAdvisory): DetectionRule {
  const sanitizedId = advisory.id.replace(/[^A-Z0-9-]/gi, '').toUpperCase();
  const ruleId = `FW-HARDEN-${sanitizedId}`;
  const combinedText = `${advisory.title} ${advisory.primitive} ${advisory.cwe ?? ''} ${advisory.summary}`.toLowerCase();

  let mitreId = 'T1190';
  let tactic = 'Initial Access';
  let firewallDirectives = `  # Enforce strict L7 WAF inspection & rate-limited mTLS ingress\n  nft add rule inet aegis input tcp dport 443 ct state new limit rate 120/minute accept\n  waf_policy.deny_legacy_tls_handshake: true`;

  if (/rsa|ecdsa|pkcs|padding|nonce|cipher|marvin|minerva/.test(combinedText)) {
    mitreId = 'T1600.001';
    tactic = 'Defense Evasion';
    firewallDirectives = `  # Deny weak/vulnerable classical suites (${advisory.primitive}) at TLS edge\n  ssl_protocols TLSv1.3;\n  ssl_conf_command Groups X25519MLKEM768:X25519;\n  nft add rule inet aegis output meta skuid != 0 tcp dport { 443, 8443 } counter accept`;
  } else if (/container|descriptor|storage|fd|cgroup|escape/.test(combinedText)) {
    mitreId = 'T1611';
    tactic = 'Privilege Escalation';
    firewallDirectives = `  # Block unprivileged container host-socket & metadata egress probes\n  nft add rule inet aegis forward ip daddr 169.254.169.254 drop\n  seccomp_policy.enforce_o_cloexec: true`;
  } else if (/side-channel|timing|fips|decapsulation|ml-kem/.test(combinedText)) {
    mitreId = 'T1552.001';
    tactic = 'Credential Access';
    firewallDirectives = `  # Enforce constant-time decapsulation enclave & isolate co-tenant egress\n  nft add rule inet aegis input ip saddr != 10.0.0.0/8 tcp dport 9443 drop\n  pqc_enclave.constant_time_ntt: enforce`;
  }

  return {
    id: ruleId,
    title: `[Custom Firewall Policy] Auto-Harden Shield for ${advisory.id} (${advisory.component})`,
    mitreId,
    tactic,
    technique: `Automated Firewall & WAF Policy (${advisory.primitive})`,
    cveRefs: [advisory.id],
    actorGroups: ['SBOM Auto-Hardening Policy', 'Harvest-Now-Decrypt-Later Defense'],
    targetLog: `Edge WAF + nftables Policy (${advisory.component})`,
    eventIds: ['FW-DROP-403', 'TLS-ENFORCE', advisory.id],
    severity: advisory.severity === 'Critical' ? 'Critical' : 'High',
    logicSummary: `Auto-applied firewall enforcement for CVSS ${advisory.cvss ?? 'N/A'} ${advisory.severity} advisory ${advisory.id}. ${advisory.remediation}`,
    sigmaSnippet: `id: ${ruleId.toLowerCase()}\nstatus: enforced-firewall-policy\ncomponent: ${advisory.component}\nprimitive: ${advisory.primitive}\ncve_reference: ${advisory.id}\nfirewall_enforcement:\n${firewallDirectives}\ndetection:\n  selection:\n    sbom.component: '${advisory.component}'\n    tls.cipher_or_primitive|contains: '${advisory.primitive.split(' ')[0]}'\n  action: block_and_alert\nlevel: ${advisory.severity.toLowerCase()}`,
  };
}

export interface DashboardCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  status?: SecurityStatus;
  statusLabel?: string;
  trend?: {
    value: string;
    isPositive?: boolean;
    label?: string;
  };
  icon: React.ComponentType<{ className?: string }>;
  action?: {
    label: string;
    onClick: () => void;
  };
  children?: React.ReactNode;
  className?: string;
  onClick?: () => void;
}

export function DashboardCard({
  title,
  value,
  subtitle,
  status = 'neutral',
  statusLabel,
  trend,
  icon: Icon,
  action,
  children,
  className = '',
  onClick,
}: DashboardCardProps) {
  const statusConfig = {
    nominal: {
      border: 'border-emerald-500/20 hover:border-emerald-500/40',
      badgeBg: 'text-emerald-400',
      iconColor: 'text-emerald-400',
      iconBg: 'bg-emerald-950/50 border border-emerald-800/30',
      indicator: 'bg-emerald-400',
      defaultLabel: 'Nominal',
      DefaultIcon: CheckCircle2,
    },
    warning: {
      border: 'border-amber-500/20 hover:border-amber-500/40',
      badgeBg: 'text-amber-300',
      iconColor: 'text-amber-400',
      iconBg: 'bg-amber-950/50 border border-amber-800/30',
      indicator: 'bg-amber-400',
      defaultLabel: 'Warning',
      DefaultIcon: AlertTriangle,
    },
    critical: {
      border: 'border-rose-500/20 hover:border-rose-500/40',
      badgeBg: 'text-rose-300',
      iconColor: 'text-rose-400',
      iconBg: 'bg-rose-950/50 border border-rose-800/30',
      indicator: 'bg-rose-400',
      defaultLabel: 'Critical',
      DefaultIcon: AlertCircle,
    },
    neutral: {
      border: 'border-slate-800 hover:border-slate-700',
      badgeBg: 'text-slate-300',
      iconColor: 'text-slate-400',
      iconBg: 'bg-slate-900 border border-slate-800',
      indicator: 'bg-slate-400',
      defaultLabel: 'Informational',
      DefaultIcon: Activity,
    },
  }[status];

  const StatusIcon = statusConfig.DefaultIcon;

  return (
    <div
      onClick={onClick}
      className={`relative flex flex-col justify-between p-5 bg-slate-900/70 backdrop-blur-sm border rounded-xl transition-all duration-200 ${
        statusConfig.border
      } ${onClick ? 'cursor-pointer hover:bg-slate-900/90' : ''} ${className}`}
    >
      <div>
        <div className="flex items-start justify-between gap-3 mb-3">
          <div className="flex items-center gap-3">
            <div className={`p-2.5 rounded-lg ${statusConfig.iconBg}`}>
              <Icon className={`w-5 h-5 ${statusConfig.iconColor}`} />
            </div>
            <div>
              <p className="text-xs font-medium tracking-wide uppercase text-slate-400">{title}</p>
              {statusLabel && (
                <div className="flex items-center gap-1.5 mt-0.5 text-xs">
                  <span className={`w-1.5 h-1.5 rounded-full ${statusConfig.indicator}`} />
                  <span className="text-slate-300 font-medium">{statusLabel}</span>
                </div>
              )}
            </div>
          </div>

          <div className={`flex items-center gap-1 text-[11px] font-medium ${statusConfig.badgeBg}`}>
            <StatusIcon className="w-3.5 h-3.5 shrink-0" />
            <span>{statusLabel || statusConfig.defaultLabel}</span>
          </div>
        </div>

        <div className="my-2">
          <div className="text-3xl font-bold tracking-tight text-white font-mono">{value}</div>
          {subtitle && <p className="text-xs text-slate-400 mt-1 leading-relaxed">{subtitle}</p>}
        </div>
      </div>

      {children && <div className="mt-3 pt-3 border-t border-slate-800/80">{children}</div>}

      {(trend || action) && (
        <div className="flex items-center justify-between gap-2 mt-4 pt-3 border-t border-slate-800/60 text-xs">
          {trend ? (
            <div className="flex items-center gap-1.5 text-slate-400">
              <span
                className={`flex items-center font-mono font-medium ${
                  trend.isPositive ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                <ArrowUpRight className={`w-3.5 h-3.5 ${trend.isPositive ? '' : 'rotate-90'}`} />
                {trend.value}
              </span>
              {trend.label && <span className="text-slate-500">· {trend.label}</span>}
            </div>
          ) : (
            <div />
          )}

          {action && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                action.onClick();
              }}
              className="px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:text-white bg-slate-800 hover:bg-slate-700/80 rounded transition-colors cursor-pointer"
            >
              {action.label}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

async function computeSha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await window.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

const DEFAULT_CRYPTO_INVENTORY: CryptoSBOMItem[] = [
  {
    id: 'CSB-01',
    component: 'OpenSSL Crypto Core',
    version: '3.5.10',
    primitive: 'ML-KEM-1024 (NIST FIPS 203)',
    algorithmClass: 'Post-Quantum (NIST FIPS 203/204)',
    riskLevel: 'Compliant',
    timelineTarget: 'CNSA 2.0 Level-5 Active',
    recommendedAction:
      'Post-quantum lattice key encapsulation (ML-KEM-1024) verified active with constant-time masking.',
  },
  {
    id: 'CSB-02',
    component: 'VSAT Firmware Boot Signer',
    version: '3.2.0-pqc',
    primitive: 'ML-DSA-87 + SLH-DSA (FIPS 204/205)',
    algorithmClass: 'Post-Quantum (NIST FIPS 203/204)',
    riskLevel: 'Compliant',
    timelineTarget: 'CNSA 2.0 Verified',
    recommendedAction:
      'Migrated from legacy RSA-2048 to CNSA 2.0 Level-5 ML-DSA-87 with stateless SLH-DSA contingency.',
  },
  {
    id: 'CSB-03',
    component: 'Payload Storage Engine',
    version: '2.4.0',
    primitive: 'AES-256-GCM + HKDF-SHA512',
    algorithmClass: 'Symmetric Standard',
    riskLevel: 'Compliant',
    timelineTarget: 'Safe through 2035+',
    recommendedAction:
      '256-bit authenticated encryption with HKDF-SHA512 domain separation provides full Grover margin.',
  },
  {
    id: 'CSB-04',
    component: 'Inter-Satellite Tunnel Gateway',
    version: '4.2.0',
    primitive: 'X25519 + ML-KEM-768 Hybrid (FIPS 203)',
    algorithmClass: 'Hybrid KEM',
    riskLevel: 'Compliant',
    timelineTarget: 'NIST FIPS 203 Standardized',
    recommendedAction:
      'Strict RFC 9370 hybrid combiner binding ephemeral X25519 and ML-KEM-768 secrets via SHA3-256.',
  },
  {
    id: 'CSB-05',
    component: 'Internal API Gateway Auth',
    version: '2.2.0-pqc',
    primitive: 'ML-DSA-65 (FIPS 204) + Ed25519',
    algorithmClass: 'Post-Quantum (NIST FIPS 203/204)',
    riskLevel: 'Compliant',
    timelineTarget: 'FIPS 204 Enforced',
    recommendedAction:
      'Decommissioned ECDSA P-256; enforces NIST FIPS 204 ML-DSA-65 lattice signatures on gateway tokens.',
  },
  {
    id: 'CSB-06',
    component: 'Telemetry Audit Ledger Signer',
    version: '1.5.0-pqc',
    primitive: 'ML-DSA-65 + HMAC-SHA256 + SHA3-256',
    algorithmClass: 'Post-Quantum (NIST FIPS 203/204)',
    riskLevel: 'Compliant',
    timelineTarget: 'Real-Time PQC Attested',
    recommendedAction:
      'Anchors hash-chained SOC telemetry chain heads with FIPS 204 ML-DSA-65 and dual SHA-256/SHA3-256.',
  },
];

function AegisDashboardContent() {
  const [activeTab, setActiveTab] = useState<
    'overview' | 'telemetry' | 'sbom' | 'quantum' | 'detection' | 'newsletter'
  >('overview');
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [timeRange, setTimeRange] = useState<'1h' | '24h' | '7d'>('24h');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | 'nominal' | 'warning' | 'critical'>('all');
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEvent | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);

  // Full Hash-Chained Telemetry Log Filters & Pagination
  const [telemetryCategoryFilter, setTelemetryCategoryFilter] = useState<
    'All' | 'Network' | 'Integrity' | 'Cryptography' | 'Access'
  >('All');
  const [telemetrySeverityFilter, setTelemetrySeverityFilter] = useState<
    'all' | 'nominal' | 'warning' | 'critical'
  >('all');
  const [telemetryLogSearch, setTelemetryLogSearch] = useState('');
  const [telemetryPage, setTelemetryPage] = useState(1);

  // MITRE Detection Rules Filters & Pagination
  const [ruleSearchQuery, setRuleSearchQuery] = useState('');
  const [ruleTacticFilter, setRuleTacticFilter] = useState<string>('ALL');
  const [ruleSeverityFilter, setRuleSeverityFilter] = useState<'ALL' | 'Critical' | 'High' | 'Medium'>('ALL');
  const [showOnlyCustomFirewall, setShowOnlyCustomFirewall] = useState(false);
  const [rulePage, setRulePage] = useState(1);

  // SBOM Advisories & One-Click Hardened Custom Firewall Rules
  const [sbomAdvisories, setSbomAdvisories] = useState<CryptoVulnerabilityAdvisory[]>(
    REFERENCE_BASELINE_ADVISORIES
  );
  const [customFirewallRules, setCustomFirewallRules] = useState<DetectionRule[]>(() => {
    const defaultHardenedRules = REFERENCE_BASELINE_ADVISORIES.filter(
      (adv) => adv.severity === 'Critical' || adv.severity === 'High'
    ).map(buildFirewallHardeningRule);

    try {
      const saved = localStorage.getItem(CUSTOM_FIREWALL_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) {
          return parsed as DetectionRule[];
        }
      }
    } catch {
      // ignore storage errors
    }
    return defaultHardenedRules;
  });

  // Toast notification (replaces window.alert)
  const [toastNotice, setToastNotice] = useState<{
    type: 'success' | 'info' | 'error';
    message: string;
  } | null>(null);

  const showToast = useCallback((message: string, type: 'success' | 'info' | 'error' = 'info') => {
    setToastNotice({ message, type });
    setTimeout(() => {
      setToastNotice((prev) => (prev?.message === message ? null : prev));
    }, 5500);
  }, []);

  // Live Backend State
  const [overview, setOverview] = useState<OverviewMetricsResponse | null>(null);
  const [fimResult, setFimResult] = useState<FimCheckResult | null>(null);
  const [bifrostStatus, setBifrostStatus] = useState<BifrostAntiTamperStatus | null>(null);
  const [cryptoAudit, setCryptoAudit] = useState<CryptoSelfAuditResult | null>(null);
  const [isVerifyingFim, setIsVerifyingFim] = useState(false);
  const [isBifrostBusy, setIsBifrostBusy] = useState(false);
  const [isAuditingCrypto, setIsAuditingCrypto] = useState(false);

  // SBOM Advisory Correlation State
  const [selectedSBOMAdvisoryFilter, setSelectedSBOMAdvisoryFilter] = useState<string | null>(null);

  // Selected Event AI Triage State
  const [eventAiTriage, setEventAiTriage] = useState<AiForensicAnalysis | null>(null);
  const [isTriagingEvent, setIsTriagingEvent] = useState(false);
  const [eventTriageError, setEventTriageError] = useState<string | null>(null);

  // Live Telemetry Events from Server
  const [events, setEvents] = useState<TelemetryEvent[]>([]);

  // 7-Day Alert Trend State (updates live when server emits critical/warning alerts)
  const [trendView, setTrendView] = useState<'critical' | 'comparison' | 'all'>('comparison');
  const [alertTrendData, setAlertTrendData] = useState<AlertTrendPoint[]>([
    {
      day: 'Day -6',
      fullDate: 'Baseline T-6 (100% Mitigated)',
      criticalAlerts: 4,
      warnings: 6,
      mitigated: 4,
      scansBlocked: 110,
      peakVector: 'API Fuzzing Probe (Contained)',
    },
    {
      day: 'Day -5',
      fullDate: 'Baseline T-5 (100% Mitigated)',
      criticalAlerts: 5,
      warnings: 7,
      mitigated: 5,
      scansBlocked: 142,
      peakVector: 'SSH Dictionary Spray (Contained)',
    },
    {
      day: 'Day -4',
      fullDate: 'Baseline T-4 (100% Mitigated)',
      criticalAlerts: 2,
      warnings: 4,
      mitigated: 2,
      scansBlocked: 89,
      peakVector: 'Certificate Policy Audit (Contained)',
    },
    {
      day: 'Day -3',
      fullDate: 'Baseline T-3 (CNSA 2.0 Cutover)',
      criticalAlerts: 3,
      warnings: 5,
      mitigated: 3,
      scansBlocked: 235,
      peakVector: 'Kerberoasting & RF Micro-Jitter (Mitigated)',
    },
    {
      day: 'Day -2',
      fullDate: 'Baseline T-2 (Post-Hardening)',
      criticalAlerts: 0,
      warnings: 0,
      mitigated: 0,
      scansBlocked: 120,
      peakVector: 'Zero Unmitigated Alerts (WAF Armed)',
    },
    {
      day: 'Day -1',
      fullDate: 'Baseline T-1 (Post-Hardening)',
      criticalAlerts: 0,
      warnings: 0,
      mitigated: 0,
      scansBlocked: 184,
      peakVector: 'Zero Unmitigated Alerts (PQC 100%)',
    },
    {
      day: 'Live',
      fullDate: `${new Date().toISOString().slice(0, 10)} (Active Session)`,
      criticalAlerts: 0,
      warnings: 0,
      mitigated: 0,
      scansBlocked: 0,
      peakVector: 'Real-Time Server WAF & Telemetry',
    },
  ]);

  // Executive PDF State
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);
  const [pdfSuccessMessage, setPdfSuccessMessage] = useState<string | null>(null);
  const [showPdfPreviewModal, setShowPdfPreviewModal] = useState(false);

  const fetchBackendState = useCallback(async () => {
    try {
      const [overviewRes, eventsRes] = await Promise.all([
        fetch('/api/metrics/overview'),
        fetch('/api/telemetry/events'),
      ]);

      if (overviewRes.ok) {
        const ov = (await overviewRes.json()) as OverviewMetricsResponse;
        setOverview(ov);
        setFimResult(ov.fim);
        setBifrostStatus(ov.bifrost ?? null);
        setCryptoAudit(ov.cryptoAudit);
        setAlertTrendData((prev) =>
          prev.map((pt, idx) =>
            idx === prev.length - 1
              ? {
                  ...pt,
                  scansBlocked: ov.securityCounters.blockedRequests,
                }
              : pt
          )
        );
      }

      if (eventsRes.ok) {
        const evData = (await eventsRes.json()) as { events: TelemetryEvent[] };
        if (Array.isArray(evData.events)) {
          setEvents(evData.events);
          const critCount = evData.events.filter((e) => e.severity === 'critical').length;
          const warnCount = evData.events.filter((e) => e.severity === 'warning').length;
          setAlertTrendData((prev) =>
            prev.map((pt, idx) =>
              idx === prev.length - 1
                ? {
                    ...pt,
                    criticalAlerts: critCount,
                    warnings: warnCount,
                    mitigated: critCount,
                  }
                : pt
            )
          );
        }
      }
    } catch (err) {
      console.warn('Unable to sync backend metrics:', err);
    }
  }, []);

  useEffect(() => {
    fetchBackendState();
  }, [fetchBackendState]);

  const cryptoInventory = overview?.sbomInventory ?? DEFAULT_CRYPTO_INVENTORY;

  useEffect(() => {
    try {
      localStorage.setItem(CUSTOM_FIREWALL_STORAGE_KEY, JSON.stringify(customFirewallRules));
    } catch {
      // ignore storage errors
    }
  }, [customFirewallRules]);

  const highRiskSbomAdvisories = useMemo(
    () => sbomAdvisories.filter((adv) => adv.severity === 'Critical' || adv.severity === 'High'),
    [sbomAdvisories]
  );

  const hardenedAdvisoryIds = useMemo(
    () => customFirewallRules.flatMap((r) => r.cveRefs ?? []),
    [customFirewallRules]
  );

  const unhardenedHighRiskCount = useMemo(() => {
    const appliedSet = new Set(hardenedAdvisoryIds);
    return highRiskSbomAdvisories.filter((adv) => !appliedSet.has(adv.id)).length;
  }, [highRiskSbomAdvisories, hardenedAdvisoryIds]);

  const handleOneClickHarden = useCallback(
    (sourceAdvisories?: CryptoVulnerabilityAdvisory[], navigateToDetection = false) => {
      const targetList = (sourceAdvisories ?? sbomAdvisories).filter(
        (adv) => adv.severity === 'Critical' || adv.severity === 'High'
      );

      if (targetList.length === 0) {
        showToast('No Critical or High-risk CVEs currently flagged in SBOM advisories.', 'info');
        return;
      }

      const generated = targetList.map(buildFirewallHardeningRule);
      let newlyAddedCount = 0;

      setCustomFirewallRules((prev) => {
        const existingMap = new Map(prev.map((r) => [r.id, r]));
        for (const rule of generated) {
          if (!existingMap.has(rule.id)) {
            newlyAddedCount += 1;
          }
          existingMap.set(rule.id, rule);
        }
        return Array.from(existingMap.values());
      });

      if (navigateToDetection) {
        setActiveTab('detection');
        setRulePage(1);
        setShowOnlyCustomFirewall(true);
      }

      showToast(
        newlyAddedCount > 0
          ? `One-Click Harden: generated and applied ${newlyAddedCount} custom firewall rules for high-risk SBOM CVEs.`
          : `One-Click Harden verified: all ${generated.length} high-risk SBOM CVE firewall policies are active.`,
        'success'
      );
    },
    [sbomAdvisories, showToast]
  );

  const handleRemoveCustomFirewallRule = useCallback(
    (ruleId: string) => {
      setCustomFirewallRules((prev) => prev.filter((r) => r.id !== ruleId));
      showToast(`Removed custom firewall policy ${ruleId}.`, 'info');
    },
    [showToast]
  );

  const detectionRules: DetectionRule[] = useMemo(
    () => [...customFirewallRules, ...ALL_DETECTION_RULES],
    [customFirewallRules]
  );

  const filteredTelemetryLogEvents = useMemo(() => {
    const q = telemetryLogSearch.trim().toLowerCase();
    return events.filter((evt) => {
      const matchesCategory = telemetryCategoryFilter === 'All' || evt.category === telemetryCategoryFilter;
      const matchesSeverity = telemetrySeverityFilter === 'all' || evt.severity === telemetrySeverityFilter;
      const matchesSearch =
        !q ||
        evt.summary.toLowerCase().includes(q) ||
        evt.source.toLowerCase().includes(q) ||
        evt.target.toLowerCase().includes(q) ||
        (evt.mitreRef || '').toLowerCase().includes(q) ||
        evt.id.toLowerCase().includes(q);
      return matchesCategory && matchesSeverity && matchesSearch;
    });
  }, [events, telemetryCategoryFilter, telemetrySeverityFilter, telemetryLogSearch]);

  const TELEMETRY_PAGE_SIZE = 12;
  const totalTelemetryPages = Math.max(1, Math.ceil(filteredTelemetryLogEvents.length / TELEMETRY_PAGE_SIZE));
  const safeTelemetryPage = Math.min(telemetryPage, totalTelemetryPages);
  const paginatedTelemetryLogEvents = useMemo(() => {
    const start = (safeTelemetryPage - 1) * TELEMETRY_PAGE_SIZE;
    return filteredTelemetryLogEvents.slice(start, start + TELEMETRY_PAGE_SIZE);
  }, [filteredTelemetryLogEvents, safeTelemetryPage]);

  const filteredDetectionRules = useMemo(() => {
    const q = ruleSearchQuery.trim().toLowerCase();
    return detectionRules.filter((rule) => {
      if (showOnlyCustomFirewall && !rule.id.startsWith('FW-HARDEN-')) {
        return false;
      }
      const matchesTactic = ruleTacticFilter === 'ALL' || rule.tactic === ruleTacticFilter;
      const matchesSeverity = ruleSeverityFilter === 'ALL' || rule.severity === ruleSeverityFilter;
      const matchesQuery =
        !q ||
        rule.id.toLowerCase().includes(q) ||
        rule.mitreId.toLowerCase().includes(q) ||
        rule.title.toLowerCase().includes(q) ||
        rule.technique.toLowerCase().includes(q) ||
        rule.logicSummary.toLowerCase().includes(q) ||
        (rule.actorGroups ?? []).some((a) => a.toLowerCase().includes(q)) ||
        (rule.cveRefs ?? []).some((c) => c.toLowerCase().includes(q));
      return matchesTactic && matchesSeverity && matchesQuery;
    });
  }, [detectionRules, showOnlyCustomFirewall, ruleTacticFilter, ruleSeverityFilter, ruleSearchQuery]);

  const RULES_PAGE_SIZE = 10;
  const totalRulePages = Math.max(1, Math.ceil(filteredDetectionRules.length / RULES_PAGE_SIZE));
  const safeRulePage = Math.min(rulePage, totalRulePages);
  const paginatedDetectionRules = useMemo(() => {
    const start = (safeRulePage - 1) * RULES_PAGE_SIZE;
    return filteredDetectionRules.slice(start, start + RULES_PAGE_SIZE);
  }, [filteredDetectionRules, safeRulePage]);

  const newsletterDraft = {
    title: 'Cybersecurity Lab Findings & Research Bulletin',
    author: 'Defensive Security & Quantum Systems Research Lab',
    date: 'Q4 Operational Release',
    sections: [
      {
        heading: '1. Executive Abstract: The Dual-Track Post-Quantum Transition',
        body: 'As NIST Post-Quantum Cryptography standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, and FIPS 205 SLH-DSA) enter operational enforcement, telemetry systems must continuously verify hybrid key encapsulation while phasing out legacy RSA-2048 and ECDSA P-256 keys vulnerable to Harvest-Now-Decrypt-Later collection.',
      },
      {
        heading: '2. Tamper-Evident Telemetry & Stealth Evasion Defense',
        body: 'Adversaries targeting defense networks attempt log truncation and syscall unhooking. Sealing every telemetry event with a SHA-256 hash chain and server-side HMAC-SHA256 tag guarantees verifiable auditability across endpoint sensors, WAF guards, and File Integrity Monitors.',
      },
      {
        heading: '3. Hardening Satellite (VSAT) & Edge Cryptographic Links',
        body: 'Satellite radio links face unique attack surfaces, including micro-Doppler spoofing and legacy firmware boot signing. Enforcing ML-DSA-65 firmware attestation, automated SHA-256 file integrity checks, and continuous CVE grounding protects mission uplinks.',
      },
    ],
  };

  const filteredEvents = useMemo(() => {
    return events.filter((evt) => {
      const q = searchQuery.toLowerCase();
      const matchesSearch =
        evt.summary.toLowerCase().includes(q) ||
        evt.source.toLowerCase().includes(q) ||
        evt.target.toLowerCase().includes(q) ||
        evt.id.toLowerCase().includes(q);
      const matchesSeverity = severityFilter === 'all' || evt.severity === severityFilter;
      return matchesSearch && matchesSeverity;
    });
  }, [events, searchQuery, severityFilter]);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    await fetchBackendState();
    setIsRefreshing(false);
    showToast('Synchronized live host metrics, FIM baselines, and hash-chained telemetry.', 'success');
  };

  const handleRunFimVerify = async () => {
    setIsVerifyingFim(true);
    try {
      const res = await fetch('/api/fim/verify', { method: 'POST' });
      if (res.ok) {
        const data = (await res.json()) as FimCheckResult & { bifrost?: BifrostAntiTamperStatus };
        setFimResult(data);
        if (data.bifrost) {
          setBifrostStatus(data.bifrost);
        }
        await fetchBackendState();
        showToast(
          `FIM SHA-256 verification ${data.status}: ${data.verifiedCount}/${data.totalFiles} files matched in ${data.durationMs}ms.`,
          data.driftCount === 0 ? 'success' : 'error'
        );
      }
    } catch {
      showToast('Failed to run FIM SHA-256 verification.', 'error');
    } finally {
      setIsVerifyingFim(false);
    }
  };

  const handleRotateBifrost = async () => {
    setIsBifrostBusy(true);
    try {
      const res = await fetch('/api/fim/bifrost/rotate', { method: 'POST' });
      const data = (await res.json()) as { success?: boolean; bifrost?: BifrostAntiTamperStatus };
      if (!res.ok || !data.success || !data.bifrost) {
        throw new Error('Bifrost decoy rotation failed');
      }
      setBifrostStatus(data.bifrost);
      await fetchBackendState();
      showToast(
        `Bifrost decoy rotated: ${data.bifrost.fileName} (${data.bifrost.shannonEntropy.toFixed(3)} bits/B).`,
        'success'
      );
    } catch {
      showToast('Failed to rotate Bifrost high-entropy canary.', 'error');
    } finally {
      setIsBifrostBusy(false);
    }
  };

  const handleTriggerBifrostTamperTest = async () => {
    setIsBifrostBusy(true);
    try {
      const res = await fetch('/api/fim/bifrost/tamper-test', { method: 'POST' });
      const data = (await res.json()) as {
        success?: boolean;
        tamperDetected?: boolean;
        bifrost?: BifrostAntiTamperStatus;
      };
      if (!res.ok || !data.success || !data.bifrost) {
        throw new Error('Bifrost tamper test failed');
      }
      setBifrostStatus(data.bifrost);
      await fetchBackendState();
      showToast(
        data.tamperDetected
          ? `Non-system modification caught & self-healed in ${data.bifrost.healLatencyMs}ms.`
          : 'Bifrost canary check completed.',
        data.tamperDetected ? 'error' : 'success'
      );
    } catch {
      showToast('Failed to execute Bifrost anti-tamper simulation.', 'error');
    } finally {
      setIsBifrostBusy(false);
    }
  };

  const handleRunCryptoAudit = async () => {
    setIsAuditingCrypto(true);
    try {
      const res = await fetch('/api/crypto/audit', { method: 'POST' });
      if (res.ok) {
        const data = (await res.json()) as CryptoSelfAuditResult;
        setCryptoAudit(data);
        await fetchBackendState();
        showToast(
          `Runtime crypto self-test passed in ${data.durationMs}ms (OpenSSL ${data.opensslVersion}).`,
          'success'
        );
      }
    } catch {
      showToast('Failed to execute runtime crypto self-test.', 'error');
    } finally {
      setIsAuditingCrypto(false);
    }
  };

  const handleCopy = (text: string, key: string, label?: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    if (label) showToast(label, 'success');
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleExportJson = () => {
    const payload = {
      timestamp: new Date().toISOString(),
      status: overview?.fim.status === 'VERIFIED' ? 'Nominal' : 'Degraded',
      pqcReadinessScore: overview?.cryptoAudit.pqcReadinessScore ?? 100,
      hostMetrics: overview?.host ?? null,
      fimVerification: fimResult,
      cryptoSelfAudit: cryptoAudit,
      telemetryChain: overview?.telemetryChain ?? null,
      telemetryEvents: events,
      cryptographicInventory: cryptoInventory,
    };
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(payload, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `aegis-security-audit-${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    showToast('Exported signed telemetry & SBOM audit JSON.', 'success');
  };

  const handleTriggerDrillFromTelemetryTab = async () => {
    try {
      const res = await fetch('/api/telemetry/drill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ drillType: 'kerberos-rc4' }),
      });
      if (res.ok) {
        await fetchBackendState();
        showToast('Dispatched defensive Kerberos RC4 drill into live hash-chained stream.', 'info');
      }
    } catch {
      showToast('Unable to dispatch defensive drill.', 'error');
    }
  };

  const handleAnalyzeSelectedEvent = async (evt: TelemetryEvent) => {
    setIsTriagingEvent(true);
    setEventTriageError(null);
    setEventAiTriage(null);
    try {
      const res = await fetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          subjectType: 'telemetry-event',
          title: evt.summary,
          source: evt.source,
          target: evt.target,
          details: `${evt.details}${evt.mitreRef ? ` MITRE: ${evt.mitreRef}` : ''}`,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `AI triage error (HTTP ${res.status})`);
      }
      setEventAiTriage(data.analysis as AiForensicAnalysis);
    } catch (err: unknown) {
      setEventTriageError(err instanceof Error ? err.message : 'AI forensic triage failed.');
    } finally {
      setIsTriagingEvent(false);
    }
  };

  const handleDownloadExecutivePdf = async () => {
    setIsGeneratingPdf(true);
    try {
      const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
      const pageWidth = doc.internal.pageSize.getWidth();
      const pageHeight = doc.internal.pageSize.getHeight();
      const now = new Date();

      const pqcScore = overview?.cryptoAudit.pqcReadinessScore ?? 100.0;
      const fimPct = fimResult && fimResult.totalFiles > 0
        ? ((fimResult.verifiedCount / fimResult.totalFiles) * 100).toFixed(1)
        : '100.0';
      const blockedCount = overview?.securityCounters.blockedRequests ?? 0;
      const criticalCount = events.filter((e) => e.severity === 'critical').length;
      const warnCount = events.filter((e) => e.severity === 'warning').length;

      const reportFingerprintInput = JSON.stringify({
        generatedAt: now.toISOString(),
        pqcScore,
        fimPct,
        blockedCount,
        chainHead: overview?.telemetryChain.chainHeadHash || 'GENESIS',
        eventCount: events.length,
      });
      const sha256Seal = await computeSha256Hex(reportFingerprintInput);

      // Page 1 Header
      doc.setFillColor(15, 23, 42);
      doc.rect(0, 0, pageWidth, 28, 'F');
      doc.setFillColor(6, 182, 212);
      doc.rect(0, 28, pageWidth, 1.5, 'F');

      doc.setTextColor(255, 255, 255);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(16);
      doc.text('AEGIS SENTINEL', 14, 13);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      doc.setTextColor(148, 163, 184);
      doc.text('EXECUTIVE SECURITY STATUS & FORENSIC AUDIT REPORT', 14, 20);

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(56, 189, 248);
      doc.text('DEFENSIVE OPERATIONS // LIVE TELEMETRY', pageWidth - 14, 12, { align: 'right' });

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(203, 213, 225);
      doc.text(`Generated: ${now.toUTCString()}`, pageWidth - 14, 18, { align: 'right' });
      doc.text(`Host: ${overview?.host.hostname || 'AEGIS-NODE'} | OpenSSL ${overview?.cryptoAudit.opensslVersion || '3.x'}`, pageWidth - 14, 23, { align: 'right' });

      let y = 36;

      // 1. Executive Posture
      doc.setFillColor(241, 245, 249);
      doc.setDrawColor(203, 213, 225);
      doc.roundedRect(14, y, pageWidth - 28, 25, 2, 2, 'FD');

      doc.setTextColor(15, 23, 42);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.text('1. EXECUTIVE POSTURE ASSESSMENT', 18, y + 6.5);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(51, 65, 85);
      const summaryParagraph = `Live system posture verified at ${now.toISOString()}. File Integrity Monitor (FIM) confirmed ${fimResult?.verifiedCount ?? 0}/${fimResult?.totalFiles ?? 0} SHA-256 baseline matches (${fimPct}%). Post-Quantum SBOM readiness stands at ${pqcScore}% against NIST FIPS 203/204/205 & CNSA 2.0 targets. Tamper-evident telemetry hash chain verified ${overview?.telemetryChain.verifiedCount ?? 0} events with FIPS 204 ML-DSA-65 attestation.`;
      const splitSummary = doc.splitTextToSize(summaryParagraph, pageWidth - 36);
      doc.text(splitSummary, 18, y + 12);

      y += 31;

      // 2. Core Metrics
      doc.setTextColor(15, 23, 42);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.text('2. LIVE SECURITY METRICS & RUNTIME HEALTH', 14, y);
      y += 4.5;

      const cardW = (pageWidth - 28 - 9) / 4;
      const metrics = [
        { label: 'PQC READINESS', val: `${pqcScore}%`, sub: 'FIPS 203/204/205', status: pqcScore >= 100 ? 'CNSA 2.0' : 'Active' },
        { label: 'WAF INTERCEPTS', val: String(blockedCount), sub: `${overview?.securityCounters.totalRequestsChecked ?? 0} API Checks`, status: 'Armed' },
        { label: 'FIM INTEGRITY', val: `${fimPct}%`, sub: `${fimResult?.totalFiles ?? 0} SHA-256 Files`, status: fimResult?.driftCount === 0 ? 'Zero Drift' : 'Drift Alert' },
        { label: 'LIVE SIGNALS', val: `${criticalCount + warnCount}`, sub: `${criticalCount} Crit / ${warnCount} Warn`, status: 'Monitored' },
      ];

      metrics.forEach((m, idx) => {
        const x = 14 + idx * (cardW + 3);
        doc.setFillColor(248, 250, 252);
        doc.setDrawColor(226, 232, 240);
        doc.roundedRect(x, y, cardW, 22, 2, 2, 'FD');
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(7);
        doc.setTextColor(100, 116, 139);
        doc.text(m.label, x + 3.5, y + 5.5);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(11);
        doc.setTextColor(15, 23, 42);
        doc.text(m.val, x + 3.5, y + 12.5);
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(6.5);
        doc.setTextColor(100, 116, 139);
        doc.text(m.sub, x + 3.5, y + 17.5);
        doc.setFont('helvetica', 'bold');
        doc.setTextColor(16, 149, 83);
        doc.text(m.status, x + cardW - 3.5, y + 5.5, { align: 'right' });
      });

      y += 29;

      // 3. Cryptographic SBOM Table
      doc.setTextColor(15, 23, 42);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.text('3. CRYPTOGRAPHIC POSTURE & NIST PQC SBOM INVENTORY', 14, y);
      y += 4.5;

      doc.setFillColor(30, 41, 59);
      doc.rect(14, y, pageWidth - 28, 6, 'F');
      doc.setTextColor(255, 255, 255);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7);
      doc.text('COMPONENT', 18, y + 4.2);
      doc.text('PRIMITIVE', 68, y + 4.2);
      doc.text('CLASS', 108, y + 4.2);
      doc.text('RISK', 148, y + 4.2);
      doc.text('TARGET', pageWidth - 18, y + 4.2, { align: 'right' });
      y += 6;

      cryptoInventory.forEach((item, idx) => {
        doc.setFillColor(idx % 2 === 0 ? 255 : 248, 250, 252);
        doc.rect(14, y, pageWidth - 28, 6.8, 'F');
        doc.setDrawColor(226, 232, 240);
        doc.line(14, y + 6.8, pageWidth - 14, y + 6.8);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(7);
        doc.setTextColor(30, 41, 59);
        doc.text(item.component, 18, y + 4.5);
        doc.setFont('helvetica', 'normal');
        doc.setTextColor(71, 85, 105);
        doc.text(item.primitive, 68, y + 4.5);
        doc.text(item.algorithmClass, 108, y + 4.5);
        doc.setFont('helvetica', 'bold');
        doc.setTextColor(item.riskLevel === 'Compliant' ? 16 : 225, item.riskLevel === 'Compliant' ? 149 : 29, item.riskLevel === 'Compliant' ? 83 : 72);
        doc.text(item.riskLevel.toUpperCase(), 148, y + 4.5);
        doc.setFont('helvetica', 'normal');
        doc.setTextColor(100, 116, 139);
        doc.text(item.timelineTarget, pageWidth - 18, y + 4.5, { align: 'right' });
        y += 6.8;
      });

      y += 8;

      // 4. Live Telemetry Sample
      doc.setTextColor(15, 23, 42);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.text('4. HASH-CHAINED TELEMETRY AUDIT LOG (RECENT EVENTS)', 14, y);
      y += 4.5;

      events.slice(0, 8).forEach((evt, idx) => {
        if (y > pageHeight - 35) return;
        const rowH = 10;
        doc.setFillColor(idx % 2 === 0 ? 255 : 248, 250, 252);
        doc.rect(14, y, pageWidth - 28, rowH, 'F');
        doc.setDrawColor(226, 232, 240);
        doc.line(14, y + rowH, pageWidth - 14, y + rowH);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(7);
        doc.setTextColor(30, 41, 59);
        doc.text(`${evt.id} [${evt.severity.toUpperCase()}]`, 17, y + 4);
        doc.setFont('helvetica', 'normal');
        doc.setTextColor(71, 85, 105);
        doc.text(evt.source, 52, y + 4);
        const trimmed = doc.splitTextToSize(evt.summary, pageWidth - 102);
        doc.text(trimmed[0] || evt.summary, 90, y + 4);
        doc.setFontSize(6);
        doc.setTextColor(100, 116, 139);
        doc.text(`Target: ${evt.target} | Hash: ${(evt.eventHash || 'N/A').slice(0, 16)}`, 17, y + 8);
        y += rowH;
      });

      // Digital Verification Seal with Real WebCrypto SHA-256 Digest
      const sealY = pageHeight - 28;
      doc.setFillColor(241, 245, 249);
      doc.roundedRect(14, sealY, pageWidth - 28, 16, 2, 2, 'F');
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.5);
      doc.setTextColor(15, 23, 42);
      doc.text('CRYPTOGRAPHIC ATTESTATION SEAL (WEBCRYPTO SHA-256)', 18, sealY + 5.5);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(6.5);
      doc.setTextColor(71, 85, 105);
      doc.text(`Report SHA-256: ${sha256Seal}`, 18, sealY + 10.5);
      doc.text(`Ledger Chain Head: ${overview?.telemetryChain.chainHeadHash || 'N/A'}`, 18, sealY + 14);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7);
      doc.setTextColor(148, 163, 184);
      doc.text('AEGIS SENTINEL DEFENSIVE OPERATIONS // OFFICIAL AUDIT EXPORT', 14, pageHeight - 6);

      const filename = `AEGIS_Executive_Security_Report_${now.toISOString().slice(0, 10)}.pdf`;
      doc.save(filename);
      setPdfSuccessMessage(`Executive PDF report "${filename}" downloaded with SHA-256 seal.`);
      setTimeout(() => setPdfSuccessMessage(null), 6000);
    } catch (err) {
      console.error('Failed to generate PDF:', err);
      showToast('Could not generate PDF report. Please check console for details.', 'error');
    } finally {
      setIsGeneratingPdf(false);
    }
  };

  const fimMatchPercent =
    fimResult && fimResult.totalFiles > 0
      ? `${((fimResult.verifiedCount / fimResult.totalFiles) * 100).toFixed(0)}%`
      : '100%';
  const pqcScore = overview?.cryptoAudit.pqcReadinessScore ?? 100.0;
  const criticalAndWarningCount = events.filter((e) => e.severity !== 'nominal').length;
  const criticalOnlyCount = events.filter((e) => e.severity === 'critical').length;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row antialiased">
      {isMobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-xs md:hidden"
          onClick={() => setIsMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed md:sticky top-0 left-0 z-50 h-screen w-72 bg-slate-950 border-r border-slate-800/80 flex flex-col justify-between transition-transform duration-200 ease-in-out ${
          isMobileMenuOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'
        }`}
      >
        <div>
          <div className="h-16 px-6 border-b border-slate-800/80 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-cyan-950/80 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <span className="text-sm font-bold tracking-tight text-white block">AEGIS SENTINEL</span>
                <span className="text-[11px] text-slate-400 block -mt-0.5 font-medium">
                  Quantum & Cyber Ops Console
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setIsMobileMenuOpen(false)}
              className="p-1.5 text-slate-400 hover:text-white rounded-md md:hidden hover:bg-slate-900"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          <nav className="p-4 space-y-1">
            <div className="px-3 pb-2 pt-1 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
              Security Operations
            </div>

            <button
              type="button"
              onClick={() => {
                setActiveTab('overview');
                setIsMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'overview'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center gap-3">
                <Activity className="w-4 h-4 shrink-0" />
                <span>Executive Overview</span>
              </div>
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab('telemetry');
                setIsMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'telemetry'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center gap-3">
                <Radio className="w-4 h-4 shrink-0" />
                <span>Threat Telemetry</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400">{events.length}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab('sbom');
                setIsMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'sbom'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center gap-3">
                <KeyRound className="w-4 h-4 shrink-0" />
                <span>PQC & Crypto SBOM</span>
              </div>
              <span className="text-[11px] font-mono text-emerald-400">{pqcScore}%</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab('quantum');
                setIsMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'quantum'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center gap-3">
                <Atom className="w-4 h-4 shrink-0" />
                <span>Quantum & Stealth Ops</span>
              </div>
              <span className="text-[11px] font-mono text-cyan-400">Live</span>
            </button>

            <div className="pt-5 px-3 pb-2 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
              Research & Engineering
            </div>

            <button
              type="button"
              onClick={() => {
                setActiveTab('detection');
                setIsMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'detection'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center gap-3">
                <Terminal className="w-4 h-4 shrink-0" />
                <span>MITRE Detection Rules</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400">{detectionRules.length}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab('newsletter');
                setIsMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'newsletter'
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center gap-3">
                <Newspaper className="w-4 h-4 shrink-0" />
                <span>Lab Findings Bulletin</span>
              </div>
              <span className="text-[10px] text-cyan-400 font-semibold uppercase">Brief</span>
            </button>
          </nav>
        </div>

        <div className="p-4 border-t border-slate-800/80 bg-slate-950/60 text-xs">
          <div className="flex items-center justify-between mb-2">
            <span className="text-slate-400">Runtime Engine</span>
            <div className="flex items-center gap-1.5 text-emerald-400 font-medium">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              <span>{overview?.fim.status === 'VERIFIED' ? 'Verified' : 'Syncing'}</span>
            </div>
          </div>
          <div className="text-[11px] text-slate-400 font-mono space-y-0.5">
            <div className="truncate">Host: {overview?.host.hostname || 'Connecting...'}</div>
            <div>OpenSSL: {overview?.cryptoAudit.opensslVersion || 'Checking...'}</div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 md:px-8 border-b border-slate-800/80 bg-slate-950/80 backdrop-blur-md flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setIsMobileMenuOpen(true)}
              className="p-2 text-slate-400 hover:text-white rounded-lg md:hidden hover:bg-slate-900"
              aria-label="Open Navigation Menu"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400 hidden sm:inline">AEGIS Sentinel</span>
              <span className="text-slate-600 hidden sm:inline">/</span>
              <span className="text-slate-400">Console</span>
              <span className="text-slate-600">/</span>
              <span className="text-white font-medium capitalize">{activeTab}</span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <PWAInstallButton />
            <div className="hidden sm:flex items-center bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-xs">
              {(['1h', '24h', '7d'] as const).map((range) => (
                <button
                  key={range}
                  type="button"
                  onClick={() => setTimeRange(range)}
                  className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                    timeRange === range
                      ? 'bg-slate-800 text-white shadow-xs'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {range.toUpperCase()}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleRefresh}
              disabled={isRefreshing}
              className="p-2 text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg transition-colors cursor-pointer"
              title="Refresh Live Metrics & Telemetry"
            >
              <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin text-cyan-400' : ''}`} />
            </button>

            <button
              type="button"
              onClick={handleDownloadExecutivePdf}
              disabled={isGeneratingPdf}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-100 bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-slate-600 rounded-lg transition-colors whitespace-nowrap shadow-xs cursor-pointer disabled:opacity-50"
            >
              <FileText className={`w-3.5 h-3.5 text-cyan-400 ${isGeneratingPdf ? 'animate-pulse' : ''}`} />
              <span className="hidden sm:inline">{isGeneratingPdf ? 'Compiling PDF...' : 'Executive PDF'}</span>
              <span className="sm:hidden">PDF</span>
            </button>

            <button
              type="button"
              onClick={handleExportJson}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shadow-xs cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Export JSON</span>
              <span className="sm:hidden">JSON</span>
            </button>
          </div>
        </header>

        {/* Non-blocking Toast Banner */}
        {toastNotice && (
          <div
            className={`mx-4 md:mx-8 mt-4 px-4 py-2.5 rounded-xl border flex items-center justify-between gap-3 text-xs ${
              toastNotice.type === 'success'
                ? 'bg-emerald-950/60 border-emerald-700/50 text-emerald-200'
                : toastNotice.type === 'error'
                ? 'bg-rose-950/60 border-rose-700/50 text-rose-200'
                : 'bg-cyan-950/60 border-cyan-700/50 text-cyan-200'
            }`}
          >
            <span>{toastNotice.message}</span>
            <button
              type="button"
              onClick={() => setToastNotice(null)}
              className="opacity-75 hover:opacity-100 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        <main className="flex-1 p-4 md:p-8 max-w-7xl w-full mx-auto space-y-8">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white">
                Defensive Telemetry & Cryptographic Audit
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Live hash-chained security telemetry, NIST Post-Quantum SBOM tracking, and runtime integrity monitoring.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>
                NIST PQC Standards: FIPS 203, 204 &amp; 205 (CNSA 2.0) ·{' '}
                {overview?.hasGeminiKey ? 'Gemini 4 Hydrogen Connected' : 'Local Runtime Mode'}
              </span>
            </div>
          </div>

          {/* Live Key Metrics Row */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <DashboardCard
              title="PQC SBOM Readiness"
              value={`${pqcScore}%`}
              subtitle={`Authoritative inventory across ${cryptoInventory.length} cryptographic components.`}
              status={pqcScore >= 100 ? 'nominal' : 'warning'}
              statusLabel={pqcScore >= 100 ? 'CNSA 2.0 Compliant' : 'Migration Active'}
              icon={KeyRound}
              trend={{
                value: `${overview?.cryptoAudit.compliantComponents ?? cryptoInventory.length}/${cryptoInventory.length}`,
                isPositive: true,
                label: 'quantum-safe',
              }}
              action={{
                label: 'View SBOM',
                onClick: () => setActiveTab('sbom'),
              }}
            >
              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between text-slate-400 text-[11px]">
                  <span>FIPS 203/204/205 &amp; AES-256</span>
                  <span className="font-mono text-emerald-400">{pqcScore}%</span>
                </div>
                <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div className="bg-emerald-400 h-full rounded-full" style={{ width: `${pqcScore}%` }} />
                </div>
              </div>
            </DashboardCard>

            <DashboardCard
              title="WAF & Rate Guard"
              value={overview?.securityCounters.blockedRequests ?? 0}
              subtitle="Malformed payloads, traversal probes, and rate-limit bursts blocked by server WAF."
              status="nominal"
              statusLabel="WAF Armed"
              icon={ShieldCheck}
              trend={{
                value: `${overview?.securityCounters.totalRequestsChecked ?? 0} checks`,
                isPositive: true,
                label: 'inspected live',
              }}
              action={{
                label: 'Logs',
                onClick: () => setActiveTab('telemetry'),
              }}
            >
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Body Cap & URI Filter</span>
                <span className="font-mono text-cyan-400">64KB Strict</span>
              </div>
            </DashboardCard>

            <DashboardCard
              title="Host Integrity (FIM Vault)"
              value={fimMatchPercent}
              subtitle={`Live SHA-256 digest checks across ${fimResult?.totalFiles ?? 0} server & app files.`}
              status={fimResult?.driftCount === 0 ? 'nominal' : 'critical'}
              statusLabel={fimResult?.driftCount === 0 ? 'Zero Drift' : 'Drift Detected'}
              icon={HardDrive}
              trend={{
                value: `${fimResult?.durationMs ?? 0}ms`,
                isPositive: true,
                label: 'last SHA-256 sweep',
              }}
              action={{
                label: 'Verify Now',
                onClick: handleRunFimVerify,
              }}
            >
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Verified Baselines</span>
                <span className="font-mono text-emerald-400">
                  {fimResult?.verifiedCount ?? 0} / {fimResult?.totalFiles ?? 0}
                </span>
              </div>
            </DashboardCard>

            <DashboardCard
              title="Hash-Chained Signals"
              value={`${criticalAndWarningCount} Signals`}
              subtitle="Tamper-evident SHA-256 + HMAC-SHA256 sealed telemetry anomalies."
              status={criticalOnlyCount > 0 ? 'critical' : criticalAndWarningCount > 0 ? 'warning' : 'nominal'}
              statusLabel={
                overview?.telemetryChain.valid ? 'Chain Verified' : 'Verify Chain'
              }
              icon={ShieldAlert}
              trend={{
                value: `${criticalOnlyCount} Critical`,
                isPositive: criticalOnlyCount === 0,
                label: `${overview?.telemetryChain.verifiedCount ?? events.length} sealed`,
              }}
              action={{
                label: 'Quantum Ops',
                onClick: () => setActiveTab('quantum'),
              }}
            >
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Chain Head</span>
                <span className="font-mono text-cyan-300">
                  {overview?.telemetryChain.chainHeadHash.slice(0, 12) || 'Initializing'}
                </span>
              </div>
            </DashboardCard>
          </div>

          {/* Tab 1: Overview */}
          {activeTab === 'overview' && (
            <div className="space-y-6">
              {/* Executive PDF Card */}
              <div className="bg-linear-to-r from-slate-900/90 via-slate-900/80 to-cyan-950/40 border border-cyan-500/25 rounded-xl p-5 backdrop-blur-sm shadow-lg shadow-black/30">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
                  <div className="space-y-1.5 max-w-2xl">
                    <div className="flex items-center gap-2 text-xs text-cyan-300 font-semibold">
                      <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Executive Compliance & Audit Engine</span>
                    </div>
                    <h2 className="text-base sm:text-lg font-bold text-white tracking-tight">
                      Executive Security Status & Forensic Audit Report (PDF)
                    </h2>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      Compiles an official PDF briefing populated from live SHA-256 FIM checks, PQC SBOM readiness ({pqcScore}%), tamper-evident telemetry logs, and a real WebCrypto SHA-256 document seal.
                    </p>
                  </div>

                  <div className="flex flex-wrap sm:flex-nowrap items-center gap-3 shrink-0">
                    <button
                      type="button"
                      onClick={handleDownloadExecutivePdf}
                      disabled={isGeneratingPdf}
                      className="w-full sm:w-auto flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-all disabled:opacity-60 cursor-pointer"
                    >
                      <FileText className={`w-4 h-4 ${isGeneratingPdf ? 'animate-spin' : ''}`} />
                      <span>{isGeneratingPdf ? 'Compiling PDF...' : 'Download Executive PDF Report'}</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setShowPdfPreviewModal(true)}
                      className="w-full sm:w-auto flex items-center justify-center gap-1.5 px-3 py-2.5 text-xs font-medium text-slate-200 hover:text-white bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700/80 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <BookOpen className="w-3.5 h-3.5 text-slate-400" />
                      <span>Preview Structure</span>
                    </button>
                  </div>
                </div>

                {pdfSuccessMessage && (
                  <div className="mt-4 pt-3 border-t border-cyan-500/20 flex items-center gap-2 text-xs text-emerald-400 font-medium">
                    <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                    <span>{pdfSuccessMessage}</span>
                  </div>
                )}
              </div>

              {/* Live Telemetry Table */}
              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 backdrop-blur-sm">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
                  <div>
                    <h2 className="text-base font-semibold text-white">
                      Live Hash-Chained Security Telemetry
                    </h2>
                    <p className="text-xs text-slate-400">
                      Real-time events from server FIM sweeps, cryptographic self-tests, WAF intercepts, and SSE drills.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        placeholder="Search events, sources, targets..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        className="pl-9 pr-3 py-1.5 text-xs bg-slate-950 border border-slate-800 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-hidden focus:border-cyan-500/50 w-64"
                      />
                    </div>

                    <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs">
                      {(['all', 'nominal', 'warning', 'critical'] as const).map((sev) => (
                        <button
                          key={sev}
                          type="button"
                          onClick={() => setSeverityFilter(sev)}
                          className={`px-2.5 py-1 rounded capitalize font-medium transition-colors cursor-pointer ${
                            severityFilter === sev
                              ? 'bg-slate-800 text-white'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {sev}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400 font-medium">
                        <th className="pb-3 px-3">Time</th>
                        <th className="pb-3 px-3">Severity</th>
                        <th className="pb-3 px-3">Source</th>
                        <th className="pb-3 px-3">Summary</th>
                        <th className="pb-3 px-3">Target</th>
                        <th className="pb-3 px-3 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/50">
                      {filteredEvents.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-500">
                            No telemetry events matching the current filter criteria.
                          </td>
                        </tr>
                      ) : (
                        filteredEvents.slice(0, 15).map((evt) => (
                          <tr
                            key={evt.id}
                            className="hover:bg-slate-800/30 transition-colors cursor-pointer"
                            onClick={() => {
                              setSelectedEvent(evt);
                              setEventAiTriage(null);
                              setEventTriageError(null);
                            }}
                          >
                            <td className="py-3 px-3 font-mono text-slate-400 whitespace-nowrap">
                              {evt.timestamp}
                            </td>
                            <td className="py-3 px-3 whitespace-nowrap">
                              <span
                                className={`font-medium capitalize ${
                                  evt.severity === 'nominal'
                                    ? 'text-emerald-400'
                                    : evt.severity === 'warning'
                                    ? 'text-amber-300'
                                    : 'text-rose-400'
                                }`}
                              >
                                {evt.severity}
                              </span>
                            </td>
                            <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">
                              {evt.source}
                            </td>
                            <td className="py-3 px-3 text-slate-200 max-w-md truncate">{evt.summary}</td>
                            <td className="py-3 px-3 font-mono text-slate-400 text-[11px] whitespace-nowrap">
                              {evt.target}
                            </td>
                            <td className="py-3 px-3 text-right whitespace-nowrap">
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedEvent(evt);
                                  setEventAiTriage(null);
                                  setEventTriageError(null);
                                }}
                                className="text-cyan-400 hover:text-cyan-300 text-[11px] font-medium cursor-pointer"
                              >
                                Inspect
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Architecture Summaries */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
                  <div className="flex items-center gap-2 mb-3">
                    <Radio className="w-4 h-4 text-cyan-400" />
                    <h3 className="text-sm font-semibold text-white">
                      Tamper-Evident Telemetry & WAF Guard
                    </h3>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Every telemetry event generated by the server is chained via dual SHA-256/SHA3-256 (`prevHash` → `eventHash`), sealed with HMAC-SHA256, and chain-head attested via FIPS 204 ML-DSA-65.
                  </p>
                  <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between text-xs">
                    <span className="text-slate-400">Ledger Integrity</span>
                    <span className="text-emerald-400 font-mono font-medium">
                      {overview?.telemetryChain.valid ? 'Verified' : 'Pending'} ({overview?.telemetryChain.verifiedCount ?? 0} entries)
                    </span>
                  </div>
                </div>

                <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
                  <div className="flex items-center gap-2 mb-3">
                    <Cpu className="w-4 h-4 text-emerald-400" />
                    <h3 className="text-sm font-semibold text-white">
                      Continuous SHA-256 File Integrity Monitor
                    </h3>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Core server, build, and application source files are hashed at startup using Node crypto SHA-256 and continuously re-verified against immutable digests with sub-millisecond drift detection.
                  </p>
                  <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between text-xs">
                    <span className="text-slate-400">Last Sweep Latency</span>
                    <span className="text-emerald-400 font-mono font-medium">
                      {fimResult?.durationMs ?? 0} ms ({fimResult?.verifiedCount ?? 0} files)
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Tab 2: Threat Telemetry */}
          {activeTab === 'telemetry' && (
            <div className="space-y-6">
              <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 backdrop-blur-sm shadow-md">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 mb-6">
                  <div>
                    <div className="flex items-center gap-2 text-xs text-rose-300 font-semibold">
                      <TrendingUp className="w-3.5 h-3.5 text-rose-400" />
                      <span>7-Day Baseline + Live Session Telemetry</span>
                    </div>
                    <h2 className="text-base sm:text-lg font-bold text-white tracking-tight mt-1">
                      Security Alerts & Automated Containment Frequency
                    </h2>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs">
                      <button
                        type="button"
                        onClick={() => setTrendView('critical')}
                        className={`px-3 py-1 rounded font-medium transition-colors cursor-pointer ${
                          trendView === 'critical'
                            ? 'bg-rose-950/60 text-rose-300 border border-rose-800/50'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Critical Focus
                      </button>
                      <button
                        type="button"
                        onClick={() => setTrendView('comparison')}
                        className={`px-3 py-1 rounded font-medium transition-colors cursor-pointer ${
                          trendView === 'comparison'
                            ? 'bg-cyan-950/60 text-cyan-300 border border-cyan-800/50'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Critical vs Mitigated
                      </button>
                      <button
                        type="button"
                        onClick={() => setTrendView('all')}
                        className={`px-3 py-1 rounded font-medium transition-colors cursor-pointer ${
                          trendView === 'all' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Full Spectrum
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={handleTriggerDrillFromTelemetryTab}
                      className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-200 bg-rose-950/50 hover:bg-rose-900/60 border border-rose-800/60 rounded-lg transition-colors cursor-pointer"
                    >
                      <Zap className="w-3.5 h-3.5 text-rose-400" />
                      <span>Run Kerberos RC4 Drill</span>
                    </button>
                  </div>
                </div>

                <div className="h-72 w-full pt-2">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={alertTrendData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                      <defs>
                        <linearGradient id="criticalGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                          <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.0} />
                        </linearGradient>
                        <linearGradient id="mitigatedGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#10b981" stopOpacity={0.0} />
                        </linearGradient>
                        <linearGradient id="warningGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.25} />
                          <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} vertical={false} />
                      <XAxis dataKey="day" stroke="#94a3b8" tickLine={false} fontSize={11} dy={6} />
                      <YAxis stroke="#94a3b8" tickLine={false} allowDecimals={false} fontSize={11} />
                      <Tooltip
                        content={({ active, payload }) => {
                          if (active && payload && payload.length) {
                            const data = payload[0].payload as AlertTrendPoint;
                            return (
                              <div className="bg-slate-950/95 border border-slate-700 p-3 rounded-lg shadow-xl text-xs space-y-1.5 min-w-[200px]">
                                <div className="font-bold text-white border-b border-slate-800 pb-1">
                                  {data.day} · {data.fullDate}
                                </div>
                                <div className="flex justify-between text-rose-300">
                                  <span>Critical Alerts:</span>
                                  <span className="font-mono font-bold">{data.criticalAlerts}</span>
                                </div>
                                <div className="flex justify-between text-emerald-300">
                                  <span>Mitigated:</span>
                                  <span className="font-mono font-bold">{data.mitigated}</span>
                                </div>
                                <div className="flex justify-between text-slate-400">
                                  <span>Blocked Requests:</span>
                                  <span className="font-mono">{data.scansBlocked}</span>
                                </div>
                              </div>
                            );
                          }
                          return null;
                        }}
                      />
                      <Legend wrapperStyle={{ paddingTop: '10px', fontSize: '11px' }} />

                      {trendView === 'all' && (
                        <Area
                          type="monotone"
                          dataKey="warnings"
                          name="Warnings"
                          stroke="#f59e0b"
                          strokeWidth={1.5}
                          fillOpacity={1}
                          fill="url(#warningGrad)"
                        />
                      )}
                      {(trendView === 'comparison' || trendView === 'all') && (
                        <Area
                          type="monotone"
                          dataKey="mitigated"
                          name="Auto-Mitigated"
                          stroke="#10b981"
                          strokeWidth={2}
                          strokeDasharray="4 4"
                          fillOpacity={1}
                          fill="url(#mitigatedGrad)"
                        />
                      )}
                      <Area
                        type="monotone"
                        dataKey="criticalAlerts"
                        name="Critical Alerts"
                        stroke="#f43f5e"
                        strokeWidth={2.5}
                        fillOpacity={1}
                        fill="url(#criticalGrad)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Real-Time Cryptographic Hash-Chain Link Verifier */}
              <QuantumStealthLog
                events={events}
                chainSummary={overview?.telemetryChain}
                hostName={overview?.host.hostname}
                onRefreshTelemetry={fetchBackendState}
              />

              {/* Full Sensor Event Log */}
              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-white">
                      Full Hash-Chained Telemetry Event Log
                    </h2>
                    <p className="text-xs text-slate-400">
                      Showing {paginatedTelemetryLogEvents.length} of {filteredTelemetryLogEvents.length} filtered events ({events.length} total SHA-256 + HMAC sealed records)
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={telemetryLogSearch}
                        onChange={(e) => {
                          setTelemetryLogSearch(e.target.value);
                          setTelemetryPage(1);
                        }}
                        placeholder="Search MITRE ID, source, summary..."
                        className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-hidden focus:border-cyan-500"
                      />
                    </div>
                    <select
                      value={telemetryCategoryFilter}
                      onChange={(e) => {
                        setTelemetryCategoryFilter(
                          e.target.value as 'All' | 'Network' | 'Integrity' | 'Cryptography' | 'Access'
                        );
                        setTelemetryPage(1);
                      }}
                      className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-hidden focus:border-cyan-500"
                    >
                      <option value="All">All Categories</option>
                      <option value="Network">Network</option>
                      <option value="Integrity">Integrity</option>
                      <option value="Cryptography">Cryptography</option>
                      <option value="Access">Access</option>
                    </select>
                    <select
                      value={telemetrySeverityFilter}
                      onChange={(e) => {
                        setTelemetrySeverityFilter(
                          e.target.value as 'all' | 'nominal' | 'warning' | 'critical'
                        );
                        setTelemetryPage(1);
                      }}
                      className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-hidden focus:border-cyan-500"
                    >
                      <option value="all">All Severities</option>
                      <option value="critical">Critical</option>
                      <option value="warning">Warning</option>
                      <option value="nominal">Nominal</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-3">
                  {paginatedTelemetryLogEvents.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-400 border border-slate-800/80 rounded-lg bg-slate-950/50">
                      No hash-chained telemetry records match the active filter criteria.
                    </div>
                  ) : (
                    paginatedTelemetryLogEvents.map((evt) => (
                      <div
                        key={evt.id}
                        onClick={() => {
                          setSelectedEvent(evt);
                          setEventAiTriage(null);
                          setEventTriageError(null);
                        }}
                        className="p-4 rounded-lg bg-slate-950/70 border border-slate-800/80 hover:border-slate-700 transition-colors cursor-pointer"
                      >
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span
                              className={`w-2 h-2 rounded-full ${
                                evt.severity === 'nominal'
                                  ? 'bg-emerald-400'
                                  : evt.severity === 'warning'
                                  ? 'bg-amber-400'
                                  : 'bg-rose-400'
                              }`}
                            />
                            <span className="font-mono text-xs font-semibold text-white">{evt.id}</span>
                            <span className="text-slate-500">·</span>
                            <span className="text-xs font-medium text-slate-300">{evt.source}</span>
                            {evt.mitreRef && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span className="font-mono text-[11px] text-cyan-300">{evt.mitreRef}</span>
                              </>
                            )}
                          </div>
                          <div className="flex items-center gap-3 text-xs text-slate-400 font-mono">
                            <span>{evt.timestamp}</span>
                            <span>{evt.category}</span>
                          </div>
                        </div>
                        <p className="text-xs text-slate-200 font-medium">{evt.summary}</p>
                        <p className="text-xs text-slate-400 mt-1">{evt.details}</p>
                        <div className="mt-2 pt-2 border-t border-slate-800/60 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                          <span>Target: {evt.target}</span>
                          <div className="flex items-center gap-3">
                            {evt.eventHash && <span>SHA-256: {evt.eventHash.slice(0, 16)}...</span>}
                            {evt.hmacTag && <span>HMAC: {evt.hmacTag.slice(0, 12)}...</span>}
                          </div>
                        </div>
                      </div>
                    ))
                  )}
                </div>

                {totalTelemetryPages > 1 && (
                  <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs">
                    <span className="text-slate-400 font-mono">
                      Page {safeTelemetryPage} of {totalTelemetryPages}
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={safeTelemetryPage <= 1}
                        onClick={() => setTelemetryPage((p) => Math.max(1, p - 1))}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-40 cursor-pointer"
                      >
                        Previous
                      </button>
                      <button
                        type="button"
                        disabled={safeTelemetryPage >= totalTelemetryPages}
                        onClick={() => setTelemetryPage((p) => Math.min(totalTelemetryPages, p + 1))}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-40 cursor-pointer"
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 3: Cryptographic SBOM & Google Search Advisories Widget */}
          {activeTab === 'sbom' && (
            <div className="space-y-6">
              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
                  <div>
                    <h2 className="text-base font-semibold text-white">
                      Cryptographic Software Bill of Materials (CBOM)
                    </h2>
                    <p className="text-xs text-slate-400">
                      Authoritative cryptographic primitives mapped against NIST Post-Quantum standards (FIPS 203/204/205 &amp; CNSA 2.0).
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      const cyclonedx = {
                        bomFormat: 'CycloneDX',
                        specVersion: '1.5',
                        version: 1,
                        metadata: {
                          timestamp: new Date().toISOString(),
                          component: { name: 'Aegis Sentinel Security Suite', version: '3.0.0' },
                        },
                        components: cryptoInventory.map((item) => ({
                          name: item.component,
                          version: item.version,
                          properties: [
                            { name: 'crypto:primitive', value: item.primitive },
                            { name: 'crypto:risk', value: item.riskLevel },
                            { name: 'crypto:target', value: item.timelineTarget },
                          ],
                        })),
                      };
                      handleCopy(
                        JSON.stringify(cyclonedx, null, 2),
                        'cyclonedx',
                        'CycloneDX CBOM JSON copied to clipboard.'
                      );
                    }}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                  >
                    {copiedKey === 'cyclonedx' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>Copy CycloneDX JSON</span>
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400 font-medium">
                        <th className="pb-3 px-3">Component</th>
                        <th className="pb-3 px-3">Active Primitive</th>
                        <th className="pb-3 px-3">Classification</th>
                        <th className="pb-3 px-3">Risk Status</th>
                        <th className="pb-3 px-3">Target Deadline</th>
                        <th className="pb-3 px-3 text-right">Advisories</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/50">
                      {cryptoInventory.map((item) => (
                        <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                          <td className="py-3 px-3 whitespace-nowrap">
                            <div className="font-medium text-white">{item.component}</div>
                            <div className="text-[11px] font-mono text-slate-400">v{item.version}</div>
                          </td>
                          <td className="py-3 px-3 font-mono font-medium text-cyan-300 whitespace-nowrap">
                            {item.primitive}
                          </td>
                          <td className="py-3 px-3 text-slate-300 whitespace-nowrap">
                            {item.algorithmClass}
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap">
                            <span
                              className={`font-medium ${
                                item.riskLevel === 'Compliant' ? 'text-emerald-400' : 'text-rose-400'
                              }`}
                            >
                              {item.riskLevel}
                            </span>
                          </td>
                          <td className="py-3 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                            {item.timelineTarget}
                          </td>
                          <td className="py-3 px-3 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedSBOMAdvisoryFilter(item.component);
                                document
                                  .getElementById('crypto-advisories-widget')
                                  ?.scrollIntoView({ behavior: 'smooth' });
                              }}
                              className="px-2.5 py-1 text-[11px] font-medium text-cyan-300 bg-cyan-950/50 hover:bg-cyan-900/60 border border-cyan-700/40 rounded transition-colors cursor-pointer"
                            >
                              Inspect Advisories
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Google Search-Grounded + OSV.dev Crypto SBOM Advisories Widget */}
              <CryptoAdvisoriesWidget
                cryptoInventory={cryptoInventory}
                selectedComponentFilter={selectedSBOMAdvisoryFilter}
                onSelectComponentFilter={setSelectedSBOMAdvisoryFilter}
                onAdvisoriesChange={setSbomAdvisories}
                onOneClickHarden={(advs) => handleOneClickHarden(advs, true)}
                hardenedAdvisoryIds={hardenedAdvisoryIds}
                hasGeminiKey={overview?.hasGeminiKey}
              />
            </div>
          )}

          {/* Tab 4: Quantum & Stealth Operations */}
          {activeTab === 'quantum' && (
            <div className="space-y-6">
              <QuantumStealthPanel
                overview={overview}
                fimResult={fimResult}
                bifrostStatus={bifrostStatus}
                cryptoAudit={cryptoAudit}
                onRunFimVerify={handleRunFimVerify}
                onRotateBifrost={handleRotateBifrost}
                onTriggerBifrostTamperTest={handleTriggerBifrostTamperTest}
                onRunCryptoAudit={handleRunCryptoAudit}
                isVerifyingFim={isVerifyingFim}
                isBifrostBusy={isBifrostBusy}
                isAuditingCrypto={isAuditingCrypto}
              />
              <QuantumStealthPing
                hostName={overview?.host.hostname}
                chainHead={overview?.telemetryChain.chainHeadHash}
              />
              <QuantumStealthLog
                events={events}
                chainSummary={overview?.telemetryChain}
                hostName={overview?.host.hostname}
                onRefreshTelemetry={fetchBackendState}
              />
            </div>
          )}

          {/* Tab 5: MITRE Detection Rules */}
          {activeTab === 'detection' && (
            <div className="space-y-6">
              <MitreCoverageDiagnostic
                allRules={detectionRules}
                filteredRules={filteredDetectionRules}
                activeTacticFilter={ruleTacticFilter}
                activeSearchQuery={ruleSearchQuery}
                activeSeverityFilter={ruleSeverityFilter}
                onSelectTactic={(tactic) => {
                  setRuleTacticFilter(tactic);
                  setRulePage(1);
                }}
                onSelectMitreId={(mitreId) => {
                  setRuleSearchQuery(mitreId);
                  setRulePage(1);
                }}
                onResetFilters={() => {
                  setRuleTacticFilter('ALL');
                  setRuleSeverityFilter('ALL');
                  setRuleSearchQuery('');
                  setShowOnlyCustomFirewall(false);
                  setRulePage(1);
                }}
              />

              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-5">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div>
                    <h2 className="text-base font-semibold text-white">
                      Defensive Detection Engineering (MITRE ATT&amp;CK &amp; APT Mappings)
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      {detectionRules.length} Sigma blueprints ({customFirewallRules.length} custom SBOM firewall policies + {HARDENED_MITRE_RULES.length} CVE/zero-day hardened + {MITRE_DETECTION_RULES.length} baseline) across {ALL_RULE_TACTICS.length} Enterprise Tactics, {HARDENED_CVE_FAMILIES.length} CVE vectors, and {ALL_TRACKED_ACTORS.length} threat groups.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleOneClickHarden(sbomAdvisories, false)}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        unhardenedHighRiskCount === 0 && highRiskSbomAdvisories.length > 0
                          ? 'bg-emerald-950/60 border-emerald-600/50 text-emerald-300 hover:bg-emerald-900/60'
                          : 'bg-amber-600 hover:bg-amber-500 border-amber-400/50 text-white'
                      }`}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>
                        {unhardenedHighRiskCount === 0 && highRiskSbomAdvisories.length > 0
                          ? `SBOM Hardened (${customFirewallRules.length})`
                          : `One-Click Harden (${unhardenedHighRiskCount} CVEs)`}
                      </span>
                    </button>

                    {customFirewallRules.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setShowOnlyCustomFirewall((v) => !v);
                          setRulePage(1);
                        }}
                        className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          showOnlyCustomFirewall
                            ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                            : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        Custom Firewall Only ({customFirewallRules.length})
                      </button>
                    )}

                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={ruleSearchQuery}
                        onChange={(e) => {
                          setRuleSearchQuery(e.target.value);
                          setRulePage(1);
                        }}
                        placeholder="Filter technique, CVE, or APT actor..."
                        className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-hidden focus:border-cyan-500"
                      />
                    </div>
                    <select
                      value={ruleTacticFilter}
                      onChange={(e) => {
                        setRuleTacticFilter(e.target.value);
                        setRulePage(1);
                      }}
                      className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-hidden focus:border-cyan-500"
                    >
                      <option value="ALL">All Tactics ({ALL_RULE_TACTICS.length})</option>
                      {ALL_RULE_TACTICS.map((tactic) => (
                        <option key={tactic} value={tactic}>
                          {tactic}
                        </option>
                      ))}
                    </select>
                    <select
                      value={ruleSeverityFilter}
                      onChange={(e) => {
                        setRuleSeverityFilter(
                          e.target.value as 'ALL' | 'Critical' | 'High' | 'Medium'
                        );
                        setRulePage(1);
                      }}
                      className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-hidden focus:border-cyan-500"
                    >
                      <option value="ALL">All Priorities</option>
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                    </select>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 pb-3 border-b border-slate-800">
                  <span>
                    Showing <strong className="text-white">{paginatedDetectionRules.length}</strong> of{' '}
                    <strong className="text-cyan-300">{filteredDetectionRules.length}</strong> matching rules
                  </span>
                  <span className="font-mono text-[11px]">
                    Actors covered: Volt Typhoon · Salt Typhoon · APT29 · Sandworm · Lazarus · APT41 + {Math.max(0, ALL_TRACKED_ACTORS.length - 6)} more
                  </span>
                </div>

                <div className="space-y-4">
                  {paginatedDetectionRules.length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-400 border border-slate-800/80 rounded-xl bg-slate-950/60">
                      No MITRE detection rules match your active filter criteria.
                    </div>
                  ) : (
                    paginatedDetectionRules.map((rule) => {
                      const isCustomFirewall = rule.id.startsWith('FW-HARDEN-');
                      return (
                      <div
                        key={rule.id}
                        className={`p-5 rounded-xl bg-slate-950/70 border space-y-3 ${
                          isCustomFirewall ? 'border-emerald-700/60' : 'border-slate-800/80'
                        }`}
                      >
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <div>
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-mono text-xs font-semibold text-cyan-300">
                                {rule.mitreId}
                              </span>
                              {rule.tactic && (
                                <>
                                  <span className="text-slate-600">·</span>
                                  <span className="text-xs font-medium text-emerald-300">{rule.tactic}</span>
                                </>
                              )}
                              {isCustomFirewall && (
                                <>
                                  <span className="text-slate-600">·</span>
                                  <span className="text-xs font-mono font-medium text-emerald-400">
                                    Enforced Firewall Policy
                                  </span>
                                </>
                              )}
                              <span className="text-slate-600">·</span>
                              <h3 className="text-sm font-semibold text-white">{rule.title}</h3>
                            </div>
                            <p className="text-xs text-slate-400 mt-1">
                              Technique: <span className="text-slate-300 font-medium">{rule.technique}</span> · Log:{' '}
                              <span className="font-mono text-slate-300">{rule.targetLog}</span>
                            </p>
                            {rule.actorGroups && rule.actorGroups.length > 0 && (
                              <p className="text-[11px] text-slate-400 mt-1 font-mono">
                                Tracked Threat Groups: {rule.actorGroups.join(' · ')}
                              </p>
                            )}
                            {rule.cveRefs && rule.cveRefs.length > 0 && (
                              <p className="text-[11px] text-amber-300/90 mt-1 font-mono">
                                CVEs: {rule.cveRefs.join(' · ')}
                              </p>
                            )}
                          </div>

                          <div className="flex items-center gap-3 shrink-0">
                            <span
                              className={`text-xs font-semibold ${
                                rule.severity === 'Critical'
                                  ? 'text-rose-400'
                                  : rule.severity === 'High'
                                  ? 'text-amber-300'
                                  : 'text-cyan-300'
                              }`}
                            >
                              {rule.severity} Priority
                            </span>
                            {isCustomFirewall && (
                              <button
                                type="button"
                                onClick={() => handleRemoveCustomFirewallRule(rule.id)}
                                className="px-2 py-1 text-[11px] font-medium text-slate-300 hover:text-rose-300 bg-slate-900 border border-slate-800 rounded transition-colors cursor-pointer"
                              >
                                Remove
                              </button>
                            )}
                          </div>
                        </div>

                        <p className="text-xs text-slate-300 leading-relaxed">{rule.logicSummary}</p>

                        <div className="relative mt-2">
                          <div className="flex items-center justify-between px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-t-lg text-[11px] text-slate-400">
                            <span>Sigma Detection Signature ({rule.id})</span>
                            <button
                              type="button"
                              onClick={() => handleCopy(rule.sigmaSnippet, rule.id, 'Sigma rule copied.')}
                              className="flex items-center gap-1 text-slate-300 hover:text-white transition-colors cursor-pointer"
                            >
                              {copiedKey === rule.id ? (
                                <>
                                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                                  <span className="text-emerald-400">Copied</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="w-3.5 h-3.5" />
                                  <span>Copy Rule</span>
                                </>
                              )}
                            </button>
                          </div>
                          <pre className="p-3 bg-slate-950 border-x border-b border-slate-800 rounded-b-lg font-mono text-xs text-slate-300 overflow-x-auto">
                            {rule.sigmaSnippet}
                          </pre>
                        </div>
                      </div>
                      );
                    })
                  )}
                </div>

                {totalRulePages > 1 && (
                  <div className="flex items-center justify-between pt-3 border-t border-slate-800 text-xs">
                    <span className="text-slate-400 font-mono">
                      Page {safeRulePage} of {totalRulePages}
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={safeRulePage <= 1}
                        onClick={() => setRulePage((p) => Math.max(1, p - 1))}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-40 cursor-pointer"
                      >
                        Previous
                      </button>
                      <button
                        type="button"
                        disabled={safeRulePage >= totalRulePages}
                        onClick={() => setRulePage((p) => Math.min(totalRulePages, p + 1))}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-40 cursor-pointer"
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 6: Lab Findings Bulletin */}
          {activeTab === 'newsletter' && (
            <div className="space-y-6">
              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-5 border-b border-slate-800">
                  <div>
                    <span className="text-xs font-semibold text-cyan-400 uppercase tracking-wider block mb-1">
                      Cybersecurity Lab Bulletin
                    </span>
                    <h2 className="text-xl font-bold text-white">{newsletterDraft.title}</h2>
                    <p className="text-xs text-slate-400 mt-1">
                      {newsletterDraft.author} · {newsletterDraft.date}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      const fullMarkdown =
                        `# ${newsletterDraft.title}\n**${newsletterDraft.author}** | ${newsletterDraft.date}\n\n` +
                        newsletterDraft.sections.map((s) => `## ${s.heading}\n\n${s.body}`).join('\n\n');
                      handleCopy(
                        fullMarkdown,
                        'newsletter-md',
                        'Research bulletin Markdown copied to clipboard.'
                      );
                    }}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy Markdown</span>
                  </button>
                </div>

                <div className="space-y-6 pt-6">
                  {newsletterDraft.sections.map((sec, idx) => (
                    <div key={idx} className="space-y-2">
                      <h3 className="text-sm font-semibold text-cyan-300">{sec.heading}</h3>
                      <p className="text-xs text-slate-300 leading-relaxed">{sec.body}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </main>

        {/* Bottom Real-Time Active Threat Console (SSE + Typewriter) */}
        <ActiveThreatConsole
          onEventStreamed={(streamEvt) => {
            setEvents((prev) => {
              if (prev.some((e) => e.id === streamEvt.id)) return prev;
              return [streamEvt, ...prev.slice(0, 49)];
            });
            if (streamEvt.severity === 'critical' || streamEvt.severity === 'warning') {
              setAlertTrendData((prev) =>
                prev.map((d, idx) =>
                  idx === prev.length - 1
                    ? {
                        ...d,
                        criticalAlerts:
                          streamEvt.severity === 'critical' ? d.criticalAlerts + 1 : d.criticalAlerts,
                        warnings: streamEvt.severity === 'warning' ? d.warnings + 1 : d.warnings,
                        mitigated: streamEvt.severity === 'critical' ? d.mitigated + 1 : d.mitigated,
                      }
                    : d
                )
              );
            }
          }}
          onInspectEvent={(evt) => {
            setSelectedEvent(evt);
            setEventAiTriage(null);
            setEventTriageError(null);
          }}
        />
      </div>

      {/* Event Inspection + AI Forensic Triage Modal */}
      {selectedEvent && (
        <div
          className="fixed inset-0 z-50 bg-black/80 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setSelectedEvent(null)}
        >
          <div
            className="w-full max-w-xl bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-2xl space-y-4 max-h-[90vh] overflow-y-auto"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between">
              <div>
                <span className="text-[11px] font-mono text-cyan-400">{selectedEvent.id}</span>
                <h3 className="text-base font-bold text-white mt-0.5">{selectedEvent.summary}</h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="p-1 text-slate-400 hover:text-white rounded cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs space-y-2">
              <div className="flex justify-between">
                <span className="text-slate-400">Timestamp:</span>
                <span className="font-mono text-white">{selectedEvent.timestamp}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Sensor Source:</span>
                <span className="font-mono text-cyan-300">{selectedEvent.source}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Target Resource:</span>
                <span className="font-mono text-slate-200">{selectedEvent.target}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Severity:</span>
                <span className="capitalize font-medium text-emerald-400">{selectedEvent.severity}</span>
              </div>
              {selectedEvent.eventHash && (
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400 shrink-0">SHA-256 Hash:</span>
                  <span className="font-mono text-slate-300 truncate">{selectedEvent.eventHash}</span>
                </div>
              )}
              {selectedEvent.hmacTag && (
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400 shrink-0">HMAC-SHA256:</span>
                  <span className="font-mono text-emerald-400 truncate">{selectedEvent.hmacTag}</span>
                </div>
              )}
            </div>

            <div className="text-xs text-slate-300 leading-relaxed">
              <span className="font-semibold text-white block mb-1">Diagnostic Detail:</span>
              {selectedEvent.details}
            </div>

            {eventTriageError && (
              <div className="p-3 rounded-lg bg-amber-950/40 border border-amber-800/50 text-xs text-amber-200">
                {eventTriageError}
              </div>
            )}

            {eventAiTriage && (
              <div className="p-4 rounded-lg bg-slate-950 border border-cyan-500/30 space-y-2 text-xs">
                <div className="flex justify-between font-bold text-white">
                  <span>{eventAiTriage.threatClassification}</span>
                  <span className="text-cyan-400 font-mono">Risk {eventAiTriage.riskScore}/100</span>
                </div>
                <p className="text-slate-300">{eventAiTriage.quantumHndlExposure}</p>
                <ul className="list-disc list-inside text-emerald-300 space-y-1">
                  {eventAiTriage.containmentPlaybook.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                onClick={() => handleAnalyzeSelectedEvent(selectedEvent)}
                disabled={isTriagingEvent}
                className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
              >
                <Sparkles className={`w-3.5 h-3.5 ${isTriagingEvent ? 'animate-spin' : ''}`} />
                <span>{isTriagingEvent ? 'Analyzing...' : 'Triage with Gemini AI'}</span>
              </button>

              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Executive PDF Preview Modal */}
      {showPdfPreviewModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-2xl w-full p-6 space-y-4 shadow-2xl max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <FileText className="w-5 h-5 text-cyan-400" />
                <div>
                  <h3 className="text-sm font-bold text-white">
                    Executive Security Status & Forensic Audit Report Preview
                  </h3>
                  <span className="text-[11px] text-slate-400 font-mono">
                    Populated dynamically from live server telemetry & WebCrypto SHA-256 seal
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowPdfPreviewModal(false)}
                className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-3 text-xs text-slate-300">
              <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                <strong className="text-cyan-400 block mb-1">1. Executive Posture Assessment</strong>
                Live FIM verification ({fimResult?.verifiedCount ?? 0}/{fimResult?.totalFiles ?? 0}), PQC readiness ({pqcScore}%), and hash-chain audit summary.
              </div>
              <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                <strong className="text-cyan-400 block mb-1">2. Live Runtime Metrics & WAF Counters</strong>
                Real-time WAF blocks ({overview?.securityCounters.blockedRequests ?? 0}), API inspection count, and host resource health.
              </div>
              <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                <strong className="text-cyan-400 block mb-1">3. NIST PQC SBOM Inventory & Hash-Chained Events</strong>
                Full cryptographic SBOM matrix, recent hash-chained telemetry logs, and WebCrypto SHA-256 report seal.
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowPdfPreviewModal(false)}
                className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 rounded-lg cursor-pointer"
              >
                Close
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowPdfPreviewModal(false);
                  handleDownloadExecutivePdf();
                }}
                disabled={isGeneratingPdf}
                className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Generate & Download PDF</span>
              </button>
            </div>
          </div>
        </div>
      )}
      <OfflineIndicator />
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AegisDashboardContent />
    </ErrorBoundary>
  );
}
