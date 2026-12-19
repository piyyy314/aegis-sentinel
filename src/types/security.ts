export type SecurityStatus = 'nominal' | 'warning' | 'critical' | 'neutral';

export interface TelemetryEvent {
  id: string;
  sequence?: number;
  timestamp: string;
  isoTimestamp?: string;
  source: string;
  category: 'Network' | 'Integrity' | 'Cryptography' | 'Access';
  severity: 'nominal' | 'warning' | 'critical';
  summary: string;
  target: string;
  details: string;
  mitreRef?: string;
  rawPayload?: string;
  prevHash?: string;
  eventHash?: string;
  sha3Digest?: string;
  hmacTag?: string;
}

export interface CryptoSBOMItem {
  id: string;
  component: string;
  version: string;
  primitive: string;
  algorithmClass:
    | 'Legacy Classical'
    | 'Symmetric Standard'
    | 'Post-Quantum (NIST FIPS 203/204)'
    | 'Hybrid KEM';
  riskLevel: 'Critical' | 'Moderate' | 'Compliant';
  timelineTarget: string;
  recommendedAction: string;
  quantumResistant?: boolean;
}

export interface DetectionRule {
  id: string;
  title: string;
  mitreId: string;
  tactic?: string;
  technique: string;
  cveRefs?: string[];
  actorGroups?: string[];
  targetLog: string;
  eventIds: string[];
  severity: 'High' | 'Medium' | 'Critical';
  logicSummary: string;
  sigmaSnippet: string;
}

export interface AlertTrendPoint {
  day: string;
  fullDate: string;
  criticalAlerts: number;
  warnings: number;
  mitigated: number;
  scansBlocked: number;
  peakVector?: string;
  notes?: string;
}

export interface FimFileStatus {
  path: string;
  baselineHash: string;
  currentHash: string;
  sizeBytes: number;
  status: 'MATCH' | 'MODIFIED' | 'MISSING';
}

export interface FimCheckResult {
  checkedAt: string;
  durationMs: number;
  totalFiles: number;
  verifiedCount: number;
  driftCount: number;
  status: 'VERIFIED' | 'DRIFT_DETECTED';
  files: FimFileStatus[];
}

export interface PqcBenchmarkRecord {
  standard: string;
  algorithm: string;
  securityLevel: string;
  durationMs: number;
  publicKeyBytes: number;
  artifactBytes: number;
  verified: boolean;
}

export interface CryptoSelfAuditResult {
  auditedAt: string;
  durationMs: number;
  nodeVersion: string;
  opensslVersion: string;
  pqcReadinessScore: number;
  compliantComponents: number;
  totalComponents: number;
  selfTests: {
    hkdfSha512: boolean;
    aes256GcmAead: boolean;
    ed25519SignVerify: boolean;
    sha3_256: boolean;
    sha3_512?: boolean;
    x25519CurveSupport: boolean;
    chacha20Poly1305Support: boolean;
    mlKem1024EncapDecap?: boolean;
    mlKem768X25519Hybrid?: boolean;
    mlDsa65SignVerify?: boolean;
    mlDsa87SignVerify?: boolean;
    slhDsaSha2_128fSignVerify?: boolean;
  };
  pqcBenchmarks?: PqcBenchmarkRecord[];
  pqcSignerFingerprint?: string;
  pqcAttestationSignatureHex?: string;
  attestationDigest: string;
  supportedCipherCount: number;
  supportedCurveCount: number;
}

export interface BifrostAntiTamperStatus {
  fileName: string;
  displayPath: string;
  expectedSha256: string;
  currentSha256: string;
  shannonEntropy: number;
  sizeBytes: number;
  systemPid: number;
  systemUid: number;
  status: 'SEALED' | 'TAMPER_DETECTED_AND_HEALED';
  injectedAt: string;
  lastVerifiedAt: string;
  lastHealedAt?: string;
  lastAlertReason?: string;
  rotationCount: number;
  tamperDetections: number;
  healingCount: number;
  healLatencyMs: number;
}

export interface TelemetryChainSummary {
  valid: boolean;
  verifiedCount: number;
  chainHeadHash: string;
  pqcAlgorithm?: string;
  pqcPublicKeyFingerprint?: string;
  pqcChainHeadSignature?: string;
  pqcSignatureValid?: boolean;
  brokenAtId?: string;
}

export interface HardeningPostureResponse {
  evaluatedAt: string;
  pqcReadinessScore: number;
  cnsa2Compliant: boolean;
  fipsStandards: string[];
  mlDsaKeyFingerprint: string;
  telemetryChainValid: boolean;
  pqcSignatureValid: boolean;
  fimStatus: string;
  fimMonitoredFiles: number;
  bifrostStatus: string;
  wafRulesArmed: string[];
  securityHeadersActive: string[];
  counters: {
    totalRequestsChecked: number;
    blockedRequests: number;
    rateLimitedRequests: number;
    fimVerifications: number;
    cryptoSelfTests: number;
    aiAnalysesRun: number;
  };
}

export interface OverviewMetricsResponse {
  timestamp: string;
  hasGeminiKey: boolean;
  geminiModel: string;
  host: {
    hostname: string;
    platform: string;
    uptimeSeconds: number;
    memoryUsedPercent: number;
    loadAvg1m: number;
    cpuCount: number;
  };
  fim: FimCheckResult;
  bifrost: BifrostAntiTamperStatus;
  cryptoAudit: CryptoSelfAuditResult;
  telemetryChain: TelemetryChainSummary;
  securityCounters: {
    totalRequestsChecked: number;
    blockedRequests: number;
    rateLimitedRequests: number;
    fimVerifications: number;
    cryptoSelfTests: number;
    aiAnalysesRun: number;
  };
  sbomInventory: CryptoSBOMItem[];
}

export interface OsvPackageFinding {
  packageName: string;
  version: string;
  vulnCount: number;
  vulnIds: string[];
  osvUrl: string;
}

export interface OsvScanResponse {
  success: boolean;
  scannedAt: string;
  source: string;
  totalPackagesScanned: number;
  totalAdvisoriesFound: number;
  findings: OsvPackageFinding[];
}

export interface AiForensicAnalysis {
  threatClassification: string;
  riskScore: number;
  quantumHndlExposure: string;
  stealthEvasionAssessment: string;
  mitreTechniques: string[];
  nistControls: string[];
  containmentPlaybook: string[];
}

export interface CryptoVulnerabilityAdvisory {
  id: string;
  title: string;
  component: string;
  version?: string;
  primitive: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  cvss?: number;
  publishedDate: string;
  status: 'Active Threat' | 'Patched' | 'Mitigation Required' | 'Deprecated';
  summary: string;
  impact: string;
  remediation: string;
  cwe?: string;
  sourceUrl?: string;
}

export interface GroundingCitation {
  title: string;
  uri: string;
}

export function sanitizeSafeExternalUrl(rawUrl?: string): string | undefined {
  if (!rawUrl) return undefined;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return undefined;
  } catch {
    return undefined;
  }
}
