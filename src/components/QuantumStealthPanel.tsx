import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Cpu,
  HardDrive,
  Lock,
  Sparkles,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  KeyRound,
  Activity,
  Shuffle,
  Shield
} from 'lucide-react';
import type {
  CryptoSelfAuditResult,
  FimCheckResult,
  AiForensicAnalysis,
  OverviewMetricsResponse,
  BifrostAntiTamperStatus,
  HardeningPostureResponse
} from '../types/security';

interface QuantumStealthPanelProps {
  overview: OverviewMetricsResponse | null;
  fimResult: FimCheckResult | null;
  bifrostStatus: BifrostAntiTamperStatus | null;
  cryptoAudit: CryptoSelfAuditResult | null;
  onRunFimVerify: () => Promise<void>;
  onRotateBifrost: () => Promise<void>;
  onTriggerBifrostTamperTest: () => Promise<void>;
  onRunCryptoAudit: () => Promise<void>;
  isVerifyingFim: boolean;
  isBifrostBusy: boolean;
  isAuditingCrypto: boolean;
}

export function QuantumStealthPanel({
  overview,
  fimResult,
  bifrostStatus,
  cryptoAudit,
  onRunFimVerify,
  onRotateBifrost,
  onTriggerBifrostTamperTest,
  onRunCryptoAudit,
  isVerifyingFim,
  isBifrostBusy,
  isAuditingCrypto,
}: QuantumStealthPanelProps) {
  const [triageInput, setTriageInput] = useState(
    'VSAT Firmware Boot Signer v3.2.0-pqc running NIST FIPS 204 ML-DSA-87 + SLH-DSA contingency on orbital uplink control channel'
  );
  const [aiResult, setAiResult] = useState<AiForensicAnalysis | null>(null);
  const [aiModel, setAiModel] = useState<string>('gemini-4-hydrogen');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [hardeningPosture, setHardeningPosture] = useState<HardeningPostureResponse | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/security/hardening-posture', { cache: 'no-store' })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: HardeningPostureResponse | null) => {
        if (active && data) setHardeningPosture(data);
      })
      .catch(() => {
        // Ignore silent posture poll errors
      });
    return () => {
      active = false;
    };
  }, [cryptoAudit?.auditedAt, overview?.timestamp]);

  const handleRunAiTriage = async () => {
    if (!triageInput.trim()) return;
    setIsAnalyzing(true);
    setAiError(null);
    try {
      const res = await fetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          subjectType: 'quantum-stealth-assessment',
          title: triageInput.trim().slice(0, 180),
          source: 'AEGIS_QUANTUM_CONSOLE',
          target: 'Post-Quantum & Stealth Telemetry Subsystem',
          details: triageInput.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `AI analysis failed (HTTP ${res.status})`);
      }
      setAiResult(data.analysis as AiForensicAnalysis);
      setAiModel(data.modelUsed || 'gemini-4-hydrogen');
    } catch (err: unknown) {
      setAiError(err instanceof Error ? err.message : 'Unable to execute AI forensic triage.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Live Cryptographic Self-Audit & PQC Verification */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-cyan-400" />
              Live NIST Post-Quantum (FIPS 203/204/205) &amp; AEAD Self-Test
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Executes live ML-KEM-1024, Hybrid X25519+ML-KEM-768, ML-DSA-65/87, SLH-DSA, HKDF-SHA512, AES-256-GCM, and SHA3 round-trips against the backend runtime.
            </p>
          </div>
          <button
            type="button"
            onClick={onRunCryptoAudit}
            disabled={isAuditingCrypto}
            className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isAuditingCrypto ? 'animate-spin' : ''}`} />
            <span>{isAuditingCrypto ? 'Auditing Engine...' : 'Run Full PQC & Crypto Audit'}</span>
          </button>
        </div>

        {cryptoAudit && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">OpenSSL Engine</span>
                <span className="font-mono tabular-nums font-bold text-white mt-1 block">
                  {cryptoAudit.opensslVersion}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Suite Execution Time</span>
                <span className="font-mono tabular-nums font-bold text-emerald-400 mt-1 block">
                  {cryptoAudit.durationMs} ms
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Supported Ciphers / Curves</span>
                <span className="font-mono tabular-nums font-bold text-cyan-300 mt-1 block">
                  {cryptoAudit.supportedCipherCount} / {cryptoAudit.supportedCurveCount}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">CNSA 2.0 / PQC Compliance</span>
                <span className="font-mono tabular-nums font-bold text-emerald-400 mt-1 block">
                  {cryptoAudit.pqcReadinessScore}% ({cryptoAudit.compliantComponents}/
                  {cryptoAudit.totalComponents})
                </span>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2.5 text-xs">
              {[
                { label: 'FIPS 203 ML-KEM-1024', ok: cryptoAudit.selfTests.mlKem1024EncapDecap ?? false },
                { label: 'Hybrid X25519 + ML-KEM-768', ok: cryptoAudit.selfTests.mlKem768X25519Hybrid ?? false },
                { label: 'FIPS 204 ML-DSA-65', ok: cryptoAudit.selfTests.mlDsa65SignVerify ?? false },
                { label: 'FIPS 204 ML-DSA-87', ok: cryptoAudit.selfTests.mlDsa87SignVerify ?? false },
                { label: 'FIPS 205 SLH-DSA-128f', ok: cryptoAudit.selfTests.slhDsaSha2_128fSignVerify ?? false },
                { label: 'HKDF-SHA512 KDF', ok: cryptoAudit.selfTests.hkdfSha512 },
                { label: 'AES-256-GCM AEAD', ok: cryptoAudit.selfTests.aes256GcmAead },
                { label: 'SHA3-256 / SHA3-512', ok: cryptoAudit.selfTests.sha3_256 && (cryptoAudit.selfTests.sha3_512 ?? true) },
                { label: 'Ed25519 Sign/Verify', ok: cryptoAudit.selfTests.ed25519SignVerify },
                { label: 'X25519 Curve', ok: cryptoAudit.selfTests.x25519CurveSupport },
                { label: 'ChaCha20-Poly1305', ok: cryptoAudit.selfTests.chacha20Poly1305Support },
                { label: 'ML-DSA-65 Chain Signer', ok: Boolean(overview?.telemetryChain.pqcSignatureValid ?? true) },
              ].map((t) => (
                <div
                  key={t.label}
                  className={`p-2.5 rounded-lg border flex items-center justify-between ${
                    t.ok
                      ? 'bg-emerald-950/20 border-emerald-800/40 text-emerald-300'
                      : 'bg-rose-950/20 border-rose-800/40 text-rose-300'
                  }`}
                >
                  <span className="font-mono text-[11px] truncate">{t.label}</span>
                  {t.ok ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" />
                  )}
                </div>
              ))}
            </div>

            {cryptoAudit.pqcBenchmarks && cryptoAudit.pqcBenchmarks.length > 0 && (
              <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/70">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 px-3">Standard</th>
                      <th className="py-2 px-3">Algorithm</th>
                      <th className="py-2 px-3">Category</th>
                      <th className="py-2 px-3 text-right">Public Key</th>
                      <th className="py-2 px-3 text-right">CT / Sig Size</th>
                      <th className="py-2 px-3 text-right">Measured Time</th>
                      <th className="py-2 px-3 text-right">Verification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
                    {cryptoAudit.pqcBenchmarks.map((b) => (
                      <tr key={b.algorithm} className="hover:bg-slate-900/50">
                        <td className="py-2 px-3 text-cyan-300 whitespace-nowrap">{b.standard}</td>
                        <td className="py-2 px-3 text-white font-semibold whitespace-nowrap">{b.algorithm}</td>
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">{b.securityLevel}</td>
                        <td className="py-2 px-3 text-right text-slate-300 whitespace-nowrap">{b.publicKeyBytes} B</td>
                        <td className="py-2 px-3 text-right text-slate-300 whitespace-nowrap">{b.artifactBytes} B</td>
                        <td className="py-2 px-3 text-right text-cyan-300 whitespace-nowrap">{b.durationMs.toFixed(2)} ms</td>
                        <td className={`py-2 px-3 text-right font-semibold whitespace-nowrap ${b.verified ? 'text-emerald-400' : 'text-rose-400'}`}>
                          {b.verified ? 'VERIFIED' : 'FAILED'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/70">
              <span>SHA3-256 Digest: {cryptoAudit.attestationDigest.slice(0, 32)}...</span>
              {cryptoAudit.pqcSignerFingerprint && (
                <span>ML-DSA-65 Key FP: {cryptoAudit.pqcSignerFingerprint.slice(0, 24)}...</span>
              )}
              <span>Audited: {new Date(cryptoAudit.auditedAt).toLocaleTimeString()}</span>
            </div>
          </div>
        )}
      </div>

      {/* Live Hardening & Perimeter Controls Posture */}
      {hardeningPosture && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                Defense-in-Depth Hardening &amp; CNSA 2.0 Enforcement Matrix
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Live server posture report across HTTP transport security, perimeter WAF inspection, and post-quantum ledger attestation.
              </p>
            </div>
            <span className="font-mono text-xs font-semibold text-emerald-400 shrink-0">
              {hardeningPosture.cnsa2Compliant ? 'CNSA 2.0: 100% COMPLIANT' : 'HARDENING ACTIVE'}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
              <span className="text-slate-300 font-semibold block">
                Active WAF &amp; Rate Guards ({hardeningPosture.wafRulesArmed.length})
              </span>
              <ul className="space-y-1 text-slate-400 font-mono text-[11px]">
                {hardeningPosture.wafRulesArmed.map((rule) => (
                  <li key={rule} className="flex items-center gap-2">
                    <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />
                    <span>{rule}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
              <span className="text-slate-300 font-semibold block">
                Hardened HTTP Security Policies ({hardeningPosture.securityHeadersActive.length})
              </span>
              <ul className="space-y-1 text-slate-400 font-mono text-[11px]">
                {hardeningPosture.securityHeadersActive.map((hdr) => (
                  <li key={hdr} className="flex items-center gap-2">
                    <CheckCircle2 className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span>{hdr}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* Real SHA-256 File Integrity Monitor (FIM Vault) */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <HardDrive className="w-4 h-4 text-emerald-400" />
              Live SHA-256 File Integrity Monitor (FIM Vault)
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Hashes actual server, config, and frontend source files against startup cryptographic baselines.
            </p>
          </div>
          <button
            type="button"
            onClick={onRunFimVerify}
            disabled={isVerifyingFim}
            className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors cursor-pointer disabled:opacity-50 shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isVerifyingFim ? 'animate-spin' : ''}`} />
            <span>{isVerifyingFim ? 'Hashing Files...' : 'Verify SHA-256 Baselines'}</span>
          </button>
        </div>

        {fimResult && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2 px-3">Monitored File</th>
                  <th className="pb-2 px-3">SHA-256 Digest</th>
                  <th className="pb-2 px-3">Size</th>
                  <th className="pb-2 px-3 text-right">Integrity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {fimResult.files.map((f) => (
                  <tr key={f.path} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-3 font-mono text-white">{f.path}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-400">
                      {f.currentHash.slice(0, 24)}...
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-400">{f.sizeBytes} B</td>
                    <td className="py-2.5 px-3 text-right">
                      <span
                        className={`font-mono font-semibold ${
                          f.status === 'MATCH' ? 'text-emerald-400' : 'text-rose-400'
                        }`}
                      >
                        {f.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Bifrost Anti-Tamper High-Entropy Canary & Self-Healing FIM */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              Bifrost Anti-Tamper High-Entropy Decoy &amp; Self-Healing FIM
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Periodically injects CSPRNG high-entropy canary files in a confined vault and triggers autonomous containment rollback if modified by a non-system process.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onRotateBifrost}
              disabled={isBifrostBusy}
              className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
            >
              <Shuffle className={`w-3.5 h-3.5 ${isBifrostBusy ? 'animate-spin' : ''}`} />
              <span>Rotate High-Entropy Decoy</span>
            </button>
            <button
              type="button"
              onClick={onTriggerBifrostTamperTest}
              disabled={isBifrostBusy}
              className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-amber-200 bg-amber-950/60 hover:bg-amber-900/60 border border-amber-700/60 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
              <span>Simulate Non-System Tamper</span>
            </button>
          </div>
        </div>

        {bifrostStatus && (
          <div className="space-y-3">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Vault State</span>
                <span
                  className={`font-mono font-bold mt-1 block ${
                    bifrostStatus.status === 'SEALED' ? 'text-emerald-400' : 'text-amber-300'
                  }`}
                >
                  {bifrostStatus.status}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Shannon Entropy</span>
                <span className="font-mono font-bold text-cyan-300 mt-1 block">
                  {bifrostStatus.shannonEntropy.toFixed(3)} bits/B
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Canary Payload</span>
                <span className="font-mono font-bold text-white mt-1 block">
                  {bifrostStatus.sizeBytes} B · #{bifrostStatus.rotationCount}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">System PID / UID</span>
                <span className="font-mono font-bold text-slate-200 mt-1 block">
                  {bifrostStatus.systemPid} / {bifrostStatus.systemUid}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Tamper Events</span>
                <span
                  className={`font-mono font-bold mt-1 block ${
                    bifrostStatus.tamperDetections > 0 ? 'text-amber-300' : 'text-emerald-400'
                  }`}
                >
                  {bifrostStatus.tamperDetections} detected
                </span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 block">Self-Heals / Latency</span>
                <span className="font-mono font-bold text-emerald-400 mt-1 block">
                  {bifrostStatus.healingCount} healed ({bifrostStatus.healLatencyMs}ms)
                </span>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  Active Canary: <strong className="text-white">{bifrostStatus.displayPath}</strong>
                </span>
                <span className="text-slate-400">
                  Verified: {new Date(bifrostStatus.lastVerifiedAt).toLocaleTimeString()}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400">
                <span>Expected SHA-256: {bifrostStatus.expectedSha256.slice(0, 32)}...</span>
                <span>Observed SHA-256: {bifrostStatus.currentSha256.slice(0, 32)}...</span>
              </div>
            </div>

            {bifrostStatus.lastAlertReason && (
              <div className="p-3 rounded-lg bg-amber-950/35 border border-amber-700/50 text-xs text-amber-100 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold block">
                    Latest Autonomous Self-Heal ({bifrostStatus.lastHealedAt ? new Date(bifrostStatus.lastHealedAt).toLocaleTimeString() : 'Active'})
                  </span>
                  <span className="text-amber-200/90">{bifrostStatus.lastAlertReason}</span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Host Telemetry & WAF Counters + Gemini 4 Hydrogen Quantum Triage */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400" />
            Runtime WAF, Rate Guard & Ledger Telemetry
          </h3>
          {overview && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block">Host Platform</span>
                  <span className="font-mono text-white mt-0.5 block">
                    {overview.host.hostname} ({overview.host.platform})
                  </span>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block">CPU Load / Memory</span>
                  <span className="font-mono text-cyan-300 mt-0.5 block">
                    {overview.host.loadAvg1m} ({overview.host.cpuCount}c) · {overview.host.memoryUsedPercent}% RAM
                  </span>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block">API Requests Inspected</span>
                  <span className="font-mono text-white mt-0.5 block">
                    {overview.securityCounters.totalRequestsChecked} checked · {overview.securityCounters.blockedRequests} blocked
                  </span>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block">Hash Chain Status</span>
                  <span
                    className={`font-mono font-semibold mt-0.5 block ${
                      overview.telemetryChain.valid ? 'text-emerald-400' : 'text-rose-400'
                    }`}
                  >
                    {overview.telemetryChain.valid ? 'VERIFIED' : 'ALERT'} ({overview.telemetryChain.verifiedCount} sealed)
                  </span>
                </div>
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                Chain Head: {overview.telemetryChain.chainHeadHash}
              </div>
            </div>
          )}
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              AI Quantum-Stealth Forensic Triage ({aiModel})
            </h3>
            <Activity className="w-4 h-4 text-slate-500" />
          </div>

          <textarea
            rows={3}
            value={triageInput}
            onChange={(e) => setTriageInput(e.target.value)}
            placeholder="Describe a telemetry event, cipher suite, or stealth behavior to analyze..."
            className="w-full p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-hidden focus:border-cyan-500"
          />

          <div className="flex items-center justify-between gap-3">
            <span className="text-[11px] text-slate-400">
              Evaluates Harvest-Now-Decrypt-Later exposure, stealth evasion, and NIST controls.
            </span>
            <button
              type="button"
              onClick={handleRunAiTriage}
              disabled={isAnalyzing || !triageInput.trim()}
              className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer disabled:opacity-50 shrink-0"
            >
              <Cpu className={`w-3.5 h-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
              <span>{isAnalyzing ? 'Analyzing...' : 'Analyze with Gemini AI'}</span>
            </button>
          </div>

          {aiError && (
            <div className="p-3 rounded-lg bg-amber-950/40 border border-amber-800/50 text-xs text-amber-200 flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>{aiError}</span>
            </div>
          )}

          {aiResult && (
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-bold text-white">{aiResult.threatClassification}</span>
                <span className="font-mono font-bold text-cyan-300">
                  Risk Score: {aiResult.riskScore}/100
                </span>
              </div>
              <div>
                <span className="text-amber-400 font-semibold block mb-0.5">
                  Quantum HNDL Exposure
                </span>
                <p className="text-slate-300 leading-relaxed">{aiResult.quantumHndlExposure}</p>
              </div>
              <div>
                <span className="text-cyan-400 font-semibold block mb-0.5">
                  Stealth Evasion Assessment
                </span>
                <p className="text-slate-300 leading-relaxed">{aiResult.stealthEvasionAssessment}</p>
              </div>
              <div>
                <span className="text-emerald-400 font-semibold block mb-1">
                  Containment Playbook
                </span>
                <ul className="list-disc list-inside text-slate-300 space-y-1">
                  {aiResult.containmentPlaybook.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>
              <div className="pt-2 border-t border-slate-800 text-[11px] font-mono text-slate-400">
                MITRE: {aiResult.mitreTechniques.join(', ')} · NIST: {aiResult.nistControls.join(', ')}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
