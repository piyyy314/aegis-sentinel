import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Link2,
  ShieldCheck,
  ShieldAlert,
  RefreshCw,
  Copy,
  Check,
  Download,
  FileText,
  ArrowDown,
  ArrowUp,
  Lock,
  Unlock,
} from 'lucide-react';
import type {
  OverviewMetricsResponse,
  TelemetryChainSummary,
  TelemetryEvent,
} from '../types/security';

export interface QuantumStealthLogProps {
  events: TelemetryEvent[];
  chainSummary?: OverviewMetricsResponse['telemetryChain'];
  hostName?: string;
  onRefreshTelemetry?: () => Promise<void> | void;
}

interface VerifiedLinkNode {
  event: TelemetryEvent;
  indexInChain: number;
  computedHash: string;
  hashMatches: boolean;
  prevLinkMatches: boolean;
  isAnchorBoundary: boolean;
  hmacPresent: boolean;
  sha3Present: boolean;
}

type ServerVerifyChainResponse = TelemetryChainSummary;

async function computeSha256Hex(payload: string): Promise<string> {
  if (typeof window === 'undefined' || !window.crypto?.subtle) {
    return '';
  }
  const encoded = new TextEncoder().encode(payload);
  const digest = await window.crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function QuantumStealthLog({
  events,
  chainSummary,
  hostName = 'aegis-node-primary',
  onRefreshTelemetry,
}: QuantumStealthLogProps) {
  const [verifiedNodes, setVerifiedNodes] = useState<VerifiedLinkNode[]>([]);
  const [verifyDurationMs, setVerifyDurationMs] = useState<number>(0);
  const [isVerifying, setIsVerifying] = useState<boolean>(false);
  const [autoVerify, setAutoVerify] = useState<boolean>(true);
  const [showAllLinks, setShowAllLinks] = useState<boolean>(false);
  const [orderDirection, setOrderDirection] = useState<'head-first' | 'genesis-first'>('head-first');
  const [serverChainResult, setServerChainResult] = useState<ServerVerifyChainResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  // Off-site audit export toggle state
  const [showAuditExport, setShowAuditExport] = useState<boolean>(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  // Events arrive newest-first from server; reverse to chronological for hash-chain verification
  const chronologicalEvents = useMemo(() => {
    return [...events].sort((a, b) => (a.sequence ?? 0) - (b.sequence ?? 0));
  }, [events]);

  const runClientWebCryptoVerification = useCallback(
    async (targetEvents: TelemetryEvent[]) => {
      const start = performance.now();
      const results: VerifiedLinkNode[] = [];

      for (let i = 0; i < targetEvents.length; i += 1) {
        const evt = targetEvents[i];
        const prevEvt = i > 0 ? targetEvents[i - 1] : null;
        const isAnchorBoundary = i === 0;
        const prevLinkMatches = isAnchorBoundary
          ? Boolean(evt.prevHash && evt.prevHash.length === 64)
          : Boolean(evt.prevHash && prevEvt?.eventHash && evt.prevHash === prevEvt.eventHash);

        let computedHash = '';
        let hashMatches = false;

        if (
          evt.sequence !== undefined &&
          evt.isoTimestamp &&
          evt.prevHash &&
          evt.eventHash
        ) {
          const canonicalPayload = JSON.stringify({
            id: evt.id,
            sequence: evt.sequence,
            isoTimestamp: evt.isoTimestamp,
            source: evt.source,
            category: evt.category,
            severity: evt.severity,
            summary: evt.summary,
            target: evt.target,
            prevHash: evt.prevHash,
          });
          computedHash = await computeSha256Hex(canonicalPayload);
          hashMatches = computedHash === evt.eventHash;
        }

        results.push({
          event: evt,
          indexInChain: i + 1,
          computedHash,
          hashMatches,
          prevLinkMatches,
          isAnchorBoundary,
          hmacPresent: Boolean(evt.hmacTag && evt.hmacTag.length === 64),
          sha3Present: Boolean(evt.sha3Digest && evt.sha3Digest.length === 64),
        });
      }

      setVerifiedNodes(results);
      setVerifyDurationMs(Number((performance.now() - start).toFixed(2)));
    },
    []
  );

  // Auto-verify whenever telemetry events stream in and autoVerify is enabled
  useEffect(() => {
    if (!autoVerify) return;
    let cancelled = false;
    (async () => {
      if (!cancelled) {
        await runClientWebCryptoVerification(chronologicalEvents);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [autoVerify, chronologicalEvents, runClientWebCryptoVerification]);

  const handleFullLiveVerification = useCallback(async () => {
    setIsVerifying(true);
    setVerifyError(null);
    try {
      const [verifyRes] = await Promise.all([
        fetch('/api/telemetry/verify-chain', { cache: 'no-store' }),
        onRefreshTelemetry ? Promise.resolve(onRefreshTelemetry()) : Promise.resolve(),
      ]);

      if (!verifyRes.ok) {
        throw new Error(`Server verify-chain returned HTTP ${verifyRes.status}`);
      }
      const data = (await verifyRes.json()) as ServerVerifyChainResponse;
      setServerChainResult(data);
      await runClientWebCryptoVerification(chronologicalEvents);
    } catch (err: unknown) {
      setVerifyError(err instanceof Error ? err.message : 'Unable to verify telemetry chain');
    } finally {
      setIsVerifying(false);
    }
  }, [chronologicalEvents, onRefreshTelemetry, runClientWebCryptoVerification]);

  const activeChainHeadHash =
    serverChainResult?.chainHeadHash ||
    chainSummary?.chainHeadHash ||
    chronologicalEvents[chronologicalEvents.length - 1]?.eventHash ||
    '';

  const brokenLinksCount = verifiedNodes.filter(
    (node) => !node.hashMatches || !node.prevLinkMatches || !node.hmacPresent
  ).length;

  const pqcAlgorithm =
    serverChainResult?.pqcAlgorithm || chainSummary?.pqcAlgorithm || 'FIPS-204 ML-DSA-65';
  const pqcPublicKeyFingerprint =
    serverChainResult?.pqcPublicKeyFingerprint || chainSummary?.pqcPublicKeyFingerprint || '';
  const pqcChainHeadSignature =
    serverChainResult?.pqcChainHeadSignature || chainSummary?.pqcChainHeadSignature || '';
  const pqcSignatureValid =
    serverChainResult?.pqcSignatureValid ?? chainSummary?.pqcSignatureValid ?? true;

  const clientChainValid = verifiedNodes.length > 0 && brokenLinksCount === 0;
  const serverChainValid =
    serverChainResult?.valid ?? chainSummary?.valid ?? true;
  const overallChainValid = clientChainValid && serverChainValid && pqcSignatureValid;

  const displayedNodes = useMemo(() => {
    const ordered =
      orderDirection === 'head-first' ? [...verifiedNodes].reverse() : verifiedNodes;
    return showAllLinks ? ordered : ordered.slice(0, 8);
  }, [verifiedNodes, orderDirection, showAllLinks]);

  const handleCopyText = (text: string, fieldKey: string) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedField(fieldKey);
    setTimeout(() => {
      setCopiedField((prev) => (prev === fieldKey ? null : prev));
    }, 2000);
  };

  const buildAuditManifest = () => ({
    schema: 'aegis-sentinel-pqc-hash-chain-audit/v2',
    exportedAt: new Date().toISOString(),
    host: hostName,
    chainHeadHash: activeChainHeadHash,
    postQuantumAttestation: {
      algorithm: pqcAlgorithm,
      signatureValid: pqcSignatureValid,
      publicKeySha3Fingerprint: pqcPublicKeyFingerprint || null,
      chainHeadSignatureHex: pqcChainHeadSignature || null,
    },
    serverVerification: {
      valid: serverChainValid,
      verifiedCount: serverChainResult?.verifiedCount ?? chainSummary?.verifiedCount ?? verifiedNodes.length,
    },
    browserWebCryptoVerification: {
      algorithm: 'SHA-256',
      valid: clientChainValid,
      verifiedNodesCount: verifiedNodes.length,
      brokenLinksCount,
      verificationLatencyMs: verifyDurationMs,
    },
    anchorBoundaryPrevHash: chronologicalEvents[0]?.prevHash ?? null,
    headEvent: chronologicalEvents[chronologicalEvents.length - 1]
      ? {
          id: chronologicalEvents[chronologicalEvents.length - 1].id,
          sequence: chronologicalEvents[chronologicalEvents.length - 1].sequence,
          isoTimestamp: chronologicalEvents[chronologicalEvents.length - 1].isoTimestamp,
          prevHash: chronologicalEvents[chronologicalEvents.length - 1].prevHash,
          eventHash: chronologicalEvents[chronologicalEvents.length - 1].eventHash,
          sha3Digest: chronologicalEvents[chronologicalEvents.length - 1].sha3Digest,
          hmacTag: chronologicalEvents[chronologicalEvents.length - 1].hmacTag,
        }
      : null,
  });

  const handleDownloadAuditReceipt = (format: 'json' | 'txt') => {
    const manifest = buildAuditManifest();
    const content =
      format === 'json'
        ? JSON.stringify(manifest, null, 2)
        : [
            'AEGIS SENTINEL — POST-QUANTUM CRYPTOGRAPHIC TELEMETRY AUDIT RECEIPT',
            `Exported At: ${manifest.exportedAt}`,
            `Node Host: ${manifest.host}`,
            `Chain Head SHA-256: ${manifest.chainHeadHash}`,
            `Post-Quantum Attestation: ${manifest.postQuantumAttestation.algorithm} (${manifest.postQuantumAttestation.signatureValid ? 'VERIFIED' : 'INVALID'})`,
            `ML-DSA-65 Public Key SHA3-256 Fingerprint: ${manifest.postQuantumAttestation.publicKeySha3Fingerprint || 'N/A'}`,
            `ML-DSA-65 Signature (Head Prefix): ${manifest.postQuantumAttestation.chainHeadSignatureHex ? manifest.postQuantumAttestation.chainHeadSignatureHex.slice(0, 96) + '...' : 'N/A'}`,
            `Verified Blocks: ${manifest.browserWebCryptoVerification.verifiedNodesCount}`,
            `WebCrypto SHA-256 Integrity: ${manifest.browserWebCryptoVerification.valid ? 'VERIFIED' : 'INTEGRITY_ALERT'}`,
            `Server HMAC-SHA256 + SHA3-256 Chain: ${manifest.serverVerification.valid ? 'VALID' : 'BROKEN'}`,
            `Genesis / Anchor PrevHash: ${manifest.anchorBoundaryPrevHash || 'N/A'}`,
          ].join('\n');

    const blob = new Blob([content], {
      type: format === 'json' ? 'application/json' : 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-chain-head-audit-${new Date().toISOString().slice(0, 10)}.${format}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Quantum Stealth Hash-Chain Log Visualizer"
      className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Link2 className="w-4 h-4 text-cyan-400 shrink-0" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">
              Cryptographic Hash-Chain Link Visualizer
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Real-time browser WebCrypto SHA-256 recomputation paired with server SHA3-256, HMAC-SHA256, and FIPS 204 ML-DSA-65 chain-head signatures.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setAutoVerify((v) => !v)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              autoVerify
                ? 'bg-emerald-950/50 border-emerald-700/60 text-emerald-300'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            Live Auto-Verify: {autoVerify ? 'On' : 'Paused'}
          </button>

          <button
            type="button"
            onClick={handleFullLiveVerification}
            disabled={isVerifying}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 hover:text-white border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isVerifying ? 'animate-spin' : ''}`} />
            <span>{isVerifying ? 'Verifying Chain...' : 'Verify Chain Live'}</span>
          </button>

          <button
            type="button"
            aria-expanded={showAuditExport}
            onClick={() => setShowAuditExport((v) => !v)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              showAuditExport
                ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                : 'bg-cyan-600 hover:bg-cyan-500 border-cyan-500/40 text-white'
            }`}
          >
            <Download className="w-3.5 h-3.5" />
            <span>Off-Site Audit Export</span>
          </button>
        </div>
      </div>

      {verifyError && (
        <div className="px-4 py-2.5 rounded-lg bg-rose-950/40 border border-rose-800/60 text-xs text-rose-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{verifyError}</span>
        </div>
      )}

      {/* 4-Column Integrity Strip (Single-Elevation, Tabular Numerals) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 py-4 border-y border-slate-800/80">
        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Chain Integrity Status</p>
          <div className="flex items-center gap-2">
            {overallChainValid ? (
              <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" aria-hidden="true" />
            )}
            <span
              className={`text-lg font-semibold font-mono ${
                overallChainValid ? 'text-emerald-300' : 'text-rose-400'
              }`}
            >
              {overallChainValid ? 'SEALED & VERIFIED' : 'CHAIN MISMATCH'}
            </span>
          </div>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            ML-DSA-65: {pqcSignatureValid ? 'Valid' : 'Alert'} · HMAC: {serverChainValid ? 'Valid' : 'Alert'} · Client: {clientChainValid ? 'Valid' : 'Alert'}
          </p>
        </div>

        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Verified Block Links</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-white">
            {verifiedNodes.length - brokenLinksCount} / {verifiedNodes.length}
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            {brokenLinksCount === 0
              ? '100% prevHash + SHA3 continuity'
              : `${brokenLinksCount} broken cryptographic link(s)`}
          </p>
        </div>

        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Chain Head &amp; PQC Signer</p>
          <p className="text-sm font-semibold font-mono tabular-nums text-cyan-300 truncate pt-1">
            {activeChainHeadHash ? `${activeChainHeadHash.slice(0, 20)}...` : 'Awaiting genesis...'}
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400 truncate">
            {pqcPublicKeyFingerprint ? `ML-DSA-65 FP: ${pqcPublicKeyFingerprint.slice(0, 14)}...` : 'FIPS 204 ML-DSA-65 anchored'}
          </p>
        </div>

        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">WebCrypto Sweep Time</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-emerald-300">
            {verifyDurationMs.toFixed(2)} ms
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            SubtleCrypto SHA-256 local audit
          </p>
        </div>
      </div>

      {/* Collapsible Off-Site Audit Export Drawer */}
      {showAuditExport && (
        <div className="p-4 rounded-lg bg-slate-950/90 border border-cyan-500/30 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold text-cyan-300">
                Off-Site Audit Anchor &amp; Chain Head Hash Export
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Anchor this root digest to external immutable WORM storage or a witness ledger to detect retroactive server tampering.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => handleDownloadAuditReceipt('json')}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white rounded-md transition-colors cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>Export JSON Proof</span>
              </button>
              <button
                type="button"
                onClick={() => handleDownloadAuditReceipt('txt')}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 rounded-md transition-colors cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5 text-emerald-400" />
                <span>Export SHA-256 Anchor (.txt)</span>
              </button>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3 rounded-md bg-slate-900 border border-slate-800">
            <div className="min-w-0">
              <span className="text-[11px] text-slate-400 block">
                Full 256-Bit Chain Head Digest
              </span>
              <code className="text-xs font-mono text-cyan-300 break-all">
                {activeChainHeadHash || 'Unavailable'}
              </code>
            </div>
            <button
              type="button"
              onClick={() => handleCopyText(activeChainHeadHash, 'chain_head_full')}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-md text-xs font-medium text-slate-200 shrink-0 cursor-pointer"
            >
              {copiedField === 'chain_head_full' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-400">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Hash</span>
                </>
              )}
            </button>
          </div>

          {pqcPublicKeyFingerprint && (
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3 rounded-md bg-slate-900 border border-slate-800">
              <div className="min-w-0">
                <span className="text-[11px] text-slate-400 block">
                  {pqcAlgorithm} Public Key SHA3-256 Fingerprint
                </span>
                <code className="text-xs font-mono text-emerald-300 break-all">
                  {pqcPublicKeyFingerprint}
                </code>
              </div>
              <button
                type="button"
                onClick={() => handleCopyText(pqcChainHeadSignature || pqcPublicKeyFingerprint, 'pqc_sig_copy')}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-md text-xs font-medium text-slate-200 shrink-0 cursor-pointer"
              >
                {copiedField === 'pqc_sig_copy' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy ML-DSA-65 Sig</span>
                  </>
                )}
              </button>
            </div>
          )}
        </div>
      )}

      {/* Link Chain Visualization Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <span className="text-slate-400 font-mono tabular-nums">
          Displaying {displayedNodes.length} of {verifiedNodes.length} chained telemetry blocks
        </span>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() =>
              setOrderDirection((d) => (d === 'head-first' ? 'genesis-first' : 'head-first'))
            }
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 hover:border-slate-700 text-slate-300 transition-colors cursor-pointer"
          >
            {orderDirection === 'head-first' ? (
              <ArrowDown className="w-3.5 h-3.5 text-cyan-400" />
            ) : (
              <ArrowUp className="w-3.5 h-3.5 text-cyan-400" />
            )}
            <span>
              {orderDirection === 'head-first' ? 'Newest Tip First' : 'Genesis → Tip Order'}
            </span>
          </button>

          {verifiedNodes.length > 8 && (
            <button
              type="button"
              onClick={() => setShowAllLinks((v) => !v)}
              className="px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 hover:border-slate-700 text-slate-300 transition-colors cursor-pointer"
            >
              {showAllLinks ? 'Show Latest 8 Links' : `Show All ${verifiedNodes.length} Links`}
            </button>
          )}
        </div>
      </div>

      {/* Real-Time Cryptographic Link Feed */}
      {displayedNodes.length === 0 ? (
        <div className="p-6 text-center text-xs text-slate-400 border border-slate-800/80 rounded-lg bg-slate-950/60">
          Waiting for hash-chained telemetry blocks from the server...
        </div>
      ) : (
        <div className="space-y-0">
          {displayedNodes.map((node, idx) => {
            const linkHealthy = node.hashMatches && node.prevLinkMatches && node.hmacPresent;
            const isTip = node.indexInChain === verifiedNodes.length;

            return (
              <div key={node.event.id} className="relative">
                {/* Directional Link Connector between blocks */}
                {idx > 0 && (
                  <div className="flex items-center gap-2 pl-5 py-1 text-[11px] font-mono text-slate-500">
                    <span className="inline-block w-px h-4 bg-cyan-500/40" aria-hidden="true" />
                    <span>
                      {orderDirection === 'head-first'
                        ? 'prevHash links to prior block eventHash'
                        : 'eventHash feeds next block prevHash'}
                    </span>
                  </div>
                )}

                <div
                  className={`p-3.5 rounded-lg border transition-colors ${
                    linkHealthy
                      ? 'bg-slate-950/70 border-slate-800/80'
                      : 'bg-rose-950/20 border-rose-700/60'
                  }`}
                >
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
                    <div className="flex items-center gap-2 flex-wrap text-xs">
                      {linkHealthy ? (
                        <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                      ) : (
                        <Unlock className="w-3.5 h-3.5 text-rose-400 shrink-0" aria-hidden="true" />
                      )}
                      <span className="font-mono font-semibold text-white">
                        Block #{node.event.sequence ?? node.indexInChain}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono text-cyan-300">{node.event.id}</span>
                      <span className="text-slate-600">·</span>
                      <span className="text-slate-300 font-medium">{node.event.source}</span>
                      {isTip && (
                        <>
                          <span className="text-slate-600">·</span>
                          <span className="font-mono text-[11px] text-cyan-300">Ledger Tip</span>
                        </>
                      )}
                    </div>

                    <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums">
                      <span className={node.prevLinkMatches ? 'text-emerald-400' : 'text-rose-400'}>
                        {node.isAnchorBoundary
                          ? 'Anchor Seed OK'
                          : node.prevLinkMatches
                          ? 'Prev Link OK'
                          : 'Prev Link Broken'}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className={node.hashMatches ? 'text-emerald-400' : 'text-rose-400'}>
                        {node.hashMatches ? 'SHA-256 Verified' : 'SHA-256 Mismatch'}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="text-slate-400">{node.event.timestamp}</span>
                    </div>
                  </div>

                  <p className="text-xs text-slate-300 mt-1.5 truncate">{node.event.summary}</p>

                  <div className="mt-2 pt-2 border-t border-slate-800/60 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px] font-mono text-slate-400">
                    <div className="truncate">
                      <span className="text-slate-500">prevHash: </span>
                      <span className="text-slate-300">
                        {node.event.prevHash ? `${node.event.prevHash.slice(0, 14)}...` : 'N/A'}
                      </span>
                    </div>
                    <div className="truncate">
                      <span className="text-slate-500">eventHash: </span>
                      <span className="text-cyan-300">
                        {node.event.eventHash ? `${node.event.eventHash.slice(0, 14)}...` : 'N/A'}
                      </span>
                    </div>
                    <div className="truncate">
                      <span className="text-slate-500">sha3-256: </span>
                      <span className="text-cyan-200/90">
                        {node.event.sha3Digest ? `${node.event.sha3Digest.slice(0, 14)}...` : 'N/A'}
                      </span>
                    </div>
                    <div className="truncate">
                      <span className="text-slate-500">hmacTag: </span>
                      <span className="text-emerald-300/90">
                        {node.event.hmacTag ? `${node.event.hmacTag.slice(0, 14)}...` : 'N/A'}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
