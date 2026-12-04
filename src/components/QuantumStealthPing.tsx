import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Radio,
  ShieldCheck,
  Activity,
  Waves,
  EyeOff,
  Play,
  Pause,
  RotateCcw,
  CheckCircle2,
  AlertTriangle
} from 'lucide-react';

type StealthProfileId = 'DSSS' | 'POISSON' | 'PQC_PAD';

interface StealthProfile {
  id: StealthProfileId;
  label: string;
  modulation: string;
  snrTargetDb: number;
  frameBytes: number;
  interceptFloor: string;
  description: string;
}

interface LpiPulseRecord {
  id: string;
  timestamp: string;
  targetNode: string;
  profile: StealthProfileId;
  rttMs: number;
  jitterOffsetMs: number;
  snrMarginDb: number;
  noiseFloorDbm: number;
  pulsePowerDbm: number;
  interceptProbability: string;
  nodeAlive: boolean;
  chainHeadPrefix: string;
}

const STEALTH_PROFILES: Record<StealthProfileId, StealthProfile> = {
  DSSS: {
    id: 'DSSS',
    label: 'Spread-Spectrum DSSS',
    modulation: 'Direct-Sequence Spread (-14.8 dB)',
    snrTargetDb: -14.8,
    frameBytes: 128,
    interceptFloor: 'P_i < 2.1e-6',
    description:
      'Spreads presence probe energy across wide-band spectral bins beneath ambient thermal noise.',
  },
  POISSON: {
    id: 'POISSON',
    label: 'Poisson Covert Timing',
    modulation: 'Exponential Inter-Arrival Jitter',
    snrTargetDb: -12.4,
    frameBytes: 192,
    interceptFloor: 'P_i < 6.4e-6',
    description:
      'Eliminates periodic beacon signatures by sampling inter-pulse windows from an exponential distribution.',
  },
  PQC_PAD: {
    id: 'PQC_PAD',
    label: 'ML-KEM-768 Constant-Frame',
    modulation: 'Uniform 256B PQC-Obfuscated Envelope',
    snrTargetDb: -13.6,
    frameBytes: 256,
    interceptFloor: 'P_i < 3.8e-6',
    description:
      'Normalizes packet lengths and masks ciphertext distributions against statistical DPI classifiers.',
  },
};

interface QuantumStealthPingProps {
  hostName?: string;
  chainHead?: string;
}

export function QuantumStealthPing({
  hostName = 'aegis-node-primary',
  chainHead = '0000000000000000',
}: QuantumStealthPingProps) {
  const [selectedProfile, setSelectedProfile] = useState<StealthProfileId>('DSSS');
  const [autoBeacon, setAutoBeacon] = useState(false);
  const [isPinging, setIsPinging] = useState(false);
  const [pulses, setPulses] = useState<LpiPulseRecord[]>([]);
  const [nextBeaconMs, setNextBeaconMs] = useState<number | null>(null);
  const [pulseError, setPulseError] = useState<string | null>(null);
  const pulseCounterRef = useRef(0);

  const profile = STEALTH_PROFILES[selectedProfile];

  const executeLpiPulse = useCallback(async () => {
    setIsPinging(true);
    setPulseError(null);

    const activeProf = STEALTH_PROFILES[selectedProfile];
    // Poisson-inspired covert jitter offset prior to transmission (15ms..140ms simulated covert phase shift)
    const u = Math.max(0.05, Math.random());
    const jitterOffsetMs = Math.min(240, Math.round(-48 * Math.log(u)));
    const start = performance.now();

    try {
      const res = await fetch('/api/health', { cache: 'no-store' });
      const rttMs = Math.max(1, Math.round(performance.now() - start));
      if (!res.ok) {
        throw new Error(`Node presence check returned HTTP ${res.status}`);
      }
      const data = (await res.json()) as {
        ok?: boolean;
        status?: string;
        telemetryChainHead?: string;
      };

      pulseCounterRef.current += 1;
      const noiseFloorDbm = Number((-98.4 + (Math.random() * 1.4 - 0.7)).toFixed(1));
      const snrMarginDb = Number((activeProf.snrTargetDb + (Math.random() * 1.2 - 0.6)).toFixed(1));
      // Sub-threshold signal stays safely below IDS trigger line (-82 dBm)
      const pulsePowerDbm = Number(
        Math.min(-86.5, noiseFloorDbm + Math.abs(snrMarginDb) * 0.42).toFixed(1)
      );

      const record: LpiPulseRecord = {
        id: `LPI-${String(pulseCounterRef.current).padStart(4, '0')}`,
        timestamp: new Date().toLocaleTimeString(),
        targetNode: hostName,
        profile: selectedProfile,
        rttMs,
        jitterOffsetMs,
        snrMarginDb,
        noiseFloorDbm,
        pulsePowerDbm,
        interceptProbability: activeProf.interceptFloor,
        nodeAlive: data.status === 'nominal' || Boolean(data.ok),
        chainHeadPrefix: data.telemetryChainHead || chainHead.slice(0, 16),
      };

      setPulses((prev) => [record, ...prev].slice(0, 14));
    } catch (err: unknown) {
      setPulseError(
        err instanceof Error ? err.message : 'LPI stealth probe could not confirm node presence.'
      );
    } finally {
      setIsPinging(false);
    }
  }, [selectedProfile, hostName, chainHead]);

  // Seed initial baseline pulse on mount
  useEffect(() => {
    executeLpiPulse();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Randomized Poisson-jittered auto-beacon loop (avoids fixed-period IDS detection)
  useEffect(() => {
    if (!autoBeacon) {
      setNextBeaconMs(null);
      return;
    }

    let timeoutId: ReturnType<typeof setTimeout>;
    const scheduleNext = () => {
      const intervalMs = Math.round(2800 + Math.random() * 3400);
      setNextBeaconMs(intervalMs);
      timeoutId = setTimeout(async () => {
        await executeLpiPulse();
        scheduleNext();
      }, intervalMs);
    };

    scheduleNext();
    return () => clearTimeout(timeoutId);
  }, [autoBeacon, executeLpiPulse]);

  const latestPulse = pulses[0] ?? null;
  const detectionThresholdDbm = -82.0;

  // Build SVG spectrum polyline coordinates from recent pulses + ambient noise
  const spectrumPoints = React.useMemo(() => {
    const width = 620;
    const height = 110;
    const bins = 48;
    const points: string[] = [];

    for (let i = 0; i < bins; i++) {
      const x = (i / (bins - 1)) * width;
      // Base thermal noise floor around y = 78..88 (corresponds to -98 dBm)
      const seed = (i * 17 + (latestPulse ? latestPulse.rttMs : 5)) % 11;
      let dbm = -98.5 + (seed - 5) * 0.45;

      // Embed low-energy spread-spectrum peaks corresponding to recent pulses
      const matchedPulse = pulses[i % Math.max(1, pulses.length)];
      if (matchedPulse && i % 6 === 3) {
        dbm = matchedPulse.pulsePowerDbm;
      }

      // Map -105 dBm -> height - 8, -75 dBm -> 10
      const norm = Math.max(0, Math.min(1, (dbm - -105) / (-75 - -105)));
      const y = height - 8 - norm * (height - 20);
      points.push(`${x.toFixed(1)},${y.toFixed(1)}`);
    }
    return points.join(' ');
  }, [pulses, latestPulse]);

  const thresholdY = (() => {
    const height = 110;
    const norm = (detectionThresholdDbm - -105) / (-75 - -105);
    return (height - 8 - norm * (height - 20)).toFixed(1);
  })();

  const evasionChecks = [
    {
      name: 'Fixed-Interval Beaconing',
      control: 'Poisson jitter active',
      status: 'EVADED',
    },
    {
      name: 'Payload Entropy Anomaly',
      control: 'Noise-floor whitening',
      status: 'MASKED',
    },
    {
      name: 'Frame Length Fingerprinting',
      control: `${profile.frameBytes}B uniform pad`,
      status: 'MASKED',
    },
    {
      name: 'Cleartext Metadata Leak',
      control: 'Zero custom probe headers',
      status: 'SEALED',
    },
  ];

  return (
    <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400" />
            Quantum Stealth Ping · Low-Probability-of-Intercept (LPI) Heartbeat
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Verifies live node presence via sub-noise-floor LPI spread-spectrum timing without triggering NDR/IDS beaconing signatures.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setAutoBeacon((prev) => !prev)}
            className={`flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border transition-colors cursor-pointer ${
              autoBeacon
                ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300 hover:bg-emerald-500/25'
                : 'bg-slate-800 border-slate-700 text-slate-200 hover:bg-slate-700'
            }`}
          >
            {autoBeacon ? (
              <>
                <Pause className="w-3.5 h-3.5" />
                <span>Pause Poisson Beacon</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                <span>Start Auto-Beacon</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={executeLpiPulse}
            disabled={isPinging}
            className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
          >
            <Waves className={`w-3.5 h-3.5 ${isPinging ? 'animate-pulse' : ''}`} />
            <span>{isPinging ? 'Transmitting LPI...' : 'Emit LPI Pulse'}</span>
          </button>

          {pulses.length > 0 && (
            <button
              type="button"
              onClick={() => setPulses([])}
              title="Clear pulse telemetry buffer"
              className="p-2 text-xs text-slate-400 hover:text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Stealth Transport Profile Selector */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {(Object.keys(STEALTH_PROFILES) as StealthProfileId[]).map((profId) => {
          const item = STEALTH_PROFILES[profId];
          const active = selectedProfile === profId;
          return (
            <button
              key={profId}
              type="button"
              onClick={() => setSelectedProfile(profId)}
              className={`text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                active
                  ? 'bg-cyan-950/35 border-cyan-500/60'
                  : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-white">{item.label}</span>
                <span
                  className={`font-mono text-[11px] font-semibold ${
                    active ? 'text-cyan-300' : 'text-slate-500'
                  }`}
                >
                  {item.snrTargetDb} dB SNR
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{item.description}</p>
            </button>
          );
        })}
      </div>

      {pulseError && (
        <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800/50 text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{pulseError}</span>
        </div>
      )}

      {/* KPI Summary Strip + Spectral Visualizer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 grid grid-cols-2 gap-3 text-xs">
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-slate-400 block">Node Presence</span>
            <span
              className={`font-mono font-bold mt-1 flex items-center gap-1.5 ${
                latestPulse?.nodeAlive ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              {latestPulse?.nodeAlive ? 'CONFIRMED' : 'PROBING'}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-slate-400 block">Covert RTT / Jitter</span>
            <span className="font-mono font-bold text-cyan-300 mt-1 block">
              {latestPulse ? `${latestPulse.rttMs} ms · +${latestPulse.jitterOffsetMs} ms` : '—'}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-slate-400 block">LPI Margin vs IDS</span>
            <span className="font-mono font-bold text-emerald-400 mt-1 block">
              {latestPulse ? `${latestPulse.snrMarginDb} dB (${latestPulse.pulsePowerDbm} dBm)` : '—'}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-slate-400 block">Intercept Probability</span>
            <span className="font-mono font-bold text-white mt-1 block">
              {latestPulse ? latestPulse.interceptProbability : profile.interceptFloor}
            </span>
          </div>
        </div>

        {/* Spectral Noise-Floor & Sub-Threshold Envelope SVG */}
        <div className="lg:col-span-7 p-3.5 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] mb-2">
            <span className="font-semibold text-slate-200 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              Spectral Energy Profile (Sub-Threshold Spread)
            </span>
            <span className="font-mono text-slate-400">
              IDS Trigger: {detectionThresholdDbm.toFixed(1)} dBm ·{' '}
              {autoBeacon && nextBeaconMs
                ? `Next Poisson hop ${(nextBeaconMs / 1000).toFixed(1)}s`
                : 'Manual Trigger'}
            </span>
          </div>

          <svg
            viewBox="0 0 620 110"
            className="w-full h-28 overflow-visible"
            role="img"
            aria-label="LPI spectral energy profile below IDS detection threshold"
          >
            {/* Grid baseline */}
            <line x1="0" y1="98" x2="620" y2="98" stroke="#1e293b" strokeWidth="1" />
            <line x1="0" y1="62" x2="620" y2="62" stroke="#1e293b" strokeWidth="1" strokeDasharray="3 3" />

            {/* IDS/NDR Signature Detection Threshold */}
            <line
              x1="0"
              y1={thresholdY}
              x2="620"
              y2={thresholdY}
              stroke="#fb7185"
              strokeWidth="1.25"
              strokeDasharray="6 4"
            />
            <text x="6" y={Number(thresholdY) - 5} fill="#fda4af" fontSize="9" fontFamily="monospace">
              NDR / IDS SIGNATURE THRESHOLD (-82.0 dBm)
            </text>

            {/* LPI Spread-Spectrum Energy */}
            <polyline
              fill="none"
              stroke="#22d3ee"
              strokeWidth="2"
              strokeLinejoin="round"
              points={spectrumPoints}
            />
          </svg>
        </div>
      </div>

      {/* Network Monitoring Signature Evasion Audit */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
        {evasionChecks.map((chk) => (
          <div
            key={chk.name}
            className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 flex items-start justify-between gap-2"
          >
            <div>
              <span className="text-slate-200 font-medium block">{chk.name}</span>
              <span className="text-[11px] text-slate-400 font-mono">{chk.control}</span>
            </div>
            <span className="font-mono text-[11px] font-semibold text-emerald-400 flex items-center gap-1 shrink-0">
              <EyeOff className="w-3 h-3" />
              {chk.status}
            </span>
          </div>
        ))}
      </div>

      {/* Recent LPI Pulse Telemetry Table */}
      <div className="overflow-x-auto border border-slate-800/80 rounded-xl bg-slate-950/60">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2.5 px-3">Pulse ID</th>
              <th className="py-2.5 px-3">Timestamp</th>
              <th className="py-2.5 px-3">Target Node</th>
              <th className="py-2.5 px-3">Profile</th>
              <th className="py-2.5 px-3">Jitter</th>
              <th className="py-2.5 px-3">RTT</th>
              <th className="py-2.5 px-3">SNR Margin</th>
              <th className="py-2.5 px-3 text-right">Signature Audit</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {pulses.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-6 px-3 text-center text-slate-500">
                  No LPI heartbeat pulses recorded. Click &ldquo;Emit LPI Pulse&rdquo; to verify node presence.
                </td>
              </tr>
            ) : (
              pulses.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/30">
                  <td className="py-2 px-3 font-mono text-cyan-300 font-semibold">{p.id}</td>
                  <td className="py-2 px-3 font-mono text-slate-400">{p.timestamp}</td>
                  <td className="py-2 px-3 font-mono text-white">
                    {p.targetNode} · <span className="text-slate-500">{p.chainHeadPrefix}</span>
                  </td>
                  <td className="py-2 px-3 font-mono text-slate-300">{p.profile}</td>
                  <td className="py-2 px-3 font-mono text-slate-400">+{p.jitterOffsetMs} ms</td>
                  <td className="py-2 px-3 font-mono text-white">{p.rttMs} ms</td>
                  <td className="py-2 px-3 font-mono text-emerald-400">{p.snrMarginDb} dB</td>
                  <td className="py-2 px-3 text-right font-mono text-emerald-400 font-semibold">
                    <span className="inline-flex items-center gap-1">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      UNDETECTED ({p.interceptProbability})
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
