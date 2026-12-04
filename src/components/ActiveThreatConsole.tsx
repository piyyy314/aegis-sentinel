import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import {
  Terminal,
  Search,
  ChevronRight,
  ChevronUp,
  ChevronDown,
  Play,
  Pause,
  Copy,
  Check,
  Trash2,
  Volume2,
  VolumeX,
  Flame,
  ShieldCheck,
  AlertTriangle
} from 'lucide-react';
import type { TelemetryEvent } from '../types/security';

export interface ActiveThreatConsoleProps {
  onEventStreamed?: (event: TelemetryEvent) => void;
  onInspectEvent?: (event: TelemetryEvent) => void;
  className?: string;
}

export function ActiveThreatConsole({
  onEventStreamed,
  onInspectEvent,
  className = '',
}: ActiveThreatConsoleProps) {
  const [isStreaming, setIsStreaming] = useState(true);
  const [isCollapsed, setIsCollapsed] = useState(false);
  const [typingSpeed, setTypingSpeed] = useState<'normal' | 'fast' | 'turbo'>('normal');
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [streamFilter, setStreamFilter] = useState<'all' | 'critical' | 'warning'>('all');
  const [autoScroll, setAutoScroll] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [copiedSuccess, setCopiedSuccess] = useState(false);
  const [hasAlertFlash, setHasAlertFlash] = useState(false);

  const [sseStatus, setSseStatus] = useState<'connecting' | 'connected' | 'reconnecting'>('connecting');
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [chainHead, setChainHead] = useState<string>('');
  const [isTriggeringDrill, setIsTriggeringDrill] = useState(false);

  const [streamHistory, setStreamHistory] = useState<TelemetryEvent[]>([]);
  const [pendingQueue, setPendingQueue] = useState<TelemetryEvent[]>([]);
  const [currentEvent, setCurrentEvent] = useState<TelemetryEvent>({
    id: 'EVT-INIT',
    timestamp: new Date().toLocaleTimeString('en-GB', { hour12: false }),
    source: 'AEGIS_SSE_BUS',
    category: 'Integrity',
    severity: 'nominal',
    summary: 'Connecting to live server-sent telemetry stream and SHA-256 hash chain',
    target: '/api/telemetry/stream',
    details: 'Establishing real-time EventSource pipe with server cryptographic audit ledger.',
  });

  const [displayedText, setDisplayedText] = useState('');
  const [isTyping, setIsTyping] = useState(true);

  const terminalBottomRef = useRef<HTMLDivElement>(null);
  const charIndexRef = useRef(0);
  const seenEventIdsRef = useRef<Set<string>>(new Set());

  const playAudioFeedback = useCallback(
    (isCritical = false) => {
      if (!soundEnabled) return;
      try {
        const AudioContextClass =
          window.AudioContext ||
          (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
        if (!AudioContextClass) return;
        const ctx = new AudioContextClass();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);

        if (isCritical) {
          osc.type = 'sawtooth';
          osc.frequency.setValueAtTime(880, ctx.currentTime);
          osc.frequency.exponentialRampToValueAtTime(440, ctx.currentTime + 0.12);
          gain.gain.setValueAtTime(0.04, ctx.currentTime);
          gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.12);
          osc.start();
          osc.stop(ctx.currentTime + 0.12);
          setTimeout(() => ctx.close().catch(() => undefined), 180);
        } else {
          osc.type = 'sine';
          osc.frequency.setValueAtTime(750 + Math.random() * 150, ctx.currentTime);
          gain.gain.setValueAtTime(0.015, ctx.currentTime);
          gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.025);
          osc.start();
          osc.stop(ctx.currentTime + 0.025);
          setTimeout(() => ctx.close().catch(() => undefined), 80);
        }
      } catch {
        // Ignore browser audio autoplay restrictions
      }
    },
    [soundEnabled]
  );

  // Connect to real backend Server-Sent Events (/api/telemetry/stream)
  useEffect(() => {
    const source = new EventSource('/api/telemetry/stream');

    source.onopen = () => {
      setSseStatus('connected');
    };

    source.addEventListener('snapshot', (e) => {
      try {
        const data = JSON.parse((e as MessageEvent).data) as {
          events: TelemetryEvent[];
          chain?: { valid: boolean; chainHeadHash: string };
        };
        if (data.chain) {
          setChainValid(data.chain.valid);
          setChainHead(data.chain.chainHeadHash || '');
        }
        if (Array.isArray(data.events) && data.events.length > 0) {
          data.events.forEach((evt) => seenEventIdsRef.current.add(evt.id));
          const [latest, ...rest] = data.events;
          setStreamHistory(rest);
          charIndexRef.current = 0;
          setCurrentEvent(latest);
          setDisplayedText('');
          setIsTyping(true);
        }
      } catch (err) {
        console.warn('Failed to parse SSE snapshot:', err);
      }
    });

    source.addEventListener('telemetry', (e) => {
      try {
        const evt = JSON.parse((e as MessageEvent).data) as TelemetryEvent;
        if (seenEventIdsRef.current.has(evt.id)) return;
        seenEventIdsRef.current.add(evt.id);

        if (evt.eventHash) {
          setChainHead(evt.eventHash);
        }
        if (evt.severity === 'critical') {
          setHasAlertFlash(true);
          setTimeout(() => setHasAlertFlash(false), 1600);
        }
        setPendingQueue((prev) => [...prev.slice(-24), evt]);
      } catch (err) {
        console.warn('Failed to parse SSE telemetry event:', err);
      }
    });

    source.onerror = () => {
      setSseStatus('reconnecting');
    };

    return () => {
      source.close();
    };
  }, []);

  // Full formatted line for typewriter
  const fullTextToType = useMemo(() => {
    const mitre = currentEvent.mitreRef ? ` [${currentEvent.mitreRef}]` : '';
    return `[${currentEvent.timestamp}] [${currentEvent.severity.toUpperCase()}] [${currentEvent.source}] -> ${currentEvent.target}${mitre} :: ${currentEvent.summary}`;
  }, [currentEvent]);

  const charDelay = useMemo(() => {
    if (typingSpeed === 'turbo') return 4;
    if (typingSpeed === 'fast') return 10;
    return 20;
  }, [typingSpeed]);

  // Typewriter loop driven by real SSE events in pendingQueue
  useEffect(() => {
    if (!isStreaming) return;

    let timeoutId: ReturnType<typeof setTimeout>;

    if (isTyping) {
      if (charIndexRef.current < fullTextToType.length) {
        timeoutId = setTimeout(() => {
          charIndexRef.current += 1;
          setDisplayedText(fullTextToType.slice(0, charIndexRef.current));

          if (charIndexRef.current % 5 === 0) {
            playAudioFeedback(currentEvent.severity === 'critical');
          }
        }, charDelay);
      } else {
        setIsTyping(false);
        onEventStreamed?.(currentEvent);
      }
    } else if (pendingQueue.length > 0) {
      const pause = typingSpeed === 'turbo' ? 250 : typingSpeed === 'fast' ? 600 : 1000;
      timeoutId = setTimeout(() => {
        const [nextEvt, ...remaining] = pendingQueue;
        setPendingQueue(remaining);
        setStreamHistory((prev) => [currentEvent, ...prev.slice(0, 99)]);
        charIndexRef.current = 0;
        setCurrentEvent(nextEvt);
        setDisplayedText('');
        setIsTyping(true);
      }, pause);
    }

    return () => clearTimeout(timeoutId);
  }, [
    isStreaming,
    isTyping,
    fullTextToType,
    charDelay,
    currentEvent,
    pendingQueue,
    typingSpeed,
    onEventStreamed,
    playAudioFeedback,
  ]);

  // Auto-scroll terminal history
  useEffect(() => {
    if (autoScroll && !isCollapsed) {
      terminalBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [streamHistory, autoScroll, isCollapsed]);

  // Trigger real server-side defensive drill & hash-chain verification
  const handleTriggerDefensiveDrill = async () => {
    if (isTriggeringDrill) return;
    setIsTriggeringDrill(true);
    try {
      const drills = ['pqc-sidechannel', 'kerberos-rc4', 'process-injection'];
      const chosen = drills[Math.floor(Math.random() * drills.length)];
      const res = await fetch('/api/telemetry/drill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ drillType: chosen }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          chain?: { valid: boolean; chainHeadHash: string };
        };
        if (data.chain) {
          setChainValid(data.chain.valid);
          setChainHead(data.chain.chainHeadHash);
        }
        playAudioFeedback(true);
      }
    } catch (err) {
      console.warn('Drill dispatch failed:', err);
    } finally {
      setIsTriggeringDrill(false);
    }
  };

  const handleVerifyHashChain = async () => {
    try {
      const res = await fetch('/api/telemetry/verify-chain');
      if (res.ok) {
        const data = (await res.json()) as { valid: boolean; chainHeadHash: string };
        setChainValid(data.valid);
        setChainHead(data.chainHeadHash || '');
      }
    } catch {
      setChainValid(false);
    }
  };

  const filteredHistory = useMemo(() => {
    return streamHistory.filter((item) => {
      const matchesFilter =
        streamFilter === 'all'
          ? true
          : streamFilter === 'critical'
          ? item.severity === 'critical'
          : item.severity === 'critical' || item.severity === 'warning';

      const q = searchTerm.toLowerCase();
      const matchesSearch =
        q === '' ||
        item.summary.toLowerCase().includes(q) ||
        item.source.toLowerCase().includes(q) ||
        item.target.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q);

      return matchesFilter && matchesSearch;
    });
  }, [streamHistory, streamFilter, searchTerm]);

  const handleCopyLogs = () => {
    const textLines = [currentEvent, ...streamHistory].map(
      (e) =>
        `[${e.timestamp}] [${e.severity.toUpperCase()}] [${e.source}] Target: ${e.target} - ${e.summary} | Hash: ${
          e.eventHash ? e.eventHash.slice(0, 16) : 'N/A'
        }`
    );
    navigator.clipboard.writeText(textLines.join('\n'));
    setCopiedSuccess(true);
    setTimeout(() => setCopiedSuccess(false), 2000);
  };

  const handleClearBuffer = () => {
    setStreamHistory([]);
  };

  const criticalCount = streamHistory.filter((e) => e.severity === 'critical').length;
  const warningCount = streamHistory.filter((e) => e.severity === 'warning').length;
  const nominalCount = streamHistory.filter((e) => e.severity === 'nominal').length;

  const typingProgress =
    fullTextToType.length > 0 ? Math.min(100, (displayedText.length / fullTextToType.length) * 100) : 0;

  return (
    <aside
      aria-label="Active Threat Console"
      className={`border-t bg-slate-950/95 backdrop-blur-md transition-all duration-300 z-20 ${
        hasAlertFlash
          ? 'border-rose-500 shadow-[0_0_25px_rgba(244,63,94,0.35)]'
          : 'border-slate-800 shadow-xl'
      } ${className}`}
    >
      {/* Console Header Bar */}
      <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-900/60">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <span className="relative flex h-2.5 w-2.5">
              {isStreaming && sseStatus === 'connected' ? (
                <>
                  <span
                    className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                      hasAlertFlash ? 'bg-rose-400' : 'bg-emerald-400'
                    }`}
                  />
                  <span
                    className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
                      hasAlertFlash ? 'bg-rose-500' : 'bg-emerald-500'
                    }`}
                  />
                </>
              ) : (
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-500" />
              )}
            </span>
            <div className="flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              <span className="text-xs font-bold tracking-wider font-mono text-white">
                ACTIVE THREAT CONSOLE
              </span>
              <span className="text-[11px] font-mono text-slate-400 hidden sm:inline">
                {sseStatus === 'connected' ? 'Live SSE Bus' : 'Reconnecting'}
              </span>
            </div>
          </div>

          <div className="hidden sm:flex items-center gap-2 pl-2 border-l border-slate-800 text-[11px] font-mono text-slate-400">
            <button
              type="button"
              onClick={handleVerifyHashChain}
              title="Verify server SHA-256 & HMAC-SHA256 telemetry hash chain"
              className={`flex items-center gap-1 text-[11px] font-medium cursor-pointer ${
                chainValid ? 'text-emerald-400 hover:text-emerald-300' : 'text-rose-400'
              }`}
            >
              {chainValid ? <ShieldCheck className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
              <span>{chainValid ? 'Chain Verified' : 'Chain Alert'}</span>
              {chainHead && <span className="text-slate-500">({chainHead.slice(0, 8)})</span>}
            </button>
            <span className="text-slate-600">·</span>
            <span>Buf: {streamHistory.length}</span>
            <span className="hidden md:inline text-slate-500">
              ({criticalCount} Crit · {warningCount} Warn · {nominalCount} Nom)
            </span>
          </div>
        </div>

        {/* Right Controls */}
        <div className="flex items-center gap-1.5 sm:gap-2">
          <button
            type="button"
            onClick={handleTriggerDefensiveDrill}
            disabled={isTriggeringDrill}
            title="Dispatch an authenticated defensive test drill through the server hash-chained SSE bus"
            className="flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold text-rose-200 bg-rose-950/60 hover:bg-rose-900/80 border border-rose-500/40 rounded transition-colors cursor-pointer disabled:opacity-50"
          >
            <Flame className="w-3 h-3 text-rose-400" />
            <span className="hidden sm:inline">{isTriggeringDrill ? 'Dispatching...' : 'Run Defense Drill'}</span>
            <span className="sm:hidden">Drill</span>
          </button>

          <button
            type="button"
            onClick={() => setIsStreaming(!isStreaming)}
            title={isStreaming ? 'Pause typewriter display' : 'Resume live typewriter display'}
            className="flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded transition-colors cursor-pointer"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3 h-3 text-amber-400" />
                <span className="hidden md:inline">Pause</span>
              </>
            ) : (
              <>
                <Play className="w-3 h-3 text-emerald-400" />
                <span className="hidden md:inline">Resume</span>
              </>
            )}
          </button>

          <div className="hidden sm:flex items-center bg-slate-800/90 rounded border border-slate-700/60 p-0.5 text-[10px] font-mono">
            {(['normal', 'fast', 'turbo'] as const).map((spd) => (
              <button
                key={spd}
                type="button"
                onClick={() => setTypingSpeed(spd)}
                title={`Typewriter speed: ${spd}`}
                className={`px-1.5 py-0.5 rounded transition-colors cursor-pointer ${
                  typingSpeed === spd
                    ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {spd === 'normal' ? '1x' : spd === 'fast' ? '2x' : 'Max'}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => {
              const next = !soundEnabled;
              setSoundEnabled(next);
              if (next) playAudioFeedback(false);
            }}
            title={soundEnabled ? 'Mute terminal audio' : 'Enable terminal audio feedback'}
            className={`p-1.5 rounded transition-colors cursor-pointer ${
              soundEnabled
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800'
            }`}
          >
            {soundEnabled ? <Volume2 className="w-3.5 h-3.5" /> : <VolumeX className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={handleCopyLogs}
            title="Copy terminal stream logs to clipboard"
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded transition-colors cursor-pointer"
          >
            {copiedSuccess ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={handleClearBuffer}
            title="Clear local console buffer"
            className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-slate-800 rounded transition-colors cursor-pointer hidden md:block"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>

          <button
            type="button"
            onClick={() => setIsCollapsed(!isCollapsed)}
            title={isCollapsed ? 'Expand Active Threat Console' : 'Collapse to compact ticker'}
            className="flex items-center gap-1 p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded transition-colors cursor-pointer"
          >
            {isCollapsed ? <ChevronUp className="w-4 h-4 text-cyan-400" /> : <ChevronDown className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Live Typewriter Streaming Marquee Line */}
      <div className="px-4 py-3 bg-slate-950 font-mono text-xs border-b border-slate-900 relative">
        <div className="flex items-start gap-2.5">
          <div className="shrink-0 flex items-center gap-1 text-[11px] font-semibold text-slate-500 select-none pt-0.5">
            <span className="text-cyan-400">aegis@sentinel</span>
            <span>$</span>
          </div>

          <div className="flex-1 min-w-0 leading-relaxed break-all sm:break-normal">
            <span
              className={
                currentEvent.severity === 'critical'
                  ? 'text-rose-200 font-medium'
                  : currentEvent.severity === 'warning'
                  ? 'text-amber-200'
                  : 'text-slate-200'
              }
            >
              {displayedText.length > 0 ? displayedText : `[${currentEvent.timestamp}] Waiting for telemetry frame...`}
            </span>
            <span
              className={`inline-block w-2 h-3.5 ml-1 align-middle ${
                currentEvent.severity === 'critical'
                  ? 'bg-rose-400'
                  : currentEvent.severity === 'warning'
                  ? 'bg-amber-400'
                  : 'bg-cyan-400'
              } ${isTyping ? 'animate-pulse' : 'opacity-70'}`}
            />
          </div>
        </div>

        <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-slate-900">
          <div
            className={`h-full transition-all duration-75 ${
              currentEvent.severity === 'critical'
                ? 'bg-rose-500'
                : currentEvent.severity === 'warning'
                ? 'bg-amber-500'
                : 'bg-cyan-500'
            }`}
            style={{ width: `${typingProgress}%` }}
          />
        </div>
      </div>

      {/* Expanded Terminal Stream Buffer View */}
      {!isCollapsed && (
        <div className="bg-slate-950">
          <div className="px-4 py-1.5 flex flex-wrap items-center justify-between gap-2 border-b border-slate-900 bg-slate-900/40 text-[11px] font-mono">
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Filter:</span>
              <div className="flex items-center gap-1">
                {(['all', 'critical', 'warning'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setStreamFilter(lvl)}
                    className={`px-2 py-0.5 rounded capitalize transition-colors cursor-pointer ${
                      streamFilter === lvl
                        ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/30'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800'
                    }`}
                  >
                    {lvl === 'all' ? 'All Events' : lvl === 'critical' ? 'Critical Only' : 'Warning+'}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div className="relative">
                <Search className="w-3 h-3 text-slate-500 absolute left-2 top-1.5" />
                <input
                  type="text"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder="Filter stream logs..."
                  className="pl-6 pr-2 py-0.5 bg-slate-900 border border-slate-800 rounded text-[11px] text-white placeholder-slate-500 focus:outline-hidden focus:border-cyan-500 w-36 sm:w-48"
                />
              </div>

              <label className="flex items-center gap-1.5 text-slate-400 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                  className="rounded bg-slate-900 border-slate-800 text-cyan-500 focus:ring-0 w-3 h-3 cursor-pointer"
                />
                <span className="text-[10px]">Stick to Bottom</span>
              </label>
            </div>
          </div>

          <div className="max-h-48 overflow-y-auto p-3 font-mono text-[11px] space-y-1.5">
            {filteredHistory.length === 0 ? (
              <div className="py-6 text-center text-slate-400 italic">
                Awaiting incoming server-sent telemetry frames...
              </div>
            ) : (
              filteredHistory.map((item) => (
                <div
                  key={item.id}
                  onClick={() => onInspectEvent?.(item)}
                  className={`p-1.5 rounded transition-colors cursor-pointer group flex flex-col sm:flex-row sm:items-center justify-between gap-1 border ${
                    item.severity === 'critical'
                      ? 'bg-rose-950/20 hover:bg-rose-950/40 border-rose-900/40 text-rose-200'
                      : item.severity === 'warning'
                      ? 'bg-amber-950/20 hover:bg-amber-950/40 border-amber-900/40 text-amber-200'
                      : 'bg-slate-900/40 hover:bg-slate-900/80 border-slate-800/60 text-slate-300'
                  }`}
                >
                  <div className="flex items-start sm:items-center gap-2 min-w-0">
                    <span className="text-slate-400 shrink-0 font-medium">{item.timestamp}</span>
                    <span
                      className={`px-1.5 py-0.2 rounded text-[10px] font-bold shrink-0 ${
                        item.severity === 'critical'
                          ? 'bg-rose-950 text-rose-400 border border-rose-500/40'
                          : item.severity === 'warning'
                          ? 'bg-amber-950 text-amber-400 border border-amber-500/40'
                          : 'bg-emerald-950 text-emerald-400 border border-emerald-500/40'
                      }`}
                    >
                      {item.severity.toUpperCase()}
                    </span>
                    <span className="text-cyan-400 font-semibold shrink-0">[{item.source}]</span>
                    <span className="text-slate-400 truncate">
                      <span className="text-slate-200 font-medium">{item.target}</span>: {item.summary}
                    </span>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 sm:self-center text-[10px] text-slate-400">
                    {item.eventHash && (
                      <span className="hidden lg:inline font-mono text-slate-500">
                        #{item.eventHash.slice(0, 8)}
                      </span>
                    )}
                    <span className="text-cyan-400 group-hover:underline flex items-center gap-0.5">
                      <span>Inspect</span>
                      <ChevronRight className="w-3 h-3" />
                    </span>
                  </div>
                </div>
              ))
            )}
            <div ref={terminalBottomRef} />
          </div>
        </div>
      )}
    </aside>
  );
}
