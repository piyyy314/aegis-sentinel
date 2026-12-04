import React, { useMemo, useState } from 'react';
import { Filter, RotateCcw, Target } from 'lucide-react';
import type { DetectionRule } from '../types/security';

// MITRE ATT&CK Enterprise v16 Matrix Reference Counts
const MITRE_ENTERPRISE_SUBTECHNIQUES_TOTAL = 437;
const MITRE_ENTERPRISE_TECHNIQUES_TOTAL = 202;

const KILL_CHAIN_ORDER: readonly string[] = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact',
];

const SUB_TECHNIQUE_PATTERN = /^T\d{4}\.\d{3}$/;
const PARENT_TECHNIQUE_PATTERN = /^T\d{4}$/;

export interface MitreCoverageDiagnosticProps {
  allRules: DetectionRule[];
  filteredRules: DetectionRule[];
  activeTacticFilter: string;
  activeSearchQuery: string;
  activeSeverityFilter: 'ALL' | 'Critical' | 'High' | 'Medium';
  onSelectTactic: (tactic: string) => void;
  onSelectMitreId: (mitreId: string) => void;
  onResetFilters: () => void;
}

interface SubTechniqueEntry {
  id: string;
  ruleCount: number;
  criticalCount: number;
  tactics: string[];
  sampleTechnique: string;
}

interface TacticBreakdown {
  tactic: string;
  ruleCount: number;
  subTechIds: string[];
  parentOnlyIds: string[];
  sharePct: number;
}

function analyzeRuleset(rules: DetectionRule[]) {
  const subTechMap = new Map<string, { ruleCount: number; criticalCount: number; tactics: Set<string>; sampleTechnique: string }>();
  const parentOnlyMap = new Map<string, number>();
  const uniqueFamilies = new Set<string>();
  const uniqueCves = new Set<string>();
  const tacticMap = new Map<string, { ruleCount: number; subTechIds: Set<string>; parentOnlyIds: Set<string> }>();
  let criticalCount = 0;

  for (const rule of rules) {
    const mitreId = rule.mitreId.trim().toUpperCase();
    const tactic = (rule.tactic || 'Unassigned').trim();
    if (rule.severity === 'Critical') {
      criticalCount += 1;
    }

    for (const cve of rule.cveRefs ?? []) {
      uniqueCves.add(cve);
    }

    let tacticEntry = tacticMap.get(tactic);
    if (!tacticEntry) {
      tacticEntry = {
        ruleCount: 0,
        subTechIds: new Set<string>(),
        parentOnlyIds: new Set<string>(),
      };
      tacticMap.set(tactic, tacticEntry);
    }
    tacticEntry.ruleCount += 1;

    if (SUB_TECHNIQUE_PATTERN.test(mitreId)) {
      const parentId = mitreId.split('.')[0];
      uniqueFamilies.add(parentId);
      tacticEntry.subTechIds.add(mitreId);

      const existing = subTechMap.get(mitreId);
      if (existing) {
        existing.ruleCount += 1;
        if (rule.severity === 'Critical') existing.criticalCount += 1;
        existing.tactics.add(tactic);
      } else {
        subTechMap.set(mitreId, {
          ruleCount: 1,
          criticalCount: rule.severity === 'Critical' ? 1 : 0,
          tactics: new Set([tactic]),
          sampleTechnique: rule.technique,
        });
      }
    } else if (PARENT_TECHNIQUE_PATTERN.test(mitreId)) {
      uniqueFamilies.add(mitreId);
      tacticEntry.parentOnlyIds.add(mitreId);
      parentOnlyMap.set(mitreId, (parentOnlyMap.get(mitreId) ?? 0) + 1);
    }
  }

  const subTechniques: SubTechniqueEntry[] = Array.from(subTechMap.entries())
    .map(([id, data]) => ({
      id,
      ruleCount: data.ruleCount,
      criticalCount: data.criticalCount,
      tactics: Array.from(data.tactics),
      sampleTechnique: data.sampleTechnique,
    }))
    .sort((a, b) => a.id.localeCompare(b.id));

  const parentOnlyTechniques = Array.from(parentOnlyMap.entries())
    .map(([id, ruleCount]) => ({ id, ruleCount }))
    .sort((a, b) => a.id.localeCompare(b.id));

  const totalSubTechCount = subTechniques.length;

  const tacticBreakdown: TacticBreakdown[] = Array.from(tacticMap.entries())
    .map(([tactic, data]) => ({
      tactic,
      ruleCount: data.ruleCount,
      subTechIds: Array.from(data.subTechIds).sort(),
      parentOnlyIds: Array.from(data.parentOnlyIds).sort(),
      sharePct:
        totalSubTechCount > 0
          ? Number(((data.subTechIds.size / totalSubTechCount) * 100).toFixed(1))
          : 0,
    }))
    .sort((a, b) => {
      const idxA = KILL_CHAIN_ORDER.indexOf(a.tactic);
      const idxB = KILL_CHAIN_ORDER.indexOf(b.tactic);
      if (idxA !== -1 && idxB !== -1) return idxA - idxB;
      if (idxA !== -1) return -1;
      if (idxB !== -1) return 1;
      return a.tactic.localeCompare(b.tactic);
    });

  const subTechniquePct = Number(
    ((totalSubTechCount / MITRE_ENTERPRISE_SUBTECHNIQUES_TOTAL) * 100).toFixed(2)
  );
  const familyPct = Number(
    ((uniqueFamilies.size / MITRE_ENTERPRISE_TECHNIQUES_TOTAL) * 100).toFixed(1)
  );
  const avgRulesPerSubTech =
    totalSubTechCount > 0
      ? Number(
          (
            subTechniques.reduce((acc, item) => acc + item.ruleCount, 0) / totalSubTechCount
          ).toFixed(1)
        )
      : 0;

  return {
    totalRules: rules.length,
    subTechniques,
    parentOnlyTechniques,
    subTechCount: totalSubTechCount,
    familyCount: uniqueFamilies.size,
    cveCount: uniqueCves.size,
    criticalCount,
    subTechniquePct,
    familyPct,
    avgRulesPerSubTech,
    tacticBreakdown,
  };
}

export const MitreCoverageDiagnostic: React.FC<MitreCoverageDiagnosticProps> = ({
  allRules,
  filteredRules,
  activeTacticFilter,
  activeSearchQuery,
  activeSeverityFilter,
  onSelectTactic,
  onSelectMitreId,
  onResetFilters,
}) => {
  const [scope, setScope] = useState<'loaded' | 'filtered'>('loaded');

  const loadedMetrics = useMemo(() => analyzeRuleset(allRules), [allRules]);
  const filteredMetrics = useMemo(() => analyzeRuleset(filteredRules), [filteredRules]);

  const hasActiveFilter =
    activeTacticFilter !== 'ALL' ||
    activeSeverityFilter !== 'ALL' ||
    activeSearchQuery.trim().length > 0;

  const activeMetrics = scope === 'filtered' && hasActiveFilter ? filteredMetrics : loadedMetrics;

  const activeFilterSharePct =
    loadedMetrics.subTechCount > 0
      ? Number(((filteredMetrics.subTechCount / loadedMetrics.subTechCount) * 100).toFixed(1))
      : 0;

  const normalizedQuery = activeSearchQuery.trim().toUpperCase();

  return (
    <section
      aria-label="MITRE ATT&CK Sub-Technique Coverage Diagnostic"
      className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Target className="w-4 h-4 text-cyan-400 shrink-0" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">
              MITRE ATT&amp;CK Sub-Technique Coverage Diagnostic
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Real-time telemetry coverage across {activeMetrics.totalRules} inspected Sigma rules benchmarked against the MITRE ATT&amp;CK Enterprise matrix ({MITRE_ENTERPRISE_SUBTECHNIQUES_TOTAL} sub-techniques · {MITRE_ENTERPRISE_TECHNIQUES_TOTAL} parent techniques).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Diagnostic calculation scope"
            className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg"
          >
            <button
              type="button"
              onClick={() => setScope('loaded')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                scope === 'loaded' || !hasActiveFilter
                  ? 'bg-slate-800 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Loaded Ruleset ({loadedMetrics.totalRules})
            </button>
            <button
              type="button"
              disabled={!hasActiveFilter}
              onClick={() => setScope('filtered')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                !hasActiveFilter
                  ? 'text-slate-600 cursor-not-allowed'
                  : scope === 'filtered'
                  ? 'bg-cyan-500/20 text-cyan-200 cursor-pointer'
                  : 'text-slate-400 hover:text-slate-200 cursor-pointer'
              }`}
            >
              <Filter className="w-3 h-3" aria-hidden="true" />
              Active Slice ({filteredMetrics.totalRules})
            </button>
          </div>

          {hasActiveFilter && (
            <button
              type="button"
              onClick={() => {
                setScope('loaded');
                onResetFilters();
              }}
              className="px-3 py-1.5 bg-slate-950 border border-slate-800 hover:border-slate-700 rounded-lg text-xs font-medium text-slate-300 hover:text-white transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" aria-hidden="true" />
              Reset Filters
            </button>
          )}
        </div>
      </div>

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 py-4 border-y border-slate-800/80">
        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Enterprise Sub-Techniques</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-cyan-300">
            {activeMetrics.subTechniquePct.toFixed(2)}%
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            {activeMetrics.subTechCount} / {MITRE_ENTERPRISE_SUBTECHNIQUES_TOTAL} covered
          </p>
        </div>

        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Parent Technique Reach</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-emerald-300">
            {activeMetrics.familyPct.toFixed(1)}%
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            {activeMetrics.familyCount} / {MITRE_ENTERPRISE_TECHNIQUES_TOTAL} technique families
          </p>
        </div>

        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Active Filter Coverage</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-white">
            {activeFilterSharePct.toFixed(1)}%
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            {filteredMetrics.subTechCount} of {loadedMetrics.subTechCount} loaded sub-techniques
          </p>
        </div>

        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400">Rule Depth &amp; CVE Grounding</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-amber-300">
            {activeMetrics.avgRulesPerSubTech.toFixed(1)}x
          </p>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            {activeMetrics.criticalCount} Critical · {activeMetrics.cveCount} CVE vectors
          </p>
        </div>
      </div>

      {/* Dual Progress Track */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="text-slate-300 font-medium">
            Matrix Coverage Progress ({scope === 'filtered' && hasActiveFilter ? 'Filtered Slice' : 'Full Loaded Ruleset'})
          </span>
          <span className="font-mono tabular-nums text-slate-400">
            Sub-techniques: <strong className="text-cyan-300">{activeMetrics.subTechniquePct.toFixed(2)}%</strong> · Parent families:{' '}
            <strong className="text-emerald-300">{activeMetrics.familyPct.toFixed(1)}%</strong>
          </span>
        </div>

        <div
          role="progressbar"
          aria-label="MITRE ATT&CK Enterprise Sub-Technique Coverage Percentage"
          aria-valuenow={activeMetrics.subTechniquePct}
          aria-valuemin={0}
          aria-valuemax={100}
          className="relative h-2.5 w-full bg-slate-950 rounded-md overflow-hidden border border-slate-800/80"
        >
          <div
            className="absolute inset-y-0 left-0 bg-emerald-500/25 transition-all duration-200"
            style={{ width: `${Math.min(100, Math.max(activeMetrics.familyPct, 1))}%` }}
          />
          <div
            className="relative h-full bg-cyan-400 transition-all duration-200"
            style={{ width: `${Math.min(100, Math.max(activeMetrics.subTechniquePct, 1))}%` }}
          />
        </div>
      </div>

      {/* Tactic Breakdown & Interactive Sub-Technique Index */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 pt-2 border-t border-slate-800/80">
        <div className="xl:col-span-6 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <h3 className="font-semibold text-slate-200">
              Sub-Technique Distribution by Tactic
            </h3>
            <span className="text-[11px] text-slate-400">Click tactic to filter rules</span>
          </div>

          {activeMetrics.tacticBreakdown.length === 0 ? (
            <p className="text-xs text-slate-400 py-4">
              No rules match the current filter criteria.
            </p>
          ) : (
            <div className="divide-y divide-slate-800/60">
              {activeMetrics.tacticBreakdown.map((item) => {
                const isSelected = activeTacticFilter === item.tactic;
                return (
                  <button
                    key={item.tactic}
                    type="button"
                    onClick={() => onSelectTactic(isSelected ? 'ALL' : item.tactic)}
                    className={`w-full py-2 px-2 text-left transition-colors rounded-md flex flex-col gap-1.5 cursor-pointer ${
                      isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3 text-xs">
                      <span className={`font-medium truncate ${isSelected ? 'text-cyan-300' : 'text-slate-200'}`}>
                        {item.tactic}
                      </span>
                      <span className="font-mono tabular-nums text-[11px] text-slate-400 whitespace-nowrap shrink-0">
                        {item.subTechIds.length} sub-tech · {item.parentOnlyIds.length} parent · {item.ruleCount} rules
                      </span>
                    </div>
                    <div className="h-1.5 w-full bg-slate-950 rounded-sm overflow-hidden">
                      <div
                        className={`h-full transition-all duration-200 ${
                          item.subTechIds.length > 0 ? 'bg-cyan-400/80' : 'bg-slate-700'
                        }`}
                        style={{
                          width: `${
                            item.subTechIds.length > 0
                              ? Math.max(6, Math.min(100, item.sharePct * 2.4))
                              : 3
                          }%`,
                        }}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="xl:col-span-6 space-y-4">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <h3 className="font-semibold text-slate-200">
                Covered Sub-Techniques ({activeMetrics.subTechCount})
              </h3>
              <span className="text-[11px] text-slate-400">Select ID to filter Sigma rules</span>
            </div>

            {activeMetrics.subTechniques.length === 0 ? (
              <p className="text-xs text-slate-400 py-2">
                No explicit Txxxx.yyy sub-techniques present in the active filter slice.
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {activeMetrics.subTechniques.map((sub) => {
                  const isActive = normalizedQuery === sub.id;
                  return (
                    <button
                      key={sub.id}
                      type="button"
                      title={`${sub.sampleTechnique} — ${sub.ruleCount} rules (${sub.tactics.join(', ')})`}
                      onClick={() => onSelectMitreId(isActive ? '' : sub.id)}
                      className={`px-2 py-1 rounded-md text-[11px] font-mono tabular-nums border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        isActive
                          ? 'bg-cyan-500/20 border-cyan-400 text-cyan-200'
                          : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-cyan-500/50 hover:text-cyan-200'
                      }`}
                    >
                      {sub.id} · {sub.ruleCount}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {activeMetrics.parentOnlyTechniques.length > 0 && (
            <div className="space-y-2 pt-3 border-t border-slate-800/80">
              <div className="flex items-center justify-between text-xs">
                <h3 className="font-semibold text-slate-300">
                  Parent-Level Technique Coverage ({activeMetrics.parentOnlyTechniques.length})
                </h3>
                <span className="text-[11px] text-slate-500 font-mono">
                  Broad technique mappings
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {activeMetrics.parentOnlyTechniques.map((parent) => {
                  const isActive = normalizedQuery === parent.id;
                  return (
                    <button
                      key={parent.id}
                      type="button"
                      onClick={() => onSelectMitreId(isActive ? '' : parent.id)}
                      className={`px-2 py-1 rounded-md text-[11px] font-mono tabular-nums border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        isActive
                          ? 'bg-emerald-500/20 border-emerald-400 text-emerald-200'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-emerald-500/50 hover:text-emerald-200'
                      }`}
                    >
                      {parent.id} · {parent.ruleCount}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
