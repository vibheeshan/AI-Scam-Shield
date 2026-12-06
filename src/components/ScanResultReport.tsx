import { useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  CheckSquare,
  Download,
  ExternalLink,
  Globe,
  Info,
  MessageSquarePlus,
  ShieldAlert,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { useAccessibility } from '../hooks/useAccessibility';
import type { RiskLevel, ScamAnalysisResponse } from '../types/scam';
import { RISK_LABELS_BY_LANG, RISK_META } from '../utils/i18n';
import { generateScanPdfReport } from '../utils/pdfReport';
import { DetectionEvidenceViewer } from './DetectionEvidenceViewer';
import { DetectionFeedbackPanel } from './DetectionFeedbackPanel';

function RiskIcon({ level, className }: { level: RiskLevel; className?: string }) {
  if (level === 'critical') return <AlertOctagon className={className} />;
  if (level === 'high') return <ShieldAlert className={className} />;
  if (level === 'medium') return <AlertTriangle className={className} />;
  return <ShieldCheck className={className} />;
}

/**
 * Highlights verbatim Scam DNA evidence substrings safely in React (zero raw HTML injection).
 */
function HighlightedScamDna({ text, evidences }: { text: string; evidences: string[] }) {
  const cleanTerms = Array.from(
    new Set(
      evidences
        .map((e) => e.trim())
        .filter((e) => e.length >= 3 && e.length <= 120)
    )
  ).slice(0, 12);

  if (!cleanTerms.length) {
    return <p className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap break-words">{text}</p>;
  }

  const escaped = cleanTerms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);

  return (
    <p className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap break-words">
      {parts.map((part, idx) => {
        const isMatch = cleanTerms.some((t) => t.toLowerCase() === part.toLowerCase());
        if (!isMatch) return <span key={idx}>{part}</span>;
        return (
          <mark
            key={idx}
            className="bg-red-500/20 text-red-200 border-b border-red-400/70 px-1 rounded-xs"
          >
            {part}
          </mark>
        );
      })}
    </p>
  );
}

export function ScanResultReport({
  result,
  savedScanId,
  onAskAssistant,
  onToggleRecommendation,
}: {
  result: ScamAnalysisResponse;
  savedScanId?: string | null;
  onAskAssistant?: (summaryContext: string) => void;
  onToggleRecommendation?: (index: number, nextCompleted: boolean) => void;
}) {
  const { a11y } = useAccessibility();
  const meta = RISK_META[result.riskLevel];
  const localizedRiskLabel = RISK_LABELS_BY_LANG[result.language]?.[result.riskLevel] || meta.label;
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({});

  useEffect(() => {
    setCheckedSteps({});
  }, [result.sanitizedHash, savedScanId]);

  const toggleStep = (idx: number) => {
    const next = !checkedSteps[idx];
    setCheckedSteps((prev) => ({ ...prev, [idx]: next }));
    onToggleRecommendation?.(idx, next);
  };

  const evidenceSnippets = result.indicators.map((i) => i.evidence);

  return (
    <div className="space-y-6">
      {a11y.simplifiedMode && (
        <div className="bg-[#0B1222] border border-cyan-500/50 rounded-xl p-6 space-y-3">
          <div className="text-xs font-mono text-cyan-400 uppercase">Easy-Read Plain Summary</div>
          <div className="text-lg font-semibold text-slate-100">
            {localizedRiskLabel} ({result.riskScore}/100) — {result.scamCategory}
          </div>
          <p className="text-base text-slate-200 leading-relaxed">
            {result.explainableBreakdown.whySuspicious}
          </p>
          <div className="border-t border-slate-800 pt-3 space-y-1.5">
            <div className="text-xs font-semibold text-emerald-400">Top Simple Steps:</div>
            <ul className="space-y-1 text-sm text-slate-200 list-disc pl-5">
              {result.recommendedActions.slice(0, 3).map((act, idx) => (
                <li key={idx}>{act}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* Primary Risk Assessment & TrustScore Header */}
      <div className={`bg-[#0B1222] border ${meta.borderColor} rounded-xl p-6`}>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Risk Score Block */}
          <div className="lg:col-span-5 space-y-4">
            <div className="flex items-center gap-3">
              <div className={`p-2.5 rounded-lg ${meta.surfaceBg} border ${meta.borderColor}`}>
                <RiskIcon level={result.riskLevel} className={`w-6 h-6 ${meta.textColor}`} />
              </div>
              <div>
                <div className="text-xs text-slate-400">
                  {result.inputType.toUpperCase()} · {result.scamCategory}
                </div>
                <div className={`text-lg font-semibold ${meta.textColor}`}>
                  {localizedRiskLabel} ({meta.range})
                </div>
              </div>
            </div>

            <div className="flex items-baseline gap-3">
              <span className={`text-5xl font-bold font-mono tabular-nums ${meta.textColor}`}>
                {result.riskScore}
              </span>
              <span className="text-sm text-slate-400 font-mono">/ 100 Risk Score</span>
            </div>

            <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
              <div
                className={`h-full ${meta.barColor} transition-all duration-300`}
                style={{ width: `${Math.max(4, result.riskScore)}%` }}
              />
            </div>

            <p className="text-sm text-slate-200 leading-relaxed">{result.summary}</p>
          </div>

          {/* TrustScore & Confidence Distinction */}
          <div className="lg:col-span-7 lg:border-l lg:border-slate-800/80 lg:pl-6 space-y-4">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <h3 className="text-sm font-semibold text-slate-200">
                TrustScore & Confidence Engine
              </h3>
              {savedScanId && (
                <span className="text-xs text-emerald-400 font-mono">
                  Saved to Vault · {savedScanId.slice(0, 18)}
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 border-t border-b border-slate-800/80 py-4">
              <div>
                <div className="text-xs text-slate-400">Model Confidence</div>
                <div className="text-xl font-semibold font-mono tabular-nums text-cyan-400 mt-1">
                  {Math.round(result.confidence * 100)}%
                </div>
                <div className="text-xs text-slate-500 mt-0.5">Inter-signal agreement</div>
              </div>
              <div>
                <div className="text-xs text-slate-400">Evidence Strength</div>
                <div className="text-xl font-semibold capitalize text-slate-100 mt-1">
                  {result.evidenceStrength}
                </div>
                <div className="text-xs text-slate-500 mt-0.5">
                  {result.indicators.length} verified indicator(s)
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">External Lookup</div>
                <div className="text-xl font-semibold text-slate-100 mt-1">
                  {result.externalChecks.performed ? 'Verified' : 'Local Only'}
                </div>
                <div className="text-xs text-slate-500 mt-0.5">
                  {result.externalChecks.performed ? 'Live API queried' : 'No external API verdict'}
                </div>
              </div>
            </div>

            {/* Signal Weights Breakdown */}
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Calibrated Signal Breakdown</span>
                {result.signalBreakdown.layerContributions?.safetyFloorBoost ? (
                  <span className="font-mono text-amber-300">
                    Safety floor boost: +{result.signalBreakdown.layerContributions.safetyFloorBoost} pts
                  </span>
                ) : null}
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-2.5">
                  <div className="text-slate-400">Rule Engine</div>
                  <div className="font-mono tabular-nums text-slate-100 font-semibold mt-0.5">
                    {result.signalBreakdown.ruleScore} / 100
                  </div>
                  {typeof result.signalBreakdown.layerContributions?.ruleEngine === 'number' && (
                    <div className="text-[11px] font-mono text-cyan-400 mt-0.5">
                      +{result.signalBreakdown.layerContributions.ruleEngine.toFixed(1)} pts
                    </div>
                  )}
                </div>
                <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-2.5">
                  <div className="text-slate-400">ML Classifier</div>
                  <div className="font-mono tabular-nums text-slate-100 font-semibold mt-0.5">
                    {(result.signalBreakdown.mlProbability * 100).toFixed(1)}%
                  </div>
                  {typeof result.signalBreakdown.layerContributions?.mlClassifier === 'number' && (
                    <div className="text-[11px] font-mono text-cyan-400 mt-0.5">
                      +{result.signalBreakdown.layerContributions.mlClassifier.toFixed(1)} pts
                    </div>
                  )}
                </div>
                <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-2.5">
                  <div className="text-slate-400">Gemini Semantic</div>
                  <div className="font-mono tabular-nums text-slate-100 font-semibold mt-0.5">
                    {result.signalBreakdown.aiSemanticScore} / 100
                  </div>
                  {typeof result.signalBreakdown.layerContributions?.aiSemantic === 'number' && (
                    <div className="text-[11px] font-mono text-cyan-400 mt-0.5">
                      +{result.signalBreakdown.layerContributions.aiSemantic.toFixed(1)} pts
                    </div>
                  )}
                </div>
                <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-2.5">
                  <div className="text-slate-400">URL / Reputation</div>
                  <div className="font-mono tabular-nums text-slate-100 font-semibold mt-0.5">
                    {result.signalBreakdown.urlReputationScore !== null
                      ? `${result.signalBreakdown.urlReputationScore} / 100`
                      : 'N/A'}
                  </div>
                  {typeof (
                    result.signalBreakdown.layerContributions?.urlStructure ??
                    result.signalBreakdown.layerContributions?.embeddedUrl
                  ) === 'number' && (
                    <div className="text-[11px] font-mono text-cyan-400 mt-0.5">
                      +
                      {(
                        (result.signalBreakdown.layerContributions?.urlStructure ?? 0) +
                        (result.signalBreakdown.layerContributions?.embeddedUrl ?? 0) +
                        (result.signalBreakdown.layerContributions?.externalReputation ?? 0)
                      ).toFixed(1)}{' '}
                      pts
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Extracted Text / Scam DNA Highlight */}
      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <h3 className="text-base font-semibold text-slate-100">
            Scam DNA — Highlighted Trigger Phrases
          </h3>
          <span className="text-xs text-slate-400 font-mono">
            SHA-256: {result.sanitizedHash.slice(0, 16)}...
          </span>
        </div>
        <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4">
          <HighlightedScamDna
            text={result.extractedText || result.sanitizedPreview}
            evidences={evidenceSnippets}
          />
        </div>
      </div>

      {/* 5-Point Explainable AI Analysis */}
      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <h3 className="text-base font-semibold text-slate-100">
            Explainable AI Assessment
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void generateScanPdfReport(result, { savedScanId })}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#070C18] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              Download PDF Report
            </button>
            {onAskAssistant && (
              <button
                type="button"
                onClick={() =>
                  onAskAssistant(
                    `Scan type: ${result.inputType}, Risk Score: ${result.riskScore}/100 (${result.riskLevel}), Category: ${result.scamCategory}. Summary: ${result.summary}`
                  )
                }
                className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
              >
                <MessageSquarePlus className="w-3.5 h-3.5" />
                Discuss in AI Assistant
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 border-t border-slate-800/80 pt-5">
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-cyan-400">01. What was detected?</div>
            <p className="text-sm text-slate-300 leading-relaxed">
              {result.explainableBreakdown.whatDetected}
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-cyan-400">02. Why does it look suspicious?</div>
            <p className="text-sm text-slate-300 leading-relaxed">
              {result.explainableBreakdown.whySuspicious}
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-cyan-400">03. Which parts caused concern?</div>
            <p className="text-sm text-slate-300 leading-relaxed">
              {result.explainableBreakdown.concerningParts}
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-cyan-400">04. What is the potential risk?</div>
            <p className="text-sm text-slate-300 leading-relaxed">
              {result.explainableBreakdown.potentialRisk}
            </p>
          </div>
          <div className="md:col-span-2 border-t border-slate-800/80 pt-4 space-y-1.5">
            <div className="text-xs font-semibold text-emerald-400">05. What should you do next?</div>
            <p className="text-sm text-slate-200 leading-relaxed">
              {result.explainableBreakdown.nextSteps}
            </p>
          </div>
        </div>
      </div>

      {/* Detected Indicators + Personal Safety Action Planner */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
          <h3 className="text-base font-semibold text-slate-100">
            Detected Indicators ({result.indicators.length})
          </h3>
          {result.indicators.length === 0 ? (
            <p className="text-sm text-slate-400">
              No explicit scam signatures triggered by rule or structural checks. Remain cautious and verify sender identity independently.
            </p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {result.indicators.map((ind, idx) => {
                const sevColor =
                  ind.severity === 'critical'
                    ? 'text-red-400'
                    : ind.severity === 'high'
                    ? 'text-orange-400'
                    : ind.severity === 'medium'
                    ? 'text-amber-400'
                    : 'text-slate-300';
                return (
                  <div key={idx} className="py-3.5 first:pt-0 last:pb-0 space-y-1.5">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="text-sm font-semibold text-slate-100">{ind.name}</span>
                      <span className={`text-xs font-mono ${sevColor}`}>
                        {typeof ind.contributionPoints === 'number'
                          ? `+${ind.contributionPoints.toFixed(1)} pts · `
                          : ''}
                        {ind.severity.toUpperCase()} ·{' '}
                        {ind.sourceLayer === 'ai_semantic'
                          ? 'AI interpretation (verified quote)'
                          : `Detected fact (${ind.sourceLayer})`}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-cyan-300 bg-[#070C18] border border-slate-800/80 rounded px-2.5 py-1.5 break-all">
                      Evidence: &ldquo;{ind.evidence}&rdquo;
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{ind.explanation}</p>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Personal Safety Action Planner */}
        <div className="lg:col-span-5 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              Personal Safety Action Planner
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Check off each protective step as you complete it.
            </p>
          </div>
          <div className="space-y-2.5">
            {result.recommendedActions.map((action, idx) => {
              const done = Boolean(checkedSteps[idx]);
              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() => toggleStep(idx)}
                  className={`w-full text-left flex items-start gap-3 p-3 rounded-lg border transition-colors cursor-pointer ${
                    done
                      ? 'bg-emerald-950/20 border-emerald-500/30 text-slate-300'
                      : 'bg-[#070C18] border-slate-800/80 hover:border-slate-700 text-slate-200'
                  }`}
                >
                  {done ? (
                    <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  ) : (
                    <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                  )}
                  <span className={`text-xs leading-relaxed ${done ? 'line-through text-slate-400' : ''}`}>
                    {action}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Phase 3 Forensics: Scam Pattern Families, Brand Impersonation, QR & Document Metadata */}
      {(result.signalBreakdown.matchedPatternFamilies?.length ||
        result.signalBreakdown.brandImpersonations?.length ||
        result.qrDetails ||
        result.documentDetails) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {result.signalBreakdown.matchedPatternFamilies &&
            result.signalBreakdown.matchedPatternFamilies.length > 0 && (
              <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
                <h3 className="text-sm font-semibold text-slate-100">
                  Scam Pattern Families Matched ({result.signalBreakdown.matchedPatternFamilies.length})
                </h3>
                <div className="divide-y divide-slate-800/80 border-t border-slate-800/80">
                  {result.signalBreakdown.matchedPatternFamilies.map((fam) => (
                    <div key={fam.id} className="py-2.5 space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-cyan-300">{fam.name}</span>
                        <span className="font-mono tabular-nums text-slate-400">
                          {Math.round(fam.confidence * 100)}% match
                        </span>
                      </div>
                      <p className="text-slate-400">{fam.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

          {result.signalBreakdown.brandImpersonations &&
            result.signalBreakdown.brandImpersonations.length > 0 && (
              <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
                <h3 className="text-sm font-semibold text-slate-100">
                  Brand & Authority Verification ({result.signalBreakdown.brandImpersonations.length})
                </h3>
                <div className="divide-y divide-slate-800/80 border-t border-slate-800/80">
                  {result.signalBreakdown.brandImpersonations.map((b, idx) => (
                    <div key={idx} className="py-2.5 space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100">{b.claimedBrand}</span>
                        <span
                          className={`font-mono uppercase ${
                            b.status === 'mismatch' || b.status === 'lookalike'
                              ? 'text-red-400'
                              : b.status === 'official_match'
                                ? 'text-emerald-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {b.status.replace('_', ' ')}
                        </span>
                      </div>
                      <p className="text-slate-400">{b.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

          {result.qrDetails && (
            <div className="bg-[#0B1222] border border-cyan-500/30 rounded-xl p-6 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-100">Decoded QR Payload</h3>
                <span className="text-xs font-mono text-cyan-300 uppercase">
                  {result.qrDetails.payloadType}
                </span>
              </div>
              <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3 text-xs font-mono text-slate-200 break-all">
                {result.qrDetails.decodedPayload}
              </div>
              {result.qrDetails.upiDetails && (
                <dl className="grid grid-cols-2 gap-2 text-xs font-mono">
                  <div>
                    <dt className="text-slate-500">UPI Payee</dt>
                    <dd className="text-slate-200 break-all">
                      {result.qrDetails.upiDetails.payeeAddress || 'N/A'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500">Amount</dt>
                    <dd className="text-amber-300">
                      {result.qrDetails.upiDetails.amount || 'Open / User-entered'}
                    </dd>
                  </div>
                </dl>
              )}
              <p className="text-[11px] text-emerald-300">{result.qrDetails.neverOpenedNotice}</p>
            </div>
          )}

          {result.documentDetails && (
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-100">Document & Invoice Forensics</h3>
                <span className="text-xs font-mono text-slate-400">
                  {result.documentDetails.extractionMethod}
                </span>
              </div>
              <div className="text-xs font-mono text-slate-400">
                File: {result.documentDetails.fileName} · {result.documentDetails.extractedLength} chars
              </div>
              {result.documentDetails.anomalies.length > 0 ? (
                <ul className="space-y-1.5 text-xs text-amber-200 list-disc pl-4">
                  {result.documentDetails.anomalies.map((anom, idx) => (
                    <li key={idx}>{anom}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-400">No invoice payment-rail anomalies flagged.</p>
              )}
            </div>
          )}
        </div>
      )}

      {/* URL Safe Sandbox Inspection & External Reputation */}
      {(result.urlInspection || result.externalChecks.results.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {result.urlInspection && (
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
              <div className="flex items-center gap-2 text-slate-100 font-semibold text-sm">
                <Globe className="w-4 h-4 text-cyan-400" />
                Safe URL Inspection Telemetry (Never Opened in Browser)
              </div>
              <dl className="grid grid-cols-2 gap-3 text-xs border-t border-slate-800/80 pt-3">
                <div>
                  <dt className="text-slate-400">Hostname</dt>
                  <dd className="font-mono text-slate-200 break-all mt-0.5">{result.urlInspection.hostname}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">HTTPS / Status</dt>
                  <dd className="font-mono text-slate-200 mt-0.5">
                    {result.urlInspection.isHttps ? 'HTTPS' : 'HTTP (Unencrypted)'} ·{' '}
                    {result.urlInspection.statusCode ?? 'No HTTP response'}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Resolved Public IPs</dt>
                  <dd className="font-mono text-slate-300 mt-0.5">
                    {result.urlInspection.resolvedIps.length > 0
                      ? result.urlInspection.resolvedIps.join(', ')
                      : 'Unavailable / Offline'}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Redirect Chain ({result.urlInspection.redirectChain.length} hop)</dt>
                  <dd className="font-mono text-slate-300 break-all mt-0.5">
                    {result.urlInspection.redirectChain.join(' -> ')}
                  </dd>
                </div>
              </dl>
            </div>
          )}

          <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2 text-slate-100 font-semibold text-sm">
                <ExternalLink className="w-4 h-4 text-cyan-400" />
                External Reputation Checks
              </div>
              <span className="text-[11px] font-mono text-amber-300">
                This is not official confirmation
              </span>
            </div>
            <div className="divide-y divide-slate-800/80 border-t border-slate-800/80">
              {result.externalChecks.results.map((chk, idx) => (
                <div key={idx} className="py-2.5 flex items-start justify-between gap-4 text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{chk.provider}</div>
                    <div className="text-slate-400 mt-0.5">{chk.detail}</div>
                  </div>
                  <span
                    className={`font-mono shrink-0 ${
                      chk.status === 'flagged'
                        ? 'text-red-400'
                        : chk.status === 'clean'
                        ? 'text-emerald-400'
                        : 'text-slate-400'
                    }`}
                  >
                    {chk.status === 'clean' && <CheckCircle2 className="w-3.5 h-3.5 inline mr-1" />}
                    {chk.status === 'flagged' && <AlertCircle className="w-3.5 h-3.5 inline mr-1" />}
                    {chk.status.toUpperCase()}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* What We Checked & Could Not Verify */}
      {result.verificationSummary && (
        <section
          aria-label="What We Checked and Could Not Verify"
          className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4"
        >
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <h3 className="text-base font-semibold text-slate-100">
              What We Checked & Could Not Verify
            </h3>
            <span className="text-xs font-mono text-slate-400">
              This is not official confirmation
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="bg-[#070C18] border border-emerald-500/20 rounded-lg p-4 space-y-2">
              <div className="font-semibold text-emerald-400">Checks Completed</div>
              <ul className="space-y-1.5 text-slate-300">
                {result.verificationSummary.checked.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div className="bg-[#070C18] border border-amber-500/20 rounded-lg p-4 space-y-2">
              <div className="font-semibold text-amber-300">Could Not Verify</div>
              <ul className="space-y-1.5 text-slate-300">
                {result.verificationSummary.couldNotVerify.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>
      )}

      {/* Layered Detection Evidence Viewer */}
      <DetectionEvidenceViewer result={result} />

      {/* Detection Accuracy Feedback */}
      <DetectionFeedbackPanel result={result} />

      {/* Known Limitations & Safety Disclaimer */}
      <div className="bg-[#070C18] border border-slate-800/80 rounded-lg px-4 py-3.5 space-y-2 text-xs text-slate-400">
        <div className="flex items-start gap-2.5">
          <Info className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
          <span>{result.disclaimer}</span>
        </div>
        <div className="pl-6 text-[11px] text-slate-500 leading-relaxed">
          <strong className="text-slate-300">Known Limitations:</strong> Novel zero-day social engineering phrasing, image-only QR codes, and unlisted private phishing domains may evade automated patterns. Always confirm financial, KYC, or employment requests through official helpline numbers or verified websites.
        </div>
      </div>
    </div>
  );
}
