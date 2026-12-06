import {
  AlertCircle,
  Brain,
  CheckCircle2,
  Cpu,
  Globe,
  ScanText,
  ShieldAlert,
  Slash,
} from 'lucide-react';
import type { ScamAnalysisResponse, SignalSourceLayer } from '../types/scam';

interface LayerSection {
  id: SignalSourceLayer;
  title: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
  scoreDisplay: string;
  pointsDisplay: string | null;
}

export function DetectionEvidenceViewer({ result }: { result: ScamAnalysisResponse }) {
  const { signalBreakdown, indicators, externalChecks } = result;
  const lc = signalBreakdown.layerContributions;

  const layers: LayerSection[] = [
    {
      id: 'rule',
      title: 'Deterministic Rule Engine',
      subtitle: 'Regex patterns, brand mismatch, dangerous extensions & urgency triggers',
      icon: ShieldAlert,
      scoreDisplay: `${signalBreakdown.ruleScore} / 100`,
      pointsDisplay: typeof lc?.ruleEngine === 'number' ? `+${lc.ruleEngine.toFixed(1)} pts` : null,
    },
    {
      id: 'ml',
      title: 'Naive Bayes ML Classifier',
      subtitle: 'Weighted lexical & structural probability tokens',
      icon: Cpu,
      scoreDisplay: `${(signalBreakdown.mlProbability * 100).toFixed(1)}% scam probability`,
      pointsDisplay: typeof lc?.mlClassifier === 'number' ? `+${lc.mlClassifier.toFixed(1)} pts` : null,
    },
    {
      id: 'ai_semantic',
      title: 'Gemini Semantic AI (Verified Quotes)',
      subtitle:
        signalBreakdown.rejectedAiIndicatorsCount && signalBreakdown.rejectedAiIndicatorsCount > 0
          ? `${signalBreakdown.verifiedAiIndicatorsCount ?? 0} verified · ${signalBreakdown.rejectedAiIndicatorsCount} ungrounded claim(s) filtered`
          : 'Contextual intent analysis grounded verbatim in submitted text',
      icon: Brain,
      scoreDisplay: `${signalBreakdown.aiSemanticScore} / 100`,
      pointsDisplay: typeof lc?.aiSemantic === 'number' ? `+${lc.aiSemantic.toFixed(1)} pts` : null,
    },
    {
      id: 'url_reputation',
      title: 'URL Sandbox & Reputation Layer',
      subtitle: 'SSRF-pinned inspection, typosquatting & external threat feeds',
      icon: Globe,
      scoreDisplay:
        signalBreakdown.urlReputationScore !== null
          ? `${signalBreakdown.urlReputationScore} / 100`
          : 'Not triggered',
      pointsDisplay:
        typeof (lc?.urlStructure ?? lc?.embeddedUrl ?? lc?.externalReputation) === 'number'
          ? `+${((lc?.urlStructure ?? 0) + (lc?.embeddedUrl ?? 0) + (lc?.externalReputation ?? 0)).toFixed(1)} pts`
          : null,
    },
  ];

  const ocrIndicators = indicators.filter((i) => i.sourceLayer === 'ocr');
  const unavailableProviders = externalChecks.results.filter(
    (r) => r.status === 'unavailable' || r.status === 'error'
  );
  const activeProviders = externalChecks.results.filter(
    (r) => r.status === 'clean' || r.status === 'flagged'
  );

  return (
    <section
      aria-label="Detection Evidence Viewer"
      className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <h3 className="text-base font-semibold text-slate-100">
            Detection Evidence Viewer
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Transparent attribution showing which analysis layer produced each finding and how many points it contributed.
          </p>
        </div>
        <div className="text-xs font-mono text-cyan-400">
          Confidence: {Math.round(result.confidence * 100)}% · Risk: {result.riskScore}/100
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {layers.map((layer) => {
          const Icon = layer.icon;
          const layerIndicators = indicators.filter((i) => i.sourceLayer === layer.id);
          return (
            <div
              key={layer.id}
              className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-3"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-100">{layer.title}</div>
                    <div className="text-xs text-slate-500 mt-0.5">{layer.subtitle}</div>
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-xs font-mono tabular-nums text-cyan-300">
                    {layer.scoreDisplay}
                  </div>
                  {layer.pointsDisplay && (
                    <div className="text-[11px] font-mono tabular-nums text-emerald-400">
                      {layer.pointsDisplay}
                    </div>
                  )}
                </div>
              </div>

              {layer.id === 'ml' &&
                Array.isArray(signalBreakdown.topMlTokens) &&
                signalBreakdown.topMlTokens.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-1 border-t border-slate-800/70">
                  {signalBreakdown.topMlTokens.slice(0, 6).map((tok) => (
                    <span
                      key={tok.token}
                      className="text-xs font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300"
                    >
                      {tok.token} ({tok.weight >= 0 ? '+' : ''}
                      {tok.weight.toFixed(2)})
                    </span>
                  ))}
                </div>
              )}

              {layerIndicators.length > 0 ? (
                <ul className="space-y-2 border-t border-slate-800/70 pt-2.5">
                  {layerIndicators.map((ind, idx) => (
                    <li key={idx} className="text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-200">{ind.name}</span>
                        <span className="font-mono text-slate-400 uppercase">
                          {typeof ind.contributionPoints === 'number'
                            ? `+${ind.contributionPoints.toFixed(1)} pts · `
                            : ''}
                          {ind.severity}
                        </span>
                      </div>
                      <div className="font-mono text-cyan-300/90 bg-[#050914] border border-slate-800 rounded px-2 py-1 break-all">
                        &ldquo;{ind.evidence}&rdquo;
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="text-xs text-slate-500 border-t border-slate-800/70 pt-2">
                  No explicit indicators emitted by this layer.
                </div>
              )}
            </div>
          );
        })}
      </div>

      {ocrIndicators.length > 0 && (
        <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
            <ScanText className="w-4 h-4 text-cyan-400" />
            OCR Extraction Signals ({ocrIndicators.length})
          </div>
          {ocrIndicators.map((ind, idx) => (
            <div key={idx} className="text-xs text-slate-300 font-mono">
              {ind.name}: &ldquo;{ind.evidence}&rdquo;
            </div>
          ))}
        </div>
      )}

      {/* External Reputation Providers: Active vs Unavailable */}
      <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-3">
        <div className="text-xs font-semibold text-slate-200">
          External Reputation & Unavailable Providers
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="space-y-1.5">
            <div className="text-slate-400 font-medium">Active Verdicts ({activeProviders.length})</div>
            {activeProviders.length === 0 ? (
              <div className="text-slate-500">No external reputation API verdicts recorded for this scan.</div>
            ) : (
              activeProviders.map((chk, idx) => (
                <div key={idx} className="flex items-start gap-2 text-slate-300">
                  {chk.status === 'flagged' ? (
                    <AlertCircle className="w-3.5 h-3.5 text-red-400 shrink-0 mt-0.5" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                  )}
                  <span>
                    <strong className="text-slate-200">{chk.provider}:</strong> {chk.detail}
                  </span>
                </div>
              ))
            )}
          </div>

          <div className="space-y-1.5">
            <div className="text-slate-400 font-medium">
              Unavailable / Unconfigured ({unavailableProviders.length})
            </div>
            {unavailableProviders.length === 0 ? (
              <div className="text-slate-500">All queried reputation feeds responded.</div>
            ) : (
              unavailableProviders.map((chk, idx) => (
                <div key={idx} className="flex items-start gap-2 text-slate-400">
                  <Slash className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    <strong className="text-slate-300">{chk.provider}:</strong> {chk.detail}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
