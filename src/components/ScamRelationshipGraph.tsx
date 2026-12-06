import { useMemo, useState } from 'react';
import { GitFork, Info } from 'lucide-react';
import type { PersistedScanRecord } from '../types/scam';

interface ClusterEdge {
  sourceScanId: string;
  targetScanId: string;
  reasonType: 'verified_domain' | 'category_similarity';
  label: string;
}

interface GraphNode {
  id: string;
  label: string;
  category: string;
  riskScore: number;
  riskLevel: PersistedScanRecord['riskLevel'];
  hostnames: string[];
}

function extractHostsFromPreview(text: string): string[] {
  const hosts = new Set<string>();
  const urlMatches = text.match(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi) || [];
  for (const m of urlMatches) {
    try {
      const u = new URL(m);
      hosts.add(u.hostname.toLowerCase());
    } catch {
      // Ignore malformed preview tokens
    }
  }
  const emailDomains = text.match(/@([a-z0-9.-]+\.[a-z]{2,})/gi) || [];
  for (const e of emailDomains) {
    hosts.add(e.slice(1).toLowerCase());
  }
  return Array.from(hosts);
}

export function ScamRelationshipGraph({ scans }: { scans: PersistedScanRecord[] }) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const { nodes, edges } = useMemo(() => {
    const recent = scans.slice(0, 12);
    const graphNodes: GraphNode[] = recent.map((s) => ({
      id: s.id,
      label: s.inputPreview.slice(0, 38) || s.scamCategory,
      category: s.scamCategory,
      riskScore: s.riskScore,
      riskLevel: s.riskLevel,
      hostnames: extractHostsFromPreview(`${s.inputPreview} ${s.explanationConcern}`),
    }));

    const graphEdges: ClusterEdge[] = [];
    for (let i = 0; i < graphNodes.length; i++) {
      for (let j = i + 1; j < graphNodes.length; j++) {
        const a = graphNodes[i];
        const b = graphNodes[j];
        const sharedHost = a.hostnames.find((h) => b.hostnames.includes(h));
        if (sharedHost) {
          graphEdges.push({
            sourceScanId: a.id,
            targetScanId: b.id,
            reasonType: 'verified_domain',
            label: `Verified shared domain/host: ${sharedHost}`,
          });
        } else if (
          a.category !== 'Safe Informational' &&
          a.category !== 'Low Risk / No Clear Scam Signature' &&
          a.category === b.category
        ) {
          graphEdges.push({
            sourceScanId: a.id,
            targetScanId: b.id,
            reasonType: 'category_similarity',
            label: `Category/pattern similarity only: ${a.category}`,
          });
        }
      }
    }

    return { nodes: graphNodes, edges: graphEdges };
  }, [scans]);

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0] || null;
  const relatedEdges = selectedNode
    ? edges.filter(
        (e) => e.sourceScanId === selectedNode.id || e.targetScanId === selectedNode.id
      )
    : [];

  return (
    <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <GitFork className="w-4 h-4 text-cyan-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Scam Relationship Graph (Your Vault Clusters)
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-[11px] font-mono">
          <span className="inline-flex items-center gap-1.5 text-cyan-300">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 inline-block" />
            Verified shared indicator/domain
          </span>
          <span className="inline-flex items-center gap-1.5 text-amber-300">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-400 inline-block" />
            Category/pattern similarity only
          </span>
        </div>
      </div>

      {nodes.length < 2 ? (
        <div className="bg-[#070C18] border border-slate-800 rounded-lg p-6 text-xs text-slate-400 flex items-center gap-2.5">
          <Info className="w-4 h-4 text-cyan-400 shrink-0" />
          Run at least two scans in your vault to inspect shared domain links and category clusters.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* Circular Node SVG Graph */}
          <div className="lg:col-span-7 bg-[#070C18] border border-slate-800 rounded-xl p-4">
            <svg
              viewBox="0 0 420 280"
              role="img"
              aria-label="Scam relationship cluster graph"
              className="w-full h-64"
            >
              {edges.map((edge, idx) => {
                const sIdx = nodes.findIndex((n) => n.id === edge.sourceScanId);
                const tIdx = nodes.findIndex((n) => n.id === edge.targetScanId);
                const angleA = (sIdx / nodes.length) * Math.PI * 2 - Math.PI / 2;
                const angleB = (tIdx / nodes.length) * Math.PI * 2 - Math.PI / 2;
                const x1 = 210 + Math.cos(angleA) * 95;
                const y1 = 140 + Math.sin(angleA) * 95;
                const x2 = 210 + Math.cos(angleB) * 95;
                const y2 = 140 + Math.sin(angleB) * 95;
                const isVerified = edge.reasonType === 'verified_domain';
                return (
                  <line
                    key={idx}
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={isVerified ? '#22d3ee' : '#f59e0b'}
                    strokeWidth={isVerified ? 2 : 1.2}
                    strokeDasharray={isVerified ? undefined : '4 3'}
                    strokeOpacity={0.7}
                  />
                );
              })}

              {nodes.map((node, idx) => {
                const angle = (idx / nodes.length) * Math.PI * 2 - Math.PI / 2;
                const cx = 210 + Math.cos(angle) * 95;
                const cy = 140 + Math.sin(angle) * 95;
                const isSelected = selectedNode?.id === node.id;
                const fill =
                  node.riskLevel === 'critical'
                    ? '#ef4444'
                    : node.riskLevel === 'high'
                      ? '#f97316'
                      : node.riskLevel === 'medium'
                        ? '#f59e0b'
                        : '#10b981';

                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <circle
                      cx={cx}
                      cy={cy}
                      r={isSelected ? 15 : 11}
                      fill={fill}
                      stroke={isSelected ? '#22d3ee' : '#0b1222'}
                      strokeWidth={isSelected ? 3 : 2}
                    />
                    <text
                      x={cx}
                      y={cy + 4}
                      textAnchor="middle"
                      fontSize="9"
                      fill="#050914"
                      fontWeight="700"
                    >
                      {node.riskScore}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Cluster Inspection Sidebar */}
          <div className="lg:col-span-5 space-y-3">
            {selectedNode && (
              <div className="bg-[#070C18] border border-slate-800 rounded-xl p-4 space-y-2.5 text-xs">
                <div className="font-semibold text-slate-100">{selectedNode.category}</div>
                <div className="font-mono text-slate-400 break-words">{selectedNode.label}</div>
                <div className="text-cyan-400 font-mono">
                  Risk {selectedNode.riskScore}/100 ({selectedNode.riskLevel})
                </div>

                {selectedNode.hostnames.length > 0 && (
                  <div className="text-[11px] font-mono text-slate-300">
                    Extracted hosts: {selectedNode.hostnames.join(', ')}
                  </div>
                )}

                <div className="border-t border-slate-800 pt-2.5 space-y-1.5">
                  <div className="text-[11px] font-semibold text-slate-400">
                    Connected Scans ({relatedEdges.length})
                  </div>
                  {relatedEdges.length === 0 ? (
                    <p className="text-slate-500">
                      No shared domain or matching high-risk category in your recent scans.
                    </p>
                  ) : (
                    <ul className="space-y-1.5">
                      {relatedEdges.slice(0, 5).map((edge, idx) => (
                        <li
                          key={idx}
                          className={
                            edge.reasonType === 'verified_domain'
                              ? 'text-cyan-300'
                              : 'text-amber-300'
                          }
                        >
                          • {edge.label}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
