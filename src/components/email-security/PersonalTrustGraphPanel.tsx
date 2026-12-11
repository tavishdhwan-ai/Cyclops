'use client';

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import Link from 'next/link';
import {
  Network,
  Play,
  Pause,
  RotateCcw,
  Trash2,
  Search,
  Lock,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  ArrowLeftRight,
  Mail,
  Globe,
  Building2,
  UserCheck,
  ShieldAlert,
} from 'lucide-react';

interface PtgConsent {
  id: string;
  isActive: boolean;
  grantedAt: number | null;
  withdrawnAt: number | null;
}

interface PtgGeneration {
  id: string;
  status: string;
  sourceMessageCount: number;
  nodeCount: number;
  edgeCount: number;
  expiresAt: number | null;
  builtAt: number | null;
  updatedAt: number | null;
}

interface PtgJob {
  id: string;
  generationId: string;
  status: string;
  processedMessages: number;
  totalSourceMessages: number;
  errorCount: number;
  updatedAt: number | null;
}

interface PtgStatus {
  enabled: boolean;
  configured: boolean;
  configIssue: string | null;
  connected: boolean;
  allowlisted: boolean;
  allowlistReason?: string | null;
  ingestionConsentActive?: boolean;
  consent: PtgConsent | null;
  generation: PtgGeneration | null;
  job: PtgJob | null;
  sourceMetadataCount: number;
}

interface PtgNode {
  id: string;
  nodeType: 'ACCOUNT' | 'EMAIL_IDENTITY' | 'DOMAIN' | 'ORGANISATION';
  entityKeyId: string;
  label: string;
  value: string;
  resolutionMethod: string;
  resolutionEvidence: string;
  uncertaintyLevel: string;
  isPublicProvider: boolean;
  isMailingList: boolean;
  firstSeenAt: number | null;
  lastSeenAt: number | null;
  incomingCount: number;
  outgoingCount: number;
  uniqueThreadCount: number;
  activeDaysCount: number;
  spamCount: number;
  trashCount: number;
  spfPassCount: number;
  spfFailCount: number;
  spfUnknownCount: number;
  dkimPassCount: number;
  dkimFailCount: number;
  dkimUnknownCount: number;
  dmarcPassCount: number;
  dmarcFailCount: number;
  dmarcUnknownCount: number;
  replyToMismatchCount: number;
  bidirectional: boolean;
}

interface PtgEdge {
  id: string;
  sourceNodeId: string;
  targetNodeId: string;
  edgeType: string;
  resolutionMethod: string;
  resolutionEvidence: string;
  uncertaintyLevel: string;
  messageCount: number;
  incomingCount: number;
  outgoingCount: number;
  uniqueThreadCount: number;
  activeDaysCount: number;
  spamCount: number;
  bidirectional: boolean;
}

function formatTs(ts: number | null | undefined): string {
  if (!ts) return '—';
  try {
    return new Date(ts * 1000).toLocaleString();
  } catch {
    return '—';
  }
}

function nodeColor(type: PtgNode['nodeType']): string {
  switch (type) {
    case 'ACCOUNT':
      return '#10b981';
    case 'EMAIL_IDENTITY':
      return '#3b82f6';
    case 'DOMAIN':
      return '#f59e0b';
    case 'ORGANISATION':
      return '#8b5cf6';
    default:
      return '#71717a';
  }
}

export function PersonalTrustGraphPanel() {
  const [statusData, setStatusData] = useState<PtgStatus | null>(null);
  const [nodes, setNodes] = useState<PtgNode[]>([]);
  const [edges, setEdges] = useState<PtgEdge[]>([]);
  const [loading, setLoading] = useState(true);
  const [mutating, setMutating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [consentChecked, setConsentChecked] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [nodeTypeFilter, setNodeTypeFilter] = useState<string>('ALL');
  const [nodeLimit, setNodeLimit] = useState<number>(35);
  const [selectedNodeDetail, setSelectedNodeDetail] = useState<{
    node: PtgNode;
    edges: PtgEdge[];
    neighbors: PtgNode[];
  } | null>(null);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  const csrfHeaders = {
    'Content-Type': 'application/json',
    'x-cyclops-csrf': '1',
  };

  const fetchStatusAndGraph = useCallback(
    async (search = searchQuery, typeFilter = nodeTypeFilter, limit = nodeLimit) => {
      try {
        const res = await fetch('/api/integrations/gmail/trust-graph/status', {
          cache: 'no-store',
        });
        const data = await res.json();
        if (!res.ok) {
          setError(data.message || data.detail || 'Could not load Personal Trust Graph status.');
          return;
        }
        setStatusData(data);
        setError(null);

        if (data.enabled && data.generation?.status === 'ready') {
          const params = new URLSearchParams();
          params.set('limit', String(limit));
          if (search.trim()) params.set('search', search.trim());
          if (typeFilter !== 'ALL') params.set('nodeType', typeFilter);
          const gRes = await fetch(`/api/integrations/gmail/trust-graph/graph?${params.toString()}`, {
            cache: 'no-store',
          });
          if (gRes.ok) {
            const gData = await gRes.json();
            setNodes(gData.nodes || []);
            setEdges(gData.edges || []);
          }
        } else {
          setNodes([]);
          setEdges([]);
        }
      } catch {
        setError('Network error communicating with Personal Trust Graph service.');
      } finally {
        setLoading(false);
      }
    },
    [searchQuery, nodeTypeFilter, nodeLimit]
  );

  useEffect(() => {
    fetchStatusAndGraph();
  }, [fetchStatusAndGraph]);

  // Bounded step runner while job is queued/running
  useEffect(() => {
    const st = statusData?.job?.status;
    if (!statusData?.enabled || (st !== 'queued' && st !== 'running')) return;
    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const res = await fetch('/api/integrations/gmail/trust-graph/step', {
          method: 'POST',
          headers: csrfHeaders,
          body: JSON.stringify({}),
        });
        if (!cancelled && res.ok) {
          await fetchStatusAndGraph();
        }
      } catch {
        // Ignore transient poll errors; user can resume cleanly
      }
    }, 500);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [statusData?.job?.status, statusData?.job?.processedMessages, statusData?.enabled, fetchStatusAndGraph]);

  const handleAction = async (path: string, method: 'POST' | 'DELETE' = 'POST', body?: unknown) => {
    setMutating(true);
    setError(null);
    try {
      const res = await fetch(`/api/integrations/gmail/${path}`, {
        method,
        headers: csrfHeaders,
        body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.message || data.detail || 'Action could not be completed.');
      } else {
        setSelectedNodeDetail(null);
        setConfirmDeleteOpen(false);
        await fetchStatusAndGraph();
      }
    } catch {
      setError('Request failed. Please try again.');
    } finally {
      setMutating(false);
    }
  };

  const handleSelectNode = async (nodeId: string) => {
    try {
      const res = await fetch(`/api/integrations/gmail/trust-graph/node/${nodeId}`, {
        cache: 'no-store',
      });
      if (res.ok) {
        const data = await res.json();
        setSelectedNodeDetail(data);
      }
    } catch {
      // Keep UI responsive
    }
  };

  const stats = useMemo(() => {
    const emailNodes = nodes.filter((n) => n.nodeType === 'EMAIL_IDENTITY');
    const domainNodes = nodes.filter((n) => n.nodeType === 'DOMAIN');
    const acctNode = nodes.find((n) => n.nodeType === 'ACCOUNT');
    const twoWay = nodes.filter((n) => n.nodeType === 'EMAIL_IDENTITY' && n.bidirectional);
    const frequent = [...emailNodes]
      .sort((a, b) => b.incomingCount + b.outgoingCount - (a.incomingCount + a.outgoingCount))
      .slice(0, 6);
    const topDomains = [...domainNodes]
      .sort((a, b) => b.incomingCount + b.outgoingCount - (a.incomingCount + a.outgoingCount))
      .slice(0, 6);
    return {
      emailCount: emailNodes.length,
      domainCount: domainNodes.length,
      incomingTotal: acctNode?.incomingCount ?? 0,
      outgoingTotal: acctNode?.outgoingCount ?? 0,
      twoWay,
      frequent,
      topDomains,
    };
  }, [nodes]);

  // Deterministic radial SVG layout for up to 50 visible nodes
  const svgLayout = useMemo(() => {
    const width = 680;
    const height = 380;
    const cx = width / 2;
    const cy = height / 2;
    const pos = new Map<string, { x: number; y: number }>();
    const acct = nodes.find((n) => n.nodeType === 'ACCOUNT');
    if (acct) pos.set(acct.id, { x: cx, y: cy });
    const others = nodes.filter((n) => n.nodeType !== 'ACCOUNT');
    others.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, others.length);
      const radius = n.nodeType === 'DOMAIN' || n.nodeType === 'ORGANISATION' ? 150 : 95;
      pos.set(n.id, {
        x: cx + Math.cos(angle) * radius * 1.4,
        y: cy + Math.sin(angle) * radius * 0.95,
      });
    });
    return { width, height, pos };
  }, [nodes]);

  if (loading) {
    return (
      <div className="rounded-xl border border-border bg-card p-6 flex items-center gap-3 text-sm text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin" />
        <span>Loading Personal Trust Graph status...</span>
      </div>
    );
  }

  const job = statusData?.job;
  const gen = statusData?.generation;
  const consentActive = Boolean(statusData?.consent?.isActive && !statusData?.consent?.withdrawnAt);
  const progressPct =
    job && job.totalSourceMessages > 0
      ? Math.min(100, Math.round((job.processedMessages / job.totalSourceMessages) * 100))
      : 0;

  return (
    <div className="space-y-5">
      {/* Header Card */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-base font-bold text-foreground flex items-center gap-2">
              <Network className="h-4 w-4 text-emerald-500" />
              <span>Personal Trust Graph</span>
            </h2>
            <p className="text-xs text-muted-foreground">
              Evidence-based identity, domain, and communication graph derived strictly from your encrypted{' '}
              <code>gmail.metadata</code> records. No trust scores, ML, or external lookups.
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span className="px-2.5 py-1 rounded-md border border-border bg-muted/40 font-medium text-foreground">
              Status: {gen?.status === 'ready' ? 'Ready' : job?.status || 'Not built'}
            </span>
            {gen?.builtAt && (
              <span className="text-[11px] text-muted-foreground">Updated {formatTs(gen.builtAt)}</span>
            )}
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-600 dark:text-red-400 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {!statusData?.enabled ? (
          <div className="rounded-lg border border-border bg-muted/30 p-4 text-xs text-muted-foreground">
            Personal Trust Graph is currently disabled (<code>PERSONAL_TRUST_GRAPH_ENABLED=false</code>). Connect Gmail
            and complete metadata ingestion in{' '}
            <Link href="/settings" className="underline text-foreground font-medium">
              Settings → Connected Accounts
            </Link>
            .
          </div>
        ) : !statusData.connected ? (
          <div className="rounded-lg border border-border bg-muted/30 p-4 text-xs text-muted-foreground">
            Connect your Gmail account with <code>gmail.metadata</code> permissions in{' '}
            <Link href="/settings" className="underline text-foreground font-medium">
              Settings → Connected Accounts
            </Link>{' '}
            before building your Personal Trust Graph.
          </div>
        ) : !statusData.allowlisted ? (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-700 dark:text-amber-300">
            {statusData.allowlistReason || 'Personal Trust Graph is restricted to allowlisted developer pilot accounts.'}
          </div>
        ) : (
          <div className="space-y-4">
            {/* Explicit Graph Consent Disclosure */}
            <div className="rounded-lg border border-border bg-muted/20 p-4 space-y-2.5 text-xs text-muted-foreground">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-foreground flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-emerald-500" />
                  <span>Personal Trust Graph Processing Disclosure</span>
                </span>
                <Link href="/privacy" className="underline text-foreground font-medium text-[11px]">
                  Privacy Policy
                </Link>
              </div>
              <p>
                With your explicit confirmation, Cyclops transforms your {statusData.sourceMetadataCount} unexpired
                imported Gmail metadata records into private entities (account, email identities, domains, and
                verified organisations), directional relationships, and factual communication statistics (counts,
                threads, active days, and SPF/DKIM/DMARC header tallies). Derived graph data inherits your source
                records&apos; expiration deadlines and is never shared across users.
              </p>

              {!consentActive ? (
                <div className="pt-2 space-y-2.5 border-t border-border">
                  <label className="flex items-start gap-2 cursor-pointer text-foreground">
                    <input
                      type="checkbox"
                      checked={consentChecked}
                      onChange={(e) => setConsentChecked(e.target.checked)}
                      className="mt-0.5 rounded border-border"
                    />
                    <span>
                      I explicitly authorise Cyclops to build a private Personal Trust Graph from my imported Gmail
                      metadata for personalised email security.
                    </span>
                  </label>
                  <button
                    type="button"
                    disabled={!consentChecked || mutating}
                    onClick={() => handleAction('trust-graph/consent', 'POST', { accept: true })}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-foreground text-background text-xs font-semibold disabled:opacity-50 cursor-pointer"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>Save Graph Consent</span>
                  </button>
                </div>
              ) : (
                <div className="pt-2 flex flex-wrap items-center justify-between gap-2 border-t border-border">
                  <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                    Graph consent active ({statusData.sourceMetadataCount} source metadata records available)
                  </span>
                  <button
                    type="button"
                    disabled={mutating}
                    onClick={() => handleAction('trust-graph/consent', 'POST', { withdraw: true })}
                    className="text-xs font-semibold text-red-600 dark:text-red-400 hover:underline cursor-pointer"
                  >
                    Withdraw Graph Consent
                  </button>
                </div>
              )}
            </div>

            {/* Build / Pause / Resume / Delete Controls */}
            {consentActive && (
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={
                      mutating ||
                      statusData.sourceMetadataCount === 0 ||
                      job?.status === 'queued' ||
                      job?.status === 'running'
                    }
                    onClick={() => handleAction('trust-graph/start', 'POST', {})}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-foreground text-background text-xs font-semibold disabled:opacity-50 cursor-pointer"
                  >
                    <Play className="h-3.5 w-3.5" />
                    <span>Build Personal Trust Graph</span>
                  </button>

                  {(job?.status === 'queued' || job?.status === 'running') && (
                    <button
                      type="button"
                      disabled={mutating}
                      onClick={() => handleAction('trust-graph/pause', 'POST', {})}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border text-xs font-semibold text-foreground hover:bg-muted cursor-pointer"
                    >
                      <Pause className="h-3.5 w-3.5" />
                      <span>Pause</span>
                    </button>
                  )}

                  {job?.status === 'paused' && (
                    <button
                      type="button"
                      disabled={mutating}
                      onClick={() => handleAction('trust-graph/resume', 'POST', {})}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border text-xs font-semibold text-foreground hover:bg-muted cursor-pointer"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>Resume</span>
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  disabled={mutating || (!gen && !job)}
                  onClick={() => setConfirmDeleteOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-red-500/40 text-xs font-semibold text-red-600 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-50 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Delete Personal Trust Graph</span>
                </button>
              </div>
            )}

            {/* Progress Bar */}
            {job && (job.status === 'queued' || job.status === 'running' || job.status === 'paused') && (
              <div className="space-y-1.5">
                <div className="flex justify-between text-xs text-muted-foreground">
                  <span>
                    Building graph ({job.status}): {job.processedMessages} / {job.totalSourceMessages} messages
                  </span>
                  <span>{progressPct}%</span>
                </div>
                <div className="h-2 rounded-full bg-muted overflow-hidden">
                  <div
                    className="h-full bg-emerald-500 transition-all duration-300"
                    style={{ width: `${progressPct}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Delete Confirmation Modal */}
      {confirmDeleteOpen && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/5 p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="font-medium text-foreground">
            Delete all Personal Trust Graph nodes, relationships, and generations? Your imported Gmail metadata and
            OAuth connection will remain intact.
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setConfirmDeleteOpen(false)}
              className="px-3 py-1.5 rounded-lg border border-border text-foreground cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={mutating}
              onClick={() => handleAction('trust-graph/data', 'DELETE')}
              className="px-3 py-1.5 rounded-lg bg-red-600 text-white font-semibold cursor-pointer"
            >
              Confirm Delete Graph
            </button>
          </div>
        </div>
      )}

      {/* Graph Summary & Explorer (only when ready) */}
      {gen?.status === 'ready' && (
        <div className="space-y-5">
          {/* Summary Stats */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="rounded-xl border border-border bg-card p-3.5">
              <div className="text-[11px] text-muted-foreground">Total Entities</div>
              <div className="text-lg font-bold text-foreground">{gen.nodeCount}</div>
            </div>
            <div className="rounded-xl border border-border bg-card p-3.5">
              <div className="text-[11px] text-muted-foreground">Email Identities (View)</div>
              <div className="text-lg font-bold text-foreground">{stats.emailCount}</div>
            </div>
            <div className="rounded-xl border border-border bg-card p-3.5">
              <div className="text-[11px] text-muted-foreground">Domains (View)</div>
              <div className="text-lg font-bold text-foreground">{stats.domainCount}</div>
            </div>
            <div className="rounded-xl border border-border bg-card p-3.5">
              <div className="text-[11px] text-muted-foreground">Total Relationships</div>
              <div className="text-lg font-bold text-foreground">{gen.edgeCount}</div>
            </div>
            <div className="rounded-xl border border-border bg-card p-3.5">
              <div className="text-[11px] text-muted-foreground">In / Out Messages</div>
              <div className="text-lg font-bold text-foreground">
                {stats.incomingTotal} / {stats.outgoingTotal}
              </div>
            </div>
          </div>

          {/* Interactive Bounded SVG Visualisation + Entity Detail Panel */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 rounded-xl border border-border bg-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                  Interactive Neighbourhood ({nodes.length} nodes shown)
                </h3>
                <div className="flex items-center gap-3 text-[10px] text-muted-foreground">
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" /> Account
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-blue-500" /> Email
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-amber-500" /> Domain
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-violet-500" /> Org
                  </span>
                </div>
              </div>

              <svg
                viewBox={`0 0 ${svgLayout.width} ${svgLayout.height}`}
                className="w-full h-80 rounded-lg border border-border bg-background"
              >
                {edges.map((e) => {
                  const s = svgLayout.pos.get(e.sourceNodeId);
                  const t = svgLayout.pos.get(e.targetNodeId);
                  if (!s || !t) return null;
                  return (
                    <line
                      key={e.id}
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke="currentColor"
                      className="text-border"
                      strokeWidth={Math.min(3, 1 + Math.log10(Math.max(1, e.messageCount)))}
                      strokeOpacity={0.7}
                    />
                  );
                })}
                {nodes.map((n) => {
                  const p = svgLayout.pos.get(n.id);
                  if (!p) return null;
                  const selected = selectedNodeDetail?.node.id === n.id;
                  const r = n.nodeType === 'ACCOUNT' ? 14 : Math.min(12, 6 + Math.log2(1 + n.incomingCount + n.outgoingCount));
                  return (
                    <g
                      key={n.id}
                      onClick={() => handleSelectNode(n.id)}
                      className="cursor-pointer"
                    >
                      <circle
                        cx={p.x}
                        cy={p.y}
                        r={r}
                        fill={nodeColor(n.nodeType)}
                        stroke={selected ? '#ffffff' : 'transparent'}
                        strokeWidth={2}
                      />
                      <title>{`${n.label} (${n.nodeType}) — ${n.incomingCount} in / ${n.outgoingCount} out`}</title>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Individual Entity Detail Panel */}
            <div className="lg:col-span-5 rounded-xl border border-border bg-card p-4 space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Entity Detail Inspector
              </h3>
              {!selectedNodeDetail ? (
                <p className="text-xs text-muted-foreground py-8 text-center">
                  Select a node from the graph or entity directory to inspect factual communication statistics,
                  authentication header tallies, and resolution provenance.
                </p>
              ) : (
                <div className="space-y-3 text-xs">
                  <div>
                    <div className="font-bold text-foreground break-all">{selectedNodeDetail.node.label}</div>
                    <div className="text-[11px] text-muted-foreground">
                      {selectedNodeDetail.node.nodeType} • {selectedNodeDetail.node.resolutionEvidence} (
                      {selectedNodeDetail.node.resolutionMethod}) • uncertainty:{' '}
                      {selectedNodeDetail.node.uncertaintyLevel}
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div className="rounded bg-muted/40 p-2">
                      Incoming / Outgoing:{' '}
                      <strong>
                        {selectedNodeDetail.node.incomingCount} / {selectedNodeDetail.node.outgoingCount}
                      </strong>
                    </div>
                    <div className="rounded bg-muted/40 p-2">
                      Threads / Active Days:{' '}
                      <strong>
                        {selectedNodeDetail.node.uniqueThreadCount} / {selectedNodeDetail.node.activeDaysCount}
                      </strong>
                    </div>
                    <div className="rounded bg-muted/40 p-2">
                      Spam / Trash:{' '}
                      <strong>
                        {selectedNodeDetail.node.spamCount} / {selectedNodeDetail.node.trashCount}
                      </strong>
                    </div>
                    <div className="rounded bg-muted/40 p-2">
                      Reply-To Mismatches: <strong>{selectedNodeDetail.node.replyToMismatchCount}</strong>
                    </div>
                  </div>
                  <div className="rounded bg-muted/30 p-2.5 text-[11px] space-y-1">
                    <div className="font-semibold text-foreground">Header-Observed Auth Tallies (pass / fail / unknown)</div>
                    <div>SPF: {selectedNodeDetail.node.spfPassCount} / {selectedNodeDetail.node.spfFailCount} / {selectedNodeDetail.node.spfUnknownCount}</div>
                    <div>DKIM: {selectedNodeDetail.node.dkimPassCount} / {selectedNodeDetail.node.dkimFailCount} / {selectedNodeDetail.node.dkimUnknownCount}</div>
                    <div>DMARC: {selectedNodeDetail.node.dmarcPassCount} / {selectedNodeDetail.node.dmarcFailCount} / {selectedNodeDetail.node.dmarcUnknownCount}</div>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    First seen: {formatTs(selectedNodeDetail.node.firstSeenAt)} • Last seen:{' '}
                    {formatTs(selectedNodeDetail.node.lastSeenAt)}
                  </div>
                  <div className="space-y-1">
                    <div className="font-semibold text-foreground text-[11px]">
                      Connected Relationships ({selectedNodeDetail.edges.length})
                    </div>
                    <div className="max-h-28 overflow-y-auto space-y-1">
                      {selectedNodeDetail.edges.slice(0, 10).map((e) => (
                        <div key={e.id} className="text-[11px] flex justify-between border-b border-border/50 pb-1">
                          <span>{e.edgeType}</span>
                          <span className="text-muted-foreground">{e.messageCount} msgs</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Frequently Observed Senders, Domains & Two-Way Relationships */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-xl border border-border bg-card p-4 space-y-2">
              <h4 className="text-xs font-bold text-foreground flex items-center gap-1.5">
                <Mail className="h-3.5 w-3.5 text-blue-500" />
                <span>Frequently Observed Identities</span>
              </h4>
              <div className="space-y-1.5 text-xs">
                {stats.frequent.map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => handleSelectNode(n.id)}
                    className="w-full flex justify-between items-center text-left hover:bg-muted/50 rounded px-2 py-1 cursor-pointer"
                  >
                    <span className="truncate pr-2">{n.label}</span>
                    <span className="text-[11px] text-muted-foreground shrink-0">
                      {n.incomingCount + n.outgoingCount} msgs
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-border bg-card p-4 space-y-2">
              <h4 className="text-xs font-bold text-foreground flex items-center gap-1.5">
                <Globe className="h-3.5 w-3.5 text-amber-500" />
                <span>Frequently Observed Domains</span>
              </h4>
              <div className="space-y-1.5 text-xs">
                {stats.topDomains.map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => handleSelectNode(n.id)}
                    className="w-full flex justify-between items-center text-left hover:bg-muted/50 rounded px-2 py-1 cursor-pointer"
                  >
                    <span className="truncate pr-2">{n.label}</span>
                    <span className="text-[11px] text-muted-foreground shrink-0">
                      {n.incomingCount + n.outgoingCount} msgs
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-border bg-card p-4 space-y-2">
              <h4 className="text-xs font-bold text-foreground flex items-center gap-1.5">
                <ArrowLeftRight className="h-3.5 w-3.5 text-emerald-500" />
                <span>Two-Way Relationships ({stats.twoWay.length})</span>
              </h4>
              <div className="space-y-1.5 text-xs">
                {stats.twoWay.slice(0, 6).map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => handleSelectNode(n.id)}
                    className="w-full flex justify-between items-center text-left hover:bg-muted/50 rounded px-2 py-1 cursor-pointer"
                  >
                    <span className="truncate pr-2">{n.label}</span>
                    <span className="text-[11px] text-muted-foreground shrink-0">
                      {n.incomingCount}↓ / {n.outgoingCount}↑
                    </span>
                  </button>
                ))}
                {stats.twoWay.length === 0 && (
                  <p className="text-[11px] text-muted-foreground">No two-way relationships in current view.</p>
                )}
              </div>
            </div>
          </div>

          {/* Searchable Entity Directory */}
          <div className="rounded-xl border border-border bg-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Searchable Entity Directory
              </h3>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-2" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter email or domain..."
                    className="pl-8 pr-3 py-1.5 rounded-lg border border-border bg-background text-xs text-foreground"
                  />
                </div>
                <select
                  value={nodeTypeFilter}
                  onChange={(e) => setNodeTypeFilter(e.target.value)}
                  className="px-2.5 py-1.5 rounded-lg border border-border bg-background text-xs text-foreground"
                >
                  <option value="ALL">All Types</option>
                  <option value="EMAIL_IDENTITY">Email Identities</option>
                  <option value="DOMAIN">Domains</option>
                  <option value="ORGANISATION">Organisations</option>
                  <option value="ACCOUNT">Account</option>
                </select>
                {nodeLimit < 50 && (
                  <button
                    type="button"
                    onClick={() => setNodeLimit(50)}
                    className="px-2.5 py-1.5 rounded-lg border border-border text-xs text-foreground hover:bg-muted cursor-pointer"
                  >
                    Expand (50)
                  </button>
                )}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-[11px] text-muted-foreground border-b border-border">
                  <tr>
                    <th className="py-2 pr-3">Entity</th>
                    <th className="py-2 pr-3">Type</th>
                    <th className="py-2 pr-3">In / Out</th>
                    <th className="py-2 pr-3">Threads</th>
                    <th className="py-2 pr-3">Spam</th>
                    <th className="py-2">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {nodes.map((n) => (
                    <tr
                      key={n.id}
                      onClick={() => handleSelectNode(n.id)}
                      className="hover:bg-muted/40 cursor-pointer"
                    >
                      <td className="py-2 pr-3 font-medium text-foreground">{n.label}</td>
                      <td className="py-2 pr-3 text-muted-foreground">
                        <span className="inline-flex items-center gap-1">
                          {n.nodeType === 'ACCOUNT' && <UserCheck className="h-3 w-3 text-emerald-500" />}
                          {n.nodeType === 'EMAIL_IDENTITY' && <Mail className="h-3 w-3 text-blue-500" />}
                          {n.nodeType === 'DOMAIN' && <Globe className="h-3 w-3 text-amber-500" />}
                          {n.nodeType === 'ORGANISATION' && <Building2 className="h-3 w-3 text-violet-500" />}
                          {n.nodeType}
                        </span>
                      </td>
                      <td className="py-2 pr-3">
                        {n.incomingCount} / {n.outgoingCount}
                      </td>
                      <td className="py-2 pr-3">{n.uniqueThreadCount}</td>
                      <td className="py-2 pr-3">
                        {n.spamCount > 0 ? (
                          <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
                            <ShieldAlert className="h-3 w-3" />
                            {n.spamCount}
                          </span>
                        ) : (
                          0
                        )}
                      </td>
                      <td className="py-2 text-muted-foreground">{n.resolutionEvidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
