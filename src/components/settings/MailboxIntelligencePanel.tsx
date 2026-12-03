'use client';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import Link from 'next/link';
import {
  Database,
  Play,
  Pause,
  RotateCcw,
  XCircle,
  Trash2,
  ShieldCheck,
  AlertTriangle,
  Loader2,
  Lock,
  CheckCircle2,
  Clock,
} from 'lucide-react';
import { Card } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { useDemoContext } from '../../context/DemoContext';

export interface IngestionConsentState {
  id: string;
  consentVersion: string;
  approvedScope: string;
  pilotTier: string;
  fullMailboxConfirmed: boolean;
  retentionDays: number;
  isActive: boolean;
  grantedAt: number | null;
  withdrawnAt: number | null;
}

export interface IngestionJobState {
  id: string;
  connectionId: string;
  status:
    | 'not_started'
    | 'queued'
    | 'running'
    | 'paused'
    | 'rate_limited'
    | 'reauth_required'
    | 'interrupted'
    | 'completed'
    | 'failed'
    | 'cancelled';
  pilotLimit: number;
  fullMailboxApproved: boolean;
  effectiveLimit: number | null;
  estimatedMailboxTotal: number | null;
  latestHistoryId: string | null;
  discoveryCompleted: boolean;
  uniqueDiscoveredCount: number;
  processedCount: number;
  skippedCount: number;
  failedCount: number;
  storageBytesUsed: number;
  retryAfterAt: number | null;
  lastCheckpointAt: number | null;
  lastErrorCode: string | null;
  lastErrorMessage: string | null;
  startedAt: number | null;
  completedAt: number | null;
  cancelledAt: number | null;
  updatedAt: number | null;
}

export interface GmailIngestionStatusPayload {
  enabled: boolean;
  configured: boolean;
  configIssue: string | null;
  allowlisted: boolean;
  allowlistReason: string | null;
  connected: boolean;
  connectionId?: string;
  gmailAddress?: string;
  consent: IngestionConsentState | null;
  job: IngestionJobState | null;
  storageBudgetBytes: number;
  retentionDays: number;
  pilotLimit: number;
}

interface MailboxIntelligencePanelProps {
  onReauthRequired?: () => void;
}

const CSRF_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json',
  'X-Cyclops-CSRF': '1',
};

function formatTs(ts: number | null | undefined): string {
  if (!ts) return 'Not yet recorded';
  try {
    return new Date(ts * 1000).toLocaleString();
  } catch {
    return 'Unknown';
  }
}

export const MailboxIntelligencePanel: React.FC<MailboxIntelligencePanelProps> = ({
  onReauthRequired,
}) => {
  const { showToast } = useDemoContext();

  const [ingStatus, setIngStatus] = useState<GmailIngestionStatusPayload | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [consentChecked, setConsentChecked] = useState(false);
  const [fullMailboxChecked, setFullMailboxChecked] = useState(false);
  const [isMutating, setIsMutating] = useState(false);
  const [isSteppingLoop, setIsSteppingLoop] = useState(false);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const loopRunningRef = useRef(false);
  const stopRequestedRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      stopRequestedRef.current = true;
    };
  }, []);

  const fetchIngestionStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/integrations/gmail/ingestion/status', {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });
      if (!res.ok) return;
      const data: GmailIngestionStatusPayload = await res.json();
      if (mountedRef.current) {
        setIngStatus(data);
        if (data.consent?.isActive) {
          setConsentChecked(true);
          setFullMailboxChecked(Boolean(data.consent.fullMailboxConfirmed));
        }
      }
    } catch {
      // Transient error handled gracefully
    } finally {
      if (mountedRef.current) setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchIngestionStatus();
  }, [fetchIngestionStatus]);

  const runControlledStepLoop = useCallback(async () => {
    if (loopRunningRef.current) return;
    loopRunningRef.current = true;
    stopRequestedRef.current = false;
    if (mountedRef.current) setIsSteppingLoop(true);

    try {
      while (mountedRef.current && !stopRequestedRef.current) {
        const res = await fetch('/api/integrations/gmail/ingestion/step', {
          method: 'POST',
          headers: CSRF_HEADERS,
          credentials: 'include',
          body: JSON.stringify({}),
        });

        const data = await res.json().catch(() => null);
        if (!res.ok) {
          const msg = data?.detail || data?.message || 'Mailbox analysis batch paused due to an error.';
          if (mountedRef.current) setActionError(msg);
          if (res.status === 401 || data?.reauthRequired) {
            onReauthRequired?.();
          }
          break;
        }

        if (mountedRef.current && data) {
          setIngStatus(data);
        }

        const st = data?.job?.status;
        if (!st || ['completed', 'paused', 'cancelled', 'failed', 'reauth_required'].includes(st)) {
          if (st === 'reauth_required') onReauthRequired?.();
          break;
        }

        if (st === 'rate_limited' || st === 'interrupted') {
          const retryAt = data?.job?.retryAfterAt;
          const waitMs =
            typeof retryAt === 'number'
              ? Math.min(10000, Math.max(1000, retryAt * 1000 - Date.now()))
              : 2500;
          await new Promise((r) => setTimeout(r, waitMs));
        } else {
          await new Promise((r) => setTimeout(r, 250));
        }
      }
    } catch {
      if (mountedRef.current) {
        setActionError('Temporary network interruption. Progress has been checkpointed and can be resumed.');
      }
    } finally {
      loopRunningRef.current = false;
      if (mountedRef.current) setIsSteppingLoop(false);
    }
  }, [onReauthRequired]);

  const handleGrantConsent = async () => {
    if (!consentChecked || isMutating) return;
    setIsMutating(true);
    setActionError(null);
    try {
      const res = await fetch('/api/integrations/gmail/ingestion/consent', {
        method: 'POST',
        headers: CSRF_HEADERS,
        credentials: 'include',
        body: JSON.stringify({
          accept: true,
          fullMailboxConfirmed: fullMailboxChecked,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionError(data.detail || data.message || 'Could not record consent.');
        return;
      }
      setIngStatus(data);
      showToast('Metadata analysis consent saved. Click Start Analysis when ready.', 'success');
    } finally {
      setIsMutating(false);
    }
  };

  const handleWithdrawConsent = async () => {
    if (isMutating) return;
    stopRequestedRef.current = true;
    setIsMutating(true);
    setActionError(null);
    try {
      const res = await fetch('/api/integrations/gmail/ingestion/consent', {
        method: 'POST',
        headers: CSRF_HEADERS,
        credentials: 'include',
        body: JSON.stringify({
          withdraw: true,
          deleteExistingData: true,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionError(data.detail || data.message || 'Could not withdraw consent.');
        return;
      }
      setIngStatus(data);
      setConsentChecked(false);
      showToast('Metadata analysis consent withdrawn and imported metadata deleted.', 'info');
    } finally {
      setIsMutating(false);
    }
  };

  const handleStartOrResume = async (endpoint: 'start' | 'resume') => {
    if (isMutating) return;
    setIsMutating(true);
    setActionError(null);
    try {
      const res = await fetch(`/api/integrations/gmail/ingestion/${endpoint}`, {
        method: 'POST',
        headers: CSRF_HEADERS,
        credentials: 'include',
        body: JSON.stringify(endpoint === 'start' ? { fullMailboxConfirmed: fullMailboxChecked } : {}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionError(data.detail || data.message || `Could not ${endpoint} analysis.`);
        return;
      }
      setIngStatus(data);
      runControlledStepLoop();
    } finally {
      setIsMutating(false);
    }
  };

  const handleControl = async (action: 'pause' | 'cancel') => {
    stopRequestedRef.current = true;
    setIsMutating(true);
    setActionError(null);
    try {
      const res = await fetch(`/api/integrations/gmail/ingestion/${action}`, {
        method: 'POST',
        headers: CSRF_HEADERS,
        credentials: 'include',
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setIngStatus(data);
        showToast(
          action === 'pause'
            ? 'Mailbox analysis paused at last checkpoint.'
            : 'Mailbox analysis cancelled.',
          'info'
        );
      }
    } finally {
      setIsMutating(false);
    }
  };

  const handleConfirmDeleteData = async () => {
    stopRequestedRef.current = true;
    setIsMutating(true);
    setActionError(null);
    try {
      const res = await fetch('/api/integrations/gmail/ingestion/data', {
        method: 'DELETE',
        headers: CSRF_HEADERS,
        credentials: 'include',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionError(data.detail || data.message || 'Could not delete imported metadata.');
        return;
      }
      setIngStatus(data);
      setShowDeleteModal(false);
      showToast('All imported Gmail metadata deleted. Gmail connection kept intact.', 'success');
    } finally {
      setIsMutating(false);
    }
  };

  if (isLoading) {
    return (
      <Card className="p-6">
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          <span>Loading Mailbox Intelligence status...</span>
        </div>
      </Card>
    );
  }

  if (!ingStatus || !ingStatus.connected) {
    return null;
  }

  const job = ingStatus.job;
  const consentActive = Boolean(ingStatus.consent?.isActive);
  const canExecute = ingStatus.enabled && ingStatus.configured && ingStatus.allowlisted;
  const jobStatus = job?.status || 'not_started';
  const isResumable = ['paused', 'rate_limited', 'interrupted', 'queued'].includes(jobStatus);

  return (
    <Card className="p-6 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="h-10 w-10 rounded-xl border border-border bg-muted/50 flex items-center justify-center shrink-0">
            <Database className="h-5 w-5 text-foreground" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-bold text-foreground">Mailbox Intelligence (Metadata Only)</h3>
              <Badge level={jobStatus === 'completed' ? 'safe' : jobStatus === 'reauth_required' || jobStatus === 'failed' ? 'critical' : 'neutral'}>
                {jobStatus.replace('_', ' ')}
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">
              Resumable, privacy-first header metadata ingestion for {ingStatus.gmailAddress}.
            </p>
          </div>
        </div>

        {consentActive && (
          <Badge level="safe">
            <ShieldCheck className="h-3 w-3 mr-1" />
            Consent Active ({ingStatus.consent?.consentVersion})
          </Badge>
        )}
      </div>

      {!canExecute && (
        <div className="rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 p-3.5 text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Ingestion Restricted in Current Environment</p>
            <p className="mt-0.5">
              {!ingStatus.configured
                ? ingStatus.configIssue
                : ingStatus.allowlistReason || 'Mailbox ingestion is disabled for this account.'}
            </p>
          </div>
        </div>
      )}

      {actionError && (
        <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 p-3 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
          <XCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{actionError}</span>
        </div>
      )}

      {/* Privacy & Metadata-Only Consent Disclosure */}
      <div className="rounded-xl border border-border bg-muted/30 p-4 space-y-2.5 text-xs text-muted-foreground">
        <div className="flex items-center gap-1.5 font-semibold text-foreground">
          <Lock className="h-3.5 w-3.5 text-emerald-500" />
          <span>Metadata-Only Analysis Disclosure</span>
        </div>
        <ul className="list-disc pl-4 space-y-1 leading-relaxed">
          <li>
            <strong className="text-foreground">What is accessed:</strong> Message & thread IDs, UTC timestamp,
            sender address/domain, recipient/Reply-To addresses, system & custom labels (including Spam, Trash,
            and Sent), and SPF/DKIM/DMARC header status.
          </li>
          <li>
            <strong className="text-foreground">Never downloaded:</strong> Subject lines, email bodies, snippets,
            attachments, and embedded links are never retrieved or stored.
          </li>
          <li>
            <strong className="text-foreground">Storage &amp; retention:</strong> Detailed header metadata payloads
            are encrypted at rest with AES-256-GCM, while structural triage fields (IDs, timestamps, flags,
            SPF/DKIM/DMARC header-observed status, and keyed sender identifiers) are stored in access-controlled
            PostgreSQL tables. Active rows carry a max {ingStatus.retentionDays}-day expiration target for scheduled
            purge, subject to standard database backup lifecycle windows.{' '}
            <Link href="/privacy" className="underline text-foreground font-medium">
              Read Privacy Policy
            </Link>
            .
          </li>
          <li>
            <strong className="text-foreground">Strict boundaries:</strong> Never used for advertising, general AI
            model training, or cross-user profiling. You may pause, cancel, or delete imported data at any time.
          </li>
        </ul>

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
                I explicitly consent to Cyclops retrieving and encrypting header metadata (including Spam, Trash, and
                Sent) for up to {ingStatus.retentionDays} days.
              </span>
            </label>
            <label className="flex items-start gap-2 cursor-pointer text-muted-foreground">
              <input
                type="checkbox"
                checked={fullMailboxChecked}
                onChange={(e) => setFullMailboxChecked(e.target.checked)}
                className="mt-0.5 rounded border-border"
              />
              <span>
                Allow exceeding the {ingStatus.pilotLimit}-message developer pilot cap after explicit confirmation.
              </span>
            </label>
            <button
              type="button"
              disabled={!consentChecked || !canExecute || isMutating}
              onClick={handleGrantConsent}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-foreground text-background text-xs font-semibold disabled:opacity-50 cursor-pointer"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>Save Metadata Analysis Consent</span>
            </button>
          </div>
        ) : (
          <div className="pt-2 flex flex-wrap items-center justify-between gap-2 border-t border-border">
            <span>
              Pilot scope:{' '}
              <strong className="text-foreground">
                {ingStatus.consent?.fullMailboxConfirmed
                  ? 'Full Mailbox Confirmed'
                  : `Developer Pilot (${ingStatus.pilotLimit} messages max)`}
              </strong>
            </span>
            <button
              type="button"
              onClick={handleWithdrawConsent}
              disabled={isMutating}
              className="text-xs font-semibold text-red-600 dark:text-red-400 hover:underline cursor-pointer"
            >
              Withdraw Consent & Purge Data
            </button>
          </div>
        )}
      </div>

      {/* Resumable Progress Counters */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="rounded-lg border border-border bg-background/60 p-3">
          <p className="text-[11px] text-muted-foreground">Approx. Mailbox Size</p>
          <p className="text-sm font-bold text-foreground mt-0.5">
            {job?.estimatedMailboxTotal !== null && job?.estimatedMailboxTotal !== undefined
              ? `~${job.estimatedMailboxTotal.toLocaleString()}`
              : '—'}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-background/60 p-3">
          <p className="text-[11px] text-muted-foreground">Unique Discovered</p>
          <p className="text-sm font-bold text-foreground mt-0.5">
            {job ? job.uniqueDiscoveredCount.toLocaleString() : '0'}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-background/60 p-3">
          <p className="text-[11px] text-muted-foreground">Processed</p>
          <p className="text-sm font-bold text-emerald-600 dark:text-emerald-400 mt-0.5">
            {job ? job.processedCount.toLocaleString() : '0'}
            {job?.effectiveLimit ? ` / ${job.effectiveLimit}` : ''}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-background/60 p-3">
          <p className="text-[11px] text-muted-foreground">Skipped (Drafts/Deleted)</p>
          <p className="text-sm font-bold text-foreground mt-0.5">
            {job ? job.skippedCount.toLocaleString() : '0'}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-background/60 p-3">
          <p className="text-[11px] text-muted-foreground">Failed</p>
          <p className="text-sm font-bold text-amber-600 dark:text-amber-400 mt-0.5">
            {job ? job.failedCount.toLocaleString() : '0'}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-background/60 p-3">
          <p className="text-[11px] text-muted-foreground">Discovery State</p>
          <p className="text-xs font-semibold text-foreground mt-1">
            {job ? (job.discoveryCompleted ? 'Pages Complete' : 'In Progress') : 'Not Started'}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1">
          <Clock className="h-3.5 w-3.5" />
          Last Checkpoint: {formatTs(job?.lastCheckpointAt)}
        </span>
        {job?.lastErrorMessage && (
          <span className="text-amber-600 dark:text-amber-400">{job.lastErrorMessage}</span>
        )}
      </div>

      {/* Controlled Action Buttons */}
      <div className="flex flex-wrap items-center gap-2 pt-1">
        {(!job || ['not_started', 'completed', 'cancelled', 'failed'].includes(jobStatus)) && (
          <button
            type="button"
            disabled={!consentActive || !canExecute || isMutating || isSteppingLoop}
            onClick={() => handleStartOrResume('start')}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-foreground text-background text-xs font-semibold disabled:opacity-50 cursor-pointer"
          >
            {isSteppingLoop ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            <span>Start Analysis</span>
          </button>
        )}

        {isResumable && !isSteppingLoop && (
          <button
            type="button"
            disabled={!consentActive || !canExecute || isMutating}
            onClick={() => handleStartOrResume('resume')}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-foreground text-background text-xs font-semibold disabled:opacity-50 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Resume</span>
          </button>
        )}

        {(isSteppingLoop || jobStatus === 'running' || jobStatus === 'queued') && (
          <button
            type="button"
            disabled={isMutating}
            onClick={() => handleControl('pause')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-border text-xs font-semibold text-foreground hover:bg-muted cursor-pointer"
          >
            <Pause className="h-3.5 w-3.5" />
            <span>Pause</span>
          </button>
        )}

        {job && !['not_started', 'completed', 'cancelled'].includes(jobStatus) && (
          <button
            type="button"
            disabled={isMutating}
            onClick={() => handleControl('cancel')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-border text-xs font-semibold text-muted-foreground hover:text-foreground cursor-pointer"
          >
            <XCircle className="h-3.5 w-3.5" />
            <span>Cancel</span>
          </button>
        )}

        <button
          type="button"
          disabled={isMutating}
          onClick={() => setShowDeleteModal(true)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-red-200 dark:border-red-900/60 text-xs font-semibold text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer ml-auto"
        >
          <Trash2 className="h-3.5 w-3.5" />
          <span>Delete Imported Data</span>
        </button>
      </div>

      {showDeleteModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-md rounded-2xl border border-border bg-card p-6 space-y-4 shadow-xl">
            <h4 className="text-sm font-bold text-foreground">Delete Imported Gmail Metadata?</h4>
            <p className="text-xs text-muted-foreground leading-relaxed">
              This will cancel any active ingestion job and permanently delete all encrypted Gmail metadata and
              checkpoints stored in Cyclops. Your actual Gmail emails will not be modified, and your Gmail
              OAuth connection will remain active.
            </p>
            <div className="flex justify-end gap-2 pt-2 border-t border-border">
              <button
                type="button"
                onClick={() => setShowDeleteModal(false)}
                disabled={isMutating}
                className="px-3.5 py-1.5 rounded-lg border border-border text-xs font-medium text-foreground cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmDeleteData}
                disabled={isMutating}
                className="px-4 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-semibold cursor-pointer"
              >
                Yes, Delete Imported Data
              </button>
            </div>
          </div>
        </div>
      )}
    </Card>
  );
};
