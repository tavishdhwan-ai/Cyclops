'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import {
  MailPlus,
  Search,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Server,
  ShieldCheck,
  Network,
} from 'lucide-react';

interface DiscoveryResult {
  email: string;
  domain: string;
  registrableDomain: string;
  accountScope: 'personal' | 'corporate' | 'educational' | 'self_hosted';
  detectedProvider: string;
  protocol: string;
  authMethod: string;
  confidence: string;
  mxHintOnly: boolean;
  availabilityStatus: 'supported' | 'configuration_required' | 'organisation_restricted' | 'unsupported';
  operational: boolean;
  manualFallbackAllowed: boolean;
  suggestedServer?: { host: string; port: number; tls: boolean } | null;
  requiredConfig: string[];
  discoveryReason: string;
}

interface UniversalMailbox {
  id: string;
  provider: string;
  protocol: string;
  authMethod: string;
  accountScope: string;
  emailAddress: string;
  connected: boolean;
  status: string;
  reauthRequired: boolean;
  reauthReason?: string | null;
  grantedScopes: string[];
}

export function UniversalMailboxConnectCard({ onGmailChanged }: { onGmailChanged?: () => void }) {
  const [emailInput, setEmailInput] = useState('');
  const [discovering, setDiscovering] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [discovery, setDiscovery] = useState<DiscoveryResult | null>(null);
  const [mailboxes, setMailboxes] = useState<UniversalMailbox[]>([]);
  const [showManual, setShowManual] = useState(false);
  const [manualHost, setManualHost] = useState('');
  const [manualPort, setManualPort] = useState('993');
  const [manualSecret, setManualSecret] = useState('');
  const [consentAccepted, setConsentAccepted] = useState(false);
  const [orgAuthorized, setOrgAuthorized] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const fetchMailboxes = useCallback(async () => {
    try {
      const res = await fetch('/api/integrations/mailboxes', { cache: 'no-store' });
      if (res.ok) {
        const data = await res.json();
        setMailboxes(data.mailboxes || []);
      }
    } catch {
      // Preserve UI responsiveness
    }
  }, []);

  useEffect(() => {
    fetchMailboxes();
  }, [fetchMailboxes]);

  const handleDiscover = async (e: React.FormEvent) => {
    e.preventDefault();
    setDiscovering(true);
    setErrorMsg(null);
    setDiscovery(null);
    try {
      const res = await fetch('/api/integrations/mailboxes/discover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cyclops-csrf': '1' },
        body: JSON.stringify({ emailAddress: emailInput }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.message || data.detail || 'Could not discover email provider.');
      } else {
        setDiscovery(data);
        if (data.suggestedServer?.host) {
          setManualHost(data.suggestedServer.host);
          setManualPort(String(data.suggestedServer.port || 993));
        }
      }
    } catch {
      setErrorMsg('Network error during provider discovery.');
    } finally {
      setDiscovering(false);
    }
  };

  const handleConnect = async () => {
    if (!discovery) return;
    setConnecting(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/integrations/mailboxes/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cyclops-csrf': '1' },
        body: JSON.stringify({
          emailAddress: discovery.email,
          provider: showManual ? 'imap' : discovery.detectedProvider,
          privacyConsentAccepted: consentAccepted,
          orgAuthorized,
          imapHost: showManual ? manualHost : discovery.suggestedServer?.host,
          imapPort: Number(manualPort) || 993,
          imapSecret: manualSecret || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.message || data.detail || 'Could not initiate mailbox connection.');
      } else if (data.authUrl) {
        window.location.assign(data.authUrl);
      } else {
        await fetchMailboxes();
        if (onGmailChanged) onGmailChanged();
      }
    } catch {
      setErrorMsg('Network error initiating mailbox connection.');
    } finally {
      setConnecting(false);
    }
  };

  const statusBadge = (st: DiscoveryResult['availabilityStatus']) => {
    switch (st) {
      case 'supported':
        return 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30';
      case 'configuration_required':
        return 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30';
      case 'organisation_restricted':
        return 'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/30';
      default:
        return 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30';
    }
  };

  return (
    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/50 p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-xs font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
            <MailPlus className="h-4 w-4 text-emerald-500" />
            <span>Connect Email Account (Universal Discovery)</span>
          </h4>
          <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
            Enter any personal, corporate, educational, or self-hosted email address to detect its provider and
            supported connection method.
          </p>
        </div>
        <Link
          href="/emails"
          className="inline-flex items-center gap-1 text-[11px] font-semibold underline text-zinc-700 dark:text-zinc-300"
        >
          <Network className="h-3.5 w-3.5" />
          <span>Open Personal Trust Graph</span>
        </Link>
      </div>

      {/* Email Discovery Form */}
      <form onSubmit={handleDiscover} className="flex flex-wrap gap-2">
        <input
          type="email"
          required
          value={emailInput}
          onChange={(e) => setEmailInput(e.target.value)}
          placeholder="you@company.com or you@gmail.com"
          className="flex-1 min-w-[220px] px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-xs text-zinc-900 dark:text-zinc-100"
        />
        <button
          type="submit"
          disabled={discovering || !emailInput.trim()}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 text-xs font-semibold disabled:opacity-50 cursor-pointer"
        >
          {discovering ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
          <span>Connect Email Account</span>
        </button>
      </form>

      {errorMsg && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-600 dark:text-red-400 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {discovery && (
        <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-3.5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-bold text-zinc-900 dark:text-zinc-100">{discovery.email}</span>
              <span className="ml-2 text-[11px] text-zinc-500">
                Provider: <strong className="uppercase">{discovery.detectedProvider}</strong> ({discovery.protocol} /{' '}
                {discovery.accountScope} • {discovery.confidence} confidence)
              </span>
            </div>
            <span className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${statusBadge(discovery.availabilityStatus)}`}>
              {discovery.operational ? 'Operational' : discovery.availabilityStatus.replace('_', ' ')}
            </span>
          </div>

          <p className="text-[11px] text-zinc-600 dark:text-zinc-400">{discovery.discoveryReason}</p>

          {!discovery.operational && (
            <div className="rounded border border-amber-500/30 bg-amber-500/10 p-2 text-[11px] text-amber-800 dark:text-amber-300">
              This integration is currently awaiting configuration (
              <code>{discovery.requiredConfig.join(', ') || 'provider disabled'}</code>) and is not yet operational.
            </div>
          )}

          {discovery.manualFallbackAllowed && (
            <button
              type="button"
              onClick={() => setShowManual((v) => !v)}
              className="text-[11px] underline text-zinc-600 dark:text-zinc-400 cursor-pointer flex items-center gap-1"
            >
              <Server className="h-3 w-3" />
              <span>{showManual ? 'Hide Manual IMAP Configuration' : 'Use Manual TLS IMAP Fallback'}</span>
            </button>
          )}

          {showManual && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
              <input
                type="text"
                value={manualHost}
                onChange={(e) => setManualHost(e.target.value)}
                placeholder="imap.example.com"
                className="px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-700 bg-transparent text-xs"
              />
              <input
                type="number"
                value={manualPort}
                onChange={(e) => setManualPort(e.target.value)}
                placeholder="993"
                className="px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-700 bg-transparent text-xs"
              />
              <input
                type="password"
                value={manualSecret}
                onChange={(e) => setManualSecret(e.target.value)}
                placeholder="App-specific password"
                className="px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-700 bg-transparent text-xs"
              />
            </div>
          )}

          <div className="space-y-1.5 pt-2 border-t border-zinc-100 dark:border-zinc-800">
            <label className="flex items-start gap-2 cursor-pointer text-[11px]">
              <input
                type="checkbox"
                checked={consentAccepted}
                onChange={(e) => setConsentAccepted(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                I authorise read-only metadata connection under Cyclops&apos;s{' '}
                <Link href="/privacy" className="underline font-medium">
                  Privacy Policy
                </Link>
                .
              </span>
            </label>

            {(discovery.accountScope === 'corporate' || discovery.accountScope === 'educational') && (
              <label className="flex items-start gap-2 cursor-pointer text-[11px] text-amber-700 dark:text-amber-300">
                <input
                  type="checkbox"
                  checked={orgAuthorized}
                  onChange={(e) => setOrgAuthorized(e.target.checked)}
                  className="mt-0.5"
                />
                <span>
                  I confirm my organisation/institution authorises connecting this {discovery.accountScope} mailbox.
                </span>
              </label>
            )}
          </div>

          <button
            type="button"
            disabled={!discovery.operational || !consentAccepted || connecting}
            onClick={handleConnect}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 text-white text-xs font-semibold disabled:opacity-50 cursor-pointer"
          >
            {connecting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            <span>Proceed with {showManual ? 'Manual IMAP' : discovery.detectedProvider.toUpperCase()} Connection</span>
          </button>
        </div>
      )}

      {/* Individual Connected Mailboxes Summary */}
      {mailboxes.length > 0 && (
        <div className="space-y-1.5 pt-1">
          <div className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
            Connected Mailboxes ({mailboxes.length})
          </div>
          {mailboxes.map((mb) => (
            <div
              key={mb.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <CheckCircle2
                  className={`h-3.5 w-3.5 ${mb.connected ? 'text-emerald-500' : 'text-amber-500'}`}
                />
                <span className="font-medium text-zinc-900 dark:text-zinc-100">{mb.emailAddress}</span>
                <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300">
                  {mb.provider} • {mb.accountScope}
                </span>
              </div>
              <span className="text-[11px] text-zinc-500">
                {mb.connected ? 'Connected' : mb.reauthReason || 'Reauthorisation Required'}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

