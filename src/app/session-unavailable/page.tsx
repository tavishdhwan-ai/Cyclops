'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { ShieldAlert, RotateCw, LogIn } from 'lucide-react';
import { sanitizeRedirectPath } from '../../lib/authUtils';

function SessionUnavailableContent() {
  const searchParams = useSearchParams();
  const explicitNext = searchParams.get('next');
  const [nextPath, setNextPath] = useState<string>(() =>
    sanitizeRedirectPath(explicitNext, '/dashboard')
  );
  const [isChecking, setIsChecking] = useState(false);
  const [statusMessage, setStatusMessage] = useState(
    'We could not reach the security verification service right now. Your session cookie has been preserved.'
  );

  useEffect(() => {
    if (explicitNext) {
      setNextPath(sanitizeRedirectPath(explicitNext, '/dashboard'));
      return;
    }
    if (typeof window !== 'undefined' && window.location.pathname !== '/session-unavailable') {
      setNextPath(
        sanitizeRedirectPath(`${window.location.pathname}${window.location.search}`, '/dashboard')
      );
    }
  }, [explicitNext]);

  const checkSession = useCallback(async () => {
    setIsChecking(true);
    try {
      const res = await fetch('/api/auth/session', {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });
      if (res.ok) {
        window.location.replace(nextPath);
        return;
      }
      if (res.status === 401) {
        window.location.replace(`/login?next=${encodeURIComponent(nextPath)}`);
        return;
      }
      setStatusMessage('Security backend is still waking up or temporarily unavailable. Retrying automatically...');
    } catch {
      setStatusMessage('Network error reaching the security backend. Retrying automatically...');
    } finally {
      setIsChecking(false);
    }
  }, [nextPath]);

  useEffect(() => {
    const timer = setInterval(() => {
      checkSession();
    }, 3500);
    return () => clearInterval(timer);
  }, [checkSession]);

  return (
    <div className="min-h-[calc(100vh-4rem)] flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-6 sm:p-8 shadow-sm text-center space-y-5">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-amber-100 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400">
          <ShieldAlert className="h-6 w-6" />
        </div>

        <div className="space-y-2">
          <h1 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
            Verifying Session Availability
          </h1>
          <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
            {statusMessage}
          </p>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5 pt-1">
          <button
            type="button"
            onClick={checkSession}
            disabled={isChecking}
            className="flex-1 inline-flex items-center justify-center gap-2 rounded-lg bg-zinc-900 dark:bg-white text-white dark:text-zinc-900 py-2.5 px-4 text-xs font-semibold hover:opacity-90 disabled:opacity-50 cursor-pointer"
          >
            <RotateCw className={`h-3.5 w-3.5 ${isChecking ? 'animate-spin' : ''}`} />
            <span>{isChecking ? 'Checking Session...' : 'Retry Verification'}</span>
          </button>

          <Link
            href={`/login?next=${encodeURIComponent(nextPath)}`}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 py-2.5 px-4 text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800"
          >
            <LogIn className="h-3.5 w-3.5" />
            <span>Sign In</span>
          </Link>
        </div>
      </div>
    </div>
  );
}

export default function SessionUnavailablePage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-[calc(100vh-4rem)] flex items-center justify-center">
          <div className="h-6 w-6 border-2 border-zinc-900 dark:border-white border-t-transparent rounded-full animate-spin" />
        </div>
      }
    >
      <SessionUnavailableContent />
    </Suspense>
  );
}
