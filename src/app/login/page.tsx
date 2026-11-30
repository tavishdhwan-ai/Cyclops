'use client';

import React, { useState, useEffect, Suspense, useCallback, useRef } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useAuth } from '../../context/AuthContext';
import { validateEmail, sanitizeRedirectPath } from '../../lib/authUtils';
import { normalizePhoneNumber, maskPhoneNumber } from '../../lib/phoneUtils';
import QRCode from 'qrcode';
import {
  Shield,
  Mail,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  Lock,
  ExternalLink,
  Info,
  Clock,
  Smartphone,
  Fingerprint,
  QrCode,
  Copy,
  Check,
} from 'lucide-react';

import { InternationalPhoneInput } from '../../components/ui/InternationalPhoneInput';

const PENDING_PUSH_STORAGE_KEY = 'sentinel_pending_push_tx';

function computeRemainingSeconds(expiresAt: number, clockOffsetSec: number): number {
  const syncedNowSec = Date.now() / 1000 + clockOffsetSec;
  return Math.max(0, Math.ceil(expiresAt - syncedNowSec));
}

function formatCountdown(seconds: number | null): string {
  if (seconds === null || seconds < 0) return '00:00';
  const mins = String(Math.floor(seconds / 60)).padStart(2, '0');
  const secs = String(seconds % 60).padStart(2, '0');
  return `${mins}:${secs}`;
}


export function LoginFormContent({ defaultMode }: { defaultMode?: 'signin' | 'signup' } = {}) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const nextDestination = sanitizeRedirectPath(searchParams.get('next') || '/dashboard');
  const urlError = searchParams.get('error');
  const urlStep = searchParams.get('step');
  const urlTx = searchParams.get('tx');
  const initialMode =
    defaultMode ||
    (searchParams.get('mode') === 'signup' || searchParams.get('signup') === 'true'
      ? 'signup'
      : 'signin');

  const { user, sessionStatus, startSentinelAuth, completeSession } = useAuth();

  // Mode: Sign In vs Sign Up
  const [authMode, setAuthMode] = useState<'signin' | 'signup'>(initialMode);

  // Form Fields
  const [email, setEmail] = useState('');
  const [phone, setPhone] = useState('');
  const [emailError, setEmailError] = useState<string | null>(null);
  const [phoneError, setPhoneError] = useState<string | null>(null);
  const [accountNotFoundError, setAccountNotFoundError] = useState<{
    title: string;
    message: string;
  } | null>(null);
  const [generalError, setGeneralError] = useState<string | null>(() => {
    if (urlError === 'invalid_link' || urlError === 'expired') {
      return 'The sign-in link has expired or has already been used. Please request a new verification link.';
    }
    if (urlError === 'unconfigured') {
      return 'Authentication service is unconfigured. Please check environment variables.';
    }
    if (urlError) {
      return 'Authentication failed. Please verify your details and try again.';
    }
    return null;
  });

  // Flow States: 'input' | 'email_sent' | 'mobile_waiting' | 'push_waiting' | 'completing'
  const [flowStep, setFlowStep] = useState<'input' | 'email_sent' | 'mobile_waiting' | 'push_waiting' | 'completing'>(
    urlStep === 'mobile_waiting' && urlTx ? 'mobile_waiting' : 'input'
  );

  const [activeTx, setActiveTx] = useState<string>(urlTx || '');
  const [isLoading, setIsLoading] = useState(false);
  const [whatsappInfo, setWhatsappInfo] = useState<{
    status: string;
    isConfigured: boolean;
    error?: string;
    mobileVerificationUrl?: string;
  } | null>(null);

  const [pushInfo, setPushInfo] = useState<{
    status: string;
    sentCount: number;
  }>({ status: 'pending', sentCount: 0 });

  const [txExpiresAt, setTxExpiresAt] = useState<number | null>(null);
  const [secondsRemaining, setSecondsRemaining] = useState<number | null>(null);

  const [showPrivacyModal, setShowPrivacyModal] = useState(false);
  const [showTermsModal, setShowTermsModal] = useState(false);

  const [qrCodeDataUrl, setQrCodeDataUrl] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);

  // Push-To-Approve Dedicated States
  const [pushTx, setPushTx] = useState<string>('');
  const [pushState, setPushState] = useState<string>('PENDING_APPROVAL');
  const [pushExpiresAt, setPushExpiresAt] = useState<number | null>(null);
  const [pushSecondsRemaining, setPushSecondsRemaining] = useState<number | null>(null);
  const [pushMobileUrl, setPushMobileUrl] = useState<string | null>(null);
  const [pushQrCodeUrl, setPushQrCodeUrl] = useState<string | null>(null);
  const [showPushQrFallback, setShowPushQrFallback] = useState(false);
  const [copiedPushLink, setCopiedPushLink] = useState(false);
  const [useEmailFallbackForLogin, setUseEmailFallbackForLogin] = useState(false);
  const pushClockOffsetRef = useRef<number>(0);
  const txClockOffsetRef = useRef<number>(0);

  const clearPendingPushStorage = useCallback(() => {
    try {
      sessionStorage.removeItem(PENDING_PUSH_STORAGE_KEY);
    } catch {}
  }, []);

  // Restore active Push-To-Approve transaction across page refreshes without resetting original deadline
  useEffect(() => {
    if (typeof window === 'undefined' || urlStep === 'mobile_waiting') return;
    try {
      const raw = sessionStorage.getItem(PENDING_PUSH_STORAGE_KEY);
      if (!raw) return;
      const saved = JSON.parse(raw) as {
        tx?: string;
        phone?: string;
        expiresAt?: number;
      };
      if (saved?.tx) {
        setPushTx(saved.tx);
        if (saved.phone) setPhone(saved.phone);
        if (typeof saved.expiresAt === 'number') setPushExpiresAt(saved.expiresAt);
        setFlowStep('push_waiting');
      }
    } catch {
      clearPendingPushStorage();
    }
  }, [urlStep, clearPendingPushStorage]);

  // Generate Push QR Code data URL when pushMobileUrl is available
  useEffect(() => {
    let active = true;
    if (pushMobileUrl) {
      let fullUrl = pushMobileUrl;
      if (typeof window !== 'undefined' && fullUrl.startsWith('/')) {
        fullUrl = `${window.location.origin}${fullUrl}`;
      }
      QRCode.toDataURL(fullUrl, {
        width: 192,
        margin: 1,
        color: { dark: '#09090b', light: '#ffffff' },
      })
        .then((url) => {
          if (active) setPushQrCodeUrl(url);
        })
        .catch((err) => {
          console.error('Failed to generate push QR code', err);
        });
    } else {
      setPushQrCodeUrl(null);
    }
    return () => {
      active = false;
    };
  }, [pushMobileUrl]);

  // Handle copying short-lived push mobile approval link
  const handleCopyPushMobileLink = async () => {
    if (!pushMobileUrl) return;
    let fullUrl = pushMobileUrl;
    if (typeof window !== 'undefined' && fullUrl.startsWith('/')) {
      fullUrl = `${window.location.origin}${fullUrl}`;
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(fullUrl);
      } else {
        const textarea = document.createElement('textarea');
        textarea.value = fullUrl;
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
      }
      setCopiedPushLink(true);
      setTimeout(() => setCopiedPushLink(false), 2500);
    } catch (err) {
      console.warn('Failed to copy push link to clipboard', err);
    }
  };

  const completingRef = useRef<boolean>(false);

  // Push-To-Approve Status Polling Loop
  useEffect(() => {
    if (flowStep !== 'push_waiting' || !pushTx) return;

    let active = true;
    const pollPushStatus = async () => {
      if (completingRef.current) return;
      try {
        const res = await fetch(`/api/auth/push-login/status/${encodeURIComponent(pushTx)}`, {
          cache: 'no-store',
        });
        if (!res.ok) return;
        const data = await res.json();
        if (!active || completingRef.current) return;

        if (typeof data.serverTime === 'number') {
          pushClockOffsetRef.current = data.serverTime - Date.now() / 1000;
        } else if (typeof data.expiresAt === 'number' && typeof data.secondsRemaining === 'number') {
          pushClockOffsetRef.current = data.expiresAt - data.secondsRemaining - Date.now() / 1000;
        }

        if (typeof data.expiresAt === 'number') {
          setPushExpiresAt(data.expiresAt);
        }

        setPushState(data.state);

        if (data.state === 'EXPIRED' || data.state === 'REJECTED' || data.exists === false) {
          clearPendingPushStorage();
          if (data.state === 'EXPIRED') {
            setPushSecondsRemaining(0);
          }
          return;
        }

        if (data.authenticated || data.state === 'AUTHENTICATED' || data.state === 'COMPLETED') {
          completingRef.current = true;
          clearPendingPushStorage();
          setFlowStep('completing');
          const sessionRes = await completeSession(pushTx, true);
          if (sessionRes.success) {
            router.refresh();
            if (sessionRes.onboardingCompleted === false) {
              router.replace('/onboarding');
            } else {
              router.replace(nextDestination);
            }
          } else {
            completingRef.current = false;
            setGeneralError(sessionRes.error || 'Failed to complete push login session.');
            setFlowStep('input');
          }
        }
      } catch (err) {
        console.warn('Push login status poll error:', err);
      }
    };

    pollPushStatus();
    const interval = setInterval(pollPushStatus, 2000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [flowStep, pushTx, completeSession, nextDestination, router, clearPendingPushStorage]);

  // Push-To-Approve Countdown Timer synced with backend expiresAt
  useEffect(() => {
    if (!pushExpiresAt || flowStep !== 'push_waiting') {
      setPushSecondsRemaining(null);
      return;
    }

    const updatePushTimer = () => {
      const diff = computeRemainingSeconds(pushExpiresAt, pushClockOffsetRef.current);
      setPushSecondsRemaining(diff);
      if (diff <= 0) {
        // Never cancel an already-verified or finalizing authentication
        setPushState((prev) => {
          if (
            completingRef.current ||
            prev === 'AUTHENTICATED' ||
            prev === 'COMPLETED' ||
            prev === 'REJECTED'
          ) {
            return prev;
          }
          clearPendingPushStorage();
          return 'EXPIRED';
        });
      }
    };

    updatePushTimer();
    const interval = setInterval(updatePushTimer, 500);
    return () => clearInterval(interval);
  }, [pushExpiresAt, flowStep, clearPendingPushStorage]);

  // Generate QR Code data URL when mobileVerificationUrl is available
  useEffect(() => {
    let active = true;
    if (whatsappInfo?.mobileVerificationUrl) {
      let fullUrl = whatsappInfo.mobileVerificationUrl;
      if (typeof window !== 'undefined' && fullUrl.startsWith('/')) {
        fullUrl = `${window.location.origin}${fullUrl}`;
      }
      QRCode.toDataURL(fullUrl, {
        width: 192,
        margin: 1,
        color: {
          dark: '#09090b',
          light: '#ffffff',
        },
      })
        .then((url) => {
          if (active) setQrCodeDataUrl(url);
        })
        .catch((err) => {
          console.error('Failed to generate QR code', err);
        });
    } else {
      setQrCodeDataUrl(null);
    }
    return () => {
      active = false;
    };
  }, [whatsappInfo?.mobileVerificationUrl]);

  // Handle copying short-lived mobile enrollment link
  const handleCopyMobileLink = async () => {
    if (!whatsappInfo?.mobileVerificationUrl) return;
    let fullUrl = whatsappInfo.mobileVerificationUrl;
    if (typeof window !== 'undefined' && fullUrl.startsWith('/')) {
      fullUrl = `${window.location.origin}${fullUrl}`;
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(fullUrl);
      } else {
        const textarea = document.createElement('textarea');
        textarea.value = fullUrl;
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
      }
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 2500);
    } catch (err) {
      console.warn('Failed to copy to clipboard', err);
    }
  };

  // If already authenticated with completed Sentinel session, redirect away from login
  useEffect(() => {
    // Never interrupt an active verification flow (mobile waiting, push waiting, email sent, completing)
    if (
      (urlStep === 'mobile_waiting' && Boolean(urlTx)) ||
      flowStep === 'mobile_waiting' ||
      flowStep === 'push_waiting' ||
      flowStep === 'completing' ||
      flowStep === 'email_sent'
    ) {
      return;
    }

    // Only redirect if the user has a backend-verified Sentinel AI session
    if (user && sessionStatus === 'authenticated') {
      router.refresh();
      if (user.onboardingCompleted === false) {
        router.replace('/onboarding');
      } else {
        router.replace(nextDestination);
      }
    }
  }, [user, sessionStatus, flowStep, urlStep, urlTx, router, nextDestination]);

  // Handle Initial Form Submission
  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isLoading) return; // Prevent double-submit duplicate transactions
    setEmailError(null);
    setPhoneError(null);
    setGeneralError(null);
    setAccountNotFoundError(null);

    // Pathway 1: Standard Push-To-Approve Sign In (Requires ONLY Phone Number)
    if (authMode === 'signin' && !useEmailFallbackForLogin) {
      const phoneVal = normalizePhoneNumber(phone);
      if (!phoneVal.isValid) {
        setPhoneError(phoneVal.error || 'Please enter a valid registered mobile number with country code.');
        return;
      }

      setIsLoading(true);
      try {
        const res = await fetch('/api/auth/push-login/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ phoneNumber: phoneVal.normalized }),
        });

        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          // If no registered account found for this phone
          if (res.status === 404) {
            const detailObj = typeof errData.detail === 'object' && errData.detail !== null ? errData.detail : {};
            setAccountNotFoundError({
              title: detailObj.title || 'No account associated with this number',
              message:
                detailObj.message ||
                "We couldn't find a SentinelAI account registered with this phone number. Please check the number or sign up for SentinelAI.",
            });
            setIsLoading(false);
            return;
          }
          if (res.status === 429) {
            setGeneralError('Too many sign-in attempts. Please wait a minute before trying again.');
            setIsLoading(false);
            return;
          }
          throw new Error(
            typeof errData.detail === 'string'
              ? errData.detail
              : errData.detail?.message || 'Failed to start Push-To-Approve login.'
          );
        }

        const data = await res.json();
        if (typeof data.serverTime === 'number') {
          pushClockOffsetRef.current = data.serverTime - Date.now() / 1000;
        } else if (typeof data.expiresAt === 'number' && typeof data.secondsRemaining === 'number') {
          pushClockOffsetRef.current = data.expiresAt - data.secondsRemaining - Date.now() / 1000;
        }
        setPushTx(data.transactionId);
        setPushState(data.state || 'PENDING_APPROVAL');
        setPushExpiresAt(data.expiresAt);
        setPushMobileUrl(data.mobileApprovalUrl || null);
        try {
          sessionStorage.setItem(
            PENDING_PUSH_STORAGE_KEY,
            JSON.stringify({
              tx: data.transactionId,
              phone: phoneVal.normalized,
              expiresAt: data.expiresAt,
            })
          );
        } catch {}
        setFlowStep('push_waiting');
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'An unexpected error occurred starting login.';
        setGeneralError(msg);
      } finally {
        setIsLoading(false);
      }
      return;
    }

    // Pathway 2: Two-Channel Sign Up OR Email Fallback Sign In
    const emailVal = validateEmail(email);
    if (!emailVal.isValid) {
      setEmailError(emailVal.error || 'Please enter a valid email address.');
      return;
    }

    const phoneVal = normalizePhoneNumber(phone);
    if (!phoneVal.isValid) {
      setPhoneError(phoneVal.error || 'Please enter a valid mobile number with country code.');
      return;
    }

    setIsLoading(true);

    try {
      const result = await startSentinelAuth(emailVal.normalized, phoneVal.normalized);
      if (!result.success || !result.transactionId) {
        setGeneralError(result.error || 'Failed to start authentication.');
        setIsLoading(false);
        return;
      }

      setActiveTx(result.transactionId);
      setFlowStep('email_sent');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'An unexpected error occurred. Please try again.';
      setGeneralError(msg);
    } finally {
      setIsLoading(false);
    }
  };

  // Cross-Device Polling for Gate 2 Completion
  const pollSessionStatus = useCallback(async () => {
    if (!activeTx) return;

    try {
      const res = await fetch(`/api/auth/status/${encodeURIComponent(activeTx)}`);
      if (!res.ok) return;

      const data = await res.json();
      setWhatsappInfo((prev) => ({
        status: data.whatsappDeliveryStatus || 'unconfigured',
        isConfigured: Boolean(data.whatsappConfigured),
        error: data.whatsappError,
        mobileVerificationUrl: data.mobileVerificationUrl || prev?.mobileVerificationUrl,
      }));

      if (data.pushDeliveryStatus) {
        setPushInfo({
          status: data.pushDeliveryStatus,
          sentCount: data.pushSentCount || 0,
        });
      }

      if (typeof data.serverTime === 'number') {
        txClockOffsetRef.current = data.serverTime - Date.now() / 1000;
      } else if (typeof data.expiresAt === 'number' && typeof data.secondsRemaining === 'number') {
        txClockOffsetRef.current = data.expiresAt - data.secondsRemaining - Date.now() / 1000;
      }

      if (data.expiresAt) {
        setTxExpiresAt(data.expiresAt);
      }

      if (data.state === 'EXPIRED' && !completingRef.current) {
        setGeneralError('This authorization transaction has expired. Please restart sign-in.');
        setFlowStep('input');
        return;
      }

      // When mobile biometric verification passes, finalize session authoritatively
      if (data.biometricVerified || data.state === 'AUTHENTICATED') {
        if (completingRef.current) return;
        completingRef.current = true;
        setFlowStep('completing');
        const sessionRes = await completeSession(activeTx);
        if (sessionRes.success) {
          router.refresh();
          if (sessionRes.onboardingCompleted === false) {
            router.replace('/onboarding');
          } else {
            router.replace(nextDestination);
          }
        } else {
          completingRef.current = false;
          setGeneralError(sessionRes.error || 'Could not finalize session authorization.');
        }
      }
    } catch (e) {
      console.warn('Status poll exception:', e);
    }
  }, [activeTx, completeSession, nextDestination, router]);

  // Transaction countdown timer synced with backend expiresAt
  useEffect(() => {
    if (!txExpiresAt || (flowStep !== 'mobile_waiting' && flowStep !== 'email_sent')) {
      setSecondsRemaining(null);
      return;
    }

    const updateTimer = () => {
      const diff = computeRemainingSeconds(txExpiresAt, txClockOffsetRef.current);
      setSecondsRemaining(diff);
      if (diff <= 0 && flowStep === 'mobile_waiting' && !completingRef.current) {
        setGeneralError('Your authorization transaction has expired. Please sign in again.');
        setFlowStep('input');
      }
    };

    updateTimer();
    const timerInterval = setInterval(updateTimer, 500);
    return () => clearInterval(timerInterval);
  }, [txExpiresAt, flowStep]);

  // Bounded polling loop when on mobile_waiting screen
  useEffect(() => {
    if (flowStep !== 'mobile_waiting' && flowStep !== 'email_sent') return;
    if (!activeTx) return;

    pollSessionStatus();
    const interval = setInterval(() => {
      pollSessionStatus();
    }, 2500);

    return () => clearInterval(interval);
  }, [flowStep, activeTx, pollSessionStatus]);

  // Manual Trigger to simulate Email Gate (for development test ease)
  const handleSimulateEmailGate = async () => {
    if (!activeTx) return;
    setIsLoading(true);
    try {
      const res = await fetch('/api/auth/confirm-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          transactionId: activeTx,
          email: email || 'user@sentinel.ai',
        }),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || 'Email confirmation failed');
      }

      const data = await res.json();
      setWhatsappInfo({
        status: data.whatsappDeliveryStatus || 'unconfigured',
        isConfigured: Boolean(data.whatsappConfigured),
        mobileVerificationUrl: data.mobileVerificationUrl,
      });
      setFlowStep('mobile_waiting');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to simulate email verification.';
      setGeneralError(msg);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-[calc(100vh-3.5rem)] flex items-center justify-center p-4 sm:p-6 lg:p-8">
      <div className="w-full max-w-md space-y-6">
        {/* Brand Header */}
        <div className="text-center space-y-2">
          <div className="inline-flex h-12 w-12 items-center justify-center rounded-xl bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 shadow-sm mb-2">
            <Shield className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
            {authMode === 'signup' ? 'Create your Sentinel AI Account' : 'Sign in to Sentinel AI'}
          </h1>
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            {authMode === 'signup'
              ? 'Register a passwordless biometric identity with hardware-backed passkeys.'
              : 'Passwordless push authorization to your registered mobile passkey.'}
          </p>
        </div>

        {/* Global Error Banner */}
        {generalError && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-xl border border-red-200 dark:border-red-900/50 bg-red-50 dark:bg-red-950/30 p-3.5 text-xs text-red-800 dark:text-red-300"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400 mt-0.5" />
            <p className="leading-relaxed">{generalError}</p>
          </div>
        )}

        {/* Main Card */}
        <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-6 sm:p-8 shadow-sm space-y-6">
          {flowStep === 'input' && (
            <div className="space-y-5">
              {/* Sign In vs Sign Up Tabs */}
              <div className="grid grid-cols-2 p-1 bg-zinc-100 dark:bg-zinc-800 rounded-xl">
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode('signin');
                    setUseEmailFallbackForLogin(false);
                    setEmailError(null);
                    setPhoneError(null);
                    setAccountNotFoundError(null);
                  }}
                  className={`py-2 text-xs font-semibold rounded-lg transition-all cursor-pointer ${
                    authMode === 'signin'
                      ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-white shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode('signup');
                    setEmailError(null);
                    setPhoneError(null);
                    setAccountNotFoundError(null);
                  }}
                  className={`py-2 text-xs font-semibold rounded-lg transition-all cursor-pointer ${
                    authMode === 'signup'
                      ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-white shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white'
                  }`}
                >
                  Create Account
                </button>
              </div>

              {/* FORM A: PHONE-ONLY PUSH LOGIN (Sign In Mode) */}
              {authMode === 'signin' && !useEmailFallbackForLogin ? (
                <form onSubmit={handleSubmit} noValidate className="space-y-4">
                  {accountNotFoundError && (
                    <div
                      role="alert"
                      className="rounded-xl border border-amber-300 dark:border-amber-800/60 bg-amber-50/90 dark:bg-amber-950/40 p-4 text-xs space-y-2.5"
                    >
                      <div className="flex items-start gap-2.5">
                        <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400 mt-0.5" />
                        <div className="space-y-1">
                          <h3 className="font-bold text-amber-900 dark:text-amber-200 text-xs">
                            {accountNotFoundError.title}
                          </h3>
                          <p className="text-amber-800/90 dark:text-amber-300/90 text-[11px] leading-relaxed">
                            {accountNotFoundError.message}
                          </p>
                        </div>
                      </div>
                      <div className="pt-1 flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            setAuthMode('signup');
                            setAccountNotFoundError(null);
                          }}
                          className="inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-lg bg-zinc-900 dark:bg-white text-white dark:text-zinc-900 font-semibold text-xs hover:opacity-90 transition-opacity cursor-pointer shadow-xs"
                        >
                          <span>Sign Up for SentinelAI</span>
                          <ArrowRight className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setAccountNotFoundError(null)}
                          className="py-1.5 px-2.5 text-xs text-amber-800 dark:text-amber-300 hover:underline cursor-pointer"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label
                        htmlFor="phone-input"
                        className="block text-xs font-semibold text-zinc-800 dark:text-zinc-200"
                      >
                        Registered Mobile Phone Number
                      </label>
                      <span className="text-[10px] text-zinc-400">All Countries</span>
                    </div>
                    <InternationalPhoneInput
                      id="phone-input"
                      value={phone}
                      onChange={(normalizedVal, isValid, err) => {
                        setPhone(normalizedVal);
                        if (phoneError) setPhoneError(err || null);
                        if (accountNotFoundError) setAccountNotFoundError(null);
                      }}
                      disabled={isLoading}
                      error={phoneError}
                    />
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                      We will dispatch a secure push notification to your phone. Simply approve with your passkey.
                    </p>
                  </div>

                  <button
                    type="submit"
                    disabled={isLoading}
                    className="w-full flex items-center justify-center gap-2 rounded-lg bg-zinc-900 dark:bg-white px-4 py-2.5 text-xs font-semibold text-white dark:text-zinc-900 hover:bg-zinc-800 dark:hover:bg-zinc-100 disabled:opacity-50 transition-colors shadow-xs cursor-pointer focus:outline-hidden focus:ring-2 focus:ring-zinc-400"
                  >
                    {isLoading ? (
                      <>
                        <div className="h-3.5 w-3.5 border-2 border-white dark:border-zinc-900 border-t-transparent rounded-full animate-spin" />
                        <span>Sending Push Request...</span>
                      </>
                    ) : (
                      <>
                        <span>Continue</span>
                        <ArrowRight className="h-3.5 w-3.5" />
                      </>
                    )}
                  </button>

                  <div className="pt-2 text-center border-t border-zinc-100 dark:border-zinc-800">
                    <button
                      type="button"
                      onClick={() => setUseEmailFallbackForLogin(true)}
                      className="text-xs text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 underline cursor-pointer"
                    >
                      Didn&apos;t receive a notification? Sign in with Email verification instead
                    </button>
                  </div>
                </form>
              ) : (
                /* FORM B: TWO-CHANNEL REGISTRATION OR EMAIL FALLBACK LOGIN */
                <form onSubmit={handleSubmit} noValidate className="space-y-4">
                  {authMode === 'signin' && useEmailFallbackForLogin && (
                    <div className="flex items-center justify-between text-xs pb-1">
                      <span className="font-medium text-zinc-500">Email Verification Fallback</span>
                      <button
                        type="button"
                        onClick={() => setUseEmailFallbackForLogin(false)}
                        className="text-emerald-600 dark:text-emerald-400 hover:underline font-semibold cursor-pointer"
                      >
                        ← Back to Push Login
                      </button>
                    </div>
                  )}

                  {/* Gate 1: Email Address */}
                  <div className="space-y-1.5">
                    <label
                      htmlFor="email-input"
                      className="block text-xs font-semibold text-zinc-800 dark:text-zinc-200"
                    >
                      Work or Personal Email
                    </label>
                    <div className="relative">
                      <div className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3">
                        <Mail className="h-4 w-4 text-zinc-400" />
                      </div>
                      <input
                        id="email-input"
                        type="email"
                        autoComplete="email"
                        value={email}
                        onChange={(e) => {
                          setEmail(e.target.value);
                          if (emailError) setEmailError(null);
                        }}
                        placeholder="you@company.com"
                        disabled={isLoading}
                        className={`block w-full rounded-lg border pl-9 pr-3 py-2.5 text-xs text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 dark:placeholder-zinc-500 focus:outline-hidden focus:ring-2 transition-colors ${
                          emailError
                            ? 'border-red-400 focus:border-red-500 focus:ring-red-200 dark:focus:ring-red-900/40 bg-red-50/20'
                            : 'border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-950 focus:border-zinc-900 dark:focus:border-zinc-100 focus:ring-zinc-200 dark:focus:ring-zinc-800'
                        }`}
                      />
                    </div>
                    {emailError && (
                      <p className="text-[11px] font-medium text-red-600 dark:text-red-400" role="alert">
                        {emailError}
                      </p>
                    )}
                  </div>

                  {/* Gate 2: Mobile Number for WhatsApp with Worldwide Country Selector */}
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label
                        htmlFor="phone-input"
                        className="block text-xs font-semibold text-zinc-800 dark:text-zinc-200"
                      >
                        Mobile Phone Number (WhatsApp)
                      </label>
                      <span className="text-[10px] text-zinc-400">All Countries Supported</span>
                    </div>
                    <InternationalPhoneInput
                      id="phone-input"
                      value={phone}
                      onChange={(normalizedVal, isValid, err) => {
                        setPhone(normalizedVal);
                        if (phoneError) setPhoneError(err || null);
                      }}
                      disabled={isLoading}
                      error={phoneError}
                    />
                    <p className="text-[10px] text-zinc-500 dark:text-zinc-400">
                      {authMode === 'signup'
                        ? 'We will send a one-time passkey enrollment link to your WhatsApp upon email verification.'
                        : 'We will send a one-time biometric verification link to your WhatsApp upon email verification.'}
                    </p>
                  </div>

                  {/* Submit Button */}
                  <button
                    type="submit"
                    disabled={isLoading}
                    className="w-full flex items-center justify-center gap-2 rounded-lg bg-zinc-900 dark:bg-white px-4 py-2.5 text-xs font-semibold text-white dark:text-zinc-900 hover:bg-zinc-800 dark:hover:bg-zinc-100 disabled:opacity-50 transition-colors shadow-xs cursor-pointer focus:outline-hidden focus:ring-2 focus:ring-zinc-400"
                  >
                    {isLoading ? (
                      <>
                        <div className="h-3.5 w-3.5 border-2 border-white dark:border-zinc-900 border-t-transparent rounded-full animate-spin" />
                        <span>{authMode === 'signup' ? 'Creating Account & Sending Link...' : 'Initiating Authentication...'}</span>
                      </>
                    ) : (
                      <>
                        <span>{authMode === 'signup' ? 'Create Account & Verify Identity' : 'Sign In with Two-Channel Verification'}</span>
                        <ArrowRight className="h-3.5 w-3.5" />
                      </>
                    )}
                  </button>
                </form>
              )}

              {/* Bottom Mode Switcher */}
              <div className="pt-2 text-center border-t border-zinc-100 dark:border-zinc-800">
                {authMode === 'signup' ? (
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    Already have an account?{' '}
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode('signin');
                        setUseEmailFallbackForLogin(false);
                      }}
                      className="font-semibold text-zinc-900 dark:text-zinc-100 underline hover:opacity-80 cursor-pointer"
                    >
                      Sign In
                    </button>
                  </p>
                ) : (
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    New to Sentinel AI?{' '}
                    <button
                      type="button"
                      onClick={() => setAuthMode('signup')}
                      className="font-semibold text-zinc-900 dark:text-zinc-100 underline hover:opacity-80 cursor-pointer"
                    >
                      Create an account
                    </button>
                  </p>
                )}
              </div>
            </div>
          )}

          {flowStep === 'email_sent' && (
            <div className="space-y-5 text-center">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-100 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="h-6 w-6" />
              </div>

              <div className="space-y-1.5">
                <h2 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                  Step 1: Check your email
                </h2>
                <p className="text-xs text-zinc-600 dark:text-zinc-400">
                  We dispatched a passwordless sign-in link to:
                </p>
                <p className="text-xs font-mono font-semibold text-zinc-900 dark:text-zinc-100 bg-zinc-100 dark:bg-zinc-800 py-1 px-2.5 rounded-md inline-block max-w-full truncate">
                  {email}
                </p>
              </div>

              <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                Click the link in your email to satisfy Gate 1. Once confirmed, a single-use WhatsApp mobile challenge will automatically be issued to {maskPhoneNumber(phone)}.
              </p>

              {/* Dev Helper to Simulate Gate 1 Callback (strictly disabled in production) */}
              {process.env.NODE_ENV !== 'production' && (
                <div className="pt-2 p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-left space-y-2">
                  <div className="flex items-center justify-between text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                    <span className="flex items-center gap-1.5">
                      <Clock className="h-3.5 w-3.5 text-zinc-500" />
                      <span>Awaiting Email Link Click</span>
                    </span>
                    <span className="text-[10px] text-zinc-400">Tx: {activeTx.slice(0, 8)}...</span>
                  </div>
                  <p className="text-[11px] text-zinc-600 dark:text-zinc-400">
                    In development without SMTP delivery configured, you can confirm Gate 1 via an authenticated callback:
                  </p>
                  <button
                    type="button"
                    onClick={handleSimulateEmailGate}
                    disabled={isLoading}
                    className="w-full text-center py-1.5 px-3 rounded-md bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 text-xs font-semibold cursor-pointer disabled:opacity-50"
                  >
                    {isLoading ? 'Verifying Gate 1...' : 'Confirm Email Gate & Trigger WhatsApp'}
                  </button>
                </div>
              )}

              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => setFlowStep('input')}
                  className="flex items-center justify-center gap-1.5 text-xs text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 mx-auto cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Use different credentials</span>
                </button>
              </div>
            </div>
          )}

          {flowStep === 'mobile_waiting' && (
            <div className="space-y-5 text-center">
              <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 shadow-sm">
                <Fingerprint className="h-7 w-7 animate-pulse" />
              </div>

              <div className="space-y-1.5">
                <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 text-[10px] font-semibold mb-1">
                  <CheckCircle2 className="h-3 w-3" />
                  <span>Gate 1 Email Verified</span>
                </div>
                <h1 className="text-xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
                  Awaiting Mobile Fingerprint Authorization...
                </h1>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed max-w-sm mx-auto">
                  Authorization must be completed on your registered mobile device using your device&apos;s supported biometric authenticator.
                </p>
              </div>

              {/* Notification & Dispatch Status */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/70 p-4 text-left text-xs space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5">
                    <Smartphone className="h-4 w-4 text-zinc-600 dark:text-zinc-400" />
                    <span>Notification Delivery:</span>
                  </span>
                  <span className="text-[10px] font-mono text-zinc-400">
                    Tx: {activeTx.slice(0, 8)}...
                  </span>
                </div>

                {pushInfo.status === 'delivered' ? (
                  <div className="flex items-start gap-2 rounded-lg bg-emerald-50 dark:bg-emerald-950/30 p-2.5 border border-emerald-200 dark:border-emerald-900/40 text-emerald-800 dark:text-emerald-300">
                    <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
                    <div>
                      <p className="font-semibold text-xs">Web Push Notification Sent</p>
                      <p className="text-[11px] text-emerald-700/90 dark:text-emerald-300/80 mt-0.5">
                        Dispatched to your registered mobile browser. Open the notification to authorize.
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-start gap-2 rounded-lg bg-blue-50 dark:bg-blue-950/30 p-2.5 border border-blue-200 dark:border-blue-900/40 text-blue-900 dark:text-blue-200">
                    <Info className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400 mt-0.5" />
                    <div>
                      <p className="font-semibold text-xs">
                        {pushInfo.status === 'no_registered_devices'
                          ? 'No Registered Mobile Browser Found'
                          : 'Web Push Pending Delivery'}
                      </p>
                      <p className="text-[11px] text-blue-800/90 dark:text-blue-300/80 mt-0.5">
                        Tap the link below or scan the QR code on your mobile device to authorize and enroll it for instant push.
                      </p>
                    </div>
                  </div>
                )}

                {/* Visible, Accessible Mobile Device Registration Action */}
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-4 space-y-3.5">
                  <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-2.5">
                    <div className="flex items-center gap-2">
                      <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-blue-100 dark:bg-blue-950/60 text-blue-700 dark:text-blue-400">
                        <QrCode className="h-4 w-4" />
                      </div>
                      <div>
                        <h2 className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                          Register Mobile Device
                        </h2>
                        <p className="text-[10px] text-zinc-500 dark:text-zinc-400">
                          Scan or open securely on your phone
                        </p>
                      </div>
                    </div>
                    <span className="inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-medium bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300">
                      Short-lived Link
                    </span>
                  </div>

                  {whatsappInfo?.mobileVerificationUrl ? (
                    <div className="space-y-3.5">
                      {/* QR Code Presentation */}
                      {qrCodeDataUrl ? (
                        <div className="flex flex-col items-center justify-center py-1">
                          <div className="rounded-xl border border-zinc-200 dark:border-zinc-700 bg-white p-2 shadow-xs">
                            <img
                              src={qrCodeDataUrl}
                              alt="Scan with mobile camera to register device"
                              className="h-40 w-40 rounded-lg block"
                            />
                          </div>
                          <p className="mt-2 text-[11px] text-zinc-500 dark:text-zinc-400 text-center flex items-center gap-1.5">
                            <Smartphone className="h-3.5 w-3.5 text-zinc-400" />
                            <span>Scan with your mobile camera to enroll</span>
                          </p>
                        </div>
                      ) : (
                        <div className="flex h-32 items-center justify-center">
                          <div className="h-5 w-5 border-2 border-zinc-900 dark:border-white border-t-transparent rounded-full animate-spin" />
                        </div>
                      )}

                      {/* Action Buttons: Copy link & Open directly */}
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                        <button
                          type="button"
                          onClick={handleCopyMobileLink}
                          className="inline-flex items-center justify-center gap-1.5 w-full py-2 px-3 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 hover:bg-zinc-100 dark:bg-zinc-800 dark:hover:bg-zinc-700/80 text-zinc-800 dark:text-zinc-200 text-xs font-medium transition-colors cursor-pointer"
                        >
                          {copiedLink ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                              <span className="text-emerald-700 dark:text-emerald-300 font-semibold">
                                Link Copied!
                              </span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5 text-zinc-500 dark:text-zinc-400" />
                              <span>Copy Mobile Link</span>
                            </>
                          )}
                        </button>

                        <a
                          href={whatsappInfo.mobileVerificationUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center justify-center gap-1.5 w-full py-2 px-3 rounded-lg bg-zinc-900 hover:bg-zinc-800 dark:bg-white dark:hover:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-semibold transition-colors shadow-xs"
                        >
                          <span>Open Mobile Verification</span>
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      </div>
                    </div>
                  ) : (
                    <div className="py-4 text-center space-y-2">
                      <div className="h-5 w-5 border-2 border-zinc-900 dark:border-white border-t-transparent rounded-full animate-spin mx-auto" />
                      <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Generating secure single-use mobile challenge...
                      </p>
                    </div>
                  )}
                </div>
              </div>

              {/* Pending Indicator & Expiration Countdown */}
              <div className="flex items-center justify-between px-1 text-xs text-zinc-500 dark:text-zinc-400">
                <div className="flex items-center gap-2">
                  <div className="h-2 w-2 rounded-full bg-blue-500 animate-ping" />
                  <span>Waiting for mobile authorization signal...</span>
                </div>
                {secondsRemaining !== null && (
                  <div className="flex items-center gap-1 font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                    <Clock className="h-3.5 w-3.5 text-zinc-400" />
                    <span>
                      Expires in {formatCountdown(secondsRemaining)}
                    </span>
                  </div>
                )}
              </div>

              {/* Accessible Cancel Option */}
              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setFlowStep('input');
                    setActiveTx('');
                  }}
                  className="w-full py-2 px-3 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                >
                  Cancel pending attempt
                </button>
              </div>
            </div>
          )}

          {/* FLOW STEP: PUSH-TO-APPROVE WAITING SCREEN */}
          {flowStep === 'push_waiting' && (
            <div className="space-y-5 text-center">
              {/* Header Icon with Dynamic Pulse */}
              <div className="relative mx-auto flex h-16 w-16 items-center justify-center rounded-2xl bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 shadow-lg">
                {pushState === 'REJECTED' ? (
                  <AlertTriangle className="h-8 w-8 text-rose-500" />
                ) : pushState === 'EXPIRED' ? (
                  <Clock className="h-8 w-8 text-amber-500" />
                ) : pushState === 'AWAITING_PASSKEY' ? (
                  <Fingerprint className="h-8 w-8 text-emerald-400 animate-pulse" />
                ) : (
                  <>
                    <Smartphone className="h-8 w-8" />
                    <span className="absolute -top-1 -right-1 flex h-4 w-4">
                      <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                      <span className="relative inline-flex rounded-full h-4 w-4 bg-emerald-500" />
                    </span>
                  </>
                )}
              </div>

              {/* Title & Status */}
              <div className="space-y-1.5">
                <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 text-[11px] font-semibold mb-1">
                  <Shield className="h-3.5 w-3.5 text-emerald-500" />
                  <span>SentinelAI Push-To-Approve</span>
                </div>

                <h1 className="text-xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
                  {pushState === 'REJECTED'
                    ? 'Login Rejected on Mobile'
                    : pushState === 'EXPIRED'
                    ? 'Login Request Expired'
                    : pushState === 'AWAITING_PASSKEY'
                    ? 'Approval Received — Verify Passkey'
                    : 'Waiting for Phone Approval...'}
                </h1>

                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed max-w-sm mx-auto">
                  {pushState === 'REJECTED'
                    ? 'The login request was declined on your mobile device.'
                    : pushState === 'EXPIRED'
                    ? 'The 4-minute authorization window has expired.'
                    : pushState === 'AWAITING_PASSKEY'
                    ? 'Please authorize using your fingerprint or Face ID on your mobile device.'
                    : `We sent a push notification to ${maskPhoneNumber(phone)}. Tap "Yes, it's me" on your device.`}
                </p>
              </div>

              {/* Status Card & Live Timer */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/70 p-4 text-left text-xs space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-200/60 dark:border-zinc-800/60">
                  <span className="text-zinc-500 dark:text-zinc-400">Target Device</span>
                  <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                    {maskPhoneNumber(phone)}
                  </span>
                </div>

                <div className="flex items-center justify-between pb-2 border-b border-zinc-200/60 dark:border-zinc-800/60">
                  <span className="text-zinc-500 dark:text-zinc-400">Current State</span>
                  <span
                    className={`font-semibold px-2 py-0.5 rounded text-[11px] ${
                      pushState === 'REJECTED'
                        ? 'bg-rose-100 dark:bg-rose-950/60 text-rose-700 dark:text-rose-400'
                        : pushState === 'EXPIRED'
                        ? 'bg-amber-100 dark:bg-amber-950/60 text-amber-700 dark:text-amber-400'
                        : pushState === 'AWAITING_PASSKEY'
                        ? 'bg-emerald-100 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 animate-pulse'
                        : 'bg-blue-100 dark:bg-blue-950/60 text-blue-700 dark:text-blue-400'
                    }`}
                  >
                    {pushState === 'REJECTED'
                      ? 'Login Rejected'
                      : pushState === 'EXPIRED'
                      ? 'Request Expired'
                      : pushState === 'AWAITING_PASSKEY'
                      ? 'Passkey Verification Pending'
                      : 'Waiting for Phone Approval'}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-zinc-500 dark:text-zinc-400 flex items-center gap-1.5">
                    <Clock className="h-3.5 w-3.5 text-zinc-400" />
                    <span>Time Remaining</span>
                  </span>
                  <span className="font-mono font-bold text-zinc-800 dark:text-zinc-200">
                    {formatCountdown(pushSecondsRemaining)}
                  </span>
                </div>
              </div>

              {/* If Rejected or Expired, provide immediate Try Again button */}
              {(pushState === 'REJECTED' || pushState === 'EXPIRED') && (
                <button
                  type="button"
                  onClick={() => {
                    clearPendingPushStorage();
                    setFlowStep('input');
                    setPushTx('');
                    setPushExpiresAt(null);
                  }}
                  className="w-full py-2.5 px-4 rounded-lg bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 text-xs font-semibold hover:opacity-90 transition-opacity cursor-pointer shadow-xs"
                >
                  Try Again
                </button>
              )}

              {/* Fallback Option: QR Code / Direct Link */}
              {pushState !== 'REJECTED' && pushState !== 'EXPIRED' && (
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => setShowPushQrFallback((prev) => !prev)}
                    className="text-xs text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 underline cursor-pointer"
                  >
                    {showPushQrFallback
                      ? 'Hide manual verification options'
                      : 'Didn’t receive a notification? Scan QR Code or open approval link'}
                  </button>

                  {showPushQrFallback && (
                    <div className="mt-3 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 space-y-3">
                      {pushQrCodeUrl ? (
                        <div className="flex flex-col items-center justify-center">
                          <div className="rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white p-2">
                            <img
                              src={pushQrCodeUrl}
                              alt="Scan with phone camera to approve"
                              className="h-36 w-36 rounded block"
                            />
                          </div>
                          <p className="mt-2 text-[11px] text-zinc-500 dark:text-zinc-400">
                            Scan with your mobile camera to approve immediately
                          </p>
                        </div>
                      ) : (
                        <div className="h-28 flex items-center justify-center">
                          <div className="h-5 w-5 border-2 border-zinc-900 dark:border-white border-t-transparent rounded-full animate-spin" />
                        </div>
                      )}

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                        <button
                          type="button"
                          onClick={handleCopyPushMobileLink}
                          className="inline-flex items-center justify-center gap-1.5 w-full py-2 px-3 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 hover:bg-zinc-100 dark:bg-zinc-800 dark:hover:bg-zinc-700/80 text-zinc-800 dark:text-zinc-200 text-xs font-medium transition-colors cursor-pointer"
                        >
                          {copiedPushLink ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                              <span className="text-emerald-700 dark:text-emerald-300 font-semibold">
                                Link Copied!
                              </span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5 text-zinc-500 dark:text-zinc-400" />
                              <span>Copy Approval Link</span>
                            </>
                          )}
                        </button>

                        {pushMobileUrl && (
                          <a
                            href={pushMobileUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center justify-center gap-1.5 w-full py-2 px-3 rounded-lg bg-zinc-900 hover:bg-zinc-800 dark:bg-white dark:hover:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-semibold transition-colors shadow-xs"
                          >
                            <span>Open Approval Page</span>
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Secondary Alternate Flow & Cancel Options */}
              <div className="pt-2 space-y-2 border-t border-zinc-100 dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => {
                    clearPendingPushStorage();
                    setUseEmailFallbackForLogin(true);
                    setFlowStep('input');
                    setPushTx('');
                    setPushExpiresAt(null);
                  }}
                  className="w-full text-center text-xs text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 underline cursor-pointer"
                >
                  Sign in with Email verification instead
                </button>

                <button
                  type="button"
                  onClick={() => {
                    clearPendingPushStorage();
                    setFlowStep('input');
                    setPushTx('');
                    setPushExpiresAt(null);
                  }}
                  className="w-full py-2 px-3 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                >
                  Cancel and return to Sign In
                </button>
              </div>
            </div>
          )}


          {flowStep === 'completing' && (
            <div className="space-y-4 text-center py-6">
              <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full bg-emerald-100 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="h-8 w-8" />
              </div>
              <div className="space-y-1">
                <h2 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                  Two-Channel Authorization Verified!
                </h2>
                <p className="text-xs text-zinc-600 dark:text-zinc-400">
                  Establishing secure authenticated session and navigating to dashboard...
                </p>
              </div>
              <div className="h-5 w-5 border-2 border-zinc-900 dark:border-white border-t-transparent rounded-full animate-spin mx-auto" />
            </div>
          )}

          {/* Privacy Note */}
          <div className="border-t border-zinc-100 dark:border-zinc-800/80 pt-4 text-center">
            <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
              We don&apos;t use your security scans for advertising. See our{' '}
              <button
                type="button"
                onClick={() => setShowPrivacyModal(true)}
                className="underline hover:text-zinc-800 dark:hover:text-zinc-200 cursor-pointer font-medium"
              >
                Privacy Policy
              </button>{' '}
              to learn how your data is handled.
            </p>
          </div>
        </div>

        {/* Footer Links */}
        <div className="text-center text-xs text-zinc-400 space-x-4">
          <button
            type="button"
            onClick={() => setShowPrivacyModal(true)}
            className="hover:text-zinc-600 dark:hover:text-zinc-300 underline"
          >
            Privacy Policy
          </button>
          <span>•</span>
          <button
            type="button"
            onClick={() => setShowTermsModal(true)}
            className="hover:text-zinc-600 dark:hover:text-zinc-300 underline"
          >
            Terms of Service
          </button>
        </div>
      </div>

      {/* Privacy Policy Modal */}
      {showPrivacyModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-6 space-y-4 shadow-xl max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-3">
              <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Shield className="h-4 w-4" />
                <span>Sentinel AI Privacy Commitment</span>
              </h3>
              <button
                type="button"
                onClick={() => setShowPrivacyModal(false)}
                className="text-xs text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer p-1"
              >
                ✕ Close
              </button>
            </div>
            <div className="text-xs text-zinc-600 dark:text-zinc-400 space-y-3 leading-relaxed">
              <p>
                <strong>Two-Channel Security:</strong> Sentinel AI enforces two sequential verification channels (Email and WhatsApp Mobile Biometrics) to prevent credential stuffing and account takeover.
              </p>
              <p>
                <strong>Zero Password Exposure:</strong> We never store passwords or bearer tokens on mobile devices. WebAuthn platform authenticators authenticate using public key cryptography.
              </p>
              <p>
                <strong>Zero Advertising Exploitation:</strong> We never monetize, sell, or rent your scanning telemetry to ad networks or third parties.
              </p>
            </div>
            <div className="pt-2 text-right">
              <button
                type="button"
                onClick={() => setShowPrivacyModal(false)}
                className="px-4 py-2 rounded-lg bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 text-xs font-semibold cursor-pointer"
              >
                Understood
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Terms Modal */}
      {showTermsModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-6 space-y-4 shadow-xl max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-3">
              <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Lock className="h-4 w-4" />
                <span>Terms of Service</span>
              </h3>
              <button
                type="button"
                onClick={() => setShowTermsModal(false)}
                className="text-xs text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer p-1"
              >
                ✕ Close
              </button>
            </div>
            <div className="text-xs text-zinc-600 dark:text-zinc-400 space-y-3 leading-relaxed">
              <p>
                Sentinel AI provides personal threat analysis and cybersecurity intelligence on an as-is basis. You agree to submit only links, files, and emails that you own or have explicit authorization to inspect.
              </p>
            </div>
            <div className="pt-2 text-right">
              <button
                type="button"
                onClick={() => setShowTermsModal(false)}
                className="px-4 py-2 rounded-lg bg-zinc-900 text-white dark:bg-white dark:text-zinc-900 text-xs font-semibold cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-[calc(100vh-3.5rem)] flex items-center justify-center">
          <div className="h-6 w-6 border-2 border-zinc-900 dark:border-white border-t-transparent rounded-full animate-spin" />
        </div>
      }
    >
      <LoginFormContent />
    </Suspense>
  );
}
