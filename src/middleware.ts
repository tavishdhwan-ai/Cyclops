import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { sanitizeRedirectPath } from './lib/authUtils';

const BACKEND_URL =
  process.env.SENTINEL_BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

// Routes requiring a cryptographically verified two-channel Cyclops session
const PROTECTED_PREFIXES = [
  '/dashboard',
  '/url-scanner',
  '/emails',
  '/document-scanner',
  '/history',
  '/activity',
  '/alerts',
  '/settings',
  '/onboarding',
];

const VERIFIED_CACHE_TTL_MS = 10_000;
const MAX_CACHE_ENTRIES = 256;
const BACKEND_VERIFY_TIMEOUT_MS = 8_000;

type VerifyOutcome =
  | { kind: 'ok' }
  | { kind: 'rejected'; reason: string }
  | { kind: 'unavailable'; status?: number };

// Bounded per-isolate cache of backend-verified session hashes and in-flight request deduplication.
// Never accepts a token solely on cookie existence; always requires prior FastAPI cryptographic verification.
const verifiedSessionCache = new Map<string, number>();
const inFlightVerifications = new Map<string, Promise<VerifyOutcome>>();

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4);
    const json = atob(padded);
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * Fast fail-closed structural & expiry pre-check in Edge before calling FastAPI.
 * Rejects malformed, non-HS256, Gate-1-only, or expired JWTs in <1ms; never grants access on its own.
 */
function prevalidateTokenShape(token: string): { valid: boolean; reason?: string; expMs?: number } {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return { valid: false, reason: 'malformed_jwt' };
  }
  const header = decodeBase64UrlJson(parts[0]);
  const payload = decodeBase64UrlJson(parts[1]);
  if (!header || !payload) {
    return { valid: false, reason: 'malformed_jwt_payload' };
  }
  if (String(header.alg || '').toUpperCase() !== 'HS256') {
    return { valid: false, reason: 'disallowed_jwt_alg' };
  }
  if (
    payload.purpose !== 'cyclops_two_channel_session' ||
    payload.iss !== 'cyclops-auth' ||
    payload.aud !== 'cyclops-app' ||
    typeof payload.sub !== 'string' ||
    !payload.sub ||
    typeof payload.session_id !== 'string' ||
    !payload.session_id ||
    typeof payload.transaction_id !== 'string' ||
    !payload.transaction_id ||
    Number(payload.security_tier || 0) < 2
  ) {
    return { valid: false, reason: 'incorrect_jwt_claims' };
  }
  const expSec = Number(payload.exp || 0);
  if (!Number.isFinite(expSec) || expSec * 1000 <= Date.now()) {
    return { valid: false, reason: 'expired_session' };
  }
  return { valid: true, expMs: expSec * 1000 };
}

async function hashSessionToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function setCacheEntry(tokenHash: string, validUntilMs: number) {
  if (verifiedSessionCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = verifiedSessionCache.keys().next().value;
    if (oldestKey) verifiedSessionCache.delete(oldestKey);
  }
  verifiedSessionCache.set(tokenHash, validUntilMs);
}

async function verifySessionWithBackend(
  token: string,
  tokenHash: string,
  expMs: number,
  userAgent: string,
  pathname: string
): Promise<VerifyOutcome> {
  const existing = inFlightVerifications.get(tokenHash);
  if (existing) {
    return existing;
  }

  const verifyPromise = (async (): Promise<VerifyOutcome> => {
    try {
      const verifyUrl = new URL('/api/auth/session?mode=verify', BACKEND_URL).toString();
      const fetchOpts: RequestInit = {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
          'User-Agent': userAgent,
        },
        cache: 'no-store',
        signal: AbortSignal.timeout(BACKEND_VERIFY_TIMEOUT_MS),
      };
      let verifyRes: Response;
      try {
        verifyRes = await fetch(verifyUrl, fetchOpts);
      } catch {
        // Retry once immediately on transient keep-alive socket reset
        verifyRes = await fetch(verifyUrl, {
          ...fetchOpts,
          signal: AbortSignal.timeout(BACKEND_VERIFY_TIMEOUT_MS),
        });
      }

      if (verifyRes.ok) {
        const validUntil = Math.min(Date.now() + VERIFIED_CACHE_TTL_MS, expMs);
        setCacheEntry(tokenHash, validUntil);
        return { kind: 'ok' };
      }

      if (verifyRes.status === 401 || verifyRes.status === 403) {
        verifiedSessionCache.delete(tokenHash);
        const reason = verifyRes.headers.get('x-cyclops-auth-reason') || 'invalid_session';
        return { kind: 'rejected', reason };
      }

      console.warn(`[middleware] Backend unavailable (${verifyRes.status}) while checking session for ${pathname}`);
      return { kind: 'unavailable', status: verifyRes.status };
    } catch (err) {
      console.warn(
        `[middleware] Backend unreachable while verifying session for ${pathname}:`,
        err instanceof Error ? err.message : String(err)
      );
      return { kind: 'unavailable' };
    } finally {
      inFlightVerifications.delete(tokenHash);
    }
  })();

  inFlightVerifications.set(tokenHash, verifyPromise);
  return verifyPromise;
}

function buildRedirectToLogin(request: NextRequest, clearSessionCookie: boolean) {
  const { pathname, search } = request.nextUrl;
  const loginUrl = new URL('/login', request.url);
  const fullTarget = search ? `${pathname}${search}` : pathname;
  const sanitizedNext = sanitizeRedirectPath(fullTarget, '/dashboard');
  loginUrl.searchParams.set('next', sanitizedNext);

  const response = NextResponse.redirect(loginUrl);
  response.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  response.headers.set('Vary', 'Cookie');
  if (clearSessionCookie) {
    response.cookies.delete('sentinel_session');
  }
  return response;
}

export async function middleware(request: NextRequest) {
  const { pathname, search } = request.nextUrl;

  const isProtected = PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );

  if (!isProtected) {
    return NextResponse.next();
  }

  const tStart = Date.now();
  const isRscRequest =
    request.headers.get('rsc') === '1' ||
    request.headers.has('next-router-state-tree') ||
    request.nextUrl.searchParams.has('_rsc');

  // Cookie existence is NEVER sufficient on its own:
  // FastAPI authoritatively verifies signature, claims, expiry, and PostgreSQL revocation.
  const sentinelSession = request.cookies.get('sentinel_session')?.value;
  if (!sentinelSession) {
    return buildRedirectToLogin(request, false);
  }

  const shape = prevalidateTokenShape(sentinelSession);
  if (!shape.valid || !shape.expMs) {
    console.warn(`[middleware] Fast-rejected invalid session token for ${pathname}: reason=${shape.reason}`);
    return buildRedirectToLogin(request, true);
  }

  const tokenHash = await hashSessionToken(sentinelSession);
  const cachedUntil = verifiedSessionCache.get(tokenHash);
  if (cachedUntil && cachedUntil > Date.now()) {
    const response = NextResponse.next();
    response.headers.set('Cache-Control', 'private, no-store');
    response.headers.set('Vary', 'Cookie');
    response.headers.set('X-Cyclops-MW-Cache', 'hit');
    response.headers.set('X-Cyclops-MW-Dur', `${Date.now() - tStart}ms`);
    return response;
  }

  const hadInFlight = inFlightVerifications.has(tokenHash);
  const outcome = await verifySessionWithBackend(
    sentinelSession,
    tokenHash,
    shape.expMs,
    request.headers.get('user-agent') || 'cyclops-edge-middleware',
    pathname
  );
  const durMs = Date.now() - tStart;

  if (outcome.kind === 'ok') {
    console.info(
      `[middleware] path=${pathname} rsc=${isRscRequest} outcome=ok cache=${hadInFlight ? 'dedup' : 'miss'} dur_ms=${durMs}`
    );
    const response = NextResponse.next();
    response.headers.set('Cache-Control', 'private, no-store');
    response.headers.set('Vary', 'Cookie');
    response.headers.set('X-Cyclops-MW-Cache', hadInFlight ? 'dedup' : 'miss');
    response.headers.set('X-Cyclops-MW-Dur', `${durMs}ms`);
    return response;
  }

  if (outcome.kind === 'rejected') {
    console.warn(
      `[middleware] path=${pathname} rsc=${isRscRequest} outcome=rejected reason=${outcome.reason} dur_ms=${durMs}`
    );
    return buildRedirectToLogin(request, true);
  }

  console.warn(
    `[middleware] path=${pathname} rsc=${isRscRequest} outcome=unavailable status=${outcome.status ?? 'network'} dur_ms=${durMs}`
  );

  // Preserve session cookie and route user to recovery screen cleanly.
  // For Next.js App Router RSC requests, use a 307 redirect so client navigation transitions
  // visibly to /session-unavailable instead of failing silently on a 503 HTML rewrite.
  const unavailableUrl = new URL('/session-unavailable', request.url);
  const fullTarget = search ? `${pathname}${search}` : pathname;
  unavailableUrl.searchParams.set('next', sanitizeRedirectPath(fullTarget, '/dashboard'));

  const outRes = isRscRequest
    ? NextResponse.redirect(unavailableUrl)
    : NextResponse.rewrite(unavailableUrl, { status: 503 });
  outRes.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  outRes.headers.set('Vary', 'Cookie');
  return outRes;
}

export const config = {
  matcher: [
    '/dashboard/:path*',
    '/url-scanner/:path*',
    '/emails/:path*',
    '/document-scanner/:path*',
    '/history/:path*',
    '/activity/:path*',
    '/alerts/:path*',
    '/settings/:path*',
    '/onboarding/:path*',
  ],
};
