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

  // Cookie existence is NEVER sufficient on its own:
  // FastAPI authoritatively verifies signature, claims, expiry, and PostgreSQL revocation.
  const sentinelSession = request.cookies.get('sentinel_session')?.value;
  if (!sentinelSession) {
    return buildRedirectToLogin(request, false);
  }

  try {
    const verifyRes = await fetch(new URL('/api/auth/session', BACKEND_URL).toString(), {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${sentinelSession}`,
        'User-Agent': request.headers.get('user-agent') || 'cyclops-edge-middleware',
      },
      cache: 'no-store',
      signal: AbortSignal.timeout(15000),
    });

    if (verifyRes.ok) {
      const response = NextResponse.next();
      response.headers.set('Cache-Control', 'private, no-store');
      response.headers.set('Vary', 'Cookie');
      return response;
    }

    if (verifyRes.status === 401 || verifyRes.status === 403) {
      const reason = verifyRes.headers.get('x-cyclops-auth-reason') || 'invalid_session';
      console.warn(`[middleware] Session rejected by backend for ${pathname}: reason=${reason}`);
      return buildRedirectToLogin(request, true);
    }

    // Backend configuration error or temporary outage (5xx / 503):
    // Do NOT delete the user's cookie or redirect to /login.
    console.warn(`[middleware] Backend unavailable (${verifyRes.status}) while checking session for ${pathname}`);
  } catch (err) {
    console.warn(
      `[middleware] Backend unreachable while verifying session for ${pathname}:`,
      err instanceof Error ? err.message : String(err)
    );
  }

  // Preserve session cookie and block protected UI until backend verifies session
  const unavailableUrl = new URL('/session-unavailable', request.url);
  const fullTarget = search ? `${pathname}${search}` : pathname;
  unavailableUrl.searchParams.set('next', sanitizeRedirectPath(fullTarget, '/dashboard'));
  const rewriteRes = NextResponse.rewrite(unavailableUrl, { status: 503 });
  rewriteRes.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  rewriteRes.headers.set('Vary', 'Cookie');
  return rewriteRes;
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
