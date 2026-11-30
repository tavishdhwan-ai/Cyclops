import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

const BACKEND_URL =
  process.env.SENTINEL_BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

async function forwardRequest(request: NextRequest, pathParts: string[]) {
  const path = pathParts.join('/');
  const targetUrl = new URL(`/api/auth/${path}`, BACKEND_URL);

  // Copy query parameters
  request.nextUrl.searchParams.forEach((value, key) => {
    targetUrl.searchParams.set(key, value);
  });

  const headers = new Headers();
  const strippedHeaders = new Set(['host', 'content-length', 'connection', 'keep-alive', 'transfer-encoding']);
  request.headers.forEach((value, key) => {
    if (!strippedHeaders.has(key.toLowerCase())) {
      headers.set(key, value);
    }
  });

  // Authoritative HttpOnly sentinel_session cookie takes precedence for session checks and logout
  const sessionCookie = request.cookies.get('sentinel_session')?.value;
  if (path === 'session' && !sessionCookie && !request.headers.get('authorization')) {
    return NextResponse.json(
      {
        authenticated: false,
        code: 'missing_session_cookie',
        detail: 'No active Cyclops session cookie found.',
      },
      { status: 401, headers: { 'Cache-Control': 'no-store' } }
    );
  }

  if ((path === 'logout' || path === 'session') && sessionCookie) {
    headers.set('Authorization', `Bearer ${sessionCookie}`);
  }

  let body: BodyInit | undefined = undefined;
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    body = await request.text();
    if (headers.get('content-type')?.includes('application/json')) {
      headers.set('Content-Type', 'application/json');
    }
  }

  try {
    let backendRes: Response;
    try {
      backendRes = await fetch(targetUrl.toString(), {
        method: request.method,
        headers,
        body,
        cache: 'no-store',
        signal: AbortSignal.timeout(25000),
      });
    } catch (firstErr) {
      // Retry idempotent GET once on transient keep-alive socket reset (e.g., ECONNRESET)
      if (request.method === 'GET') {
        backendRes = await fetch(targetUrl.toString(), {
          method: 'GET',
          headers,
          cache: 'no-store',
          signal: AbortSignal.timeout(25000),
        });
      } else {
        throw firstErr;
      }
    }

    const responseData = await backendRes.text();
    let json: Record<string, unknown> | null = null;
    try {
      json = JSON.parse(responseData) as Record<string, unknown>;
    } catch {
      // Non-JSON response
    }

    const respHeaders: Record<string, string> = {
      'Content-Type': backendRes.headers.get('content-type') || 'application/json',
      'Cache-Control': 'no-store',
    };
    const authReason = backendRes.headers.get('x-cyclops-auth-reason');
    if (authReason) {
      respHeaders['X-Cyclops-Auth-Reason'] = authReason;
    }

    const response = new NextResponse(responseData, {
      status: backendRes.status,
      headers: respHeaders,
    });

    // If session completion succeeded, set authoritative HttpOnly cookie
    const isHttps =
      request.nextUrl.protocol === 'https:' ||
      request.headers.get('x-forwarded-proto') === 'https';

    if ((path === 'complete' || path.endsWith('/complete')) && backendRes.ok && typeof json?.sessionToken === 'string') {
      response.cookies.set({
        name: 'sentinel_session',
        value: json.sessionToken,
        httpOnly: true,
        secure: isHttps,
        sameSite: 'lax',
        path: '/',
        maxAge: 60 * 60 * 24 * 7, // 7 days
      });
    }

    // Clear cookie on explicit logout or explicit cryptographic 401 rejection on /session.
    // NEVER delete cookie on 5xx / 503 backend/database outages or cold starts.
    if (path === 'logout' || (path === 'session' && backendRes.status === 401)) {
      response.cookies.delete('sentinel_session');
    }

    return response;
  } catch (err: unknown) {
    const correlationId = `corr_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`;
    console.error(`[${correlationId}] Backend communication failed for /api/auth/${path}:`, err instanceof Error ? err.message : String(err));
    return NextResponse.json(
      {
        error: 'Backend Connection Failed',
        code: 'backend_unavailable',
        temporaryUnavailable: true,
        message: 'Could not communicate with Sentinel AI backend authentication service. Please verify that the backend is running.',
        detail: 'Could not communicate with Sentinel AI backend authentication service. Please verify that the backend is running.',
        correlationId,
      },
      { status: 503, headers: { 'Cache-Control': 'no-store' } }
    );
  }
}

export async function GET(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const resolved = await params;
  return forwardRequest(request, resolved.path);
}

export async function POST(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const resolved = await params;
  return forwardRequest(request, resolved.path);
}
