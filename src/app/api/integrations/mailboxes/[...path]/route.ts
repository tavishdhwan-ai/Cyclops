import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

const BACKEND_URL =
  process.env.SENTINEL_BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';
const ALLOWED_SUBPATHS = new Set(['discover', 'connect']);

function verifySameOriginCsrf(request: NextRequest): boolean {
  const csrfHeader = request.headers.get('x-cyclops-csrf');
  const requestedWith = request.headers.get('x-requested-with');
  if (csrfHeader !== '1' && requestedWith !== 'XMLHttpRequest') {
    return false;
  }
  const host = (request.headers.get('x-forwarded-host') || request.headers.get('host') || '').toLowerCase();
  const origin = request.headers.get('origin');
  const referer = request.headers.get('referer');
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (host && originHost !== host) return false;
    } catch {
      return false;
    }
  } else if (referer) {
    try {
      const refererHost = new URL(referer).host.toLowerCase();
      if (host && refererHost !== host) return false;
    } catch {
      return false;
    }
  } else {
    return false;
  }
  return true;
}

async function forwardMailboxRequest(request: NextRequest, pathParts: string[]) {
  const path = pathParts.join('/').replace(/^\/+|\/+$/g, '');
  const isDisconnect = request.method === 'POST' && /^[a-zA-Z0-9_-]+\/disconnect$/.test(path);

  if (!ALLOWED_SUBPATHS.has(path) && !isDisconnect) {
    return NextResponse.json({ error: 'Not Found', detail: 'Unknown mailbox endpoint.' }, { status: 404 });
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    if (!verifySameOriginCsrf(request)) {
      return NextResponse.json(
        { error: 'CSRF Validation Failed', code: 'csrf_failed' },
        { status: 403 }
      );
    }
  }

  const sessionCookie = request.cookies.get('sentinel_session')?.value;
  const authHeader = sessionCookie
    ? `Bearer ${sessionCookie}`
    : request.headers.get('authorization') || '';

  if (!authHeader) {
    return NextResponse.json(
      { error: 'Authentication Required', code: 'session_required' },
      { status: 401 }
    );
  }

  const targetUrl = new URL(`/api/integrations/mailboxes/${path}`, BACKEND_URL);
  const headers = new Headers();
  headers.set('Authorization', authHeader);
  const ua = request.headers.get('user-agent');
  if (ua) headers.set('User-Agent', ua);

  let body: BodyInit | undefined = undefined;
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    headers.set('Content-Type', request.headers.get('content-type') || 'application/json');
    body = await request.text();
  }

  try {
    const backendRes = await fetch(targetUrl.toString(), {
      method: request.method,
      headers,
      body,
      cache: 'no-store',
    });
    const text = await backendRes.text();
    return new NextResponse(text, {
      status: backendRes.status,
      headers: {
        'Content-Type': backendRes.headers.get('content-type') || 'application/json',
        'Cache-Control': 'no-store',
      },
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        error: 'Service Unavailable',
        code: 'temporary_unavailable',
        detail: err instanceof Error ? err.message : String(err),
      },
      { status: 503 }
    );
  }
}

export async function POST(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const resolved = await params;
  return forwardMailboxRequest(request, resolved.path || []);
}

