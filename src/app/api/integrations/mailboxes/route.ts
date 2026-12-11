import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

const BACKEND_URL =
  process.env.SENTINEL_BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

export async function GET(request: NextRequest) {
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

  try {
    const targetUrl = new URL('/api/integrations/mailboxes', BACKEND_URL);
    const backendRes = await fetch(targetUrl.toString(), {
      method: 'GET',
      headers: { Authorization: authHeader },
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

