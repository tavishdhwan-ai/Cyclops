import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

const BACKEND_URL =
  process.env.SENTINEL_BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

async function forwardUserRequest(request: NextRequest, pathParts: string[]) {
  const path = pathParts.join('/');
  const targetUrl = new URL(`/api/user/${path}`, BACKEND_URL);

  request.nextUrl.searchParams.forEach((value, key) => {
    targetUrl.searchParams.set(key, value);
  });

  const headers = new Headers();
  const strippedHeaders = new Set(['host', 'connection', 'keep-alive', 'transfer-encoding']);
  request.headers.forEach((value, key) => {
    if (!strippedHeaders.has(key.toLowerCase())) {
      headers.set(key, value);
    }
  });

  // Prefer authoritative HttpOnly sentinel_session cookie over client headers
  const sessionCookie = request.cookies.get('sentinel_session')?.value;
  if (sessionCookie) {
    headers.set('Authorization', `Bearer ${sessionCookie}`);
  }

  let body: BodyInit | undefined = undefined;
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    const contentType = request.headers.get('content-type') || '';
    if (contentType.includes('multipart/form-data')) {
      // Forward raw arrayBuffer/formData for avatar uploads
      body = await request.arrayBuffer();
    } else {
      body = await request.text();
    }
  }

  try {
    const backendRes = await fetch(targetUrl.toString(), {
      method: request.method,
      headers,
      body,
      cache: 'no-store',
      signal: AbortSignal.timeout(25000),
    });

    const responseData = await backendRes.text();
    return new NextResponse(responseData, {
      status: backendRes.status,
      headers: {
        'Content-Type': backendRes.headers.get('content-type') || 'application/json',
        'Cache-Control': 'no-store',
      },
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        error: 'Backend Connection Failed',
        message: 'Could not communicate with Sentinel AI backend user service.',
        detail: err instanceof Error ? err.message : String(err),
      },
      { status: 503 }
    );
  }
}

export async function GET(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const resolved = await params;
  return forwardUserRequest(request, resolved.path);
}

export async function POST(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const resolved = await params;
  return forwardUserRequest(request, resolved.path);
}

export async function DELETE(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const resolved = await params;
  return forwardUserRequest(request, resolved.path);
}
