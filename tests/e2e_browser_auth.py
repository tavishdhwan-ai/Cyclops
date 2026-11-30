"""
Real Browser End-to-End Authentication & Protected Navigation Regression Suite.

Spins up:
1. Real FastAPI backend (uvicorn) with isolated temporary SQLite DB and explicit signing keys.
2. Real Next.js production server (`next start`) built with middleware, proxies, and AuthContext.
3. Real Headless Microsoft Edge (Chromium) browser driven via Chrome DevTools Protocol (CDP),
   configured with a real FIDO2 CTAP2 Virtual WebAuthn Authenticator (`WebAuthn.addVirtualAuthenticator`).

Verifies:
- Unauthenticated protection on all guarded routes (/settings, /url-scanner, /emails, /document-scanner, /history).
- Workflow B: Email verification (Supabase Gate-1 HS256 JWT) -> Mobile Virtual WebAuthn registration
  -> Session finalization -> HttpOnly sentinel_session cookie -> Protected navigation (client clicks + direct URLs)
  -> Connected Accounts Gmail status -> Page refresh -> New browser tab restoration -> Sign out.
- Workflow A: Push-to-Approve phone login -> Mobile Virtual WebAuthn assertion (/approve-login)
  -> Session finalization -> Protected navigation without Supabase browser session -> Page refresh.
- Reliability & Security: Backend restart survival, temporary backend outage (503 retry page preserves
  cookie without redirecting to /login), and forged / Gate-1 cookie rejection.
"""
import base64
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
EDGE_PATH = pathlib.Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_http_ready(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status < 500:
                    return
        except Exception as exc:
            last_err = exc
        time.sleep(0.3)
    raise RuntimeError(f"Service at {url} did not become ready in {timeout}s: {last_err}")


def _http_json(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers or {})
    if data is not None and "Content-Type" not in req_headers:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="ignore")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return err.code, parsed


def _make_hs256_jwt(payload: dict, secret: str) -> str:
    import hmac

    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header_b64 = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64u(sig)}"


class MinimalCDPClient:
    """Pure-stdlib RFC 6455 WebSocket client for Chrome/Edge DevTools Protocol."""

    def __init__(self, ws_url: str):
        assert ws_url.startswith("ws://")
        rest = ws_url[5:]
        host_port, path = rest.split("/", 1)
        host, port_str = host_port.split(":")
        port = int(port_str)
        self.sock = socket.create_connection((host, port), timeout=30.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(handshake)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket handshake closed")
            buf += chunk
        if b"101 " not in buf.splitlines()[0]:
            raise RuntimeError(f"Unexpected CDP handshake status: {buf.splitlines()[0]!r}")
        self._extra = buf.split(b"\r\n\r\n", 1)[1]
        self._cmd_id = 0

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        if self._extra:
            take = min(n, len(self._extra))
            out.extend(self._extra[:take])
            self._extra = self._extra[take:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise RuntimeError("CDP socket closed")
            out.extend(chunk)
        return bytes(out)

    def _send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> dict:
        fragments = bytearray()
        while True:
            b1, b2 = self._recv_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise RuntimeError("CDP WebSocket closed by browser")
            if opcode == 0x9:
                # Ping -> Pong not needed unless keepalive; skip payload
                continue
            fragments.extend(data)
            if fin and opcode in (0x0, 0x1):
                return json.loads(fragments.decode("utf-8"))

    def call(self, method: str, params: dict | None = None) -> dict:
        self._cmd_id += 1
        target_id = self._cmd_id
        self._send_text(json.dumps({"id": target_id, "method": method, "params": params or {}}))
        while True:
            msg = self._recv_message()
            if msg.get("id") == target_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error for {method}: {msg['error']}")
                return msg.get("result", {})

    def eval_js(self, expr: str):
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expr,
                "awaitPromise": True,
                "returnByValue": True,
            },
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def _wait_until(cdp: MinimalCDPClient, predicate_js: str, timeout: float = 15.0, desc: str = "condition"):
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            val = cdp.eval_js(predicate_js)
            if val:
                return val
            last_err = None
        except RuntimeError as exc:
            # Transitional DOM/context states during Page.navigate or Page.reload
            last_err = exc
        time.sleep(0.25)
    url = cdp.eval_js("window.location.href")
    txt = cdp.eval_js("document.body ? document.body.innerText.slice(0, 600) : ''")
    sess_probe = None
    try:
        sess_probe = cdp.eval_js(
            "(async () => { try { const r = await fetch('/api/auth/session', { credentials: 'include', cache: 'no-store' }); return { status: r.status, reason: r.headers.get('x-cyclops-auth-reason'), body: await r.text() }; } catch (e) { return { err: String(e) }; } })()"
        )
    except Exception as probe_exc:
        sess_probe = str(probe_exc)
    raise AssertionError(
        f"Timed out waiting for {desc} (url={url}, last_err={last_err}, sess_probe={sess_probe}, body={txt!r})"
    )


def _wait_for_path(cdp: MinimalCDPClient, expected_prefix: str, timeout: float = 15.0):
    return _wait_until(
        cdp,
        f"window.location.pathname.startsWith({json.dumps(expected_prefix)})",
        timeout=timeout,
        desc=f"pathname starting with {expected_prefix}",
    )


def main() -> int:
    if not EDGE_PATH.exists():
        print(f"SKIP: Edge browser binary not found at {EDGE_PATH}")
        return 0

    tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="cyclops_browser_e2e_"))
    db_path = tmp_dir / "cyclops_e2e.db"
    edge_profile = tmp_dir / "edge_profile"
    edge_profile.mkdir(parents=True, exist_ok=True)

    api_port = _find_free_port()
    web_port = _find_free_port()
    cdp_port = _find_free_port()

    base_web_url = f"http://127.0.0.1:{web_port}"
    base_api_url = f"http://127.0.0.1:{api_port}"
    localhost_web_url = f"http://localhost:{web_port}"

    signing_key = secrets.token_urlsafe(48)
    supa_secret = "e2e-supabase-gate1-signing-secret-32-bytes-long!"
    gmail_enc_key = base64.urlsafe_b64encode(b"E" * 32).decode("ascii")

    backend_env = {
        **os.environ,
        "ENVIRONMENT": "development",
        "SENTINEL_DB_BACKEND": "sqlite",
        "SENTINEL_DB_PATH": str(db_path),
        "CYCLOPS_SESSION_SIGNING_KEY": signing_key,
        "SUPABASE_JWT_SECRET": supa_secret,
        "NEXT_PUBLIC_APP_URL": f"http://localhost:{web_port}",
        "WEBAUTHN_RP_ID": "localhost",
        "WEBAUTHN_ORIGIN": f"http://localhost:{web_port}",
        "GMAIL_TOKEN_ENCRYPTION_KEY": gmail_enc_key,
        "GOOGLE_GMAIL_CLIENT_ID": "e2e-client-id.apps.googleusercontent.com",
        "GOOGLE_GMAIL_CLIENT_SECRET": "e2e-google-oauth-client-secret-separate",
        "GOOGLE_GMAIL_REDIRECT_URI": f"http://localhost:{web_port}/api/integrations/gmail/callback",
    }

    web_env = {
        **os.environ,
        "NODE_ENV": "production",
        "SENTINEL_BACKEND_URL": base_api_url,
        "NEXT_PUBLIC_API_URL": base_api_url,
        "NEXT_PUBLIC_APP_URL": localhost_web_url,
        "HOSTNAME": "127.0.0.1",
        "PORT": str(web_port),
    }

    backend_proc = None
    web_proc = None
    edge_proc = None
    cdp = None

    def start_backend():
        return subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(api_port)],
            cwd=str(ROOT_DIR / "backend"),
            env=backend_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    try:
        print(f"Starting FastAPI backend on {base_api_url}...")
        backend_proc = start_backend()
        _wait_http_ready(f"{base_api_url}/health", timeout=25.0)

        print(f"Starting Next.js production server on {localhost_web_url}...")
        next_bin = ROOT_DIR / "node_modules" / "next" / "dist" / "bin" / "next"
        web_proc = subprocess.Popen(
            ["node", str(next_bin), "start", "-H", "127.0.0.1", "-p", str(web_port)],
            cwd=str(ROOT_DIR),
            env=web_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_http_ready(f"{localhost_web_url}/login", timeout=25.0)

        print(f"Starting Headless Edge (CDP port {cdp_port})...")
        edge_proc = subprocess.Popen(
            [
                str(EDGE_PATH),
                "--headless=new",
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={edge_profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-gpu",
                f"{localhost_web_url}/login",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_http_ready(f"http://127.0.0.1:{cdp_port}/json/list", timeout=20.0)
        targets = urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list").read()
        page_target = next(t for t in json.loads(targets.decode("utf-8")) if t.get("type") == "page")
        cdp = MinimalCDPClient(page_target["webSocketDebuggerUrl"])
        cdp.call("Page.enable")
        cdp.call("Network.enable")
        cdp.call("Runtime.enable")
        cdp.call("WebAuthn.enable")
        auth_res = cdp.call(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        authenticator_id = auth_res["authenticatorId"]
        assert authenticator_id

        # ------------------------------------------------------------------
        # 1. Unauthenticated /login load + protected route guard & no prefetch poisoning
        # ------------------------------------------------------------------
        print("Test 1: Unauthenticated navigation checks & /login prefetch safety...")
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/login"})
        _wait_for_path(cdp, "/login")
        time.sleep(1.5)  # Allow any initial renders/links to settle

        for guarded in ["/settings", "/url-scanner", "/emails", "/document-scanner", "/history"]:
            cdp.call("Page.navigate", {"url": f"{localhost_web_url}{guarded}"})
            _wait_for_path(cdp, "/login", timeout=10.0)
        print("  ✓ Unauthenticated access to all guarded routes redirects cleanly to /login")

        # ------------------------------------------------------------------
        # 2. Workflow B: Email verification (Gate 1) + Virtual WebAuthn registration -> Login
        # ------------------------------------------------------------------
        print("Test 2: Workflow B (Email Gate 1 + Virtual WebAuthn registration -> protected routes)...")
        test_email = f"e2e.user.{secrets.token_hex(4)}@cyclops.test"
        test_phone = "+14155550191"
        user_id = f"usr_e2e_{secrets.token_hex(8)}"

        st_code, st_data = _http_json(
            f"{base_api_url}/api/auth/start",
            method="POST",
            body={"email": test_email, "phoneNumber": test_phone},
        )
        assert st_code == 200
        tx_id = st_data["transactionId"]

        supa_jwt = _make_hs256_jwt(
            {
                "sub": user_id,
                "email": test_email,
                "aud": "authenticated",
                "role": "authenticated",
                "iat": int(time.time()),
                "exp": int(time.time()) + 600,
            },
            supa_secret,
        )
        cf_code, cf_data = _http_json(
            f"{base_api_url}/api/auth/confirm-email",
            method="POST",
            body={"transactionId": tx_id, "email": test_email},
            headers={"Authorization": f"Bearer {supa_jwt}"},
        )
        assert cf_code == 200
        mobile_url = cf_data["mobileVerificationUrl"]
        assert "?t=" in mobile_url
        mob_tok = mobile_url.split("?t=", 1)[1]

        # Open /verify-mobile in mobile UA & register passkey using Edge Virtual WebAuthn
        cdp.call(
            "Emulation.setUserAgentOverride",
            {
                "userAgent": (
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
                )
            },
        )
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/verify-mobile?t={mob_tok}"})
        _wait_until(
            cdp,
            "Array.from(document.querySelectorAll('button')).some(b => b.innerText.includes('Register Passkey'))",
            timeout=12.0,
            desc="Register Passkey button on /verify-mobile",
        )
        cdp.eval_js(
            "Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Register Passkey')).click()"
        )
        _wait_until(
            cdp,
            "document.body.innerText.includes('Session Authorized Successfully')",
            timeout=12.0,
            desc="WebAuthn registration success on /verify-mobile",
        )

        # Restore Desktop UA and navigate to /login?step=mobile_waiting&tx=...&next=/settings
        cdp.call(
            "Emulation.setUserAgentOverride",
            {
                "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36"
            },
        )
        cdp.call(
            "Page.navigate",
            {"url": f"{localhost_web_url}/login?step=mobile_waiting&tx={tx_id}&next=%2Fsettings"},
        )
        # First-time user has onboardingCompleted=false -> redirects to /onboarding OR /settings
        _wait_until(
            cdp,
            "window.location.pathname === '/onboarding' || window.location.pathname === '/settings'",
            timeout=15.0,
            desc="automatic post-biometric redirect from /login",
        )

        # Check HttpOnly sentinel_session cookie is stored in browser
        cookies = cdp.call("Network.getCookies", {"urls": [localhost_web_url]})["cookies"]
        sess_cookie = next((c for c in cookies if c["name"] == "sentinel_session"), None)
        assert sess_cookie is not None and sess_cookie["httpOnly"] is True, f"Missing HttpOnly sentinel_session cookie: {cookies}"

        # Navigate across ALL protected routes via client-side Sidebar clicks AND direct URLs!
        for target_path in ["/settings", "/url-scanner", "/emails", "/document-scanner", "/history"]:
            clicked = cdp.eval_js(
                f"(() => {{ const a = Array.from(document.querySelectorAll('a')).find(el => el.getAttribute('href') === {json.dumps(target_path)}); if (a) {{ a.click(); return true; }} return false; }})()"
            )
            if not clicked:
                cdp.call("Page.navigate", {"url": f"{localhost_web_url}{target_path}"})
            _wait_for_path(cdp, target_path, timeout=12.0)
            # Confirm we never bounced back to /login after rendering
            time.sleep(0.4)
            assert cdp.eval_js("window.location.pathname") == target_path

        # Settings -> Connected Accounts tab must load Gmail status cleanly (no 401 biometric error)
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/settings?tab=integrations"})
        _wait_for_path(cdp, "/settings")
        _wait_until(
            cdp,
            "document.body.innerText.includes('Connect Gmail') && !document.body.innerText.includes('Please complete two-channel biometric sign-in')",
            timeout=12.0,
            desc="Connected Accounts loaded cleanly",
        )

        # Reload page & verify session survives refresh
        cdp.call("Page.reload", {"ignoreCache": True})
        _wait_for_path(cdp, "/settings")
        _wait_until(
            cdp,
            "document.body.innerText.includes('Biometric 2FA Active') && document.body.innerText.includes('Connect Gmail')",
            timeout=12.0,
            desc="Session persistence after reload on Settings",
        )

        # Open a brand-new tab sharing cookies after clearing localStorage (pure HttpOnly cookie restoration!)
        cdp.eval_js("localStorage.clear()")
        new_tab_id = cdp.call("Target.createTarget", {"url": f"{localhost_web_url}/url-scanner"})["targetId"]
        tab_ws = next(
            t["webSocketDebuggerUrl"]
            for t in json.loads(urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list").read().decode("utf-8"))
            if t["id"] == new_tab_id
        )
        tab_cdp = MinimalCDPClient(tab_ws)
        try:
            tab_cdp.call("Page.enable")
            tab_cdp.call("Runtime.enable")
            _wait_for_path(tab_cdp, "/url-scanner", timeout=12.0)
            _wait_until(
                tab_cdp,
                "document.body.innerText.includes('Sign Out') && !document.body.innerText.includes('2FA Login')",
                timeout=12.0,
                desc="AuthContext restoration from HttpOnly cookie in new tab",
            )
        finally:
            tab_cdp.close()
            cdp.call("Target.closeTarget", {"targetId": new_tab_id})

        # Sign Out via UI button & verify session is revoked and routes blocked
        cdp.eval_js(
            "Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Sign Out')).click()"
        )
        _wait_for_path(cdp, "/login", timeout=12.0)
        cookies_after_logout = cdp.call("Network.getCookies", {"urls": [localhost_web_url]})["cookies"]
        assert not any(c["name"] == "sentinel_session" for c in cookies_after_logout)
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/url-scanner"})
        _wait_for_path(cdp, "/login", timeout=10.0)
        print("  ✓ Workflow B, protected navigation, Connected Accounts, refresh, new tab, and sign-out passed")

        # ------------------------------------------------------------------
        # 3. Workflow A: Returning User Push-To-Approve + Virtual WebAuthn Assertion
        # ------------------------------------------------------------------
        print("Test 3: Workflow A (Push-To-Approve + Virtual WebAuthn + Backend Restart/Outage)...")
        # Initiate push login via /login UI phone form
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/login?next=%2Furl-scanner"})
        _wait_for_path(cdp, "/login")

        ps_code, ps_data = _http_json(
            f"{base_api_url}/api/auth/push-login/start",
            method="POST",
            body={"phoneNumber": test_phone},
        )
        assert ps_code == 200
        assert ps_data.get("secondsRemaining") == 240, f"Expected 240s Push-To-Approve timeout, got {ps_data}"
        ptx_id = ps_data["transactionId"]
        approval_rel = ps_data["mobileApprovalUrl"]
        original_push_expires = ps_data["expiresAt"]

        # Simulate active Push-To-Approve state in /login (same state saved on submit) & verify 04:00 UI + refresh preservation
        cdp.eval_js(
            f"sessionStorage.setItem('sentinel_pending_push_tx', JSON.stringify({{ tx: {json.dumps(ptx_id)}, phone: {json.dumps(test_phone)}, expiresAt: {original_push_expires} }}))"
        )
        cdp.call("Page.reload", {"ignoreCache": True})
        _wait_until(
            cdp,
            "document.body && (document.body.innerText.includes('04:00') || document.body.innerText.includes('03:59') || document.body.innerText.includes('03:58'))",
            timeout=12.0,
            desc="Push-To-Approve UI initial 04:00 range countdown",
        )
        # Wait 2.5s then reload /login again -> countdown MUST stay <= 03:58 (never reset back to 04:00)
        time.sleep(2.5)
        cdp.call("Page.reload", {"ignoreCache": True})
        _wait_until(
            cdp,
            "document.body && document.body.innerText.includes('Waiting for Phone Approval') && /03:[0-5][0-8]/.test(document.body.innerText)",
            timeout=12.0,
            desc="Push-To-Approve countdown preserved across /login refresh",
        )

        # Open mobile approval page in the tab holding our registered Virtual Authenticator passkey
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}{approval_rel}"})
        _wait_until(
            cdp,
            "Array.from(document.querySelectorAll('button')).some(b => b.innerText.includes(\"Yes, it's me\"))",
            timeout=12.0,
            desc="Approve button on /approve-login",
        )
        # Verify mobile countdown is synchronized to backend (already <= 03:58) and does NOT reset to 04:00 on refresh
        _wait_until(
            cdp,
            "document.body && /03:[0-5][0-8]/.test(document.body.innerText) && !document.body.innerText.includes('04:00')",
            timeout=10.0,
            desc="Synchronized <04:00 countdown on /approve-login",
        )
        cdp.call("Page.reload", {"ignoreCache": True})
        _wait_until(
            cdp,
            "document.body && Array.from(document.querySelectorAll('button')).some(b => b.innerText.includes(\"Yes, it's me\")) && !document.body.innerText.includes('04:00')",
            timeout=12.0,
            desc="Countdown does not reset on /approve-login refresh",
        )
        cdp.eval_js(
            "Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes(\"Yes, it's me\")).click()"
        )
        _wait_until(
            cdp,
            "document.body && (document.body.innerText.includes('Login Approved') || document.body.innerText.includes('Authorized'))",
            timeout=12.0,
            desc="Push-login WebAuthn passkey assertion success",
        )

        # Return to desktop /login: restored push_waiting state automatically polls AUTHENTICATED,
        # finalizes the HttpOnly sentinel_session cookie, clears sessionStorage, and redirects!
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/login?next=%2Furl-scanner"})
        _wait_until(
            cdp,
            "window.location.pathname === '/onboarding' || window.location.pathname === '/url-scanner'",
            timeout=15.0,
            desc="Push-To-Approve auto-completion and redirect",
        )
        assert not cdp.eval_js("sessionStorage.getItem('sentinel_pending_push_tx')")

        # Navigate directly to /url-scanner & /settings (no Supabase session exists in Push-To-Approve!)
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/url-scanner"})
        _wait_for_path(cdp, "/url-scanner", timeout=12.0)
        _wait_until(
            cdp,
            "document.body.innerText.includes('Sign Out') && !document.body.innerText.includes('Sign In')",
            timeout=12.0,
            desc="Push-login AuthContext state stays authenticated without Supabase session",
        )
        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/settings?tab=integrations"})
        _wait_for_path(cdp, "/settings", timeout=12.0)
        _wait_until(
            cdp,
            "document.body.innerText.includes('Connect Gmail') && document.body.innerText.includes('Biometric 2FA Active')",
            timeout=12.0,
            desc="Settings & Gmail status after Push-To-Approve",
        )

        # Restart backend -> valid session MUST survive backend restart!
        backend_proc.terminate()
        backend_proc.wait(timeout=10)
        backend_proc = start_backend()
        _wait_http_ready(f"{base_api_url}/health", timeout=25.0)

        cdp.call("Page.reload", {"ignoreCache": True})
        _wait_for_path(cdp, "/settings", timeout=12.0)
        _wait_until(
            cdp,
            "document.body.innerText.includes('Biometric 2FA Active')",
            timeout=12.0,
            desc="Session survives backend restart",
        )

        # Stop backend temporarily and wait for short-lived 10s middleware isolate cache to expire ->
        # must NOT delete cookie or redirect to /login!
        backend_proc.terminate()
        backend_proc.wait(timeout=10)
        backend_proc = None
        time.sleep(10.5)

        cdp.call("Page.navigate", {"url": f"{localhost_web_url}/settings"})
        _wait_until(
            cdp,
            "document.body.innerText.includes('Verifying Session Availability') && window.location.pathname === '/settings'",
            timeout=15.0,
            desc="Graceful session-unavailable UI when backend is down (preserves URL /settings)",
        )
        cookies_during_outage = cdp.call("Network.getCookies", {"urls": [localhost_web_url]})["cookies"]
        assert any(c["name"] == "sentinel_session" for c in cookies_during_outage), "Cookie must NOT be deleted on outage"

        # Bring backend back up -> auto-poll or Retry Verification recovers straight onto /settings!
        backend_proc = start_backend()
        _wait_http_ready(f"{base_api_url}/health", timeout=25.0)
        cdp.eval_js(
            "(() => { const b = Array.from(document.querySelectorAll('button')).find(el => el.innerText.includes('Retry Verification')); if (b) b.click(); })()"
        )
        _wait_for_path(cdp, "/settings", timeout=15.0)
        _wait_until(
            cdp,
            "document.body && document.body.innerText.includes('Settings & Security Dashboard')",
            timeout=15.0,
            desc="Recovery to Settings after backend outage ends",
        )

        # ------------------------------------------------------------------
        # 4. Security Negative Checks in Browser: Forged & Gate-1 Cookies Rejected
        # ------------------------------------------------------------------
        print("Test 4: Reject forged and Gate-1-only cookies in live middleware...")
        for bad_name, bad_val in [("forged", "forged.jwt.token"), ("gate1_only", supa_jwt)]:
            cdp.call(
                "Network.setCookie",
                {
                    "name": "sentinel_session",
                    "value": bad_val,
                    "url": localhost_web_url,
                    "path": "/",
                    "httpOnly": True,
                },
            )
            cdp.call("Page.navigate", {"url": f"{localhost_web_url}/settings"})
            _wait_for_path(cdp, "/login", timeout=10.0)
            after_bad = cdp.call("Network.getCookies", {"urls": [localhost_web_url]})["cookies"]
            assert not any(c["name"] == "sentinel_session" for c in after_bad), f"{bad_name} cookie was not cleared"

        print("  ✓ All live Edge Chromium E2E assertions passed cleanly!")
        return 0
    finally:
        if cdp:
            cdp.close()
        for proc in (edge_proc, web_proc, backend_proc):
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
