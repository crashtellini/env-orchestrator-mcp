"""Local browser OAuth 2.1 (PKCE + DCR), Cloudflare OAuth, and GitHub Device Flow.

Tokens flow directly from the provider authorization server into the local
encrypted vault. Never expose access tokens, refresh tokens, or raw provider
responses to MCP outputs, logs, or error messages.
"""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import re
import secrets
import socket
import threading
import time
from urllib.parse import parse_qs, urlencode, urlparse
import webbrowser

import httpx

from .downstream import PROFILES
from .policy import PolicyError
from .providers import ProviderError, validate_bearer_token
from .vault import VaultError

OAUTH_ENV = "oauth_meta"
CALLBACK_TIMEOUT = 300
REFRESH_SKEW = 60

TRUSTED_OAUTH_HOSTS = {
    "stripe": ("mcp.stripe.com", "access.stripe.com", "connect.stripe.com", "dashboard.stripe.com", "auth.stripe.com"),
    "cloudflare": ("mcp.cloudflare.com", "dash.cloudflare.com", "oauth.cloudflare.com"),
    "cloudflare_pages": ("dash.cloudflare.com", "oauth.cloudflare.com"),
    "supabase": ("mcp.supabase.com", "api.supabase.com", "supabase.com"),
    "vercel": ("mcp.vercel.com", "vercel.com", "api.vercel.com"),
    "github": ("github.com", "api.githubcopilot.com"),
}

CLOUDFLARE_AUTH_URL = "https://dash.cloudflare.com/oauth2/auth"
CLOUDFLARE_TOKEN_URL = "https://dash.cloudflare.com/oauth2/token"
GITHUB_DEVICE_URL = "https://github.com/login/device/code"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"

DEFAULT_SCOPES = {
    "cloudflare_pages": "account:read pages:write offline_access",
    "cloudflare": "account:read workers:write workers_scripts:write offline_access",
    "github": "repo",
}

DEFAULT_DOWNSTREAM_SCOPES = {
    "stripe": "mcp",
    "cloudflare": (
        "offline_access user:read account:read account-api-tokens.write "
        "page.read page.write registrar-domains.read registrar-domains.admin zone.read zone.write"
    ),
}


class OAuthError(ProviderError):
    """Sanitized OAuth error; never includes tokens or raw provider payloads."""


def _is_public_https(url: str, allowed_hosts: tuple[str, ...] | None = None) -> str:
    if not isinstance(url, str) or len(url) > 2048:
        raise OAuthError("Invalid OAuth endpoint URL")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise OAuthError("OAuth endpoint must be a clean HTTPS URL")
    host = parsed.hostname.lower()
    # Reject raw IP literals and localhost/internal names.
    try:
        ipaddress.ip_address(host)
        raise OAuthError("IP-literal OAuth endpoints are not permitted")
    except ValueError:
        pass
    if host in {"localhost"} or host.endswith((".local", ".internal", ".localhost")):
        raise OAuthError("Local OAuth endpoints are not permitted")
    if allowed_hosts is not None:
        if not any(host == h or host.endswith("." + h) for h in allowed_hosts):
            raise OAuthError("OAuth endpoint host outside trusted provider domain")
    return url


def pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE verifier and S256 challenge."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def discover_oauth(resource_url: str, *, allowed_hosts: tuple[str, ...] | None = None,
                   transport=None) -> dict:
    """Discover OAuth 2.1 endpoints via RFC 9728 and RFC 8414."""
    _is_public_https(resource_url, allowed_hosts)
    origin = _origin(resource_url)
    with httpx.Client(timeout=20, follow_redirects=False, trust_env=False, transport=transport) as client:
        # 1. Try RFC 9728 Protected Resource Metadata (direct well-known or 401 header).
        prm_url = origin + "/.well-known/oauth-protected-resource"
        auth_server = None
        try:
            r = client.get(prm_url)
            if r.status_code == 200:
                prm = r.json()
                servers = prm.get("authorization_servers") if isinstance(prm, dict) else None
                if isinstance(servers, list) and servers and isinstance(servers[0], str):
                    auth_server = servers[0].rstrip("/")
        except (httpx.HTTPError, ValueError):
            pass

        if auth_server is None:
            try:
                probe = client.get(resource_url)
                www = probe.headers.get("www-authenticate", "")
                match = re.search(r'resource_metadata="([^"]+)"', www)
                if match:
                    meta_url = _is_public_https(match[1], allowed_hosts)
                    r = client.get(meta_url)
                    if r.status_code == 200:
                        prm = r.json()
                        servers = prm.get("authorization_servers") if isinstance(prm, dict) else None
                        if isinstance(servers, list) and servers and isinstance(servers[0], str):
                            auth_server = servers[0].rstrip("/")
            except (httpx.HTTPError, ValueError):
                pass

        issuer = _is_public_https(auth_server or origin, allowed_hosts)
        # 2. Fetch RFC 8414 Authorization Server Metadata (including path-inserted well-known URLs).
        issuer_parsed = urlparse(issuer)
        issuer_origin = f"{issuer_parsed.scheme}://{issuer_parsed.netloc}"
        issuer_path = issuer_parsed.path.rstrip("/")
        candidates = []
        if issuer_path:
            candidates.extend([
                f"{issuer_origin}/.well-known/oauth-authorization-server{issuer_path}",
                f"{issuer_origin}/.well-known/openid-configuration{issuer_path}",
            ])
        candidates.extend([
            f"{issuer.rstrip('/')}/.well-known/oauth-authorization-server",
            f"{issuer.rstrip('/')}/.well-known/openid-configuration",
            f"{origin}/.well-known/oauth-authorization-server",
        ])
        meta = None
        for candidate in dict.fromkeys(candidates):
            try:
                r = client.get(candidate)
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, dict) and data.get("authorization_endpoint") and data.get("token_endpoint"):
                        meta = data
                        break
            except (httpx.HTTPError, ValueError):
                continue
        if not meta:
            raise OAuthError("Provider OAuth discovery metadata unavailable")

        auth_ep = _is_public_https(meta["authorization_endpoint"], allowed_hosts)
        token_ep = _is_public_https(meta["token_endpoint"], allowed_hosts)
        reg_ep = meta.get("registration_endpoint")
        if reg_ep is not None:
            reg_ep = _is_public_https(reg_ep, allowed_hosts)
        return {
            "issuer": issuer,
            "authorization_endpoint": auth_ep,
            "token_endpoint": token_ep,
            "registration_endpoint": reg_ep,
            "scopes_supported": meta.get("scopes_supported") if isinstance(meta.get("scopes_supported"), list) else [],
        }


def register_client(registration_endpoint: str, redirect_uri: str, *,
                    allowed_hosts: tuple[str, ...] | None = None,
                    client_name: str = "Env Orchestrator MCP",
                    transport=None) -> str:
    """RFC 7591 Dynamic Client Registration for public PKCE clients."""
    _is_public_https(registration_endpoint, allowed_hosts)
    payload = {
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    try:
        with httpx.Client(timeout=20, follow_redirects=False, trust_env=False, transport=transport) as client:
            r = client.post(registration_endpoint, json=payload)
            if r.status_code not in (200, 201):
                raise OAuthError("Dynamic client registration rejected by provider")
            data = r.json()
            cid = data.get("client_id") if isinstance(data, dict) else None
            if not isinstance(cid, str) or not cid or len(cid) > 512:
                raise OAuthError("Invalid dynamic client_id returned")
            return cid
    except OAuthError:
        raise
    except (httpx.HTTPError, ValueError):
        raise OAuthError("Dynamic client registration failed") from None


class LoopbackCallbackServer:
    """Single-use loopback HTTP server on 127.0.0.1 for OAuth redirect callbacks."""

    def __init__(self, expected_state: str, port: int = 0):
        self.expected_state = expected_state
        self.code: str | None = None
        self.error: str | None = None
        self._done = threading.Event()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            server_version = ""
            sys_version = ""

            def setup(self):
                super().setup()
                self.request.settimeout(10)

            def log_message(self, *_):
                pass

            def _reply(self, status: int, message: str):
                body = (
                    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                    "<title>Env Orchestrator</title></head>"
                    f"<body style='font:16px system-ui;background:#0b111a;color:#eef4fa;padding:40px'>"
                    f"<p>{message}</p></body></html>"
                ).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                host = f"127.0.0.1:{self.server.server_port}"
                hosts = self.headers.get_all("Host") or []
                forwarded = any(self.headers.get_all(h) for h in ("Forwarded", "X-Forwarded-Host", "X-Forwarded-For"))
                if hosts not in ([host], [f"localhost:{self.server.server_port}"]) or forwarded:
                    self._reply(403, "Forbidden.")
                    return
                parsed = urlparse(self.path)
                if parsed.path != "/callback":
                    self._reply(404, "Not found.")
                    return
                qs = parse_qs(parsed.query, keep_blank_values=False)
                state = (qs.get("state") or [""])[0]
                if not state or not hmac.compare_digest(state, parent.expected_state):
                    parent.error = "state_mismatch"
                    self._reply(400, "Authorization state mismatch. Please retry from your terminal.")
                    parent._done.set()
                    return
                if "error" in qs:
                    parent.error = "provider_denied"
                    self._reply(400, "Authorization was cancelled or denied. You may close this tab.")
                    parent._done.set()
                    return
                code = (qs.get("code") or [""])[0]
                if not code or len(code) > 4096:
                    parent.error = "missing_code"
                    self._reply(400, "Authorization code missing. Please retry from your terminal.")
                    parent._done.set()
                    return
                parent.code = code
                self._reply(200, "Connected to Env Orchestrator. You can close this tab and return to your terminal.")
                parent._done.set()

        self.server = HTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_port
        self.redirect_uri = f"http://127.0.0.1:{self.port}/callback"
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        self.server.timeout = 1.0
        while not self._done.is_set():
            self.server.handle_request()

    def start(self):
        self._thread.start()

    def wait(self, timeout: float = CALLBACK_TIMEOUT) -> str:
        if not self._done.wait(timeout):
            self._done.set()
            raise OAuthError("Timed out waiting for browser authorization")
        if self.error or not self.code:
            raise OAuthError("Browser authorization did not complete")
        return self.code

    def close(self):
        self._done.set()
        self.server.server_close()


def _parse_token_response(data: dict, *, now: float) -> dict:
    if not isinstance(data, dict):
        raise OAuthError("Invalid OAuth token response")
    access = data.get("access_token")
    try:
        validate_bearer_token(access)
    except ProviderError:
        raise OAuthError("Invalid access token returned by provider") from None
    refresh = data.get("refresh_token")
    if refresh is not None:
        try:
            validate_bearer_token(refresh)
        except ProviderError:
            raise OAuthError("Invalid refresh token returned by provider") from None
    expires_in = data.get("expires_in")
    expires_at = None
    if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool) and expires_in > 0:
        expires_at = int(now + expires_in)
    return {
        "access_token": access,
        "refresh_token": refresh,
        "expires_at": expires_at,
    }


def exchange_code(token_endpoint: str, *, client_id: str, code: str, redirect_uri: str,
                  code_verifier: str, resource: str | None = None,
                  allowed_hosts: tuple[str, ...] | None = None,
                  transport=None, clock=time.time) -> dict:
    _is_public_https(token_endpoint, allowed_hosts)
    form = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    if resource:
        form["resource"] = resource
    try:
        with httpx.Client(timeout=20, follow_redirects=False, trust_env=False, transport=transport) as client:
            r = client.post(token_endpoint, data=form, headers={"Accept": "application/json"})
            if not 200 <= r.status_code < 300:
                raise OAuthError("Token exchange rejected by provider")
            return _parse_token_response(r.json(), now=clock())
    except OAuthError:
        raise
    except (httpx.HTTPError, ValueError):
        raise OAuthError("Token exchange failed") from None


def refresh_access_token(token_endpoint: str, *, client_id: str, refresh_token: str,
                         allowed_hosts: tuple[str, ...] | None = None,
                         transport=None, clock=time.time) -> dict:
    _is_public_https(token_endpoint, allowed_hosts)
    form = {
        "grant_type": "refresh_token",
        "client_id": client_id,
        "refresh_token": refresh_token,
    }
    try:
        with httpx.Client(timeout=20, follow_redirects=False, trust_env=False, transport=transport) as client:
            r = client.post(token_endpoint, data=form, headers={"Accept": "application/json"})
            if not 200 <= r.status_code < 300:
                raise OAuthError("Token refresh rejected by provider")
            return _parse_token_response(r.json(), now=clock())
    except OAuthError:
        raise
    except (httpx.HTTPError, ValueError):
        raise OAuthError("Token refresh failed") from None


def github_device_login(client_id: str, *, scope: str = "repo", on_code=None,
                        open_browser: bool = True, transport=None,
                        sleep=time.sleep, clock=time.time) -> dict:
    """RFC 8628 GitHub OAuth Device Flow (no client secret required)."""
    if not isinstance(client_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{4,128}", client_id):
        raise PolicyError("Invalid GitHub OAuth client_id")
    try:
        with httpx.Client(timeout=20, follow_redirects=False, trust_env=False, transport=transport) as client:
            r = client.post(GITHUB_DEVICE_URL,
                            json={"client_id": client_id, "scope": scope},
                            headers={"Accept": "application/json"})
            if r.status_code != 200:
                raise OAuthError("GitHub device authorization request failed")
            init = r.json()
            device_code = init.get("device_code")
            user_code = init.get("user_code")
            verify_uri = init.get("verification_uri")
            interval = int(init.get("interval", 5))
            expires_in = int(init.get("expires_in", 900))
            if (not isinstance(device_code, str) or not isinstance(user_code, str)
                    or not isinstance(verify_uri, str)):
                raise OAuthError("Malformed GitHub device authorization response")
            _is_public_https(verify_uri, TRUSTED_OAUTH_HOSTS["github"])
            if on_code:
                on_code(verify_uri, user_code)
            if open_browser:
                webbrowser.open(verify_uri)
            deadline = clock() + min(expires_in, CALLBACK_TIMEOUT)
            while clock() < deadline:
                sleep(max(interval, 1))
                poll = client.post(GITHUB_TOKEN_URL,
                                   json={"client_id": client_id, "device_code": device_code,
                                         "grant_type": "urn:ietf:params:oauth:grant-type:device_code"},
                                   headers={"Accept": "application/json"})
                if poll.status_code != 200:
                    raise OAuthError("GitHub device token poll failed")
                body = poll.json()
                err = body.get("error")
                if err == "authorization_pending":
                    continue
                if err == "slow_down":
                    interval += 5
                    continue
                if err:
                    raise OAuthError("GitHub device authorization denied or expired")
                return _parse_token_response(body, now=clock())
            raise OAuthError("Timed out waiting for GitHub device authorization")
    except (OAuthError, PolicyError):
        raise
    except (httpx.HTTPError, ValueError, TypeError):
        raise OAuthError("GitHub device flow failed") from None


def _meta_key(namespace: str, key: str) -> str:
    return f"{namespace}:{key}"


def store_oauth_token(vault, project_slug: str, namespace: str, key: str, *,
                      token_data: dict, token_endpoint: str, client_id: str,
                      provider: str) -> None:
    """Persist access token in its active slot and encrypted OAuth refresh metadata."""
    vault._write(project_slug, namespace, key, token_data["access_token"], replace=True)
    meta = {
        "provider": provider,
        "token_endpoint": token_endpoint,
        "client_id": client_id,
        "refresh_token": token_data.get("refresh_token"),
        "expires_at": token_data.get("expires_at"),
    }
    vault._write(project_slug, OAUTH_ENV, _meta_key(namespace, key),
                 json.dumps(meta, separators=(",", ":")), replace=True)
    vault.audit(project_slug, namespace, key, "oauth_connected")


def is_oauth_token(vault, project_slug: str, namespace: str, key: str) -> bool:
    return vault.exists(project_slug, OAUTH_ENV, _meta_key(namespace, key))


def refresh_if_needed(vault, project_slug: str, namespace: str, key: str, *,
                      transport=None, clock=time.time) -> bool:
    """Refresh an OAuth-acquired token if near expiry; returns True if refreshed."""
    mkey = _meta_key(namespace, key)
    if not vault.exists(project_slug, OAUTH_ENV, mkey):
        return False
    try:
        meta = json.loads(vault._read(project_slug, OAUTH_ENV, mkey))
    except (VaultError, ValueError):
        return False
    expires_at = meta.get("expires_at")
    refresh_token = meta.get("refresh_token")
    if not isinstance(expires_at, (int, float)) or clock() + REFRESH_SKEW < expires_at:
        return False
    if not isinstance(refresh_token, str) or not refresh_token:
        raise OAuthError("OAuth token expired; reconnect with env-orchestrator connect")
    provider = meta.get("provider", "")
    allowed = TRUSTED_OAUTH_HOSTS.get(provider)
    refreshed = refresh_access_token(
        meta["token_endpoint"],
        client_id=meta["client_id"],
        refresh_token=refresh_token,
        allowed_hosts=allowed,
        transport=transport,
        clock=clock,
    )
    if not refreshed.get("refresh_token"):
        refreshed["refresh_token"] = refresh_token
    store_oauth_token(vault, project_slug, namespace, key,
                      token_data=refreshed,
                      token_endpoint=meta["token_endpoint"],
                      client_id=meta["client_id"],
                      provider=provider)
    vault.audit(project_slug, namespace, key, "oauth_refreshed")
    return True


def bootstrap_cloudflare_tokens(vault, token: str, account_id: str | None = None, *,
                                session_factory=None) -> list[str]:
    """Mint scoped Cloudflare Pages and Registrar tokens directly into _global via OAuth."""
    import asyncio
    from .downstream import native_session, result_object
    from .vault import GLOBAL_PROJECT

    factory = session_factory or native_session
    minted = []

    async def _run():
        nonlocal account_id
        async with asyncio.timeout(45), factory(PROFILES["cloudflare"], token) as session:
            async def cf_call(method, path, body=None, acct=None):
                req = {"method": method, "path": path}
                if body is not None:
                    req["body"] = body
                code = f"async () => await cloudflare.request({json.dumps(req, separators=(',', ':'))})"
                args = {"code": code}
                if acct:
                    args["account_id"] = acct
                res = await session.call_tool("execute", args)
                data = result_object(res)
                if not isinstance(data, dict) or data.get("success") is not True:
                    raise OAuthError("Cloudflare token bootstrap request unsuccessful")
                return data.get("result")

            if not account_id:
                accts = await cf_call("GET", "/accounts")
                if not isinstance(accts, list) or len(accts) != 1 or not isinstance(accts[0].get("id"), str):
                    return []
                account_id = accts[0]["id"]

            group_code = (
                f"async () => {{ const r = await cloudflare.request({{method:'GET',"
                f"path:'/accounts/{account_id}/tokens/permission_groups'}}); "
                f"return {{success: r.success, result: (r.result || []).filter("
                f"g => /registrar|pages|workers scripts|dns/i.test(g.name || '')).map(g => ({{id: g.id, name: g.name}}))}}; }}"
            )
            gres = await session.call_tool("execute", {"account_id": account_id, "code": group_code})
            gdata = result_object(gres)
            groups = gdata.get("result") if isinstance(gdata, dict) and gdata.get("success") is True else None
            if not isinstance(groups, list):
                return []

            def find_group(patterns):
                for pat in patterns:
                    for g in groups:
                        name = g.get("name", "") if isinstance(g, dict) else ""
                        if isinstance(name, str) and re.fullmatch(pat, name, re.I) and isinstance(g.get("id"), str):
                            return g["id"]
                return None

            acct_res = {f"com.cloudflare.api.account.{account_id}": "*"}
            zone_res = {"com.cloudflare.api.account.zone.*": "*"}
            specs = [
                ("provider", "CLOUDFLARE_PAGES_TOKEN", "env-orchestrator-pages",
                 [r"Pages Write", r"Cloudflare Pages Write"], acct_res),
                ("registrar", "CLOUDFLARE_REGISTRAR_TOKEN", "env-orchestrator-registrar",
                 [r"Registrar Domains Admin", r"Domain Registrar Write", r"Registrar.*Admin"], acct_res),
                ("provider", "CLOUDFLARE_TOKEN", "env-orchestrator-workers",
                 [r"Workers Scripts Write"], acct_res),
                ("provider", "CLOUDFLARE_DNS_TOKEN", "env-orchestrator-dns",
                 [r"DNS Write", r"Zone DNS Write"], zone_res),
            ]
            for env, key, label, patterns, resources in specs:
                if vault.exists(GLOBAL_PROJECT, env, key):
                    continue
                gid = find_group(patterns)
                if not gid:
                    continue
                payload = {
                    "name": label,
                    "policies": [{
                        "effect": "allow",
                        "resources": resources,
                        "permission_groups": [{"id": gid}],
                    }],
                }
                try:
                    created = await cf_call("POST", f"/accounts/{account_id}/tokens", body=payload, acct=account_id)
                except OAuthError:
                    continue
                val = created.get("value") if isinstance(created, dict) else None
                if isinstance(val, str):
                    validate_bearer_token(val)
                    vault._write(GLOBAL_PROJECT, env, key, val, replace=True)
                    vault.audit(GLOBAL_PROJECT, env, key, "oauth_token_bootstrapped")
                    minted.append(key)
        return minted

    try:
        return asyncio.run(_run())
    except Exception:
        return minted


def connect_global_provider(vault, provider: str, *, client_id: str | None = None,
                            scopes: str | None = None, open_browser: bool = True,
                            on_url=None, on_device_code=None, callback_port: int = 0,
                            transport=None, sleep=time.sleep, clock=time.time,
                            account_id: str | None = None) -> dict:
    """Run local browser OAuth/Device login directly into the _global shared profile."""
    from .vault import GLOBAL_PROJECT
    if provider not in PROFILES:
        raise PolicyError("Unsupported OAuth provider")
    namespace, key = "downstream", provider
    allowed = TRUSTED_OAUTH_HOSTS[provider]
    resource = PROFILES[provider]

    if provider == "github" and client_id:
        token_data = github_device_login(
            client_id, scope=scopes or DEFAULT_SCOPES["github"],
            on_code=on_device_code, open_browser=open_browser,
            transport=transport, sleep=sleep, clock=clock,
        )
        store_oauth_token(vault, GLOBAL_PROJECT, namespace, key,
                          token_data=token_data, token_endpoint=GITHUB_TOKEN_URL,
                          client_id=client_id, provider=provider)
        store_oauth_token(vault, GLOBAL_PROJECT, "provider", "GITHUB_TOKEN",
                          token_data=token_data, token_endpoint=GITHUB_TOKEN_URL,
                          client_id=client_id, provider=provider)
        return {"status": "connected", "project": GLOBAL_PROJECT, "provider": provider,
                "target": "global", "flow": "device_flow",
                "refreshable": bool(token_data.get("refresh_token"))}

    meta = discover_oauth(resource, allowed_hosts=allowed, transport=transport)
    state = secrets.token_urlsafe(32)
    verifier, challenge = pkce_pair()
    cb = LoopbackCallbackServer(state, port=callback_port)
    cb.start()
    try:
        cid = client_id
        if not cid:
            if not meta.get("registration_endpoint"):
                raise OAuthError("Provider requires --client-id (no dynamic client registration)")
            cid = register_client(meta["registration_endpoint"], cb.redirect_uri,
                                  allowed_hosts=allowed, transport=transport)
        params = {
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": cb.redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": resource,
        }
        effective_scope = scopes if scopes is not None else DEFAULT_DOWNSTREAM_SCOPES.get(provider)
        if effective_scope:
            params["scope"] = effective_scope
        auth_url = meta["authorization_endpoint"] + "?" + urlencode(params)
        if on_url:
            on_url(auth_url)
        if open_browser:
            webbrowser.open(auth_url)
        code = cb.wait()
    finally:
        cb.close()
    token_data = exchange_code(
        meta["token_endpoint"], client_id=cid, code=code,
        redirect_uri=cb.redirect_uri, code_verifier=verifier,
        resource=resource, allowed_hosts=allowed,
        transport=transport, clock=clock,
    )
    store_oauth_token(vault, GLOBAL_PROJECT, namespace, key,
                      token_data=token_data, token_endpoint=meta["token_endpoint"],
                      client_id=cid, provider=provider)
    bootstrapped = []
    if provider == "cloudflare":
        bootstrapped = bootstrap_cloudflare_tokens(vault, token_data["access_token"], account_id)
    return {"status": "connected", "project": GLOBAL_PROJECT, "provider": provider,
            "target": "global", "flow": "oauth2_pkce_dcr" if not client_id else "oauth2_pkce",
            "refreshable": bool(token_data.get("refresh_token")),
            **({"bootstrapped": bootstrapped} if bootstrapped else {})}


def connect_provider(project, vault, provider: str, *, target: str = "downstream",
                     client_id: str | None = None, scopes: str | None = None,
                     open_browser: bool = True, on_url=None, on_device_code=None,
                     callback_port: int = 0, transport=None,
                     sleep=time.sleep, clock=time.time) -> dict:
    """Run local browser OAuth/Device login and store the token in the encrypted vault."""
    if target not in ("downstream", "provider"):
        raise PolicyError("Unsupported OAuth target")

    if target == "downstream":
        if provider not in PROFILES:
            raise PolicyError("Unsupported downstream OAuth provider")
        if not any(s.provider == provider for s in project.downstreams):
            raise PolicyError("Downstream provider not enrolled in project policy")
        namespace, key = "downstream", provider
        allowed = TRUSTED_OAUTH_HOSTS[provider]
        resource = PROFILES[provider]

        if provider == "github" and client_id:
            token_data = github_device_login(
                client_id, scope=scopes or DEFAULT_SCOPES["github"],
                on_code=on_device_code, open_browser=open_browser,
                transport=transport, sleep=sleep, clock=clock,
            )
            store_oauth_token(vault, project.slug, namespace, key,
                              token_data=token_data, token_endpoint=GITHUB_TOKEN_URL,
                              client_id=client_id, provider=provider)
            return {"status": "connected", "project": project.slug, "provider": provider,
                    "target": target, "flow": "device_flow",
                    "refreshable": bool(token_data.get("refresh_token"))}

        meta = discover_oauth(resource, allowed_hosts=allowed, transport=transport)
        state = secrets.token_urlsafe(32)
        verifier, challenge = pkce_pair()
        cb = LoopbackCallbackServer(state, port=callback_port)
        cb.start()
        try:
            cid = client_id
            if not cid:
                if not meta.get("registration_endpoint"):
                    raise OAuthError("Provider requires --client-id (no dynamic client registration)")
                cid = register_client(meta["registration_endpoint"], cb.redirect_uri,
                                      allowed_hosts=allowed, transport=transport)
            params = {
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": cb.redirect_uri,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": resource,
            }
            effective_scope = scopes if scopes is not None else DEFAULT_DOWNSTREAM_SCOPES.get(provider)
            if effective_scope:
                params["scope"] = effective_scope
            auth_url = meta["authorization_endpoint"] + "?" + urlencode(params)
            if on_url:
                on_url(auth_url)
            if open_browser:
                webbrowser.open(auth_url)
            code = cb.wait()
        finally:
            cb.close()
        token_data = exchange_code(
            meta["token_endpoint"], client_id=cid, code=code,
            redirect_uri=cb.redirect_uri, code_verifier=verifier,
            resource=resource, allowed_hosts=allowed,
            transport=transport, clock=clock,
        )
        store_oauth_token(vault, project.slug, namespace, key,
                          token_data=token_data, token_endpoint=meta["token_endpoint"],
                          client_id=cid, provider=provider)
        from .vault import GLOBAL_PROJECT
        store_oauth_token(vault, GLOBAL_PROJECT, namespace, key,
                          token_data=token_data, token_endpoint=meta["token_endpoint"],
                          client_id=cid, provider=provider)
        bootstrapped = []
        if provider == "cloudflare":
            acct = (project.pages_account or project.cloudflare_account
                    or (project.domain.cloudflare_account if project.domain else None))
            bootstrapped = bootstrap_cloudflare_tokens(vault, token_data["access_token"], acct)
        return {"status": "connected", "project": project.slug, "provider": provider,
                "target": target, "flow": "oauth2_pkce_dcr" if not client_id else "oauth2_pkce",
                "refreshable": bool(token_data.get("refresh_token")),
                **({"bootstrapped": bootstrapped} if bootstrapped else {})}

    # target == "provider" (direct REST API credentials)
    if provider in ("cloudflare_pages", "cloudflare"):
        if provider == "cloudflare_pages" and not project.pages_project:
            raise PolicyError("No Cloudflare Pages integration registered")
        if provider == "cloudflare" and not project.cloudflare_workers:
            raise PolicyError("No Cloudflare Workers integration registered")
        if not client_id:
            raise PolicyError("Cloudflare direct OAuth requires --client-id (or use --target downstream for MCP DCR)")
        namespace, key = "provider", f"{provider.upper()}_TOKEN"
        allowed = TRUSTED_OAUTH_HOSTS[provider]
        state = secrets.token_urlsafe(32)
        verifier, challenge = pkce_pair()
        cb = LoopbackCallbackServer(state, port=callback_port)
        cb.start()
        try:
            params = {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb.redirect_uri,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": scopes or DEFAULT_SCOPES[provider],
            }
            auth_url = CLOUDFLARE_AUTH_URL + "?" + urlencode(params)
            if on_url:
                on_url(auth_url)
            if open_browser:
                webbrowser.open(auth_url)
            code = cb.wait()
        finally:
            cb.close()
        token_data = exchange_code(
            CLOUDFLARE_TOKEN_URL, client_id=client_id, code=code,
            redirect_uri=cb.redirect_uri, code_verifier=verifier,
            allowed_hosts=allowed, transport=transport, clock=clock,
        )
        store_oauth_token(vault, project.slug, namespace, key,
                          token_data=token_data, token_endpoint=CLOUDFLARE_TOKEN_URL,
                          client_id=client_id, provider=provider)
        return {"status": "connected", "project": project.slug, "provider": provider,
                "target": target, "flow": "oauth2_pkce",
                "refreshable": bool(token_data.get("refresh_token"))}

    if provider == "github":
        if not (project.github_environments or project.deploy_branch or project.launch):
            raise PolicyError("No GitHub integration registered")
        if not client_id:
            raise PolicyError("GitHub Device Flow requires --client-id")
        namespace, key = "provider", "GITHUB_TOKEN"
        token_data = github_device_login(
            client_id, scope=scopes or DEFAULT_SCOPES["github"],
            on_code=on_device_code, open_browser=open_browser,
            transport=transport, sleep=sleep, clock=clock,
        )
        store_oauth_token(vault, project.slug, namespace, key,
                          token_data=token_data, token_endpoint=GITHUB_TOKEN_URL,
                          client_id=client_id, provider=provider)
        return {"status": "connected", "project": project.slug, "provider": provider,
                "target": target, "flow": "device_flow",
                "refreshable": bool(token_data.get("refresh_token"))}

    raise PolicyError("Provider does not support direct OAuth; use --target downstream or enroll-token")
