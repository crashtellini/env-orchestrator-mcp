"""Mocked tests for local browser OAuth 2.1 (PKCE + DCR), Cloudflare OAuth, GitHub Device Flow, and refresh."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

from env_orchestrator.downstream import validate_token
from env_orchestrator.oauth import (
    LoopbackCallbackServer,
    OAuthError,
    bootstrap_cloudflare_tokens,
    connect_provider,
    discover_oauth,
    github_device_login,
    is_oauth_token,
    refresh_if_needed,
)
from env_orchestrator.policy import PolicyError, parse_manifest
from env_orchestrator.vault import Vault


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Vault(Path(self.tmp.name, "vault"), b"o" * 32, initialize=True)
        self.project = parse_manifest({
            "slug": "store",
            "repository": "example/store",
            "auto_create": ["preview"],
            "cloudflare_pages": {
                "account_id": "a" * 32,
                "project_name": "store-pages",
                "allow_nonatomic_create": True,
                "allow_preview_config": True,
            },
            "github": {
                "environments": {"preview": "preview"},
                "allow_nonatomic_create": True,
            },
            "variables": [
                {"name": "STRIPE_PRICE_ID", "environments": ["preview"],
                 "source": "vault", "classification": "public", "destinations": ["cloudflare_pages"]},
            ],
            "downstream_mcp": {
                "stripe": {
                    "environment": "preview",
                    "allow_sandbox_writes": True,
                    "actions": [
                        {"name": "prod-1", "operation": "create_product", "parameters": {"name": "Mount"}},
                    ],
                },
                "cloudflare": {
                    "environment": "preview",
                    "allow_sandbox_writes": False,
                    "actions": [],
                },
            },
        })

    def test_stripe_mcp_oauth_pkce_dcr_and_refresh(self):
        captured = {}
        now = [1000.0]

        def handler(request: httpx.Request):
            url = str(request.url)
            if url == "https://mcp.stripe.com/.well-known/oauth-protected-resource":
                return httpx.Response(200, json={"authorization_servers": ["https://access.stripe.com"]})
            if url == "https://access.stripe.com/.well-known/oauth-authorization-server":
                return httpx.Response(200, json={
                    "authorization_endpoint": "https://access.stripe.com/oauth/authorize",
                    "token_endpoint": "https://access.stripe.com/oauth/token",
                    "registration_endpoint": "https://access.stripe.com/oauth/register",
                })
            if url == "https://access.stripe.com/oauth/register":
                body = json.loads(request.content)
                self.assertEqual(body["token_endpoint_auth_method"], "none")
                captured["redirect_uri"] = body["redirect_uris"][0]
                return httpx.Response(201, json={"client_id": "dcr_stripe_client_1"})
            if url == "https://access.stripe.com/oauth/token":
                form = parse_qs(request.content.decode())
                if form["grant_type"] == ["authorization_code"]:
                    verifier = form["code_verifier"][0]
                    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                    self.assertEqual(digest, captured["code_challenge"])
                    self.assertEqual(form["code"], ["stripe_auth_code_123"])
                    return httpx.Response(200, json={
                        "access_token": "stripe_oauth_access_token_v1",
                        "refresh_token": "stripe_oauth_refresh_token_v1",
                        "expires_in": 300,
                    })
                if form["grant_type"] == ["refresh_token"]:
                    self.assertEqual(form["refresh_token"], ["stripe_oauth_refresh_token_v1"])
                    return httpx.Response(200, json={
                        "access_token": "stripe_oauth_access_token_v2",
                        "refresh_token": "stripe_oauth_refresh_token_v2",
                        "expires_in": 600,
                    })
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)

        def simulate_browser(auth_url: str):
            qs = parse_qs(urlparse(auth_url).query)
            captured["code_challenge"] = qs["code_challenge"][0]
            redirect = qs["redirect_uri"][0]
            state = qs["state"][0]
            def hit():
                with httpx.Client(trust_env=False) as c:
                    resp = c.get(redirect, params={"code": "stripe_auth_code_123", "state": state})
                    self.assertEqual(resp.status_code, 200)
            threading.Thread(target=hit, daemon=True).start()

        result = connect_provider(
            self.project, self.vault, "stripe", target="downstream",
            open_browser=False, on_url=simulate_browser,
            transport=transport, clock=lambda: now[0],
        )
        self.assertEqual(result["status"], "connected")
        self.assertEqual(result["flow"], "oauth2_pkce_dcr")
        self.assertTrue(result["refreshable"])
        self.assertNotIn("stripe_oauth_access_token_v1", json.dumps(result))
        self.assertTrue(is_oauth_token(self.vault, "store", "downstream", "stripe"))
        stored = self.vault._read("store", "downstream", "stripe")
        self.assertEqual(stored, "stripe_oauth_access_token_v1")
        # OAuth Stripe token passes validate_token(..., oauth=True), while live keys are still rejected.
        validate_token("stripe", stored, oauth=True)
        with self.assertRaises(PolicyError):
            validate_token("stripe", "sk_live_not_allowed_here", oauth=True)

        # Not yet near expiry -> no refresh.
        self.assertFalse(refresh_if_needed(self.vault, "store", "downstream", "stripe",
                                           transport=transport, clock=lambda: now[0] + 100))
        # Within 60s of expiry -> refreshes automatically.
        self.assertTrue(refresh_if_needed(self.vault, "store", "downstream", "stripe",
                                          transport=transport, clock=lambda: now[0] + 260))
        self.assertEqual(self.vault._read("store", "downstream", "stripe"), "stripe_oauth_access_token_v2")

    def test_cloudflare_pages_direct_oauth_pkce(self):
        def handler(request: httpx.Request):
            if str(request.url) == "https://dash.cloudflare.com/oauth2/token":
                return httpx.Response(200, json={
                    "access_token": "cf_oauth_pages_token_12345",
                    "refresh_token": "cf_oauth_refresh_12345",
                    "expires_in": 3600,
                })
            return httpx.Response(404)

        def simulate_browser(auth_url: str):
            self.assertTrue(auth_url.startswith("https://dash.cloudflare.com/oauth2/auth?"))
            qs = parse_qs(urlparse(auth_url).query)
            redirect, state = qs["redirect_uri"][0], qs["state"][0]
            def hit():
                with httpx.Client(trust_env=False) as c:
                    c.get(redirect, params={"code": "cf_code_abc", "state": state})
            threading.Thread(target=hit, daemon=True).start()

        result = connect_provider(
            self.project, self.vault, "cloudflare_pages", target="provider",
            client_id="cf_custom_client_id", open_browser=False,
            on_url=simulate_browser, transport=httpx.MockTransport(handler),
        )
        self.assertEqual(result["status"], "connected")
        self.assertEqual(result["flow"], "oauth2_pkce")
        self.assertEqual(self.vault._read("store", "provider", "CLOUDFLARE_PAGES_TOKEN"), "cf_oauth_pages_token_12345")

    def test_github_device_flow_polls_and_stores_token(self):
        polls = [0]
        seen_codes = []

        def handler(request: httpx.Request):
            url = str(request.url)
            if url == "https://github.com/login/device/code":
                return httpx.Response(200, json={
                    "device_code": "dev_code_1",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://github.com/login/device",
                    "interval": 1,
                    "expires_in": 300,
                })
            if url == "https://github.com/login/oauth/access_token":
                polls[0] += 1
                if polls[0] == 1:
                    return httpx.Response(200, json={"error": "authorization_pending"})
                if polls[0] == 2:
                    return httpx.Response(200, json={"error": "slow_down"})
                return httpx.Response(200, json={"access_token": "gho_synthetic_device_token_12345"})
            return httpx.Response(404)

        result = connect_provider(
            self.project, self.vault, "github", target="provider",
            client_id="Ov23liTestClientId", open_browser=False,
            on_device_code=lambda uri, code: seen_codes.append((uri, code)),
            transport=httpx.MockTransport(handler), sleep=lambda _: None,
        )
        self.assertEqual(result["status"], "connected")
        self.assertEqual(result["flow"], "device_flow")
        self.assertEqual(seen_codes, [("https://github.com/login/device", "ABCD-1234")])
        self.assertEqual(self.vault._read("store", "provider", "GITHUB_TOKEN"), "gho_synthetic_device_token_12345")

    def test_ssrf_and_callback_csrf_rejected(self):
        def evil_discovery(request: httpx.Request):
            return httpx.Response(200, json={"authorization_servers": ["https://evil.attacker.test"]})

        with self.assertRaises(OAuthError):
            discover_oauth("https://mcp.stripe.com",
                           allowed_hosts=("mcp.stripe.com", "access.stripe.com"),
                           transport=httpx.MockTransport(evil_discovery))

        cb = LoopbackCallbackServer("expected_state_token")
        cb.start()
        self.addCleanup(cb.close)
        with httpx.Client(trust_env=False) as c:
            fwd = c.get(cb.redirect_uri, params={"code": "x", "state": "expected_state_token"},
                        headers={"X-Forwarded-For": "1.2.3.4"})
            self.assertEqual(fwd.status_code, 403)
            bad_state = c.get(cb.redirect_uri, params={"code": "x", "state": "wrong_state"})
            self.assertEqual(bad_state.status_code, 400)
        with self.assertRaises(OAuthError):
            cb.wait(timeout=1)

    def test_bootstrap_cloudflare_tokens_into_global(self):
        from contextlib import asynccontextmanager
        from types import SimpleNamespace
        from env_orchestrator.vault import GLOBAL_PROJECT

        created_names = []

        class FakeSession:
            async def call_tool(self, tool, args):
                code = args["code"]
                if "/tokens/permission_groups" in code:
                    data = {"success": True, "result": [
                        {"id": "grp_pages_w", "name": "Cloudflare Pages Write"},
                        {"id": "grp_reg_w", "name": "Domain Registrar Write"},
                    ]}
                elif "POST" in code and "/tokens" in code:
                    if "env-orchestrator-pages" in code:
                        created_names.append("pages")
                        data = {"success": True, "result": {"id": "t1", "value": "cf_minted_pages_token_12345"}}
                    else:
                        created_names.append("registrar")
                        data = {"success": True, "result": {"id": "t2", "value": "cf_minted_registrar_token_12345"}}
                else:
                    data = {"success": False}
                return SimpleNamespace(isError=False, structuredContent=data, content=[])

        @asynccontextmanager
        async def factory(url, token):
            yield FakeSession()

        minted = bootstrap_cloudflare_tokens(self.vault, "cf_oauth_tok_123", "a" * 32, session_factory=factory)
        self.assertEqual(minted, ["CLOUDFLARE_PAGES_TOKEN", "CLOUDFLARE_REGISTRAR_TOKEN"])
        self.assertEqual(self.vault._read(GLOBAL_PROJECT, "provider", "CLOUDFLARE_PAGES_TOKEN"), "cf_minted_pages_token_12345")
        self.assertEqual(self.vault._read(GLOBAL_PROJECT, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN"), "cf_minted_registrar_token_12345")


if __name__ == "__main__":
    unittest.main()
