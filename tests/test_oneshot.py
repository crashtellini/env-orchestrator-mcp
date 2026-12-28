"""Tests for one-shot webapp architecture recommendation, global OAuth, and blocker resolution."""
import asyncio
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

from env_orchestrator.dashboard import create_dashboard
from env_orchestrator.oauth import connect_global_provider
from env_orchestrator.oneshot import check_oneshot_readiness, recommend_architecture
from env_orchestrator.policy import parse_manifest
from env_orchestrator.server import build_server
from env_orchestrator.vault import GLOBAL_PROJECT, Vault, private_dir


class OneshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name, "state")
        self.vault = Vault(self.state, b"o" * 32, initialize=True)
        private_dir(self.state / "projects")

    def test_recommend_architecture_from_descriptions(self):
        saas = recommend_architecture(
            "Build a SaaS store selling 3D mounts with Stripe checkout, user login database, custom domain, and support email"
        )
        self.assertEqual(saas["architecture"]["hosting"], "cloudflare_pages")
        self.assertEqual(saas["architecture"]["payments"], "stripe")
        self.assertEqual(saas["architecture"]["database_auth"], "supabase")
        self.assertEqual(saas["architecture"]["domain"], "cloudflare")
        self.assertEqual(saas["architecture"]["email"], "resend")
        self.assertEqual(saas["architecture"]["source_control"], "github")
        self.assertIn("cloudflare", saas["oauth_providers"])
        self.assertIn("stripe", saas["oauth_providers"])
        self.assertIn("supabase", saas["oauth_providers"])
        self.assertTrue(saas["reasons"])

        nextjs = recommend_architecture("A simple Next.js marketing site on Vercel")
        self.assertEqual(nextjs["architecture"]["hosting"], "vercel")
        self.assertIsNone(nextjs["architecture"]["payments"])
        self.assertIsNone(nextjs["architecture"]["database_auth"])
        self.assertEqual(nextjs["oauth_providers"], ["vercel", "github"])

        minimal = recommend_architecture("A static landing page")
        self.assertEqual(minimal["architecture"]["hosting"], "cloudflare_pages")
        self.assertIsNone(minimal["architecture"]["payments"])
        self.assertIsNone(minimal["architecture"]["domain"])

    def test_blocker_resolution_lifecycle_to_ready(self):
        desc = "SaaS app with Stripe billing, custom domain, and transactional emails"
        r1 = check_oneshot_readiness(self.vault, description=desc)
        self.assertFalse(r1["ready"])
        blocker_ids = {b["id"] for b in r1["blockers"]}
        self.assertIn("oauth:cloudflare", blocker_ids)
        self.assertIn("oauth:stripe", blocker_ids)
        self.assertIn("token:github", blocker_ids)
        self.assertIn("contact:registrant", blocker_ids)
        self.assertIn("token:resend", blocker_ids)
        self.assertIsNotNone(r1["next_command"])

        # Clear every blocker in _global (simulating browser OAuth + contact + keys).
        self.vault._write(GLOBAL_PROJECT, "downstream", "cloudflare", "cf_oauth_tok_12345")
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_PAGES_TOKEN", "cf_pages_tok_12345")
        self.vault._write(GLOBAL_PROJECT, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN", "cf_reg_tok_12345")
        self.vault._write(GLOBAL_PROJECT, "downstream", "stripe", "stripe_oauth_tok_12345")
        self.vault._write(GLOBAL_PROJECT, "downstream", "supabase", "sb_oauth_tok_12345")
        self.vault._write(GLOBAL_PROJECT, "provider", "GITHUB_TOKEN", "ghp_tok_1234567890")
        self.vault._write(GLOBAL_PROJECT, "provider", "RESEND_API_KEY", "re_live_tok_12345")
        self.vault._write(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT", json.dumps({"email": "a@example.com"}))

        r2 = check_oneshot_readiness(self.vault, description=desc)
        self.assertTrue(r2["ready"])
        self.assertEqual(r2["blockers"], [])
        self.assertIsNone(r2["next_command"])
        # Ensure zero secret material leaks into report.
        serialized = json.dumps(r2)
        for secret in ("cf_oauth_tok_12345", "stripe_oauth_tok_12345", "ghp_tok_1234567890", "re_live_tok_12345"):
            self.assertNotIn(secret, serialized)

    def test_connect_global_provider_pkce_dcr(self):
        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/.well-known/oauth-protected-resource"):
                return httpx.Response(200, json={"authorization_servers": ["https://auth.stripe.com"]})
            if url.endswith("/.well-known/oauth-authorization-server"):
                return httpx.Response(200, json={
                    "authorization_endpoint": "https://auth.stripe.com/authorize",
                    "token_endpoint": "https://auth.stripe.com/token",
                    "registration_endpoint": "https://auth.stripe.com/register",
                })
            if url == "https://auth.stripe.com/register":
                return httpx.Response(201, json={"client_id": "dcr_global_client_1"})
            if url == "https://auth.stripe.com/token":
                return httpx.Response(200, json={
                    "access_token": "stripe_global_access_999",
                    "refresh_token": "stripe_global_refresh_999",
                    "expires_in": 3600,
                })
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)

        def fake_browser(auth_url: str):
            qs = parse_qs(urlparse(auth_url).query)
            cb = qs["redirect_uri"][0]
            state = qs["state"][0]
            Thread(target=lambda: httpx.get(f"{cb}?code=test_code_123&state={state}", trust_env=False), daemon=True).start()

        res = connect_global_provider(
            self.vault, "stripe", open_browser=False, on_url=fake_browser, transport=transport,
        )
        self.assertEqual(res["status"], "connected")
        self.assertEqual(res["project"], GLOBAL_PROJECT)
        self.assertEqual(res["flow"], "oauth2_pkce_dcr")
        self.assertTrue(res["refreshable"])
        self.assertEqual(self.vault._read(GLOBAL_PROJECT, "downstream", "stripe"), "stripe_global_access_999")

    def test_mcp_plan_oneshot_tool_and_project_blockers(self):
        proj = parse_manifest({
            "slug": "demo-shop",
            "repository": "example/demo-shop",
            "cloudflare_pages": {
                "account_id": "a" * 32,
                "project_name": "demo-shop",
                "allow_nonatomic_create": True,
                "allow_preview_config": True,
            },
            "auto_create": ["preview"],
            "variables": [
                {"name": "CUSTOM_API_KEY", "environments": ["preview"], "source": "vault", "classification": "secret",
                 "destinations": ["cloudflare_pages"]},
            ],
        })
        mcp = build_server(proj, self.vault)
        res = asyncio.run(mcp.call_tool("plan_oneshot", {
            "description": "Online store with Stripe payments",
        }))
        structured = res[1] if isinstance(res, tuple) else json.loads(res[0].text)
        self.assertFalse(structured["ready"])
        ids = {b["id"] for b in structured["blockers"]}
        self.assertIn("oauth:cloudflare", ids)
        self.assertIn("oauth:stripe", ids)
        self.assertIn("var:CUSTOM_API_KEY", ids)

    def test_dashboard_oneshot_plan_endpoint(self):
        server, token = create_dashboard(self.vault)
        t = Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        headers = {"Authorization": "Bearer " + token, "Origin": base}
        with httpx.Client(base_url=base, trust_env=False) as c:
            res = c.post("/api/global/oneshot/plan", headers=headers,
                         json={"description": "Next.js SaaS with Supabase and Stripe"})
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(body["architecture"]["hosting"], "vercel")
            self.assertEqual(body["architecture"]["payments"], "stripe")
            self.assertEqual(body["architecture"]["database_auth"], "supabase")
            self.assertFalse(body["ready"])


if __name__ == "__main__":
    unittest.main()
