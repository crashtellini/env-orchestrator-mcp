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
from env_orchestrator.global_server import build_global_server
from env_orchestrator.launch import LaunchContext, ProductionLaunch
from env_orchestrator.oauth import connect_global_provider
from env_orchestrator.oneshot import check_oneshot_readiness, recommend_architecture
from env_orchestrator.pages_direct import (
    approve_oneshot_session,
    blake3_digest,
    cloudflare_asset_key,
    collect_static_assets,
    get_oneshot_session,
    revoke_oneshot_session,
)
from env_orchestrator.policy import PolicyError, parse_manifest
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

        # Before CLOUDFLARE_DNS_TOKEN is enrolled, domain/email must flag it as a blocker!
        r_mid = check_oneshot_readiness(self.vault, description=desc)
        self.assertFalse(r_mid["ready"])
        self.assertEqual([b["id"] for b in r_mid["blockers"]], ["token:cloudflare_dns"])

        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN", "cf_dns_tok_12345")
        r2 = check_oneshot_readiness(self.vault, description=desc)
        self.assertTrue(r2["ready"])
        self.assertEqual(r2["blockers"], [])
        self.assertIsNone(r2["next_command"])
        # Ensure zero secret material leaks into report.
        serialized = json.dumps(r2)
        for secret in ("cf_oauth_tok_12345", "cf_dns_tok_12345", "stripe_oauth_tok_12345", "ghp_tok_1234567890", "re_live_tok_12345"):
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

            # Upfront approval rejects wrong confirmation phrase and accepts exact phrase with custom domain price cap.
            bad = c.post("/api/global/oneshot/approve", headers=headers,
                         json={"slug": "cool-site", "custom_domain": "coolsite.com",
                               "allow_purchase_domain": True, "max_domain_cents": 1250,
                               "confirm": "APPROVE ONESHOT cool-site"})
            self.assertEqual(bad.status_code, 400)
            ok = c.post("/api/global/oneshot/approve", headers=headers,
                        json={"slug": "cool-site", "custom_domain": "coolsite.com",
                              "allow_purchase_domain": True, "max_domain_cents": 1250,
                              "allow_email": True,
                              "confirm": "APPROVE ONESHOT cool-site BUY coolsite.com MAX $12.50"})
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.json()["slug"], "cool-site")
            self.assertEqual(ok.json()["max_domain_cents"], 1250)
            self.assertTrue(ok.json()["allow_purchase_domain"])
            status = c.get("/api/status", headers={"Authorization": "Bearer " + token}).json()
            self.assertEqual(len(status["global"]["active_oneshot_sessions"]), 1)
            self.assertIn("serve", status["global"]["global_mcp_config"])
            self.assertIn("--global", status["global"]["global_mcp_config"])
            rev = c.post("/api/global/oneshot/revoke", headers=headers, json={"slug": "cool-site"})
            self.assertEqual(rev.status_code, 200)
            self.assertTrue(rev.json()["revoked"])

    def test_blake3_official_vectors_and_safe_asset_collector(self):
        # Official BLAKE3 test vectors: empty input and 2048-byte (2-chunk) patterned input.
        self.assertEqual(
            blake3_digest(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        # 3-byte vector "abc" (blake3("abc"))
        self.assertEqual(
            blake3_digest(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )
        # Multi-chunk (>1024 bytes) official test vector: input_len=2048, bytes(i % 251)
        data_2048 = bytes(i % 251 for i in range(2048))
        self.assertEqual(
            blake3_digest(data_2048).hex(),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        )
        key = cloudflare_asset_key(b"<h1>Hello</h1>", "index.html")
        self.assertEqual(len(key), 32)
        self.assertRegex(key, r"^[0-9a-f]{32}$")

        # Safe collector skips .env, .dev.vars, .git, node_modules, private keys
        dist = Path(self.tmp.name, "dist")
        dist.mkdir()
        (dist / "index.html").write_text("<h1>Live</h1>", encoding="utf-8")
        (dist / "assets").mkdir()
        (dist / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")
        (dist / ".env").write_text("SECRET=should_never_upload", encoding="utf-8")
        (dist / ".env.local").write_text("SECRET=nope", encoding="utf-8")
        (dist / ".dev.vars").write_text("SECRET=nope", encoding="utf-8")
        (dist / "server.key").write_text("PRIVATE KEY", encoding="utf-8")
        (dist / ".git").mkdir()
        (dist / ".git" / "config").write_text("[core]", encoding="utf-8")

        assets = collect_static_assets(dist)
        paths = sorted(a["path"] for a in assets)
        self.assertEqual(paths, ["/assets/app.js", "/index.html"])

    def test_global_mcp_oneshot_end_to_end_deploy_and_domain(self):
        acct = "a" * 32
        self.vault._write(GLOBAL_PROJECT, "downstream", "cloudflare", "cf_oauth_tok_secret")
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_PAGES_TOKEN", "cf_pages_tok_secret")
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN", "cf_dns_tok_secret")
        self.vault._write(GLOBAL_PROJECT, "provider", "GITHUB_TOKEN", "ghp_tok_secret_12345")

        dist = Path(self.tmp.name, "site-dist")
        dist.mkdir()
        (dist / "index.html").write_text("<h1>Hello One-Shot!</h1>", encoding="utf-8")

        calls = []
        created_project = {"exists": False}

        def cf_handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            calls.append((request.method, path))
            if request.method == "GET" and path == "/client/v4/accounts":
                return httpx.Response(200, json={"success": True, "result": [{"id": acct}]})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-site":
                if not created_project["exists"]:
                    return httpx.Response(404, json={"success": False, "errors": [{"code": 8000007}]})
                return httpx.Response(200, json={"success": True, "result": {"name": "rocket-site"}})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/pages/projects":
                created_project["exists"] = True
                return httpx.Response(200, json={"success": True, "result": {"name": "rocket-site"}})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-site/upload-token":
                return httpx.Response(200, json={"success": True, "result": {"jwt": "upload_jwt_123"}})
            if request.method == "POST" and path == "/client/v4/pages/assets/check-missing":
                self.assertEqual(request.headers.get("Authorization"), "Bearer upload_jwt_123")
                body = json.loads(request.content)
                return httpx.Response(200, json={"success": True, "result": body["hashes"]})
            if request.method == "POST" and path == "/client/v4/pages/assets/upload":
                self.assertEqual(request.headers.get("Authorization"), "Bearer upload_jwt_123")
                return httpx.Response(200, json={"success": True, "result": None})
            if request.method == "POST" and path == "/client/v4/pages/assets/upsert-hashes":
                return httpx.Response(200, json={"success": True, "result": True})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-site/deployments":
                return httpx.Response(200, json={"success": True, "result": {
                    "id": "dep-123", "url": "https://abc123.rocket-site.pages.dev",
                    "latest_stage": {"name": "deploy", "status": "success"},
                }})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-site/domains":
                return httpx.Response(200, json={"success": True, "result": []})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-site/domains":
                return httpx.Response(200, json={"success": True, "result": {"name": "rocketsite.com"}})
            if request.method == "GET" and path == "/client/v4/zones":
                return httpx.Response(200, json={"success": True, "result": [{"id": "zone-1"}]})
            if request.method == "GET" and path == "/client/v4/zones/zone-1/dns_records":
                return httpx.Response(200, json={"success": True, "result": []})
            if request.method == "POST" and path == "/client/v4/zones/zone-1/dns_records":
                return httpx.Response(200, json={"success": True, "result": {"id": "rec-1"}})
            return httpx.Response(404, json={"success": False})

        health_transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
        mcp = build_global_server(
            self.vault, self.state / "projects",
            pages_transport=httpx.MockTransport(cf_handler),
            health_transport=health_transport,
        )

        # Verify zero secret retrieval tools exposed on global server.
        tool_names = {t.name for t in asyncio.run(mcp.list_tools())}
        self.assertEqual(tool_names, {
            "plan_oneshot", "quote_domain", "deploy_live_site", "global_status",
            "list_projects", "check_oneshot_session", "bootstrap_pages_site", "attach_custom_domain",
        })

        def call(name, args=None):
            res = asyncio.run(mcp.call_tool(name, args or {}))
            return res[1] if isinstance(res, tuple) else json.loads(res[0].text)

        # 1. Before upfront approval, plan_oneshot flags session blocker and deploy is blocked.
        p1 = call("plan_oneshot", {"description": "Static landing page", "slug": "rocket-site"})
        self.assertFalse(p1["ready"])
        self.assertFalse(p1["session_approved"])
        blocked = call("bootstrap_pages_site", {"slug": "rocket-site", "directory": str(dist)})
        self.assertEqual(blocked["state"], "blocked_or_unavailable")

        # 2. Owner approves once upfront at project startup.
        approve_oneshot_session(self.vault, "rocket-site", custom_domain="rocketsite.com")
        p2 = call("plan_oneshot", {"description": "Static landing page", "slug": "rocket-site"})
        self.assertTrue(p2["ready"])
        self.assertTrue(p2["session_approved"])

        # 3. Agent writes & deploys straight to live URL without stopping!
        dep = call("bootstrap_pages_site", {"slug": "rocket-site", "directory": str(dist)})
        self.assertEqual(dep["state"], "live")
        self.assertTrue(dep["project_created"])
        self.assertEqual(dep["url"], "https://rocket-site.pages.dev")
        self.assertEqual(dep["health"], "passed")
        self.assertEqual(dep["files_total"], 1)
        self.assertEqual(dep["files_uploaded"], 1)

        # 4. Agent attaches upfront-approved custom domain + CNAME DNS.
        dom = call("attach_custom_domain", {"slug": "rocket-site", "domain": "rocketsite.com"})
        self.assertEqual(dom["state"], "live")
        self.assertEqual(dom["url"], "https://rocketsite.com")
        self.assertEqual(dom["pages_domain"], "attached")
        self.assertEqual(dom["dns_record"], "created")

        # Unapproved domain is refused!
        bad_dom = call("attach_custom_domain", {"slug": "rocket-site", "domain": "otherdomain.com"})
        self.assertEqual(bad_dom["state"], "blocked_or_unavailable")

        # Subdomain custom_domain is accepted for attachment, but rejected for purchase.
        sub_grant = approve_oneshot_session(self.vault, "sub-site", custom_domain="book.rocketsite.com")
        self.assertEqual(sub_grant["custom_domain"], "book.rocketsite.com")
        with self.assertRaises(PolicyError):
            approve_oneshot_session(self.vault, "sub-site", custom_domain="book.rocketsite.com",
                                    allow_purchase_domain=True, max_domain_cents=1500)

        # No secret ever leaked.
        blob = json.dumps({"p2": p2, "dep": dep, "dom": dom})
        for s in ("cf_oauth_tok_secret", "cf_pages_tok_secret", "cf_dns_tok_secret", "upload_jwt_123"):
            self.assertNotIn(s, blob)

    def test_launch_inherits_global_credentials(self):
        self.vault._write(GLOBAL_PROJECT, "provider", "GITHUB_TOKEN", "ghp_global_launch_tok")
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_PAGES_TOKEN", "cf_pages_global_launch_tok")
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN", "cf_dns_global_launch_tok")
        proj = parse_manifest({
            "slug": "launch-global",
            "repository": "example/launch-global",
            "cloudflare_pages": {
                "account_id": "a" * 32, "project_name": "launch-global",
                "allow_nonatomic_create": True, "allow_preview_config": True,
            },
            "auto_create": ["preview"],
            "variables": [],
            "launch": {
                "provider": "cloudflare_pages",
                "pages_project_id": "00000000-0000-4000-8000-000000000001",
                "branch": "main",
                "commit": "a" * 40,
                "apex": "launchglobal.com",
                "hostname": "launchglobal.com",
                "registration": "existing",
                "dns_provider": "cloudflare",
                "dns_account": "a" * 32,
                "allow_production_launch": True,
                "variables": [],
            },
        })
        enr = ProductionLaunch(proj, self.vault).enrollment()
        self.assertTrue(enr["credentials"]["GITHUB_TOKEN"])
        self.assertTrue(enr["credentials"]["CLOUDFLARE_PAGES_TOKEN"])
        self.assertTrue(enr["credentials"]["CLOUDFLARE_DNS_TOKEN"])
        ctx = LaunchContext(proj, self.vault)
        self.assertEqual(ctx.credential("CLOUDFLARE_DNS_TOKEN"), "cf_dns_global_launch_tok")
        self.assertEqual(ctx.credential("CLOUDFLARE_PAGES_TOKEN"), "cf_pages_global_launch_tok")
        self.assertEqual(ctx.credential("GITHUB_TOKEN"), "ghp_global_launch_tok")

    def test_oneshot_deploy_live_site_buys_domain_within_custom_cap_and_wires_live(self):
        acct = "b" * 32
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_PAGES_TOKEN", "cf_pages_tok_secret_2")
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN", "cf_dns_tok_secret_2")
        self.vault._write(GLOBAL_PROJECT, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN", "cf_reg_tok_secret_2")
        self.vault._write(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT", json.dumps({
            "email": "owner@example.com", "phone": "+1.5551234567",
            "postal_info": {
                "name": "Owner Name",
                "address": {"street": "123 Main St", "city": "Austin", "state": "TX",
                            "postal_code": "78701", "country_code": "US"},
            },
        }))

        dist = Path(self.tmp.name, "shop-dist")
        dist.mkdir()
        (dist / "index.html").write_text("<h1>Live on Custom Domain!</h1>", encoding="utf-8")

        purchase_count = {"n": 0}
        quoted_price = {"reg": "18.99", "ren": "18.99"}

        def cf_handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if request.method == "GET" and path == "/client/v4/accounts":
                return httpx.Response(200, json={"success": True, "result": [{"id": acct}]})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-shop":
                return httpx.Response(200, json={"success": True, "result": {"name": "rocket-shop"}})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-shop/upload-token":
                return httpx.Response(200, json={"success": True, "result": {"jwt": "jwt_shop_1"}})
            if request.method == "POST" and path == "/client/v4/pages/assets/check-missing":
                return httpx.Response(200, json={"success": True, "result": []})
            if request.method == "POST" and path == "/client/v4/pages/assets/upsert-hashes":
                return httpx.Response(200, json={"success": True, "result": True})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-shop/deployments":
                return httpx.Response(200, json={"success": True, "result": {
                    "id": "dep-shop-1", "url": "https://abc.rocket-shop.pages.dev",
                    "latest_stage": {"name": "deploy", "status": "success"},
                }})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/registrar/domain-check":
                return httpx.Response(200, json={"success": True, "result": {"domains": [{
                    "name": "rocketshop.com", "registrable": True, "tier": "standard",
                    "pricing": {"currency": "USD", "registration_cost": quoted_price["reg"],
                                "renewal_cost": quoted_price["ren"]},
                }]}})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/registrar/registrations":
                purchase_count["n"] += 1
                return httpx.Response(200, json={"success": True, "result": {"domain_name": "rocketshop.com"}})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/registrar/registrations/rocketshop.com/registration-status":
                return httpx.Response(200, json={"success": True, "result": {
                    "state": "succeeded", "completed": True,
                    "context": {"domain_name": "rocketshop.com"},
                }})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/registrar/registrations/rocketshop.com":
                return httpx.Response(200, json={"success": True, "result": {
                    "domain_name": "rocketshop.com", "status": "active", "expires_at": "2027-12-28T00:00:00Z",
                }})
            if request.method == "GET" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-shop/domains":
                return httpx.Response(200, json={"success": True, "result": []})
            if request.method == "POST" and path == f"/client/v4/accounts/{acct}/pages/projects/rocket-shop/domains":
                return httpx.Response(200, json={"success": True, "result": {"name": "rocketshop.com"}})
            if request.method == "GET" and path == "/client/v4/zones":
                return httpx.Response(200, json={"success": True, "result": [{"id": "zone-shop"}]})
            if request.method == "GET" and path == "/client/v4/zones/zone-shop/dns_records":
                return httpx.Response(200, json={"success": True, "result": []})
            if request.method == "POST" and path == "/client/v4/zones/zone-shop/dns_records":
                return httpx.Response(200, json={"success": True, "result": {"id": "dns-rec-1"}})
            return httpx.Response(404, json={"success": False})

        transport = httpx.MockTransport(cf_handler)
        health_transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
        mcp = build_global_server(
            self.vault, self.state / "projects",
            pages_transport=transport, dns_transport=transport,
            registrar_transport=transport, health_transport=health_transport,
        )

        def call(name, args=None):
            res = asyncio.run(mcp.call_tool(name, args or {}))
            return res[1] if isinstance(res, tuple) else json.loads(res[0].text)

        # Owner approves upfront with a custom $15.00 price cap.
        approve_oneshot_session(
            self.vault, "rocket-shop", custom_domain="rocketshop.com",
            allow_purchase_domain=True, max_domain_cents=1500,
            registrar="cloudflare", domain_mode="live",
        )

        # 1. Domain quoted at $18.99 exceeds the custom $15.00 cap -> refused with ZERO purchases!
        q_over = call("quote_domain", {"domain": "rocketshop.com", "max_domain_cents": 1500})
        self.assertEqual(q_over["state"], "over_budget")
        over_res = call("deploy_live_site", {"slug": "rocket-shop", "directory": str(dist)})
        self.assertEqual(over_res["state"], "domain_not_eligible")
        self.assertEqual(purchase_count["n"], 0)

        # 2. Domain quoted at $10.44 is within the custom $15.00 cap -> bought & wired live to https://rocketshop.com!
        quoted_price["reg"], quoted_price["ren"] = "10.44", "10.44"
        live = call("deploy_live_site", {"slug": "rocket-shop", "directory": str(dist)})
        self.assertEqual(live["state"], "live")
        self.assertEqual(live["url"], "https://rocketshop.com")
        self.assertEqual(live["domain"]["purchase"]["state"], "registered")
        self.assertEqual(live["domain"]["purchase"]["registration_cents"], 1044)
        self.assertEqual(live["domain"]["dns_record"], "created")
        self.assertEqual(live["domain"]["health"], "passed")
        self.assertEqual(purchase_count["n"], 1)

        # 3. Calling deploy_live_site again NEVER double-purchases the domain!
        live2 = call("deploy_live_site", {"slug": "rocket-shop", "directory": str(dist)})
        self.assertEqual(live2["state"], "live")
        self.assertEqual(live2["url"], "https://rocketshop.com")
        self.assertEqual(purchase_count["n"], 1)


if __name__ == "__main__":
    unittest.main()
