"""Regression tests for code-review security and correctness fixes."""
import json
from pathlib import Path
import tempfile
import threading
import unittest

import httpx
from fastapi.testclient import TestClient

from env_orchestrator.dashboard import create_dashboard
from env_orchestrator.destinations import sealed_box
from env_orchestrator.launch_adapters import cf_result
from env_orchestrator.local_gateway import build_gateway
from env_orchestrator.onboarding import draft
from env_orchestrator.policy import PolicyError, Variable, parse_manifest
from env_orchestrator.providers import ProviderError, reject_live_stripe, validate_bearer_token, validate_runtime_value
from env_orchestrator.reconcile import select_variables
from env_orchestrator.registrar import DomainWorkflow, validate_credentials
from env_orchestrator.supabase import Supabase
from env_orchestrator.vault import Vault
from env_orchestrator.vercel import Vercel


class ReviewFixesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Vault(Path(self.tmp.name, "vault"), b"k" * 32, initialize=True)
        self.project = parse_manifest({
            "slug": "demo", "repository": "example/demo",
            "vercel": {"project_id": "prj_demo", "team_id": "team_demo"},
            "auto_create": ["preview"],
            "variables": [
                {"name": "PUBLIC_KEY", "environments": ["preview", "production"],
                 "source": "vault", "classification": "public"},
                {"name": "SECRET_KEY", "environments": ["preview", "production"],
                 "source": "vault", "classification": "secret"},
            ],
        })

    def test_cf_result_accepts_empty_zero_page_list(self):
        empty = {"success": True, "errors": [], "result": [],
                 "result_info": {"total_count": 0, "total_pages": 0}}
        self.assertEqual(cf_result(empty, list_result=True), [])
        bad = {"success": True, "errors": [], "result": [{"id": "1"}],
               "result_info": {"total_count": 1, "total_pages": 0}}
        with self.assertRaises(ProviderError):
            cf_result(bad, list_result=True)
        multi = {"success": True, "errors": [], "result": [{"id": "1"}],
                 "result_info": {"total_count": 1, "total_pages": 2}}
        with self.assertRaises(ProviderError):
            cf_result(multi, list_result=True)

    def test_leading_whitespace_stripe_and_public_secret_rejected(self):
        pub = Variable("PUBLIC_KEY", "vault", frozenset({"preview"}), "public")
        sec = Variable("SECRET_KEY", "vault", frozenset({"preview"}), "secret")
        with self.assertRaises(ProviderError):
            reject_live_stripe("  sk_live_abc123")
        with self.assertRaises(ProviderError):
            validate_runtime_value(sec, "\nsk_live_abc123")
        with self.assertRaises(ProviderError):
            validate_runtime_value(pub, " ghp_secret123")
        with self.assertRaises(ProviderError):
            validate_runtime_value(sec, " sk_test_abc123", production_launch=True)

    def test_bearer_token_validation_and_redaction(self):
        for bad in ("", "has space", "has\nnewline", "non-ascii-\u00e9", "ctrl\x07char"):
            with self.assertRaises(ProviderError) as ctx:
                validate_bearer_token(bad)
            self.assertNotIn(bad or "sentinel", str(ctx.exception))
        with self.assertRaises(ProviderError):
            Vercel(self.project, "bad-\u00e9-token")
        with self.assertRaises(ProviderError):
            Supabase(self.project, "bad token")

    def test_sealed_box_catches_crypto_errors(self):
        with self.assertRaises(ProviderError):
            sealed_box("not-valid-base64!!!", "secret")
        # Valid base64 of wrong key length (not 32 bytes)
        with self.assertRaises(ProviderError):
            sealed_box("AAAA", "secret")

    def test_select_variables_allows_readonly_plan_on_production(self):
        selected = select_variables(self.project, self.vault, "production", ["PUBLIC_KEY"], declare=False)
        self.assertEqual([v.name for v in selected.variables], ["PUBLIC_KEY"])
        with self.assertRaises(PolicyError):
            select_variables(self.project, self.vault, "production", ["PUBLIC_KEY"], declare=True)

    def test_draft_rejects_unknown_destination(self):
        with self.assertRaises(PolicyError):
            draft(Path(self.tmp.name), "demo", destination="github")

    def test_gateway_no_slug_enumeration(self):
        app = build_gateway([self.project], self.vault, port=8766)
        with TestClient(app, base_url="http://127.0.0.1:8766") as client:
            resp = client.post("/mcp/nonexistent-project/", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(resp.status_code, 401)

    def test_dashboard_security_headers_and_forwarded_rejection(self):
        server, token = create_dashboard(self.vault, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        base = f"http://127.0.0.1:{server.server_port}"
        with httpx.Client(base_url=base, trust_env=False) as client:
            unauth = client.get("/api/status")
            self.assertEqual(unauth.status_code, 401)
            self.assertEqual(unauth.headers.get("WWW-Authenticate"), "Bearer")
            self.assertEqual(unauth.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertNotIn("Python", unauth.headers.get("Server", ""))
            fwd = client.get("/api/status", headers={"Authorization": f"Bearer {token}", "X-Forwarded-For": "1.2.3.4"})
            self.assertEqual(fwd.status_code, 403)

    def test_registrar_corrupt_approval_and_extra_porkbun_keys(self):
        proj = parse_manifest({
            "slug": "dom", "repository": "example/dom",
            "vercel": {"project_id": "prj_dom", "team_id": "team_dom"},
            "auto_create": [],
            "variables": [],
            "domain": {
                "registrars": ["porkbun"], "candidates": ["example.com"],
                "mode": "sandbox", "max_registration_cents": 1500,
                "max_renewal_cents": 1500, "purchase_enabled": True,
            },
        })
        with self.assertRaises(PolicyError):
            validate_credentials(proj.domain, "porkbun",
                                 json.dumps({"api": "pk1_sb_12345678", "secret": "sk1_sb_12345678", "extra": "x"}))
        self.vault._write("dom", "registrar", "PORKBUN_KEYS",
                          json.dumps({"api": "pk1_sb_12345678", "secret": "sk1_sb_12345678"}))
        self.vault._write("dom", "domain_approval", "APPROVED_QUOTE", "{not-valid-json")
        wf = DomainWorkflow(proj, self.vault)
        self.assertEqual(wf.register("porkbun", "example.com")["state"], "owner_approval_required")


if __name__ == "__main__":
    unittest.main()
