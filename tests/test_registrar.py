import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import httpx

from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.onboarding import additive_amend
from env_orchestrator.registrar import DomainWorkflow, Registrar
from env_orchestrator.vault import Vault


def policy(slug="example", **changes):
    return parse_manifest({"slug": slug, "repository": "example/demo", "variables": [],
        "domain": {"registrars": ["porkbun", "cloudflare"], "candidates": ["example.com", "example.net"],
                   "mode": "sandbox", "max_registration_cents": 1500, "max_renewal_cents": 2000,
                   "cloudflare_account": "a"*32, "purchase_enabled": True, **changes}})


class Provider:
    def __init__(self):
        self.requests = []
        self.purchase_count = 0
        self.price = "10.00"
        self.premium = False
        self.fail_write = False
        self.cf_state = "succeeded"

    def __call__(self, req):
        path = req.url.path
        body = json.loads(req.content) if req.content else {}
        self.requests.append((req.method, path, body))
        domain = "example.net" if "example.net" in path else "example.com"
        if req.url.host == "api.porkbun.com":
            assert req.headers["x-api-key"].startswith("pk1_sb_")
            if "/checkDomain/" in path:
                return httpx.Response(200, json={"status": "SUCCESS", "response": {
                    "avail": "yes", "premium": self.premium, "price": self.price,
                    "additional": {"renewal": {"price": "11.00", "regularPrice": "12.00"}}}})
            if "/create/" in path:
                if body.get("dryRun"):
                    assert body["cost"] == 0
                    return httpx.Response(200, json={"status":"SUCCESS", "dryRun":True,
                        "wouldSucceed":True, "sufficientFunds":True,"domain":domain,"duration":1,
                        "premium":False,"cost":int(float(self.price)*100)})
                self.purchase_count += 1
                assert req.headers["idempotency-key"]
                assert body == {"cost":1000,"agreeToTerms":"yes","whoisPrivacy":True}
                if self.fail_write:
                    raise httpx.ReadTimeout("should not leak")
                return httpx.Response(200, json={"status":"SUCCESS","domain":domain,"cost":1000})
            if "/get/" in path:
                return httpx.Response(200, json={"status":"SUCCESS","domain":{"domain":domain,"expireDate":"2030-01-01"}})
        assert req.url.host == "api.cloudflare.com"
        assert "/registrar-sandbox/" in path
        def cf(result, status=200):
            return httpx.Response(status, json={"success":True,"errors":[],"result":result})
        if path.endswith("/domain-check"):
            return cf({"domains":[{"name":body["domains"][0],"registrable":True,
                "tier":"premium" if self.premium else "standard",
                "pricing":{"currency":"USD","registration_cost":self.price,"renewal_cost":"12.00"}}]})
        if path.endswith("/registrations"):
            self.purchase_count += 1
            assert body == {"domain_name":"example.com","years":1,"auto_renew":False,"privacy_mode":"redaction"}
            if self.fail_write:
                raise httpx.ReadTimeout("secret response")
            return cf({"state":"pending"},202)
        if path.endswith("/registration-status"):
            return cf({"state":self.cf_state,"completed":self.cf_state=="succeeded","context":{"domain_name":domain}})
        return cf({"domain_name":domain,"status":"active","expires_at":"2030-01-01T00:00:00Z"})


class RegistrarTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Vault(Path(self.tmp.name), b"x"*32, initialize=True)
        self.project = policy()
        self.mock = Provider()
        self.now = 1234
        self.workflow = self.enroll(self.project)

    def enroll(self, project):
        self.vault._write(project.slug, "registrar", "PORKBUN_KEYS",
            json.dumps({"api":"pk1_sb_ephemeral","secret":"sk1_sb_ephemeral"}))
        self.vault._write(project.slug, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN","ephemeral_token")
        return DomainWorkflow(project, self.vault, httpx.MockTransport(self.mock), clock=lambda:self.now)

    def approve(self, registrar="porkbun", domain="example.com"):
        return self.workflow.approve(registrar,domain,lambda quote: True)

    def test_roundtrip_and_policy(self):
        self.assertEqual(self.project, parse_manifest(self.project.to_manifest()))
        for changes in ({"candidates":["bad/path.com"]}, {"max_registration_cents":True},
                        {"registrars":["other"]},{"candidates":["xn--fake.com"]},{"mode":"production"}):
            with self.assertRaises(PolicyError):
                policy(**changes)
        with self.assertRaises(PolicyError):
            additive_amend(self.project, policy(max_registration_cents=1000))
        with self.assertRaises(PolicyError):
            Registrar(self.project.domain, "porkbun", '{"api":"pk1_live_test","secret":"sk1_live_test"}')

    def test_compare_and_live_requires_approval(self):
        quotes = self.workflow.quotes()["quotes"]
        self.assertEqual(len(quotes),4)
        self.assertTrue(all(q["state"]=="eligible" and q["renewal_cents"]==1200 for q in quotes))
        self.assertEqual(self.workflow.register("porkbun","example.com")["state"],"owner_approval_required")
        self.assertEqual(self.mock.purchase_count,0)
        self.assertNotIn("ephemeral",json.dumps(quotes))
        with self.assertRaises(PolicyError):
            self.workflow.register("porkbun","not-approved.com")

    def test_porkbun_registration_once(self):
        self.approve()
        self.assertEqual(self.workflow.register("porkbun","example.com")["state"], "registered")
        self.assertEqual(self.workflow.register("cloudflare","example.net")["domain"], "example.com")
        self.assertEqual(self.workflow.status()["state"],"registered")
        self.assertEqual(self.mock.purchase_count,1)
        self.assertNotIn("fingerprint",self.workflow.status())

    def test_cloudflare_pending_then_verified(self):
        self.approve("cloudflare")
        self.mock.cf_state="in_progress"
        self.assertEqual(self.workflow.register("cloudflare","example.com")["state"],"pending")
        self.mock.cf_state="action_required"
        self.assertEqual(self.workflow.status()["state"],"action_required")
        self.mock.cf_state="succeeded"
        self.assertEqual(self.workflow.status()["state"],"registered")
        self.assertEqual(self.mock.purchase_count,1)

    def test_timeout_no_retry_across_providers_and_reopen(self):
        self.approve()
        self.mock.fail_write=True
        self.assertEqual(self.workflow.register("porkbun","example.com")["state"],"uncertain")
        second = DomainWorkflow(self.project, Vault(Path(self.tmp.name), b"x"*32),
                                httpx.MockTransport(self.mock), clock=lambda:self.now)
        self.assertEqual(second.register("porkbun","example.com")["state"],"uncertain")
        self.assertEqual(second.register("cloudflare","example.com")["state"],"uncertain")
        self.assertEqual(second.status()["state"],"registered")
        self.assertEqual(self.mock.purchase_count,1)

    def test_expired_changed_quote_wrong_target_and_key(self):
        self.approve()
        self.assertEqual(self.workflow.register("porkbun","example.net")["state"],"owner_approval_required")
        self.mock.price="10.01"
        self.assertEqual(self.workflow.register("porkbun","example.com")["state"],"quote_changed_approval_required")
        self.mock.price="10.00"
        self.now+=601
        self.assertEqual(self.workflow.register("porkbun","example.com")["state"],"owner_approval_required")
        self.approve()
        self.vault._write(self.project.slug,"registrar","PORKBUN_KEYS",
            '{"api":"pk1_sb_otherkey","secret":"sk1_sb_otherkey"}',replace=True)
        self.assertEqual(self.workflow.register("porkbun","example.com")["state"],"owner_approval_required")
        self.assertEqual(self.mock.purchase_count,0)

    def test_cross_project_and_concurrent_claim(self):
        second = self.enroll(policy("other"))
        self.approve()
        second.approve("cloudflare","example.com",lambda q:True)
        with ThreadPoolExecutor(max_workers=2) as ex:
            a=ex.submit(self.workflow.register,"porkbun","example.com")
            b=ex.submit(second.register,"cloudflare","example.com")
            self.assertEqual({a.result()["state"],b.result()["state"]},{"registered","already_claimed_no_retry"})
        self.assertEqual(self.mock.purchase_count,1)

    def test_mcp_tools(self):
        from env_orchestrator.server import build_server
        server = build_server(self.project, self.vault, registrar_transport=httpx.MockTransport(self.mock))
        names = {t.name for t in asyncio.run(server.list_tools())}
        self.assertTrue({"quote_domains","register_domain","domain_status","orchestrate_launch_preview"} <= names)
        self.assertNotIn("approve_domain", names)
        result = asyncio.run(server.call_tool("register_domain", {"registrar":"porkbun","domain":"example.com"}))
        self.assertIn("owner_approval_required", str(result))
        result = asyncio.run(server.call_tool("orchestrate_launch_preview", {"registrar":"porkbun","domain":"example.com"}))
        self.assertIn("preview_not_verified", str(result))
        self.assertEqual(self.mock.purchase_count,0)

    def test_launch_preview_gate_and_registration(self):
        from env_orchestrator.server import build_server
        data = self.project.to_manifest()
        data.update(vercel={"project_id":"prj_example","team_id":"team_example"},
                    auto_create=["preview"],
                    deployment={"branch":"staging","allow_preview":True,"health_path":"/health"})
        project = parse_manifest(data)
        import time
        self.now = time.time()
        self.workflow = self.enroll(project)
        self.approve()
        class Deployment:
            health = "not_passed"
            def plan(self):
                return {"state":"requested"}
            def verify_latest(self):
                return {"state":"ready","provider_build_ready":True,"url":"https://example.vercel.app",
                        "health": self.health}
            def close(self):
                pass
        deployment = Deployment()
        server = build_server(project, self.vault, deployment_factory=lambda:deployment,
                              registrar_transport=httpx.MockTransport(self.mock))
        args={"registrar":"porkbun","domain":"example.com"}
        self.assertIn("preview_not_verified", str(asyncio.run(server.call_tool("orchestrate_launch_preview",args))))
        self.assertEqual(self.mock.purchase_count,0)
        deployment.health="passed"
        self.assertIn("preview_and_domain_ready", str(asyncio.run(server.call_tool("orchestrate_launch_preview",args))))
        self.assertEqual(self.mock.purchase_count,1)
        self.assertIn("preview_and_domain_ready", str(asyncio.run(server.call_tool("orchestrate_launch_preview",args))))
        self.assertEqual(self.mock.purchase_count,1)

    def test_premium_budget_and_disabled(self):
        self.mock.premium=True
        self.assertTrue(all(q["state"]=="unavailable_or_premium" for q in self.workflow.quotes()["quotes"]))
        self.mock.premium=False
        self.mock.price="99.00"
        self.assertTrue(all(q["state"]=="over_budget" for q in self.workflow.quotes()["quotes"]))
        disabled=self.enroll(policy("disabled",purchase_enabled=False))
        self.assertEqual(disabled.register("porkbun","example.com")["state"],"purchase_not_enabled")
        self.assertEqual(self.mock.purchase_count,0)


if __name__=="__main__":
    unittest.main()
