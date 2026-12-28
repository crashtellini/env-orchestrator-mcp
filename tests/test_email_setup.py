"""Mocked tests for Cloudflare Email Routing, Resend DKIM, and Gmail Send-As orchestration."""
import json
from pathlib import Path
import tempfile
import unittest

import httpx

from env_orchestrator.email_setup import orchestrate_domain_email
from env_orchestrator.policy import parse_manifest
from env_orchestrator.vault import GLOBAL_PROJECT, Vault


class EmailSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Vault(Path(self.tmp.name, "vault"), b"e" * 32, initialize=True)
        self.acct = "a" * 32
        self.zone = "b" * 32
        self.project = parse_manifest({
            "slug": "store", "repository": "example/store",
            "auto_create": [], "variables": [],
            "domain": {
                "registrars": ["cloudflare"], "candidates": ["example.com"],
                "mode": "live", "max_registration_cents": 1500, "max_renewal_cents": 1500,
                "cloudflare_account": self.acct, "purchase_enabled": True,
            },
        })
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN", "cf_dns_secret_tok_123")
        self.vault._write(GLOBAL_PROJECT, "provider", "RESEND_API_KEY", "re_secret_key_123456")
        self.vault._write(GLOBAL_PROJECT, "provider", "GMAIL_OAUTH_TOKEN", "ya29_secret_gmail_tok")

    def test_full_email_orchestration_no_secret_leak(self):
        created_dns = []
        gmail_payload = {}

        def cf_handler(request: httpx.Request):
            p = request.url.path
            if p == "/client/v4/zones":
                return httpx.Response(200, json={"success": True, "errors": [], "result": [{"id": self.zone, "name": "example.com"}]})
            if p.endswith("/email/routing/dns"):
                return httpx.Response(200, json={"success": True, "errors": [], "result": {"enabled": True}})
            if p.endswith("/email/routing/addresses") and request.method == "GET":
                return httpx.Response(200, json={"success": True, "errors": [], "result": []})
            if p.endswith("/email/routing/addresses") and request.method == "POST":
                return httpx.Response(200, json={"success": True, "errors": [], "result": {"email": "owner@gmail.com", "verified": "2026-01-01T00:00:00Z"}})
            if p.endswith("/email/routing/rules") and request.method == "GET":
                return httpx.Response(200, json={"success": True, "errors": [], "result": []})
            if p.endswith("/email/routing/rules") and request.method == "POST":
                return httpx.Response(200, json={"success": True, "errors": [], "result": {"id": "rule_1", "enabled": True}})
            if p.endswith("/dns_records") and request.method == "GET":
                return httpx.Response(200, json={"success": True, "errors": [], "result": []})
            if p.endswith("/dns_records") and request.method == "POST":
                body = json.loads(request.content)
                created_dns.append((body["type"], body["name"]))
                return httpx.Response(200, json={"success": True, "errors": [], "result": {"id": "rec_1"}})
            return httpx.Response(404)

        def resend_handler(request: httpx.Request):
            p = request.url.path
            if p == "/domains" and request.method == "GET":
                return httpx.Response(200, json={"data": []})
            if p == "/domains" and request.method == "POST":
                return httpx.Response(201, json={
                    "id": "dom_resend_1",
                    "records": [
                        {"type": "TXT", "name": "resend._domainkey", "value": "p=MIGfMA0..."},
                        {"type": "MX", "name": "send", "value": "feedback-smtp.us-east-1.amazonses.com", "priority": 10},
                        {"type": "MX", "name": "example.com", "value": "should-be-skipped"},
                    ],
                })
            if p == "/domains/dom_resend_1/verify":
                return httpx.Response(200, json={"object": "domain", "id": "dom_resend_1"})
            return httpx.Response(404)

        def gmail_handler(request: httpx.Request):
            if request.url.path == "/gmail/v1/users/me/settings/sendAs":
                gmail_payload.update(json.loads(request.content))
                return httpx.Response(200, json={"sendAsEmail": "support@example.com", "verificationStatus": "pending"})
            return httpx.Response(404)

        res = orchestrate_domain_email(
            self.project, self.vault,
            domain="example.com", forward_to="owner@gmail.com",
            local_part="support", display_name="Example Store",
            cf_transport=httpx.MockTransport(cf_handler),
            resend_transport=httpx.MockTransport(resend_handler),
            gmail_transport=httpx.MockTransport(gmail_handler),
        )
        self.assertEqual(res["cloudflare_routing"]["rule"], "created")
        self.assertEqual(res["cloudflare_routing"]["dmarc"], "created")
        self.assertEqual(res["resend"]["domain_id"], "dom_resend_1")
        self.assertIn(("TXT", "resend._domainkey.example.com"), created_dns)
        self.assertIn(("MX", "send.example.com"), created_dns)
        self.assertNotIn(("MX", "example.com"), created_dns)
        self.assertEqual(res["gmail_send_as"]["state"], "configured")
        self.assertEqual(gmail_payload["smtpMsa"]["host"], "smtp.resend.com")
        self.assertEqual(gmail_payload["smtpMsa"]["port"], 465)
        serialized = json.dumps(res)
        for secret in ("cf_dns_secret_tok_123", "re_secret_key_123456", "ya29_secret_gmail_tok"):
            self.assertNotIn(secret, serialized)


if __name__ == "__main__":
    unittest.main()
