"""Tests for account-level _global shared credentials and isolation."""
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest

import httpx

from env_orchestrator.dashboard import create_dashboard, snapshot
from env_orchestrator.policy import parse_manifest
from env_orchestrator.registrar import DomainWorkflow, validate_registrant_contact
from env_orchestrator.vault import GLOBAL_PROJECT, Vault, VaultError, private_dir


class GlobalProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name, "state")
        self.vault = Vault(self.state, b"g" * 32, initialize=True)
        private_dir(self.state / "projects")

    def test_global_fallback_override_and_isolation(self):
        self.vault._write(GLOBAL_PROJECT, "provider", "CLOUDFLARE_PAGES_TOKEN", "global-pages-tok")
        self.vault._write("proj-a", "provider", "CLOUDFLARE_PAGES_TOKEN", "proj-a-specific-tok")
        self.vault._write("proj-a", "provider", "GITHUB_TOKEN", "proj-a-only-gh")

        # proj-a overrides global; proj-b inherits global; proj-b never reads proj-a.
        self.assertEqual(self.vault.read_or_global("proj-a", "provider", "CLOUDFLARE_PAGES_TOKEN"), "proj-a-specific-tok")
        self.assertEqual(self.vault.read_or_global("proj-b", "provider", "CLOUDFLARE_PAGES_TOKEN"), "global-pages-tok")
        self.assertFalse(self.vault.exists_or_global("proj-b", "provider", "GITHUB_TOKEN"))
        with self.assertRaises(VaultError):
            self.vault.read_or_global("proj-b", "provider", "GITHUB_TOKEN")

    def test_phone_auto_normalization_and_global_contact(self):
        clean = validate_registrant_contact({
            "email": "owner@example.com",
            "phone": "806-679-8480",
            "postal_info": {
                "name": "Owner Name",
                "address": {"street": "123 Main St", "city": "Austin", "state": "TX", "postal_code": "78701", "country_code": "US"},
            },
        })
        self.assertEqual(clean["phone"], "+1.8066798480")
        self.vault._write(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT", json.dumps(clean))
        self.vault._write(GLOBAL_PROJECT, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN", "cf_global_reg_tok_123")
        proj = parse_manifest({
            "slug": "new-app", "repository": "example/new-app",
            "auto_create": [], "variables": [],
            "domain": {
                "registrars": ["cloudflare"], "candidates": ["newapp.com"],
                "mode": "sandbox", "max_registration_cents": 1500, "max_renewal_cents": 1500,
                "cloudflare_account": "a" * 32, "purchase_enabled": True,
            },
        })
        wf = DomainWorkflow(proj, self.vault)
        enrollment = wf.enrollment()
        self.assertTrue(enrollment["registrant_contact_enrolled"])
        self.assertTrue(enrollment["credentials"]["cloudflare"])

    def test_dashboard_global_endpoints(self):
        server, token = create_dashboard(self.vault)
        t = Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        headers = {"Authorization": "Bearer " + token, "Origin": base}
        with httpx.Client(base_url=base, trust_env=False) as c:
            res = c.post("/api/global/credential", headers=headers,
                         json={"slot": "cloudflare_registrar", "value": "cf_global_tok_12345"})
            self.assertEqual(res.status_code, 200)
            self.assertNotIn("cf_global_tok_12345", res.text)
            self.assertEqual(self.vault._read(GLOBAL_PROJECT, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN"), "cf_global_tok_12345")
            snap = snapshot(self.vault)
            self.assertTrue(snap["global"]["credentials"]["cloudflare_registrar"])


if __name__ == "__main__":
    unittest.main()
