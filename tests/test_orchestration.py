import asyncio
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from env_orchestrator.engine import plan, sync
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.vault import Vault, VaultError
from env_orchestrator.vercel import Vercel, ProviderError
from env_orchestrator.server import build_server

DEMO = {
    "slug": "test-app", "repository": "example/test-app",
    "vercel": {"project_id": "prj_test", "team_id": "team_test"},
    "auto_create": ["preview", "development"],
    "variables": [
        {"name": "CRON_SECRET", "source": "generated", "classification": "secret",
         "environments": ["preview", "development", "production"]},
        {"name": "API_KEY", "source": "vault", "classification": "secret",
         "environments": ["preview"]},
    ],
}

class MockVercel:
    def __init__(self):
        self.envs = []
        self.posts = []
        self.requests = []
        self.error_status = None
    def handle(self, request):
        self.requests.append(request)
        assert request.url.host == "api.vercel.com"
        assert request.url.path == "/v10/projects/prj_test/env"
        assert request.url.params["teamId"] == "team_test"
        if request.method == "GET":
            assert request.url.params["decrypt"] == "false"
            return httpx.Response(200, json={"envs": self.envs})
        assert request.method == "POST"
        assert "upsert" not in request.url.params
        if self.error_status:
            return httpx.Response(self.error_status, json={"error": {"message": "UNSAFE_PROVIDER_DETAIL"}})
        rows = json.loads(request.content)
        self.posts.extend(rows)
        for row in rows:
            assert row["target"] != ["production"]
            self.envs.append({**row, "id": "test", "value": "UNSAFE_PROVIDER_DETAIL"})
        return httpx.Response(200, json={"created": rows})

class OrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.key = AESGCM.generate_key(bit_length=256)
        self.vault = Vault(self.state, self.key, initialize=True)
        self.project = parse_manifest(DEMO)
        self.mock = MockVercel()
        self.provider = Vercel(self.project, "fake-token", transport=httpx.MockTransport(self.mock.handle))
    def tearDown(self):
        self.provider.close()
        self.tmp.cleanup()
    def test_dry_run_generates_nothing_and_redacts(self):
        result = plan(self.project,self.vault,self.provider,"preview")
        self.assertEqual([x["action"] for x in result["items"]], ["generate_and_create", "needs_enrollment"])
        self.assertFalse(self.vault.exists("test-app","preview","CRON_SECRET"))
        self.assertEqual(self.mock.posts, [])
        self.assertNotIn("fake-token", json.dumps(result))
    def test_sync_creates_once_and_never_returns_values(self):
        self.vault._write("test-app","preview","API_KEY","secret-test-value")
        result = sync(self.project,self.vault,self.provider,"preview")
        self.assertEqual(result["changes"], ["CRON_SECRET", "API_KEY"])
        generated = self.vault._read("test-app","preview","CRON_SECRET")
        self.assertGreater(len(generated), 32)
        serialized = json.dumps(result)
        for value in (generated, "secret-test-value", "UNSAFE_PROVIDER_DETAIL", "fake-token"):
            self.assertNotIn(value, serialized)
        self.assertTrue(all(row["type"] == "sensitive" and row["visibility"] == "secret" for row in self.mock.posts))
        again = sync(self.project,self.vault,self.provider,"preview")
        self.assertEqual(again["changes"], [])
        self.assertEqual(len(self.mock.posts), 2)
    def test_existing_remotes_are_not_overwritten(self):
        self.mock.envs = [{"key":"CRON_SECRET","target":["preview"], "value":"PROVIDER_VALUE"}]
        self.vault._write("test-app", "preview", "CRON_SECRET", "DIFFERENT")
        result = sync(self.project,self.vault,self.provider,"preview")
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["verification"][0]["action"], "present_unverified")
    def test_production_write_blocked_before_network(self):
        with self.assertRaises(PolicyError):
            sync(self.project,self.vault,self.provider,"production")
        self.assertEqual(self.mock.requests, [])
        with self.assertRaises(PolicyError):
            self.provider.create(self.project.variables[0], "production", "value")
    def test_development_generated_separate_from_preview(self):
        sync(self.project,self.vault,self.provider,"preview")
        sync(self.project,self.vault,self.provider,"development")
        preview = self.vault._read("test-app","preview","CRON_SECRET")
        development = self.vault._read("test-app","development","CRON_SECRET")
        self.assertNotEqual(preview, development)
        self.assertEqual(self.mock.posts[-1]["type"], "encrypted")
    def test_branch_specific_variable_blocks_write(self):
        self.mock.envs = [{"key":"CRON_SECRET","target":["preview"],"gitBranch":"feature"}]
        result = plan(self.project,self.vault,self.provider,"preview")
        self.assertEqual(result["items"][0]["action"], "blocked_scope")
    def test_failed_create_withholds_body_and_preserves_generated_value(self):
        self.mock.error_status = 500
        result = sync(self.project,self.vault,self.provider,"preview")
        self.assertEqual(result["status"], "recheck_required")
        self.assertNotIn("UNSAFE_PROVIDER_DETAIL", json.dumps(result))
        self.assertTrue(self.vault.exists("test-app","preview","CRON_SECRET"))
        old = self.vault._read("test-app","preview","CRON_SECRET")
        self.mock.error_status = None
        sync(self.project,self.vault,self.provider,"preview")
        self.assertEqual(old, self.vault._read("test-app","preview","CRON_SECRET"))
    def test_encrypted_at_rest_and_aad_isolation(self):
        self.vault._write("test-app","preview","API_KEY","plaintext-sentinel")
        self.assertNotIn(b"plaintext-sentinel", self.vault.path.read_bytes())
        self.assertFalse(self.vault.exists("other-app","preview","API_KEY"))
        with closing(sqlite3.connect(self.vault.path)) as db, db:
            db.execute("INSERT INTO secrets SELECT 'other-app',environment,name,nonce,ciphertext,version FROM secrets")
        with self.assertRaises(VaultError):
            self.vault._read("other-app","preview","API_KEY")
    def test_policy_blocks_public_secret_and_production_opt_in(self):
        bad = json.loads(json.dumps(DEMO))
        bad["variables"][0]["name"] = "NEXT_PUBLIC_SECRET"
        with self.assertRaises(PolicyError):
            parse_manifest(bad)
        bad = {**DEMO, "auto_create": ["production"]}
        with self.assertRaises(PolicyError):
            parse_manifest(bad)
    def test_mcp_exposes_no_secret_retrieval(self):
        server = build_server(self.project,self.vault)
        tool_names = [t.name for t in asyncio.run(server.list_tools())]
        self.assertEqual(set(tool_names), {"project_status","plan_environment","sync_environment","discover_environment","plan_provision","provision_project","plan_all","sync_all","plan_deployment","deploy_preview","verify_deployment","orchestrate_preview","downstream_status","discover_downstream","run_downstream_action","run_downstream_workflow","plan_requested_variables","ensure_environment","environment_readiness","quote_domains","register_domain","domain_status","orchestrate_launch_preview","plan_launch","launch_production","setup_domain_email","plan_oneshot"})
    def test_mcp_sync_end_to_end(self):
        self.vault._write("test-app","preview","API_KEY","private-sentinel")
        def factory():
            return Vercel(self.project, "fake-token", transport=httpx.MockTransport(self.mock.handle))
        server = build_server(self.project,self.vault,provider_factory=factory)
        result = asyncio.run(server.call_tool("sync_environment", {"environment":"preview"}))
        self.assertEqual(len(self.mock.posts), 2)
        self.assertNotIn("private-sentinel", str(result))
        self.assertNotIn("UNSAFE_PROVIDER_DETAIL", str(result))
        blocked = asyncio.run(server.call_tool("sync_environment", {"environment":"production"}))
        self.assertIn("blocked_or_unavailable", str(blocked))
        self.assertEqual(len(self.mock.posts), 2)
    def test_invalid_inventory_fails_closed(self):
        self.mock.envs = [{"key":"CRON_SECRET","target":[{"untrusted":"payload"}]}]
        with self.assertRaises(ProviderError):
            sync(self.project,self.vault,self.provider,"preview")
        self.assertEqual(len(self.mock.posts),0)
    def test_project_metadata_value_not_exposed_in_mcp(self):
        self.vault._write("test-app","provider","VERCEL_TOKEN","fake-private-provider")
        server = build_server(self.project,self.vault)
        result = asyncio.run(server.call_tool("project_status", {}))
        self.assertNotIn("fake-private-provider", str(result))

if __name__ == "__main__":
    unittest.main()
