import asyncio
import copy
import json
from pathlib import Path
import tempfile
import unittest

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.vault import Vault
from env_orchestrator.vercel import Vercel
from env_orchestrator.supabase import Supabase
from env_orchestrator.providers import ProviderError
from env_orchestrator.engine import plan, sync
from env_orchestrator.server import build_server
from test_orchestration import MockVercel

PREVIEW = "p" * 20
PRODUCTION = "o" * 20

EXAMPLE = {
    "slug": "cross-provider", "repository": "example/cross-provider",
    "vercel": {"project_id": "prj_test", "team_id": "team_test"},
    "supabase": {"project_refs": {"preview": PREVIEW, "production": PRODUCTION}},
    "auto_create": ["preview"],
    "variables": [
        {"name": "NEXT_PUBLIC_SUPABASE_URL", "source": "supabase_url", "classification": "public",
         "environments": ["preview", "production"]},
        {"name": "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY", "source": "supabase_publishable", "classification": "public",
         "environments": ["preview", "production"]},
        {"name": "SUPABASE_SECRET_KEY", "source": "supabase_secret", "classification": "secret",
         "environments": ["preview", "production"]},
    ],
}

class MockSupabase:
    def __init__(self):
        self.requests = []
        self.rows = [
            {"id":"pub-key-id","type":"publishable","api_key":"should-not-be-read"},
            {"id":"secret-key-id","type":"secret","api_key":"should-not-be-read"},
            {"id":"legacy-key-id","type":"legacy"},
        ]
        self.details = {
            "pub-key-id":{"id":"pub-key-id","type":"publishable","api_key":"sb_publishable_synthetic"},
            "secret-key-id":{"id":"secret-key-id","type":"secret","api_key":"sb_secret_synthetic"}
        }
    def handle(self, request):
        self.requests.append(request)
        assert request.url.host == "api.supabase.com"
        assert request.method == "GET"
        prefix = f"/v1/projects/{PREVIEW}/api-keys"
        assert request.url.path.startswith(prefix)
        assert request.headers["Authorization"] == "Bearer mock-supabase-token"
        if request.url.path == prefix:
            assert request.url.params["reveal"] == "false"
            return httpx.Response(200,json=self.rows)
        assert request.url.params["reveal"] == "true"
        key_id = request.url.path.split("/")[-1]
        return httpx.Response(200,json=self.details[key_id])

class SourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = Vault(Path(self.tmp.name), AESGCM.generate_key(bit_length=256), initialize=True)
        self.project = parse_manifest(EXAMPLE)
        self.vmock = MockVercel()
        self.smock = MockSupabase()
        self.vault._write(self.project.slug, "provider", "SUPABASE_TOKEN", "mock-supabase-token")
        self.target = self.target_factory()
        self.source = self.source_factory()

    def target_factory(self):
        return Vercel(self.project, "mock-vercel-token", transport=httpx.MockTransport(self.vmock.handle))

    def source_factory(self):
        return Supabase(self.project, "mock-supabase-token", transport=httpx.MockTransport(self.smock.handle))

    def tearDown(self):
        self.target.close()
        self.source.close()
        self.tmp.cleanup()

    def test_manifest_round_trip_and_scoping(self):
        self.assertEqual(parse_manifest(self.project.to_manifest()), self.project)
        bad = copy.deepcopy(EXAMPLE)
        bad["supabase"]["project_refs"]["preview"] = PRODUCTION
        with self.assertRaises(PolicyError): parse_manifest(bad)
        bad = copy.deepcopy(EXAMPLE)
        bad["variables"][2].update(name="NEXT_PUBLIC_SECRET", classification="public")
        with self.assertRaises(PolicyError): parse_manifest(bad)
        bad = copy.deepcopy(EXAMPLE)
        del bad["supabase"]["project_refs"]["preview"]
        with self.assertRaises(PolicyError): parse_manifest(bad)

    def test_dry_run_does_not_contact_source(self):
        result = plan(self.project,self.vault,self.target,"preview")
        self.assertTrue(all(i["action"] == "resolve_and_create" for i in result["items"]))
        self.assertEqual(self.smock.requests, [])
        self.assertEqual(self.vmock.posts, [])

    def test_cross_provider_mcp_round_trip(self):
        server = build_server(self.project,self.vault,self.target_factory,self.source_factory)
        out = asyncio.run(server.call_tool("sync_environment", {"environment":"preview"}))
        self.assertEqual(len(self.vmock.posts), 3)
        payload = {row["key"]: row for row in self.vmock.posts}
        self.assertEqual(payload["SUPABASE_SECRET_KEY"]["value"],"sb_secret_synthetic")
        self.assertEqual(payload["NEXT_PUBLIC_SUPABASE_URL"]["value"],f"https://{PREVIEW}.supabase.co")
        self.assertEqual(payload["NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY"]["visibility"],"config")
        self.assertEqual(payload["SUPABASE_SECRET_KEY"]["visibility"],"secret")
        self.assertNotIn("sb_secret_synthetic",str(out))
        self.assertNotIn("sb_publishable_synthetic",str(out))
        self.assertNotIn("mock-supabase-token",str(out))
        self.assertNotIn(b"sb_secret_synthetic",self.vault.path.read_bytes())
        again = asyncio.run(server.call_tool("sync_environment", {"environment":"preview"}))
        self.assertEqual(len(self.vmock.posts), 3)
        self.assertEqual(len(self.smock.requests), 4)
        self.assertNotIn("sb_secret_synthetic",str(again))

    def test_ambiguous_secret_not_selected(self):
        self.smock.rows.append({"id":"another-key-id","type":"secret"})
        out = sync(self.project,self.vault,self.target,"preview",source=self.source)
        self.assertEqual(out["status"],"partial")
        self.assertEqual(out["blocked"],[{"name":"SUPABASE_SECRET_KEY","reason":"source_unavailable_or_ambiguous"}])
        self.assertFalse(self.vault.exists(self.project.slug,"preview","SUPABASE_SECRET_KEY"))
        self.assertNotIn("SUPABASE_SECRET_KEY",out["changes"])
        self.assertEqual(len(self.vmock.posts),2)

    def test_explicit_key_id_skips_collection(self):
        configured = copy.deepcopy(EXAMPLE)
        configured["variables"][2]["source_key_ids"] = {"preview":"secret-key-id"}
        project = parse_manifest(configured)
        with self.assertRaises(PolicyError):
            self.source.resolve(project.variables[2],"production")
        source = Supabase(project,"mock-supabase-token",transport=httpx.MockTransport(self.smock.handle))
        try:
            val = source.resolve(project.variables[2],"preview")
            self.assertEqual(val,"sb_secret_synthetic")
            self.assertEqual(len(self.smock.requests),1)
        finally:
            source.close()

    def test_key_type_mismatch_and_production_rejected(self):
        self.smock.details["secret-key-id"]["api_key"]="sb_publishable_wrong_type"
        with self.assertRaises(ProviderError):
            self.source.resolve(self.project.variables[2],"preview")
        calls = len(self.smock.requests)
        with self.assertRaises(PolicyError):
            self.source.resolve(self.project.variables[2],"production")
        self.assertEqual(calls,len(self.smock.requests))

    def test_no_source_token_plan(self):
        empty = Vault(Path(self.tmp.name)/"unconfigured", AESGCM.generate_key(bit_length=256), initialize=True)
        out = plan(self.project,empty,self.target,"preview")
        self.assertEqual([i["action"] for i in out["items"]],
                         ["resolve_and_create","needs_source_enrollment","needs_source_enrollment"])

    def test_metadata_failure_does_not_leak(self):
        source = Supabase(self.project,"mock-supabase-token",transport=httpx.MockTransport(
            lambda req: httpx.Response(403,json={"error":"fake-private-detail"})))
        try:
            result = sync(self.project,self.vault,self.target,"preview",source=source)
            self.assertNotIn("fake-private-detail",json.dumps(result))
            self.assertEqual(len(result["blocked"]),2)
        finally:
            source.close()
