import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import httpx

from env_orchestrator.discovery import discover
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.provision import VercelProjects, binding, effective_project, plan_provision, provision
from env_orchestrator.vault import Vault
from env_orchestrator.server import build_server
from env_orchestrator.vercel import Vercel


def manifest(root=None):
    data = {"slug": "demo", "repository": "example/demo",
            "vercel": {"team_id": "team_ABC", "provision": {"name": "demo-project", "allow_create": True}},
            "auto_create": ["preview"],
            "variables": [{"name": "DECLARED", "source": "generated", "classification": "secret",
                           "environments": ["preview"]}]}
    if root:
        data["repository_root"] = str(root)
    return data


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.vault = Vault(Path(self.temp.name) / "state", b"0"*32, initialize=True)
        self.project = parse_manifest(manifest())
        self.calls = []
        self.conflict = False
        self.timeout = False
        self.mismatch = False

    def respond(self, req):
        self.calls.append((req.method, req.url.path))
        self.assertEqual(req.url.params["teamId"], "team_ABC")
        if req.method == "POST":
            self.assertEqual(req.url.path, "/v11/projects")
            self.assertEqual(json.loads(req.content), {"name": "demo-project"})
            if self.timeout:
                raise httpx.ReadTimeout("synthetic")
            return httpx.Response(200, json={"id": "prj_NEW123"})
        if req.url.path.endswith("demo-project"):
            return httpx.Response(200 if self.conflict else 404, json={})
        self.assertEqual(req.url.path, "/v9/projects/prj_NEW123")
        return httpx.Response(200, json={"id": "prj_NEW123", "name": "demo-project",
                                        "accountId": "team_OTHER" if self.mismatch else "team_ABC"})

    def adapter(self):
        a = VercelProjects(self.project, "mock", transport=httpx.MockTransport(self.respond))
        self.addCleanup(a.close)
        return a

    def test_one_shot_and_persistent_binding(self):
        a = self.adapter()
        with self.assertRaises(PolicyError):
            effective_project(self.project, self.vault)
        self.assertEqual(plan_provision(self.project, self.vault, a)["state"], "ready_to_create")
        self.assertEqual(binding(self.project, self.vault), ("not_started", None))
        self.assertEqual(provision(self.project, self.vault, a)["state"], "bound")
        self.assertEqual(effective_project(self.project, self.vault).project_id, "prj_NEW123")
        self.assertEqual(provision(self.project, self.vault, a)["state"], "bound")
        self.assertEqual(sum(method == "POST" for method, _ in self.calls), 1)
        self.assertEqual(parse_manifest(self.project.to_manifest()), self.project)

    def test_conflict_not_adopted(self):
        self.conflict = True
        a = self.adapter()
        self.assertEqual(provision(self.project, self.vault, a)["state"], "name_conflict")
        self.assertFalse(any(method == "POST" for method, _ in self.calls))

    def test_timeout_no_retry(self):
        self.timeout = True
        a = self.adapter()
        self.assertEqual(provision(self.project, self.vault, a)["state"], "owner_review_required")
        self.assertEqual(provision(self.project, self.vault, a)["state"], "owner_review_required")
        self.assertEqual(sum(method == "POST" for method, _ in self.calls), 1)

    def test_identity_mismatch_verification_only(self):
        self.mismatch = True
        a = self.adapter()
        self.assertEqual(provision(self.project, self.vault, a)["state"], "created_unverified")
        with self.assertRaises(PolicyError):
            effective_project(self.project, self.vault)
        self.mismatch = False
        self.assertEqual(provision(self.project, self.vault, a)["state"], "bound")
        self.assertEqual(sum(method == "POST" for method, _ in self.calls), 1)

    def test_concurrent_requests_issue_one_post(self):
        barrier = Barrier(2)
        def handler(req):
            if req.method == "GET" and req.url.path.endswith("demo-project"):
                barrier.wait(timeout=5)
            return self.respond(req)
        def run():
            adapter = VercelProjects(self.project, "mock", transport=httpx.MockTransport(handler))
            try:
                return provision(self.project, self.vault, adapter)
            finally:
                adapter.close()
        with ThreadPoolExecutor(max_workers=2) as executor:
            states = [r["state"] for r in executor.map(lambda _: run(), range(2))]
        self.assertIn("bound", states)
        self.assertEqual(sum(method == "POST" for method, _ in self.calls), 1)

    def test_mcp_environment_targets_verified_id(self):
        self.vault._write("demo", "provider", "VERCEL_TOKEN", "synthetic-token")
        envs = []
        def env_handler(req):
            self.assertEqual(req.url.path, "/v10/projects/prj_NEW123/env")
            if req.method == "POST":
                envs.extend(json.loads(req.content))
                return httpx.Response(200, json={})
            return httpx.Response(200, json={"envs": envs})
        server = build_server(self.project, self.vault, provision_factory=lambda: self.adapter())
        async def run():
            before = await server.call_tool("plan_environment", {"environment": "preview"})
            self.assertIn("blocked_or_unavailable", str(before))
            created = await server.call_tool("provision_project", {})
            self.assertIn("bound", str(created))
            result = await server.call_tool("sync_environment", {"environment": "preview"})
            self.assertIn("DECLARED", str(result))
            self.assertNotIn(envs[0]["value"], str(result))
        with patch("env_orchestrator.server.Vercel", side_effect=lambda target, token:
                   Vercel(target, token, transport=httpx.MockTransport(env_handler))):
            asyncio.run(run())
        self.assertEqual(len(envs), 1)

    def test_policy_opt_in_and_team_required(self):
        for update in ({"allow_create": False}, {"allow_create": "true"}, {"name": "../bad"}):
            data = manifest()
            data["vercel"]["provision"].update(update)
            with self.assertRaises(PolicyError):
                parse_manifest(data)
        data = manifest()
        del data["vercel"]["team_id"]
        with self.assertRaises(PolicyError):
            parse_manifest(data)


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "repo"
        self.root.mkdir()
        self.git("init", "-q")
        self.git("remote", "add", "origin", "git@github.com:example/demo.git")
        (self.root / ".env.example").write_text("DECLARED=private-demo-value\nTEMPLATE_ONLY=another-value\n")
        (self.root / ".env.local").write_text("NEVER_READ=real-secret\n")
        (self.root / "app.ts").write_text('process.env.SOURCE_VAR; process.env["BRACKET_VAR"]; import.meta.env.VITE_PUBLIC;')
        (self.root / "app.py").write_text('os.getenv("PY_VAR"); os.environ["PY_BRACKET"]')
        (self.root / "link.py").symlink_to(self.root / ".env.local")
        (self.root / "link-parent").symlink_to(self.root)
        self.git("add", "-f", ".")
        self.project = parse_manifest(manifest(self.root))

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def test_names_only_bound_checkout(self):
        result = discover(self.project)
        self.assertEqual(set(result["names"]), {"DECLARED", "TEMPLATE_ONLY", "SOURCE_VAR",
                                               "BRACKET_VAR", "VITE_PUBLIC", "PY_VAR", "PY_BRACKET"})
        self.assertNotIn("DECLARED", result["undeclared"])
        self.assertTrue(result["partial"])
        self.assertNotIn("private-demo-value", json.dumps(result))
        self.assertNotIn("NEVER_READ", json.dumps(result))

    def test_wrong_origin_blocked(self):
        self.git("remote", "set-url", "origin", "https://github.com/example/other.git")
        with self.assertRaises(PolicyError):
            discover(self.project)

    def test_unenrolled_checkout_blocked(self):
        with self.assertRaises(PolicyError):
            discover(parse_manifest(manifest()))
