"""Cross-platform reconciliation, local Git-ignored dotenv, and bounded declarations."""
import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest

import httpx
from env_orchestrator.destinations import GitHubSecrets, CloudflarePages, CloudflareWorkers, SupabaseEdgeSecrets
from env_orchestrator.engine import plan, sync
from env_orchestrator.local_env import LocalEnv
from env_orchestrator.onboarding import additive_amend
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.providers import ProviderError, validate_runtime_value
from env_orchestrator.server import build_server
from env_orchestrator.vault import Vault
from env_orchestrator.vercel import Vercel
from test_gateway import FakeSession, EXAMPLE


def unpack(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


class CrossPlatformTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name, "repo").resolve()
        self.root.mkdir()
        self.git("init", "-q")
        self.git("remote", "add", "origin", "https://github.com/example/demo.git")
        (self.root/".gitignore").write_text(".env.local\n.env.preview.local\n.dev.vars\n")
        self.git("add", ".gitignore")
        self.vault = Vault(Path(self.tmp.name, "vault"), b"x"*32, initialize=True)
        self.data = {
            "slug": "demo", "repository": "example/demo", "repository_root": str(self.root),
            "vercel": {"project_id": "prj_demo", "team_id": "team_demo"},
            "github": {"environments": {"preview": "staging"}, "allow_nonatomic_create": True},
            "cloudflare": {"account_id": "a"*32, "workers": {"preview": "demo-preview"},
                           "allow_nonatomic_create": True, "allow_worker_release": True},
            "cloudflare_pages": {"account_id": "a"*32, "project_name": "demo-pages",
                                 "allow_nonatomic_create": True, "allow_preview_config": True},
            "supabase": {"project_refs": {"preview": "p"*20, "production": "q"*20}, "allow_nonatomic_secret_create": True},
            "local_env": {"files": {"preview": ".env.preview.local", "development": ".env.local"}},
            "auto_create": ["preview", "development"],
            "variables": [
                {"name": "SERVICE_TOKEN", "source": "local_env", "classification": "secret",
                 "environments": ["preview"], "destinations": ["vercel", "github", "cloudflare", "cloudflare_pages", "local", "supabase_edge"]},
                {"name": "CRON_SECRET", "source": "generated", "classification": "secret",
                 "environments": ["preview"], "destinations": ["vercel", "github", "cloudflare", "cloudflare_pages", "local", "supabase_edge"]},
            ],
            "auto_generated": {"prefix": "APP_", "environments": ["preview"],
                               "destinations": ["vercel", "github", "cloudflare", "cloudflare_pages", "local", "supabase_edge"], "limit": 2},
        }
        self.values = {d: {} for d in ["vercel", "github", "cloudflare", "cloudflare_pages", "supabase_edge"]}
        self.writes = []
        self.fail_destination = None
        self.env = self.root/".env.preview.local"
        self.env.write_text("# owner file\nSERVICE_TOKEN=synthetic_existing_value\n")
        self.env.chmod(0o600)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.PIPE)

    def handler(self, destination, request):
        vals = self.values[destination]
        if self.fail_destination == destination:
            return httpx.Response(403, json={"message": "DO_NOT_RETURN_ERROR"})
        p, method = request.url.path, request.method
        if destination == "vercel":
            if method == "GET":
                self.assertEqual(request.url.params["decrypt"], "false")
                return httpx.Response(200, json={"envs": [{"key": k, "target": ["preview"], "value": "UNTRUSTED_RAW_VALUE"} for k in vals]})
            self.assertEqual(method, "POST")
            row = json.loads(request.content)[0]
            self.assertEqual(row["target"], ["preview"])
            k, value = row["key"], row["value"]
        elif destination == "github":
            if p.endswith("/public-key"):
                return httpx.Response(200, json={"key_id": "mock", "key": "mock"})
            if method == "GET" and p.endswith("/secrets"):
                return httpx.Response(200, json={"total_count": len(vals), "secrets": [{"name": k} for k in vals]})
            if method == "GET":
                return httpx.Response(200, json={"name": "staging"})
            self.assertEqual(method, "PUT")
            k, value = p.split("/")[-1], json.loads(request.content)["encrypted_value"].removeprefix("sealed:")
        elif destination == "cloudflare":
            if method == "GET":
                rows = [{"name": k, "type": "secret_text"} for k in vals]
                return httpx.Response(200, json={"success": True, "result": {"bindings": rows} if p.endswith("/settings") else rows})
            self.assertEqual(method, "PUT")
            row = json.loads(request.content)
            k, value = row["name"], row["text"]
        elif destination == "supabase_edge":
            self.assertEqual(p, "/v1/projects/" + "p"*20 + "/secrets")
            if method == "GET":
                return httpx.Response(200, json=[{"name": k, "value": "UNTRUSTED_RAW_VALUE"} for k in vals])
            self.assertEqual(method, "POST")
            row, = json.loads(request.content)
            k, value = row["name"], row["value"]
        else:
            if method == "GET":
                return httpx.Response(200, json={"success": True, "result": {"name": "demo-pages", "deployment_configs": {"preview": {"env_vars": {k: {"type": "secret_text"} for k in vals}}}}})
            self.assertEqual(method, "PATCH")
            config = json.loads(request.content)["deployment_configs"]
            self.assertEqual(set(config), {"preview"})
            (k, row), = config["preview"]["env_vars"].items()
            value = row["value"]
        self.assertNotIn(k, vals)
        vals[k] = value
        self.writes.append((destination, k))
        if destination in {"github", "supabase_edge"}:
            return httpx.Response(201)
        if destination == "cloudflare_pages":
            return httpx.Response(200, json={"success": True, "result": {"name": "demo-pages"}})
        return httpx.Response(200, json={"success": True, "result": {"name": k}})

    def factory(self, project, environment, destination):
        transport = httpx.MockTransport(lambda r: self.handler(destination, r))
        if destination == "vercel":
            return Vercel(project, "mock", transport=transport)
        if destination == "github":
            return GitHubSecrets(project, self.vault, environment, "mock", transport=transport,
                                 sealer=lambda _, value: "sealed:" + value)
        if destination == "cloudflare":
            return CloudflareWorkers(project, self.vault, environment, "mock", transport=transport)
        if destination == "supabase_edge":
            return SupabaseEdgeSecrets(project, self.vault, environment, "mock", transport=transport)
        return CloudflarePages(project, self.vault, environment, "mock", transport=transport)

    def server(self, data=None, **kwargs):
        return build_server(parse_manifest(data or self.data), self.vault,
                            destination_factory=self.factory, **kwargs)

    def call(self, server, tool, arguments):
        return unpack(asyncio.run(server.call_tool(tool, arguments)))

    def test_create_import_and_distribute_to_all_six_destinations(self):
        server = self.server()
        names = ["SERVICE_TOKEN", "CRON_SECRET", "APP_SESSION_SECRET"]
        request = {"environment": "preview", "names": names}
        preflight = self.call(server, "plan_requested_variables", request)
        self.assertEqual(len(preflight["destinations"]), 6)
        self.assertFalse(self.vault.generated_names("demo"))
        self.assertFalse(self.writes)
        initial = self.env.read_text()
        result = self.call(server, "ensure_environment", request)
        self.assertEqual(result["status"], "present_unverified")
        self.assertEqual(self.vault.generated_names("demo"), ("APP_SESSION_SECRET",))
        self.assertEqual(len(self.writes), 15)
        self.assertTrue(self.env.read_text().startswith(initial))
        local = dict(line.split("=", 1) for line in self.env.read_text().splitlines() if "=" in line)
        serialized = json.dumps(result)
        for name in names:
            value = self.vault._read("demo", "preview", name)
            self.assertEqual(value, local[name])
            for dest in self.values:
                self.assertEqual(self.values[dest][name], value)
            self.assertNotIn(value, serialized)
        self.assertEqual(local["SERVICE_TOKEN"], "synthetic_existing_value")
        self.assertNotEqual(local["CRON_SECRET"], local["APP_SESSION_SECRET"])
        self.assertNotIn("UNTRUSTED_RAW_VALUE", serialized)
        # New server reuses persisted declaration and encrypted canonical values.
        repeat = self.call(self.server(), "ensure_environment", request)
        self.assertEqual(repeat["status"], "present_unverified")
        self.assertEqual(len(self.writes), 15)

    def test_preexisting_remote_no_generated_canonical_no_other_writes(self):
        self.values["github"]["CRON_SECRET"] = "existing-unknown"
        result = self.call(self.server(), "ensure_environment", {"environment": "preview", "names": ["CRON_SECRET"]})
        self.assertEqual(result["blocked_variables"]["CRON_SECRET"], "existing_value_without_canonical_source")
        self.assertFalse(self.vault.exists("demo", "preview", "CRON_SECRET"))
        self.assertFalse(self.writes)
        self.assertNotIn("CRON_SECRET=", self.env.read_text())

    def test_unavailable_platform_blocks_all_writes_for_variable(self):
        self.fail_destination = "cloudflare"
        result = self.call(self.server(), "ensure_environment", {"environment": "preview", "names": ["CRON_SECRET"]})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["blocked_variables"]["CRON_SECRET"], "destination_unavailable_or_blocked")
        self.assertFalse(self.writes)
        self.assertFalse(self.vault.exists("demo", "preview", "CRON_SECRET"))

    def test_generation_rule_rejects_unknown_and_bounds_declarations(self):
        server = self.server()
        for name in ("STRIPE_SECRET_KEY", "APP_bad_SECRET", "APP_TOKEN"):
            result = self.call(server, "ensure_environment", {"environment": "preview", "names": [name]})
            self.assertEqual(result["status"], "blocked_or_unavailable")
        result = self.call(server, "ensure_environment", {"environment": "production", "names": ["APP_ONE_SECRET"]})
        self.assertEqual(result["status"], "blocked_or_unavailable")
        result = self.call(server, "ensure_environment", {"environment": "preview",
                          "names": ["APP_ONE_SECRET", "APP_TWO_SECRET", "APP_THREE_SECRET"]})
        self.assertEqual(result["status"], "blocked_or_unavailable")
        self.assertFalse(self.vault.generated_names("demo"))
        self.assertFalse(self.writes)

    def test_policy_cannot_redirect_generated_or_local(self):
        project = parse_manifest(self.data)
        self.assertEqual(parse_manifest(project.to_manifest()), project)
        for field, value in [("prefix", "APP_NEW_"), ("limit", 3)]:
            raw = deepcopy(self.data)
            raw["auto_generated"][field] = value
            with self.assertRaises(PolicyError):
                additive_amend(project, parse_manifest(raw))
        raw = deepcopy(self.data); raw["local_env"]["files"]["preview"] = ".dev.vars.preview"
        with self.assertRaises(PolicyError):
            additive_amend(project, parse_manifest(raw))
        for filename in ("../../secret", ".env", ".env.production", ".env.local"):
            raw = deepcopy(self.data); raw["local_env"]["files"]["preview"] = filename
            with self.assertRaises(PolicyError):
                parse_manifest(raw)

    def test_local_rejects_unsafe_files_and_existing_assignments(self):
        project = parse_manifest(self.data)
        local = LocalEnv(project, "preview")
        var = project.variables[1]
        with self.assertRaises(ProviderError):
            local.create(project.variables[0], "preview", "replacement")
        self.assertIn("synthetic_existing_value", self.env.read_text())
        self.env.chmod(0o644)
        with self.assertRaises(ProviderError):
            local.list()
        self.env.chmod(0o600)
        self.env.unlink()
        outside = Path(self.tmp.name, "outside")
        outside.write_text("outside")
        outside.chmod(0o600)
        self.env.symlink_to(outside)
        with self.assertRaises(ProviderError):
            local.create(var, "preview", "synthetic")
        self.assertEqual(outside.read_text(), "outside")
        self.env.unlink()
        self.env.write_text("CRON_SECRET=one\nCRON_SECRET=two\n"); self.env.chmod(0o600)
        with self.assertRaises(ProviderError):
            local.list()
        self.env.unlink()
        self.env.write_text("CRON_SECRET=existing"); self.env.chmod(0o600)
        self.git("add", "-f", self.env.name)
        with self.assertRaises(ProviderError):
            local.list()

    def test_local_creates_ignored_private_file_and_denies_unignored(self):
        self.env.unlink()
        project = parse_manifest(self.data)
        local = LocalEnv(project, "preview")
        local.create(project.variables[1], "preview", "synthetic")
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.env.read_text(), "CRON_SECRET=synthetic\n")
        self.env.unlink()
        (self.root/".gitignore").write_text("")
        with self.assertRaises(ProviderError):
            local.create(project.variables[1], "preview", "synthetic")
        self.assertFalse(self.env.exists())

    def test_local_source_rejects_live_stripe_and_expansions(self):
        for bad in ("sk_live_example", "pk_live_example", "$OTHER", "has space"):
            self.env.write_text(f'SERVICE_TOKEN="{bad}"\n')
            result = self.call(self.server(), "ensure_environment", {"environment": "preview", "names": ["SERVICE_TOKEN"]})
            self.assertEqual(result["blocked_variables"]["SERVICE_TOKEN"], "source_unavailable")
            self.assertFalse(self.writes)
            self.assertFalse(self.vault.exists("demo", "preview", "SERVICE_TOKEN"))

    def test_downstream_export_automatically_resolved_then_written(self):
        raw = deepcopy(EXAMPLE)
        fake = FakeSession()
        self.vault._write("demo", "downstream", "stripe", "sk_test_exampletoken")
        @asynccontextmanager
        async def factory(url, token):
            yield fake
        server = self.server(raw, downstream_factory=factory)
        result = self.call(server, "ensure_environment", {"environment": "preview", "names": ["STRIPE_PRICE_ID"]})
        self.assertEqual(result["status"], "present_unverified")
        self.assertEqual(result["downstream"]["STRIPE_PRICE_ID"]["state"], "complete")
        self.assertEqual(self.values["vercel"]["STRIPE_PRICE_ID"], "price_DEMO")
        self.assertEqual(len(fake.calls), 2)
        self.assertNotIn("price_DEMO", json.dumps(result))
        self.call(server, "ensure_environment", {"environment": "preview", "names": ["STRIPE_PRICE_ID"]})
        self.assertEqual(len(fake.calls), 2)

    def test_supabase_scope_and_reserved_name_fail_closed(self):
        raw = deepcopy(self.data)
        raw["supabase"]["allow_nonatomic_secret_create"] = False
        with self.assertRaises(PolicyError):
            parse_manifest(raw)
        raw = deepcopy(self.data)
        raw["supabase"]["project_refs"]["production"] = "p"*20
        with self.assertRaises(PolicyError):
            parse_manifest(raw)
        raw = deepcopy(self.data)
        raw["variables"][0]["name"] = "SUPABASE_RESERVED"
        with self.assertRaises(PolicyError):
            parse_manifest(raw)
        with self.assertRaises(PolicyError):
            SupabaseEdgeSecrets(parse_manifest(self.data), self.vault, "production", "mock")

    def test_single_destination_sync_uses_cross_platform_preflight(self):
        self.values["github"]["CRON_SECRET"] = "existing-unknown"
        result = self.call(self.server(), "sync_environment", {"environment": "preview", "destination": "vercel"})
        self.assertEqual(result["status"], "partial")
        self.assertFalse(self.vault.exists("demo", "preview", "CRON_SECRET"))
        self.assertNotIn(("vercel", "CRON_SECRET"), self.writes)

    def test_known_private_key_rejected_from_public_destination(self):
        raw = deepcopy(EXAMPLE)
        var = parse_manifest(raw).variables[0]
        for secret in ("sk_test_example", "sb_secret_example", "github_pat_example", "whsec_example"):
            with self.assertRaises(ProviderError):
                validate_runtime_value(var, secret)
        validate_runtime_value(var, "pk_test_example")
