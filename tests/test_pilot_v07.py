import asyncio
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import tempfile
import unittest
from urllib.parse import parse_qs

import httpx

from env_orchestrator.deploy import PagesPreviewDeployment
from env_orchestrator.downstream import Gateway
from env_orchestrator.infisical import Infisical
from env_orchestrator.onboarding import additive_amend
from env_orchestrator.pilot import prepare_pilot, bulk_import, local_readiness
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.providers import ProviderError, ObservedVariable
from env_orchestrator.server import build_server
from env_orchestrator.stripe_webhook import StripeWebhook
from env_orchestrator.vault import Vault

PID = "1a111111-1111-4111-8111-111111111111"
DID = "2a222222-2222-4222-8222-222222222222"
NEW = "3a333333-3333-4333-8333-333333333333"
SHA = "a" * 40

def draft():
    return {"slug": "example", "repository": "example/store", "auto_create": [],
            "vercel": {"project_id": "REPLACE", "team_id": "REPLACE"},
            "variables": [{"name": n, "source": "vault", "classification": c, "environments": ["preview"]}
                          for n, c in [("NEXT_PUBLIC_SUPABASE_URL", "public"), ("CRON_SECRET", "secret"),
                                       ("API_TOKEN", "secret"), ("JSON_CONFIG", "secret")]]}

def pages_manifest():
    return {"slug": "example", "repository": "example/store", "auto_create": ["preview"],
            "cloudflare_pages": {"account_id": "a"*32, "project_name": "demo-store",
                                 "allow_nonatomic_create": True, "allow_preview_config": True},
            "deployment": {"provider": "cloudflare_pages", "branch": "staging", "allow_preview": True,
                           "health_path": "/health"},
            "variables": [{"name": "STRIPE_WEBHOOK_SECRET", "classification": "secret",
                           "source": "vault", "environments": ["preview"], "destinations": ["cloudflare_pages"]}],
            "downstream_mcp": {"stripe": {"environment": "preview", "allow_sandbox_writes": True,
                "actions": [{"name": "create-webhook", "operation": "create_webhook",
                             "parameters": {"path": "/api/webhook", "enabled_events": ["checkout.session.completed"]},
                             "export": "STRIPE_WEBHOOK_SECRET"}]}}}

class MockDestination:
    def __init__(self):
        self.values = {}
    def list(self):
        return tuple(ObservedVariable(n, frozenset({"preview"}), False) for n in self.values)
    def create(self, v, e, value):
        assert v.name not in self.values
        self.values[v.name] = value
    def close(self):
        pass

class PilotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)/"repo"
        self.root.mkdir()
        for args in (("init", "-q"), ("remote", "add", "origin", "https://github.com/example/store.git")):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)
        (self.root/".gitignore").write_text(".env.preview.local\n")
        subprocess.run(["git", "-C", str(self.root), "add", ".gitignore"], check=True, capture_output=True)
        self.vault = Vault(Path(self.temp.name)/"vault", b"x"*32, initialize=True)

    def test_prepare_import_and_readiness(self):
        raw = prepare_pilot(draft(), root=self.root, project_id="prj_demo", team_id="team_demo",
                            supabase_ref="p"*20, generated=["CRON_SECRET"], local_file=".env.preview.local",
                            branch="staging", allow_preview=True)
        p = parse_manifest(raw)
        self.assertEqual(p.variables[0].source, "supabase_url")
        self.assertEqual(p.variables[1].source, "generated")
        dotenv = self.root/".env.preview.local"
        dotenv.write_text('API_TOKEN=synthetic\nJSON_CONFIG=\'{"client":"example"}\'\nEXTRA=ignored\n')
        dotenv.chmod(0o600)
        before = bulk_import(p, self.vault, "preview")
        self.assertNotIn("synthetic", json.dumps(before))
        self.assertFalse(self.vault.exists(p.slug, "preview", "API_TOKEN"))
        report = bulk_import(p, self.vault, "preview", apply=True)
        self.assertEqual(self.vault._read(p.slug, "preview", "JSON_CONFIG"), '{"client":"example"}')
        self.assertEqual(self.vault._read(p.slug, "preview", "API_TOKEN"), "synthetic")
        self.assertFalse(self.vault.exists(p.slug, "preview", "EXTRA"))
        self.assertNotIn("synthetic", json.dumps(report))
        dotenv.write_text("API_TOKEN=other\n")
        bulk_import(p, self.vault, "preview", apply=True)
        self.assertEqual(self.vault._read(p.slug, "preview", "API_TOKEN"), "synthetic")
        info = local_readiness(p, self.vault, "preview")
        self.assertEqual(info["destination_enrollment"]["vercel"], "missing_or_unavailable")
        self.assertEqual(info["source_counts"]["canonical_enrolled"], 2)
        self.assertTrue(info["write_authorized"])

    def test_prepare_pages_catalog(self):
        raw = pages_manifest()
        raw["auto_create"] = []
        raw.pop("deployment")
        raw.pop("downstream_mcp")
        raw["variables"].append({"name": "STRIPE_PRICE_ID", "source": "vault", "classification": "secret",
                                 "environments": ["preview"], "destinations": ["cloudflare_pages"]})
        p = parse_manifest(prepare_pilot(raw, root=self.root, pages_account="a"*32, pages_project="demo-store",
             branch="staging", allow_preview=True, generated_prefix="APP_",
             stripe_catalog=[{"product": "Example mount", "currency": "usd", "unit_amount": 2500,
                              "export": "STRIPE_PRICE_ID"}],
             webhook_path="/api/webhook", webhook_events=["checkout.session.completed"]))
        self.assertEqual([a.operation for a in p.downstreams[0].actions],
                          ["create_product", "create_price", "create_webhook"])
        self.assertTrue(p.pages_deploy)
        self.assertEqual(p.generated_rule.prefix, "APP_")

    def test_draft_reject_invalid_source_and_live_import(self):
        with self.assertRaises(PolicyError):
            prepare_pilot(draft(), root=self.root, project_id="prj_demo", team_id="team_demo",
                          generated=["UNKNOWN"], allow_preview=True)
        p = parse_manifest(prepare_pilot(draft(), root=self.root, project_id="prj_demo", team_id="team_demo",
                            local_file=".env.preview.local", allow_preview=True))
        f = self.root/".env.preview.local"
        f.write_text("API_TOKEN=sk_live_fake\nJSON_CONFIG=${prod.SECRET}\n")
        f.chmod(0o600)
        result = bulk_import(p, self.vault, "preview", apply=True)
        self.assertEqual([r["action"] for r in result["items"] if r["name"] in {"API_TOKEN","JSON_CONFIG"}],
                         ["blocked_unsafe_or_unsupported"] * 2)
        f.chmod(0o644)
        with self.assertRaises(ProviderError):
            bulk_import(p, self.vault, "preview", apply=True)
        with self.assertRaises(PolicyError):
            bulk_import(p, self.vault, "production", apply=True)

    def test_infisical_source_and_scope(self):
        p = parse_manifest(prepare_pilot(draft(), root=self.root, project_id="prj_demo", team_id="team_demo",
            infisical_project=PID, infisical_environment="staging", infisical_names=["API_TOKEN"], allow_preview=True))
        self.assertEqual(p, parse_manifest(p.to_manifest()))
        self.vault._write(p.slug, "provider", "INFISICAL_CLIENT_ID", "synthetic-client")
        self.vault._write(p.slug, "provider", "INFISICAL_CLIENT_SECRET", "synthetic-auth")
        calls = []
        mismatch = [False]
        def handler(r):
            calls.append(r.method)
            self.assertEqual(r.url.host, "us.infisical.com")
            if r.method == "POST":
                self.assertEqual(r.url.path, "/api/v1/auth/universal-auth/login")
                return httpx.Response(200, json={"accessToken": "synthetic-token"})
            self.assertEqual(r.url.path, "/api/v4/secrets/API_TOKEN")
            self.assertEqual(r.url.params["includeImports"], "false")
            self.assertEqual(r.url.params["expandSecretReferences"], "false")
            self.assertEqual(r.headers["Authorization"], "Bearer synthetic-token")
            return httpx.Response(200, json={"secret": {"workspace": PID, "environment": "prod" if mismatch[0] else "staging",
                "secretKey": "API_TOKEN", "secretPath": "/", "type": "shared",
                "secretValueHidden": False, "secretValue": "synthetic-source-value"}})
        adapter = lambda: Infisical(p, "synthetic-client", "synthetic-auth", transport=httpx.MockTransport(handler))
        dest = MockDestination()
        server = build_server(p, self.vault, destination_factory=lambda *a: dest, source_factory=adapter)
        result = asyncio.run(server.call_tool("ensure_environment", {"environment": "preview", "names": ["API_TOKEN"]}))
        self.assertEqual(dest.values["API_TOKEN"], "synthetic-source-value")
        self.assertNotIn("synthetic-source-value", str(result))
        self.assertEqual(calls, ["POST", "GET"])
        mismatch[0] = True
        source = adapter()
        self.addCleanup(source.close)
        with self.assertRaises(ProviderError):
            source.resolve(next(v for v in p.variables if v.name == "API_TOKEN"), "preview")
        changed = p.to_manifest()
        changed["infisical"]["secret_path"] = "/other"
        with self.assertRaises(PolicyError):
            additive_amend(p, parse_manifest(changed))
        changed["infisical"]["environments"]["preview"] = "prod"
        with self.assertRaises(PolicyError):
            parse_manifest(changed)

    def pages_factory(self, p, state):
        def gh(r):
            return httpx.Response(200, json={"ref": "refs/heads/staging", "object": {"type": "commit", "sha": SHA}})
        def cf(r):
            path = r.url.path
            if path.endswith("/demo-store"):
                return httpx.Response(200, json={"success":True,"result":{"name":"demo-store","id":PID,
                    "production_branch":state.get("prod","main"),"source":{"type":"github","config":{
                    "owner":"example","repo_name":"store","production_branch":state.get("prod","main")}}}})
            def row(did):
                return {"id":did,"project_id":PID,"project_name":"demo-store","environment":state.get("env","preview"),
                    "deployment_trigger":{"metadata":{"branch":"staging","commit_hash":SHA}},
                    "latest_stage":{"name":"deploy","status":"success"},"url":"https://abc12345.demo-store.pages.dev"}
            if path.endswith("/deployments"):
                result = [] if state.get("empty") else [row(DID)]
            elif path.endswith("/retry"):
                state["writes"] = state.get("writes",0)+1
                result = row(NEW)
            else:
                result = row(path.split("/")[-1])
            return httpx.Response(200,json={"success":True,"result":result})
        return PagesPreviewDeployment(p,self.vault,"mock","mock",pages_transport=httpx.MockTransport(cf),
                                      github_transport=httpx.MockTransport(gh),
                                      health_transport=httpx.MockTransport(lambda r:httpx.Response(200)))

    def test_pages_preview_retry_and_guards(self):
        p=parse_manifest(pages_manifest())
        self.assertEqual(p,parse_manifest(p.to_manifest()))
        state={}
        adapter=self.pages_factory(p,state)
        self.addCleanup(adapter.close)
        self.assertEqual(adapter.plan()["state"],"ready_to_deploy")
        state["prod"]="staging"
        with self.assertRaises(ProviderError):
            adapter.create()
        state["prod"]="main"
        state["env"]="production"
        self.assertEqual(adapter.plan()["state"],"awaiting_git_preview")
        self.assertEqual(state.get("writes",0),0)
        state["env"]="preview"
        state["empty"]=True
        self.assertEqual(adapter.create()["state"],"awaiting_git_preview")
        state["empty"]=False
        result=adapter.create()
        self.assertEqual(result["state"],"ready")
        self.assertEqual(result["health"],"passed")
        self.assertEqual(adapter.verify_latest()["deployment_id"],NEW)
        adapter.create()
        self.assertEqual(state["writes"],1)

    def test_webhook_one_call_environment_and_deploy(self):
        p=parse_manifest(pages_manifest())
        self.vault._write(p.slug,"downstream","stripe","sk_test_exampletoken")
        state={}
        calls=[]
        def stripe(r):
            calls.append(r.method)
            if r.method=="GET":
                return httpx.Response(200,json={"has_more":False,"data":[]})
            self.assertEqual(parse_qs(r.content.decode())["enabled_events[]"],["checkout.session.completed"])
            self.assertTrue(r.headers["Idempotency-Key"].startswith("env-orchestrator-"))
            return httpx.Response(200,json={"id":"we_DEMO","object":"webhook_endpoint","livemode":False,
                  "status":"enabled","url":"https://staging.demo-store.pages.dev/api/webhook",
                  "enabled_events":["checkout.session.completed"],"secret":"whsec_synthetic"})
        def web(p,v,t):
            return StripeWebhook(p,v,t,transport=httpx.MockTransport(stripe),pages_factory=lambda:self.pages_factory(p,state))
        dest=MockDestination()
        server=build_server(p,self.vault,destination_factory=lambda *a:dest,
                       deployment_factory=lambda:self.pages_factory(p,state),webhook_factory=web)
        res=asyncio.run(server.call_tool("orchestrate_preview",{}))
        self.assertNotIn("whsec_synthetic",str(res))
        self.assertEqual(dest.values["STRIPE_WEBHOOK_SECRET"],"whsec_synthetic")
        self.assertEqual(self.vault._read(p.slug,"mcp:example:stripe:preview","create-webhook"),"we_DEMO")
        self.assertEqual(state["writes"],1)
        asyncio.run(server.call_tool("orchestrate_preview",{}))
        self.assertEqual(calls,["GET","POST"])
        self.assertEqual(state["writes"],1)
        changed=pages_manifest()
        changed["downstream_mcp"]["stripe"]["actions"][0]["parameters"]["enabled_events"]=["*"]
        with self.assertRaises(PolicyError):
            parse_manifest(changed)

if __name__ == "__main__":
    unittest.main()
