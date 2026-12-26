"""Deterministic HTTP integration tests; no real credentials or provider calls."""
import asyncio
import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import importlib.util
import json
import httpx

from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.destinations import GitHubSecrets, CloudflareWorkers, sealed_box
from env_orchestrator.deploy import PreviewDeployment
from env_orchestrator.engine import plan, sync
from env_orchestrator.providers import ProviderError
from env_orchestrator.server import build_server
from env_orchestrator.vercel import Vercel
from env_orchestrator.vault import Vault

ACCOUNT = "a" * 32
COMMIT = "b" * 40


def manifest():
    return {"slug":"example","repository":"example/demo",
        "vercel":{"project_id":"prj_EXAMPLE","team_id":"team_EXAMPLE"},
        "github":{"environments":{"preview":"staging"},"allow_nonatomic_create":True},
        "cloudflare":{"account_id":ACCOUNT,"workers":{"preview":"example-preview"},
                      "allow_nonatomic_create":True,"allow_worker_release":True},
        "deployment":{"branch":"staging","allow_preview":True,"health_path":"/health"},
        "auto_create":["preview"],
        "variables":[{"name":"CRON_SECRET","environments":["preview"],"source":"generated",
                      "classification":"secret","destinations":["vercel","github","cloudflare"]}]}


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.vault = Vault(Path(self.temp.name)/"state", b"x"*32, initialize=True)
        self.project = parse_manifest(manifest())
        self.gh_names, self.cf_bindings, self.vercel_env = [], [], []
        self.gh_writes, self.cf_writes, self.vercel_writes, self.deploy_writes = 0,0,0,0
        self.gh_status, self.gh_incomplete = 201, False
        self.has_production, self.prod_branch, self.deploy_target = True, "main", None
        self.health_calls = 0
        self.bad_link, self.bad_sha = False, False

    def gh(self, req):
        path = req.url.path
        self.assertEqual(req.url.host, "api.github.com")
        if path == "/repos/example/demo/git/ref/heads/staging":
            return httpx.Response(200,json={"ref":"refs/heads/staging","object":{"type":"commit","sha":COMMIT}})
        prefix = "/repos/example/demo/environments/staging"
        self.assertTrue(path.startswith(prefix))
        if path == prefix:
            return httpx.Response(200,json={"name":"staging"})
        if path == prefix + "/secrets" and req.method == "GET":
            return httpx.Response(200,json={"total_count":len(self.gh_names)+int(self.gh_incomplete),
                                            "secrets":[{"name":x} for x in self.gh_names]})
        if path.endswith("/public-key"):
            return httpx.Response(200,json={"key_id":"key-1","key":base64.b64encode(b"x"*32).decode()})
        self.assertEqual(req.method,"PUT")
        self.assertEqual(path,prefix+"/secrets/CRON_SECRET")
        self.assertEqual(json.loads(req.content),{"key_id":"key-1","encrypted_value":"synthetic-sealed"})
        self.gh_writes += 1
        self.gh_names.append("CRON_SECRET")
        return httpx.Response(self.gh_status)

    def cf(self, req):
        self.assertEqual(req.url.host, "api.cloudflare.com")
        prefix = f"/client/v4/accounts/{ACCOUNT}/workers/scripts/example-preview"
        self.assertTrue(req.url.path.startswith(prefix))
        if req.method == "GET":
            result = {"bindings":self.cf_bindings} if req.url.path.endswith("/settings") else [
                r for r in self.cf_bindings if r["type"]=="secret_text"]
        else:
            self.assertEqual(req.method,"PUT")
            self.assertEqual(req.url.path,prefix+"/secrets")
            row=json.loads(req.content)
            self.assertEqual(row["name"],"CRON_SECRET")
            self.assertEqual(row["type"],"secret_text")
            self.cf_writes += 1
            self.cf_bindings.append({"name":row["name"],"type":row["type"]})
            result = {"name":"CRON_SECRET"}
        return httpx.Response(200,json={"success":True,"errors":[],"result":result})

    def vercel(self, req):
        path = req.url.path
        self.assertEqual(req.url.params["teamId"],"team_EXAMPLE")
        if path == "/v10/projects/prj_EXAMPLE/env":
            if req.method == "GET":
                return httpx.Response(200,json={"envs":self.vercel_env})
            self.vercel_writes += 1
            self.vercel_env.extend(json.loads(req.content))
            return httpx.Response(200,json={})
        if path == "/v9/projects/prj_EXAMPLE":
            return httpx.Response(200,json={"id":"prj_EXAMPLE","accountId":"team_EXAMPLE","name":"example",
                "link":{"type":"github","org":"example","repo":"wrong" if self.bad_link else "demo","productionBranch":self.prod_branch},
                "targets":{"production":{"id":"dpl_previous"}} if self.has_production else {}})
        if path == "/v13/deployments/dpl_previous":
            return httpx.Response(200,json={"id":"dpl_previous","projectId":"prj_EXAMPLE","ownerId":"team_EXAMPLE","target":"production"})
        if path == "/v13/deployments":
            self.assertEqual(req.method,"POST")
            body=json.loads(req.content)
            self.assertNotIn("target",body)
            self.assertEqual(body["project"],"prj_EXAMPLE")
            self.assertEqual(body["gitSource"],{"type":"github","org":"example","repo":"demo","ref":"staging","sha":COMMIT})
            self.deploy_writes += 1
            return httpx.Response(200,json={"id":"dpl_new"})
        self.assertEqual(path,"/v13/deployments/dpl_new")
        return httpx.Response(200,json={"id":"dpl_new","projectId":"prj_EXAMPLE","ownerId":"team_EXAMPLE",
                    "target":self.deploy_target,"readyState":"READY","url":"example-preview.vercel.app",
                    "gitSource":{"sha":"c"*40 if self.bad_sha else COMMIT}})

    def health(self, req):
        self.assertEqual(str(req.url),"https://example-preview.vercel.app/health")
        self.assertNotIn("Authorization",req.headers)
        self.health_calls += 1
        return httpx.Response(200)

    def destination(self, project, env, dest):
        if dest=="github":
            return GitHubSecrets(project,self.vault,env,"mock-github",transport=httpx.MockTransport(self.gh),
                                 sealer=lambda key,value:"synthetic-sealed")
        if dest=="cloudflare":
            return CloudflareWorkers(project,self.vault,env,"mock-cloudflare",transport=httpx.MockTransport(self.cf))
        return Vercel(project,"mock-vercel",transport=httpx.MockTransport(self.vercel))

    def deployment(self):
        return PreviewDeployment(self.project,self.vault,"mock-vercel","mock-github",
            vercel_transport=httpx.MockTransport(self.vercel),github_transport=httpx.MockTransport(self.gh),
            health_transport=httpx.MockTransport(self.health))

    def test_policy_round_trip_and_provider_only(self):
        self.assertEqual(parse_manifest(self.project.to_manifest()),self.project)
        data=manifest()
        del data["vercel"],data["deployment"]
        data["variables"][0]["destinations"]=["cloudflare","github"]
        self.assertEqual(parse_manifest(data).project_id,None)

    def test_requires_explicit_nonatomic_and_release_permissions(self):
        for provider,key in [("github","allow_nonatomic_create"),("cloudflare","allow_worker_release")]:
            data=manifest();data[provider][key]=False
            with self.assertRaises(PolicyError):
                parse_manifest(data)
        data=manifest();data["github"]["environments"]["development"]="staging"
        with self.assertRaises(PolicyError):
            parse_manifest(data)

    def test_shared_generated_value_three_destinations(self):
        for name in ("github","cloudflare","vercel"):
            adapter=self.destination(self.project,"preview",name)
            try:
                self.assertEqual(plan(self.project,self.vault,adapter,"preview",destination=name)["items"][0]["action"],
                                 "generate_and_create" if name=="github" else "create")
                result=sync(self.project,self.vault,adapter,"preview",destination=name)
                self.assertEqual(result["status"],"present_unverified")
                self.assertNotIn(self.vault._read("example","preview","CRON_SECRET"),json.dumps(result))
                self.assertEqual(sync(self.project,self.vault,adapter,"preview",destination=name)["changes"],[])
            finally:
                adapter.close()
        self.assertEqual((self.gh_writes,self.cf_writes,self.vercel_writes),(1,1,1))

    def test_github_incomplete_inventory_and_uncertain_write(self):
        a=self.destination(self.project,"preview","github")
        self.addCleanup(a.close)
        self.gh_incomplete=True
        with self.assertRaises(ProviderError):
            a.list()
        self.gh_incomplete=False;self.gh_status=204
        r=sync(self.project,self.vault,a,"preview",destination="github")
        self.assertEqual(r["status"],"recheck_required")
        self.assertEqual(self.vault.operation(a.ledger_scope,"create:CRON_SECRET")[0],"uncertain")
        self.gh_names.clear()
        self.assertEqual(plan(self.project,self.vault,a,"preview",destination="github")["items"][0]["action"],"blocked_previous_write_claim")
        sync(self.project,self.vault,a,"preview",destination="github")
        self.assertEqual(self.gh_writes,1)

    def test_cloudflare_existing_nonsecret_binding_blocks(self):
        self.cf_bindings.append({"name":"CRON_SECRET","type":"plain_text","text":"DO_NOT_EXPOSE"})
        a=self.destination(self.project,"preview","cloudflare")
        self.addCleanup(a.close)
        r=sync(self.project,self.vault,a,"preview",destination="cloudflare")
        self.assertEqual(r["verification"][0]["action"],"blocked_scope")
        self.assertNotIn("DO_NOT_EXPOSE",json.dumps(r))
        self.assertEqual(self.cf_writes,0)

    def test_production_write_denied_adapter_and_engine(self):
        a=self.destination(self.project,"preview","github")
        self.addCleanup(a.close)
        with self.assertRaises(PolicyError):
            a.create(self.project.variables[0],"production","fake")
        with self.assertRaises(PolicyError):
            sync(self.project,self.vault,a,"production",destination="github")
        self.assertEqual(self.gh_writes,0)

    def test_preview_first_deployment_production_branch_and_wrong_link_blocked(self):
        for attr,value in (("has_production",False),("prod_branch","staging"),("bad_link",True)):
            original=getattr(self,attr);setattr(self,attr,value)
            a=self.deployment()
            try:
                with self.assertRaises(ProviderError):
                    a.create()
            finally:
                a.close()
                setattr(self,attr,original)
        self.assertEqual(self.deploy_writes,0)

    def test_preview_receipt_dedup_and_review(self):
        a=self.deployment();self.addCleanup(a.close)
        self.assertEqual(a.plan()["state"],"ready_to_deploy")
        result=a.create();self.assertEqual(result["state"],"ready")
        self.assertEqual(result["health"],"passed")
        self.assertEqual(a.create()["state"],"requested")
        self.assertEqual(a.verify_latest()["state"],"ready")
        self.assertEqual(self.deploy_writes,1)
        self.deploy_target="production"
        self.assertEqual(a.verify_latest()["state"],"identity_or_target_mismatch")
        self.deploy_target=None;self.bad_sha=True
        self.assertEqual(a.verify_latest()["state"],"commit_unverified")
        self.assertEqual(self.health_calls,2)

    def test_full_mcp_orchestration(self):
        server=build_server(self.project,self.vault,destination_factory=self.destination,
                            deployment_factory=self.deployment)
        async def run():
            blocked=await server.call_tool("deploy_preview",{})
            self.assertIn("environment_not_ready",str(blocked))
            result=await server.call_tool("orchestrate_preview",{})
            self.assertIn("provider_build_ready",str(result))
            self.assertNotIn(self.vault._read("example","preview","CRON_SECRET"),str(result))
            repeat=await server.call_tool("orchestrate_preview",{})
            self.assertIn("provider_build_ready",str(repeat))
        asyncio.run(run())
        self.assertEqual((self.gh_writes,self.cf_writes,self.vercel_writes,self.deploy_writes),(1,1,1,1))

    @unittest.skipUnless(importlib.util.find_spec("nacl"),"PyNaCl not installed locally; exercised by packaged CI")
    def test_real_github_sealed_box(self):
        from nacl.public import PrivateKey, SealedBox
        private=PrivateKey.generate()
        public=base64.b64encode(bytes(private.public_key)).decode()
        encoded=sealed_box(public,"synthetic secret")
        self.assertEqual(SealedBox(private).decrypt(base64.b64decode(encoded)),b"synthetic secret")
