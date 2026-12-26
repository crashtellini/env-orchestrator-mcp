import asyncio
import json
from pathlib import Path
import tempfile
import unittest
import httpx

from env_orchestrator.destinations import CloudflarePages
from env_orchestrator.engine import plan, sync
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.providers import ProviderError
from env_orchestrator.server import build_server
from env_orchestrator.vault import Vault

ACCOUNT = "a"*32


def manifest():
    return {"slug":"example-pages","repository":"example/store",
            "cloudflare_pages":{"account_id":ACCOUNT,"project_name":"example-store",
                                "allow_nonatomic_create":True,"allow_preview_config":True},
            "auto_create":["preview"],
            "variables":[{"name":"STRIPE_SECRET_KEY","source":"vault","classification":"secret",
                          "environments":["preview"],"destinations":["cloudflare_pages"]},
                         {"name":"PUBLIC_SITE_URL","source":"vault","classification":"public",
                          "environments":["preview"],"destinations":["cloudflare_pages"]}]}


class PagesTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.vault=Vault(Path(temp.name)/"state",b"!"*32,initialize=True)
        self.p=parse_manifest(manifest())
        self.vault._write(self.p.slug,"preview","STRIPE_SECRET_KEY","synthetic-stripe-value")
        self.vault._write(self.p.slug,"preview","PUBLIC_SITE_URL","https://example.invalid")
        self.envs={"EXISTING":{"type":"plain_text","value":"never-return-existing"}}
        self.production={"STRIPE_SECRET_KEY":{"type":"secret_text","value":"never-return-production"}}
        self.bindings={};self.calls=[];self.bad_identity=False;self.fail=False

    def handle(self,req):
        self.assertEqual(req.url.host,"api.cloudflare.com")
        self.assertEqual(req.url.path,f"/client/v4/accounts/{ACCOUNT}/pages/projects/example-store")
        self.calls.append(req.method)
        if req.method=="PATCH":
            body=json.loads(req.content)
            self.assertEqual(set(body),{"deployment_configs"})
            self.assertEqual(set(body["deployment_configs"]),{"preview"})
            self.assertEqual(set(body["deployment_configs"]["preview"]),{"env_vars"})
            values=body["deployment_configs"]["preview"]["env_vars"]
            self.assertEqual(len(values),1)
            for name,row in values.items():
                self.assertNotIn(name,self.envs)
                self.assertEqual(row["type"],"secret_text" if name=="STRIPE_SECRET_KEY" else "plain_text")
                self.envs[name]=row
            if self.fail:
                raise httpx.ReadTimeout("synthetic")
        return httpx.Response(200,json={"success":True,"result":{"name":"wrong" if self.bad_identity else "example-store",
            "deployment_configs":{"preview":{"env_vars":self.envs,"kv_namespaces":self.bindings},
                                  "production":{"env_vars":self.production}}}})

    def adapter(self):
        a=CloudflarePages(self.p,self.vault,"preview","synthetic-token",transport=httpx.MockTransport(self.handle))
        self.addCleanup(a.close)
        return a

    def test_preview_patch_and_preserve_production(self):
        a=self.adapter()
        self.assertEqual(parse_manifest(self.p.to_manifest()),self.p)
        r=sync(self.p,self.vault,a,"preview",destination="cloudflare_pages")
        self.assertEqual(r["status"],"present_unverified")
        self.assertEqual(len(r["changes"]),2)
        self.assertNotIn("never-return",json.dumps(r))
        self.assertNotIn("synthetic-stripe-value",json.dumps(r))
        self.assertIn("EXISTING",self.envs)
        self.assertEqual(self.production["STRIPE_SECRET_KEY"]["value"],"never-return-production")
        self.assertEqual(sync(self.p,self.vault,a,"preview",destination="cloudflare_pages")["changes"],[])
        self.assertEqual(self.calls.count("PATCH"),2)

    def test_binding_collision_and_identity_mismatch(self):
        self.bindings={"STRIPE_SECRET_KEY":{"namespace_id":"mock"}}
        a=self.adapter()
        r=plan(self.p,self.vault,a,"preview",destination="cloudflare_pages")
        self.assertEqual(r["items"][0]["action"],"blocked_scope")
        self.bad_identity=True
        with self.assertRaises(ProviderError):
            a.list()
        self.assertNotIn("PATCH",self.calls)

    def test_production_and_opt_in_denied(self):
        a=self.adapter()
        with self.assertRaises(PolicyError):
            a.create(self.p.variables[0],"production","fake")
        data=manifest();data["cloudflare_pages"]["allow_preview_config"]=False
        with self.assertRaises(PolicyError):
            parse_manifest(data)
        self.assertEqual(self.calls,[])

    def test_ambiguous_patch_no_retry(self):
        a=self.adapter();self.fail=True
        r=sync(self.p,self.vault,a,"preview",destination="cloudflare_pages")
        self.assertEqual(r["status"],"recheck_required")
        self.envs.pop("STRIPE_SECRET_KEY")
        r=plan(self.p,self.vault,a,"preview",destination="cloudflare_pages")
        self.assertEqual(r["items"][0]["action"],"blocked_previous_write_claim")
        self.assertEqual(self.calls.count("PATCH"),1)

    def test_live_stripe_key_is_blocked(self):
        a=self.adapter()
        with self.assertRaises(ProviderError):
            a.create(self.p.variables[0],"preview","sk_live_synthetic")
        self.assertNotIn("PATCH",self.calls)

    def test_pages_only_mcp_sync(self):
        self.vault._write(self.p.slug,"provider","CLOUDFLARE_PAGES_TOKEN","synthetic-token")
        from unittest.mock import patch
        server=build_server(self.p,self.vault)
        async def run():
            out=await server.call_tool("sync_all",{"environment":"preview"})
            self.assertIn("cloudflare_pages",str(out))
            self.assertIn("present_unverified",str(out))
            self.assertNotIn("synthetic-stripe-value",str(out))
        with patch("env_orchestrator.server.CloudflarePages",side_effect=lambda *args: self.adapter()):
            asyncio.run(run())
        self.assertEqual(self.calls.count("PATCH"),2)
