import asyncio
import json
import tempfile
import unittest
from pathlib import Path

import httpx

from env_orchestrator.launch import ProductionLaunch, credential_spec, VALUE_ENV, CREDENTIAL_ENV
from env_orchestrator.policy import PolicyError, parse_manifest
from env_orchestrator.server import build_server
from env_orchestrator.vault import Vault
from env_orchestrator.onboarding import additive_amend

COMMIT="a"*40
ACCOUNT="b"*32
PID="12345678-1234-1234-1234-123456789abc"
DID="12345678-1234-1234-1234-123456789abd"
NEW_DID="12345678-1234-1234-1234-123456789abe"
ZONE="c"*32


def manifest(provider="cloudflare_pages",dns="cloudflare",hostname="example.com",**changes):
    data={"slug":"demo","repository":"example/demo","variables":[],"auto_create":[],
          "supabase":{"project_refs":{"production":"p"*20,"preview":"q"*20}},
          "launch":{"provider":provider,"branch":"main","commit":COMMIT,"apex":"example.com",
                    "hostname":hostname,"registration":"existing","dns_provider":dns,"health_path":"/health",
                    "allow_production_launch":True,"variables":[
                        {"name":"APP_SECRET","source":"generated","classification":"secret"},
                        {"name":"PUBLIC_APP_URL","source":"domain_url","classification":"public"},
                        {"name":"SUPABASE_URL","source":"supabase_url","classification":"public"},
                        {"name":"STRIPE_SECRET_KEY","source":"vault","classification":"secret"},
                        {"name":"STRIPE_WEBHOOK_SECRET","source":"stripe_webhook","classification":"secret"}],
                    "stripe_webhook":{"path":"/api/stripe/webhook","events":["checkout.session.completed"],
                                      "variable":"STRIPE_WEBHOOK_SECRET"}}}
    if provider=="cloudflare_pages":
        data["cloudflare_pages"]={"account_id":ACCOUNT,"project_name":"example-demo","allow_nonatomic_create":True,"allow_preview_config":True}
        data["launch"]["pages_project_id"]=PID
    else:
        data["vercel"]={"project_id":"prj_demo","team_id":"team_demo"}
    if dns=="cloudflare":
        data["launch"]["dns_account"]=ACCOUNT
    data["launch"].update(changes)
    return data


class FakeProviders:
    def __init__(self,provider,hostname):
        self.provider,self.hostname=provider,hostname
        self.requests=[]
        self.envs={}
        self.env_values={}
        self.dns=[]
        self.hooks=[]
        self.attached=False
        self.deployed=False
        self.build_ready=True
        self.zone_active=True
        self.zone_exists=True
        self.porkbun_ns=[n+".ns.porkbun.com" for n in ("curitiba","fortaleza","maceio","salvador")]
        self.assigned_ns=["alice.ns.cloudflare.com","bob.ns.cloudflare.com"]
        self.porkbun_records=[]
        self.delegations=0
        self.head=COMMIT
        self.fail_env=False
        self.fail_deploy=False
        self.health_ok=True
        self.registrations=0
        self.registered=False
        self.validation=True

    def response(self,result,*,cf=False,status=200,listed=False):
        if cf:
            result={"success":True,"errors":[],"result":result,
                    **({"result_info":{"total_count":len(result),"total_pages":1}} if listed else {})}
        return httpx.Response(status,json=result)

    def pages_row(self,new=False):
        return {"id":NEW_DID if new else DID,"project_id":PID,"project_name":"example-demo",
                "environment":"production","deployment_trigger":{"metadata":{"branch":"main","commit_hash":COMMIT}},
                "latest_stage":{"name":"deploy","status":"success" if self.build_ready or not new else "active"},
                "is_skipped":False}

    def pages_project(self):
        return {"id":PID,"name":"example-demo","production_branch":"main",
                "source":{"type":"github","config":{"owner":"example","repo_name":"demo","production_branch":"main"}},
                "deployment_configs":{"production":{"env_vars":self.envs},"preview":{"env_vars":{"PREVIEW_ONLY":{"type":"secret_text"}}}},
                "canonical_deployment":{"id":NEW_DID if self.deployed else DID}}

    def __call__(self,req):
        path=req.url.path
        method=req.method
        host=req.url.host
        body=json.loads(req.content) if req.content and "application/json" in req.headers.get("content-type","") else None
        self.requests.append((host,method,path,body))
        cf=host=="api.cloudflare.com"
        def answer(result,status=200,listed=False):
            return self.response(result,cf=cf,status=status,listed=listed)
        if host=="api.github.com":
            assert path=="/repos/example/demo/git/ref/heads/main" and method=="GET"
            return answer({"ref":"refs/heads/main","object":{"type":"commit","sha":self.head}})
        if host=="api.supabase.com":
            assert path=="/v1/projects/"+("p"*20)+"/api-keys/key_demo"
            assert req.url.params.get("reveal")=="true"
            return answer({"id":"key_demo","type":"secret","api_key":"sb_secret_ephemeral_fixture"})
        if host=="us.infisical.com":
            if path=="/api/v1/auth/universal-auth/login":
                return answer({"accessToken":"ephemeral_access"})
            assert path=="/api/v4/secrets/INFISICAL_TOKEN"
            assert req.url.params.get("environment")=="prod"
            assert req.url.params.get("secretPath")=="/app"
            assert req.url.params.get("expandSecretReferences")=="false"
            assert req.url.params.get("includeImports")=="false"
            return answer({"secret":{"workspace":PID,"environment":"prod","secretPath":"/app",
                "secretKey":"INFISICAL_TOKEN","type":"shared","secretValueHidden":False,
                "secretValue":"private_infisical_fixture"}})
        if host=="api.stripe.com":
            assert req.headers["Authorization"].startswith("Bearer rk_live_")
            assert path=="/v1/webhook_endpoints"
            if method=="GET":
                return answer({"has_more":False,"data":self.hooks})
            from urllib.parse import parse_qs
            payload=parse_qs(req.content.decode())
            assert payload["url"]==["https://"+self.hostname+"/api/stripe/webhook"]
            assert payload["enabled_events[]"]==["checkout.session.completed"]
            row={"object":"webhook_endpoint","id":"we_demo","url":payload["url"][0],"livemode":True,
                 "status":"enabled","enabled_events":payload["enabled_events[]"]}
            self.hooks.append(row)
            return answer({**row,"secret":"whsec_sensitive_test_fixture"})
        if host=="api.porkbun.com":
            assert req.headers["x-api-key"].startswith("pk1_") and not req.headers["x-api-key"].startswith("pk1_sb_")
            if "/domain/checkDomain/" in path:
                return answer({"status":"SUCCESS","response":{"avail":"yes","premium":False,"price":"10.00",
                    "additional":{"renewal":{"price":"12.00"}}}})
            if "/domain/create/" in path:
                if body.get("dryRun"):
                    return answer({"status":"SUCCESS","dryRun":True,"wouldSucceed":True,"sufficientFunds":True,
                        "domain":"example.com","duration":1,"premium":False,"cost":1000})
                self.registrations+=1
                self.registered=True
                assert body["cost"]==1000
                return answer({"status":"SUCCESS","domain":"example.com","cost":1000})
            if "/domain/get/" in path:
                assert self.registered
                return answer({"status":"SUCCESS","domain":{"domain":"example.com","expireDate":"2030-01-01"}})
            if "/domain/getNs/" in path:
                return answer({"status":"SUCCESS","ns":self.porkbun_ns})
            if "/domain/updateNs/" in path:
                self.porkbun_ns=body["ns"]
                self.delegations+=1
                return answer({"status":"SUCCESS"})
            if "/dns/getDnssecRecords/" in path:
                return answer({"status":"SUCCESS","records":{}})
            if "/dns/retrieve/" in path:
                return answer({"status":"SUCCESS","records":self.porkbun_records if self.provider=="cloudflare_pages" and not self.zone_active else self.dns})
            if "/dns/edit/" in path:
                assert path.endswith("/123")
                self.dns=[{"name":"example.com","type":body["type"],"content":body["content"],"id":"123"}]
                return answer({"status":"SUCCESS"})
            if "/dns/create/" in path:
                name=(body["name"]+"." if body["name"] else "")+"example.com"
                self.dns.append({"name":name,"type":body["type"],"content":body["content"]})
                return answer({"status":"SUCCESS","id":"123"})
        if cf and "/registrar/" in path:
            if path.endswith("/domain-check"):
                return answer({"domains":[{"name":"example.com","registrable":True,"tier":"standard",
                    "pricing":{"currency":"USD","registration_cost":"10.00","renewal_cost":"12.00"}}]})
            if path.endswith("/registrations"):
                self.registrations+=1
                self.registered=True
                return answer({"state":"pending"},202)
            if path.endswith("/registration-status"):
                assert self.registered
                return answer({"state":"succeeded","completed":True,"context":{"domain_name":"example.com"}})
            return answer({"domain_name":"example.com","status":"active","expires_at":"2030-01-01T00:00:00Z"})
        if path=="/client/v4/zones":
            row={"id":ZONE,"name":"example.com","account":{"id":ACCOUNT},"type":"full",
                 "name_servers":self.assigned_ns,"status":"active" if self.zone_active else "pending"}
            if method=="POST":
                assert not self.zone_exists and body=={"name":"example.com","account":{"id":ACCOUNT},"type":"full"}
                self.zone_exists=True
                return answer(row)
            return answer([row] if self.zone_exists else [],listed=True)
        if path==f"/client/v4/zones/{ZONE}/dns_records":
            if method=="GET":
                rows=[r for r in self.dns if r["name"]==req.url.params["name.exact"]]
                return answer(rows,listed=True)
            self.dns.append({**body,"id":"record"})
            return answer(self.dns[-1])
        if cf and "/pages/projects/example-demo" in path:
            root="/client/v4/accounts/"+ACCOUNT+"/pages/projects/example-demo"
            if path==root:
                if method=="PATCH":
                    assert set(body)=={"deployment_configs"} and set(body["deployment_configs"])=={"production"}
                    env=body["deployment_configs"]["production"]["env_vars"]
                    for name,row in env.items():
                        assert name not in self.envs
                        self.env_values[name]=row["value"]
                        self.envs[name]={"type":row["type"]}
                    if self.fail_env:
                        raise httpx.ReadTimeout("private provider response")
                return answer(self.pages_project())
            if path==root+"/deployments":
                return answer([self.pages_row()],listed=True)
            if path==root+"/deployments/"+DID:
                return answer(self.pages_row())
            if path==root+"/deployments/"+DID+"/retry":
                assert method=="POST"
                self.deployed=True
                if self.fail_deploy:
                    raise httpx.ReadTimeout("private provider response")
                return answer(self.pages_row(True))
            if path==root+"/deployments/"+NEW_DID:
                return answer(self.pages_row(True))
            if path==root+"/domains/"+self.hostname:
                return answer({"name":self.hostname,"status":"active" if self.validation else "pending"}) if self.attached else answer({},404)
            if path==root+"/domains":
                assert body=={"name":self.hostname}
                self.attached=True
                return answer({"name":self.hostname,"status":"pending"})
        if host=="api.vercel.com":
            assert req.url.params.get("teamId")=="team_demo"
            if path=="/v9/projects/prj_demo":
                return answer({"id":"prj_demo","accountId":"team_demo","name":"demo",
                    "link":{"type":"github","org":"example","repo":"demo","productionBranch":"main"},
                    "targets":{"production":{"id":"dpl_demo"}} if self.deployed else {}})
            if path=="/v10/projects/prj_demo/env":
                if method=="GET":
                    assert req.url.params["decrypt"]=="false"
                    return answer({"envs":list(self.envs.values())})
                assert req.url.params.get("upsert") is None
                for row in body:
                    assert row["target"]==["production"] and row["key"] not in self.envs
                    self.env_values[row["key"]]=row["value"]
                    self.envs[row["key"]]={k:v for k,v in row.items() if k!="value"}
                if self.fail_env:
                    raise httpx.ReadTimeout("private provider response")
                return answer({})
            if path=="/v13/deployments":
                assert method=="POST" and body["target"]=="production" and body["gitSource"]["sha"]==COMMIT
                self.deployed=True
                if self.fail_deploy:
                    raise httpx.ReadTimeout("private provider response")
                return answer({"id":"dpl_demo"})
            if path=="/v13/deployments/dpl_demo":
                return answer({"id":"dpl_demo","projectId":"prj_demo","ownerId":"team_demo","target":"production",
                    "gitSource":{"sha":COMMIT},"readyState":"READY" if self.build_ready else "BUILDING"})
            if path=="/v9/projects/prj_demo/domains/"+self.hostname:
                return answer({"name":self.hostname,"projectId":"prj_demo","apexName":"example.com",
                    "verified":self.validation}) if self.attached else answer({},404)
            if path=="/v10/projects/prj_demo/domains":
                assert body=={"name":self.hostname}
                self.attached=True
                return answer({"name":self.hostname})
            if path=="/v6/domains/"+self.hostname+"/config":
                return answer({"recommendedIPv4":[{"rank":1,"value":["76.76.21.21"]}],
                               "recommendedCNAME":[{"rank":1,"value":"cname.vercel-dns.com."}],
                               "misconfigured":not self.validation})
        raise AssertionError((host,method,path))


class LaunchTests(unittest.TestCase):
    def setUp(self):
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.vault=Vault(Path(root.name),b"q"*32,initialize=True)

    def setup_launch(self,provider="cloudflare_pages",dns="cloudflare",hostname="example.com",data=None):
        self.project=parse_manifest(data or manifest(provider,dns,hostname))
        self.fake=FakeProviders(provider,hostname)
        transport=httpx.MockTransport(self.fake)
        self.transports={k:transport for k in ("github","cloudflare_pages","cloudflare_dns","vercel","porkbun_dns","stripe","registrar","supabase","infisical")}
        for name,scope in credential_spec(self.project).items():
            value={"STRIPE_LIVE_TOKEN":"rk_live_ephemeral_fixture","PORKBUN_DNS_KEYS":
                   '{"api":"pk1_ephemeral_test","secret":"sk1_ephemeral_test"}'}.get(name,"ephemeral_token")
            self.vault._write(self.project.slug,scope,name,value)
        self.vault._write(self.project.slug,VALUE_ENV,"STRIPE_SECRET_KEY","sk_live_ephemeral_fixture")
        self.vault._write(self.project.slug,"preview","APP_SECRET","preview_should_never_cross")
        self.flow=ProductionLaunch(self.project,self.vault,transports=self.transports,
                                   health_probe=lambda h,p:self.fake.health_ok)
        return self.flow

    def approve(self):
        self.assertEqual(self.flow.approve(lambda report: True)["state"],"approved")

    def test_pages_cloudflare_full_flow_and_repeat(self):
        self.setup_launch()
        self.assertEqual(self.flow.run()["stage"],"approval")
        self.assertEqual(self.fake.requests,[])
        self.approve()
        result=self.flow.run()
        self.assertEqual(result["state"],"live_verified",result)
        self.assertEqual(result["url"],"https://example.com")
        self.assertEqual(self.fake.env_values["STRIPE_WEBHOOK_SECRET"],"whsec_sensitive_test_fixture")
        self.assertNotEqual(self.fake.env_values["APP_SECRET"],"preview_should_never_cross")
        self.assertEqual(self.fake.env_values["SUPABASE_URL"],"https://"+("p"*20)+".supabase.co")
        self.assertEqual(self.fake.env_values["PUBLIC_APP_URL"],"https://example.com")
        self.assertNotIn("whsec_",json.dumps(result))
        mutations=len([r for r in self.fake.requests if r[1]!="GET"])
        self.assertEqual(self.flow.run()["state"],"live_verified")
        self.assertEqual(len([r for r in self.fake.requests if r[1]!="GET"]),mutations)

    def test_vercel_porkbun_full_flow_and_health_poll(self):
        self.setup_launch("vercel","porkbun")
        self.approve()
        self.fake.health_ok=False
        result=self.flow.run()
        self.assertEqual(result["state"],"awaiting_public_https_health",result)
        self.fake.health_ok=True
        self.assertEqual(self.flow.run()["state"],"live_verified")
        self.assertEqual(self.fake.dns,[{"name":"example.com","type":"A","content":"76.76.21.21"}])

    def test_pages_porkbun_new_domain(self):
        data=manifest("cloudflare_pages","porkbun","shop.example.com",registration="porkbun")
        data["domain"]={"registrars":["porkbun"],"candidates":["example.com"],"mode":"live",
                        "purchase_enabled":True,"max_registration_cents":1500,"max_renewal_cents":2000}
        self.setup_launch("cloudflare_pages","porkbun","shop.example.com",data)
        from env_orchestrator.registrar import DomainWorkflow
        self.vault._write("demo","registrar","PORKBUN_KEYS",'{"api":"pk1_ephemeral_test","secret":"sk1_ephemeral_test"}')
        self.approve()
        self.assertEqual(self.flow.run()["registration"]["state"],"owner_approval_required")
        domain=DomainWorkflow(self.project,self.vault,self.transports["registrar"])
        domain.approve("porkbun","example.com",lambda quote:True)
        result=self.flow.run()
        self.assertEqual(result["state"],"live_verified",result)
        self.assertEqual(self.fake.registrations,1)
        self.assertEqual(self.fake.dns,[{"name":"shop.example.com","type":"CNAME","content":"example-demo.pages.dev"}])

    def purchase_policy(self,provider,dns,registrar,**changes):
        data=manifest(provider,dns,registration=registrar,**changes)
        data["domain"]={"registrars":[registrar],"candidates":["example.com"],"mode":"live",
                        "purchase_enabled":True,"max_registration_cents":1500,"max_renewal_cents":2000,
                        **({"cloudflare_account":ACCOUNT} if registrar=="cloudflare" else {})}
        self.setup_launch(provider,dns,data=data)
        from env_orchestrator.registrar import DomainWorkflow
        if registrar=="porkbun":
            self.vault._write("demo","registrar","PORKBUN_KEYS",'{"api":"pk1_ephemeral_test","secret":"sk1_ephemeral_test"}')
        else:
            self.vault._write("demo","registrar","CLOUDFLARE_REGISTRAR_TOKEN","ephemeral_token")
        self.approve()
        DomainWorkflow(self.project,self.vault,self.transports["registrar"]).approve(registrar,"example.com",lambda quote:True)

    def test_cloudflare_registrar_full_live_path(self):
        self.purchase_policy("cloudflare_pages","cloudflare","cloudflare")
        result=self.flow.run()
        self.assertEqual(result["state"],"live_verified",result)
        self.assertEqual(self.fake.registrations,1)
        self.assertEqual(self.flow.run()["state"],"live_verified")
        self.assertEqual(self.fake.registrations,1)

    def test_new_porkbun_default_parking_replacement(self):
        self.purchase_policy("vercel","porkbun","porkbun",replace_default_parking=True)
        self.fake.dns=[{"id":"123","name":"example.com","type":"ALIAS","content":"pixie.porkbun.com"}]
        result=self.flow.run()
        self.assertEqual(result["state"],"live_verified",result)
        self.assertEqual(self.fake.dns[0]["content"],"76.76.21.21")
        self.assertEqual(len([r for r in self.fake.requests if "/dns/edit/" in r[2]]),1)
        self.assertEqual(self.flow.run()["state"],"live_verified")
        self.assertEqual(len([r for r in self.fake.requests if "/dns/edit/" in r[2]]),1)

    def test_new_porkbun_zone_delegation_and_poll(self):
        self.purchase_policy("cloudflare_pages","cloudflare","porkbun",delegate_new_domain=True)
        self.fake.zone_active=False
        self.fake.zone_exists=False
        self.fake.porkbun_records=[{"id":"123","name":"example.com","type":"ALIAS","content":"pixie.porkbun.com"}]
        result=self.flow.run()
        self.assertEqual(result["state"],"awaiting_active_cloudflare_zone",result)
        self.assertEqual(self.fake.delegations,1)
        self.assertEqual(self.fake.registrations,1)
        self.assertEqual(self.flow.run()["state"],"awaiting_active_cloudflare_zone")
        self.assertEqual(self.fake.delegations,1)
        self.fake.zone_active=True
        self.assertEqual(self.flow.run()["state"],"live_verified")

    def test_new_porkbun_delegation_refuses_nonparking(self):
        self.purchase_policy("cloudflare_pages","cloudflare","porkbun",delegate_new_domain=True)
        self.fake.zone_active=False
        self.fake.zone_exists=False
        self.fake.porkbun_records=[{"id":"123","name":"example.com","type":"MX","content":"mail.example.com"}]
        result=self.flow.run()
        self.assertEqual(result["stage"],"dns_preflight")
        self.assertEqual(self.fake.delegations,0)
        self.assertFalse(self.fake.zone_exists)

    def test_automatic_production_sources_no_preview_crossing(self):
        data=manifest()
        data["launch"]["infisical"]={"project_id":PID,"environment":"prod","secret_path":"/app"}
        data["launch"]["variables"] += [
            {"name":"SUPABASE_SECRET_KEY","source":"supabase_secret","classification":"secret","key_id":"key_demo"},
            {"name":"INFISICAL_TOKEN","source":"infisical","classification":"secret"}]
        self.setup_launch(data=data)
        self.approve()
        result=self.flow.run()
        self.assertEqual(result["state"],"live_verified",result)
        self.assertEqual(self.fake.env_values["SUPABASE_SECRET_KEY"],"sb_secret_ephemeral_fixture")
        self.assertEqual(self.fake.env_values["INFISICAL_TOKEN"],"private_infisical_fixture")
        self.assertNotIn("ephemeral_fixture",json.dumps(result))
        self.assertNotIn("private_infisical_fixture",json.dumps(result))

    def test_health_rejects_private_and_mixed_dns_addresses(self):
        import socket
        from unittest.mock import patch
        from env_orchestrator.launch_adapters import public_https
        private=(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",443))
        public=(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))
        with patch("socket.getaddrinfo",return_value=[public,private]), patch("socket.create_connection") as connect:
            self.assertFalse(public_https("example.com","/"))
            connect.assert_not_called()

    def test_branch_drift_and_no_overwrite(self):
        self.setup_launch()
        self.approve()
        self.fake.head="d"*40
        self.assertEqual(self.flow.run()["stage"],"preflight")
        self.fake.head=COMMIT
        self.fake.envs["APP_SECRET"]={"type":"secret_text"}
        self.assertEqual(self.flow.run()["state"],"variables_blocked")
        self.fake.envs={}
        self.fake.dns=[{"name":"example.com","type":"A","content":"8.8.8.8"}]
        self.assertEqual(self.flow.run()["state"],"dns_conflict_no_overwrite")
        self.assertFalse(any(r[1]!="GET" for r in self.fake.requests))

    def test_deploy_timeout_never_replays(self):
        self.setup_launch()
        self.approve()
        self.fake.fail_deploy=True
        result=self.flow.run()
        self.assertEqual(result["state"],"deployment_uncertain_no_retry",result)
        self.fake.fail_deploy=False
        self.assertEqual(self.flow.run()["state"],"deployment_uncertain_no_retry")
        self.assertEqual(len([r for r in self.fake.requests if r[2].endswith("/retry")]),1)
        self.assertFalse(self.fake.attached)

    def test_build_and_domain_pending(self):
        self.setup_launch()
        self.approve()
        self.fake.build_ready=False
        self.assertEqual(self.flow.run()["state"],"building")
        self.assertFalse(self.fake.attached)
        self.fake.build_ready=True
        self.fake.validation=False
        self.assertEqual(self.flow.run()["state"],"awaiting_domain_validation")
        self.fake.validation=True
        self.assertEqual(self.flow.run()["state"],"live_verified")

    def test_env_timeout_refuses_unverified_value(self):
        self.setup_launch()
        self.approve()
        self.fake.fail_env=True
        self.assertEqual(self.flow.run()["stage"],"production_variables")
        self.fake.fail_env=False
        self.assertEqual(self.flow.run()["state"],"variables_blocked")
        self.assertEqual(len([r for r in self.fake.requests if r[1]=="PATCH"]),1)
        self.assertFalse(self.fake.deployed)

    def test_policy_and_mcp_no_generic_prod(self):
        self.setup_launch()
        self.assertEqual(parse_manifest(self.project.to_manifest()),self.project)
        with self.assertRaises(PolicyError):
            parse_manifest(manifest("cloudflare_pages","porkbun"))
        with self.assertRaises(PolicyError):
            parse_manifest(manifest(hostname="external.com"))
        with self.assertRaises(PolicyError):
            additive_amend(self.project,parse_manifest(manifest(commit="d"*40)))
        with self.assertRaises(PolicyError):
            self.project.assert_write("production")
        server=build_server(self.project,self.vault,launch_transports=self.transports,
                            launch_health_probe=lambda h,p:True)
        tools={t.name for t in asyncio.run(server.list_tools())}
        self.assertTrue({"plan_launch","launch_production"}<=tools)
        self.assertNotIn("approve_launch",tools)
        result=asyncio.run(server.call_tool("launch_production",{}))
        self.assertIn("approval",str(result))
        self.assertEqual(self.fake.requests,[])
        self.approve()
        result=asyncio.run(server.call_tool("launch_production",{}))
        self.assertIn("live_verified",str(result))
        self.assertNotIn("whsec_",str(result))
        result=asyncio.run(server.call_tool("sync_environment",{"environment":"production","destination":"cloudflare_pages"}))
        self.assertIn("blocked",str(result))

    def test_sandbox_key_rejected_for_production_and_approval_credential_binding(self):
        self.setup_launch()
        self.approve()
        self.vault._write("demo",CREDENTIAL_ENV,"STRIPE_LIVE_TOKEN","rk_test_ephemeral_fixture",replace=True)
        self.assertEqual(self.flow.run()["stage"],"approval")
        self.assertFalse(any(r[1]!="GET" for r in self.fake.requests))


if __name__=="__main__":
    unittest.main()
