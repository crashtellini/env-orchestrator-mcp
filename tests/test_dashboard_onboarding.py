import json
from pathlib import Path
import subprocess
import shutil
import tempfile
from threading import Thread
import unittest
import httpx

from env_orchestrator.dashboard import create_dashboard, snapshot, ASSETS
from env_orchestrator.onboarding import draft, additive_amend, write_amendment, codex_config
from env_orchestrator.policy import parse_manifest, PolicyError, load_manifest
from env_orchestrator.vault import Vault, private_dir


def sample():
    return {"slug":"demo","repository":"example/demo",
            "vercel":{"project_id":"prj_example","team_id":"team_example"},
            "auto_create":["preview"],
            "variables":[{"name":"PRIVATE_KEY","source":"vault","classification":"secret","environments":["preview"]}]}


class DashboardOnboardingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state=Path(self.temp.name)/"state"
        self.vault=Vault(self.state,b"1"*32,initialize=True)
        registry=private_dir(self.state/"projects")
        self.path=registry/"demo.json"
        self.path.write_text(json.dumps(sample()));self.path.chmod(0o600)
        self.project=parse_manifest(sample())
        self.vault._write("demo","preview","PRIVATE_KEY","never-return-this-value")
        self.vault._write("demo","provider","VERCEL_TOKEN","never-return-this-token")
        self.vault.audit("demo","preview","PRIVATE_KEY","create_requested")

    def test_inventory_does_not_decrypt(self):
        result=snapshot(self.vault)
        self.assertEqual(result["projects"][0]["variables"][0]["present"],["preview"])
        self.assertTrue(result["projects"][0]["credentials"]["vercel"])
        self.assertNotIn("never-return",json.dumps(result))

    def test_loopback_token_and_host_enforcement(self):
        server,token=create_dashboard(self.vault)
        thread=Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with httpx.Client(base_url=f"http://127.0.0.1:{server.server_port}",trust_env=False) as c:
            self.assertEqual(c.get("/api/status").status_code,401)
            self.assertEqual(c.get("/api/status",headers={"Authorization":"Bearer incorrect"}).status_code,401)
            auth={"Authorization":"Bearer "+token}
            good=c.get("/api/status",headers=auth)
            self.assertEqual(good.status_code,200)
            self.assertEqual(good.headers["Cache-Control"],"no-store")
            self.assertNotIn("never-return",good.text)
            self.assertIn("frame-ancestors 'none'",good.headers["Content-Security-Policy"])
            self.assertEqual(c.get("/api/status",headers={**auth,"Host":"attacker.test"}).status_code,403)
            self.assertEqual(c.get("/api/status",headers={**auth,"Origin":"https://attacker.test"}).status_code,403)
            self.assertEqual(c.get("/").status_code,200)
            self.assertEqual(c.get("/app.js").status_code,200)
            self.assertEqual(c.post("/api/status",headers=auth).status_code,501)
            self.assertEqual(c.get("/api/status?token="+token).status_code,404)

    @unittest.skipUnless(shutil.which("node"), "Node is optional for JavaScript smoke tests")
    def test_dashboard_js_syntax(self):
        subprocess.run(["node","--check"], input=ASSETS["/app.js"][1], text=True, check=True, capture_output=True)

    def test_additive_amendment_keeps_vault_coordinates(self):
        data=sample()
        data["variables"].append({"name":"NEW_SECRET","source":"generated","classification":"secret","environments":["preview"]})
        candidate=parse_manifest(data)
        write_amendment(self.path,candidate)
        self.assertEqual(load_manifest(self.path),candidate)
        self.assertEqual(self.vault._read("demo","preview","PRIVATE_KEY"),"never-return-this-value")
        config=codex_config(candidate,self.state)
        self.assertIn("[mcp_servers.env-demo]",config)
        self.assertNotIn("never-return",config)

    def test_amendment_rejects_scope_redirection_and_source_change(self):
        data=sample();data["vercel"]["project_id"]="prj_other"
        with self.assertRaises(PolicyError):
            additive_amend(self.project,parse_manifest(data))
        data=sample();data["variables"][0]["source"]="generated"
        with self.assertRaises(PolicyError):
            additive_amend(self.project,parse_manifest(data))

    def test_names_only_draft_no_write_permissions(self):
        repo=Path(self.temp.name).resolve()/"checkout";repo.mkdir()
        def git(*args):
            subprocess.run(["git","-C",str(repo),*args],check=True,capture_output=True)
        git("init","-q");git("remote","add","origin","https://github.com/example/demo.git")
        (repo/".env.example").write_text("NEXT_PUBLIC_URL=not-a-value-to-return\n")
        (repo/".env").write_text("REAL_ENV=never-return")
        (repo/".dev.vars.example").write_text("SERVER_VAR=example")
        (repo/".dev.vars").write_text("NEVER_SCAN=real")
        (repo/"app.ts").write_text("process.env.API_KEY")
        git("add","-f",".")
        generated=draft(repo,"demo")
        self.assertEqual(generated["auto_create"],[])
        self.assertEqual({v["name"] for v in generated["variables"]},{"NEXT_PUBLIC_URL","API_KEY","SERVER_VAR"})
        self.assertNotIn("never-return",json.dumps(generated))
        with self.assertRaises(PolicyError):
            parse_manifest(generated)
        pages=draft(repo,"demo",destination="cloudflare_pages")
        self.assertNotIn("vercel",pages)
        self.assertEqual(pages["cloudflare_pages"]["allow_preview_config"],False)
        self.assertEqual(pages["variables"][0]["destinations"],["cloudflare_pages"])

    def test_dashboard_owner_actions_and_origin_guard(self):
        dom = sample()
        dom["domain"] = {
            "registrars": ["cloudflare"],
            "candidates": ["example.com"],
            "mode": "sandbox",
            "max_registration_cents": 1500,
            "max_renewal_cents": 1500,
            "cloudflare_account": "a" * 32,
            "purchase_enabled": True,
        }
        self.path.write_text(json.dumps(dom))
        self.path.chmod(0o600)

        def reg_handler(request):
            if request.url.path.endswith("/domain-check"):
                return httpx.Response(200, json={
                    "success": True, "errors": [],
                    "result": {"domains": [{
                        "name": "example.com", "registrable": True, "tier": "standard",
                        "pricing": {"currency": "USD", "registration_cost": "11.17", "renewal_cost": "11.17"},
                    }]},
                })
            return httpx.Response(404)

        server, token = create_dashboard(self.vault, registrar_transport=httpx.MockTransport(reg_handler))
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        headers = {"Authorization": "Bearer " + token, "Origin": base}
        with httpx.Client(base_url=base, trust_env=False) as c:
            # Missing Origin on POST is forbidden.
            no_origin = c.post("/api/projects/demo/credential",
                               headers={"Authorization": "Bearer " + token},
                               json={"kind": "registrar", "provider": "cloudflare", "value": "cf_reg_tok_12345"})
            self.assertEqual(no_origin.status_code, 403)
            # Store registrar credential via dashboard UI.
            stored = c.post("/api/projects/demo/credential", headers=headers,
                            json={"kind": "registrar", "provider": "cloudflare", "value": "cf_reg_tok_12345"})
            self.assertEqual(stored.status_code, 200)
            self.assertNotIn("cf_reg_tok_12345", stored.text)
            self.assertEqual(self.vault._read("demo", "registrar", "CLOUDFLARE_REGISTRAR_TOKEN"), "cf_reg_tok_12345")
            # Fetch live quotes and approve via dashboard UI.
            quotes = c.post("/api/projects/demo/domain/quote", headers=headers, json={})
            self.assertEqual(quotes.status_code, 200)
            self.assertEqual(quotes.json()["quotes"][0]["registration_cents"], 1117)
            bad_confirm = c.post("/api/projects/demo/domain/approve", headers=headers,
                                 json={"registrar": "cloudflare", "domain": "example.com", "confirm": "wrong"})
            self.assertEqual(bad_confirm.status_code, 400)
            approved = c.post("/api/projects/demo/domain/approve", headers=headers,
                              json={"registrar": "cloudflare", "domain": "example.com",
                                    "confirm": "APPROVE sandbox cloudflare example.com 1117"})
            self.assertEqual(approved.status_code, 200)
            self.assertEqual(approved.json()["state"], "approved")
