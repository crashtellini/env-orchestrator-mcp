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
