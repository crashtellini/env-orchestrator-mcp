"""Authenticated loopback-only management inventory; no secret reads or writes."""
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
from .onboarding import codex_config
from .policy import load_manifest
from .provision import provisioning_status
from .vault import check_private_file
from .reconcile import effective_variables

ASSETS = {
    "/": ("text/html; charset=utf-8", """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Env Orchestrator</title><link rel="stylesheet" href="/style.css"></head>
<body><main><header><div><p class="eyebrow">LOCAL MCP</p><h1>Env Orchestrator</h1><p>Project inventory, credential enrollment and operation receipts.</p></div>
<button id="refresh">Refresh</button></header><section id="summary" class="summary" aria-live="polite"></section>
<p id="notice" role="status"></p><section id="projects"></section><footer>Local inventory only. Remote state is verified through the MCP planning tools.</footer>
</main><script src="/app.js" defer></script></body></html>"""),
    "/style.css": ("text/css; charset=utf-8", """
:root{color-scheme:dark;--background:#0b111a;--panel:#111b27;--line:#27374a;--text:#eef4fa;--muted:#98adc1;--accent:#67e0bb}
*{box-sizing:border-box}body{margin:0;background:var(--background);color:var(--text);font:15px/1.5 system-ui,sans-serif}
main{max-width:1140px;margin:auto;padding:48px 24px}header{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:30px}
h1{font-size:clamp(28px,4vw,44px);letter-spacing:-.045em;margin:0}h2{margin:0;font-size:22px}h3{font-size:15px;margin:20px 0 10px}
p{margin:6px 0;color:var(--muted)}.eyebrow{font-size:11px;letter-spacing:.17em;font-weight:700;color:var(--accent)}
button{border:1px solid var(--line);background:#193044;color:var(--text);padding:10px 15px;border-radius:9px;font:inherit;cursor:pointer}
button:hover,button:focus-visible{border-color:var(--accent)}.summary{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px}
.metric,article{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px}.metric strong{display:block;font-size:30px;color:var(--accent);letter-spacing:-.04em}
article{margin-bottom:16px}.tablewrap{overflow:auto;border:1px solid var(--line);border-radius:8px}table{width:100%;border-collapse:collapse;font-size:13px;text-align:left}
td,th{padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap}th{color:var(--muted);font-weight:500}tr:last-child td{border-bottom:none}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}.chip{background:#203248;border-radius:999px;padding:5px 11px;font-size:12px}.ok{color:var(--accent)}.missing{color:#ffd48c}
pre{overflow:auto;background:#0b131e;border:1px solid var(--line);border-radius:8px;padding:12px;font:12px/1.6 ui-monospace,monospace}details{margin-top:14px}summary{cursor:pointer;color:var(--muted)}
footer{color:var(--muted);font-size:12px;padding:18px 0}#notice{min-height:1.5em}
@media(max-width:600px){main{padding:24px 14px}.summary{grid-template-columns:1fr}.metric,article{padding:16px}header{align-items:flex-start}}
"""),
    "/app.js": ("text/javascript; charset=utf-8", """
'use strict';
const token = location.hash.slice(1);
history.replaceState(null, '', location.pathname);
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => {const node=document.createElement(tag); if(text!==undefined)node.textContent=text;if(cls)node.className=cls;return node;};
const table = (headers, rows) => {const wrap=el('div',undefined,'tablewrap'), t=el('table'), head=el('thead'), hr=el('tr');
headers.forEach(h=>hr.append(el('th',h)));head.append(hr);t.append(head);const body=el('tbody');
rows.forEach(r=>{const tr=el('tr');r.forEach(v=>tr.append(el('td',String(v))));body.append(tr)});t.append(body);wrap.append(t);return wrap;};
function render(data){
const projects=data.projects;$('summary').replaceChildren();$('projects').replaceChildren();
const metrics=[['Projects',projects.length],['Declared variables',projects.reduce((n,p)=>n+p.variables.length,0)],['Enrolled providers',projects.reduce((n,p)=>n+Object.values(p.credentials).filter(Boolean).length,0)]];
metrics.forEach(([label,count])=>{let box=el('div',undefined,'metric');box.append(el('strong',String(count)),el('p',label));$('summary').append(box)});
for(const p of projects){
let card=el('article');card.append(el('h2',p.project),el('p',p.repository+' · '+p.provisioning.state));
const chips=el('div',undefined,'chips');for(const [k,v] of Object.entries(p.credentials)){chips.append(el('span',k+': '+(v?'enrolled':'not enrolled'),'chip '+(v?'ok':'missing')))}card.append(chips);
card.append(el('p','Writable environments: '+(p.auto_create.join(', ')||'none')+' · Preview branch: '+(p.deploy_branch||'not enrolled')));
card.append(el('h3','Variables'),table(['Name','Source','Environments','Destinations','Local value'],p.variables.map(v=>[v.name,v.source,v.environments.join(', '),v.destinations.join(', '),v.present.join(', ')||'not enrolled'])));
const ops=el('details'), os=el('summary','Recent operation receipts');ops.append(os,table(['Operation','State','Receipt','Time'],p.operations.map(o=>[o.operation,o.state,o.receipt||'—',o.timestamp])));card.append(ops);
const audit=el('details');audit.append(el('summary','Recent audit events'),table(['Time','Environment','Name','Action'],p.audit));card.append(audit);
const config=el('details');config.append(el('summary','Codex MCP configuration'),el('pre',p.codex_config));const copy=el('button','Copy configuration');copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(p.codex_config);copy.textContent='Copied'}catch{copy.textContent='Copy from the code block'}});config.append(copy);card.append(config);
$('projects').append(card)}
if(!projects.length)$('projects').append(el('article','No projects registered. Run the owner onboarding steps in the README.'));
$('notice').textContent=data.invalid_count?'Some registered policies could not be loaded.':'Inventory updated.';
}
async function load(){if(!token){$('notice').textContent='Open the authenticated URL printed by the local dashboard command.';return}
$('refresh').disabled=true;try{const r=await fetch('/api/status',{headers:{Authorization:'Bearer '+token},cache:'no-store',credentials:'omit'});if(!r.ok)throw Error();render(await r.json())}catch{$('notice').textContent='Unable to load inventory. Reopen the URL from the dashboard terminal.'}finally{$('refresh').disabled=false}}
$('refresh').addEventListener('click',load);load();
"""),
}


def snapshot(vault):
    projects, invalid = [], 0
    for path in sorted((vault.state / "projects").glob("*.json")):
        try:
            check_private_file(path)
            project = load_manifest(path)
            if path.stem != project.slug:
                raise ValueError()
            project = effective_variables(project, vault)
            providers = {"vercel": bool(project.project_id or project.provision_name), "supabase": bool(project.supabase_refs),
                         "github": bool(project.github_environments or project.deploy_branch), "cloudflare": bool(project.cloudflare_workers), "cloudflare_pages": bool(project.pages_project), "supabase_edge": project.supabase_edge_write}
            creds = {k: vault.exists(project.slug, "provider", k.upper()+"_TOKEN") for k,v in providers.items() if v}
            if project.infisical_project:
                creds["infisical"] = all(vault.exists(project.slug, "provider", key)
                                         for key in ("INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET"))
            projects.append({"project": project.slug, "repository": project.repository,
                "provisioning": provisioning_status(project, vault), "auto_create": sorted(project.auto_create),
                "deploy_branch": project.deploy_branch,
                "credentials": creds,
                "variables": [{"name": v.name, "source": v.source, "environments": sorted(v.environments),
                               "destinations": sorted(v.destinations),
                               "present": [e for e in sorted(v.environments) if vault.exists(project.slug,e,v.name)]}
                              for v in project.variables],
                "operations": [{"operation": op, "state": state, "receipt": receipt, "timestamp": ts}
                               for _,op,state,receipt,ts in vault.recent_operations(project.slug)],
                "audit": vault.recent_audit(project.slug), "codex_config": codex_config(project,vault.state)})
        except (ValueError, OSError, RuntimeError):
            invalid += 1
    return {"projects": projects, "invalid_count": invalid}


def create_dashboard(vault, port=0, token=None):
    token = token or secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def setup(self):
            super().setup()
            self.request.settimeout(10)

        def log_message(self, *_):
            pass

        def _send(self, status, content_type, body, extra_headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            host = f"127.0.0.1:{self.server.server_port}"
            hosts = self.headers.get_all("Host") or []
            origins = self.headers.get_all("Origin") or []
            forwarded = any(self.headers.get_all(h) for h in ("Forwarded", "X-Forwarded-Host", "X-Forwarded-For", "X-Forwarded-Proto"))
            if hosts != [host] or len(origins) > 1 or (origins and origins[0] != "http://" + host) or forwarded:
                self._send(403, "application/json", '{"error":"forbidden"}')
                return
            if self.path == "/api/status":
                auth = self.headers.get_all("Authorization") or []
                if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), ("Bearer " + token).encode()):
                    self._send(401, "application/json", '{"error":"unauthorized"}', {"WWW-Authenticate": "Bearer"})
                    return
                content_type, body = "application/json", json.dumps(snapshot(vault))
            elif self.path in ASSETS:
                content_type, body = ASSETS[self.path]
            else:
                self._send(404, "application/json", '{"error":"not found"}')
                return
            self._send(200, content_type, body)
    server = ThreadingHTTPServer(("127.0.0.1",port),Handler)
    return server, token


def run_dashboard(vault, port):
    server, token = create_dashboard(vault, port)
    print(f"Local dashboard: http://127.0.0.1:{server.server_port}/#{token}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
