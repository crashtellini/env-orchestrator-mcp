"""Offline cross-provider MCP demonstration using synthetic credentials only."""
import asyncio
import json
from pathlib import Path
import tempfile

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .policy import parse_manifest
from .server import build_server
from .supabase import Supabase
from .vault import Vault
from .vercel import Vercel

def run_demo() -> dict:
    ref = "d" * 20
    config = {
        "slug": "demo", "repository": "example/demo",
        "vercel": {"project_id": "prj_demo", "team_id": None},
        "supabase": {"project_refs": {"preview": ref}},
        "auto_create": ["preview"],
        "variables": [
            {"name": "NEXT_PUBLIC_SUPABASE_URL", "source": "supabase_url",
             "classification": "public", "environments": ["preview"]},
            {"name": "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY", "source": "supabase_publishable",
             "classification": "public", "environments": ["preview"]},
            {"name": "CRON_SECRET", "source": "generated",
             "classification": "secret", "environments": ["preview"]},
        ],
    }
    project = parse_manifest(config)
    target_rows = []
    def target(request):
        if request.method == "GET":
            return httpx.Response(200, json={"envs": target_rows})
        body = json.loads(request.content)
        for row in body:
            target_rows.append({"key": row["key"], "target": row["target"]})
        return httpx.Response(200, json={"created": [{"key": row["key"]} for row in body]})
    def source(request):
        if request.url.path.endswith("/api-keys"):
            return httpx.Response(200, json=[{"id": "demo-public", "type": "publishable"}])
        return httpx.Response(200, json={"id": "demo-public", "type": "publishable",
                                        "api_key": "sb_publishable_offline_demo_only"})
    with tempfile.TemporaryDirectory() as state:
        vault = Vault(Path(state), AESGCM.generate_key(bit_length=256), initialize=True)
        vault._write(project.slug, "provider", "SUPABASE_TOKEN", "offline-demo-token")
        server = build_server(project, vault,
            lambda: Vercel(project, "offline-demo-token", transport=httpx.MockTransport(target)),
            lambda: Supabase(project, "offline-demo-token", transport=httpx.MockTransport(source)))
        async def invoke():
            result = {}
            for tool in ("plan_environment", "sync_environment", "sync_environment"):
                label = "repeat_sync" if tool in result else tool
                output = await server.call_tool(tool, {"environment":"preview"})
                if isinstance(output, dict):
                    result[label] = output
                elif isinstance(output, tuple) and len(output) == 2 and isinstance(output[1], dict):
                    result[label] = output[1]
                else:
                    result[label] = json.loads(output[0].text)
            return result
        return asyncio.run(invoke())

if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
