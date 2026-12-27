"""A loopback-only, authenticated MCP gateway using FastAPI and Streamable HTTP."""
from contextlib import AsyncExitStack, asynccontextmanager
import hmac
import re
from fastapi import FastAPI
from starlette.responses import JSONResponse
from .server import build_server
from .policy import PROJECT, load_manifest, PolicyError
from .vault import check_private_file, VaultError


def token_env(slug):
    # A reversible spelling: '-' becomes '_', which registered slugs cannot contain.
    return "ENV_ORCHESTRATOR_" + slug.upper().replace("-", "_") + "_TOKEN"


def config(project, port):
    if not 1024 <= port <= 65535:
        raise PolicyError("Invalid gateway port")
    return (f"[mcp_servers.env-{project.slug}]\n"
            f'url = "http://127.0.0.1:{port}/mcp/{project.slug}/"\n'
            f'bearer_token_env_var = "{token_env(project.slug)}"\n')


def registered_projects(registry):
    result = []
    for path in sorted(registry.glob("*.json")):
        check_private_file(path)
        project = load_manifest(path)
        if not PROJECT.fullmatch(path.stem) or project.slug != path.stem:
            raise PolicyError("Registered project mismatch")
        result.append(project)
    return result


class LocalAuth:
    def __init__(self, app, vault, slugs, port):
        self.app, self.vault, self.slugs, self.port = app, vault, frozenset(slugs), port

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            return await self.app(scope, receive, send)
        headers = scope.get("headers", [])
        def all_headers(name):
            return [value for key, value in headers if key.lower() == name]
        # Host validation prevents DNS rebinding; browser-originated requests
        # (even same host) are forbidden. No cookies or forwarded auth.
        if (all_headers(b"host") != [f"127.0.0.1:{self.port}".encode()]
                or all_headers(b"origin") or scope.get("query_string")
                or any(all_headers(h) for h in (b"forwarded", b"x-forwarded-host", b"x-forwarded-for", b"x-forwarded-proto"))):
            return await JSONResponse({"error": "forbidden"}, status_code=403)(scope, receive, send)
        path = scope.get("path", "")
        match = re.fullmatch(r"/mcp/([a-z0-9][a-z0-9-]{0,62})/", path)
        if (not match or scope.get("raw_path", path.encode()) != path.encode()
                or scope.get("method") not in {"POST", "GET", "DELETE"}):
            return await JSONResponse({"error": "not found"}, status_code=404)(scope, receive, send)
        auth = all_headers(b"authorization")
        allowed = False
        if match[1] in self.slugs and len(auth) == 1:
            try:
                expected = self.vault._read(match[1], "gateway", "ACCESS_TOKEN")
                allowed = hmac.compare_digest(auth[0], ("Bearer " + expected).encode())
            except VaultError:
                allowed = False
        if not allowed:
            return await JSONResponse({"error": "unauthorized"}, status_code=401,
                                      headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
        return await self.app(scope, receive, send)


def build_gateway(projects, vault, port=8766, downstream_factory=None):
    if not 1024 <= port <= 65535:
        raise PolicyError("Invalid gateway port")
    projects = tuple(projects)
    if not projects or len({p.slug for p in projects}) != len(projects):
        raise PolicyError("Register at least one unique project")
    servers = [(p.slug, build_server(p, vault, http_port=port, downstream_factory=downstream_factory)) for p in projects]
    @asynccontextmanager
    async def lifespan(app):
        async with AsyncExitStack() as stack:
            for _, mcp in servers:
                await stack.enter_async_context(mcp.session_manager.run())
            yield
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    for slug, mcp in servers:
        app.mount(f"/mcp/{slug}", mcp.streamable_http_app())
    app.add_middleware(LocalAuth, vault=vault, slugs=[p.slug for p in projects], port=port)
    return app


def serve(registry, vault, port):
    import uvicorn
    # Never listen on LAN interfaces; never trust reverse-proxy headers.
    uvicorn.run(build_gateway(registered_projects(registry), vault, port), host="127.0.0.1",
                port=port, proxy_headers=False, access_log=False, log_level="warning")
