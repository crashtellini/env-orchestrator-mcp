"""Fixed-endpoint downstream MCP workflows. No generic tool proxy."""
from dataclasses import dataclass
from datetime import timedelta
import asyncio
import json
import logging
import re
from contextlib import asynccontextmanager
from urllib.parse import urlencode

import httpx
from jsonschema import Draft202012Validator
from referencing import Registry
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

PROFILES = {
    "stripe": "https://mcp.stripe.com",
    "github": "https://api.githubcopilot.com/mcp/",
    "supabase": "https://mcp.supabase.com/mcp",
    "vercel": "https://mcp.vercel.com",
    "cloudflare": "https://mcp.cloudflare.com/mcp",
}
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
TOOL = re.compile(r"[A-Za-z0-9_.-]{1,100}")
ID_PATTERNS = {"product": r"prod_[A-Za-z0-9]{1,100}", "price": r"price_[A-Za-z0-9]{1,100}"}


@dataclass(frozen=True)
class Action:
    name: str
    operation: str
    args_json: str
    export: str | None = None

    def manifest(self):
        return {"name": self.name, "operation": self.operation,
                "parameters": json.loads(self.args_json),
                **({"export": self.export} if self.export else {})}

    @property
    def kind(self):
        return {"create_product": "product", "create_price": "price"}.get(self.operation)


@dataclass(frozen=True)
class Downstream:
    provider: str
    environment: str
    sandbox_writes: bool
    actions: tuple[Action, ...]

    def manifest(self):
        return {"environment": self.environment, "allow_sandbox_writes": self.sandbox_writes,
                "actions": [a.manifest() for a in self.actions]}


def parse_downstreams(raw, project):
    from .policy import PolicyError
    def reject():
        raise PolicyError("Invalid or unsupported downstream MCP policy")
    if not isinstance(raw, dict) or set(raw) - PROFILES.keys():
        reject()
    result = []
    exports = set()
    for provider, spec in sorted(raw.items()):
        if (not isinstance(spec, dict) or set(spec) - {"environment", "allow_sandbox_writes", "actions"}
                or spec.get("environment") != "preview"
                or type(spec.get("allow_sandbox_writes", False)) is not bool):
            reject()
        writes = spec.get("allow_sandbox_writes", False)
        if writes and (provider != "stripe" or "preview" not in project.auto_create):
            reject()
        if provider == "supabase":
            project.supabase_ref("preview")
        actions = spec.get("actions", [])
        if not isinstance(actions, list) or len(actions) > 30:
            reject()
        known = {}
        for action in actions:
            if not isinstance(action, dict) or set(action) - {"name", "operation", "parameters", "export"}:
                reject()
            name, op, params = action.get("name"), action.get("operation"), action.get("parameters")
            export = action.get("export")
            if (not isinstance(name, str) or not SLUG.fullmatch(name) or name in known
                    or not isinstance(op, str) or not isinstance(params, dict)):
                reject()
            # Deliberately typed operations; no arbitrary schemas, arguments, tool names or code.
            if provider == "stripe" and op == "create_product" and writes:
                if set(params) != {"name"} or not isinstance(params["name"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,119}", params["name"]):
                    reject()
            elif provider == "stripe" and op == "create_price" and writes:
                if set(params) != {"product_from", "currency", "unit_amount"}:
                    reject()
                if (not isinstance(params["product_from"], str)
                        or params["product_from"] not in known
                        or known[params["product_from"]].operation != "create_product"
                        or not isinstance(params["currency"], str) or not re.fullmatch(r"[a-z]{3}", params["currency"])
                        or type(params["unit_amount"]) is not int or not 0 <= params["unit_amount"] <= 10000000):
                    reject()
            elif provider == "stripe" and op == "create_webhook" and writes:
                from .stripe_webhook import EVENTS
                if (not project.pages_deploy or not project.deploy_branch
                        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", project.deploy_branch)
                        or set(params) != {"path", "enabled_events"}
                        or not isinstance(params["path"], str)
                        or not re.fullmatch(r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){0,8}", params["path"])
                        or not isinstance(params["enabled_events"], list)
                        or not 1 <= len(params["enabled_events"]) <= len(EVENTS)
                        or any(not isinstance(e, str) or e not in EVENTS for e in params["enabled_events"])
                        or len(set(params["enabled_events"])) != len(params["enabled_events"])
                        or export != "STRIPE_WEBHOOK_SECRET"
                        or not any(v.name == export and v.classification == "secret" and v.source == "vault"
                                   and "preview" in v.environments for v in project.variables)):
                    reject()
            elif provider == "supabase" and op == "get_project_url" and params == {} and export is None:
                pass
            elif provider == "github" and op == "list_branches" and params == {} and export is None:
                pass
            else:
                reject()
            if export is not None:
                if (not isinstance(export, str) or export in exports
                        or not any(v.name == export and v.source == "vault" and "preview" in v.environments
                                   for v in project.variables)):
                    reject()
                exports.add(export)
            known[name] = Action(name, op, json.dumps(params, sort_keys=True, separators=(",", ":")), export)
        result.append(Downstream(provider, "preview", writes, tuple(known.values())))
    return tuple(result)


def validate_token(provider, token, *, oauth=False):
    from .policy import PolicyError
    if not isinstance(token, str) or not 10 <= len(token) <= 8192 or not re.fullmatch(r"[!-~]+", token):
        raise PolicyError("Invalid downstream credential")
    if provider == "stripe":
        if oauth:
            if token.startswith(("sk_live_", "rk_live_", "pk_live_")):
                raise PolicyError("Live Stripe keys are not permitted in preview downstream")
        elif not re.fullmatch(r"(?:sk|rk)_test_[A-Za-z0-9_]+", token):
            raise PolicyError("Stripe requires an explicitly enrolled test-mode agent key")


def endpoint(project, spec):
    url = PROFILES[spec.provider]
    if spec.provider == "supabase":
        url += "?" + urlencode({"project_ref": project.supabase_ref("preview"), "read_only": "true"})
    return url


@asynccontextmanager
async def native_session(url, token, *, transport=None):
    # The upstream SDK can log raw malformed messages. Suppress its client and
    # transport loggers; return only the status categories above to operators.
    for name in ("mcp.client.streamable_http", "mcp.client.session", "mcp.shared.session",
                 "mcp.shared.message", "httpx", "httpcore.connection", "httpcore.http11",
                 "httpcore.http2", "httpcore.proxy"):
        logging.getLogger(name).disabled = True
    # No proxies, redirects, or agent-selected endpoints. Separate provider tokens.
    async with httpx.AsyncClient(headers={"Authorization": "Bearer " + token},
                                 timeout=httpx.Timeout(30), follow_redirects=False, trust_env=False, transport=transport) as client:
        async with streamable_http_client(url, http_client=client, terminate_on_close=False) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


async def tools_for(session):
    tools = {}
    cursor = None
    for _ in range(8):
        page = await session.list_tools(cursor=cursor)
        for tool in page.tools:
            if not TOOL.fullmatch(tool.name) or tool.name in tools or len(tools) >= 500:
                raise ValueError("Invalid downstream catalog")
            tools[tool.name] = tool
        cursor = page.nextCursor
        if not cursor:
            return tools
    raise ValueError("Downstream catalog too large")


def result_object(result):
    if result.isError:
        raise ValueError("Downstream returned an error")
    if result.structuredContent is not None:
        obj = result.structuredContent
    elif len(result.content) == 1 and result.content[0].type == "text":
        raw = result.content[0].text
        if len(raw) > 262144:
            raise ValueError("Result too large")
        obj = json.loads(raw)
    else:
        raise ValueError("Unsupported downstream response")
    if not isinstance(obj, dict):
        raise ValueError("Expected object")
    return obj


class Gateway:
    def __init__(self, project, vault, session_factory=None, webhook_factory=None):
        self.project, self.vault = project, vault
        self.session_factory = session_factory or native_session
        self.webhook_factory = webhook_factory

    def spec(self, provider):
        return next((s for s in self.project.downstreams if s.provider == provider), None)

    def scope(self, spec):
        return f"mcp:{self.project.slug}:{spec.provider}:{spec.environment}"

    def status(self):
        return {"project": self.project.slug, "providers": [
            {"provider": s.provider, "environment": s.environment,
             "credential_enrolled": self.vault.exists_or_global(self.project.slug, "downstream", s.provider),
             "actions": [{"name": a.name, "operation": a.operation, "export": a.export,
                          "state": (self.vault.operation(self.scope(s), a.name) or ("pending",))[0]}
                         for a in s.actions]} for s in self.project.downstreams]}

    async def discover(self, provider):
        spec = self.spec(provider)
        if not spec:
            return {"state": "blocked"}
        try:
            from .oauth import is_oauth_token, refresh_if_needed
            scope_proj = self.project.slug if self.vault.exists(self.project.slug, "downstream", provider) else "_global"
            await asyncio.to_thread(refresh_if_needed, self.vault, scope_proj, "downstream", provider)
            token = self.vault._read(scope_proj, "downstream", provider)
            validate_token(provider, token, oauth=is_oauth_token(self.vault, scope_proj, "downstream", provider))
            async with asyncio.timeout(60), self.session_factory(endpoint(self.project, spec), token) as session:
                catalog = await tools_for(session)
                # Expose only matches with static known operation names, not arbitrary
                # provider-controlled text (even tool names could carry leaked data).
                known = {"stripe": {"stripe_api_read", "stripe_api_write"}, "github": {"list_branches"},
                         "supabase": {"get_project_url"}, "vercel": {"get_project", "list_projects"},
                         "cloudflare": {"search", "execute"}}
                return {"state": "connected", "recognized_tools": sorted(set(catalog) & known[provider]),
                        "tool_count": len(catalog)}
        except Exception:
            return {"state": "unavailable", "message": "Check downstream enrollment or authentication."}

    async def run(self, provider, name):
        spec = self.spec(provider)
        action = next((a for a in spec.actions if a.name == name), None) if spec else None
        if not action:
            return {"state": "blocked"}
        scope = self.scope(spec)
        prior = self.vault.operation(scope, name)
        if prior:
            return {"state": "complete" if prior[0] == "complete" else "owner_review_required"}
        claimed = False
        try:
            from .oauth import is_oauth_token, refresh_if_needed
            scope_proj = self.project.slug if self.vault.exists(self.project.slug, "downstream", provider) else "_global"
            await asyncio.to_thread(refresh_if_needed, self.vault, scope_proj, "downstream", provider)
            token = self.vault._read(scope_proj, "downstream", provider)
            validate_token(provider, token, oauth=is_oauth_token(self.vault, scope_proj, "downstream", provider))
            args = json.loads(action.args_json)
            if action.operation == "create_webhook":
                self.project.assert_write("preview")
                if self.vault.exists(self.project.slug, "preview", action.export):
                    return {"state": "export_already_enrolled"}
                from .stripe_webhook import StripeWebhook
                adapter = (self.webhook_factory(self.project, self.vault, token) if self.webhook_factory
                           else StripeWebhook(self.project, self.vault, token))
                try:
                    async with asyncio.timeout(60):
                        url = await asyncio.to_thread(adapter.preflight, action, args)
                        if not self.vault.claim(scope, name, self.project.slug):
                            return {"state": "owner_review_required"}
                        claimed = True
                        receipt, secret = await asyncio.to_thread(adapter.create, action, args, url)
                    self.vault.complete_downstream(self.project.slug, scope, name, receipt,
                                                   action.export, export_value=secret)
                    return {"state": "complete", "receipt_recorded": True, "export": action.export}
                finally:
                    adapter.close()
            writing = action.kind is not None
            if writing:
                self.project.assert_write("preview")
                if not spec.sandbox_writes:
                    raise ValueError("Writes not approved")
                tool = "stripe_api_write"
                if action.operation == "create_product":
                    arguments = {"stripe_api_operation_id": "PostProducts", "parameters": args}
                else:
                    parent = args.pop("product_from")
                    if (self.vault.operation(scope, parent) or (None,))[0] != "complete":
                        return {"state": "dependency_pending"}
                    product = self.vault._read(self.project.slug, scope, parent)
                    if not re.fullmatch(ID_PATTERNS["product"], product):
                        raise ValueError("Invalid receipt")
                    arguments = {"stripe_api_operation_id": "PostPrices", "parameters": {**args, "product": product}}
                if action.export and self.vault.exists(self.project.slug, "preview", action.export):
                    return {"state": "export_already_enrolled"}
            elif action.operation == "get_project_url":
                tool, arguments = "get_project_url", {}
            elif action.operation == "list_branches":
                owner, repo = self.project.repository.split("/")
                tool, arguments = "list_branches", {"owner": owner, "repo": repo}
            else:
                raise ValueError("Unapproved operation")
            async with asyncio.timeout(60), self.session_factory(endpoint(self.project, spec), token) as session:
                catalog = await tools_for(session)
                schema = catalog[tool].inputSchema
                if len(json.dumps(schema)) > 65536:
                    raise ValueError("Downstream tool schema too large")
                def _validate_schema():
                    # Empty registry cannot fetch external schemas.
                    Draft202012Validator.check_schema(schema)
                    Draft202012Validator(schema, registry=Registry()).validate(arguments)
                await asyncio.to_thread(_validate_schema)
                if writing:
                    # Claim immediately before dispatch. Never replay a possibly
                    # successful remote mutation, even after crash/cancellation.
                    if not self.vault.claim(scope, name, self.project.slug):
                        return {"state": "owner_review_required"}
                    claimed = True
                response = await session.call_tool(tool, arguments, read_timeout_seconds=timedelta(seconds=30))
                if not writing:
                    return {"state": "complete"} if not response.isError else {"state": "unavailable"}
                obj = result_object(response)
                value = obj.get("id")
                if (obj.get("livemode") is not False or obj.get("object") != action.kind
                        or not isinstance(value, str) or not re.fullmatch(ID_PATTERNS[action.kind], value)):
                    raise ValueError("Unverified Stripe object")
                if action.kind == "product" and obj.get("name") != args["name"]:
                    raise ValueError("Unexpected product")
                if action.kind == "price" and (obj.get("product") != arguments["parameters"]["product"]
                        or obj.get("currency") != args["currency"]
                        or type(obj.get("unit_amount")) is not int
                        or obj.get("unit_amount") != args["unit_amount"]):
                    raise ValueError("Unexpected price")
                self.vault.complete_downstream(self.project.slug, scope, name, value, action.export)
                return {"state": "complete", "receipt_recorded": True, "export": action.export}
        except Exception:
            if claimed:
                self.vault.finish(scope, name, "uncertain", project=self.project.slug)
            return {"state": "owner_review_required" if claimed else "unavailable"}
        except BaseException:
            if claimed:
                self.vault.finish(scope, name, "uncertain", project=self.project.slug)
            raise

    async def workflow(self, provider):
        spec = self.spec(provider)
        if not spec or not spec.actions:
            return {"state": "blocked"}
        results = {}
        for action in spec.actions:
            item = await self.run(provider, action.name)
            results[action.name] = item
            if item["state"] != "complete":
                return {"state": "blocked", "actions": results}
        return {"state": "complete", "actions": results}
