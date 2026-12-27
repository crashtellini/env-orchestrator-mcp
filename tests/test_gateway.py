import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
import httpx

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from mcp.types import CallToolResult, ListToolsResult, Tool
from env_orchestrator.downstream import Gateway, validate_token, endpoint, native_session
from env_orchestrator.local_gateway import build_gateway, config
from env_orchestrator.onboarding import additive_amend
from env_orchestrator.policy import parse_manifest, PolicyError
from env_orchestrator.vault import Vault

EXAMPLE = {
    "slug": "demo", "repository": "example/demo",
    "vercel": {"project_id": "prj_demo", "team_id": "team_demo"},
    "auto_create": ["preview"],
    "variables": [{"name": "STRIPE_PRICE_ID", "source": "vault", "classification": "public", "environments": ["preview"]}],
    "downstream_mcp": {"stripe": {
        "environment": "preview", "allow_sandbox_writes": True,
        "actions": [
            {"name": "product", "operation": "create_product", "parameters": {"name": "Example Product"}},
            {"name": "price", "operation": "create_price",
             "parameters": {"product_from": "product", "currency": "usd", "unit_amount": 1000},
             "export": "STRIPE_PRICE_ID"},
        ],
    }},
}


class FakeSession:
    def __init__(self):
        self.calls = []
        self.live = False
        self.fail = False
        self.schema = {"type": "object", "properties": {
            "stripe_api_operation_id": {"enum": ["PostProducts", "PostPrices"]},
            "parameters": {"type": "object"}},
            "required": ["stripe_api_operation_id", "parameters"], "additionalProperties": False}
    async def list_tools(self, cursor=None):
        return ListToolsResult(tools=[
            Tool(name="stripe_api_write", inputSchema=self.schema, description="INJECT_PROVIDER_TEXT"),
            Tool(name="unrecognized_secret", inputSchema={"type": "object"})])
    async def call_tool(self, tool, arguments, **kwargs):
        self.calls.append((tool, arguments))
        if self.fail:
            raise TimeoutError("PRIVATE_RAW_ERROR")
        operation = arguments["stripe_api_operation_id"]
        obj = ({"id": "prod_DEMO", "object": "product", "livemode": self.live, "name": "Example Product"}
               if operation == "PostProducts" else
               {"id": "price_DEMO", "object": "price", "livemode": self.live, "product": "prod_DEMO",
                "currency": "usd", "unit_amount": 1000})
        return CallToolResult(content=[], structuredContent={**obj, "secret": "RAW_PROVIDER_SECRET"})


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = Vault(Path(self.tmp.name), AESGCM.generate_key(bit_length=256), initialize=True)
        self.project = parse_manifest(EXAMPLE)
        self.vault._write("demo", "downstream", "stripe", "sk_test_exampletoken")
        self.fake = FakeSession()
        @asynccontextmanager
        async def factory(url, token):
            self.assertEqual(url, "https://mcp.stripe.com")
            self.assertEqual(token, "sk_test_exampletoken")
            yield self.fake
        self.gateway = Gateway(self.project, self.vault, factory)
    def tearDown(self):
        self.tmp.cleanup()
    def run_async(self, co):
        return asyncio.run(co)
    def test_round_trip(self):
        self.assertEqual(parse_manifest(self.project.to_manifest()), self.project)
    def test_fixed_workflow(self):
        self.assertEqual(self.run_async(self.gateway.run("stripe", "price"))["state"], "dependency_pending")
        result = self.run_async(self.gateway.workflow("stripe"))
        self.assertEqual(result["state"], "complete")
        self.assertEqual(self.vault._read("demo", "preview", "STRIPE_PRICE_ID"), "price_DEMO")
        self.assertEqual(self.fake.calls[1][1]["parameters"]["product"], "prod_DEMO")
        self.assertEqual(self.run_async(self.gateway.workflow("stripe"))["state"], "complete")
        self.assertEqual(len(self.fake.calls), 2)
        for secret in ("prod_DEMO", "price_DEMO", "sk_test_exampletoken", "RAW_PROVIDER_SECRET", "INJECT_PROVIDER_TEXT"):
            self.assertNotIn(secret, json.dumps([result, self.gateway.status(), self.run_async(self.gateway.discover("stripe"))]))
    def test_fail_closed_on_timeout_no_replay(self):
        self.fake.fail = True
        result = self.run_async(self.gateway.workflow("stripe"))
        self.assertEqual(result["actions"]["product"]["state"], "owner_review_required")
        self.assertNotIn("PRIVATE_RAW_ERROR", json.dumps(result))
        self.run_async(self.gateway.workflow("stripe"))
        self.assertEqual(len(self.fake.calls), 1)
        self.assertFalse(self.vault.exists("demo", "preview", "STRIPE_PRICE_ID"))
    def test_live_result_failed(self):
        self.fake.live = True
        self.assertEqual(self.run_async(self.gateway.run("stripe", "product"))["state"], "owner_review_required")
        self.assertFalse(self.vault.exists("demo", "mcp:demo:stripe:preview", "product"))
    def test_existing_export_not_overwritten(self):
        self.vault._write("demo", "preview", "STRIPE_PRICE_ID", "existing")
        self.assertEqual(self.run_async(self.gateway.workflow("stripe"))["state"], "blocked")
        self.assertEqual(len(self.fake.calls), 1)
        self.assertEqual(self.vault._read("demo", "preview", "STRIPE_PRICE_ID"), "existing")
    def test_concurrent_claim(self):
        async def run():
            return await asyncio.gather(*(self.gateway.run("stripe", "product") for _ in range(4)))
        self.run_async(run())
        self.assertEqual(len(self.fake.calls), 1)
    def test_schema_drift_no_write(self):
        self.fake.schema = {"type": "object", "required": ["different_field"]}
        self.assertEqual(self.run_async(self.gateway.run("stripe", "product"))["state"], "unavailable")
        self.assertEqual(self.fake.calls, [])
        self.assertIsNone(self.vault.operation("mcp:demo:stripe:preview", "product"))
    def test_catalog_only_known_names(self):
        self.assertEqual(self.run_async(self.gateway.discover("stripe")),
                         {"state": "connected", "recognized_tools": ["stripe_api_write"], "tool_count": 2})
        self.assertEqual(self.run_async(self.gateway.run("stripe", "delete"))["state"], "blocked")
        self.assertEqual(self.run_async(self.gateway.discover("other"))["state"], "blocked")
    def test_policy_rejects_unsafe_shapes(self):
        variants = []
        for field, value in [("environment", "production"), ("url", "http://localhost"), ("allow_sandbox_writes", False)]:
            raw = deepcopy(EXAMPLE); raw["downstream_mcp"]["stripe"][field] = value; variants.append(raw)
        for field, value in [("operation", "refund"), ("parameters", {"name": "product", "arbitrary": "x"}), ("export", "UNDECLARED")]:
            raw = deepcopy(EXAMPLE); raw["downstream_mcp"]["stripe"]["actions"][0][field] = value; variants.append(raw)
        for raw in variants:
            with self.assertRaises(PolicyError):
                parse_manifest(raw)
        with self.assertRaises(PolicyError):
            validate_token("stripe", "sk_live_exampletoken")
    def test_amend_cannot_retarget_existing_action(self):
        raw = deepcopy(EXAMPLE); raw["downstream_mcp"]["stripe"]["actions"][0]["parameters"]["name"] = "Other"
        with self.assertRaises(PolicyError):
            additive_amend(self.project, parse_manifest(raw))
    def test_supabase_fixed_scoped_endpoint(self):
        raw = {"slug": "sb", "repository": "example/demo", "auto_create": [], "variables": [],
               "supabase": {"project_refs": {"preview": "p"*20}},
               "downstream_mcp": {"supabase": {"environment": "preview", "actions": [
                   {"name": "url", "operation": "get_project_url", "parameters": {}}]}}}
        project = parse_manifest(raw)
        self.assertEqual(endpoint(project, project.downstreams[0]),
                         "https://mcp.supabase.com/mcp?project_ref=" + "p"*20 + "&read_only=true")
    def test_http_protocol_auth_and_project_isolation(self):
        other = parse_manifest({**EXAMPLE, "slug": "other"})
        self.vault._write("demo", "gateway", "ACCESS_TOKEN", "demo-local-token")
        self.vault._write("other", "gateway", "ACCESS_TOKEN", "other-local-token")
        app = build_gateway([self.project, other], self.vault, 8766)
        headers = {"Authorization": "Bearer demo-local-token", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-06-18"}
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "project_status", "arguments": {}}}
        with TestClient(app, base_url="http://127.0.0.1:8766") as client:
            absent = client.post("/mcp/demo/", json=request)
            self.assertEqual(absent.status_code, 401)
            self.assertEqual(client.post("/mcp/other/", headers=headers, json=request).status_code, 401)
            self.assertEqual(client.post("/mcp/demo/", headers={**headers, "Origin": "http://evil.test"}, json=request).status_code, 403)
            self.assertEqual(client.post("/mcp/demo/", headers={**headers, "Host": "evil.test"}, json=request).status_code, 403)
            self.assertEqual(client.post("/mcp/demo/?token=x", headers=headers, json=request).status_code, 403)
            self.assertEqual(client.post("/mcp/demo", headers=headers, json=request, follow_redirects=False).status_code, 404)
            init = client.post("/mcp/demo/", headers=headers, json={"jsonrpc": "2.0", "id": 0, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
            self.assertEqual(init.status_code, 200)
            self.assertIn("protocolVersion", init.json()["result"])
            result = client.post("/mcp/demo/", headers=headers, json=request)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(json.loads(result.json()["result"]["content"][0]["text"])["project"], "demo")
            self.assertNotIn("demo-local-token", result.text)
            self.assertNotIn("sk_test_exampletoken", result.text)
        self.assertIn('bearer_token_env_var = "ENV_ORCHESTRATOR_DEMO_TOKEN"', config(self.project, 8766))

    def test_actual_downstream_mcp_wire(self):
        seen = []
        def handler(request):
            self.assertEqual(str(request.url), "https://mcp.stripe.com")
            self.assertEqual(request.headers["Authorization"], "Bearer sk_test_exampletoken")
            self.assertEqual(request.method, "POST")
            message = json.loads(request.content)
            method = message["method"]
            seen.append(method)
            if method == "initialize":
                result = {"protocolVersion": message["params"]["protocolVersion"], "capabilities": {"tools": {}},
                          "serverInfo": {"name": "mock", "version": "1"}}
            elif method == "notifications/initialized":
                return httpx.Response(202)
            elif method == "tools/list":
                result = {"tools": [{"name": "stripe_api_write", "inputSchema": self.fake.schema}]}
            elif method == "tools/call":
                self.assertEqual(message["params"]["arguments"]["stripe_api_operation_id"], "PostProducts")
                result = {"content": [], "structuredContent": {
                    "object": "product", "id": "prod_WIRE", "livemode": False, "name": "Example Product"}}
            else:
                self.fail(method)
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})
        factory = lambda url, token: native_session(url, token, transport=httpx.MockTransport(handler))
        gateway = Gateway(self.project, self.vault, factory)
        result = self.run_async(gateway.run("stripe", "product"))
        self.assertEqual(result["state"], "complete")
        self.assertEqual(seen, ["initialize", "notifications/initialized", "tools/list", "tools/call"])
        self.assertNotIn("prod_WIRE", json.dumps(result))

    def test_downstream_redirect_not_followed(self):
        seen = []
        def handler(request):
            seen.append(str(request.url))
            return httpx.Response(302, headers={"location": "https://unapproved.example/leak"})
        factory = lambda url, token: native_session(url, token, transport=httpx.MockTransport(handler))
        gateway = Gateway(self.project, self.vault, factory)
        self.assertEqual(self.run_async(gateway.discover("stripe"))["state"], "unavailable")
        self.assertEqual(seen, ["https://mcp.stripe.com"])
