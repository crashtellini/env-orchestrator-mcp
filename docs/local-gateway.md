# Local MCP gateway (v0.5)

A single FastAPI process exposes MCP Streamable HTTP endpoints per registered
project. Codex and other compatible MCP clients share the same orchestration
engine, encrypted receipt ledger, and owner-approved policy. They do not need
Stripe, Vercel, GitHub, Cloudflare, or Supabase CLIs. The stdio transport remains
available for clients launching a dedicated process.

## Start on macOS

Install the package and initialize the OS-keychain-backed vault as described in
the README. Register a reviewed private manifest. For existing projects, use
`amend` to add downstream profiles and actions; existing workflow actions
cannot be altered or reordered.

```sh
env-orchestrator enroll-mcp-token example-store --provider stripe
env-orchestrator gateway-token example-store
env-orchestrator gateway-config example-store
env-orchestrator serve-http --port 8766
```

The first command prompts invisibly for the provider MCP bearer credential.
The second issues a random *local gateway capability*, not a provider key,
and prints it only to an interactive terminal. Keep this capability private.
Set the corresponding environment variable in the MCP client's launch
environment (for Codex, `ENV_ORCHESTRATOR_EXAMPLE_STORE_TOKEN`). Add the
generated TOML to the client's MCP configuration. The generated config contains
no bearer value.

```toml
[mcp_servers.env-example-store]
url = "http://127.0.0.1:8766/mcp/example-store/"
bearer_token_env_var = "ENV_ORCHESTRATOR_EXAMPLE_STORE_TOKEN"
```

Repeat credential setup for each project. Start the service only once; multiple
clients can call it. Restart after policy enrollment or amendment. The service
does not launch models, schedule jobs, or continue after the computer/server
stops. If using cloud-hosted agents, their loopback is not the owner's Mac;
use a local client/runtime rather than exposing this endpoint publicly.

## Provider profiles

| Provider | Fixed downstream endpoint | v0.5 capability |
| --- | --- | --- |
| Stripe | https://mcp.stripe.com | Catalog check; test-key product and dependent price creation |
| GitHub | https://api.githubcopilot.com/mcp/ | Catalog check; fixed repo branch-list call |
| Supabase | https://mcp.supabase.com/mcp | Catalog check; read-only, enrolled preview project ref; project URL check |
| Vercel | https://mcp.vercel.com | Catalog check only; direct API for environment/deploy operations |
| Cloudflare | https://mcp.cloudflare.com/mcp | Catalog check only; direct API for approved environment operations |

Use provider-issued, tightly scoped MCP credentials. Stripe requires a
test-mode agent key with product/price create privileges; the local prefix
check does not prove provider-side key permissions or agent tagging. GitHub
tokens should be restricted to the exact repository; Supabase uses an enrolled
preview project ref and read-only mode. Some hosted MCP servers require OAuth
authorization; this version accepts an already issued bearer token, does not
perform consent or refresh, and fails closed on rejected credentials. Every
downstream operation is tested against mocks, not live provider accounts;
live catalogs, authorization availability and response shapes can change.
See [Stripe MCP](https://docs.stripe.com/mcp),
[GitHub MCP server](https://github.com/github/github-mcp-server),
[Supabase MCP](https://supabase.com/docs/guides/getting-started/mcp),
[Vercel MCP](https://vercel.com/docs/mcp/vercel-mcp), and
[Cloudflare MCP](https://developers.cloudflare.com/agents/model-context-protocol/mcp-servers-for-cloudflare/).

## Agent operations

1. `downstream_status()` — approved operation names, enrollment, durable write states.
2. `discover_downstream(provider)` — authenticate and check recognized tool names;
   provider tool descriptions and arbitrary names/results are not forwarded.
3. `run_downstream_action(provider, action)` — run a named, fixed action.
4. `run_downstream_workflow(provider, sync_preview=true)` — execute actions
   in manifest order, stopping at the first blocked action, then reconcile
   approved preview environment destinations if requested.

See [the example](../examples/downstream-stripe.json). A product receipt is
encrypted locally; the next action resolves that ID internally. A verified
test-mode price ID is encrypted and exported to the owner-declared vault
variable before optional preview sync. The agent sees status and variable name,
not the ID or any provider credential. Read-only checks return only status.
The exact upstream tool/schema is checked before invocation; a changed schema
or unsupported response fails closed.

Writes require preview permission and a separate explicit sandbox-write grant.
The app never forwards arbitrary calls, audit data, provider responses, OAuth
tokens, arbitrary SQL, arbitrary code, or arbitrary URLs. Cloudflare's generic
code execution is never callable. Stripe refunds, charges, customers, live-mode webhooks,
updates, deletions, and live-mode writes are out of scope. Before a mutation,
a durable local claim is taken; completion and encrypted receipt/export are
committed atomically. Ambiguous remote results require manual owner review and
are never automatically replayed. This is not a globally exactly-once system:
provider-side effects, external actors, and manual re-enrollment are outside the
local transaction boundary. Do not create duplicate logical actions.

## Trust boundary

The server binds only to 127.0.0.1 and has no public HTTP API, browser CORS,
or unauthenticated documentation page. Each project has its own capability;
requests with other hosts, browser Origin, forwarding headers, paths or query
parameters are rejected. Do not tunnel, forward, or reverse proxy it.
A local agent with unrestricted filesystem/shell access as the owner can
bypass the policy boundary; use least-privileged agent runtimes. Owner enrollment
and token refresh remain human steps. No provider credentials or real project
configurations belong in the public repo.

For v0.7 optional Stripe sandbox webhook creation and Pages preview rebuild, see [pilot onboarding](pilot.md).
