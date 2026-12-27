# Security

This is a pre-1.0 local-first developer tool, not an independently audited
secrets manager. Do not use it as the sole credential backup or production
secrets authority until reviewed. Do not disclose vulnerability proof-of-concept
credentials in public issues; use the repository's private vulnerability
reporting mechanism when available.

Threat model: model prompts and provider responses are untrusted; local
owner enrollment is trusted. Same-user unrestricted shell execution is outside
the MCP policy boundary. Keep the service local and use narrowly scoped tokens.

GitHub and Cloudflare have no atomic create-if-absent primitive for the
implemented secret APIs. Their adapters use an explicit owner opt-in, fresh
inventory and a durable local claim; a concurrent external writer can still
be overwritten. Do not use these adapters against production resources or
with competing writers. Cloudflare secret writes may release a Worker version.
The dashboard is read-only loopback with a process-local access token; never
expose it using a tunnel or reverse proxy. A provider-reported build READY does
not establish application correctness. First Vercel deployments are blocked.

The FastAPI MCP gateway is local-only, authenticates each project independently
and rejects browser-originated, forwarded, wrong-host and noncanonical requests.
Do not expose it on the network. Downstream MCP endpoints and callable
operations are fixed by code and owner policy, not model-provided URLs or tool
names. Provider responses are untrusted; only typed verified write receipts
are retained in encrypted storage. Stripe test-mode credentials are required,
and ambiguous mutation outcomes block automatic replay. The owner must ensure
provider-side project/account and sandbox key scope. The same-user local shell
remains outside the trust boundary. Downstream OAuth acquisition and refresh
are not implemented; no live accounts have been used for tests.
