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

v0.6 adds local dotenv files, bounded generated declarations, Supabase Edge
Functions secrets, and preflight across all destinations. The scope grant for
dynamic names is immutable, restricted to APP_ namespaces ending in _SECRET,
and has a transactionally enforced per-project cap. The local adapter checks
the exact Git origin, ignored/untracked status, owner permissions, and regular
non-linked file identity; it never interprets a shell expression or returns a
value. Plaintext local dotenv contents are visible to processes that can read the
owner's files and must never be committed. File locking is advisory; concurrent
non-cooperating editors are outside its guarantee. Supabase secrets receive the
same explicit non-atomic-create grant and durable write-claim controls as
GitHub/Cloudflare. Its inventory may contain provider values/digests; they are
discarded. No live accounts were used. Cross-platform inventory preflight
reduces inconsistent value generation, but existing values remain unverified
and distributed writes are not a remote atomic transaction.

v0.7 adds preview policy preparation, bulk import, a scoped Infisical US
Cloud credential source, and verified Pages preview rebuilds. Bulk import
never replaces an existing canonical value. Infisical uses a machine identity
and exact project/environment/folder/name; imports and expansion are disabled.
Cached credentials are not rotated. Test-mode Stripe webhook creation requires
an explicitly approved Pages branch/path/event allowlist and verified
non-production linkage, records the endpoint ID and separate signing secret
atomically, and refuses existing URLs. Provider changes by external writers
remain outside the local transaction boundary. Do not change a Pages
production branch concurrently with a rebuild or webhook request.

v0.8 adds dedicated registrar API credentials and domain-only policy grants.
Purchases are separately authorized by an interactive local owner, for one
exact quoted domain and registrar, and guarded by an immutable policy, short
expiry, credential binding, fresh pricing and a local database claim. Unknown
outcomes are never replayed; provider status reads may verify the result.
Cloudflare has no atomic price cap on registration; the quoted price ceiling
can race with the final provider charge. Porkbun's exact-cost request and
prepaid balance constrain the purchase. Provider-side scopes, account defaults
and spending limits remain the owner's responsibility. There is no renewal tool; registrar and preview tools do not attach DNS or publish production. See [domain docs](docs/domains.md).


v0.9 adds a separate production launch grant, pinned to an exact Git SHA,
hosting target and hostname and approved only in the owner terminal. Generic
sync/downstream/preview tools remain non-production-only. The isolated live
vault namespace never copies preview values. Stable resource-scoped claims
prevent repeat mutations even after ambiguous network failures. Existing
production values are only accepted by exact owner list and are not compared;
Pages configuration writes still have an external-writer race. DNS records
are missing-only except a separately granted verified new Porkbun default
parking record or delegation from default Porkbun nameservers into the exact
Cloudflare account, refusing prior custom records and DNSSEC. DNS propagation
is not transactional. The exact public hostname health probe connects to a
validated public IP with hostname-verified TLS and never follows redirects.
Live webhook creation is exact URL/events, captures the signing secret
atomically, and may receive events ahead of site readiness. No live payments,
catalog creation, rotation, destructive rollback, arbitrary remote operations,
or database schema changes are authorized. Mocked tests are not a live audit.
