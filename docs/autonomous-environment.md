# Create and distribute variables across platforms

Install v0.6 and enroll each project once. Each project can have its own
destination list and source policy. Use [the example manifest](../examples/autonomous-env.json)
as a schema example; replace all placeholder coordinates, remove unused
providers, and only enroll explicitly isolated development or preview resources.
Never put credential values in the manifest.

## How an agent uses it

Once the server is running (stdio or local FastAPI MCP), the agent invokes:

```json
{
  "environment": "preview",
  "names": ["APP_SESSION_SECRET", "NEXT_PUBLIC_SUPABASE_URL", "SERVICE_TOKEN"]
}
```

First call `plan_requested_variables` with these arguments for a no-write
preflight, then `ensure_environment` with the same arguments. Omit `names` to
reconcile all previously approved/declared variables for that environment.
The server validates every requested name before declaring anything, inspects
each variable's enrolled destinations, obtains the correct canonical value,
and fills the missing destinations. The agent sees names, status, and
blocked reasons—not credential values. Repeated calls skip existing names.
The server does not infer unknown provider values or copy values across projects
or environments. It does not modify application source code.

### Sources

| Source | Behavior |
| --- | --- |
| `generated` | Cryptographically random app-owned secret, generated once per project/environment |
| `local_env` | Read the exact owner-approved literal from an existing Git-ignored local file; persist encrypted and distribute |
| `supabase_url` | Derive the project URL from the known ref |
| `supabase_publishable` / `supabase_secret` | Resolve one authorized unambiguous hosted key |
| `vault` | Reuse a value enrolled once by owner, or supplied by an approved downstream export |

An owner can also grant a limited application-secret namespace:

```json
"auto_generated": {
  "prefix": "APP_",
  "environments": ["preview"],
  "destinations": ["local", "vercel", "github"],
  "limit": 16
}
```

This lets agents request new names matching `APP_*_SECRET` (e.g.
`APP_SESSION_SECRET` or `APP_CRON_SECRET`) without changing the registered
manifest each time. The prefix may be narrowed with uppercase segments,
such as `APP_CHECKOUT_`. The namespace is reserved for generated application
secrets, not Stripe keys, database credentials, arbitrary configuration, or
provider tokens. Names are registered durably with a transaction-protected
per-project limit (1–32). The grant's destinations and environments are
immutable under additive policy amendment. Static discovery lists potential
namespace matches without authorizing writes by itself. Specify nonmatching
variables and their source explicitly in the owner policy.

For a missing preview variable exported by an owner-approved Stripe test
workflow, `ensure_environment` also invokes its fixed upstream actions as
needed (e.g. product then price), stores the verified receipt, and distributes
the exported ID. Existing destination variables without the canonical value
do not trigger a new provider object. Stripe is a credential/object source, not
a destination for application environment variables. A third-party credential
whose issuing platform has no supported generation/retrieval interface must
still be enrolled once via hidden owner input or approved local file.

### Destinations

| Destination | What is written |
| --- | --- |
| `local` | Missing entries appended to the exact enrolled ignored dotenv file |
| `vercel` | Missing development/preview project variables |
| `github` | Missing encrypted GitHub Actions environment secrets; workflow must reference them |
| `cloudflare` | Missing private secret bindings on isolated Workers (may release a version) |
| `cloudflare_pages` | Missing preview env variables or secret bindings |
| `supabase_edge` | Missing custom private secrets on isolated hosted Edge Functions projects |

Supabase Edge Functions uses the documented [secret creation endpoint](https://supabase.com/docs/reference/api/v1-bulk-create-secrets).
It requires an explicitly enrolled development/preview project ref and
`allow_nonatomic_secret_create: true` in the Supabase policy. The owner must
ensure the ref is actually non-production. Never enroll a live project as
preview. Enroll a separate narrowly scoped token using
`env-orchestrator enroll-token example-app --provider supabase_edge`
with Edge Functions secret read and write permissions. Names starting with
`SUPABASE_` are reserved and denied; use the built-in variables Supabase
provides. Like GitHub and Cloudflare, this adapter has a non-atomic remote
create-or-update risk; a persistent claim prevents automatic retry after an
uncertain write, and external concurrent writers must be avoided.

## Local dotenv setup

The owner selects an exact repository root and approved filename per
environment. The root must match the enrolled GitHub checkout's origin.
Files must already be ignored by Git and untracked; existing files must be
owner-only (mode 0600, no symlink or hard link). New files are created with mode
0600. Development supports `.env.local`, `.env.development.local`, `.dev.vars`
and `.dev.vars.development`. Preview supports `.env.preview.local` and
`.dev.vars.preview`; your framework or launcher must be configured to load
the chosen preview file. The tool never writes a production dotenv file.
Do not load a development file into a production build.

The adapter uses advisory file locks and append-only writes. It refuses
ambiguous/duplicate/multiline assignments and only imports or writes portable,
nonempty single-line literals without interpolation, shell escapes, whitespace,
quotes, or dollar signs. The source can only read the exact declared variable
from that environment's file. Existing assignments are not replaced. Local
dotenv files necessarily contain plaintext because the application needs
them; the vault copy is encrypted. Same-user shell/file access is outside
the MCP boundary. Never force-add the files to Git or run competing writers.

## Consistency and failure behavior

A variable is preflighted across **all** enrolled destinations before any
writes, including when `sync_environment` targets one platform. If a target
cannot be inventoried or is blocked, that variable is not distributed to
others. If a generated secret already exists remotely but the vault has no
canonical value, the server does not generate a different secret for remaining
destinations. An owner who knows the original secret can recover it once with
`env-orchestrator recover-generated-value example-app preview CRON_SECRET`
using hidden input. No credential is returned and no remote mutation occurs
during recovery. Existing canonical values are not replaced.

Existing remote secret values often cannot be retrieved or verified; the
status is `present_unverified`, not a cryptographic equivalence assertion.
New values are generated/resolved once and copied from the encrypted vault,
but remote calls are not a cross-platform transaction; partial results and
external writer races remain possible. The service does not rotate existing
credentials, update workflow code, restart running services, deploy production,
or verify that all applications consume a variable. Use the enrolled preview
deployment tool where applicable. Provider adapters and HTTP flows are tested
against mocks, not live accounts. No provider CLI is required during ordinary
agent operations.
