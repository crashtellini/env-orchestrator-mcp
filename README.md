# Env Orchestrator MCP

**Local-first environment infrastructure for autonomous coding agents.**

Manage environment-variable dependencies with a project-scoped MCP server. It
uses provider APIs directly, fills missing variables in pre-authorized
environments, and never exposes their values as MCP outputs. A single project
policy can connect Supabase credential sources, Vercel, GitHub Actions
environment secrets, isolated Cloudflare Workers, Cloudflare Pages preview configuration, Supabase Edge secrets, and local Git-ignored dotenv files. It can also initiate and
verify a Vercel preview build from an explicitly enrolled GitHub branch.

**v0.9.0 · Pre-1.0 · macOS owner setup · Network-free tests**

## One-Shot Webapp Quick Start (Prompt → Live Site)

Env Orchestrator lets a coding agent take a new webapp from **one prompt to a live HTTPS site** without stopping mid-flight for credentials or dashboard clicks. You authenticate and approve **once at project startup**, then let the agent write, build, and deploy autonomously.

### 1. Install (once)

Python 3.11+ on macOS (Keychain-backed AES-256-GCM vault):

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### 2. Connect the permanent global MCP server (once)

Register **one** workspace-wide MCP server entry in your coding agent—no per-project manifest or agent restart needed for new webapps.

Generate the Codex TOML config:

```sh
env-orchestrator mcp-config --global
```

Or add standard stdio MCP JSON (`mcpServers`):

```json
{
  "mcpServers": {
    "env-orchestrator": {
      "command": "/absolute/path/.venv/bin/env-orchestrator",
      "args": ["serve", "--global"]
    }
  }
}
```

### 3. Describe your project, OAuth, set your domain price cap, and approve once at startup

Run one command (or use `env-orchestrator dashboard` in your browser):

```sh
env-orchestrator oneshot "SaaS store with Stripe checkout, Supabase auth, custom domain, and support email" \
  --slug my-site \
  --domain mysite.com \
  --buy-domain \
  --max-price 15.00 \
  --allow-email
```

Everything that needs your input happens **once at project startup**:
1. Initializes your encrypted local vault (`~/.env-orchestrator/`) if needed.
2. **Decides the recommended architecture** (hosting, database/auth, payments, GitHub, custom domain, email, Workers) from your plain-English description.
3. **Opens Browser OAuth** for each required connector into the shared `_global` profile (Cloudflare OAuth automatically mints scoped `CLOUDFLARE_PAGES_TOKEN`, `CLOUDFLARE_REGISTRAR_TOKEN`, `CLOUDFLARE_DNS_TOKEN`, and `CLOUDFLARE_TOKEN`; GitHub offers a 1-step owner-approved import from your signed-in `gh` CLI).
4. **Clears payment & account blockers upfront** (ICANN registrant contact, Resend API key, direct link to confirm your Cloudflare billing card or Porkbun balance, live domain quote preview).
5. **Records one upfront time-bounded approval with your custom domain price cap** (`APPROVE ONESHOT my-site BUY mysite.com MAX $15.00`, default 2h TTL, revocable anytime via `env-orchestrator revoke-oneshot my-site`). Both registration and renewal prices are strictly enforced against your custom cap, and a durable one-shot vault ledger guarantees a domain is never double-purchased on retry.

Useful standalone commands:

```sh
env-orchestrator oneshot "A static landing page" --check
env-orchestrator connect --global --provider cloudflare
env-orchestrator approve-oneshot my-site --domain mysite.com --buy-domain --max-price 15.00 --allow-email
env-orchestrator revoke-oneshot my-site
```

### 4. Prompt your coding agent to build, buy the domain, and deploy live

Tell your agent: **"Build and deploy `my-site` live on `mysite.com`."**

The agent uses the global MCP tools automatically—wiring your site directly to `https://mysite.com` (not leaving it on `*.pages.dev`):

| Global MCP Tool | Behavior |
| --- | --- |
| `plan_oneshot(description?, connectors?, preset?, slug?)` | Decides architecture, required OAuth connectors, blockers, and session grant status upfront |
| `quote_domain(domain, registrar?, max_domain_cents?, mode?)` | Checks live availability and exact 1-year registration/renewal pricing against your custom price cap; no purchase |
| `deploy_live_site(slug, directory, domain?, forward_email_to?)` | **One-call live launch:** creates the Cloudflare Pages project, uploads the built output (no Wrangler; skips `.env*`/secrets), **purchases the upfront-approved domain within your price cap** (once, never retried blindly), attaches the custom domain + missing proxied CNAME DNS + optional email routing, and verifies live HTTPS at `https://<domain>` |
| `global_status()` | Shows connected OAuth providers, enrolled `_global` credential slots (names only), ICANN contact, and active sessions |
| `list_projects()` | Lists registered projects and active one-shot sessions |
| `check_oneshot_session(slug)` | Checks whether an active upfront deploy grant exists for `slug` |
| `bootstrap_pages_site(slug, directory, ...)` | Uploads a build to Cloudflare Pages only (without attaching a custom domain) |
| `attach_custom_domain(slug, domain, forward_email_to?)` | Purchases (if upfront-approved within price cap) and wires a custom domain + DNS + optional email to an existing Pages project |

## What works today

| Capability | Status |
| --- | --- |
| One-shot webapp architecture planner & blocker resolver (`oneshot` CLI + `plan_oneshot` MCP) | Implemented |
| Workspace-wide global MCP server (`serve --global`) with upfront time-bounded session grants | Implemented |
| Direct Cloudflare Pages project creation, Direct Upload, upfront-capped domain purchase & custom-domain wiring | Implemented; mock-tested |
| Local browser OAuth 2.1 (PKCE/DCR), GitHub Device Flow, `_global` shared profile, Cloudflare token auto-minting | Implemented; mock-tested |
| Autonomous custom-domain email (Cloudflare Email Routing, DMARC, Resend DKIM, Gmail Send-As) | Implemented; mock-tested |
| Project-scoped MCP server (stdio) | Implemented |
| Multi-project FastAPI MCP gateway (loopback Streamable HTTP) | Implemented; authenticated protocol tests |
| Downstream hosted MCP connectivity | Stripe, GitHub, Supabase, Vercel, Cloudflare; fixed profiles |
| Porkbun and Cloudflare Registrar quotes, approved purchase, status | Implemented; mock-tested, sandbox/live paths; no DNS mutation |
| Pilot onboarding, bulk dotenv import and readiness tool | Implemented; owner-reviewed private policies |
| Infisical US Cloud source via Universal Auth | Implemented; exact single-secret read; mock-tested |
| Stripe sandbox webhook → Pages preview signing secret | Implemented; fixed route/events, mock-tested |
| Cloudflare Pages Git preview rebuild and verification | Implemented; existing matching preview; mock-tested |
| Stripe sandbox product → price → preview variable | Implemented; mock-tested, not live-verified |
| Owner-enrolled project and environment allowlists | Implemented |
| AES-256-GCM encrypted SQLite vault, macOS Keychain master key | Implemented |
| Dry-run metadata inventory and missing-only reconciliation | Implemented |
| Automatically generate declared private secrets | Implemented |
| Bounded agent-requested APP_*_SECRET names | Implemented; owner namespace grant |
| One-call cross-platform ensure_environment | Implemented; preflights all targets and auto-resolves approved downstream exports |
| Git-ignored local dotenv import and append | Implemented; owner-only file tests |
| Supabase Edge Functions secret destination | Implemented; non-atomic opt-in; mock-tested |
| Vercel direct REST integration | Implemented; mocked tests, not live-verified |
| Audit events without credential values | Implemented |
| Supabase → Vercel credential resolution | Implemented; mocked tests, not live-verified |
| Repository-aware static variable discovery | Implemented; local checkout only |
| Guarded Vercel project creation and verification | Implemented; mocked tests, not live-verified |
| GitHub Actions environment secrets (libsodium sealed box) | Implemented; non-atomic API opt-in; mock-tested |
| Cloudflare Workers secret bindings | Implemented; isolated Worker/release opt-in; mock-tested |
| Cloudflare Pages preview variables and secrets | Implemented; narrow preview-only PATCH; mock-tested |
| Multi-destination orchestration | Implemented; mock-tested |
| Vercel preview deployment, receipt, health verification | Implemented; existing linked project; mock-tested |
| Token-authenticated local dashboard | Implemented; local HTTP auth/inventory tests |
| Names-only onboarding drafts, additive policy updates, Codex config | Implemented |
| Owner-approved production launch (Pages/Vercel, DNS, Stripe live webhook, HTTPS) | Implemented; mock-tested, requires linked project and exact commit |
| Database schema provisioning, credential rotation, exact drift detection, remote orchestration hosting | Out of scope |

## Architecture

```mermaid
flowchart TD
    A[AI coding agent] -->|MCP stdio or local HTTP| B[Project-scoped orchestrator]
    B --> Q[Policy-bound downstream MCP client]
    Q --> R[Official hosted provider MCP servers]
    Q --> E
    B --> C[Owner-enrolled policy]
    B --> D[Reconciliation engine]
    B --> J[Names-only repository discovery]
    B --> K[One-shot provisioning ledger]
    K --> G
    D --> E[Encrypted SQLite vault]
    E --- F[macOS Keychain]
    D -->|Resolve approved keys| I[Supabase Management API]
    D -->|HTTPS provider API| G[Vercel]
    D -->|Sealed box| L[GitHub environment secrets]
    D -->|Secret binding| M[Cloudflare Workers]
    D -->|Preview config| P[Cloudflare Pages]
    D -->|Custom secrets| S[Supabase Edge Functions]
    D -->|Missing-only append or approved import| U[Local dotenv]
    D --> H[Sanitized audit log]
    B --> N[Preview deployment and verification]
    N --> G
    O[Local dashboard] --> H
    O --> C
```

No provider CLI is required. Discovery uses local Git metadata only. One-time owner enrollment is deliberate; all normal
planning and synchronization happen through the MCP server.

## Domain registration

Give agents the choice of Porkbun or Cloudflare with one reusable manifest.
`quote_domains` compares the enrolled candidates, `register_domain` executes
the exact short-lived local-owner-approved registration, and `domain_status`
checks the receipt. `orchestrate_launch_preview` composes a verified preview
and a separately approved domain purchase. It does not itself attach the domain or publish production. See [Registrar setup and safeguards](docs/domains.md).
Use the separately approved production workflow below for the public launch.

## One-call production launch

`plan_launch()` inspects the exact reviewed production commit, credentials and
names-only inventory. After local owner approval, `launch_production()`
resumes a policy-bound workflow that registers the domain if needed,
generates/resolves production credentials (including a new live Stripe signing
secret), builds the application, attaches the hostname, configures DNS and
verifies public HTTPS. No provider CLI is required. See [production launch
setup, both registrar routes and limits](docs/production-launch.md).

## One-call cross-platform environment setup

Ask an agent to call `ensure_environment("preview", ["APP_SESSION_SECRET",
"NEXT_PUBLIC_SUPABASE_URL"])`. With the project enrolled, it can generate
new app-owned secrets in an owner-approved bounded namespace, resolve known
provider values, import an exact existing local dotenv value, or materialize
an approved downstream Stripe export, then distribute them to every enrolled
destination. No manual copying, provider CLI, or model-visible values.

Use [the autonomous environment guide](docs/autonomous-environment.md) and
[example manifest](examples/autonomous-env.json) for local, Vercel, GitHub,
Cloudflare Workers/Pages and Supabase Edge Functions setup. All writes are
limited to enrolled development/preview resources; an unknown source or
destination blocks the affected variable rather than guessing a value.

## Local shared MCP gateway

Run one local FastAPI server for all registered projects. Each authenticated
project endpoint provides existing orchestration tools plus named downstream
MCP workflows. The first write-capable workflow uses Stripe test-mode product
and price creation, stores receipts in the vault and optionally reconciles
the exported price ID across preview destinations. Other profiles provide
limited discovery/read operations until more safe workflow adapters are added.

See [local gateway setup and provider matrix](docs/local-gateway.md) and
[example policy](examples/downstream-stripe.json). Provider-side credentials
are enrolled once by the owner; the gateway itself does not run or schedule
agents, and must remain running on the same machine as the MCP client.

## Existing-project pilot

Use the [pilot onboarding guide](docs/pilot.md) to turn a names-only draft into a
private reviewed policy, map supported credential sources, bulk import approved
values, and check readiness. Existing projects can be enrolled without manually
copying every environment variable. `orchestrate_preview` now runs the full
autonomous environment workflow, including required downstream exports.

## Quick start (macOS)

Python 3.11+ is required. The real keychain backend is intentionally macOS-only
in this release. Linux runs the test suite using injected ephemeral keys.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
env-orchestrator init
```

Copy `examples/project.json` to a private location outside the repository. Use
your actual Vercel project/team IDs and exact environment-variable allowlist.
Do not add any existing production credentials to a preview environment.
Register and enroll the provider credential once from a local interactive terminal:

```sh
env-orchestrator register ~/private-example-project.json
env-orchestrator enroll-token example-store
env-orchestrator enroll-value example-store preview NEXT_PUBLIC_SUPABASE_URL
```

Secret values are requested via hidden input and never passed as command-line
arguments. Register once per project. The registered policy is copied into the
owner-only state directory; editing the original example does not grant access.

For an existing local checkout, generate a names-only draft instead of typing a
manifest from scratch. The draft has **no write permissions**, no credential
values, and deliberately invalid placeholders if actual project IDs are omitted.

```sh
env-orchestrator draft /absolute/path/to/checkout example-store > ~/private-example-project.json
```

Review the draft, fill exact provider identifiers and source classifications,
and explicitly allow only the non-production environments you intend to modify.
Static discovery is incomplete; independently review required variables.
Use `env-orchestrator amend ~/private-example-project.json` for owner-approved
additive updates to an existing registration (e.g. adding a new variable or
destination). It requires local interactive confirmation and cannot redirect
existing resource or credential coordinates. Restart that MCP server afterward.

### Connect a coding agent

Use the absolute executable path from your install. For a standard stdio MCP
configuration the example in `examples/mcp-config.json` is:

```json
{
  "mcpServers": {
    "env-example-store": {
      "command": "/absolute/path/.venv/bin/env-orchestrator",
      "args": ["serve", "example-store"]
    }
  }
}
```

Configure a separate server entry per project. For Codex, generate the
TOML configuration with `env-orchestrator mcp-config example-store` and paste
it into your local Codex MCP configuration file. The dashboard can also copy
the generated configuration. Clients using a different configuration format
should register the same command and arguments. The project
cannot be switched by a tool call. Agent tools:

| Tool | Behavior |
| --- | --- |
| `plan_oneshot(description?, connectors?, preset?)` | Decide architecture, required OAuth connectors, and every remaining blocker upfront |
| `project_status` | Project metadata and approved variable names |
| `discover_environment()` | Discover static names in an enrolled local repository |
| `plan_provision()` | Read-only check of exact preapproved project name |
| `provision_project()` | Create a bare project once and verify its immutable ID |
| `plan_environment(environment, destination="vercel")` | Remote metadata and local availability; no writes |
| `sync_environment(environment, destination="vercel")` | Create missing approved variables at one destination |
| `plan_all(environment)` | Plan across all declared destinations |
| `sync_all(environment)` | Resolve and synchronize missing variables across approved destinations |
| `plan_requested_variables(environment, names?)` | Preflight selected names (or all) without changes |
| `ensure_environment(environment, names?)` | Materialize approved sources, bounded generated names, and required downstream exports; distribute to all enrolled targets |
| `plan_deployment()` | Verify existing linked project and enrolled preview branch |
| `deploy_preview()` | Request preview build once per resolved commit, after environment checks |
| `verify_deployment()` | Poll recorded deployment; optional safe HTTP health check |
| `orchestrate_preview()` | Preflight, reconcile, deploy, and report/poll the receipt |
| `setup_domain_email(domain, forward_to, ...)` | Configure Cloudflare Email Routing, DMARC, Resend DKIM, and optional Gmail Send-As |

Ask your coding agent: **Inspect the preview environment, reconcile any missing
variables and report what is still blocked.** A local value enrolled for another
project or environment is never used as a fallback.

### New projects and repository discovery

For a new Vercel project use `examples/provision-project.json`. Instead of
an existing `project_id`, enroll an exact team ID, a project name, and
`allow_create: true`. Use a Vercel token authorized to create a project in that
team. The agent can call `plan_provision`, `provision_project`, then
`plan_environment("preview")` and `sync_environment("preview")`. The provider
ID is recorded locally after creation and verified against the enrolled team
and name before it can receive variables. No Git integration, deployment,
database creation or plan upgrade is performed.

A preexisting name is never automatically adopted. A persistent SQLite claim
prevents repeated or concurrent create calls for the same enrolled project.
After a timeout or interrupted creation with no recorded provider ID, an owner
must inspect the Vercel dashboard and reconcile the outcome manually. If the
ID is known but verification fails, another call retries verification only.
For manual recovery, register a fresh slug with the independently verified
existing Vercel ID; re-enroll credentials for that slug if needed.

Set the optional `repository_root` to the canonical absolute path of a local
Git checkout matching the enrolled GitHub repository. `discover_environment`
then scans tracked source files and names-only dotenv examples for simple
static environment references. Real dotenv files are excluded; symlinks,
oversized files and nonregular files are skipped. It does not return source
lines or values. Dynamic references and unsupported languages/frameworks may
be missed, so discovery is advisory, not a proof of completeness. It never
extends the variable allowlist by itself. Unknown variables need an owner-enrolled
policy amendment, except new generated app-secret names that match an explicitly
enrolled namespace grant.

### Cross-platform example: Supabase → Vercel

Use `examples/supabase-vercel.json` to register separate hosted Supabase project
refs for development, preview and production. Then enroll a scoped Supabase
management token in addition to the Vercel credential:

```sh
env-orchestrator register ~/private-marketplace-project.json
env-orchestrator enroll-token example-marketplace --provider vercel
env-orchestrator enroll-token example-marketplace --provider supabase
```

No manual copying of individual Supabase API keys is necessary. The three
source types are `supabase_url`, `supabase_publishable` and `supabase_secret`.
URL resolution constructs the default hosted URL from the enrolled project ref.
By default, key resolution lists only key metadata, matches exactly one modern
key of the required type, then requests only that specific key. If more than
one key matches, specify a non-secret `source_key_ids` mapping in the manifest
(e.g. `{"preview": "your-chosen-key-id"}`). Missing, ambiguous or unexpected key
types are blocked, not guessed. A provider access token needs only permissions
to read the selected API keys and their values. See the [Supabase Management API
reference](https://supabase.com/docs/reference/api/v1-get-project-api-key).

```mermaid
sequenceDiagram
    participant A as AI coding agent
    participant M as MCP orchestrator
    participant S as Supabase
    participant V as Encrypted vault
    participant T as Vercel
    A->>M: sync_environment("preview")
    M->>T: Read environment metadata
    M->>S: Resolve exact approved project key
    M->>V: Store encrypted credential
    M->>T: Create missing variable
    M->>T: Re-check metadata
    M-->>A: Sanitized status and variable names only
```

## Multi-provider setup

See [examples/multi-provider.json](examples/multi-provider.json) for a complete
example. The same locally encrypted source value can be reused across its
declared destinations **within one project and environment only**. Each
variable has optional `destinations` (defaults to `["vercel"]`). A GitHub-,
Cloudflare Workers-, Pages-, Supabase Edge-, or local-only project may omit the Vercel section entirely.

Enroll narrowly scoped API tokens using the owner terminal:

```sh
env-orchestrator enroll-token example-app --provider vercel
env-orchestrator enroll-token example-app --provider supabase
env-orchestrator enroll-token example-app --provider github
env-orchestrator enroll-token example-app --provider cloudflare
```

**GitHub:** use a fine-grained token limited to the enrolled repository, with
Environments read/write for environment secrets and Contents read if deployment
is enabled. Create the isolated GitHub environment beforehand and confirm it is
not used by production jobs. GitHub receives a libsodium sealed box encrypted
to its environment public key. Existing names are not intentionally updated.
A secret stored here is not automatically exported into workflow environment
variables; your workflow must reference the corresponding `secrets.NAME`.
GitHub's PUT endpoint is inherently create-or-update, so explicitly enroll
`allow_nonatomic_create: true` only if you accept the external-writer race.
A 204 update response is recorded as an uncertain outcome. Do not run other
secret writers concurrently.

**Cloudflare:** use a token scoped to the exact account/isolated non-production
Worker. The Worker must already exist. The adapter stores private
`secret_text` bindings only; it checks all binding names, including nonsecret
collisions, using the script settings inventory (currently a documented legacy
endpoint) and secrets list. The secret PUT can create/release a Worker version
and can update an existing secret. Both `allow_nonatomic_create` and
`allow_worker_release` must be explicitly true; never enroll a live Worker.
If the legacy settings API stops working, the adapter refuses to write.

For these non-atomic destinations, a persistent per-target/per-variable claim prevents
repeated local operations, and existing names are skipped. It is not an
atomic remote compare-and-set: external systems can still race between
inspection and the write. An uncertain or missing previously claimed value
requires owner review; the orchestrator will not silently retry a PUT.
No API exists here to retrieve the original remote secret.

References: [GitHub Actions secrets REST API](https://docs.github.com/en/rest/actions/secrets)
and [Cloudflare Worker secrets API](https://developers.cloudflare.com/api/workers/secrets/methods/update/).

### Cloudflare Pages projects

Pages is a separate destination from standalone Workers. Use
`examples/cloudflare-pages.json` or generate a read-only draft from a tracked
local checkout (including `.dev.vars.example`):

```sh
env-orchestrator draft /absolute/path/to/store example-store --destination cloudflare_pages > ~/private-pages.json
```

Replace the placeholders with an existing Pages account/project and review
every variable; set the two Pages opt-ins and `auto_create: ["preview"]`
only when ready. Enroll a narrowly scoped Pages Write token using
`env-orchestrator enroll-token example-store --provider cloudflare_pages`.
The adapter inventories only the preview configuration, detects existing names
and known binding collisions, and sends a narrow PATCH containing just one
missing preview variable. Public variables use `plain_text` and secrets use
`secret_text`; it never sends production configuration or deletion keys.
A Stripe live-mode secret key is rejected in preview. Other test/live
credentials still require correct owner enrollment. Preview variables become
available on appropriate subsequent deployments. Cloudflare Pages deployments
start through the project's existing Git integration. With a separately enrolled
preview deployment policy, the orchestrator can retry a verified existing preview
for the exact current commit and check build readiness. It does not bootstrap
the first preview. For builds performed externally,
build-time variables may also need a separately enrolled CI destination.

Like the other non-atomic providers, PATCH can overwrite an existing name if
an external writer races the inventory check; explicit owner consent and
exclusive management are required. [Pages update API](https://developers.cloudflare.com/api/pages/methods/edit/).

### Autonomous preview deployment

Enroll `deployment.branch` and `allow_preview: true` in an **existing
team-owned Vercel project with a matching GitHub link and an existing verified
production deployment**. A first Vercel deployment would be production even
when preview is requested, so this workflow deliberately blocks it. The branch
must differ from the project's production branch. The orchestrator uses GitHub
to resolve that branch, passes the commit to Vercel and checks the returned
deployment identity, target and commit. A durable receipt deduplicates local
requests for the same commit.

In your coding agent, say: **Call orchestrate_preview and report the status.
If a build is in progress, call verify_deployment until terminal. Do not use
provider CLIs or reveal credentials.**

All declared preview destinations must be present (values remain unverified).
A build reported READY is provider build readiness, not an application-level
guarantee. An optional owner-enrolled `health_path` makes a credentialless
GET request to the verified deployment's `*.vercel.app` host, with redirects
disabled; only HTTP status is returned. Protected previews may return 401/403.
This is not a production promotion, Git integration setup, deployment rollback,
or general arbitrary command runner. New project bootstrap remains an owner
operation. [Vercel first-deployment behavior](https://vercel.com/docs/deployments/environments).

## Local management dashboard

```sh
env-orchestrator dashboard
```

Open the authenticated localhost URL printed by the command. The dashboard
binds only to `127.0.0.1` and uses a short-lived process capability in the URL
fragment; the token is removed from the browser location and sent in an
`Authorization` header (with strict `Host`/`Origin` enforcement).

From the dashboard you can:
- **Plan a one-shot webapp:** describe your project, view the recommended architecture and remaining blockers, launch 1-click **Browser OAuth** into `_global`, and approve or revoke time-bounded upfront one-shot deploy sessions.
- **Manage `_global` account profile:** connect OAuth providers, enroll shared API tokens, save your global ICANN registrant contact, and copy the permanent `serve --global` MCP config.
- **Inspect projects & approvals:** view registered projects, declared variables, credential enrollment, live registrar quotes/approvals, operation receipts, audit logs, and per-project Codex MCP config.

Secrets flow directly into the encrypted Keychain-backed vault and are never decrypted back to the browser or returned to agents.

## Offline demo

Run an actual MCP-tool invocation backed by mock HTTP providers and an ephemeral
vault. It requires no provider account, token, Keychain or network access.

```sh
python -m env_orchestrator.demo
```

## Safety boundaries

* Only owner-enrolled project IDs, team IDs, environment and names can be used.
* Generic tools cannot write production. The separate immutable-commit launch grant
  authorizes only missing production configuration, one deployment, exact domain
  attachment and DNS creation, plus optional narrowly scoped fresh Porkbun default
  parking/NS changes. There are no general delete, overwrite, rotation, arbitrary
  provider request or promotion tools. GitHub and Cloudflare
  use upsert-capable endpoints with explicit owner opt-in and missing-only
  intent; external-writer races cannot be ruled out. Existing variables are
  **present, unverified**, not claimed equal.
* Branch/custom-scoped or ambiguous variables are conservatively blocked.
* Private preview variables use Vercel's sensitive type; development uses
  encrypted Config because sensitive values are not supported there.
* Supabase project refs are independently configured by environment. The policy forbids reusing an explicitly declared production ref for any writable environment. Owner enrollment still needs to correctly identify which resources are production.
* A source credential is resolved only for a missing, pre-authorized variable; the dry run never reveals keys, and the API is never queried for all decrypted keys.
* Values are encrypted with authenticated AES-GCM and bound to project,
  environment and name. A missing Keychain key fails closed. Private state
  defaults to `~/.env-orchestrator/` and is never a repository artifact.
* A failed or timed-out environment-variable creation is not blindly retried.
  Re-plan first. Project creation has a persistent one-shot ledger; ambiguous
  creation requires owner review.
* Provider errors and output are reduced to safe metadata; audit events store
  names and actions, never values.
* This is **not** a security sandbox: an agent with unrestricted shell access
  under the same OS identity may bypass these application-level safeguards.
  For stronger isolation, use a dedicated OS account and restricted process
  access. Use narrowly scoped provider credentials, and do not expose the MCP
  to untrusted clients. Keychain access and backups are your responsibility.

## Development

```sh
pip install -e .
python -m unittest discover -s tests -v
```

Tests use mock HTTP transports, synthetic credentials and ephemeral keys. They
verify project/environment isolation, production denial, encryption at rest,
redaction, repeat synchronization, and the MCP tool surface. No live API calls
or actual secrets are necessary.

## Next steps

* Live sandbox verification with deliberately scoped provider accounts.
* More credential source adapters, including email/push/shipping services; use the optional Infisical source or bulk import until then.
* Additional credential sources, rotation and explicit recovery/owner revocation.
* Supabase project provisioning, Git linking, first production deployment and
  broader deployment targets only under separately designed approval/budget rules.
* Linux secret-store support, stronger process isolation and remote hosting.
* More framework-aware discovery and comprehensive app-level deployment tests.

## License

MIT.
