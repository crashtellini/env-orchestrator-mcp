# Env Orchestrator MCP

**Local-first environment infrastructure for autonomous coding agents.**

Manage environment-variable dependencies with a project-scoped MCP server. It
uses provider APIs directly, fills missing variables in pre-authorized
environments, and never exposes their values as MCP outputs.

## What works today

| Capability | Status |
| --- | --- |
| Project-scoped MCP server (stdio) | Implemented |
| Owner-enrolled project and environment allowlists | Implemented |
| AES-256-GCM encrypted SQLite vault, macOS Keychain master key | Implemented |
| Dry-run metadata inventory and create-only reconciliation | Implemented |
| Automatically generate declared private secrets | Implemented |
| Vercel direct REST integration | Implemented; mocked tests, not live-verified |
| Audit events without credential values | Implemented |
| Supabase → Vercel credential resolution | Implemented; mocked tests, not live-verified |
| GitHub / Cloudflare and additional destinations | Roadmap |
| Rotation, exact drift detection, dashboard, remote hosting | Roadmap |

## Architecture

```mermaid
flowchart TD
    A[AI coding agent] -->|MCP stdio| B[Project-scoped orchestrator]
    B --> C[Owner-enrolled policy]
    B --> D[Reconciliation engine]
    D --> E[Encrypted SQLite vault]
    E --- F[macOS Keychain]
    D -->|Resolve approved keys| I[Supabase Management API]
    D -->|HTTPS provider API| G[Vercel]
    D --> H[Sanitized audit log]
```

No Vercel CLI is required. One-time owner enrollment is deliberate; all normal
planning and synchronization happen through the MCP server.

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

Configure a separate server entry per project; clients that use a different
configuration format should register the same command and arguments. The project
cannot be switched by a tool call. Agent tools:

| Tool | Behavior |
| --- | --- |
| `project_status` | Project metadata and approved variable names |
| `plan_environment(environment)` | Remote metadata and local availability; no writes |
| `sync_environment(environment)` | Create missing approved variables through the API; generate declared secrets if necessary |

Ask your coding agent: **Inspect the preview environment, reconcile any missing
variables and report what is still blocked.** A local value enrolled for another
project or environment is never used as a fallback.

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

## Offline demo

Run an actual MCP-tool invocation backed by mock HTTP providers and an ephemeral
vault. It requires no provider account, token, Keychain or network access.

```sh
python -m env_orchestrator.demo
```

## Safety boundaries

* Only owner-enrolled project IDs, team IDs, environment and names can be used.
* Production is read-only. No delete, upsert, overwrite, rotation or arbitrary
  provider requests are exposed. Existing variables are **present, unverified**;
  their values may differ. The orchestrator does not claim equality.
* Branch/custom-scoped or ambiguous variables are conservatively blocked.
* Private preview variables use Vercel's sensitive type; development uses
  encrypted Config because sensitive values are not supported there.
* Supabase project refs are independently configured by environment. The policy forbids reusing an explicitly declared production ref for any writable environment. Owner enrollment still needs to correctly identify which resources are production.
* A source credential is resolved only for a missing, pre-authorized variable; the dry run never reveals keys, and the API is never queried for all decrypted keys.
* Values are encrypted with authenticated AES-GCM and bound to project,
  environment and name. A missing Keychain key fails closed. Private state
  defaults to `~/.env-orchestrator/` and is never a repository artifact.
* A failed or timed-out creation is not blindly retried. Re-plan first.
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

## Roadmap

1. Add GitHub Actions and Cloudflare Workers destinations; optionally provision Supabase projects under explicit budget and account policies.
2. Add immutable receipts for managed secret versions and explicit rotation.
3. Add safe dependency discovery from names-only application manifests.
4. Add an owner enrollment dashboard and narrowly scoped remote execution.
5. Integrate deployment verification and recovery workflows.

## License

MIT.
