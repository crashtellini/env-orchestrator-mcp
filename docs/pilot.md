# Enroll an existing project (v0.7 pilot)

The goal is a one-time owner setup, followed by normal agent calls over MCP. No
provider CLI is needed. This release is **preview/development only**, network-free
tested, not independently audited or live-account verified. Use isolated
sandbox resources and narrowly scoped provider credentials.

## 1. Prepare a private preview policy

Install on macOS with Python 3.11+, then initialize the vault once:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
env-orchestrator init
umask 077
```

If you already have a names-only draft from a previous version, skip the
`draft` command. Otherwise generate one from your real local checkout:

```sh
env-orchestrator draft /path/to/my-app my-app > ~/my-app.draft.json
```

For an existing Vercel app with a separate Supabase preview project:

```sh
env-orchestrator prepare-pilot ~/my-app.draft.json /path/to/my-app \
  --project-id YOUR_VERCEL_PROJECT_ID --team-id YOUR_VERCEL_TEAM_ID \
  --supabase-preview-ref YOUR_ISOLATED_SUPABASE_REF \
  --preview-branch staging --generated CRON_SECRET \
  --local-file .env.preview.local --generated-prefix APP_ \
  --allow-preview-writes > ~/my-app.preview.json
```

Every flag is optional except the checkout and exact destination identifiers.
The example assumes these names and the local filename are actually appropriate.
Omit unmatched generated names, branches, and providers. If you want a read-only
policy, omit the preview branch, generated namespace and write grant.
The command verifies the checkout's Git origin, maps exact modern Supabase
variable names to provider sources, and requires interactive owner confirmation
before creating an enabled policy. It only emits JSON, not provider operations.
Review the resulting private file before registration.

For Cloudflare Pages, the draft must use `--destination cloudflare_pages`.
Supply the existing Pages account/project instead of Vercel IDs:

```sh
env-orchestrator prepare-pilot ~/my-store.draft.json /path/to/my-store \
  --pages-account YOUR_ACCOUNT_ID --pages-project YOUR_PAGES_PROJECT \
  --preview-branch staging --local-file .dev.vars.preview \
  --stripe-catalog ~/approved-test-catalog.json \
  --stripe-webhook-path /api/webhook --stripe-event checkout.session.completed \
  --allow-preview-writes > ~/my-store.preview.json
```

Use the real branch and webhook route, not the examples. The owner-supplied
[Stripe catalog format](../examples/stripe-catalog.json) includes exact test
amounts in minor currency units and existing allowlisted export names. The
command groups exact matching product names and creates one fixed action per
price. No prices, fulfillment details, or event subscriptions are guessed.
Omit the Stripe options if not ready to enroll test-mode billing actions.
Pages preview rebuild requires a Git-integrated project and a previously
created preview for the exact current commit; the first preview comes from
the existing Git integration. It does not deploy direct-upload projects.
The Pages adapter retries a verified existing preview; it cannot promote,
delete, or retry a production deployment. A provider-reported ready build
is not proof of application correctness.

## 2. Enroll credentials once per project

```sh
env-orchestrator register ~/my-app.preview.json
env-orchestrator enroll-token my-app --provider vercel
env-orchestrator enroll-token my-app --provider supabase
env-orchestrator enroll-token my-app --provider github
```

For Pages use `--provider cloudflare_pages` instead of Vercel. Enroll GitHub
read access to the exact linked repository for branch verification. For the
Stripe workflow use `env-orchestrator enroll-mcp-token my-store --provider stripe`
with a restricted test-mode key with permissions for the required operations.
Sandbox webhook creation uses Stripe REST internally (not a provider CLI),
only for a validated Pages preview branch alias. It verifies the branch is not
production, checks that the endpoint does not already exist, subscribes to
the exact approved event set, and stores the one-time signing secret in the
vault. It does not send a test event or verify your checkout logic. It may be
created before the preview route is deployed; Stripe delivery will not work
until that route is available.

## 3. Avoid per-variable enrollment

If you have a trustworthy, **non-production**, owner-only, Git-ignored dotenv
in the exact enrolled checkout, import all declared vault-sourced values in
one operation. Use chmod 600; the tool refuses tracked, symlinked, ambiguous,
interpolated or unsafe files. It parses values without shell evaluation,
supports quoted JSON and multiline material for vault enrollment, and skips
unknown names, generated or provider-sourced variables and already enrolled
values. It never prints the values.

```sh
env-orchestrator import-dotenv my-app preview
env-orchestrator import-dotenv my-app preview --apply
```

If you use Infisical US Cloud, optionally specify
`--infisical-project UUID --infisical-environment staging` and repeat
`--infisical-name EXACT_VARIABLE_NAME` during setup. For nested paths review
and edit the private manifest before registration. Enroll a project-restricted
read-only machine identity once using
`env-orchestrator enroll-infisical my-app`. Universal Auth logs in
automatically as required. Each resolution reads exactly one approved secret
at the fixed folder/environment, with imports and reference expansion
disabled. Values are cached in the encrypted local vault; rotation and
self-hosted/EU Infisical endpoints are not supported yet.
See [Infisical's API reference](https://infisical.com/docs/api-reference/endpoints/secrets/read).

Ordinary config values or provider keys not present in the approved source
must still be enrolled by the owner once. Never enroll live Stripe credentials
or production database credentials into previews.

## 4. Connect your agents

```sh
env-orchestrator doctor my-app preview
env-orchestrator mcp-config my-app
```

For the shared HTTP server, use the existing
[local gateway guide](local-gateway.md). Keep each project in a separate
authenticated endpoint. From the agent, call:

1. `environment_readiness("preview")` for enrollment and destination
   inventory. The local doctor output alone is not a live readiness guarantee.
2. `ensure_environment("preview")` for approved source resolution, downstream
   actions and missing-only sync.
3. `orchestrate_preview()` to run the same environment workflow and trigger a
   verified preview build/rebuild (or return `awaiting_git_preview` for Pages).
4. `verify_deployment()` until the provider reports a terminal state.

Do not print provider responses or secrets. Stop on owner review required,
unverified identity, missing credentials, or unknown variable names. Do not
ask an agent to amend its own permissions. All tokens/real manifests belong
in the private local state, not a public Git repository.

## Known limitations

Provider calls are mock-tested, not verified with actual accounts. Pages and
GitHub secret endpoints can race concurrent external writers; remote
multi-destination writes are not transactional. Stripe webhook duplicates
can still occur if an external writer creates an endpoint after inventory.
The Pages production-branch setting must not be changed concurrently with
preview rebuild or webhook registration. No secret rotation or production
mutations are implemented. The local server is not an agent scheduler or a
remote hosting service. A scoped operator can inspect failures and perform
manual recovery, but don't replay uncertain provider mutations.
