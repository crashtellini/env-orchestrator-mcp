"""Local owner enrollment and stdio MCP entry point; no CLI needed for normal agent operations."""
import argparse
import getpass
import json
import os
from pathlib import Path
import sys
import secrets
from .policy import load_manifest, PROJECT, valid_env, PolicyError
from .vault import Vault, VaultError, private_dir, check_private_file, mac_keychain_key
from .server import build_server
from .onboarding import draft, write_amendment, codex_config
from .dashboard import run_dashboard
from .local_gateway import serve as serve_gateway, config as gateway_config
from .downstream import validate_token, PROFILES
from .reconcile import effective_variables
from .pilot import prepare_pilot, bulk_import, local_readiness
from .providers import reject_live_stripe, ProviderError, validate_runtime_value, validate_bearer_token
from .registrar import DomainWorkflow, credential_names, validate_credentials
from .launch import ProductionLaunch, credential_spec, validate_launch_credential, VALUE_ENV, CREDENTIAL_ENV
from .oauth import connect_provider

def prompt_secret(label: str) -> str:
    if not sys.stdin.isatty():
        raise VaultError("Credential enrollment requires a local interactive terminal")
    return getpass.getpass(label)

def owner_input(label):
    print(label, end="", file=sys.stderr, flush=True)
    return input()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path.home()/".env-orchestrator")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    d = sub.add_parser("draft")
    d.add_argument("repository_root", type=Path)
    d.add_argument("slug")
    d.add_argument("--project-id")
    d.add_argument("--team-id")
    d.add_argument("--destination", choices=["vercel", "cloudflare_pages"], default="vercel")
    d.add_argument("--pages-account")
    d.add_argument("--pages-project")
    pilot = sub.add_parser("prepare-pilot", help="Resolve a read-only draft into an owner reviewable preview policy")
    pilot.add_argument("manifest", type=Path)
    pilot.add_argument("repository_root", type=Path)
    pilot.add_argument("--project-id")
    pilot.add_argument("--team-id")
    pilot.add_argument("--pages-account")
    pilot.add_argument("--pages-project")
    pilot.add_argument("--supabase-preview-ref")
    pilot.add_argument("--preview-branch")
    pilot.add_argument("--local-file")
    pilot.add_argument("--generated", action="append", default=[])
    pilot.add_argument("--infisical-project")
    pilot.add_argument("--infisical-environment")
    pilot.add_argument("--infisical-name", action="append", default=[])
    pilot.add_argument("--stripe-catalog", type=Path)
    pilot.add_argument("--stripe-webhook-path")
    pilot.add_argument("--stripe-event", action="append", default=[])
    pilot.add_argument("--generated-prefix")
    pilot.add_argument("--generated-limit", type=int, default=8)
    pilot.add_argument("--allow-preview-writes", action="store_true")
    for cmd in ("doctor", "import-dotenv"):
        check = sub.add_parser(cmd)
        check.add_argument("project")
        check.add_argument("environment", choices=["development", "preview"])
        if cmd == "import-dotenv":
            check.add_argument("--apply", action="store_true")
    dash = sub.add_parser("dashboard")
    dash.add_argument("--port", type=int, default=8765)
    http = sub.add_parser("serve-http")
    http.add_argument("--port", type=int, default=8766)
    amendment = sub.add_parser("amend")
    amendment.add_argument("manifest", type=Path)
    enroll = sub.add_parser("register")
    enroll.add_argument("manifest", type=Path)
    for cmd in ("enroll-token", "enroll-value", "serve", "mcp-config", "enroll-mcp-token", "gateway-token", "gateway-config", "recover-generated-value", "enroll-infisical"):
        p = sub.add_parser(cmd)
        p.add_argument("project")
        if cmd == "enroll-token":
            p.add_argument("--provider", choices=["vercel", "supabase", "github", "cloudflare", "cloudflare_pages", "supabase_edge"], default="vercel")
        if cmd == "enroll-mcp-token":
            p.add_argument("--provider", choices=sorted(PROFILES), required=True)
        if cmd == "gateway-config":
            p.add_argument("--port", type=int, default=8766)
        if cmd in {"enroll-value", "recover-generated-value"}:
            p.add_argument("environment")
            p.add_argument("name")
    registrar = sub.add_parser("enroll-registrar", help="Store a dedicated registrar credential locally")
    registrar.add_argument("project")
    registrar.add_argument("--provider", choices=["porkbun", "cloudflare"], required=True)
    approval = sub.add_parser("approve-domain", help="Locally approve one exact fresh domain quote for 10 minutes")
    approval.add_argument("project")
    approval.add_argument("registrar", choices=["porkbun", "cloudflare"])
    approval.add_argument("domain")
    launch_approval = sub.add_parser("approve-launch", help="Locally authorize one exact production Git commit and policy")
    launch_approval.add_argument("project")
    launch_value = sub.add_parser("enroll-launch-value", help="Enroll one missing production-only vault value")
    launch_value.add_argument("project")
    launch_value.add_argument("name")
    launch_credential = sub.add_parser("enroll-launch-credential", help="Enroll dedicated production management credentials")
    launch_credential.add_argument("project")
    launch_credential.add_argument("name", choices=["CLOUDFLARE_DNS_TOKEN","PORKBUN_DNS_KEYS","STRIPE_LIVE_TOKEN",
        "LAUNCH_INFISICAL_CLIENT_ID","LAUNCH_INFISICAL_CLIENT_SECRET"])
    connect = sub.add_parser("connect", help="Sign in to a provider in your browser via OAuth 2.1 (PKCE/DCR) or Device Flow")
    connect.add_argument("project")
    connect.add_argument("--provider", choices=sorted(set(PROFILES) | {"cloudflare_pages"}), required=True)
    connect.add_argument("--target", choices=["downstream", "provider"], default="downstream")
    connect.add_argument("--client-id")
    connect.add_argument("--scope")
    connect.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "draft":
            print(json.dumps(draft(args.repository_root, args.slug, args.project_id, args.team_id, destination=args.destination,
                                  pages_account=args.pages_account, pages_project=args.pages_project), indent=2))
            return
        if args.command == "prepare-pilot":
            data = json.loads(args.manifest.read_text(encoding="utf-8"))
            if args.allow_preview_writes and (not sys.stdin.isatty() or
                    owner_input("Approve preview-only write policy for the supplied isolated resources? Type the project slug: ") != data.get("slug")):
                raise PolicyError("Owner confirmation required")
            result = prepare_pilot(data, root=args.repository_root, project_id=args.project_id,
                team_id=args.team_id, pages_account=args.pages_account, pages_project=args.pages_project,
                supabase_ref=args.supabase_preview_ref, branch=args.preview_branch, local_file=args.local_file,
                generated=args.generated, infisical_project=args.infisical_project,
                infisical_environment=args.infisical_environment, infisical_names=args.infisical_name,
                allow_preview=args.allow_preview_writes,
                stripe_catalog=json.loads(args.stripe_catalog.read_text(encoding="utf-8")) if args.stripe_catalog else None,
                webhook_path=args.stripe_webhook_path, webhook_events=args.stripe_event,
                generated_prefix=args.generated_prefix, generated_limit=args.generated_limit)
            print(json.dumps(result, indent=2))
            return
        state = private_dir(args.state)
        registry = private_dir(state/"projects")
        if args.command == "init":
            Vault(state, mac_keychain_key(state, initialize=True), initialize=True)
            print("Local encrypted vault initialized.")
            return
        if args.command == "serve-http":
            serve_gateway(registry, Vault(state, mac_keychain_key(state)), args.port)
            return
        if args.command == "dashboard":
            run_dashboard(Vault(state, mac_keychain_key(state)), args.port)
            return
        if args.command == "amend":
            project = load_manifest(args.manifest)
            if not sys.stdin.isatty() or input(f"Approve additive policy for {project.slug}? Type its slug: ") != project.slug:
                raise PolicyError("Owner approval required")
            write_amendment(registry/f"{project.slug}.json", project)
            print("Policy amended. Restart the project's MCP process.")
            return
        if args.command == "register":
            project = load_manifest(args.manifest)
            # Re-serialize only validated fields before creating the target file.
            serialized = json.dumps(project.to_manifest(), indent=2)
            target = registry/f"{project.slug}.json"
            fd = os.open(target, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(serialized)
                    f.flush()
                    os.fsync(f.fileno())
            except BaseException:
                if target.exists():
                    target.unlink()
                raise
            print("Owner policy registered.")
            return
        if not PROJECT.fullmatch(args.project):
            raise PolicyError("Invalid project")
        path = registry/f"{args.project}.json"
        check_private_file(path)
        project = load_manifest(path)
        if project.slug != args.project:
            raise PolicyError("Project mismatch")
        if args.command == "mcp-config":
            print(codex_config(project, state))
            return
        if args.command == "gateway-config":
            print(gateway_config(project, args.port))
            return
        vault = Vault(state, mac_keychain_key(state))
        if args.command == "doctor":
            print(json.dumps(local_readiness(project, vault, args.environment), indent=2))
        elif args.command == "import-dotenv":
            if args.apply and (not sys.stdin.isatty() or
                    owner_input(f"Import approved missing values from the enrolled NON-PRODUCTION file for {project.slug}? Type slug: ") != project.slug):
                raise PolicyError("Owner confirmation required")
            print(json.dumps(bulk_import(project, vault, args.environment, apply=args.apply), indent=2))
        elif args.command == "gateway-token":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise VaultError("Local interactive terminal required")
            if input(f"Issue/replace local client capability for {project.slug}? Type slug: ") != project.slug:
                raise PolicyError("Owner confirmation required")
            token = secrets.token_urlsafe(32)
            vault._write(project.slug, "gateway", "ACCESS_TOKEN", token, replace=True)
            print("Local client capability (not a provider credential); copy to the client environment:")
            print(token)
        elif args.command == "enroll-launch-value":
            launch = project.launch
            variable = next((v for v in launch.variables if v.name == args.name and v.source == "vault"),None) if launch else None
            if not variable or vault.exists(project.slug,VALUE_ENV,variable.name):
                raise PolicyError("Only new enrolled production vault values can be added")
            value = prompt_secret(f"Production value for {variable.name}: ")
            validate_runtime_value(variable,value,production_launch=True)
            if not vault._write(project.slug,VALUE_ENV,variable.name,value):
                raise VaultError("Refusing existing production value")
            print("Production value securely enrolled.")
        elif args.command == "enroll-launch-credential":
            if credential_spec(project).get(args.name) != CREDENTIAL_ENV:
                raise PolicyError("Production credential not enrolled in policy")
            if args.name == "PORKBUN_DNS_KEYS":
                value = json.dumps({"api":prompt_secret("Live Porkbun DNS API key: "),
                                    "secret":prompt_secret("Live Porkbun DNS secret key: ")},separators=(",",":"))
            else:
                value = prompt_secret(f"{args.name}: ")
            validate_launch_credential(args.name,value)
            if not vault._write(project.slug,CREDENTIAL_ENV,args.name,value):
                raise VaultError("Existing launch credential cannot be replaced")
            print("Production management credential securely enrolled.")
        elif args.command == "approve-launch":
            if not project.launch or not sys.stdin.isatty() or not sys.stdout.isatty():
                raise PolicyError("Local interactive production approval required")
            def approve_launch(report):
                print(json.dumps(report,indent=2))
                print("Authorizes a real production deployment of the exact commit, missing-only live secrets and DNS, and any enrolled live Stripe webhook. Existing site visitors may be affected. Domain purchase requires separate price-specific approval. Provider hosting/build charges may apply.")
                expected = f"LAUNCH {project.launch.hostname} {project.launch.commit}"
                return owner_input(f"Type {expected} to approve: ") == expected
            print(json.dumps(ProductionLaunch(project,vault).approve(approve_launch),indent=2))
        elif args.command == "enroll-registrar":
            if not project.domain or args.provider not in project.domain.registrars:
                raise PolicyError("Registrar policy not enrolled")
            if vault.domain_registration(project.slug, project.domain.mode):
                raise PolicyError("Registration attempt already recorded; credential must remain bound")
            if args.provider == "porkbun":
                value = json.dumps({"api": prompt_secret("Porkbun API key: "),
                                    "secret": prompt_secret("Porkbun secret API key: ")})
            else:
                value = prompt_secret("Cloudflare Registrar API token: ")
            validate_credentials(project.domain, args.provider, value)
            vault._write(project.slug, "registrar", credential_names(args.provider)[0], value, replace=True)
            print("Dedicated registrar credential stored.")
        elif args.command == "approve-domain":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise PolicyError("Local interactive owner approval required")
            def confirm(quote):
                print(json.dumps(quote, indent=2))
                print("Registration is nonrefundable in live mode. Renewal pricing may change.")
                if args.registrar == "porkbun":
                    print("Review Porkbun's registration agreement, product terms, privacy/data processing and automatic renewal terms first. Account credit is used; account auto-renew settings apply.")
                    print("https://porkbun.com/legal")
                else:
                    print("Review Cloudflare Registrar terms first. Default payment method and registrant are used; auto-renew is disabled. Cloudflare cannot atomically pin the price: the charge could differ from this rechecked quote.")
                    print("https://www.cloudflare.com/domain-registration-agreement/")
                expected = f"APPROVE {quote['mode']} {args.registrar} {args.domain} {quote['registration_cents']}"
                return owner_input(f"Type {expected} to accept these terms and authorize the purchase: ") == expected
            print(json.dumps(DomainWorkflow(project, vault).approve(args.registrar, args.domain, confirm), indent=2))
        elif args.command == "connect":
            if not sys.stdin.isatty():
                raise VaultError("Browser OAuth sign-in requires a local interactive terminal")
            result = connect_provider(
                project, vault, args.provider,
                target=args.target,
                client_id=args.client_id,
                scopes=args.scope,
                open_browser=not args.no_browser,
                on_url=lambda url: print(f"Open to authorize {args.provider}: {url}", file=sys.stderr, flush=True),
                on_device_code=lambda uri, code: print(f"Open {uri} and enter code: {code}", file=sys.stderr, flush=True),
            )
            print(json.dumps(result, indent=2))
        elif args.command == "enroll-mcp-token":
            if not any(s.provider == args.provider for s in project.downstreams):
                raise PolicyError("Downstream provider not enrolled")
            token = prompt_secret(f"{args.provider} MCP credential: ")
            validate_token(args.provider, token)
            vault._write(project.slug, "downstream", args.provider, token, replace=True)
            print("Downstream MCP credential stored.")
        elif args.command == "enroll-infisical":
            if not project.infisical_project:
                raise PolicyError("No Infisical source registered")
            client_id = prompt_secret("Infisical machine identity client ID: ")
            client_secret = prompt_secret("Infisical machine identity client secret: ")
            if not client_id.strip() or not client_secret.strip():
                raise VaultError("Empty credential")
            vault._write(project.slug, "provider", "INFISICAL_CLIENT_ID", client_id, replace=True)
            vault._write(project.slug, "provider", "INFISICAL_CLIENT_SECRET", client_secret, replace=True)
            print("Infisical machine credentials stored.")
        elif args.command == "enroll-token":
            if args.provider == "vercel" and not (project.project_id or project.provision_name):
                raise PolicyError("No Vercel integration registered")
            if args.provider == "supabase_edge" and not project.supabase_edge_write:
                raise PolicyError("No Supabase Edge Functions secret grant registered")
            if args.provider == "supabase" and not project.supabase_refs:
                raise PolicyError("No Supabase integration registered")
            if args.provider == "github" and not (project.github_environments or project.deploy_branch or project.launch):
                raise PolicyError("No GitHub integration registered")
            if args.provider == "cloudflare" and not project.cloudflare_workers:
                raise PolicyError("No Cloudflare integration registered")
            if args.provider == "cloudflare_pages" and not project.pages_project:
                raise PolicyError("No Cloudflare Pages integration registered")
            token = prompt_secret(f"{args.provider} management token: ")
            validate_bearer_token(token)
            vault._write(project.slug, "provider", f"{args.provider.upper()}_TOKEN", token, replace=True)
            print("Provider credential stored.")
        elif args.command == "recover-generated-value":
            project.assert_write(args.environment)
            if not any(v.name == args.name and v.source == "generated"
                       for v in effective_variables(project, vault).for_environment(args.environment)):
                raise PolicyError("Not an approved generated secret")
            if vault.exists(project.slug, args.environment, args.name):
                raise VaultError("Canonical value already exists; refusing replacement")
            if not sys.stdin.isatty() or input(f"Recover existing canonical value for {args.name}? Type the project slug: ") != project.slug:
                raise PolicyError("Owner confirmation required")
            value = prompt_secret("Existing value: ")
            reject_live_stripe(value)
            if not vault._write(project.slug, args.environment, args.name, value):
                raise VaultError("Canonical value already exists; refusing replacement")
            print("Canonical value recovered without remote writes.")
        elif args.command == "enroll-value":
            valid_env(args.environment)
            variable = next((v for v in project.for_environment(args.environment)
                             if v.name == args.name and v.source == "vault"), None)
            if variable is None:
                raise PolicyError("Value not declared as vault-sourced in this environment")
            if vault.exists(project.slug, args.environment, args.name):
                if owner_input(f"Replace existing local value for {args.name} in {args.environment}? Type the project slug: ") != project.slug:
                    raise PolicyError("Owner confirmation required")
            value = prompt_secret("Value: ")
            validate_runtime_value(variable, value, production_launch=(args.environment == "production"))
            vault._write(project.slug, args.environment, args.name, value, replace=True)
            print("Credential stored.")
        elif args.command == "serve":
            build_server(project, vault).run(transport="stdio")
    except (VaultError, PolicyError, ProviderError, OSError, ValueError) as exc:
        # No tracebacks, paths from provider, or raw secret values in errors.
        print("Operation failed: inspect enrollment, manifest, keychain, and state permissions.", file=sys.stderr)
        raise SystemExit(1) from None

if __name__ == "__main__":
    main()
