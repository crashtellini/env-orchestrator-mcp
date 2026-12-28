"""Local owner enrollment and stdio MCP entry point; no CLI needed for normal agent operations."""
import argparse
from decimal import Decimal, InvalidOperation
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import secrets
from .policy import load_manifest, PROJECT, valid_env, PolicyError
from .vault import Vault, VaultError, private_dir, check_private_file, mac_keychain_key
from .server import build_server
from .global_server import build_global_server
from .onboarding import draft, write_amendment, codex_config, global_mcp_config
from .dashboard import run_dashboard
from .local_gateway import serve as serve_gateway, config as gateway_config
from .downstream import validate_token, PROFILES
from .reconcile import effective_variables
from .pilot import prepare_pilot, bulk_import, local_readiness
from .providers import reject_live_stripe, ProviderError, validate_runtime_value, validate_bearer_token
from .registrar import DomainWorkflow, credential_names, validate_credentials, validate_registrant_contact
from .launch import ProductionLaunch, credential_spec, validate_launch_credential, VALUE_ENV, CREDENTIAL_ENV
from .oauth import connect_provider, connect_global_provider
from .oneshot import check_oneshot_readiness, PRESETS
from .pages_direct import (
    DEFAULT_MAX_DOMAIN_CENTS,
    DEFAULT_SESSION_TTL,
    approve_oneshot_session,
    get_oneshot_session,
    oneshot_approval_phrase,
    quote_global_domain,
    revoke_oneshot_session,
)
from .dashboard import GLOBAL_CREDENTIAL_SLOTS
from .vault import GLOBAL_PROJECT

def prompt_secret(label: str) -> str:
    if not sys.stdin.isatty():
        raise VaultError("Credential enrollment requires a local interactive terminal")
    return getpass.getpass(label)

def owner_input(label):
    print(label, end="", file=sys.stderr, flush=True)
    return input()


def _usd_to_cents(raw: str) -> int:
    try:
        val = Decimal(raw.strip().lstrip("$")) * 100
        if val != int(val) or val <= 0:
            raise ValueError
        return int(val)
    except (InvalidOperation, ValueError):
        raise PolicyError("Invalid USD price cap (example: 15 or 12.50)") from None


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
        if cmd in {"serve", "mcp-config"}:
            p.add_argument("project", nargs="?")
            p.add_argument("--global", dest="global_scope", action="store_true",
                           help="Run or configure the workspace-wide global MCP server for one-shot webapps")
        else:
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
    connect.add_argument("project", nargs="?")
    connect.add_argument("--global", dest="global_scope", action="store_true",
                         help="Store OAuth credentials in the shared _global profile (no project manifest required)")
    connect.add_argument("--provider", choices=sorted(set(PROFILES) | {"cloudflare_pages"}), required=True)
    connect.add_argument("--target", choices=["downstream", "provider"], default="downstream")
    connect.add_argument("--client-id")
    connect.add_argument("--scope")
    connect.add_argument("--no-browser", action="store_true")
    oneshot = sub.add_parser("oneshot", help="Describe a webapp to decide architecture, OAuth connectors, and clear all blockers upfront")
    oneshot.add_argument("description", nargs="?", help="Plain-English description of the webapp you want to build")
    oneshot.add_argument("--slug", help="Target project slug to approve upfront for zero-interruption live deployment")
    oneshot.add_argument("--domain", help="Custom domain to wire live (e.g. mysite.com — avoids leaving site on *.pages.dev)")
    oneshot.add_argument("--buy-domain", action="store_true", help="Authorize purchasing --domain upfront within --max-price")
    oneshot.add_argument("--max-price", help="Custom max domain price cap in USD for registration and renewal (e.g. 15.00)")
    oneshot.add_argument("--registrar", choices=["cloudflare", "porkbun"], default="cloudflare")
    oneshot.add_argument("--domain-mode", choices=["live", "sandbox"], default="live")
    oneshot.add_argument("--allow-email", action="store_true", help="Include custom-domain email routing in upfront one-shot approval")
    oneshot.add_argument("--ttl", type=int, default=DEFAULT_SESSION_TTL, help="Upfront session grant TTL in seconds (default 7200)")
    oneshot.add_argument("--project", help="Optional registered project slug to include in blocker checks")
    oneshot.add_argument("--connectors", help="Comma-separated connector overrides (cloudflare,vercel,supabase,stripe,github,domain,email,workers)")
    oneshot.add_argument("--preset", choices=sorted(PRESETS), help="Optional stack preset")
    oneshot.add_argument("--check", action="store_true", help="Print JSON readiness report without interactive prompts")
    oneshot.add_argument("--no-browser", action="store_true")
    app_oneshot = sub.add_parser("approve-oneshot", help="Locally approve an upfront time-bounded one-shot deploy session for a project slug")
    app_oneshot.add_argument("slug")
    app_oneshot.add_argument("--domain", help="Custom domain to purchase (with --buy-domain) and wire live")
    app_oneshot.add_argument("--buy-domain", action="store_true", help="Authorize purchasing --domain within --max-price")
    app_oneshot.add_argument("--max-price", default="15.00", help="Custom max domain price cap in USD (default 15.00)")
    app_oneshot.add_argument("--registrar", choices=["cloudflare", "porkbun"], default="cloudflare")
    app_oneshot.add_argument("--domain-mode", choices=["live", "sandbox"], default="live")
    app_oneshot.add_argument("--allow-email", action="store_true", help="Authorize custom-domain email routing setup")
    app_oneshot.add_argument("--account-id", help="Optional pinned Cloudflare account ID")
    app_oneshot.add_argument("--ttl", type=int, default=DEFAULT_SESSION_TTL)
    rev_oneshot = sub.add_parser("revoke-oneshot", help="Immediately revoke an active one-shot deploy session")
    rev_oneshot.add_argument("slug")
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
        if args.command == "mcp-config" and args.global_scope:
            print(global_mcp_config(state))
            return
        if args.command == "serve" and args.global_scope:
            vault = Vault(state, mac_keychain_key(state))
            build_global_server(vault, registry).run(transport="stdio")
            return
        if args.command == "approve-oneshot":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise PolicyError("Local interactive approval required")
            init_needed = not (state / "vault.sqlite3").exists()
            vault = Vault(state, mac_keychain_key(state, initialize=init_needed), initialize=init_needed)
            max_cents = _usd_to_cents(args.max_price) if args.buy_domain else None
            expected = oneshot_approval_phrase(
                args.slug, custom_domain=args.domain,
                allow_purchase_domain=args.buy_domain, max_domain_cents=max_cents,
            )
            summary = f"Authorize agent to create/deploy Cloudflare Pages site '{args.slug}'"
            if args.domain:
                if args.buy_domain:
                    summary += f", PURCHASE '{args.domain}' via {args.registrar} ({args.domain_mode}, cap ${max_cents / 100:.2f}/yr), and wire it live"
                else:
                    summary += f" and wire custom domain '{args.domain}'"
            print(f"{summary} for {args.ttl}s.", file=sys.stderr)
            if args.buy_domain:
                if args.registrar == "cloudflare":
                    print("  Verify payment card on file: https://dash.cloudflare.com/?to=/:account/billing/payment-info", file=sys.stderr)
                    print("  Registrar terms: https://www.cloudflare.com/domain-registration-agreement/", file=sys.stderr)
                else:
                    print("  Verify account credit: https://porkbun.com/account/billing", file=sys.stderr)
                    print("  Registrar terms: https://porkbun.com/legal", file=sys.stderr)
            if owner_input(f"Type {expected} to approve: ") != expected:
                raise PolicyError("Owner confirmation required")
            grant = approve_oneshot_session(
                vault, args.slug, ttl_seconds=args.ttl,
                custom_domain=args.domain, allow_purchase_domain=args.buy_domain,
                max_domain_cents=max_cents, registrar=args.registrar,
                domain_mode=args.domain_mode, allow_email=args.allow_email,
                account_id=args.account_id,
            )
            print(json.dumps(grant, indent=2))
            return
        if args.command == "revoke-oneshot":
            vault = Vault(state, mac_keychain_key(state))
            removed = revoke_oneshot_session(vault, args.slug)
            print(json.dumps({"slug": args.slug, "revoked": removed}, indent=2))
            return
        if args.command == "connect" and args.global_scope:
            if not sys.stdin.isatty():
                raise VaultError("Browser OAuth sign-in requires a local interactive terminal")
            init_needed = not (state / "vault.sqlite3").exists()
            vault = Vault(state, mac_keychain_key(state, initialize=init_needed), initialize=init_needed)
            result = connect_global_provider(
                vault, args.provider,
                client_id=args.client_id,
                scopes=args.scope,
                open_browser=not args.no_browser,
                on_url=lambda url: print(f"Open to authorize {args.provider}: {url}", file=sys.stderr, flush=True),
                on_device_code=lambda uri, code: print(f"Open {uri} and enter code: {code}", file=sys.stderr, flush=True),
            )
            print(json.dumps(result, indent=2))
            return
        if args.command == "oneshot":
            init_needed = not (state / "vault.sqlite3").exists()
            vault = Vault(state, mac_keychain_key(state, initialize=init_needed), initialize=init_needed)
            project = None
            if args.project:
                if not PROJECT.fullmatch(args.project):
                    raise PolicyError("Invalid project")
                path = registry / f"{args.project}.json"
                check_private_file(path)
                project = load_manifest(path)
            desc = args.description
            connectors = [c.strip() for c in args.connectors.split(",") if c.strip()] if args.connectors else None
            if not desc and not project and not connectors and not args.preset and not args.check and sys.stdin.isatty():
                desc = owner_input("Describe your webapp (e.g. SaaS with Stripe, Supabase, custom domain): ").strip()
            report = check_oneshot_readiness(vault, project=project, description=desc,
                                             connectors=connectors, preset=args.preset)
            if args.check:
                print(json.dumps(report, indent=2))
                raise SystemExit(0 if report["ready"] else 1)
            if not sys.stdin.isatty():
                print(json.dumps(report, indent=2))
                raise SystemExit(0 if report["ready"] else 1)
            print("\n=== Recommended Architecture ===", file=sys.stderr)
            for layer, choice in report["architecture"].items():
                if choice:
                    print(f"  {layer:15s}: {choice}", file=sys.stderr)
            if report["reasons"]:
                print("\nWhy:", file=sys.stderr)
                for k, why in report["reasons"].items():
                    print(f"  - {k}: {why}", file=sys.stderr)
            if report["cleared"]:
                print("\nAlready ready:", file=sys.stderr)
                for item in report["cleared"]:
                    print(f"  [OK] {item['title']}", file=sys.stderr)
            attempted_oauth: set[str] = set()
            while True:
                report = check_oneshot_readiness(vault, project=project, description=desc,
                                                 connectors=connectors, preset=args.preset)
                if report["ready"]:
                    print("\n[READY] All connectors and prerequisites cleared.", file=sys.stderr)
                    break
                progressed = False
                for blocker in report["blockers"]:
                    b_id = blocker["id"]
                    cat = blocker["category"]
                    if cat == "oauth" and blocker.get("oauth_provider") and b_id not in attempted_oauth:
                        prov = blocker["oauth_provider"]
                        attempted_oauth.add(b_id)
                        ans = owner_input(f"\n[Blocker] {blocker['title']}\n  {blocker['reason']}\n  Connect {prov} in your browser now? [Y/n]: ").strip().lower()
                        if ans in ("", "y", "yes"):
                            res = connect_global_provider(
                                vault, prov, open_browser=not args.no_browser,
                                on_url=lambda url, p=prov: print(f"  Open to authorize {p}: {url}", file=sys.stderr, flush=True),
                                on_device_code=lambda uri, code: print(f"  Open {uri} and enter code: {code}", file=sys.stderr, flush=True),
                            )
                            print(f"  Connected {prov}!" + (f" Auto-minted: {', '.join(res['bootstrapped'])}" if res.get("bootstrapped") else ""), file=sys.stderr)
                            progressed = True
                            break
                    elif cat == "credential" and blocker.get("credential_slot") and b_id not in attempted_oauth:
                        slot = blocker["credential_slot"]
                        attempted_oauth.add(b_id)
                        if slot == "github":
                            gh_tok = None
                            try:
                                proc = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5)
                                if proc.returncode == 0 and proc.stdout.strip():
                                    gh_tok = proc.stdout.strip()
                            except (OSError, subprocess.SubprocessError):
                                gh_tok = None
                            if gh_tok:
                                ans = owner_input(f"\n[Blocker] {blocker['title']}\n  {blocker['reason']}\n  Import token from your signed-in `gh` CLI into the encrypted _global vault? [Y/n]: ").strip().lower()
                                if ans in ("", "y", "yes"):
                                    validate_bearer_token(gh_tok)
                                    vault._write(GLOBAL_PROJECT, "provider", "GITHUB_TOKEN", gh_tok, replace=True)
                                    print("  Imported GITHUB_TOKEN into encrypted _global vault.", file=sys.stderr)
                                    progressed = True
                                    break
                        if blocker.get("oauth_provider") == "cloudflare":
                            ans = owner_input(f"\n[Blocker] {blocker['title']}\n  {blocker['reason']}\n  Reconnect Cloudflare OAuth in browser to auto-mint it now? [Y/n]: ").strip().lower()
                            if ans in ("", "y", "yes"):
                                res = connect_global_provider(
                                    vault, "cloudflare", open_browser=not args.no_browser,
                                    on_url=lambda url: print(f"  Open to authorize cloudflare: {url}", file=sys.stderr, flush=True),
                                )
                                print("  Reconnected cloudflare!" + (f" Auto-minted: {', '.join(res['bootstrapped'])}" if res.get("bootstrapped") else ""), file=sys.stderr)
                                progressed = True
                                break
                        if slot in GLOBAL_CREDENTIAL_SLOTS:
                            ans = owner_input(f"\n[Blocker] {blocker['title']}\n  {blocker['reason']}\n  Enroll {slot} now? [Y/n]: ").strip().lower()
                            if ans in ("", "y", "yes"):
                                env, key = GLOBAL_CREDENTIAL_SLOTS[slot]
                                tok = prompt_secret(f"  Paste {key}: ").strip()
                                validate_bearer_token(tok)
                                vault._write(GLOBAL_PROJECT, env, key, tok, replace=True)
                                print(f"  Saved {key} in encrypted _global vault.", file=sys.stderr)
                                progressed = True
                                break
                    elif cat == "contact" and b_id == "contact:registrant" and b_id not in attempted_oauth:
                        attempted_oauth.add(b_id)
                        ans = owner_input(f"\n[Blocker] {blocker['title']}\n  {blocker['reason']}\n  Enter ICANN registrant contact now? [Y/n]: ").strip().lower()
                        if ans in ("", "y", "yes"):
                            contact = validate_registrant_contact({
                                "email": owner_input("  Email: ").strip(),
                                "phone": owner_input("  Phone (e.g. +1.5555555555): ").strip(),
                                "postal_info": {
                                    "name": owner_input("  Full name: ").strip(),
                                    "address": {
                                        "street": owner_input("  Street address: ").strip(),
                                        "city": owner_input("  City: ").strip(),
                                        "state": owner_input("  State/Region: ").strip(),
                                        "postal_code": owner_input("  Postal/ZIP code: ").strip(),
                                        "country_code": (owner_input("  Country code [US]: ").strip() or "US").upper(),
                                    },
                                },
                            })
                            vault._write(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT",
                                         json.dumps(contact, separators=(",", ":")), replace=True)
                            print("  Saved ICANN registrant contact in encrypted _global vault.", file=sys.stderr)
                            progressed = True
                            break
                    elif cat == "variable" and project is not None and b_id not in attempted_oauth:
                        attempted_oauth.add(b_id)
                        var_name = b_id.split(":", 1)[1]
                        var = next((v for v in project.for_environment("preview") if v.name == var_name and v.source == "vault"), None)
                        if var is not None:
                            ans = owner_input(f"\n[Blocker] {blocker['title']}\n  Enroll preview value for {var_name} now? [Y/n]: ").strip().lower()
                            if ans in ("", "y", "yes"):
                                val = prompt_secret(f"  Value for {var_name}: ")
                                validate_runtime_value(var, val)
                                vault._write(project.slug, "preview", var_name, val, replace=True)
                                print(f"  Stored {var_name} in encrypted vault.", file=sys.stderr)
                                progressed = True
                                break
                if not progressed:
                    break
            report = check_oneshot_readiness(vault, project=project, description=desc,
                                             connectors=connectors, preset=args.preset)
            target_slug = args.slug or (project.slug if project is not None else None)
            if report["ready"] and target_slug and not get_oneshot_session(vault, target_slug):
                target_domain = args.domain
                buy_domain = args.buy_domain
                max_cents = _usd_to_cents(args.max_price) if args.max_price else None
                if not target_domain and report["architecture"].get("domain"):
                    entered = owner_input("\n[Custom Domain] Enter domain to launch on (e.g. mysite.com, or Enter to skip): ").strip().lower()
                    if entered:
                        target_domain = entered
                if target_domain and not buy_domain:
                    ans = owner_input(f"  Should the agent PURCHASE '{target_domain}' automatically if not owned? [Y/n]: ").strip().lower()
                    if ans in ("", "y", "yes"):
                        buy_domain = True
                if buy_domain:
                    if max_cents is None:
                        cap_in = owner_input(f"  Custom max domain price cap in USD (reg & renewal) [{DEFAULT_MAX_DOMAIN_CENTS / 100:.2f}]: ").strip()
                        max_cents = _usd_to_cents(cap_in) if cap_in else DEFAULT_MAX_DOMAIN_CENTS
                    try:
                        q = quote_global_domain(
                            vault, target_domain, registrar=args.registrar,
                            max_domain_cents=max_cents, mode=args.domain_mode,
                        )
                        if q.get("registration_cents"):
                            print(f"  Live quote ({q['registrar']}, {q['state']}): ${q['registration_cents']/100:.2f}/yr "
                                  f"(renewal ${q['renewal_cents']/100:.2f}/yr, cap ${max_cents/100:.2f}/yr)", file=sys.stderr)
                        else:
                            print(f"  Live quote ({q['registrar']}): {q.get('state')}", file=sys.stderr)
                    except (PolicyError, ProviderError, VaultError):
                        pass
                    if args.registrar == "cloudflare":
                        print("  Payment check — confirm card on file: https://dash.cloudflare.com/?to=/:account/billing/payment-info", file=sys.stderr)
                        print("  Terms: https://www.cloudflare.com/domain-registration-agreement/", file=sys.stderr)
                    else:
                        print("  Payment check — confirm Porkbun credit: https://porkbun.com/account/billing", file=sys.stderr)
                        print("  Terms: https://porkbun.com/legal", file=sys.stderr)
                expected = oneshot_approval_phrase(
                    target_slug, custom_domain=target_domain,
                    allow_purchase_domain=buy_domain, max_domain_cents=max_cents,
                )
                print(f"\n[Upfront Approval] Authorize agent to create & deploy '{target_slug}'"
                      + (f", purchase '{target_domain}' (max ${max_cents/100:.2f}/yr), and wire it live" if buy_domain
                         else (f" and wire '{target_domain}'" if target_domain else ""))
                      + f" for {args.ttl}s without stopping mid-flight.", file=sys.stderr)
                if owner_input(f"  Type {expected} (or press Enter to skip): ").strip() == expected:
                    grant = approve_oneshot_session(
                        vault, target_slug, ttl_seconds=args.ttl,
                        custom_domain=target_domain, allow_purchase_domain=buy_domain,
                        max_domain_cents=max_cents, registrar=args.registrar,
                        domain_mode=args.domain_mode,
                        allow_email=args.allow_email or bool(report["architecture"].get("email")),
                    )
                    report["session_approved"] = True
                    report["session"] = grant
                    print(f"  Approved one-shot session for '{target_slug}'!", file=sys.stderr)
            print(json.dumps(report, indent=2))
            raise SystemExit(0 if report["ready"] else 1)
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
        if not args.project or not PROJECT.fullmatch(args.project):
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
