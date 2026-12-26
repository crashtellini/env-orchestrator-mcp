"""Local owner enrollment and stdio MCP entry point; no CLI needed for normal agent operations."""
import argparse
import getpass
import json
import os
from pathlib import Path
import sys
from .policy import load_manifest, PROJECT, valid_env, PolicyError
from .vault import Vault, VaultError, private_dir, check_private_file, mac_keychain_key
from .server import build_server
from .onboarding import draft, write_amendment, codex_config
from .dashboard import run_dashboard

def prompt_secret(label: str) -> str:
    if not sys.stdin.isatty():
        raise VaultError("Credential enrollment requires a local interactive terminal")
    return getpass.getpass(label)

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
    dash = sub.add_parser("dashboard")
    dash.add_argument("--port", type=int, default=8765)
    amendment = sub.add_parser("amend")
    amendment.add_argument("manifest", type=Path)
    enroll = sub.add_parser("register")
    enroll.add_argument("manifest", type=Path)
    for cmd in ("enroll-token", "enroll-value", "serve", "mcp-config"):
        p = sub.add_parser(cmd)
        p.add_argument("project")
        if cmd == "enroll-token":
            p.add_argument("--provider", choices=["vercel", "supabase", "github", "cloudflare", "cloudflare_pages"], default="vercel")
        if cmd == "enroll-value":
            p.add_argument("environment")
            p.add_argument("name")
    args = parser.parse_args()
    try:
        if args.command == "draft":
            print(json.dumps(draft(args.repository_root, args.slug, args.project_id, args.team_id, destination=args.destination,
                                  pages_account=args.pages_account, pages_project=args.pages_project), indent=2))
            return
        state = private_dir(args.state)
        registry = private_dir(state/"projects")
        if args.command == "init":
            Vault(state, mac_keychain_key(state, initialize=True), initialize=True)
            print("Local encrypted vault initialized.")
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
            target = registry/f"{project.slug}.json"
            fd = os.open(target, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                # Re-serialize only validated fields. Unknown fields and values are not accepted.
                obj = project.to_manifest()
                json.dump(obj, f, indent=2)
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
        vault = Vault(state, mac_keychain_key(state))
        if args.command == "enroll-token":
            if args.provider == "vercel" and not (project.project_id or project.provision_name):
                raise PolicyError("No Vercel integration registered")
            if args.provider == "supabase" and not project.supabase_refs:
                raise PolicyError("No Supabase integration registered")
            if args.provider == "github" and not (project.github_environments or project.deploy_branch):
                raise PolicyError("No GitHub integration registered")
            if args.provider == "cloudflare" and not project.cloudflare_workers:
                raise PolicyError("No Cloudflare integration registered")
            if args.provider == "cloudflare_pages" and not project.pages_project:
                raise PolicyError("No Cloudflare Pages integration registered")
            vault._write(project.slug, "provider", f"{args.provider.upper()}_TOKEN",
                         prompt_secret(f"{args.provider} management token: "), replace=True)
            print("Provider credential stored.")
        elif args.command == "enroll-value":
            valid_env(args.environment)
            if not any(v.name == args.name and v.source == "vault" for v in project.for_environment(args.environment)):
                raise PolicyError("Value not declared as vault-sourced in this environment")
            vault._write(project.slug, args.environment, args.name, prompt_secret("Value: "), replace=True)
            print("Credential stored.")
        elif args.command == "serve":
            build_server(project, vault).run(transport="stdio")
    except (VaultError, PolicyError, OSError, ValueError) as exc:
        # No tracebacks, paths from provider, or raw secret values in errors.
        print("Operation failed: inspect enrollment, manifest, keychain, and state permissions.", file=sys.stderr)
        raise SystemExit(1) from None

if __name__ == "__main__":
    main()
