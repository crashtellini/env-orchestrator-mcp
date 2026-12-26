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

def prompt_secret(label: str) -> str:
    if not sys.stdin.isatty():
        raise VaultError("Credential enrollment requires a local interactive terminal")
    return getpass.getpass(label)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path.home()/".env-orchestrator")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    enroll = sub.add_parser("register")
    enroll.add_argument("manifest", type=Path)
    for cmd in ("enroll-token", "enroll-value", "serve"):
        p = sub.add_parser(cmd)
        p.add_argument("project")
        if cmd == "enroll-token":
            p.add_argument("--provider", choices=["vercel", "supabase"], default="vercel")
        if cmd == "enroll-value":
            p.add_argument("environment")
            p.add_argument("name")
    args = parser.parse_args()
    try:
        state = private_dir(args.state)
        registry = private_dir(state/"projects")
        if args.command == "init":
            Vault(state, mac_keychain_key(state, initialize=True), initialize=True)
            print("Local encrypted vault initialized.")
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
        vault = Vault(state, mac_keychain_key(state))
        if args.command == "enroll-token":
            if args.provider == "supabase" and not project.supabase_refs:
                raise PolicyError("No Supabase integration registered")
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
