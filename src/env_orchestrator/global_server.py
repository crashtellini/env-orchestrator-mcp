"""Workspace-wide global MCP server for true one-shot webapp orchestration.

Configure once in your coding agent (`env-orchestrator serve --global`).
Exposes architecture planning, blocker checks, active upfront session status,
and direct Cloudflare Pages bootstrap/deploy under owner-approved session
grants. Never exposes or retrieves secret values.
"""
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .dashboard import GLOBAL_CREDENTIAL_SLOTS, GLOBAL_OAUTH_PROVIDERS
from .oneshot import check_oneshot_readiness
from .pages_direct import (
    DEFAULT_MAX_DOMAIN_CENTS,
    bootstrap_pages_site as _bootstrap_pages_site,
    deploy_live_site as _deploy_live_site,
    get_oneshot_session,
    list_oneshot_sessions,
    purchase_and_attach_domain as _purchase_and_attach_domain,
    quote_global_domain as _quote_global_domain,
)
from .policy import PROJECT, PolicyError, load_manifest
from .providers import ProviderError
from .vault import GLOBAL_PROJECT, Vault, VaultError, check_private_file


def build_global_server(
    vault: Vault,
    registry=None,
    *,
    http_port: int | None = None,
    pages_transport=None,
    dns_transport=None,
    registrar_transport=None,
    health_transport=None,
    resend_transport=None,
) -> FastMCP:
    options = {}
    if http_port is not None:
        options = {
            "stateless_http": True,
            "json_response": True,
            "streamable_http_path": "/",
            "max_request_body_size": 65536,
            "transport_security": TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=[f"127.0.0.1:{http_port}"],
                allowed_origins=[],
            ),
        }

    mcp = FastMCP(
        "env-orchestrator-global",
        **options,
        instructions=(
            "You are connected to the workspace-wide Env Orchestrator MCP server. "
            "At the start of any new webapp task, call plan_oneshot(description=..., slug=...) first (and quote_domain(...) if picking a custom domain). "
            "If blockers remain or no active one-shot session grant exists for the slug, give the user "
            "the exact single `env-orchestrator oneshot ...` command (or dashboard URL) so they can OAuth, "
            "verify billing/payment info, set their custom domain price cap, and approve once upfront. "
            "Once ready and approved, write and build the webapp, then call deploy_live_site(slug, directory) "
            "to create the Pages project, upload the build, purchase the approved domain within the price cap, "
            "attach the custom domain and DNS, and verify live HTTPS (never leaving them on a .pages.dev URL when a custom domain was approved). "
            "Never ask for or output raw secrets."
        ),
    )

    def _load_project(slug: str | None):
        if not slug or registry is None:
            return None
        if not PROJECT.fullmatch(slug):
            raise PolicyError("Invalid project slug")
        path = registry / f"{slug}.json"
        if not path.exists():
            return None
        check_private_file(path)
        proj = load_manifest(path)
        if proj.slug != slug:
            raise PolicyError("Project mismatch")
        return proj

    @mcp.tool()
    def plan_oneshot(
        description: str | None = None,
        connectors: list[str] | None = None,
        preset: str | None = None,
        slug: str | None = None,
    ) -> dict:
        """Analyze a webapp description to decide architecture, required OAuth connectors, blockers, and session grant status upfront."""
        try:
            proj = _load_project(slug)
            report = check_oneshot_readiness(
                vault, project=proj, description=description,
                connectors=connectors, preset=preset,
            )
            if slug:
                grant = get_oneshot_session(vault, slug)
                report["slug"] = slug
                report["session_approved"] = grant is not None
                if grant is not None:
                    report["session"] = grant
                else:
                    report["ready"] = False
                    cmd_parts = ["env-orchestrator oneshot"]
                    if description:
                        quoted = description.replace('"', '\\"')
                        cmd_parts.append(f'"{quoted}"')
                    cmd_parts.append(f"--slug {slug}")
                    cmd = " ".join(cmd_parts)
                    report["blockers"].append({
                        "id": f"session:{slug}",
                        "category": "approval",
                        "provider": "oneshot",
                        "title": f"Approve upfront one-shot deploy session for '{slug}'",
                        "reason": "One upfront owner approval authorizes creating and deploying this site without mid-flight interruptions.",
                        "action": cmd,
                    })
                    report["summary"] = f"{len(report['blockers'])} blocker(s) remaining before one-shot build & deploy."
                    report["next_command"] = cmd
            return report
        except (PolicyError, VaultError):
            return {"ready": False, "status": "blocked_or_unavailable"}

    @mcp.tool()
    def global_status() -> dict:
        """Show global OAuth connection status, enrolled global credential slots (names only), and active upfront one-shot sessions."""
        try:
            return {
                "oauth": {p: vault.exists(GLOBAL_PROJECT, "downstream", p) for p in GLOBAL_OAUTH_PROVIDERS},
                "credentials": {
                    slot: vault.exists(GLOBAL_PROJECT, env, key)
                    for slot, (env, key) in GLOBAL_CREDENTIAL_SLOTS.items()
                },
                "registrant_contact": vault.exists(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT"),
                "active_oneshot_sessions": list_oneshot_sessions(vault),
            }
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}

    @mcp.tool()
    def list_projects() -> dict:
        """List all registered project slugs and active one-shot sessions without exposing secrets."""
        projects = []
        if registry is not None and registry.exists():
            for path in sorted(registry.glob("*.json")):
                try:
                    check_private_file(path)
                    proj = load_manifest(path)
                    if proj.slug == path.stem:
                        projects.append({
                            "slug": proj.slug,
                            "repository": proj.repository,
                            "hosting": "cloudflare_pages" if proj.pages_project else ("vercel" if proj.project_id or proj.provision_name else "other"),
                            "auto_create": sorted(proj.auto_create),
                        })
                except (ValueError, OSError, RuntimeError):
                    continue
        return {
            "projects": projects,
            "active_oneshot_sessions": list_oneshot_sessions(vault),
        }

    @mcp.tool()
    def check_oneshot_session(slug: str) -> dict:
        """Check whether an active upfront owner-approved one-shot session grant exists for slug."""
        grant = get_oneshot_session(vault, slug)
        if grant is None:
            return {"approved": False, "slug": slug, "action": f"env-orchestrator approve-oneshot {slug}"}
        return {"approved": True, "session": grant}

    @mcp.tool()
    def quote_domain(
        domain: str,
        registrar: str = "cloudflare",
        max_domain_cents: int = DEFAULT_MAX_DOMAIN_CENTS,
        mode: str = "live",
        account_id: str | None = None,
    ) -> dict:
        """Check availability and exact 1-year registration/renewal pricing for a domain against a custom price cap; no purchase."""
        try:
            return _quote_global_domain(
                vault, domain, registrar=registrar,
                max_domain_cents=max_domain_cents, mode=mode, account_id=account_id,
                pages_transport=pages_transport, registrar_transport=registrar_transport,
            )
        except (PolicyError, ProviderError, VaultError) as exc:
            return {"state": "blocked_or_unavailable", "message": str(exc)}

    @mcp.tool()
    def deploy_live_site(
        slug: str,
        directory: str,
        domain: str | None = None,
        account_id: str | None = None,
        production_branch: str = "main",
        forward_email_to: str | None = None,
        health_path: str | None = "/",
    ) -> dict:
        """One-call live launch under an upfront one-shot approval: create Pages project, upload build, purchase approved domain within custom price cap, wire custom domain + DNS + optional email, and verify live HTTPS."""
        try:
            return _deploy_live_site(
                vault, slug, directory,
                domain=domain, account_id=account_id,
                production_branch=production_branch,
                forward_email_to=forward_email_to,
                health_path=health_path,
                pages_transport=pages_transport,
                dns_transport=dns_transport,
                registrar_transport=registrar_transport,
                resend_transport=resend_transport,
                health_transport=health_transport,
            )
        except (PolicyError, ProviderError, VaultError) as exc:
            return {"state": "blocked_or_unavailable", "message": str(exc)}

    @mcp.tool()
    def bootstrap_pages_site(
        slug: str,
        directory: str,
        account_id: str | None = None,
        production_branch: str = "main",
        health_path: str | None = "/",
    ) -> dict:
        """Create (if needed) a Cloudflare Pages project and direct-upload a built output directory to a live *.pages.dev URL under an active upfront one-shot session grant."""
        try:
            return _bootstrap_pages_site(
                vault,
                slug,
                directory,
                account_id=account_id,
                production_branch=production_branch,
                health_path=health_path,
                pages_transport=pages_transport,
                health_transport=health_transport,
            )
        except (PolicyError, ProviderError, VaultError) as exc:
            return {"state": "blocked_or_unavailable", "message": str(exc)}

    @mcp.tool()
    def attach_custom_domain(
        slug: str,
        domain: str,
        account_id: str | None = None,
        forward_email_to: str | None = None,
    ) -> dict:
        """Purchase (if upfront-approved within price cap) and attach a custom domain to a Cloudflare Pages project, create missing CNAME DNS, and optionally configure domain email routing."""
        try:
            return _purchase_and_attach_domain(
                vault,
                slug,
                domain,
                account_id=account_id,
                forward_email_to=forward_email_to,
                pages_transport=pages_transport,
                dns_transport=dns_transport,
                registrar_transport=registrar_transport,
                resend_transport=resend_transport,
                health_transport=health_transport,
            )
        except (PolicyError, ProviderError, VaultError) as exc:
            return {"state": "blocked_or_unavailable", "message": str(exc)}

    return mcp
