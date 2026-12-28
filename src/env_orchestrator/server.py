"""MCP surface bound to one owner-approved project at startup."""
import json
from dataclasses import replace
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from .downstream import Gateway
from .engine import plan, sync
from .policy import Project, PolicyError, DESTINATIONS, valid_env
from .vault import Vault, VaultError
from .vercel import Vercel
from .providers import ProviderError
from .provision import VercelProjects, effective_project, plan_provision as project_plan, provision, provisioning_status
from .discovery import discover
from .destinations import GitHubSecrets, CloudflareWorkers, CloudflarePages, SupabaseEdgeSecrets
from .deploy import PreviewDeployment, PagesPreviewDeployment
from .local_env import LocalEnv
from .reconcile import effective_variables, select_variables, blocked_variables
from .pilot import local_readiness
from .registrar import DomainWorkflow
from .launch import ProductionLaunch
from .oauth import refresh_if_needed
from .email_setup import orchestrate_domain_email
from .oneshot import check_oneshot_readiness

def build_server(project: Project, vault: Vault, provider_factory=None, source_factory=None, provision_factory=None, destination_factory=None, deployment_factory=None, downstream_factory=None, http_port=None, webhook_factory=None, registrar_transport=None, launch_transports=None, launch_health_probe=None) -> FastMCP:
    options = {}
    if http_port is not None:
        options = {"stateless_http": True, "json_response": True, "streamable_http_path": "/",
                   "max_request_body_size": 65536,
                   "transport_security": TransportSecuritySettings(
                       enable_dns_rebinding_protection=True,
                       allowed_hosts=[f"127.0.0.1:{http_port}"], allowed_origins=[])}
    domains = DomainWorkflow(project, vault, registrar_transport)
    production = ProductionLaunch(project, vault, transports=launch_transports, health_probe=launch_health_probe)
    downstream = Gateway(project, vault, downstream_factory, webhook_factory)
    mcp = FastMCP("env-orchestrator", **options, instructions=(
        "Before writing or deploying a webapp, call plan_oneshot(description=...) first so Env Orchestrator decides the architecture, required OAuth connectors, and any remaining blockers up front. "
        "Use project_status, discover_environment, plan_requested_variables and ensure_environment to resolve and distribute variables across enrolled platforms. For opted-in new projects use plan_provision then provision_project. sync_environment can create missing "
        "pre-authorized non-production variables; it never exposes values or changes production. The separate launch_production workflow can execute an exact locally owner-approved production policy and commit; call plan_launch first. "
        "Existing values are not compared or intentionally overwritten. GitHub/Cloudflare require opt-in to non-atomic creates; use orchestrate_preview for pre-enrolled deployments. Use quote_domains, register_domain and domain_status for exact owner-enrolled domains. Never attempt another registration after an uncertain result; local owner approval is required."))
    def provider(target, environment, destination):
        if destination == "local":
            return LocalEnv(target, environment)
        if destination_factory is not None:
            return destination_factory(target, environment, destination)
        if destination == "vercel":
            if provider_factory is not None:
                return provider_factory()
            return Vercel(target, vault.read_or_global(project.slug, "provider", "VERCEL_TOKEN"))
        if destination == "supabase_edge":
            return SupabaseEdgeSecrets(target, vault, environment, vault.read_or_global(project.slug, "provider", "SUPABASE_EDGE_TOKEN"))
        if destination == "github":
            scope_proj = project.slug if vault.exists(project.slug, "provider", "GITHUB_TOKEN") else "_global"
            refresh_if_needed(vault, scope_proj, "provider", "GITHUB_TOKEN")
            return GitHubSecrets(target, vault, environment, vault.read_or_global(project.slug, "provider", "GITHUB_TOKEN"))
        if destination == "cloudflare":
            scope_proj = project.slug if vault.exists(project.slug, "provider", "CLOUDFLARE_TOKEN") else "_global"
            refresh_if_needed(vault, scope_proj, "provider", "CLOUDFLARE_TOKEN")
            return CloudflareWorkers(target, vault, environment, vault.read_or_global(project.slug, "provider", "CLOUDFLARE_TOKEN"))
        if destination == "cloudflare_pages":
            scope_proj = project.slug if vault.exists(project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN") else "_global"
            refresh_if_needed(vault, scope_proj, "provider", "CLOUDFLARE_PAGES_TOKEN")
            return CloudflarePages(target, vault, environment, vault.read_or_global(project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN"))
        raise PolicyError("Unknown destination")
    def execute(fn, environment: str, destination: str = "vercel", selected=None):
        instance = None
        resolver = None
        try:
            valid_env(environment)
            selected = selected if selected is not None else effective_variables(project, vault)
            if destination not in DESTINATIONS:
                raise PolicyError("Unknown destination")
            if destination != "vercel":
                selected.scope(destination, environment)
            if fn is sync:
                selected.assert_write(environment)
            target = effective_project(selected, vault) if destination == "vercel" else selected
            instance = provider(target, environment, destination)
            if fn is sync and source_factory is not None:
                resolver = source_factory()
                return fn(target, vault, instance, environment, source=resolver, destination=destination)
            return fn(target, vault, instance, environment, destination=destination)
        except (PolicyError, VaultError, ProviderError):
            return {"status": "blocked_or_unavailable", "message": "Check project policy, enrollment, or provider status."}
        finally:
            if instance is not None:
                instance.close()
            if resolver is not None:
                resolver.close()
    def inventory_for(selected, environment):
        return {d: execute(plan, environment, d, selected) for d in selected.destinations_for(environment)}

    def batch_sync(selected, environment, only_destination=None):
        selected.assert_write(environment)
        inventory = inventory_for(selected, environment)
        blocked = blocked_variables(selected, vault, environment, inventory)
        eligible = replace(selected, variables=tuple(v for v in selected.variables if v.name not in blocked))
        destinations = {}
        for d in selected.destinations_for(environment):
            if only_destination is not None and d != only_destination:
                continue
            scoped_blocks = [{"name": v.name, "reason": blocked[v.name]}
                             for v in selected.for_environment(environment, d) if v.name in blocked]
            if eligible.for_environment(environment, d):
                response = execute(sync, environment, d, eligible)
            else:
                response = {"status": "partial", "changes": [], "verification": []}
            if scoped_blocks:
                response["blocked"] = response.get("blocked", []) + scoped_blocks
                response["verification"] = response.get("verification", []) + [
                    row for row in inventory[d].get("items", []) if row["name"] in blocked]
                if response.get("status") == "present_unverified":
                    response["status"] = "partial"
            destinations[d] = response
        return {"project": project.slug, "environment": environment, "destinations": destinations,
                "blocked_variables": blocked}

    def all_destinations(fn, environment):
        try:
            valid_env(environment)
            selected = effective_variables(project, vault)
            if fn is sync:
                return batch_sync(selected, environment)
            return {"project": project.slug, "environment": environment,
                    "destinations": inventory_for(selected, environment)}
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}

    def downstream_export(name):
        for spec in project.downstreams:
            for action in spec.actions:
                if action.export == name:
                    return spec, action
        return None

    async def materialize_export(name):
        binding = downstream_export(name)
        if not binding:
            return {"state": "unavailable"}
        spec, action = binding
        # Action graph is owner-fixed; a price can depend only on a preceding product.
        if action.operation == "create_price":
            parent = json.loads(action.args_json)["product_from"]
            result = await downstream.run(spec.provider, parent)
            if result.get("state") != "complete":
                return result
        return await downstream.run(spec.provider, action.name)

    def deployment_adapter():
        if not project.deploy_branch:
            raise PolicyError("Deployment is not enrolled")
        if deployment_factory:
            return deployment_factory()
        if project.pages_deploy:
            return PagesPreviewDeployment(project, vault,
                vault.read_or_global(project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN"),
                vault.read_or_global(project.slug, "provider", "GITHUB_TOKEN"))
        return PreviewDeployment(project, vault, vault.read_or_global(project.slug, "provider", "VERCEL_TOKEN"),
                                 vault.read_or_global(project.slug, "provider", "GITHUB_TOKEN"))
    def deployment_action(action):
        adapter = None
        try:
            adapter = deployment_adapter()
            return getattr(adapter, action)()
        except (PolicyError, VaultError, ProviderError):
            return {"state": "blocked_or_unavailable"}
        finally:
            if adapter is not None:
                adapter.close()
    def gate():
        inventory = all_destinations(plan, "preview")
        if "destinations" not in inventory or any(
                "items" not in entry or any(i["action"] != "present_unverified" for i in entry["items"])
                for entry in inventory["destinations"].values()):
            return inventory
        return None
    def execute_provision(fn):
        instance = None
        try:
            if not project.provision_name:
                return provisioning_status(project, vault)
            instance = provision_factory() if provision_factory else VercelProjects(
                project, vault.read_or_global(project.slug, "provider", "VERCEL_TOKEN"))
            return fn(project, vault, instance)
        except (PolicyError, VaultError, ProviderError):
            return {"state": "blocked_or_unavailable"}
        finally:
            if instance is not None:
                instance.close()
    def domain_call(fn, *args):
        try:
            return fn(*args)
        except (PolicyError, ProviderError, VaultError):
            return {"state": "blocked_or_unavailable"}

    @mcp.tool()
    def plan_oneshot(description: str | None = None, connectors: list[str] | None = None, preset: str | None = None) -> dict:
        """Analyze a webapp description to decide architecture, required OAuth connectors, and every remaining blocker upfront before writing or deploying code. Never exposes secret values."""
        try:
            return check_oneshot_readiness(vault, project=project, description=description,
                                           connectors=connectors, preset=preset)
        except (PolicyError, VaultError):
            return {"ready": False, "status": "blocked_or_unavailable"}

    @mcp.tool()
    def plan_launch() -> dict:
        """Read-only production launch preflight: exact Git commit, credentials, existing variable names and build prerequisites."""
        return production.plan()

    @mcp.tool()
    def launch_production() -> dict:
        """Resume the exact locally owner-approved production launch: domain, production-only values, deployment, DNS, TLS health. No arbitrary arguments or secret outputs."""
        return production.run()

    @mcp.tool()
    def quote_domains() -> dict:
        """Compare available registration and renewal prices for enrolled candidates at both registrars; no purchases."""
        return domain_call(domains.quotes)

    @mcp.tool()
    def register_domain(registrar: str, domain: str) -> dict:
        """Register one exact approved domain, once. Requires a fresh local-owner approval for the quoted price; never retries an attempted purchase."""
        return domain_call(domains.register, registrar, domain)

    @mcp.tool()
    def domain_status() -> dict:
        """Check the recorded domain registration and poll pending/uncertain requests without buying again."""
        return domain_call(domains.status)

    @mcp.tool()
    def setup_domain_email(domain: str, forward_to: str, local_part: str = "support", display_name: str | None = None) -> dict:
        """Configure Cloudflare Email Routing, DMARC, Resend DKIM, and optional Gmail Send-As for an enrolled domain."""
        allowed_domains = set(project.domain.candidates if project.domain else ())
        if project.launch:
            allowed_domains.add(project.launch.apex)
        if domain not in allowed_domains:
            return {"state": "blocked_or_unavailable"}
        try:
            return orchestrate_domain_email(project, vault, domain=domain, forward_to=forward_to,
                                            local_part=local_part, display_name=display_name)
        except (PolicyError, ProviderError, VaultError):
            return {"state": "blocked_or_unavailable"}

    @mcp.tool()
    def discover_environment() -> dict:
        """Find static environment variable names in the enrolled local repository, never values."""
        try:
            result = discover(effective_variables(project, vault))
            rule = project.generated_rule
            result["auto_generated_candidates"] = [n for n in result["undeclared"] if rule and rule.matches(n)]
            return result
        except (PolicyError, VaultError, OSError):
            return {"status": "blocked_or_unavailable", "message": "Check repository enrollment and checkout."}
    @mcp.tool()
    def plan_provision() -> dict:
        """Inspect the exact preapproved Vercel project name before creating anything."""
        return execute_provision(project_plan)
    @mcp.tool()
    def provision_project() -> dict:
        """Create a bare preapproved Vercel project once, verify identity, and persist its binding."""
        return execute_provision(provision)
    @mcp.tool()
    def project_status() -> dict:
        """Show the bound project, allowlisted environments and credential availability."""
        try:
            effective = effective_variables(project, vault)
            return {"project": project.slug, "repository": project.repository, "auto_create": sorted(project.auto_create),
                "provisioning": provisioning_status(project, vault),
                "domain_registration": domains.enrollment(),
                "production_launch": production.enrollment(),
                "discovery_enrolled": bool(project.repository_root),
                "provider_enrolled": vault.exists_or_global(project.slug, "provider", "VERCEL_TOKEN"),
                "supabase_enrolled": vault.exists_or_global(project.slug, "provider", "SUPABASE_TOKEN"),
                "supabase_environments": sorted(dict(project.supabase_refs)),
                "supabase_edge_enrolled": project.supabase_edge_write and vault.exists_or_global(project.slug, "provider", "SUPABASE_EDGE_TOKEN"),
                "github_environments": dict(project.github_environments),
                "github_enrolled": vault.exists_or_global(project.slug, "provider", "GITHUB_TOKEN"),
                "cloudflare_workers": dict(project.cloudflare_workers),
                "cloudflare_enrolled": vault.exists_or_global(project.slug, "provider", "CLOUDFLARE_TOKEN"),
                "deployment_branch": project.deploy_branch,
                "deployment_provider": ("cloudflare_pages" if project.pages_deploy else "vercel") if project.deploy_branch else None,
                "cloudflare_pages_project": project.pages_project,
                "cloudflare_pages_enrolled": vault.exists_or_global(project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN"),
                "infisical_enrolled": bool(project.infisical_project) and all(
                    vault.exists(project.slug, "provider", key)
                    for key in ("INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET")),
                "local_files": dict(project.local_files),
                "auto_generated": project.generated_rule.manifest() if project.generated_rule else None,
                "variables": [{"name": v.name, "source": v.source, "environments": sorted(v.environments),
                               "classification": v.classification, "destinations": sorted(v.destinations)} for v in effective.variables]}
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}
    @mcp.tool()
    def environment_readiness(environment: str) -> dict:
        """Inspect local enrollment prerequisites and live destination metadata, without writes or secret values."""
        try:
            report = local_readiness(project, vault, environment)
            inventory = all_destinations(plan, environment)
            report["inventory"] = inventory
            return report
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}

    @mcp.tool()
    def plan_environment(environment: str, destination: str = "vercel") -> dict:
        """Inspect enrolled destination metadata and produce a safe, read-only reconciliation plan."""
        return execute(plan, environment, destination)
    @mcp.tool()
    def sync_environment(environment: str, destination: str = "vercel") -> dict:
        """Resolve provider-sourced credentials and autonomously create approved missing variables."""
        try:
            selected = effective_variables(project, vault)
            result = batch_sync(selected, environment, only_destination=destination)
            return result["destinations"].get(destination, {"status": "blocked_or_unavailable"})
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}
    @mcp.tool()
    def plan_all(environment: str) -> dict:
        """Plan all enrolled destinations for the chosen environment without writes."""
        return all_destinations(plan, environment)
    @mcp.tool()
    def sync_all(environment: str) -> dict:
        """Synchronize missing declared variables across all enrolled destinations."""
        return all_destinations(sync, environment)
    @mcp.tool()
    def plan_requested_variables(environment: str, names: list[str] | None = None) -> dict:
        """Preflight named variables (or all enrolled variables) across every destination. No writes."""
        try:
            selected = select_variables(project, vault, environment, names)
            if not selected.for_environment(environment):
                return {"status": "nothing_enrolled"}
            inventory = inventory_for(selected, environment)
            blocked = blocked_variables(selected, vault, environment, inventory)
            return {"project": project.slug, "environment": environment, "destinations": inventory,
                    "blocked_variables": blocked,
                    "downstream_candidates": [name for name, reason in blocked.items()
                        if environment == "preview" and reason == "needs_canonical_source"
                        and downstream_export(name) and not any(row.get("name") == name and row.get("action") == "present_unverified"
                            for entry in inventory.values() for row in entry.get("items", []))]}
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}

    @mcp.tool()
    async def ensure_environment(environment: str, names: list[str] | None = None) -> dict:
        """Create and distribute approved missing values across platforms; can generate APP_*_SECRET names within an owner-enrolled namespace and run required downstream exports. Never accepts or returns values."""
        try:
            selected = select_variables(project, vault, environment, names, declare=True)
            if not selected.for_environment(environment):
                return {"status": "nothing_enrolled"}
            inventory = inventory_for(selected, environment)
            blocked = blocked_variables(selected, vault, environment, inventory)
            downstream_results = {}
            if environment == "preview":
                for name, reason in blocked.items():
                    if reason != "needs_canonical_source" or not downstream_export(name):
                        continue
                    # A new downstream object cannot replace a possibly different
                    # existing value in a write-only destination.
                    if any(row.get("name") == name and row.get("action") == "present_unverified"
                           for entry in inventory.values() for row in entry.get("items", [])):
                        downstream_results[name] = {"state": "existing_value_without_canonical_source"}
                        continue
                    downstream_results[name] = await materialize_export(name)
            result = batch_sync(selected, environment)
            result["downstream"] = downstream_results
            result["status"] = ("present_unverified" if all(
                entry.get("status") == "present_unverified" for entry in result["destinations"].values())
                else "partial")
            return result
        except (PolicyError, VaultError):
            return {"status": "blocked_or_unavailable"}

    @mcp.tool()
    def plan_deployment() -> dict:
        """Verify the linked hosting project and pinned preview branch before deployment."""
        return deployment_action("plan")
    @mcp.tool()
    def deploy_preview() -> dict:
        """Deploy the approved preview branch once per commit, only if every required variable is present."""
        if not project.deploy_branch:
            return {"state": "blocked_or_unavailable"}
        blocked = gate()
        return {"state": "environment_not_ready", "inventory": blocked} if blocked is not None else deployment_action("create")
    @mcp.tool()
    def verify_deployment() -> dict:
        """Poll the most recent recorded deployment; check build readiness and optional safe HTTP health path."""
        return deployment_action("verify_latest")
    @mcp.tool()
    async def orchestrate_preview() -> dict:
        """Preflight deployment, reconcile all preview destinations, then deploy if ready. Poll separately."""
        preflight = deployment_action("plan")
        if preflight.get("state") == "requested":
            return {"deployment": deployment_action("verify_latest")}
        if preflight.get("state") not in {"ready_to_deploy", "awaiting_git_preview"}:
            return {"deployment": preflight}
        reconciliation = await ensure_environment("preview")
        if reconciliation.get("status") != "nothing_enrolled" and (
                not reconciliation.get("destinations") or any(
                result.get("status") != "present_unverified" for result in reconciliation["destinations"].values())):
            return {"state": "environment_not_ready", "reconciliation": reconciliation}
        return {"reconciliation": reconciliation, "deployment": deploy_preview()}
    @mcp.tool()
    async def orchestrate_launch_preview(registrar: str, domain: str) -> dict:
        """Reconcile and verify an enrolled app preview, then register an owner-approved domain. Does not publish production or attach DNS. Repeat to poll a pending build/registration."""
        if not project.domain:
            return {"state": "domain_not_enrolled"}
        try:
            project.domain.check(registrar, domain)
        except PolicyError:
            return {"state": "blocked_or_unavailable"}
        preview = await orchestrate_preview()
        deployment = preview.get("deployment", {})
        if (deployment.get("state") != "ready" or deployment.get("provider_build_ready") is not True
                or not deployment.get("url") or (project.health_path and deployment.get("health") != "passed")):
            return {"state": "preview_not_verified", "preview": preview}
        registration = domain_call(domains.register, registrar, domain)
        if registration.get("state") in {"pending", "uncertain", "action_required", "claimed"}:
            registration = domain_call(domains.status)
        return {"state": "preview_and_domain_ready" if (registration.get("state") == "registered"
                    and registration.get("domain") == domain and registration.get("registrar") == registrar) else "domain_not_verified",
                "preview": preview, "domain": registration, "production_published": False,
                "domain_attached": False}

    @mcp.tool()
    def downstream_status() -> dict:
        """Show enrolled providers and fixed workflow actions; never return credentials or receipts."""
        return downstream.status()
    @mcp.tool()
    async def discover_downstream(provider: str) -> dict:
        """Connect to an enrolled official MCP endpoint and check recognized tool availability."""
        return await downstream.discover(provider)
    @mcp.tool()
    async def run_downstream_action(provider: str, action: str) -> dict:
        """Run exactly one owner-approved action; no arbitrary tool arguments or provider URL."""
        return await downstream.run(provider, action)
    @mcp.tool()
    async def run_downstream_workflow(provider: str, sync_preview: bool = False) -> dict:
        """Execute predefined actions in order, then optionally reconcile approved preview variables."""
        result = await downstream.workflow(provider)
        if result["state"] == "complete" and sync_preview:
            reconciled = all_destinations(sync, "preview")
            result["reconciliation"] = reconciled
            if "destinations" not in reconciled or any(
                    entry.get("status") != "present_unverified" for entry in reconciled["destinations"].values()):
                result["state"] = "environment_not_ready"
        return result
    return mcp
