"""Owner-enrolled project policy. No secrets in manifests."""
from dataclasses import dataclass, replace
import json
import re
from pathlib import Path

ENVIRONMENTS = frozenset({"development", "preview", "production"})
WRITABLE = ENVIRONMENTS - {"production"}
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
PROJECT = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
PROJECT_ID = re.compile(r"^prj_[A-Za-z0-9]+$")
TEAM_ID = re.compile(r"^team_[A-Za-z0-9]+$")
SUPABASE_REF = re.compile(r"^[a-z0-9]{20}$")
KEY_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "GATSBY_", "SVELTE_PUBLIC_")
SUPABASE_SOURCES = frozenset({"supabase_url", "supabase_publishable", "supabase_secret"})
SOURCES = frozenset({"vault", "generated", "local_env", "infisical"}) | SUPABASE_SOURCES
DESTINATIONS = frozenset({"vercel", "github", "cloudflare", "cloudflare_pages", "local", "supabase_edge"})
LOCAL_FILES = {"development": {".env.local", ".env.development.local", ".dev.vars", ".dev.vars.development"},
               "preview": {".env.preview.local", ".dev.vars.preview"}}
SCOPE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
WORKER_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
ACCOUNT_ID = re.compile(r"^[a-f0-9]{32}$")
BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_/-]{0,127}$")
UUID = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
INFISICAL_PATH = re.compile(r"^/(?:[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)?$")
HEALTH_PATH = re.compile(r"^/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*$")

class PolicyError(ValueError):
    pass

def valid_env(environment: str) -> str:
    if environment not in ENVIRONMENTS:
        raise PolicyError("Unknown environment")
    return environment

@dataclass(frozen=True)
class Variable:
    name: str
    environments: frozenset[str]
    source: str
    classification: str
    source_key_ids: tuple[tuple[str, str], ...] = ()
    destinations: frozenset[str] = frozenset({"vercel"})

    def key_id(self, environment: str) -> str | None:
        return dict(self.source_key_ids).get(environment)

@dataclass(frozen=True)
class GeneratedRule:
    prefix: str
    environments: frozenset[str]
    destinations: frozenset[str]
    limit: int

    def matches(self, name):
        return (isinstance(name, str) and bool(NAME.fullmatch(name))
                and bool(re.fullmatch(re.escape(self.prefix) + r"[A-Z0-9][A-Z0-9_]*_SECRET", name)))

    def variable(self, name):
        if not self.matches(name):
            raise PolicyError("Name outside approved generated secret namespace")
        return Variable(name, self.environments, "generated", "secret", destinations=self.destinations)

    def manifest(self):
        return {"prefix": self.prefix, "environments": sorted(self.environments),
                "destinations": sorted(self.destinations), "limit": self.limit}


@dataclass(frozen=True)
class Project:
    slug: str
    repository: str
    project_id: str | None
    team_id: str | None
    auto_create: frozenset[str]
    variables: tuple[Variable, ...]
    supabase_refs: tuple[tuple[str, str], ...] = ()
    provision_name: str | None = None
    repository_root: str | None = None
    github_environments: tuple[tuple[str, str], ...] = ()
    cloudflare_account: str | None = None
    cloudflare_workers: tuple[tuple[str, str], ...] = ()
    deploy_branch: str | None = None
    health_path: str | None = None
    pages_account: str | None = None
    pages_project: str | None = None
    downstreams: tuple = ()
    local_files: tuple[tuple[str, str], ...] = ()
    generated_rule: GeneratedRule | None = None
    supabase_edge_write: bool = False
    pages_deploy: bool = False
    infisical_project: str | None = None
    infisical_environments: tuple[tuple[str, str], ...] = ()
    infisical_path: str = "/"
    domain: object = None
    launch: object = None

    def for_environment(self, environment: str, destination: str | None = None) -> tuple[Variable, ...]:
        valid_env(environment)
        return tuple(v for v in self.variables if environment in v.environments and (destination is None or destination in v.destinations))

    def scope(self, destination: str, environment: str) -> str:
        valid_env(environment)
        if destination == "github":
            scope = dict(self.github_environments).get(environment)
        elif destination == "cloudflare":
            scope = dict(self.cloudflare_workers).get(environment)
        elif destination == "cloudflare_pages":
            scope = self.pages_project if environment == "preview" else None
        elif destination == "supabase_edge":
            scope = self.supabase_ref(environment) if self.supabase_edge_write and environment in WRITABLE else None
        elif destination == "local":
            scope = dict(self.local_files).get(environment)
        else:
            raise PolicyError("Unknown scoped destination")
        if not scope:
            raise PolicyError("Destination environment not enrolled")
        return scope

    def destinations_for(self, environment: str) -> tuple[str, ...]:
        return tuple(sorted({d for v in self.for_environment(environment) for d in v.destinations}))

    def supabase_ref(self, environment: str) -> str:
        ref = dict(self.supabase_refs).get(valid_env(environment))
        if not ref:
            raise PolicyError("No Supabase project enrolled for this environment")
        return ref

    def assert_write(self, environment: str) -> None:
        if valid_env(environment) not in WRITABLE or environment not in self.auto_create:
            raise PolicyError("Writes are not pre-authorized for this environment")

    def to_manifest(self) -> dict:
        result = {
            "slug": self.slug, "repository": self.repository,
            "vercel": {"project_id": self.project_id, "team_id": self.team_id},
            "auto_create": sorted(self.auto_create),
            "variables": [
                {"name": v.name, "environments": sorted(v.environments),
                 "source": v.source, "classification": v.classification,
                 **({"source_key_ids": dict(v.source_key_ids)} if v.source_key_ids else {}),
                 **({"destinations": sorted(v.destinations)} if v.destinations != {"vercel"} else {})}
                for v in self.variables
            ],
        }
        if not self.project_id and not self.provision_name:
            result.pop("vercel")
        if self.provision_name:
            result["vercel"] = {"team_id": self.team_id, "provision": {
                "name": self.provision_name, "allow_create": True}}
        if self.repository_root:
            result["repository_root"] = self.repository_root
        if self.supabase_refs:
            result["supabase"] = {"project_refs": dict(self.supabase_refs)}
            if self.supabase_edge_write:
                result["supabase"]["allow_nonatomic_secret_create"] = True
        if self.github_environments:
            result["github"] = {"environments": dict(self.github_environments), "allow_nonatomic_create": True}
        if self.cloudflare_workers:
            result["cloudflare"] = {"account_id": self.cloudflare_account, "workers": dict(self.cloudflare_workers),
                                    "allow_nonatomic_create": True, "allow_worker_release": True}
        if self.pages_project:
            result["cloudflare_pages"] = {"account_id": self.pages_account, "project_name": self.pages_project,
                "allow_nonatomic_create": True, "allow_preview_config": True}
        if self.deploy_branch:
            result["deployment"] = {"branch": self.deploy_branch, "allow_preview": True,
                                    **({"provider": "cloudflare_pages"} if self.pages_deploy else {}),
                                    **({"health_path": self.health_path} if self.health_path else {})}
        if self.infisical_project:
            result["infisical"] = {"project_id": self.infisical_project,
                                   "environments": dict(self.infisical_environments),
                                   "secret_path": self.infisical_path}
        if self.launch:
            result["launch"] = self.launch.manifest()
        if self.domain:
            result["domain"] = self.domain.manifest()
        if self.local_files:
            result["local_env"] = {"files": dict(self.local_files)}
        if self.generated_rule:
            result["auto_generated"] = self.generated_rule.manifest()
        if self.downstreams:
            result["downstream_mcp"] = {s.provider: s.manifest() for s in self.downstreams}
        return result

def _only(obj: dict, keys: set[str]) -> None:
    if not isinstance(obj, dict) or set(obj) - keys:
        raise PolicyError("Unrecognized manifest fields")

def _environments(value) -> frozenset[str]:
    if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
        raise PolicyError("Environments must be a list")
    result = frozenset(value)
    if result - ENVIRONMENTS:
        raise PolicyError("Unknown environment")
    return result

def _scopes(raw, regex):
    _only(raw, set(WRITABLE))
    if not raw or any(not isinstance(v, str) or not regex.fullmatch(v) for v in raw.values()):
        raise PolicyError("Use exact isolated non-production resource names")
    if len(set(v.lower() for v in raw.values())) != len(raw):
        raise PolicyError("Destination environments must have separate resource names")
    if any(v.lower() in {"production", "prod", "main", "master"} for v in raw.values()):
        raise PolicyError("Production-like destination names are disallowed")
    return tuple(sorted(raw.items()))

def parse_manifest(obj: dict) -> Project:
    _only(obj, {"slug", "repository", "repository_root", "vercel", "supabase", "github", "cloudflare", "cloudflare_pages", "deployment", "auto_create", "variables", "downstream_mcp", "local_env", "auto_generated", "infisical", "domain", "launch"})
    try:
        slug, repository, target = obj["slug"], obj["repository"], obj.get("vercel", {})
        if not PROJECT.fullmatch(slug) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository) or repository.split("/")[1] in {".", ".."}:
            raise PolicyError("Invalid project slug or repository")
        _only(target, {"project_id", "team_id", "provision"})
        pid, tid = target.get("project_id"), target.get("team_id")
        provision_name = None
        if tid is not None and not TEAM_ID.fullmatch(tid):
            raise PolicyError("Invalid Vercel team ID")
        if "provision" in target:
            provision = target["provision"]
            _only(provision, {"name", "allow_create"})
            if ("project_id" in target or tid is None or provision.get("allow_create") is not True
                    or not PROJECT.fullmatch(provision["name"])):
                raise PolicyError("Provisioning requires an exact project name, team and explicit opt-in")
            provision_name = provision["name"]
        elif "vercel" in obj and not PROJECT_ID.fullmatch(pid):
            raise PolicyError("Explicit Vercel project ID required")
        root = obj.get("repository_root")
        if root is not None and (not isinstance(root, str) or not Path(root).is_absolute() or
                                 "\x00" in root or ".." in Path(root).parts):
            raise PolicyError("Repository root must be an absolute local path")
        auto = _environments(obj.get("auto_create", []))
        if auto - WRITABLE:
            raise PolicyError("Production writes are forbidden in this release")
        supabase = obj.get("supabase", {})
        _only(supabase, {"project_refs", "allow_nonatomic_secret_create"})
        edge_write = supabase.get("allow_nonatomic_secret_create", False)
        if type(edge_write) is not bool:
            raise PolicyError("Invalid Supabase secret grant")
        refs = supabase.get("project_refs", {})
        _only(refs, set(ENVIRONMENTS))
        if any(not SUPABASE_REF.fullmatch(ref) for ref in refs.values()):
            raise PolicyError("Use exact hosted Supabase project refs")
        if refs.get("production") and any(refs.get(e) == refs["production"] for e in WRITABLE):
            raise PolicyError("Production Supabase project cannot also back non-production")
        if edge_write and (not (set(refs) & WRITABLE) or len(set(refs.values())) != len(refs)):
            raise PolicyError("Supabase Edge Functions requires isolated non-production project refs")
        github, cloudflare = obj.get("github", {}), obj.get("cloudflare", {})
        gh_envs, cf_workers, cf_account = (), (), None
        if "github" in obj:
            _only(github, {"environments", "allow_nonatomic_create"})
            if github.get("allow_nonatomic_create") is not True:
                raise PolicyError("GitHub requires explicit non-atomic create opt-in")
            gh_envs = _scopes(github["environments"], SCOPE_NAME)
        if "cloudflare" in obj:
            _only(cloudflare, {"account_id", "workers", "allow_nonatomic_create", "allow_worker_release"})
            if cloudflare.get("allow_nonatomic_create") is not True or cloudflare.get("allow_worker_release") is not True:
                raise PolicyError("Cloudflare requires non-atomic create and Worker release opt-in")
            cf_account = cloudflare["account_id"]
            if not ACCOUNT_ID.fullmatch(cf_account):
                raise PolicyError("Invalid Cloudflare account ID")
            cf_workers = _scopes(cloudflare["workers"], WORKER_NAME)
        pages_account, pages_project = None, None
        if "cloudflare_pages" in obj:
            pages = obj["cloudflare_pages"]
            _only(pages, {"account_id", "project_name", "allow_nonatomic_create", "allow_preview_config"})
            if pages.get("allow_nonatomic_create") is not True or pages.get("allow_preview_config") is not True:
                raise PolicyError("Pages requires explicit non-atomic preview configuration opt-in")
            pages_account, pages_project = pages["account_id"], pages["project_name"]
            if not ACCOUNT_ID.fullmatch(pages_account) or not WORKER_NAME.fullmatch(pages_project):
                raise PolicyError("Use exact Pages account ID and project name")
        deploy_branch, health_path, pages_deploy = None, None, False
        if "deployment" in obj:
            deploy = obj["deployment"]
            _only(deploy, {"branch", "allow_preview", "health_path", "provider"})
            deployment_provider = deploy.get("provider", "vercel")
            if deployment_provider not in {"vercel", "cloudflare_pages"}:
                raise PolicyError("Unknown deployment provider")
            pages_deploy = deployment_provider == "cloudflare_pages"
            deploy_branch, health_path = deploy["branch"], deploy.get("health_path")
            if (deploy.get("allow_preview") is not True or "preview" not in auto
                    or (not pages_project if pages_deploy else not (pid and tid))
                    or not BRANCH.fullmatch(deploy_branch) or ".." in deploy_branch
                    or "//" in deploy_branch or deploy_branch.endswith("/")
                    or deploy_branch.lower() in {"main", "master", "production", "prod"}):
                raise PolicyError("Preview deployment requires existing team project, preview permission and exact non-production branch")
            if health_path is not None and not HEALTH_PATH.fullmatch(health_path):
                raise PolicyError("Health path must be a simple absolute URL path")
        infisical_project, infisical_environments, infisical_path = None, (), "/"
        if "infisical" in obj:
            inf = obj["infisical"]
            _only(inf, {"project_id", "environments", "secret_path"})
            infisical_project = inf["project_id"]
            infisical_path = inf.get("secret_path", "/")
            if (not UUID.fullmatch(infisical_project) or not INFISICAL_PATH.fullmatch(infisical_path)
                    or len(infisical_path) > 256):
                raise PolicyError("Exact Infisical project UUID and folder required")
            infisical_environments = _scopes(inf["environments"], PROJECT)
            if any(slug not in {"dev", "development", "preview", "staging", "test", "sandbox", "qa"}
                   for _, slug in infisical_environments):
                raise PolicyError("Infisical sources require an explicitly non-production environment")
        local_files = ()
        if "local_env" in obj:
            raw_local = obj["local_env"]
            _only(raw_local, {"files"})
            files = raw_local["files"]
            _only(files, set(WRITABLE))
            if (not root or not files or any(not isinstance(f, str) or f not in LOCAL_FILES[e] for e, f in files.items())
                    or len(set(files.values())) != len(files)):
                raise PolicyError("Use isolated approved local dotenv filenames in the enrolled checkout")
            local_files = tuple(sorted(files.items()))

        def validate_destinations(name, envs, classification, destinations):
            if not destinations or destinations - DESTINATIONS:
                raise PolicyError("Unknown or empty destination list")
            if "vercel" in destinations and not (pid or provision_name):
                raise PolicyError("Vercel destination requires an enrolled project")
            if "github" in destinations and (envs - dict(gh_envs).keys() or
                    not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name) or name.startswith("GITHUB_")):
                raise PolicyError("GitHub secret requires uppercase name and enrolled non-production environment")
            if "cloudflare" in destinations and (envs - dict(cf_workers).keys() or classification != "secret"):
                raise PolicyError("Cloudflare destination requires a secret in an enrolled Worker")
            if "cloudflare_pages" in destinations and (not pages_project or envs != {"preview"}):
                raise PolicyError("Pages destination is limited to the enrolled preview configuration")
            if "supabase_edge" in destinations and (not edge_write or envs - WRITABLE or envs - refs.keys()
                    or name.upper().startswith("SUPABASE_") or classification != "secret"):
                raise PolicyError("Supabase Edge Functions requires approved isolated project, private name, and non-atomic write opt-in")
            if "local" in destinations and envs - dict(local_files).keys():
                raise PolicyError("Local destination requires an exact enrolled non-production dotenv file")

        rule = None
        if "auto_generated" in obj:
            raw_rule = obj["auto_generated"]
            _only(raw_rule, {"prefix", "environments", "destinations", "limit"})
            prefix, limit = raw_rule["prefix"], raw_rule["limit"]
            r_envs = _environments(raw_rule["environments"])
            r_dests = raw_rule["destinations"]
            if (not isinstance(prefix, str) or not re.fullmatch(r"APP_(?:[A-Z0-9]+_){0,4}", prefix)
                    or len(prefix) > 40 or type(limit) is not int or not 1 <= limit <= 32
                    or not r_envs or r_envs - auto or not isinstance(r_dests, list)
                    or any(not isinstance(d, str) for d in r_dests)):
                raise PolicyError("Use a bounded APP_ namespace for generated application secrets")
            rule = GeneratedRule(prefix, r_envs, frozenset(r_dests), limit)
            validate_destinations(prefix + "EXAMPLE_SECRET", r_envs, "secret", rule.destinations)

        variables = []
        names = set()
        for raw in obj["variables"]:
            _only(raw, {"name", "environments", "source", "classification", "source_key_ids", "destinations"})
            name = raw["name"]
            if not NAME.fullmatch(name) or name in names:
                raise PolicyError("Invalid or duplicate variable name")
            names.add(name)
            if rule and rule.matches(name):
                raise PolicyError("Explicit variables cannot overlap the generated namespace")
            envs = _environments(raw["environments"])
            source, classification = raw["source"], raw["classification"]
            if not envs or source not in SOURCES or classification not in {"public", "secret"}:
                raise PolicyError("Invalid variable environment, source or classification")
            if name.startswith(PUBLIC_PREFIXES) and classification != "public":
                raise PolicyError("A public-prefixed variable cannot contain a secret")
            if source in {"generated", "supabase_secret"} and classification != "secret":
                raise PolicyError("Generated and privileged provider credentials must be private")
            if source == "local_env" and envs - dict(local_files).keys():
                raise PolicyError("Local dotenv source requires an enrolled file for each environment")
            if source == "infisical" and (not infisical_project or envs - dict(infisical_environments).keys()):
                raise PolicyError("Infisical sources require an enrolled non-production environment")
            if source in SUPABASE_SOURCES and envs - set(refs):
                raise PolicyError("Each provider-sourced environment requires its own enrolled project ref")
            key_ids = raw.get("source_key_ids", {})
            _only(key_ids, set(envs))
            if key_ids and source not in {"supabase_publishable", "supabase_secret"}:
                raise PolicyError("Key IDs apply only to Supabase key sources")
            if any(not KEY_ID.fullmatch(key_id) for key_id in key_ids.values()):
                raise PolicyError("Invalid key ID")
            raw_destinations = raw.get("destinations", ["vercel"])
            if not isinstance(raw_destinations, list) or any(not isinstance(d, str) for d in raw_destinations):
                raise PolicyError("Destinations must be a list")
            destinations = frozenset(raw_destinations)
            validate_destinations(name, envs, classification, destinations)
            variables.append(Variable(name, envs, source, classification, tuple(sorted(key_ids.items())), destinations))
        if not (pid or provision_name or gh_envs or cf_workers or pages_project or local_files or edge_write or obj.get("downstream_mcp") or "domain" in obj):
            raise PolicyError("At least one destination must be enrolled")
        project = Project(slug, repository, pid, tid, auto, tuple(variables), tuple(sorted(refs.items())), provision_name, root, gh_envs, cf_account, cf_workers, deploy_branch, health_path, pages_account, pages_project)
        from .registrar import parse_domain_policy
        if "domain" in obj:
            project = replace(project, domain=parse_domain_policy(obj["domain"]))
        from .downstream import parse_downstreams
        project = replace(project, local_files=local_files, generated_rule=rule, supabase_edge_write=edge_write, pages_deploy=pages_deploy,
                          infisical_project=infisical_project, infisical_environments=infisical_environments,
                          infisical_path=infisical_path)
        project = replace(project, downstreams=parse_downstreams(obj.get("downstream_mcp", {}), project))
        if "launch" in obj:
            from .launch_policy import parse_launch
            project = replace(project, launch=parse_launch(obj["launch"], project))
        return project
    except (KeyError, TypeError):
        raise PolicyError("Invalid project manifest") from None

def load_manifest(path: Path) -> Project:
    return parse_manifest(json.loads(path.read_text(encoding="utf-8")))
