"""Owner-enrolled project policy. No secrets in manifests."""
from dataclasses import dataclass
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
SOURCES = frozenset({"vault", "generated"}) | SUPABASE_SOURCES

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

    def key_id(self, environment: str) -> str | None:
        return dict(self.source_key_ids).get(environment)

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

    def for_environment(self, environment: str) -> tuple[Variable, ...]:
        valid_env(environment)
        return tuple(v for v in self.variables if environment in v.environments)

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
                 **({"source_key_ids": dict(v.source_key_ids)} if v.source_key_ids else {})}
                for v in self.variables
            ],
        }
        if self.provision_name:
            result["vercel"] = {"team_id": self.team_id, "provision": {
                "name": self.provision_name, "allow_create": True}}
        if self.repository_root:
            result["repository_root"] = self.repository_root
        if self.supabase_refs:
            result["supabase"] = {"project_refs": dict(self.supabase_refs)}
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

def parse_manifest(obj: dict) -> Project:
    _only(obj, {"slug", "repository", "repository_root", "vercel", "supabase", "auto_create", "variables"})
    try:
        slug, repository, target = obj["slug"], obj["repository"], obj["vercel"]
        if not PROJECT.fullmatch(slug) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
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
        elif not PROJECT_ID.fullmatch(pid):
            raise PolicyError("Explicit Vercel project ID required")
        root = obj.get("repository_root")
        if root is not None and (not isinstance(root, str) or not Path(root).is_absolute() or
                                 "\x00" in root or ".." in Path(root).parts):
            raise PolicyError("Repository root must be an absolute local path")
        auto = _environments(obj.get("auto_create", []))
        if auto - WRITABLE:
            raise PolicyError("Production writes are forbidden in this release")
        supabase = obj.get("supabase", {})
        _only(supabase, {"project_refs"})
        refs = supabase.get("project_refs", {})
        _only(refs, set(ENVIRONMENTS))
        if any(not SUPABASE_REF.fullmatch(ref) for ref in refs.values()):
            raise PolicyError("Use exact hosted Supabase project refs")
        if refs.get("production") and any(refs.get(e) == refs["production"] for e in WRITABLE):
            raise PolicyError("Production Supabase project cannot also back non-production")
        variables = []
        names = set()
        for raw in obj["variables"]:
            _only(raw, {"name", "environments", "source", "classification", "source_key_ids"})
            name = raw["name"]
            if not NAME.fullmatch(name) or name in names:
                raise PolicyError("Invalid or duplicate variable name")
            names.add(name)
            envs = _environments(raw["environments"])
            source, classification = raw["source"], raw["classification"]
            if not envs or source not in SOURCES or classification not in {"public", "secret"}:
                raise PolicyError("Invalid variable environment, source or classification")
            if name.startswith(PUBLIC_PREFIXES) and classification != "public":
                raise PolicyError("A public-prefixed variable cannot contain a secret")
            if source in {"generated", "supabase_secret"} and classification != "secret":
                raise PolicyError("Generated and privileged provider credentials must be private")
            if source in SUPABASE_SOURCES and envs - set(refs):
                raise PolicyError("Each provider-sourced environment requires its own enrolled project ref")
            key_ids = raw.get("source_key_ids", {})
            _only(key_ids, set(envs))
            if key_ids and source not in {"supabase_publishable", "supabase_secret"}:
                raise PolicyError("Key IDs apply only to Supabase key sources")
            if any(not KEY_ID.fullmatch(key_id) for key_id in key_ids.values()):
                raise PolicyError("Invalid key ID")
            variables.append(Variable(name, envs, source, classification, tuple(sorted(key_ids.items()))))
        return Project(slug, repository, pid, tid, auto, tuple(variables), tuple(sorted(refs.items())), provision_name, root)
    except (KeyError, TypeError):
        raise PolicyError("Invalid project manifest") from None

def load_manifest(path: Path) -> Project:
    return parse_manifest(json.loads(path.read_text(encoding="utf-8")))
