"""Immutable, narrowly scoped production launch. Generic writes remain preview-only."""
from dataclasses import dataclass
import re

from .policy import ACCOUNT_ID, BRANCH, HEALTH_PATH, KEY_ID, NAME, PUBLIC_PREFIXES, UUID, INFISICAL_PATH
from .policy import PolicyError, Variable, SUPABASE_SOURCES, _only
from .registrar import DOMAIN
from .stripe_webhook import EVENTS

SHA = re.compile(r"[0-9a-f]{40}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class LaunchPolicy:
    provider: str
    branch: str
    commit: str
    apex: str
    hostname: str
    registration: str
    dns_provider: str
    dns_account: str | None
    pages_project_id: str | None
    health_path: str
    variables: tuple[Variable, ...]
    accept_existing: tuple[str, ...]
    webhook_path: str | None
    webhook_events: tuple[str, ...]
    webhook_variable: str | None
    infisical_project: str | None
    infisical_environment: str | None
    infisical_path: str
    replace_default_parking: bool
    delegate_new_domain: bool

    def manifest(self):
        result = {
            "provider": self.provider, "branch": self.branch, "commit": self.commit,
            "apex": self.apex, "hostname": self.hostname, "registration": self.registration,
            "dns_provider": self.dns_provider, "health_path": self.health_path,
            "allow_production_launch": True,
            "variables": [{"name":v.name, "source":v.source, "classification":v.classification,
                           **({"key_id":v.key_id("production")} if v.source_key_ids else {})}
                          for v in self.variables],
            "accept_existing": list(self.accept_existing),
            "replace_default_parking": self.replace_default_parking,
            "delegate_new_domain": self.delegate_new_domain,
        }
        if self.dns_account:
            result["dns_account"] = self.dns_account
        if self.pages_project_id:
            result["pages_project_id"] = self.pages_project_id
        if self.webhook_path:
            result["stripe_webhook"] = {"path":self.webhook_path, "events":list(self.webhook_events),
                                        "variable":self.webhook_variable}
        if self.infisical_project:
            result["infisical"] = {"project_id":self.infisical_project,
                                    "environment":self.infisical_environment, "secret_path":self.infisical_path}
        return result


def parse_launch(raw, project):
    _only(raw, {"provider","branch","commit","apex","hostname","registration","dns_provider","dns_account",
                "pages_project_id","health_path","allow_production_launch","variables","accept_existing",
                "stripe_webhook","infisical","replace_default_parking","delegate_new_domain"})
    provider, branch, commit = raw["provider"], raw["branch"], raw["commit"]
    apex, hostname = raw["apex"], raw["hostname"]
    registration, dns_provider = raw["registration"], raw["dns_provider"]
    account, pages_id = raw.get("dns_account"), raw.get("pages_project_id")
    health_path = raw.get("health_path","/")
    parking, delegate = raw.get("replace_default_parking",False), raw.get("delegate_new_domain",False)
    if (type(parking) is not bool or type(delegate) is not bool
            or (parking and (registration!="porkbun" or dns_provider!="porkbun"))
            or (delegate and (registration!="porkbun" or dns_provider!="cloudflare"))):
        raise PolicyError("Parking/delegation grants require a newly purchased Porkbun domain")
    if (raw.get("allow_production_launch") is not True or provider not in ("vercel","cloudflare_pages")
            or not BRANCH.fullmatch(branch) or ".." in branch or "//" in branch or branch.endswith("/")
            or not SHA.fullmatch(commit) or branch == project.deploy_branch
            or not DOMAIN.fullmatch(apex) or not isinstance(hostname,str)
            or (hostname != apex and not (hostname.endswith("." + apex) and LABEL.fullmatch(hostname[:-len(apex)-1])))
            or registration not in ("existing","porkbun","cloudflare")
            or dns_provider not in ("porkbun","cloudflare") or not HEALTH_PATH.fullmatch(health_path)):
        raise PolicyError("Invalid or incomplete production launch scope")
    if registration != "existing":
        if not project.domain or project.domain.mode != "live" or not project.domain.purchase_enabled:
            raise PolicyError("Production requires an explicitly enrolled live registrar")
        project.domain.check(registration, apex)
    if dns_provider == "cloudflare":
        if not isinstance(account,str) or not ACCOUNT_ID.fullmatch(account):
            raise PolicyError("Exact Cloudflare DNS account required")
        if registration == "cloudflare" and project.domain.cloudflare_account != account:
            raise PolicyError("Registrar and DNS account must match")
    elif account is not None or registration == "cloudflare":
        raise PolicyError("Cloudflare registrations require Cloudflare DNS; no cross-account delegation")
    if provider == "vercel":
        if not project.project_id or not project.team_id or pages_id is not None:
            raise PolicyError("Existing exact linked Vercel team project required")
    else:
        if not (project.pages_account and project.pages_project and isinstance(pages_id,str) and UUID.fullmatch(pages_id)):
            raise PolicyError("Exact linked Pages account, project name and immutable ID required")
        if hostname == apex and (dns_provider != "cloudflare" or account != project.pages_account):
            raise PolicyError("Pages apex requires a Cloudflare zone on the hosting account")
    inf_project, inf_env, inf_path = None, None, "/"
    if "infisical" in raw:
        inf = raw["infisical"]
        _only(inf, {"project_id","environment","secret_path"})
        inf_project, inf_env, inf_path = inf["project_id"], inf["environment"], inf.get("secret_path","/")
        if (not UUID.fullmatch(inf_project) or inf_env not in ("prod","production") or
                not INFISICAL_PATH.fullmatch(inf_path) or len(inf_path)>256
                or (inf_project == project.infisical_project and inf_env in dict(project.infisical_environments).values())):
            raise PolicyError("Exact production Infisical scope required")
    variables = []
    rows = raw["variables"]
    if not isinstance(rows,list) or len(rows)>100:
        raise PolicyError("Use bounded explicit launch variables")
    for row in rows:
        _only(row,{"name","source","classification","key_id"})
        name, source, classification = row["name"],row["source"],row["classification"]
        key = row.get("key_id")
        if (not NAME.fullmatch(name) or name in {v.name for v in variables}
                or source not in {"vault","generated","infisical","stripe_webhook","domain_url"} | SUPABASE_SOURCES
                or classification not in ("public","secret")
                or (name.startswith(PUBLIC_PREFIXES) and classification != "public")
                or (source in {"generated","supabase_secret","stripe_webhook"} and classification!="secret")
                or (source in {"domain_url","supabase_url","supabase_publishable"} and classification!="public")
                or (source in SUPABASE_SOURCES and not dict(project.supabase_refs).get("production"))
                or (source=="infisical" and not inf_project)
                or (key is not None and (source not in {"supabase_publishable","supabase_secret"} or not KEY_ID.fullmatch(key)))):
            raise PolicyError("Invalid production launch variable")
        variables.append(Variable(name,frozenset({"production"}),source,classification,
                                 (("production",key),) if key else (),frozenset({provider})))
    accepted = raw.get("accept_existing",[])
    if (not isinstance(accepted,list) or any(not isinstance(n,str) for n in accepted)
            or len(set(accepted)) != len(accepted) or not set(accepted) <= {v.name for v in variables}):
        raise PolicyError("Unknown accepted existing variable")
    path, events, webhook_var = None, (), None
    exports = [v.name for v in variables if v.source=="stripe_webhook"]
    if "stripe_webhook" in raw:
        hook = raw["stripe_webhook"]
        _only(hook,{"path","events","variable"})
        path, events, webhook_var = hook["path"],hook["events"],hook["variable"]
        if (not re.fullmatch(r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){0,8}",path)
                or not isinstance(events,list) or not events or any(not isinstance(e,str) for e in events)
                or len(set(events)) != len(events) or not set(events)<=EVENTS or exports != [webhook_var]
                or webhook_var in accepted):
            raise PolicyError("Exact live webhook path, enabled events and one new secret required")
    elif exports:
        raise PolicyError("Missing live webhook configuration")
    return LaunchPolicy(provider,branch,commit,apex,hostname,registration,dns_provider,account,pages_id,health_path,
                        tuple(variables),tuple(sorted(accepted)),path,tuple(sorted(events)),webhook_var,
                        inf_project,inf_env,inf_path,parking,delegate)
