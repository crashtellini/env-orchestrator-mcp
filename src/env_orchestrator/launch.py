"""Locally approved, resumable production launch state machine.

The generic sync/deploy MCP tools remain unable to write production. This path
uses independent production-only variable/credential namespaces and exact policy.
"""
import hashlib
import json
import re

from .launch_adapters import API, Hosting, DNS, public_https
from .policy import PolicyError, SUPABASE_SOURCES
from .providers import ProviderError, validate_runtime_value
from .registrar import DomainWorkflow
from .vault import GLOBAL_PROJECT, VaultError
from .supabase import Supabase
from .infisical import Infisical

VALUE_ENV = "launch_values"
CREDENTIAL_ENV = "launch_credentials"
APPROVAL_ENV = "launch_approval"


def credential_spec(project):
    l=project.launch
    if not l:
        return {}
    specs={"GITHUB_TOKEN":"provider",
           ("VERCEL_TOKEN" if l.provider=="vercel" else "CLOUDFLARE_PAGES_TOKEN"):"provider",
           ("CLOUDFLARE_DNS_TOKEN" if l.dns_provider=="cloudflare" else "PORKBUN_DNS_KEYS"):CREDENTIAL_ENV}
    if l.delegate_new_domain:
        specs["PORKBUN_DNS_KEYS"]=CREDENTIAL_ENV
    if l.webhook_path:
        specs["STRIPE_LIVE_TOKEN"]=CREDENTIAL_ENV
    if any(v.source in {"supabase_publishable","supabase_secret"} for v in l.variables):
        specs["SUPABASE_TOKEN"]="provider"
    if any(v.source=="infisical" for v in l.variables):
        specs.update({"LAUNCH_INFISICAL_CLIENT_ID":CREDENTIAL_ENV,"LAUNCH_INFISICAL_CLIENT_SECRET":CREDENTIAL_ENV})
    return specs


def validate_launch_credential(name, value):
    if not isinstance(value,str) or not value or len(value)>16384 or not value.isascii() or any(c.isspace() for c in value):
        # Porkbun is a compact JSON object, no whitespace outside values.
        raise PolicyError("Invalid production credential format")
    if name=="PORKBUN_DNS_KEYS":
        try:
            keys=json.loads(value)
            if set(keys)!={"api","secret"} or not all(
                isinstance(keys[k],str) and keys[k].startswith(prefix) and
                not keys[k].startswith(prefix+"sb_") and re.fullmatch(r"[A-Za-z0-9_-]{8,256}",keys[k])
                for k,prefix in (("api","pk1_"),("secret","sk1_"))):
                raise ValueError
        except (TypeError,ValueError,KeyError):
            raise PolicyError("Use live Porkbun DNS keys, not sandbox credentials") from None
    elif name=="STRIPE_LIVE_TOKEN" and not re.fullmatch(r"(?:sk|rk)_live_[A-Za-z0-9_]{4,256}",value):
        raise PolicyError("Stripe production management credential must be live-mode")


def _has_launch_credential(vault, slug, scope, name):
    if vault.exists(slug, scope, name):
        return True
    if scope == "provider":
        return vault.exists(GLOBAL_PROJECT, "provider", name)
    if scope == CREDENTIAL_ENV and name == "CLOUDFLARE_DNS_TOKEN":
        return vault.exists(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN")
    return False


def _read_launch_credential(vault, slug, scope, name):
    if vault.exists(slug, scope, name):
        return vault._read(slug, scope, name)
    if scope == "provider":
        return vault._read(GLOBAL_PROJECT, "provider", name)
    if scope == CREDENTIAL_ENV and name == "CLOUDFLARE_DNS_TOKEN":
        return vault._read(GLOBAL_PROJECT, "provider", "CLOUDFLARE_DNS_TOKEN")
    raise VaultError("Credential not enrolled")


class LaunchContext:
    def __init__(self, project, vault, transports=None):
        if not project.launch:
            raise PolicyError("Production launch not enrolled")
        self.project,self.vault,self.transports=project,vault,transports or {}
        self.clients=[]
        self.bound_credentials={}

    def credential(self,name):
        scope=credential_spec(self.project).get(name)
        if not scope:
            raise PolicyError("Credential not in production launch policy")
        result=_read_launch_credential(self.vault,self.project.slug,scope,name)
        if scope==CREDENTIAL_ENV:
            validate_launch_credential(name,result)
        if name in self.bound_credentials and self.bound_credentials[name]!=result:
            raise PolicyError("Credential changed during production operation")
        self.bound_credentials[name]=result
        return result

    def fingerprint(self):
        # Bind the approval to the entire enrolled manifest and exact management
        # credentials, never publish the resulting credential fingerprint.
        material=[self.project.to_manifest(),{k:self.credential(k) for k in sorted(credential_spec(self.project))}]
        return hashlib.sha256(json.dumps(material,sort_keys=True,separators=(",",":")).encode()).hexdigest()

    def assert_approved(self):
        from hmac import compare_digest
        try:
            approved=self.vault._read(self.project.slug,APPROVAL_ENV,"FINGERPRINT")
        except VaultError:
            raise PolicyError("Local owner production approval required") from None
        if not compare_digest(approved,self.fingerprint()):
            raise PolicyError("Production policy or credential changed; owner approval required")

    def api(self,provider,url,token_name,headers=None):
        client=API(url,{"Authorization":"Bearer "+self.credential(token_name),**(headers or {})},
                   self.transports.get(provider))
        self.clients.append(client)
        return client

    def porkbun_api(self):
        keys=json.loads(self.credential("PORKBUN_DNS_KEYS"))
        api=API("https://api.porkbun.com/api/json/v3",{"X-API-Key":keys["api"],
                 "X-Secret-API-Key":keys["secret"]},self.transports.get("porkbun_dns"))
        self.clients.append(api)
        return api

    def close(self):
        for client in reversed(self.clients):
            client.close()


class LiveWebhook:
    def __init__(self,context):
        self.c,self.p,self.l=context,context.project,context.project.launch
        self.url="https://"+self.l.hostname+self.l.webhook_path
        self.scope="stripe-live:"+self.url
        self.op="create_webhook"
        self.api=context.api("stripe","https://api.stripe.com","STRIPE_LIVE_TOKEN")

    def inventory(self):
        data=self.api.call("GET","/v1/webhook_endpoints",params={"limit":100})
        rows=data.get("data")
        if (data.get("has_more") is not False or not isinstance(rows,list) or any(
                not isinstance(row,dict) or row.get("livemode") is not True
                or not isinstance(row.get("url"),str) for row in rows)):
            raise ProviderError("Incomplete or non-live Stripe webhook inventory")
        return [row for row in rows if row["url"]==self.url]

    def valid(self,row):
        return (row.get("object")=="webhook_endpoint" and row.get("livemode") is True
                and row.get("url")==self.url and row.get("status")=="enabled"
                and isinstance(row.get("id"),str) and re.fullmatch(r"we_[A-Za-z0-9]{1,100}",row["id"])
                and isinstance(row.get("enabled_events"),list)
                and all(isinstance(e,str) for e in row["enabled_events"])
                and sorted(row["enabled_events"])==list(self.l.webhook_events))

    def preflight(self):
        rows=self.inventory()
        record=self.c.vault.operation(self.scope,self.op)
        if record:
            if record[0]!="complete" or not self.c.vault.exists(self.p.slug,VALUE_ENV,self.l.webhook_variable):
                raise ProviderError("Previous live webhook attempt requires owner review")
            did=self.c.vault._read(self.p.slug,self.scope,self.op)
            if len(rows)!=1 or not self.valid(rows[0]) or rows[0]["id"]!=did:
                raise ProviderError("Recorded live webhook no longer matches")
            return True
        if rows or self.c.vault.exists(self.p.slug,VALUE_ENV,self.l.webhook_variable):
            raise ProviderError("Existing live webhook or signing secret must not be replaced")
        return False

    def ensure(self):
        self.c.assert_approved()
        if self.preflight():
            return
        if not self.c.vault.claim(self.scope,self.op,self.p.slug):
            raise ProviderError("Previous webhook attempt requires owner review")
        try:
            if self.inventory():
                raise ProviderError("Concurrent Stripe webhook creation")
            idem=hashlib.sha256(self.url.encode()).hexdigest()
            row=self.api.call("POST","/v1/webhook_endpoints",
                form={"url":self.url,"enabled_events[]":list(self.l.webhook_events),"connect":"false"},
                headers={"Idempotency-Key":"env-orchestrator-production-"+idem})
            secret=row.get("secret")
            if not self.valid(row) or not isinstance(secret,str) or not re.fullmatch(r"whsec_[A-Za-z0-9_]{1,256}",secret):
                raise ProviderError("Unverified live webhook creation")
            self.c.vault.complete_downstream(self.p.slug,self.scope,self.op,row["id"],self.l.webhook_variable,
                                             export_value=secret,export_environment=VALUE_ENV)
        except (ProviderError,VaultError):
            self.c.vault.finish(self.scope,self.op,"uncertain")
            raise ProviderError("Live webhook outcome uncertain; never recreate automatically") from None


class ProductionLaunch:
    def __init__(self, project, vault, *, transports=None, health_probe=None):
        self.project,self.vault,self.transports=project,vault,transports or {}
        self.health_probe=health_probe or public_https

    def enrollment(self):
        l=self.project.launch
        if not l:
            return {"state":"not_enrolled"}
        credentials={k:_has_launch_credential(self.vault,self.project.slug,scope,k) for k,scope in credential_spec(self.project).items()}
        variables={v.name:{"source":v.source,"canonical_present":self.vault.exists(self.project.slug,VALUE_ENV,v.name)}
                   for v in l.variables}
        approved=False
        try:
            LaunchContext(self.project,self.vault).assert_approved()
            approved=True
        except (VaultError,PolicyError):
            pass
        return {"state":"enrolled","provider":l.provider,"branch":l.branch,"commit":l.commit,
                "hostname":l.hostname,"registration":l.registration,"dns_provider":l.dns_provider,
                "owner_approved":approved,"credentials":credentials,"variables":variables,
                "registrar": DomainWorkflow(self.project,self.vault).enrollment() if l.registration!="existing" else None}

    def _inventory(self,host):
        p,l=self.project,self.project.launch
        remote=host.inventory()
        states={}
        for var in l.variables:
            record=self.vault.operation(host.scope,"env:"+var.name)
            if record and self.vault.operation_project(host.scope,"env:"+var.name)!=p.slug:
                states[var.name]="target_claimed_by_other_project"
            elif var.name in remote:
                if remote[var.name]!=var.classification:
                    states[var.name]="binding_conflict"
                elif record and record[0]=="created" and self.vault.exists(p.slug,VALUE_ENV,var.name):
                    states[var.name]="created_present_unverified"
                elif var.name in l.accept_existing and var.source!="stripe_webhook":
                    states[var.name]="owner_accepted_existing_unverified"
                else:
                    states[var.name]="existing_unapproved"
            elif record:
                states[var.name]="previous_write_claim_no_retry"
            elif self.vault.exists(p.slug,VALUE_ENV,var.name):
                states[var.name]="ready_to_create"
            elif var.source=="vault":
                states[var.name]="needs_owner_value"
            else:
                states[var.name]="can_resolve"
        return states

    def _plan(self,context,host):
        host.preflight()
        inventory=self._inventory(host)
        deployment=self.vault.operation(host.scope,"deploy:"+self.project.launch.commit)
        if deployment and self.vault.operation_project(host.scope,"deploy:"+self.project.launch.commit)!=self.project.slug:
            raise ProviderError("Production deployment claimed by another project")
        candidate=bool(deployment) or bool(host.candidate())
        return {"state":"plan","linked_production_verified":True,"variables":inventory,
                "deployment_candidate":candidate, "deployment":host.deployment_status(deployment) if deployment else {"state":"not_deployed"}}

    def plan(self):
        report=self.enrollment()
        if report["state"]=="not_enrolled":
            return report
        if not all(report["credentials"].values()):
            return {**report,"state":"credentials_required"}
        context=LaunchContext(self.project,self.vault,self.transports)
        try:
            host=Hosting(context)
            details=self._plan(context,host)
            l=self.project.launch
            receipt=self.vault.domain_registration(self.project.slug,"live")
            if l.registration!="existing" and not (receipt and (receipt["state"],receipt["domain"],receipt["registrar"])==
                    ("registered",l.apex,l.registration)):
                details["dns"]="registration_required_before_dns"
            else:
                try:
                    dns=DNS(context)
                    if dns.scope():
                        kind,value=host.dns_target()
                        details["dns"]=dns.inspect(l.hostname,kind,value)
                    else:
                        details["dns"]="awaiting_zone"
                except ProviderError:
                    details["dns"]="dns_inventory_unavailable"
            return {**report,**details}
        except (ProviderError,PolicyError,VaultError,TypeError,AttributeError,KeyError,ValueError):
            return {**report,"state":"preflight_blocked","message":"Check linked project, immutable ID, branch commit, provider permissions and inventory."}
        finally:
            context.close()

    def approve(self,confirm):
        """Only called by interactive local owner; never exposed as an MCP tool."""
        p=self.project
        ctx=LaunchContext(p,self.vault,self.transports)
        try:
            fingerprint=ctx.fingerprint()
            host=Hosting(ctx)
            plan=self._plan(ctx,host)
            description={**self.enrollment(),**plan,"scope":p.launch.manifest()}
            if not confirm(description):
                raise PolicyError("Local owner approval required")
            if ctx.fingerprint()!=fingerprint:
                raise PolicyError("Production credentials changed during confirmation")
            # Approval persists for the exact immutable commit and credentials, not future commits.
            self.vault._write(p.slug,APPROVAL_ENV,"FINGERPRINT",fingerprint,replace=True)
            return {"state":"approved","hostname":p.launch.hostname,"commit":p.launch.commit}
        finally:
            ctx.close()

    def _domain(self):
        p,l=self.project,self.project.launch
        if l.registration=="existing":
            return {"state":"owner_enrolled_existing","domain":l.apex}
        workflow=DomainWorkflow(p,self.vault,self.transports.get("registrar"))
        row=workflow.register(l.registration,l.apex)
        if row.get("state") in {"pending","uncertain","action_required","claimed"}:
            row=workflow.status()
        if row.get("state")=="registered" and (row.get("mode"),row.get("domain"),row.get("registrar")) != ("live",l.apex,l.registration):
            raise ProviderError("Recorded registration does not match production domain")
        return row

    def _resolve(self,context,var):
        p,l=self.project,self.project.launch
        if self.vault.exists(p.slug,VALUE_ENV,var.name):
            value=self.vault._read(p.slug,VALUE_ENV,var.name)
        elif var.source=="generated":
            self.vault.generate_once(p.slug,VALUE_ENV,var.name)
            value=self.vault._read(p.slug,VALUE_ENV,var.name)
        elif var.source=="domain_url":
            value="https://"+l.hostname
        elif var.source in SUPABASE_SOURCES:
            token=None if var.source=="supabase_url" else context.credential("SUPABASE_TOKEN")
            adapter=Supabase(p,token,transport=self.transports.get("supabase"))
            try:
                value=adapter.resolve_launch(var)
            finally:
                adapter.close()
        elif var.source=="infisical":
            adapter=Infisical(p,context.credential("LAUNCH_INFISICAL_CLIENT_ID"),
                             context.credential("LAUNCH_INFISICAL_CLIENT_SECRET"),
                             transport=self.transports.get("infisical"))
            try:
                value=adapter.resolve_launch(var)
            finally:
                adapter.close()
        else:
            raise ProviderError("Production variable lacks a canonical source")
        if not isinstance(value,str) or not value.strip() or len(value)>65536 or "\x00" in value:
            raise ProviderError("Invalid canonical production value")
        validate_runtime_value(var,value,production_launch=True)
        # First source wins across workers and reruns. Do not use preview vault coordinates.
        self.vault._write(p.slug,VALUE_ENV,var.name,value)
        value=self.vault._read(p.slug,VALUE_ENV,var.name)
        validate_runtime_value(var,value,production_launch=True)
        return value

    def _populate(self,ctx,host):
        p,l=self.project,self.project.launch
        inventory=self._inventory(host)
        # Resolve the entire selected non-webhook set before any production-variable create.
        for var in l.variables:
            if inventory[var.name] in {"ready_to_create","can_resolve"} and var.source!="stripe_webhook":
                self._resolve(ctx,var)
        if l.webhook_path:
            LiveWebhook(ctx).ensure()
        for var in l.variables:
            status=self._inventory(host)[var.name]
            if status in {"created_present_unverified","owner_accepted_existing_unverified"}:
                continue
            if status!="ready_to_create":
                raise ProviderError("Production variable is blocked; no overwrite or retry")
            value=self._resolve(ctx,var)
            op="env:"+var.name
            ctx.assert_approved()
            if not self.vault.claim(host.scope,op,p.slug):
                raise ProviderError("Production variable already claimed")
            try:
                host.create_variable(var,value)
                if host.inventory().get(var.name)!=var.classification:
                    raise ProviderError("Production variable presence not verified")
                self.vault.finish(host.scope,op,"created")
            except (ProviderError, PolicyError):
                self.vault.finish(host.scope,op,"uncertain")
                raise ProviderError("Production write outcome uncertain; inspect provider") from None
        states=self._inventory(host)
        if any(state not in {"created_present_unverified","owner_accepted_existing_unverified"} for state in states.values()):
            raise ProviderError("Production variable inventory incomplete")
        return states

    def run(self):
        p,l=self.project,self.project.launch
        if not l:
            return {"state":"not_enrolled"}
        ctx=LaunchContext(p,self.vault,self.transports)
        stage="approval"
        report={"hostname":l.hostname,"commit":l.commit,"provider":l.provider}
        try:
            ctx.assert_approved()
            stage="preflight"
            host=Hosting(ctx)
            plan=self._plan(ctx,host)
            report["variables"]=plan["variables"]
            if any(s not in {"ready_to_create","can_resolve","created_present_unverified",
                             "owner_accepted_existing_unverified"} for s in plan["variables"].values()):
                return {**report,"state":"variables_blocked"}
            if not plan["deployment_candidate"]:
                return {**report,"state":"awaiting_git_production_build"}
            if l.webhook_path:
                LiveWebhook(ctx).preflight()
            stage="domain_registration"
            report["registration"]=self._domain()
            if report["registration"]["state"] not in {"registered","owner_enrolled_existing"}:
                return {**report,"state":"domain_registration_pending"}
            stage="dns_preflight"
            dns=DNS(ctx)
            if not dns.prepare():
                return {**report,"state":"awaiting_active_cloudflare_zone"}
            kind,value=host.dns_target()
            if dns.inspect(l.hostname,kind,value)=="conflict":
                return {**report,"state":"dns_conflict_no_overwrite"}
            stage="production_variables"
            ctx.assert_approved()
            report["variables"]=self._populate(ctx,host)
            stage="deployment"
            report["deployment"]=host.deploy()
            if report["deployment"]["state"]!="ready":
                return {**report,"state":report["deployment"]["state"]}
            stage="domain_attachment"
            if not host.attach():
                return {**report,"state":"domain_attachment_pending_no_retry"}
            stage="dns"
            # Recompute provider recommendation after attachment; never guess a target.
            kind,value=host.dns_target()
            if not dns.ensure(l.hostname,kind,value):
                return {**report,"state":"dns_pending_no_retry"}
            stage="verification"
            if not host.domain_ready(dns):
                return {**report,"state":"awaiting_domain_validation"}
            if not self.health_probe(l.hostname,l.health_path):
                return {**report,"state":"awaiting_public_https_health"}
            # A competing push or deployment invalidates success.
            host.preflight()
            current=host.deployment_status(self.vault.operation(host.scope,"deploy:"+l.commit))
            if current["state"]!="ready" or dns.inspect(l.hostname,kind,value)!="present" or not host.domain_ready(dns):
                return {**report,"state":"production_changed_during_verification"}
            return {**report,"state":"live_verified","url":"https://"+l.hostname,"https_health":"passed",
                    "dns":"verified","domain_attachment":"verified","production_published":True,
                    "limitations":"Environment presence and HTTPS health verified; application transactions and value equality are not."}
        except (PolicyError,VaultError,ProviderError) as exc:
            return {**report,"state":"blocked_or_owner_review","stage":stage,"reason":str(exc)}
        except (KeyError,TypeError,AttributeError,ValueError):
            return {**report,"state":"unexpected_provider_metadata","stage":stage}
        finally:
            ctx.close()
