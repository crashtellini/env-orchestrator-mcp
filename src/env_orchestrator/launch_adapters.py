"""Production adapters: exact enrolled resource/branch and create-only writes."""
import ipaddress
import re
import socket
import ssl
import http.client
from urllib.parse import quote

import httpx

from .deploy import DEPLOY_ID, SHA
from .policy import ACCOUNT_ID, NAME, UUID, PolicyError
from .providers import ProviderError, validate_runtime_value


class API:
    def __init__(self, url, headers, transport=None):
        self.client = httpx.Client(base_url=url, headers=headers, timeout=35,
                                   follow_redirects=False, trust_env=False, transport=transport)
    def close(self):
        self.client.close()
    def call(self, method, path, *, params=None, payload=None, form=None, headers=None, missing=False):
        try:
            r = self.client.request(method, path, params=params, json=payload, data=form, headers=headers)
            if missing and r.status_code == 404:
                return None
            if not 200 <= r.status_code < 300:
                raise ProviderError("Provider request unsuccessful; response withheld")
            obj = r.json()
            if not isinstance(obj, dict):
                raise ValueError
            return obj
        except (httpx.HTTPError, ValueError, TypeError):
            raise ProviderError("Provider request unavailable; response withheld") from None


def cf_result(data, *, list_result=False, bounded=False):
    if data is None or data.get("success") is not True or data.get("errors"):
        raise ProviderError("Cloudflare response not verified")
    result = data.get("result")
    if list_result:
        info = data.get("result_info")
        if bounded and isinstance(result,list):
            return result
        total_pages = info.get("total_pages", 1)
        if (not isinstance(result,list) or not isinstance(info,dict)
                or total_pages not in (0, 1) or (total_pages == 0 and len(result) != 0)
                or info.get("cursor") or info.get("next_cursor")
                or info.get("total_count") != len(result)):
            raise ProviderError("Incomplete Cloudflare inventory")
    elif not isinstance(result,dict):
        raise ProviderError("Invalid Cloudflare metadata")
    return result


class Hosting:
    def __init__(self, context):
        self.c, self.p, self.l = context, context.project, context.project.launch
        self.is_pages = self.l.provider == "cloudflare_pages"
        self.gh = context.api("github", "https://api.github.com", "GITHUB_TOKEN",
                              {"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
        if self.is_pages:
            self.api = context.api("cloudflare_pages","https://api.cloudflare.com/client/v4","CLOUDFLARE_PAGES_TOKEN")
            self.prefix = f"/accounts/{self.p.pages_account}/pages/projects/{self.p.pages_project}"
            self.scope = f"production:pages:{self.p.pages_account}:{self.l.pages_project_id}"
        else:
            self.api = context.api("vercel","https://api.vercel.com","VERCEL_TOKEN")
            self.prefix = f"/v9/projects/{self.p.project_id}"
            self.scope = f"production:vercel:{self.p.team_id}:{self.p.project_id}"

    def request(self, method, path, *, params=None, payload=None, missing=False, as_list=False):
        if method != "GET":
            self.c.assert_approved()
        data = self.api.call(method,path,params=params if self.is_pages else
                             {"teamId":self.p.team_id,**(params or {})},payload=payload,missing=missing)
        if data is None:
            return None
        return cf_result(data,list_result=as_list,bounded=as_list) if self.is_pages else data

    def project_meta(self):
        row = self.request("GET",self.prefix)
        owner, repo = self.p.repository.lower().split("/")
        if self.is_pages:
            source = row.get("source")
            cfg = source.get("config") if isinstance(source,dict) and source.get("type")=="github" else None
            if ((row.get("id"),row.get("name"),row.get("production_branch")) !=
                    (self.l.pages_project_id,self.p.pages_project,self.l.branch)
                    or not isinstance(cfg,dict) or (str(cfg.get("owner")).lower(),str(cfg.get("repo_name")).lower(),
                    cfg.get("production_branch")) != (owner,repo,self.l.branch)):
                raise ProviderError("Pages project, repository or production branch mismatch")
        else:
            link = row.get("link")
            if ((row.get("id"),row.get("accountId")) != (self.p.project_id,self.p.team_id)
                    or not isinstance(link,dict) or link.get("type")!="github"
                    or (str(link.get("org")).lower(),str(link.get("repo")).lower(),link.get("productionBranch")) !=
                    (owner,repo,self.l.branch)
                    or not isinstance(row.get("name"),str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,99}",row["name"])):
                raise ProviderError("Vercel project, repository or production branch mismatch")
        return row

    def preflight(self):
        row = self.project_meta()
        ref = self.gh.call("GET",f"/repos/{self.p.repository}/git/ref/heads/{quote(self.l.branch,safe='/')}")
        obj = ref.get("object")
        if (ref.get("ref") != "refs/heads/"+self.l.branch or not isinstance(obj,dict)
                or obj.get("type")!="commit" or obj.get("sha")!=self.l.commit):
            raise ProviderError("Production branch no longer points to owner-approved commit")
        return row

    def inventory(self):
        """Return only names and classification compatibility, never values."""
        meta = self.project_meta()
        result = {}
        if self.is_pages:
            configs = meta.get("deployment_configs")
            cfg = configs.get("production") if isinstance(configs,dict) else None
            if not isinstance(cfg,dict) or "env_vars" not in cfg:
                raise ProviderError("Production configuration not available")
            envs = cfg["env_vars"]
            if envs is None:
                envs = {}
            if not isinstance(envs,dict):
                raise ProviderError("Malformed production variable inventory")
            for name, val in envs.items():
                if not NAME.fullmatch(name) or not isinstance(val,dict):
                    raise ProviderError("Malformed production variable metadata")
                result[name] = {"secret_text":"secret","plain_text":"public"}.get(val.get("type"),"ambiguous")
            for binding in ("kv_namespaces","d1_databases","r2_buckets","durable_object_namespaces",
                            "services","analytics_engine_datasets","ai_bindings","browser","hyperdrive_bindings",
                            "vectorize_bindings","queue_producers","mtls_certificates","dispatch_namespaces"):
                other = cfg.get(binding)
                if other is None:
                    continue
                if not isinstance(other,dict):
                    raise ProviderError("Malformed Pages bindings")
                for name in other:
                    result[name]="ambiguous"
        else:
            data = self.request("GET",f"/v10/projects/{self.p.project_id}/env",params={"decrypt":"false"})
            rows, pagination = data.get("envs"), data.get("pagination") or {}
            if not isinstance(rows,list) or not isinstance(pagination,dict) or pagination.get("next"):
                raise ProviderError("Incomplete Vercel variable inventory")
            for row in rows:
                if not isinstance(row,dict) or not isinstance(row.get("key"),str):
                    raise ProviderError("Malformed Vercel variable metadata")
                name, target = row["key"],row.get("target")
                target = [target] if isinstance(target,str) else target
                if not isinstance(target,list) or any(not isinstance(t,str) for t in target):
                    result[name]="ambiguous"
                    continue
                if "production" not in target and not row.get("customEnvironmentIds"):
                    continue
                classification = ("secret" if row.get("type")=="sensitive" else
                                  "public" if row.get("visibility")=="config" else
                                  "secret" if row.get("visibility")=="secret" else "ambiguous")
                if row.get("gitBranch") or row.get("customEnvironmentIds") or name in result:
                    classification="ambiguous"
                result[name]=classification
        return result

    def create_variable(self, variable, value):
        self.c.assert_approved()
        if variable not in self.l.variables:
            raise ProviderError("Production variable not in launch policy")
        validate_runtime_value(variable,value,production_launch=True)
        self.preflight()
        if variable.name in self.inventory():
            raise ProviderError("Existing production binding must not be overwritten")
        if self.is_pages:
            kind = "secret_text" if variable.classification=="secret" else "plain_text"
            row = self.request("PATCH",self.prefix,payload={"deployment_configs":{"production":{"env_vars":{
                variable.name:{"type":kind,"value":value}}}}})
            if (row.get("id"),row.get("name"))!=(self.l.pages_project_id,self.p.pages_project):
                raise ProviderError("Pages update receipt identity mismatch")
        else:
            kind = "sensitive" if variable.classification=="secret" else "encrypted"
            data = self.request("POST",f"/v10/projects/{self.p.project_id}/env",payload=[
                {"key":variable.name,"value":value,"type":kind,
                 "visibility":"secret" if variable.classification=="secret" else "config","target":["production"]}])
            if data.get("failed") or data.get("error"):
                raise ProviderError("Production variable creation not confirmed")

    def _pages_match(self,row):
        trigger = row.get("deployment_trigger") if isinstance(row,dict) else None
        meta = trigger.get("metadata") if isinstance(trigger,dict) else None
        return (isinstance(row,dict) and (row.get("project_id"),row.get("project_name"),row.get("environment"))==
                (self.l.pages_project_id,self.p.pages_project,"production") and
                isinstance(row.get("id"),str) and UUID.fullmatch(row["id"]) and isinstance(meta,dict)
                and (meta.get("branch"),meta.get("commit_hash"))==(self.l.branch,self.l.commit))

    def candidate(self):
        if not self.is_pages:
            return True
        rows = self.request("GET",self.prefix+"/deployments",params={"env":"production","per_page":25},as_list=True)
        matches = [r for r in rows if self._pages_match(r)]
        if not matches:
            return None
        detail = self.request("GET",self.prefix+"/deployments/"+matches[0]["id"])
        if not self._pages_match(detail) or detail["id"]!=matches[0]["id"]:
            raise ProviderError("Pages production build identity mismatch")
        stage = detail.get("latest_stage")
        if not isinstance(stage,dict) or stage.get("status") not in {"success","failure","canceled","skipped"}:
            return None
        return detail

    def deploy(self):
        self.c.assert_approved()
        row = self.preflight()
        op = "deploy:"+self.l.commit
        existing = self.c.vault.operation(self.scope,op)
        if existing:
            if self.c.vault.operation_project(self.scope,op)!=self.p.slug:
                raise ProviderError("Deployment target claimed by another project")
            return self.deployment_status(existing)
        candidate = self.candidate()
        if not candidate:
            return {"state":"awaiting_git_production_build"}
        self.c.assert_approved()
        if not self.c.vault.claim(self.scope,op,self.p.slug):
            return {"state":"deployment_claimed_no_retry"}
        try:
            self.preflight()
            if self.is_pages:
                data = self.request("POST",self.prefix+"/deployments/"+candidate["id"]+"/retry")
                if not self._pages_match(data):
                    raise ProviderError("Unexpected Pages production deployment receipt")
            else:
                owner,repo = self.p.repository.split("/")
                data = self.request("POST","/v13/deployments",payload={
                    "name":row["name"],"project":self.p.project_id,"target":"production",
                    "gitSource":{"type":"github","org":owner,"repo":repo,"ref":self.l.branch,"sha":self.l.commit}})
                if not isinstance(data.get("id"),str) or not DEPLOY_ID.fullmatch(data["id"]):
                    raise ProviderError("Unexpected Vercel production deployment receipt")
            self.c.vault.finish(self.scope,op,"requested",data["id"])
        except (ProviderError, PolicyError):
            self.c.vault.finish(self.scope,op,"uncertain")
            return {"state":"deployment_uncertain_no_retry"}
        return self.deployment_status(("requested",data["id"]))

    def deployment_status(self, record):
        if not record or record[0]!="requested" or not record[1]:
            return {"state":"deployment_uncertain_no_retry" if record else "not_deployed"}
        did = record[1]
        if self.is_pages:
            if not UUID.fullmatch(did):
                raise ProviderError("Invalid Pages deployment receipt")
            data = self.request("GET",self.prefix+"/deployments/"+did)
            if not self._pages_match(data) or data["id"]!=did:
                raise ProviderError("Pages production deployment mismatch")
            stage = data.get("latest_stage") or {}
            ready = stage.get("name")=="deploy" and stage.get("status")=="success" and data.get("is_skipped") is not True
            canonical = self.project_meta().get("canonical_deployment")
            current = isinstance(canonical,dict) and canonical.get("id")==did
            failed = stage.get("status") in {"failure","canceled","skipped"}
        else:
            if not DEPLOY_ID.fullmatch(did):
                raise ProviderError("Invalid Vercel deployment receipt")
            data = self.request("GET","/v13/deployments/"+did,params={"withGitRepoInfo":"true"})
            source = data.get("gitSource")
            if ((data.get("id"),data.get("projectId"),data.get("ownerId"),data.get("target")) !=
                    (did,self.p.project_id,self.p.team_id,"production") or not isinstance(source,dict)
                    or source.get("sha") != self.l.commit):
                raise ProviderError("Vercel production deployment mismatch")
            ready = data.get("readyState")=="READY"
            target = (self.project_meta().get("targets") or {}).get("production")
            current = isinstance(target,dict) and target.get("id")==did
            failed = data.get("readyState") in {"ERROR","CANCELED"}
        return {"state":"ready" if ready and current else "build_failed" if failed else
                "awaiting_current_production" if ready else "building","deployment_id":did,"commit":self.l.commit}

    def domain(self):
        host = self.l.hostname
        data = self.request("GET",self.prefix+"/domains/"+host,missing=True)
        if data is None:
            return None
        if data.get("name")!=host:
            raise ProviderError("Hosting domain identity mismatch")
        if not self.is_pages and ((data.get("projectId"),data.get("apexName")) != (self.p.project_id,self.l.apex)
                or data.get("gitBranch") or data.get("customEnvironmentId") or data.get("redirect")):
            raise ProviderError("Domain is not the enrolled production alias")
        return data

    def attach(self):
        self.c.assert_approved()
        self.preflight()
        if self.domain() is not None:
            return True
        op = "attach:"+self.l.hostname
        self.c.assert_approved()
        if not self.c.vault.claim(self.scope,op,self.p.slug):
            return False
        try:
            # Vercel uses v10 for creation and v9 for exact domain lookup.
            path = self.prefix+"/domains" if self.is_pages else f"/v10/projects/{self.p.project_id}/domains"
            data = self.request("POST",path,payload={"name":self.l.hostname})
            if data.get("name")!=self.l.hostname:
                raise ProviderError("Domain attachment not verified")
            self.c.vault.finish(self.scope,op,"requested")
        except (ProviderError, PolicyError):
            self.c.vault.finish(self.scope,op,"uncertain")
            return False
        return self.domain() is not None

    def dns_target(self):
        if self.is_pages:
            return "CNAME",self.p.pages_project+".pages.dev"
        data = self.request("GET","/v6/domains/"+self.l.hostname+"/config",
                            params={"projectIdOrName":self.p.project_id,"strict":"true"})
        apex = self.l.hostname == self.l.apex
        entries = data.get("recommendedIPv4" if apex else "recommendedCNAME")
        if not isinstance(entries,list):
            raise ProviderError("Vercel recommended target unavailable")
        preferred = [r.get("value") for r in entries if isinstance(r,dict) and r.get("rank")==1]
        if len(preferred)!=1:
            raise ProviderError("Vercel recommendation ambiguous")
        try:
            if apex:
                values = preferred[0]
                if not isinstance(values,list) or not values:
                    raise ValueError
                ip = ipaddress.IPv4Address(values[0])
                if not ip.is_global:
                    raise ValueError
                return "A",str(ip)
            value = preferred[0].rstrip(".").lower()
            # Vercel-controlled DNS targets; never follow a provider-returned URL.
            if not re.fullmatch(r"[a-z0-9.-]+\.(?:vercel-dns(?:-[0-9]+)?\.com|vercel\.app)",value):
                raise ValueError
            return "CNAME",value
        except (TypeError,ValueError,AttributeError):
            raise ProviderError("Unsupported recommended DNS target") from None

    def domain_ready(self,dns):
        data = self.domain()
        if data is None:
            return False
        if self.is_pages:
            return data.get("status")=="active"
        if data.get("verified") is not True:
            challenges = data.get("verification")
            if not isinstance(challenges,list) or len(challenges)!=1:
                raise ProviderError("Unsupported Vercel domain verification")
            challenge=challenges[0]
            if not isinstance(challenge,dict) or challenge.get("type")!="TXT":
                raise ProviderError("Unsupported Vercel domain verification")
            name,value=challenge.get("domain"),challenge.get("value")
            if (name not in {"_vercel."+self.l.apex,"_vercel."+self.l.hostname}
                    or not isinstance(value,str) or not re.fullmatch(r"vc-domain-verify=[a-z0-9.-]+,[A-Za-z0-9_-]{1,256}",value)
                    or not value.startswith("vc-domain-verify="+self.l.hostname+",")):
                raise ProviderError("Vercel verification challenge outside enrolled domain")
            if not dns.ensure(name,"TXT",value):
                return False
            # Verification is safe to poll after DNS propagation, no new resource created.
            try:
                self.request("POST",self.prefix+"/domains/"+self.l.hostname+"/verify")
            except ProviderError:
                return False
            data=self.domain()
            if not data or data.get("verified") is not True:
                return False
        config=self.request("GET","/v6/domains/"+self.l.hostname+"/config",
                            params={"projectIdOrName":self.p.project_id,"strict":"true"})
        return config.get("misconfigured") is False


class DNS:
    def __init__(self,context):
        self.c,self.l=context,context.project.launch
        self.cf=self.l.dns_provider=="cloudflare"
        if self.cf:
            self.api=context.api("cloudflare_dns","https://api.cloudflare.com/client/v4","CLOUDFLARE_DNS_TOKEN")
        else:
            self.api=context.porkbun_api()
        self.zone=None

    def zone_row(self):
        result=cf_result(self.api.call("GET","/zones",params={"name":self.l.apex,
            "account.id":self.l.dns_account,"per_page":50}),list_result=True)
        if not result:
            return None
        if len(result)!=1:
            raise ProviderError("Exact Cloudflare DNS zone ambiguous")
        row=result[0]
        if (not isinstance(row,dict) or row.get("name")!=self.l.apex or row.get("type")!="full"
                or not isinstance(row.get("id"),str) or not ACCOUNT_ID.fullmatch(row["id"])
                or (row.get("account") or {}).get("id")!=self.l.dns_account):
            raise ProviderError("Cloudflare zone identity mismatch")
        if self.zone and self.zone!=row["id"]:
            raise ProviderError("Cloudflare DNS zone identity changed")
        self.zone=row["id"]
        return row

    def scope(self):
        if not self.cf:
            return True
        row=self.zone_row()
        return bool(row and row.get("status")=="active")

    def fresh_porkbun(self):
        row=self.c.vault.domain_registration(self.c.project.slug,"live")
        return bool(row and (row["state"],row["registrar"],row["domain"])==
                    ("registered","porkbun",self.l.apex))

    def parking_record(self,row):
        return (isinstance(row,dict) and row.get("type") in {"ALIAS","CNAME"}
                and isinstance(row.get("name"),str) and row["name"].rstrip(".").lower() in
                {self.l.apex,"www."+self.l.apex,"*."+self.l.apex}
                and isinstance(row.get("content"),str) and row["content"].rstrip(".").lower()=="pixie.porkbun.com")

    def create_zone(self,scope):
        self.c.assert_approved()
        existing=self.c.vault.operation(scope,"create")
        if existing:
            if self.c.vault.operation_project(scope,"create")!=self.c.project.slug or existing[0]!="requested":
                raise ProviderError("Cloudflare zone creation outcome uncertain; owner review required")
            return False
        if not self.c.vault.claim(scope,"create",self.c.project.slug):
            raise ProviderError("Cloudflare zone creation already claimed; owner review required")
        try:
            self.c.assert_approved()
            data=cf_result(self.api.call("POST","/zones",payload={
                "name":self.l.apex,"account":{"id":self.l.dns_account},"type":"full"}))
            if (data.get("name")!=self.l.apex or (data.get("account") or {}).get("id")!=self.l.dns_account
                    or not isinstance(data.get("id"),str) or not ACCOUNT_ID.fullmatch(data["id"])):
                raise ProviderError("New zone not verified")
            self.c.vault.finish(scope,"create","requested",data["id"])
            return True
        except (ProviderError, PolicyError):
            self.c.vault.finish(scope,"create","uncertain")
            raise ProviderError("Cloudflare zone creation outcome uncertain; owner review required") from None

    def prepare(self):
        """Optional first-time zone creation and default NS delegation; never migrate an existing domain."""
        if self.scope():
            return True
        if not self.cf:
            return False
        # A newly registered Cloudflare domain normally has an associated zone.
        # If absent, create only a full zone in the exact registration account.
        if self.l.registration=="cloudflare":
            receipt=self.c.vault.domain_registration(self.c.project.slug,"live")
            if not receipt or (receipt["state"],receipt["registrar"],receipt["domain"])!=(
                    "registered","cloudflare",self.l.apex):
                return False
            if self.zone_row() is None:
                self.create_zone("dns-zone:"+self.l.dns_account+":"+self.l.apex)
            return self.scope()
        if not self.l.delegate_new_domain or not self.fresh_porkbun():
            return False
        self.c.assert_approved()
        pb=self.c.porkbun_api()
        defaults={n+".ns.porkbun.com" for n in ("curitiba","fortaleza","maceio","salvador")}
        def nameservers():
            row=pb.call("GET","/domain/getNs/"+self.l.apex)
            values=row.get("ns")
            if row.get("status")!="SUCCESS" or not isinstance(values,list) or any(not isinstance(v,str) for v in values):
                raise ProviderError("Porkbun nameservers not verified")
            return {v.rstrip(".").lower() for v in values}
        def check_blank():
            row=pb.call("GET","/dns/retrieve/"+self.l.apex)
            records=row.get("records")
            if (row.get("status")!="SUCCESS" or row.get("warnings") or not isinstance(records,list)
                    or any(not self.parking_record(r) for r in records)):
                raise ProviderError("Non-parking DNS records present; manual DNS migration required")
            ds=pb.call("GET","/dns/getDnssecRecords/"+self.l.apex)
            if ds.get("status")!="SUCCESS" or ds.get("records") not in ({},[]):
                raise ProviderError("DNSSEC present or unverified; refusing delegation")
        row=self.zone_row()
        scope="dns-zone:"+self.l.dns_account+":"+self.l.apex
        if row is None:
            if nameservers()!=defaults:
                raise ProviderError("Non-default nameservers; refusing delegation")
            check_blank()
            if not self.create_zone(scope):
                return False
            row=self.zone_row()
            if not row:
                return False
        if row.get("status")=="active":
            return True
        if row.get("status") not in {"initializing","pending"}:
            raise ProviderError("Cloudflare zone not awaiting activation")
        servers=row.get("name_servers")
        if (not isinstance(servers,list) or len(servers)!=2 or any(
                not isinstance(v,str) or not re.fullmatch(r"[a-z0-9-]+\.ns\.cloudflare\.com",v) for v in servers)
                or len(set(servers))!=2):
            raise ProviderError("Unverified assigned Cloudflare nameservers")
        desired=set(servers)
        current=nameservers()
        if current==desired:
            return False  # Registry updated; Cloudflare activation may take time.
        if current!=defaults:
            raise ProviderError("Non-default nameservers; refusing delegation")
        check_blank()
        op="delegate-new-porkbun"
        existing=self.c.vault.operation(scope,op)
        if existing:
            if self.c.vault.operation_project(scope,op)!=self.c.project.slug or existing[0]!="requested":
                raise ProviderError("Nameserver delegation outcome uncertain; owner review required")
            return False
        self.c.assert_approved()
        if not self.c.vault.claim(scope,op,self.c.project.slug):
            raise ProviderError("Nameserver delegation already claimed; owner review required")
        try:
            # Owner-approved one-way change from the registrar defaults only.
            self.c.assert_approved()
            if nameservers()!=defaults:
                raise ProviderError("Nameservers changed before delegation")
            check_blank()
            result=pb.call("POST","/domain/updateNs/"+self.l.apex,payload={"ns":sorted(desired)})
            if result.get("status")!="SUCCESS":
                raise ProviderError("Nameserver update not verified")
            self.c.vault.finish(scope,op,"requested")
        except (ProviderError, PolicyError):
            self.c.vault.finish(scope,op,"uncertain")
            raise ProviderError("Nameserver delegation outcome uncertain; owner review required") from None
        return False

    def records(self,name):
        if not self.scope():
            raise ProviderError("Cloudflare zone is not active")
        if self.cf:
            rows=cf_result(self.api.call("GET",f"/zones/{self.zone}/dns_records",
                params={"name.exact":name,"per_page":100}),list_result=True)
        else:
            row=self.api.call("GET","/dns/retrieve/"+self.l.apex)
            if row.get("status")!="SUCCESS" or row.get("warnings") or not isinstance(row.get("records"),list):
                raise ProviderError("Porkbun DNS inventory unavailable or delegated elsewhere")
            rows=row["records"]
        result=[]
        for row in rows:
            if not isinstance(row,dict) or not all(isinstance(row.get(k),str) for k in ("name","type","content")):
                raise ProviderError("Malformed DNS inventory")
            if row["name"].rstrip(".").lower()==name:
                result.append(row)
        return result

    def inspect(self,name,kind,value):
        if name not in {self.l.hostname,"_vercel."+self.l.apex,"_vercel."+self.l.hostname}:
            raise ProviderError("DNS name outside enrolled launch")
        records=self.records(name)
        normalize=lambda s: s.strip('"') if kind=="TXT" else s.rstrip(".").lower()
        matches=[r for r in records if r["type"]==kind and normalize(r["content"])==normalize(value)
                 and (not self.cf or r.get("proxied") is not True or kind=="TXT" or self.l.provider=="cloudflare_pages")]
        if kind=="TXT":
            collisions=[r for r in records if r["type"] in {"CNAME","NS"} or
                        (r["type"]=="TXT" and r not in matches)]
        else:
            collisions=[r for r in records if r not in matches and
                        (r["type"] in {"A","AAAA","CNAME","ALIAS","NS"} or
                        (kind=="CNAME" and not (self.cf and name==self.l.apex)))]
        if (not self.cf and self.l.replace_default_parking and self.fresh_porkbun()
                and kind in {"A","CNAME"} and not matches and len(collisions)==1
                and self.parking_record(collisions[0]) and isinstance(collisions[0].get("id"),str)
                and re.fullmatch(r"[0-9]{1,30}",collisions[0]["id"])):
            return "parking_replaceable"
        if collisions or len(matches)>1:
            return "conflict"
        return "present" if matches else "missing"

    def ensure(self,name,kind,value):
        self.c.assert_approved()
        if (kind not in {"A","CNAME","TXT"} or
                (kind=="TXT" and name not in {"_vercel."+self.l.apex,"_vercel."+self.l.hostname}) or
                (kind!="TXT" and name!=self.l.hostname)):
            raise ProviderError("Unapproved DNS record")
        state=self.inspect(name,kind,value)
        if state=="present":
            return True
        if state not in {"missing","parking_replaceable"}:
            raise ProviderError("Existing DNS conflict; no overwrite")
        parking = state=="parking_replaceable"
        parking_id = next((r["id"] for r in self.records(name) if self.parking_record(r)),None) if parking else None
        scope=f"dns:{self.l.dns_provider}:{self.zone or self.l.apex}"
        op=("replace-default-parking:" if parking else "create:")+name+":"+kind
        self.c.assert_approved()
        if not self.c.vault.claim(scope,op,self.c.project.slug):
            return False
        try:
            # Recheck after claim; accept exact existing records but never edit.
            state=self.inspect(name,kind,value)
            if state=="missing":
                if self.cf:
                    payload={"name":name,"type":kind,"content":value,"ttl":1}
                    if kind in {"A","CNAME"}:
                        payload["proxied"]=False
                    record=cf_result(self.api.call("POST",f"/zones/{self.zone}/dns_records",payload=payload))
                    if record.get("name")!=name or record.get("type")!=kind:
                        raise ProviderError("DNS create receipt not verified")
                else:
                    relative="" if name==self.l.apex else name[:-len(self.l.apex)-1]
                    row=self.api.call("POST","/dns/create/"+self.l.apex,
                        payload={"name":relative,"type":kind,"content":value,"ttl":"600"})
                    if row.get("status")!="SUCCESS" or row.get("warnings"):
                        raise ProviderError("Porkbun DNS create not confirmed")
            elif state=="parking_replaceable" and parking and parking_id:
                fresh=[r for r in self.records(name) if self.parking_record(r)]
                if len(fresh)!=1 or fresh[0].get("id")!=parking_id:
                    raise ProviderError("Parking record changed before update")
                relative="" if name==self.l.apex else name[:-len(self.l.apex)-1]
                row=self.api.call("POST","/dns/edit/"+self.l.apex+"/"+parking_id,
                    payload={"name":relative,"type":kind,"content":value,"ttl":"600"})
                if row.get("status")!="SUCCESS" or row.get("warnings"):
                    raise ProviderError("Default parking update not confirmed")
            elif state!="present":
                raise ProviderError("DNS conflict after claim")
            self.c.vault.finish(scope,op,"requested")
        except (ProviderError, PolicyError):
            self.c.vault.finish(scope,op,"uncertain")
            return False
        return self.inspect(name,kind,value)=="present"


def public_https_status(hostname, path):
    """A public-IP-pinned TLS request: returns HTTP status code or None; no redirects, private destinations or raw body."""
    try:
        addresses=socket.getaddrinfo(hostname,443,type=socket.SOCK_STREAM)
        ips=list(dict.fromkeys(row[4][0] for row in addresses))
        def safe_ip(value):
            ip=ipaddress.ip_address(value)
            if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_unspecified:
                return False
            if isinstance(ip,ipaddress.IPv6Address):
                if ip.ipv4_mapped or ip.sixtofour or ip.teredo or any(ip in ipaddress.ip_network(net)
                    for net in ("64:ff9b::/96","64:ff9b:1::/48")):
                    return False
            return True
        if not ips or any(not safe_ip(ip) for ip in ips):
            return None
        # Connect to a resolved, validated address (no second DNS lookup of hostname),
        # while validating the original hostname against the TLS certificate.
        class Pinned(http.client.HTTPSConnection):
            def connect(self):
                last_err = None
                for ip in ips:
                    try:
                        raw = socket.create_connection((ip, 443), timeout=8)
                    except OSError as err:
                        last_err = err
                        continue
                    try:
                        self.sock = self._context.wrap_socket(raw, server_hostname=hostname)
                        return
                    except BaseException:
                        raw.close()
                        raise
                raise last_err or OSError("Unable to connect to validated public IP")
        conn=Pinned(hostname,443,timeout=8,context=ssl.create_default_context())
        try:
            conn.request("GET",path,headers={"Host":hostname,"Connection":"close","User-Agent":"env-orchestrator-health/0.9"})
            response=conn.getresponse()
            return response.status
        finally:
            conn.close()
    except (OSError,ValueError,http.client.HTTPException):
        return None


def public_https(hostname,path):
    """A public-IP-pinned TLS request: no redirects, private destinations or raw body."""
    status = public_https_status(hostname, path)
    return status is not None and 200 <= status < 300
