"""Fixed-host domain registration, with a local-owner price-specific approval."""
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import hashlib
import json
import re
import time
import uuid

import httpx

from .policy import ACCOUNT_ID, PolicyError, _only
from .providers import ProviderError
from .vault import VaultError

REGISTRARS = frozenset({"porkbun", "cloudflare"})
# Common ASCII, single-year TLDs only; never accept arbitrary URL/path input.
DOMAIN = re.compile(r"(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|dev|app)")
APPROVAL_TTL = 600


@dataclass(frozen=True)
class DomainPolicy:
    registrars: tuple[str, ...]
    candidates: tuple[str, ...]
    mode: str
    max_registration_cents: int
    max_renewal_cents: int
    cloudflare_account: str | None
    purchase_enabled: bool

    def manifest(self):
        return {"registrars": list(self.registrars), "candidates": list(self.candidates),
                "mode": self.mode, "max_registration_cents": self.max_registration_cents,
                "max_renewal_cents": self.max_renewal_cents,
                **({"cloudflare_account": self.cloudflare_account} if self.cloudflare_account else {}),
                "purchase_enabled": self.purchase_enabled}

    def check(self, registrar, domain):
        if registrar not in self.registrars or domain not in self.candidates or not DOMAIN.fullmatch(domain):
            raise PolicyError("Domain or registrar not allowlisted")


def parse_domain_policy(raw):
    _only(raw, {"registrars", "candidates", "mode", "max_registration_cents",
                "max_renewal_cents", "cloudflare_account", "purchase_enabled"})
    registrars, candidates = raw["registrars"], raw["candidates"]
    mode, enabled = raw.get("mode", "sandbox"), raw.get("purchase_enabled", False)
    caps = (raw["max_registration_cents"], raw["max_renewal_cents"])
    account = raw.get("cloudflare_account")
    if (not isinstance(registrars, list) or not registrars
            or any(not isinstance(r, str) or r not in REGISTRARS for r in registrars)
            or len(set(registrars)) != len(registrars)
            or not isinstance(candidates, list) or not 1 <= len(candidates) <= 5
            or any(not isinstance(d, str) or not DOMAIN.fullmatch(d) for d in candidates)
            or len(set(candidates)) != len(candidates)
            or mode not in ("sandbox", "live") or type(enabled) is not bool
            or any(type(c) is not int or not 1 <= c <= 10000 for c in caps)
            or ("cloudflare" in registrars and (not isinstance(account, str) or not ACCOUNT_ID.fullmatch(account)))
            or ("cloudflare" not in registrars and account is not None)):
        raise PolicyError("Invalid domain registrar policy")
    return DomainPolicy(tuple(sorted(registrars)), tuple(sorted(candidates)), mode, *caps, account, enabled)


def credential_names(registrar):
    if registrar == "porkbun":
        return ("PORKBUN_KEYS",)
    if registrar == "cloudflare":
        return ("CLOUDFLARE_REGISTRAR_TOKEN",)
    raise PolicyError("Unknown registrar")


def validate_credentials(policy, registrar, value):
    if registrar not in policy.registrars:
        raise PolicyError("Registrar not enrolled")
    if registrar == "porkbun":
        try:
            keys = json.loads(value)
            if not isinstance(keys, dict) or set(keys) != {"api", "secret"}:
                raise ValueError
            api, secret = keys["api"], keys["secret"]
            prefixes = ("pk1_sb_", "sk1_sb_") if policy.mode == "sandbox" else ("pk1_", "sk1_")
            if not all(isinstance(k, str) and k.startswith(prefix) and
                       re.fullmatch(r"[A-Za-z0-9_-]{8,256}", k)
                       for k, prefix in zip((api, secret), prefixes)):
                raise ValueError
            if policy.mode == "live" and (api.startswith("pk1_sb_") or secret.startswith("sk1_sb_")):
                raise ValueError
            return {"X-API-Key": api, "X-Secret-API-Key": secret}
        except (ValueError, TypeError, KeyError):
            raise PolicyError("Use keys matching the enrolled Porkbun mode") from None
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{10,256}", value):
        raise PolicyError("Invalid Cloudflare registrar token")
    return {"Authorization": "Bearer " + value}


def cents(value):
    # APIs quote decimal USD strings, not floating point currency.
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,7}(?:\.[0-9]{1,2})?", value):
        raise ProviderError("Unrecognized registrar pricing")
    try:
        amount = Decimal(value) * 100
    except InvalidOperation:
        raise ProviderError("Unrecognized registrar pricing") from None
    if amount <= 0:
        raise ProviderError("Unrecognized registrar pricing")
    return int(amount)


class Registrar:
    def __init__(self, policy, registrar, credential, transport=None):
        self.policy, self.registrar = policy, registrar
        headers = validate_credentials(policy, registrar, credential)
        self.fingerprint = hashlib.sha256(json.dumps(
            [policy.manifest(), registrar, headers], sort_keys=True).encode()).hexdigest()
        self.base = ("https://api.porkbun.com/api/json/v3/domain" if registrar == "porkbun" else
            f"https://api.cloudflare.com/client/v4/accounts/{policy.cloudflare_account}/registrar" +
            ("-sandbox" if policy.mode == "sandbox" else ""))
        self.client = httpx.Client(headers=headers, timeout=35, follow_redirects=False,
                                   trust_env=False, transport=transport)

    def close(self):
        self.client.close()

    def request(self, method, path, **kwargs):
        try:
            response = self.client.request(method, self.base + path, **kwargs)
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError
            if self.registrar == "cloudflare":
                if data.get("success") is not True or data.get("errors") or not isinstance(data.get("result"), dict):
                    raise ValueError
                return data["result"]
            if data.get("status") != "SUCCESS":
                raise ValueError
            return data
        except (httpx.HTTPError, ValueError, TypeError):
            raise ProviderError("Registrar request unavailable or unconfirmed") from None

    def quote(self, domain):
        self.policy.check(self.registrar, domain)
        result = {"registrar": self.registrar, "domain": domain, "mode": self.policy.mode,
                  "currency": "USD", "years": 1}
        try:
            if self.registrar == "porkbun":
                row = self.request("POST", "/checkDomain/" + domain, json={})["response"]
                if row["avail"] != "yes" or not (row["premium"] is False or row["premium"] == "no"):
                    return {**result, "state": "unavailable_or_premium"}
                renewal = row["additional"]["renewal"]
                registration = cents(row["price"])
                recurring = max(cents(renewal["price"]), cents(renewal.get("regularPrice", renewal["price"])))
            else:
                rows = self.request("POST", "/domain-check", json={"domains": [domain]})["domains"]
                if len(rows) != 1 or rows[0]["name"] != domain:
                    raise ValueError
                row = rows[0]
                if row["registrable"] is not True or row["tier"] != "standard":
                    return {**result, "state": "unavailable_or_premium"}
                pricing = row["pricing"]
                if pricing["currency"] != "USD":
                    raise ValueError
                registration, recurring = cents(pricing["registration_cost"]), cents(pricing["renewal_cost"])
        except (KeyError, TypeError, IndexError, ValueError, AttributeError):
            raise ProviderError("Unrecognized registrar quote") from None
        return {**result, "registration_cents": registration, "renewal_cents": recurring,
                "state": "eligible" if registration <= self.policy.max_registration_cents and
                recurring <= self.policy.max_renewal_cents else "over_budget"}

    def preflight(self, domain, quote):
        self.policy.check(self.registrar, domain)
        if self.registrar != "porkbun":
            return True
        result = self.request("POST", "/create/" + domain,
            json={"dryRun": True, "cost": 0, "agreeToTerms": "yes", "whoisPrivacy": True})
        return (result.get("dryRun") is True and result.get("wouldSucceed") is True
                and result.get("sufficientFunds") is True and result.get("domain") == domain
                and result.get("duration") == 1 and result.get("premium") is False
                and result.get("cost") == quote["registration_cents"])

    def purchase(self, domain, quote, operation_id):
        self.policy.check(self.registrar, domain)
        if (not self.policy.purchase_enabled or quote.get("state") != "eligible"
                or quote.get("domain") != domain or quote.get("registrar") != self.registrar
                or quote.get("mode") != self.policy.mode or quote.get("currency") != "USD"
                or quote.get("years") != 1
                or type(quote.get("registration_cents")) is not int
                or not 0 < quote["registration_cents"] <= self.policy.max_registration_cents
                or type(quote.get("renewal_cents")) is not int
                or not 0 < quote["renewal_cents"] <= self.policy.max_renewal_cents):
            raise PolicyError("Registration outside owner policy")
        if self.registrar == "porkbun":
            result = self.request("POST", "/create/" + domain,
                json={"cost": quote["registration_cents"], "agreeToTerms": "yes", "whoisPrivacy": True},
                headers={"Idempotency-Key": operation_id})
            if result.get("domain") != domain or result.get("cost") != quote["registration_cents"]:
                raise ProviderError("Registration receipt not verified")
        else:
            self.request("POST", "/registrations", json={"domain_name": domain, "years": 1,
                         "auto_renew": False, "privacy_mode": "redaction"})
        # Do not treat acceptance/order IDs as registration confirmation.
        return self.status(domain)

    def status(self, domain):
        self.policy.check(self.registrar, domain)
        if self.registrar == "porkbun":
            row = self.request("GET", "/get/" + domain).get("domain")
            if (isinstance(row, dict) and row.get("domain") == domain
                    and isinstance(row.get("expireDate"), str) and row["expireDate"]):
                return "registered"
            raise ProviderError("Registration not verified")
        row = self.request("GET", "/registrations/" + domain + "/registration-status")
        context = row.get("context")
        if not isinstance(context, dict):
            raise ProviderError("Registration identity not verified")
        resource = context.get("registration")
        if context.get("domain_name") != domain and not (isinstance(resource, dict) and
                                                        resource.get("domain_name") == domain):
            raise ProviderError("Registration identity not verified")
        state = row.get("state")
        if state == "succeeded" and row.get("completed") is True:
            record = self.request("GET", "/registrations/" + domain)
            if record.get("domain_name") == domain and record.get("status") == "active" and record.get("expires_at"):
                return "registered"
            raise ProviderError("Registration not verified")
        if state in ("pending", "in_progress") and row.get("completed") is False:
            return "pending"
        if state in ("action_required", "blocked"):
            return "action_required"
        if state == "failed" and row.get("completed") is True:
            return "failed"
        raise ProviderError("Registration state not verified")


class DomainWorkflow:
    def __init__(self, project, vault, transport=None, clock=time.time):
        self.project, self.vault, self.transport, self.clock = project, vault, transport, clock

    def adapter(self, registrar, domain):
        policy = self.project.domain
        if not policy:
            raise PolicyError("Domain policy not enrolled")
        policy.check(registrar, domain)
        credential = self.vault._read(self.project.slug, "registrar", credential_names(registrar)[0])
        return Registrar(policy, registrar, credential, self.transport)

    def enrollment(self):
        policy = self.project.domain
        if not policy:
            return {"state": "not_enrolled"}
        return {"state": "enrolled", **policy.manifest(),
                "credentials": {r: self.vault.exists(self.project.slug, "registrar", credential_names(r)[0])
                                for r in policy.registrars}}

    def quotes(self):
        if not self.project.domain:
            return {"state": "not_enrolled"}
        rows = []
        for r in self.project.domain.registrars:
            for d in self.project.domain.candidates:
                adapter = None
                try:
                    adapter = self.adapter(r, d)
                    rows.append(adapter.quote(d))
                except (PolicyError, ProviderError, VaultError):
                    rows.append({"registrar": r, "domain": d, "state": "unavailable_or_unenrolled"})
                finally:
                    if adapter:
                        adapter.close()
        return {"state": "quotes", "quotes": rows}

    def approve(self, registrar, domain, confirm):
        """Local CLI only: callback confirms the exact fetched quote and terms."""
        p = self.project
        if not p.domain or not p.domain.purchase_enabled or self.vault.domain_registration(p.slug, p.domain.mode):
            raise PolicyError("Domain purchase not enabled or already attempted")
        adapter = self.adapter(registrar, domain)
        try:
            quote = adapter.quote(domain)
            if quote["state"] != "eligible" or not adapter.preflight(domain, quote) or not confirm(quote):
                raise PolicyError("Exact eligible quote must be owner approved")
            approved = {"quote": quote, "fingerprint": adapter.fingerprint,
                        "expires": self.clock() + APPROVAL_TTL}
            self.vault._write(p.slug, "domain_approval", "APPROVED_QUOTE",
                              json.dumps(approved), replace=True)
            return {"state": "approved", **{k:v for k,v in quote.items() if k != "state"},
                    "expires_in_seconds": APPROVAL_TTL}
        finally:
            adapter.close()

    @staticmethod
    def public(row):
        if not row:
            return {"state": "not_attempted"}
        return {k: row[k] for k in ("mode", "domain", "registrar", "registration_cents", "renewal_cents", "state")}

    def register(self, registrar, domain):
        p = self.project
        if not p.domain or not p.domain.purchase_enabled:
            return {"state": "purchase_not_enabled"}
        adapter = self.adapter(registrar, domain)
        try:
            existing = self.vault.domain_registration(p.slug, p.domain.mode)
            if existing:
                return self.public(existing)
            try:
                approval = json.loads(self.vault._read(p.slug, "domain_approval", "APPROVED_QUOTE"))
                if (not isinstance(approval, dict) or approval["expires"] <= self.clock()
                        or approval["fingerprint"] != adapter.fingerprint
                        or approval["quote"]["domain"] != domain or approval["quote"]["registrar"] != registrar):
                    return {"state": "owner_approval_required"}
            except (VaultError, ValueError, KeyError, TypeError):
                return {"state": "owner_approval_required"}
            quote = adapter.quote(domain)
            if quote != approval["quote"] or quote["state"] != "eligible":
                return {"state": "quote_changed_approval_required"}
            if not adapter.preflight(domain, quote):
                return {"state": "purchase_preflight_failed"}
            if approval["expires"] <= self.clock():
                return {"state": "owner_approval_required"}
            operation_id = str(uuid.uuid4())
            if not self.vault.claim_domain(p.domain.mode, domain, p.slug, registrar, quote["registration_cents"],
                                           quote["renewal_cents"], adapter.fingerprint, operation_id):
                return {"state": "already_claimed_no_retry"}
            try:
                state = adapter.purchase(domain, quote, operation_id)
            except (ProviderError, PolicyError):
                state = "uncertain"
            self.vault.domain_state(p.slug, p.domain.mode, state)
            return self.public(self.vault.domain_registration(p.slug, p.domain.mode))
        finally:
            adapter.close()

    def status(self):
        p = self.project
        if not p.domain:
            return {"state": "not_enrolled"}
        row = self.vault.domain_registration(p.slug, p.domain.mode)
        if not row or row["state"] in ("registered", "failed"):
            return self.public(row)
        adapter = self.adapter(row["registrar"], row["domain"])
        try:
            if adapter.fingerprint != row["fingerprint"]:
                return {**self.public(row), "verification": "credential_changed"}
            try:
                state = adapter.status(row["domain"])
                self.vault.domain_state(p.slug, p.domain.mode, state)
            except ProviderError:
                return {**self.public(row), "verification": "unavailable_no_retry"}
            return self.public(self.vault.domain_registration(p.slug, p.domain.mode))
        finally:
            adapter.close()
