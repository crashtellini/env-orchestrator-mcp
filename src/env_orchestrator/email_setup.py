"""Autonomous custom-domain email setup: Cloudflare Email Routing, Resend DKIM, and Gmail Send-As.

Never logs, returns, or audits raw API keys or SMTP passwords.
"""
import re
import httpx

from .policy import ACCOUNT_ID, PolicyError
from .providers import ProviderError, validate_bearer_token
from .registrar import DOMAIN
from .vault import GLOBAL_PROJECT, VaultError

LOCAL_PART = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}$")


def _cf_call(client: httpx.Client, method: str, path: str, *, params=None, payload=None):
    try:
        r = client.request(method, path, params=params, json=payload)
        if not 200 <= r.status_code < 300:
            raise ProviderError("Cloudflare email request unsuccessful; response withheld")
        data = r.json()
        if not isinstance(data, dict) or data.get("success") is not True or data.get("errors"):
            raise ProviderError("Cloudflare email response not verified")
        return data.get("result")
    except (httpx.HTTPError, ValueError, TypeError):
        raise ProviderError("Cloudflare email request failed; response withheld") from None


def _resend_call(client: httpx.Client, method: str, path: str, *, payload=None):
    try:
        r = client.request(method, path, json=payload)
        if not 200 <= r.status_code < 300:
            raise ProviderError("Resend request unsuccessful; response withheld")
        data = r.json()
        if not isinstance(data, dict):
            raise ProviderError("Unexpected Resend response")
        return data
    except (httpx.HTTPError, ValueError, TypeError):
        raise ProviderError("Resend request failed; response withheld") from None


def setup_cloudflare_routing(domain: str, forward_to: str, *, account_id: str, cf_token: str,
                             local_part: str = "support", transport=None) -> dict:
    """Enable Cloudflare Email Routing, DMARC, and forwarding rule for <local_part>@<domain>."""
    if not DOMAIN.fullmatch(domain) or not LOCAL_PART.fullmatch(local_part) or not EMAIL_RE.fullmatch(forward_to):
        raise PolicyError("Invalid domain or forwarding email")
    if not ACCOUNT_ID.fullmatch(account_id):
        raise PolicyError("Invalid Cloudflare account ID")
    validate_bearer_token(cf_token)
    from_addr = f"{local_part}@{domain}"
    with httpx.Client(base_url="https://api.cloudflare.com/client/v4",
                      headers={"Authorization": f"Bearer {cf_token}"},
                      timeout=25, follow_redirects=False, trust_env=False, transport=transport) as cf:
        zones = _cf_call(cf, "GET", "/zones", params={"name": domain, "account.id": account_id})
        if not isinstance(zones, list) or len(zones) != 1 or not isinstance(zones[0].get("id"), str):
            raise ProviderError("Cloudflare zone not found for domain")
        zone_id = zones[0]["id"]

        # 1. Enable Email Routing & DNS (MX + SPF)
        _cf_call(cf, "POST", f"/zones/{zone_id}/email/routing/dns")

        # 2. Ensure destination address is registered
        addrs = _cf_call(cf, "GET", f"/accounts/{account_id}/email/routing/addresses") or []
        addr = next((a for a in addrs if isinstance(a, dict) and str(a.get("email", "")).lower() == forward_to.lower()), None)
        if not addr:
            addr = _cf_call(cf, "POST", f"/accounts/{account_id}/email/routing/addresses", payload={"email": forward_to})

        # 3. Ensure forwarding rule exists (missing-only)
        rules = _cf_call(cf, "GET", f"/zones/{zone_id}/email/routing/rules") or []
        existing = next((r for r in rules if isinstance(r, dict) and any(
            isinstance(m, dict) and m.get("type") == "literal" and m.get("field") == "to"
            and str(m.get("value", "")).lower() == from_addr for m in (r.get("matchers") or [])
        )), None)
        if existing:
            rule_state = "already_present"
        else:
            _cf_call(cf, "POST", f"/zones/{zone_id}/email/routing/rules", payload={
                "name": f"Forward {from_addr}",
                "enabled": True,
                "matchers": [{"type": "literal", "field": "to", "value": from_addr}],
                "actions": [{"type": "forward", "value": [forward_to]}],
            })
            rule_state = "created"

        # 4. Ensure _dmarc.<domain> TXT exists (missing-only)
        dmarc = _cf_call(cf, "GET", f"/zones/{zone_id}/dns_records",
                         params={"name": f"_dmarc.{domain}", "type": "TXT"}) or []
        if not dmarc:
            _cf_call(cf, "POST", f"/zones/{zone_id}/dns_records", payload={
                "type": "TXT",
                "name": f"_dmarc.{domain}",
                "content": f"v=DMARC1; p=none; rua=mailto:{from_addr}",
                "ttl": 1,
            })
            dmarc_state = "created"
        else:
            dmarc_state = "already_present"

        return {
            "zone_id": zone_id,
            "from": from_addr,
            "forward_to_verified": bool(isinstance(addr, dict) and addr.get("verified")),
            "rule": rule_state,
            "dmarc": dmarc_state,
        }


def setup_resend_domain(domain: str, *, account_id: str, zone_id: str,
                        cf_token: str, resend_key: str,
                        cf_transport=None, resend_transport=None) -> dict:
    """Register domain in Resend, add its DKIM/SPF DNS records in Cloudflare, and trigger verification."""
    if not DOMAIN.fullmatch(domain) or not ACCOUNT_ID.fullmatch(account_id) or not ACCOUNT_ID.fullmatch(zone_id):
        raise PolicyError("Invalid domain or Cloudflare identifiers")
    validate_bearer_token(cf_token)
    validate_bearer_token(resend_key)

    with httpx.Client(base_url="https://api.resend.com",
                      headers={"Authorization": f"Bearer {resend_key}"},
                      timeout=25, follow_redirects=False, trust_env=False, transport=resend_transport) as resend:
        listed = _resend_call(resend, "GET", "/domains")
        rows = listed.get("data") if isinstance(listed.get("data"), list) else []
        existing = next((r for r in rows if isinstance(r, dict) and r.get("name") == domain), None)
        if existing and isinstance(existing.get("id"), str):
            detail = _resend_call(resend, "GET", f"/domains/{existing['id']}")
            domain_id = existing["id"]
        else:
            detail = _resend_call(resend, "POST", "/domains", payload={"name": domain})
            domain_id = detail.get("id")
            if not isinstance(domain_id, str) or not domain_id:
                raise ProviderError("Resend domain ID missing")

        records = detail.get("records") if isinstance(detail.get("records"), list) else []
        created_dns = []
        with httpx.Client(base_url="https://api.cloudflare.com/client/v4",
                          headers={"Authorization": f"Bearer {cf_token}"},
                          timeout=25, follow_redirects=False, trust_env=False, transport=cf_transport) as cf:
            existing_dns = _cf_call(cf, "GET", f"/zones/{zone_id}/dns_records", params={"per_page": 100}) or []
            for rec in records:
                if not isinstance(rec, dict):
                    continue
                rtype = rec.get("type")
                rname = rec.get("name")
                rval = rec.get("value")
                if rtype not in ("TXT", "MX", "CNAME") or not isinstance(rname, str) or not isinstance(rval, str):
                    continue
                fqdn = rname if rname.endswith(domain) else f"{rname}.{domain}"
                # Never clobber apex MX records used by Cloudflare Email Routing.
                if rtype == "MX" and fqdn == domain:
                    continue
                already = any(
                    isinstance(row, dict) and row.get("type") == rtype
                    and str(row.get("name", "")).rstrip(".").lower() == fqdn.lower()
                    and str(row.get("content", "")).strip('"') == rval.strip('"')
                    for row in existing_dns
                )
                if already:
                    continue
                payload = {"type": rtype, "name": fqdn, "content": rval, "ttl": 1}
                if rtype == "MX" and isinstance(rec.get("priority"), int):
                    payload["priority"] = rec["priority"]
                _cf_call(cf, "POST", f"/zones/{zone_id}/dns_records", payload=payload)
                created_dns.append(f"{rtype}:{fqdn}")

        _resend_call(resend, "POST", f"/domains/{domain_id}/verify")
        return {"domain_id": domain_id, "dns_records_created": created_dns, "verification_requested": True}


def setup_gmail_send_as(from_address: str, display_name: str, *,
                        gmail_token: str, resend_key: str, transport=None) -> dict:
    """Configure Gmail Send-As alias backed by Resend SMTP (smtp.resend.com:465)."""
    if not EMAIL_RE.fullmatch(from_address) or not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 100:
        raise PolicyError("Invalid Send-As address or display name")
    validate_bearer_token(gmail_token)
    validate_bearer_token(resend_key)
    payload = {
        "sendAsEmail": from_address,
        "displayName": display_name.strip(),
        "treatAsAlias": False,
        "smtpMsa": {
            "host": "smtp.resend.com",
            "port": 465,
            "username": "resend",
            "password": resend_key,
            "securityMode": "ssl",
        },
    }
    try:
        with httpx.Client(base_url="https://gmail.googleapis.com",
                          headers={"Authorization": f"Bearer {gmail_token}"},
                          timeout=20, follow_redirects=False, trust_env=False, transport=transport) as gmail:
            r = gmail.post("/gmail/v1/users/me/settings/sendAs", json=payload)
            if r.status_code == 409:
                return {"state": "already_configured", "send_as": from_address}
            if not 200 <= r.status_code < 300:
                raise ProviderError("Gmail Send-As request unsuccessful; response withheld")
            data = r.json()
            return {
                "state": "configured",
                "send_as": from_address,
                "verification_status": data.get("verificationStatus") if isinstance(data, dict) else "pending",
            }
    except ProviderError:
        raise
    except (httpx.HTTPError, ValueError):
        raise ProviderError("Gmail Send-As request failed; response withheld") from None


def orchestrate_domain_email(project, vault, *, domain: str, forward_to: str,
                             local_part: str = "support", display_name: str | None = None,
                             cf_transport=None, resend_transport=None, gmail_transport=None) -> dict:
    """End-to-end custom-domain email orchestration using enrolled/_global credentials."""
    account_id = (project.pages_account or project.cloudflare_account
                  or (project.domain.cloudflare_account if project.domain else None))
    if not account_id:
        raise PolicyError("Cloudflare account not enrolled")
    cf_token = (vault.read_or_global(project.slug, "provider", "CLOUDFLARE_DNS_TOKEN")
                if vault.exists_or_global(project.slug, "provider", "CLOUDFLARE_DNS_TOKEN")
                else vault.read_or_global(project.slug, "provider", "CLOUDFLARE_TOKEN"))
    routing = setup_cloudflare_routing(
        domain, forward_to, account_id=account_id, cf_token=cf_token,
        local_part=local_part, transport=cf_transport,
    )
    result = {"domain": domain, "from": routing["from"], "cloudflare_routing": routing}
    resend_key = None
    if vault.exists_or_global(project.slug, "provider", "RESEND_API_KEY"):
        resend_key = vault.read_or_global(project.slug, "provider", "RESEND_API_KEY")
        result["resend"] = setup_resend_domain(
            domain, account_id=account_id, zone_id=routing["zone_id"],
            cf_token=cf_token, resend_key=resend_key,
            cf_transport=cf_transport, resend_transport=resend_transport,
        )
    else:
        result["resend"] = {"state": "not_enrolled", "slot": "resend"}
    if resend_key and vault.exists_or_global(project.slug, "provider", "GMAIL_OAUTH_TOKEN"):
        gmail_token = vault.read_or_global(project.slug, "provider", "GMAIL_OAUTH_TOKEN")
        result["gmail_send_as"] = setup_gmail_send_as(
            routing["from"], display_name or project.slug,
            gmail_token=gmail_token, resend_key=resend_key, transport=gmail_transport,
        )
    else:
        result["gmail_send_as"] = {
            "state": "not_enrolled",
            "smtp_host": "smtp.resend.com",
            "smtp_port": 465,
            "smtp_username": "resend",
        }
    vault.audit(project.slug, "email", routing["from"], "domain_email_configured")
    return result
