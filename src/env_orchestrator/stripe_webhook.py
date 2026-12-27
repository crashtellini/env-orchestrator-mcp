"""Policy-bound Stripe test endpoint creation using the provider REST API."""
import hashlib
import json
import re

import httpx

from .deploy import PagesPreviewDeployment
from .downstream import validate_token
from .providers import ProviderError


EVENTS = frozenset({"checkout.session.completed", "checkout.session.async_payment_succeeded",
                    "checkout.session.async_payment_failed", "checkout.session.expired",
                    "payment_intent.succeeded", "payment_intent.payment_failed",
                    "charge.refunded"})


class StripeWebhook:
    def __init__(self, project, vault, token, *, transport=None, pages_factory=None):
        validate_token("stripe", token)
        self.project, self.vault = project, vault
        self.pages_factory = pages_factory
        self.client = httpx.Client(base_url="https://api.stripe.com", timeout=20,
            headers={"Authorization": "Bearer " + token}, follow_redirects=False,
            trust_env=False, transport=transport)

    def close(self):
        self.client.close()

    def _json(self, method, **kwargs):
        try:
            r = self.client.request(method, "/v1/webhook_endpoints", **kwargs)
            if r.status_code != 200:
                raise ProviderError("Stripe request unsuccessful; response withheld")
            obj = r.json()
            if not isinstance(obj, dict):
                raise ProviderError("Unexpected Stripe response")
            return obj
        except (httpx.HTTPError, ValueError):
            raise ProviderError("Stripe request failed; response withheld") from None

    def _url(self, path):
        p = self.project
        if (not p.pages_deploy or not p.deploy_branch or not p.pages_project
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", p.pages_project)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", p.deploy_branch)
                or not re.fullmatch(r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){0,8}", path)):
            raise ProviderError("Webhook requires a fixed Pages preview branch and path")
        return f"https://{p.deploy_branch}.{p.pages_project}.pages.dev{path}"

    def _assert_action(self, action, args):
        self.project.assert_write("preview")
        if not any(a == action for s in self.project.downstreams if s.provider == "stripe"
                   and s.sandbox_writes for a in s.actions) or action.operation != "create_webhook" or json.loads(action.args_json) != args:
            raise ProviderError("Webhook action not enrolled")
    def preflight(self, action, args):
        self._assert_action(action, args)
        url = self._url(args["path"])
        events = args["enabled_events"]
        if not events or not set(events) <= EVENTS:
            raise ProviderError("Unapproved webhook events")
        # Provider metadata must confirm the target is still a non-production
        # branch of the exact linked repository. May be registered before first build.
        check = self.pages_factory() if self.pages_factory else PagesPreviewDeployment(
            self.project, self.vault,
            self.vault._read(self.project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN"),
            self.vault._read(self.project.slug, "provider", "GITHUB_TOKEN"))
        try:
            check._preflight()
        finally:
            check.close()
        inventory = self._json("GET", params={"limit": 100})
        rows = inventory.get("data")
        if inventory.get("has_more") is not False or not isinstance(rows, list) or any(
                not isinstance(row, dict) or row.get("livemode") is not False
                or not isinstance(row.get("url"), str) for row in rows):
            raise ProviderError("Incomplete or non-sandbox webhook inventory")
        if any(row["url"] == url for row in rows):
            raise ProviderError("Existing webhook must be adopted manually")
        return url

    def create(self, action, args, url):
        # The durable local claim is made by Gateway immediately before this call.
        # No retry after an ambiguous result, even though Stripe accepts idempotency keys.
        self._assert_action(action, args)
        if url != self._url(args["path"]):
            raise ProviderError("Webhook identity mismatch")
        idem = hashlib.sha256((self.project.slug + "|" + action.name + "|" + url).encode()).hexdigest()
        payload = {"url": url, "enabled_events[]": list(args["enabled_events"]), "connect": "false"}
        obj = self._json("POST", headers={"Idempotency-Key": "env-orchestrator-" + idem}, data=payload)
        did, secret = obj.get("id"), obj.get("secret")
        if (obj.get("object") != "webhook_endpoint" or obj.get("livemode") is not False
                or obj.get("url") != url or obj.get("status") != "enabled"
                or not isinstance(obj.get("enabled_events"), list)
                or sorted(obj["enabled_events"]) != sorted(args["enabled_events"])
                or not isinstance(did, str) or not re.fullmatch(r"we_[A-Za-z0-9]{1,100}", did)
                or not isinstance(secret, str) or not re.fullmatch(r"whsec_[A-Za-z0-9_]{1,256}", secret)):
            raise ProviderError("Unverified webhook result")
        return did, secret
