"""Upfront one-shot session grants and Cloudflare Pages Direct Upload engine.

Enables an agent to go from a built local directory straight to a live
https://<slug>.pages.dev deployment (and optional custom domain + DNS + email)
under a single upfront owner-approved session grant—without requiring Wrangler,
manual Cloudflare dashboard clicks, or mid-flight terminal interruptions.

Never exposes credentials or uploads dotfiles/secret files.
"""
import base64
from contextlib import closing
import json
import mimetypes
import os
from pathlib import Path
import re
import struct
import time
import uuid

import httpx

from .policy import ACCOUNT_ID, BRANCH, HEALTH_PATH, PolicyError
from .providers import ProviderError, validate_bearer_token
from .registrar import (
    DOMAIN,
    REGISTRARS,
    DomainPolicy,
    Registrar,
    credential_names,
    validate_registrant_contact,
)
from .vault import GLOBAL_PROJECT, VaultError

SESSION_ENV = "oneshot_sessions"
PAGES_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,57}$")
HOSTNAME = re.compile(r"(?!xn--)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|dev|app)")
MAX_SESSION_TTL = 86400
DEFAULT_SESSION_TTL = 7200
MAX_FILES = 5000
MAX_FILE_BYTES = 25 * 1024 * 1024
UPLOAD_BATCH_BYTES = 35 * 1024 * 1024
UPLOAD_BATCH_FILES = 250

_SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"})
_SKIP_FILE_RE = re.compile(
    r"^(?:\.env(?:\..+)?|\.dev\.vars(?:\..+)?|\.DS_Store|Thumbs\.db|.*\.pem|.*\.key|.*\.p12|.*\.pfx|.*sqlite3?)$",
    re.I,
)

# --- Pure-Python BLAKE3 (official specification, zero external C dependencies) ---

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1
_CHUNK_END = 2
_PARENT = 4
_ROOT = 8
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _b3_compress(cv, block: bytes, counter: int, block_len: int, flags: int):
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _MASK32, (counter >> 32) & _MASK32, block_len, flags,
    ]
    for r in range(7):
        for a, b, c, d, mx, my in (
            (0, 4, 8, 12, m[0], m[1]), (1, 5, 9, 13, m[2], m[3]),
            (2, 6, 10, 14, m[4], m[5]), (3, 7, 11, 15, m[6], m[7]),
            (0, 5, 10, 15, m[8], m[9]), (1, 6, 11, 12, m[10], m[11]),
            (2, 7, 8, 13, m[12], m[13]), (3, 4, 9, 14, m[14], m[15]),
        ):
            s[a] = (s[a] + s[b] + mx) & _MASK32
            s[d] = _rotr32(s[d] ^ s[a], 16)
            s[c] = (s[c] + s[d]) & _MASK32
            s[b] = _rotr32(s[b] ^ s[c], 12)
            s[a] = (s[a] + s[b] + my) & _MASK32
            s[d] = _rotr32(s[d] ^ s[a], 8)
            s[c] = (s[c] + s[d]) & _MASK32
            s[b] = _rotr32(s[b] ^ s[c], 7)
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3_digest(data: bytes) -> bytes:
    """Compute a 32-byte BLAKE3 digest per the official BLAKE3 specification."""
    if not data:
        out = _b3_compress(_B3_IV, b"", 0, 0, _CHUNK_START | _CHUNK_END | _ROOT)
        return struct.pack("<8I", *out[:8])

    cv_stack: list[tuple[int, ...]] = []

    def parent_output(left, right):
        block = struct.pack("<8I8I", *left, *right)
        return (_B3_IV, block, 0, 64, _PARENT)

    def parent_cv(left, right):
        args = parent_output(left, right)
        return tuple(_b3_compress(*args)[:8])

    chunk_counter = 0
    pos = 0
    total = len(data)
    last_output = None

    while pos < total or (total == 0 and chunk_counter == 0):
        chunk = data[pos:pos + 1024]
        pos += len(chunk)
        is_last_chunk = pos >= total
        cv = _B3_IV
        bpos = 0
        blocks_compressed = 0
        if not chunk:
            last_output = (cv, b"", chunk_counter, 0, _CHUNK_START | _CHUNK_END)
        else:
            while bpos < len(chunk):
                block = chunk[bpos:bpos + 64]
                bpos += len(block)
                fl = 0
                if blocks_compressed == 0:
                    fl |= _CHUNK_START
                if bpos >= len(chunk):
                    fl |= _CHUNK_END
                    last_output = (cv, block, chunk_counter, len(block), fl)
                else:
                    cv = tuple(_b3_compress(cv, block, chunk_counter, len(block), fl)[:8])
                blocks_compressed += 1
        if not is_last_chunk:
            new_cv = tuple(_b3_compress(*last_output)[:8])
            chunk_counter += 1
            total_chunks = chunk_counter
            while (total_chunks & 1) == 0:
                new_cv = parent_cv(cv_stack.pop(), new_cv)
                total_chunks >>= 1
            cv_stack.append(new_cv)

    output = last_output
    while cv_stack:
        right = tuple(_b3_compress(*output)[:8])
        output = parent_output(cv_stack.pop(), right)
    cv_f, blk_f, cnt_f, blen_f, fl_f = output
    words = _b3_compress(cv_f, blk_f, cnt_f, blen_f, fl_f | _ROOT)
    return struct.pack("<8I", *words[:8])


def cloudflare_asset_key(file_bytes: bytes, rel_path: str) -> str:
    """Compute Wrangler-compatible 32-hex Cloudflare Pages asset key."""
    _, ext = os.path.splitext(rel_path)
    ext_clean = ext.lstrip(".")
    b64 = base64.b64encode(file_bytes)
    return blake3_digest(b64 + ext_clean.encode("utf-8")).hex()[:32]


# --- Upfront One-Shot Session Grants ---

DEFAULT_MAX_DOMAIN_CENTS = 1500
MAX_ALLOWED_DOMAIN_CENTS = 10000


def oneshot_approval_phrase(
    slug: str,
    *,
    custom_domain: str | None = None,
    allow_purchase_domain: bool = False,
    max_domain_cents: int | None = None,
) -> str:
    """Exact owner confirmation phrase bound to slug and optional domain purchase cap."""
    if allow_purchase_domain:
        if not custom_domain or not isinstance(max_domain_cents, int) or max_domain_cents <= 0:
            raise PolicyError("Domain purchase approval requires both custom_domain and max_domain_cents")
        return f"APPROVE ONESHOT {slug} BUY {custom_domain.lower()} MAX ${max_domain_cents / 100:.2f}"
    return f"APPROVE ONESHOT {slug}"


def approve_oneshot_session(
    vault,
    slug: str,
    *,
    ttl_seconds: int = DEFAULT_SESSION_TTL,
    allow_create_pages: bool = True,
    allow_deploy: bool = True,
    custom_domain: str | None = None,
    allow_purchase_domain: bool = False,
    max_domain_cents: int | None = None,
    registrar: str = "cloudflare",
    domain_mode: str = "live",
    allow_email: bool = False,
    account_id: str | None = None,
    clock=time.time,
) -> dict:
    """Record an owner-approved, time-bounded one-shot session grant in the vault."""
    if not isinstance(slug, str) or not PAGES_SLUG.fullmatch(slug):
        raise PolicyError("Invalid project slug for one-shot session (lowercase letters, digits, hyphens)")
    if not isinstance(ttl_seconds, int) or not 60 <= ttl_seconds <= MAX_SESSION_TTL:
        raise PolicyError("One-shot session TTL must be between 60 and 86400 seconds")
    if custom_domain is not None:
        if not isinstance(custom_domain, str) or not HOSTNAME.fullmatch(custom_domain.lower()):
            raise PolicyError("Invalid custom domain in one-shot session grant")
        custom_domain = custom_domain.lower()
    if allow_purchase_domain:
        if not custom_domain or not DOMAIN.fullmatch(custom_domain):
            raise PolicyError("An apex custom_domain (e.g. mysite.com) is required when allow_purchase_domain is True")
        if max_domain_cents is None:
            max_domain_cents = DEFAULT_MAX_DOMAIN_CENTS
        if type(max_domain_cents) is not int or not 100 <= max_domain_cents <= MAX_ALLOWED_DOMAIN_CENTS:
            raise PolicyError(f"max_domain_cents must be an integer between 100 ($1.00) and {MAX_ALLOWED_DOMAIN_CENTS} ($100.00)")
        if registrar not in REGISTRARS:
            raise PolicyError("Registrar must be 'cloudflare' or 'porkbun'")
        if domain_mode not in ("live", "sandbox"):
            raise PolicyError("domain_mode must be 'live' or 'sandbox'")
    elif max_domain_cents is not None:
        if type(max_domain_cents) is not int or not 100 <= max_domain_cents <= MAX_ALLOWED_DOMAIN_CENTS:
            raise PolicyError(f"max_domain_cents must be an integer between 100 and {MAX_ALLOWED_DOMAIN_CENTS}")
    if account_id is not None:
        if not isinstance(account_id, str) or not ACCOUNT_ID.fullmatch(account_id):
            raise PolicyError("Invalid Cloudflare account ID")
    now = int(clock())
    grant = {
        "slug": slug,
        "approved_at": now,
        "expires_at": now + ttl_seconds,
        "allow_create_pages": bool(allow_create_pages),
        "allow_deploy": bool(allow_deploy),
        "custom_domain": custom_domain,
        "allow_purchase_domain": bool(allow_purchase_domain),
        "max_domain_cents": max_domain_cents if allow_purchase_domain else None,
        "registrar": registrar if allow_purchase_domain else None,
        "domain_mode": domain_mode if allow_purchase_domain else None,
        "allow_email": bool(allow_email),
        "account_id": account_id,
    }
    vault._write(GLOBAL_PROJECT, SESSION_ENV, slug, json.dumps(grant, separators=(",", ":")), replace=True)
    vault.audit(GLOBAL_PROJECT, SESSION_ENV, slug, "oneshot_session_approved")
    return grant


def get_oneshot_session(vault, slug: str, *, clock=time.time) -> dict | None:
    """Return active one-shot session grant for slug, or None if missing/expired."""
    if not isinstance(slug, str) or not PAGES_SLUG.fullmatch(slug):
        return None
    if not vault.exists(GLOBAL_PROJECT, SESSION_ENV, slug):
        return None
    try:
        grant = json.loads(vault._read(GLOBAL_PROJECT, SESSION_ENV, slug))
    except (VaultError, ValueError):
        return None
    if not isinstance(grant, dict) or grant.get("slug") != slug:
        return None
    expires_at = grant.get("expires_at")
    if not isinstance(expires_at, (int, float)) or clock() > expires_at:
        return None
    return grant


def list_oneshot_sessions(vault, *, clock=time.time) -> list[dict]:
    """List all currently active (unexpired) one-shot session grants (no secrets)."""
    now = clock()
    active = []
    with closing(vault._connect()) as db:
        rows = db.execute(
            "SELECT name FROM secrets WHERE project=? AND environment=? ORDER BY name",
            (GLOBAL_PROJECT, SESSION_ENV),
        ).fetchall()
    for (slug,) in rows:
        grant = get_oneshot_session(vault, slug, clock=lambda: now)
        if grant is not None:
            active.append(grant)
    return active


def revoke_oneshot_session(vault, slug: str) -> bool:
    """Immediately revoke an active one-shot session grant."""
    if not isinstance(slug, str) or not PAGES_SLUG.fullmatch(slug):
        raise PolicyError("Invalid project slug")
    with closing(vault._connect()) as db, db:
        cur = db.execute(
            "DELETE FROM secrets WHERE project=? AND environment=? AND name=?",
            (GLOBAL_PROJECT, SESSION_ENV, slug),
        )
        if cur.rowcount:
            db.execute(
                "INSERT INTO audit(project,environment,name,action) VALUES (?,?,?,?)",
                (GLOBAL_PROJECT, SESSION_ENV, slug, "oneshot_session_revoked"),
            )
        return bool(cur.rowcount)


# --- Safe Static Asset Collector ---

def collect_static_assets(directory: Path) -> list[dict]:
    """Collect safe deployable files from a local build directory (never dotfiles/secrets)."""
    root = Path(directory).expanduser()
    if not root.exists() or not root.is_dir():
        raise PolicyError("Build output directory does not exist")
    root_resolved = root.resolve(strict=True)
    assets = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if _SKIP_FILE_RE.fullmatch(fname):
                continue
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            st = fpath.lstat()
            if st.st_size > MAX_FILE_BYTES:
                raise PolicyError(f"Asset exceeds Cloudflare Pages 25 MiB file limit: {fname}")
            rel = fpath.relative_to(root_resolved).as_posix()
            # Ensure resolved path stays strictly inside root_resolved.
            if not str(fpath.resolve(strict=True)).startswith(str(root_resolved) + os.sep):
                continue
            raw = fpath.read_bytes()
            key = cloudflare_asset_key(raw, rel)
            mime, _ = mimetypes.guess_type(fname)
            assets.append({
                "path": "/" + rel,
                "key": key,
                "b64": base64.b64encode(raw).decode("ascii"),
                "content_type": mime or "application/octet-stream",
                "size": len(raw),
            })
            if len(assets) > MAX_FILES:
                raise PolicyError(f"Build directory exceeds {MAX_FILES} files")
    if not assets:
        raise PolicyError("Build directory contains no deployable files")
    return assets


# --- Cloudflare Pages Direct Upload & Custom Domain ---

def _cf_json(client: httpx.Client, method: str, path: str, *, params=None, payload=None,
             files=None, data=None, headers=None, allow_404: bool = False):
    try:
        r = client.request(method, path, params=params, json=payload, files=files, data=data, headers=headers)
        if allow_404 and r.status_code == 404:
            return None
        if not 200 <= r.status_code < 300:
            raise ProviderError(f"Cloudflare API request failed (status {r.status_code}); body withheld")
        obj = r.json()
        if not isinstance(obj, dict) or obj.get("success") is not True:
            raise ProviderError("Cloudflare API response unsuccessful; body withheld")
        return obj.get("result")
    except ProviderError:
        raise
    except (httpx.HTTPError, ValueError, TypeError):
        raise ProviderError("Cloudflare API request unavailable; body withheld") from None


def _resolve_account_id(cf: httpx.Client, account_id: str | None) -> str:
    if account_id:
        if not ACCOUNT_ID.fullmatch(account_id):
            raise PolicyError("Invalid Cloudflare account ID")
        return account_id
    accts = _cf_json(cf, "GET", "/accounts")
    if not isinstance(accts, list) or len(accts) != 1 or not isinstance(accts[0].get("id"), str):
        raise ProviderError("Could not uniquely resolve Cloudflare account ID; supply account_id explicitly")
    aid = accts[0]["id"]
    if not ACCOUNT_ID.fullmatch(aid):
        raise ProviderError("Invalid Cloudflare account ID returned")
    return aid


def bootstrap_pages_site(
    vault,
    slug: str,
    directory: str | Path,
    *,
    account_id: str | None = None,
    production_branch: str = "main",
    health_path: str | None = "/",
    pages_transport=None,
    health_transport=None,
    clock=time.time,
    sleep=time.sleep,
) -> dict:
    """Create (if missing) a Cloudflare Pages project and Direct Upload a local build directory."""
    if not isinstance(slug, str) or not PAGES_SLUG.fullmatch(slug):
        raise PolicyError("Invalid Cloudflare Pages project slug")
    if not isinstance(production_branch, str) or not BRANCH.fullmatch(production_branch):
        raise PolicyError("Invalid production branch name")
    if health_path is not None and not HEALTH_PATH.fullmatch(health_path):
        raise PolicyError("Invalid health check path")

    grant = get_oneshot_session(vault, slug, clock=clock)
    if grant is None or not grant.get("allow_deploy"):
        raise PolicyError("Active owner-approved one-shot session grant required for this project slug")

    effective_acct = account_id or grant.get("account_id")
    if grant.get("account_id") and account_id and grant["account_id"] != account_id:
        raise PolicyError("Requested account_id does not match approved one-shot session grant")

    token = vault.read_or_global(slug, "provider", "CLOUDFLARE_PAGES_TOKEN")
    validate_bearer_token(token)
    assets = collect_static_assets(Path(directory))

    with httpx.Client(
        base_url="https://api.cloudflare.com/client/v4",
        headers={"Authorization": f"Bearer {token}"},
        timeout=45,
        follow_redirects=False,
        trust_env=False,
        transport=pages_transport,
    ) as cf:
        acct = _resolve_account_id(cf, effective_acct)
        proj_path = f"/accounts/{acct}/pages/projects/{slug}"
        existing = _cf_json(cf, "GET", proj_path, allow_404=True)
        project_created = False
        if existing is None:
            if not grant.get("allow_create_pages"):
                raise PolicyError("One-shot session grant does not authorize creating a new Pages project")
            _cf_json(cf, "POST", f"/accounts/{acct}/pages/projects", payload={
                "name": slug,
                "production_branch": production_branch,
            })
            project_created = True
            vault.audit(GLOBAL_PROJECT, "pages", slug, "pages_project_created")

        # 1. Obtain short-lived Direct Upload JWT
        tok_res = _cf_json(cf, "GET", f"{proj_path}/upload-token")
        jwt = tok_res.get("jwt") if isinstance(tok_res, dict) else None
        if not isinstance(jwt, str) or not jwt:
            raise ProviderError("Cloudflare Pages upload token unavailable")
        jwt_headers = {"Authorization": f"Bearer {jwt}"}

        # 2. Check missing hashes
        manifest = {a["path"]: a["key"] for a in assets}
        unique_by_key = {a["key"]: a for a in assets}
        all_hashes = sorted(unique_by_key.keys())
        missing = _cf_json(cf, "POST", "/pages/assets/check-missing",
                           payload={"hashes": all_hashes}, headers=jwt_headers)
        if not isinstance(missing, list):
            missing = all_hashes
        missing_set = {h for h in missing if isinstance(h, str) and h in unique_by_key}

        # 3. Upload missing assets in bounded batches
        batch: list[dict] = []
        batch_bytes = 0
        for h in sorted(missing_set):
            item = unique_by_key[h]
            entry = {
                "key": item["key"],
                "value": item["b64"],
                "metadata": {"contentType": item["content_type"]},
                "base64": True,
            }
            est = len(item["b64"]) + 128
            if batch and (len(batch) >= UPLOAD_BATCH_FILES or batch_bytes + est > UPLOAD_BATCH_BYTES):
                _cf_json(cf, "POST", "/pages/assets/upload", payload=batch, headers=jwt_headers)
                batch, batch_bytes = [], 0
            batch.append(entry)
            batch_bytes += est
        if batch:
            _cf_json(cf, "POST", "/pages/assets/upload", payload=batch, headers=jwt_headers)

        # 4. Upsert manifest hashes
        _cf_json(cf, "POST", "/pages/assets/upsert-hashes",
                 payload={"hashes": all_hashes}, headers=jwt_headers)

        # 5. Create deployment referencing manifest
        deploy = _cf_json(
            cf, "POST", f"{proj_path}/deployments",
            files={"manifest": (None, json.dumps(manifest, separators=(",", ":")))},
            data={"branch": production_branch},
        )
        if not isinstance(deploy, dict) or not isinstance(deploy.get("id"), str):
            raise ProviderError("Cloudflare Pages deployment receipt missing")
        dep_id = deploy["id"]
        dep_url = deploy.get("url") if isinstance(deploy.get("url"), str) else f"https://{slug}.pages.dev"
        stage = deploy.get("latest_stage") if isinstance(deploy.get("latest_stage"), dict) else {}
        status = stage.get("status", "active")

        for _ in range(10):
            if status in ("success", "failure", "canceled"):
                break
            sleep(1)
            polled = _cf_json(cf, "GET", f"{proj_path}/deployments/{dep_id}")
            if isinstance(polled, dict):
                stage = polled.get("latest_stage") if isinstance(polled.get("latest_stage"), dict) else {}
                status = stage.get("status", status)
                if isinstance(polled.get("url"), str):
                    dep_url = polled["url"]

    live_url = f"https://{slug}.pages.dev"
    health = None
    health_status = None
    if status == "success" and health_path is not None:
        if health_transport is not None:
            try:
                with httpx.Client(timeout=10, follow_redirects=False, trust_env=False,
                                  transport=health_transport) as hc:
                    r = hc.get(live_url + health_path)
                    health_status = r.status_code
                    health = "passed" if 200 <= r.status_code < 400 else "not_passed"
            except httpx.HTTPError:
                health = "unavailable"
        else:
            from .launch_adapters import public_https_status
            code = public_https_status(f"{slug}.pages.dev", health_path)
            if code is None:
                health = "unavailable"
            else:
                health_status = code
                health = "passed" if 200 <= code < 400 else "not_passed"

    vault.audit(GLOBAL_PROJECT, "pages", slug, f"pages_direct_deploy:{status}")
    return {
        "state": "live" if status == "success" else status,
        "slug": slug,
        "account_id": acct,
        "project_created": project_created,
        "deployment_id": dep_id,
        "url": live_url,
        "deployment_url": dep_url,
        "files_total": len(assets),
        "files_uploaded": len(missing_set),
        **({"health": health} if health is not None else {}),
        **({"health_status": health_status} if health_status is not None else {}),
    }


def attach_custom_domain(
    vault,
    slug: str,
    domain: str,
    *,
    account_id: str | None = None,
    forward_email_to: str | None = None,
    pages_transport=None,
    dns_transport=None,
    resend_transport=None,
    clock=time.time,
) -> dict:
    """Attach an upfront-approved custom domain to a Pages project and create missing CNAME DNS."""
    if not isinstance(slug, str) or not PAGES_SLUG.fullmatch(slug):
        raise PolicyError("Invalid project slug")
    if not isinstance(domain, str) or not HOSTNAME.fullmatch(domain.lower()):
        raise PolicyError("Invalid domain name")
    domain = domain.lower()

    grant = get_oneshot_session(vault, slug, clock=clock)
    if grant is None or grant.get("custom_domain") != domain:
        raise PolicyError("Active one-shot session grant authorizing this exact custom domain is required")

    effective_acct = account_id or grant.get("account_id")
    pages_tok = vault.read_or_global(slug, "provider", "CLOUDFLARE_PAGES_TOKEN")
    validate_bearer_token(pages_tok)
    dns_tok = (vault.read_or_global(slug, "provider", "CLOUDFLARE_DNS_TOKEN")
               if vault.exists_or_global(slug, "provider", "CLOUDFLARE_DNS_TOKEN")
               else pages_tok)
    validate_bearer_token(dns_tok)

    apex = ".".join(domain.split(".")[-2:])
    www_domain = f"www.{domain}" if domain == apex else None

    with httpx.Client(
        base_url="https://api.cloudflare.com/client/v4",
        headers={"Authorization": f"Bearer {pages_tok}"},
        timeout=30,
        follow_redirects=False,
        trust_env=False,
        transport=pages_transport,
    ) as cf_pages:
        acct = _resolve_account_id(cf_pages, effective_acct)
        domains_path = f"/accounts/{acct}/pages/projects/{slug}/domains"
        existing_domains = _cf_json(cf_pages, "GET", domains_path) or []
        existing_names = {str(d.get("name", "")).lower() for d in existing_domains if isinstance(d, dict)}
        if domain not in existing_names:
            _cf_json(cf_pages, "POST", domains_path, payload={"name": domain})
            domain_attach = "attached"
        else:
            domain_attach = "already_attached"
        www_attach = None
        if www_domain:
            if www_domain not in existing_names:
                _cf_json(cf_pages, "POST", domains_path, payload={"name": www_domain})
                www_attach = "attached"
            else:
                www_attach = "already_attached"

    # Missing-only CNAME records in Cloudflare DNS zone (apex + www)
    with httpx.Client(
        base_url="https://api.cloudflare.com/client/v4",
        headers={"Authorization": f"Bearer {dns_tok}"},
        timeout=30,
        follow_redirects=False,
        trust_env=False,
        transport=dns_transport or pages_transport,
    ) as cf_dns:
        zones = _cf_json(cf_dns, "GET", "/zones", params={"name": apex, "account.id": acct}) or []
        if not isinstance(zones, list) or len(zones) != 1 or not isinstance(zones[0].get("id"), str):
            raise ProviderError("Cloudflare DNS zone not found for domain")
        zone_id = zones[0]["id"]
        records = _cf_json(cf_dns, "GET", f"/zones/{zone_id}/dns_records", params={"name": domain}) or []
        if records:
            dns_state = "already_present"
        else:
            _cf_json(cf_dns, "POST", f"/zones/{zone_id}/dns_records", payload={
                "type": "CNAME",
                "name": domain,
                "content": f"{slug}.pages.dev",
                "proxied": True,
                "ttl": 1,
            })
            dns_state = "created"
        www_dns_state = None
        if www_domain:
            www_records = _cf_json(cf_dns, "GET", f"/zones/{zone_id}/dns_records", params={"name": www_domain}) or []
            if www_records:
                www_dns_state = "already_present"
            else:
                _cf_json(cf_dns, "POST", f"/zones/{zone_id}/dns_records", payload={
                    "type": "CNAME",
                    "name": www_domain,
                    "content": f"{slug}.pages.dev",
                    "proxied": True,
                    "ttl": 1,
                })
                www_dns_state = "created"

    result = {
        "state": "attached",
        "slug": slug,
        "domain": domain,
        "url": f"https://{domain}",
        "pages_domain": domain_attach,
        "dns_record": dns_state,
        **({"www_domain": www_domain, "www_pages_domain": www_attach, "www_dns_record": www_dns_state} if www_domain else {}),
    }

    if forward_email_to:
        if not grant.get("allow_email"):
            raise PolicyError("One-shot session grant does not authorize domain email setup")
        from .email_setup import setup_cloudflare_routing, setup_resend_domain
        routing = setup_cloudflare_routing(
            apex, forward_email_to, account_id=acct, cf_token=dns_tok,
            transport=dns_transport or pages_transport,
        )
        result["email_routing"] = routing
        if vault.exists_or_global(slug, "provider", "RESEND_API_KEY"):
            resend_key = vault.read_or_global(slug, "provider", "RESEND_API_KEY")
            result["resend"] = setup_resend_domain(
                apex, account_id=acct, zone_id=routing["zone_id"],
                cf_token=dns_tok, resend_key=resend_key,
                cf_transport=dns_transport or pages_transport,
                resend_transport=resend_transport,
            )

    vault.audit(GLOBAL_PROJECT, "pages", f"{slug}:{domain}", "custom_domain_attached")
    return result


def _resolve_global_account(vault, slug: str, account_id: str | None, pages_transport=None) -> str:
    if account_id:
        if not ACCOUNT_ID.fullmatch(account_id):
            raise PolicyError("Invalid Cloudflare account ID")
        return account_id
    tok = (vault.read_or_global(slug, "provider", "CLOUDFLARE_PAGES_TOKEN")
           if vault.exists_or_global(slug, "provider", "CLOUDFLARE_PAGES_TOKEN")
           else vault.read_or_global(slug, "registrar", "CLOUDFLARE_REGISTRAR_TOKEN"))
    validate_bearer_token(tok)
    with httpx.Client(
        base_url="https://api.cloudflare.com/client/v4",
        headers={"Authorization": f"Bearer {tok}"},
        timeout=25,
        follow_redirects=False,
        trust_env=False,
        transport=pages_transport,
    ) as cf:
        return _resolve_account_id(cf, None)


def _registrar_adapter(
    vault,
    slug: str,
    domain: str,
    *,
    registrar: str = "cloudflare",
    max_domain_cents: int = DEFAULT_MAX_DOMAIN_CENTS,
    mode: str = "live",
    purchase_enabled: bool = False,
    account_id: str | None = None,
    pages_transport=None,
    registrar_transport=None,
) -> tuple[Registrar, DomainPolicy]:
    if registrar not in REGISTRARS:
        raise PolicyError("Unsupported registrar")
    if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.lower()):
        raise PolicyError("Invalid domain name (supported TLDs: .com, .net, .org, .dev, .app)")
    domain = domain.lower()
    if type(max_domain_cents) is not int or not 100 <= max_domain_cents <= MAX_ALLOWED_DOMAIN_CENTS:
        raise PolicyError(f"max_domain_cents must be between 100 and {MAX_ALLOWED_DOMAIN_CENTS}")
    acct = _resolve_global_account(vault, slug, account_id, pages_transport=pages_transport) if registrar == "cloudflare" else None
    policy = DomainPolicy(
        registrars=(registrar,),
        candidates=(domain,),
        mode=mode,
        max_registration_cents=max_domain_cents,
        max_renewal_cents=max_domain_cents,
        cloudflare_account=acct,
        purchase_enabled=purchase_enabled,
    )
    cred_name = credential_names(registrar)[0]
    credential = vault.read_or_global(slug, "registrar", cred_name)
    contact = None
    if vault.exists_or_global(slug, "registrar", "REGISTRANT_CONTACT"):
        contact = validate_registrant_contact(
            json.loads(vault.read_or_global(slug, "registrar", "REGISTRANT_CONTACT"))
        )
    return Registrar(policy, registrar, credential, transport=registrar_transport, registrant_contact=contact), policy


def quote_global_domain(
    vault,
    domain: str,
    *,
    registrar: str = "cloudflare",
    max_domain_cents: int = DEFAULT_MAX_DOMAIN_CENTS,
    mode: str = "live",
    account_id: str | None = None,
    pages_transport=None,
    registrar_transport=None,
) -> dict:
    """Check availability and exact pricing for a domain against a custom price cap."""
    adapter, _ = _registrar_adapter(
        vault, GLOBAL_PROJECT, domain,
        registrar=registrar, max_domain_cents=max_domain_cents, mode=mode,
        purchase_enabled=False, account_id=account_id,
        pages_transport=pages_transport, registrar_transport=registrar_transport,
    )
    try:
        quote = adapter.quote(domain.lower())
        quote["max_domain_cents"] = max_domain_cents
        return quote
    finally:
        adapter.close()


def purchase_and_attach_domain(
    vault,
    slug: str,
    domain: str,
    *,
    account_id: str | None = None,
    forward_email_to: str | None = None,
    health_path: str | None = "/",
    pages_transport=None,
    dns_transport=None,
    registrar_transport=None,
    resend_transport=None,
    health_transport=None,
    clock=time.time,
    sleep=time.sleep,
) -> dict:
    """Purchase an upfront-approved domain (within price cap, once) and wire it live to Cloudflare Pages."""
    if not isinstance(slug, str) or not PAGES_SLUG.fullmatch(slug):
        raise PolicyError("Invalid project slug")
    if not isinstance(domain, str) or not HOSTNAME.fullmatch(domain.lower()):
        raise PolicyError("Invalid domain name")
    domain = domain.lower()

    grant = get_oneshot_session(vault, slug, clock=clock)
    if grant is None or grant.get("custom_domain") != domain:
        raise PolicyError("Active one-shot session grant authorizing this exact custom domain is required")

    effective_acct = account_id or grant.get("account_id")
    purchase_report = {"state": "already_owned_or_not_requested"}

    if grant.get("allow_purchase_domain"):
        registrar = grant.get("registrar") or "cloudflare"
        mode = grant.get("domain_mode") or "live"
        max_cents = grant.get("max_domain_cents") or DEFAULT_MAX_DOMAIN_CENTS
        apex = ".".join(domain.split(".")[-2:])
        existing_reg = vault.domain_registration(slug, mode)
        adapter, _ = _registrar_adapter(
            vault, slug, apex,
            registrar=registrar, max_domain_cents=max_cents, mode=mode,
            purchase_enabled=True, account_id=effective_acct,
            pages_transport=pages_transport, registrar_transport=registrar_transport,
        )
        try:
            if existing_reg:
                state = existing_reg["state"]
                if state in ("pending", "claimed", "uncertain"):
                    try:
                        state = adapter.status(existing_reg["domain"])
                        vault.domain_state(slug, mode, state)
                    except ProviderError:
                        pass
                purchase_report = {
                    "state": state,
                    "domain": existing_reg["domain"],
                    "registrar": existing_reg["registrar"],
                    "registration_cents": existing_reg["registration_cents"],
                    "renewal_cents": existing_reg["renewal_cents"],
                }
            else:
                if registrar == "cloudflare" and not adapter.registrant_contact:
                    raise PolicyError("ICANN registrant contact required in _global before purchasing a domain")
                quote = adapter.quote(apex)
                if quote.get("state") != "eligible":
                    return {
                        "state": "domain_not_eligible",
                        "slug": slug,
                        "domain": domain,
                        "quote": quote,
                        "max_domain_cents": max_cents,
                    }
                if not adapter.preflight(apex, quote):
                    return {
                        "state": "purchase_preflight_failed",
                        "slug": slug,
                        "domain": domain,
                        "quote": quote,
                    }
                op_id = str(uuid.uuid4())
                if not vault.claim_domain(
                    mode, apex, slug, registrar,
                    quote["registration_cents"], quote["renewal_cents"],
                    adapter.fingerprint, op_id,
                ):
                    return {"state": "already_claimed_no_retry", "slug": slug, "domain": domain}
                try:
                    state = adapter.purchase(apex, quote, op_id)
                except (ProviderError, PolicyError):
                    state = "uncertain"
                for _ in range(5):
                    if state != "pending":
                        break
                    sleep(1)
                    try:
                        state = adapter.status(apex)
                    except ProviderError:
                        break
                vault.domain_state(slug, mode, state)
                vault.audit(GLOBAL_PROJECT, "registrar", f"{slug}:{apex}", f"oneshot_domain_purchase:{state}")
                purchase_report = {
                    "state": state,
                    "domain": apex,
                    "registrar": registrar,
                    "registration_cents": quote["registration_cents"],
                    "renewal_cents": quote["renewal_cents"],
                    "max_domain_cents": max_cents,
                }
        finally:
            adapter.close()

        if purchase_report.get("state") != "registered":
            return {
                "state": "domain_purchase_" + str(purchase_report.get("state", "pending")),
                "slug": slug,
                "domain": domain,
                "purchase": purchase_report,
            }

    attached = attach_custom_domain(
        vault, slug, domain,
        account_id=effective_acct,
        forward_email_to=forward_email_to,
        pages_transport=pages_transport,
        dns_transport=dns_transport,
        resend_transport=resend_transport,
        clock=clock,
    )

    health = None
    health_status = None
    if health_path is not None:
        if not HEALTH_PATH.fullmatch(health_path):
            raise PolicyError("Invalid health check path")
        if health_transport is not None:
            try:
                with httpx.Client(timeout=10, follow_redirects=False, trust_env=False,
                                  transport=health_transport) as hc:
                    r = hc.get(f"https://{domain}{health_path}")
                    health_status = r.status_code
                    health = "passed" if 200 <= r.status_code < 400 else "not_passed"
            except httpx.HTTPError:
                health = "unavailable"
        else:
            from .launch_adapters import public_https_status
            code = public_https_status(domain, health_path)
            if code is None:
                health = "unavailable"
            else:
                health_status = code
                health = "passed" if 200 <= code < 400 else "not_passed"

    return {
        **attached,
        "state": "live",
        "url": f"https://{domain}",
        "purchase": purchase_report,
        **({"health": health} if health is not None else {}),
        **({"health_status": health_status} if health_status is not None else {}),
    }


def deploy_live_site(
    vault,
    slug: str,
    directory: str | Path,
    *,
    domain: str | None = None,
    account_id: str | None = None,
    production_branch: str = "main",
    forward_email_to: str | None = None,
    health_path: str | None = "/",
    pages_transport=None,
    dns_transport=None,
    registrar_transport=None,
    resend_transport=None,
    health_transport=None,
    clock=time.time,
    sleep=time.sleep,
) -> dict:
    """One-call live deployment: build upload -> purchase domain (if granted) -> attach custom domain & DNS -> verify HTTPS."""
    grant = get_oneshot_session(vault, slug, clock=clock)
    if grant is None or not grant.get("allow_deploy"):
        raise PolicyError("Active owner-approved one-shot session grant required for this project slug")

    target_domain = (domain.lower() if isinstance(domain, str) and domain.strip() else None) or grant.get("custom_domain")
    deploy = bootstrap_pages_site(
        vault, slug, directory,
        account_id=account_id,
        production_branch=production_branch,
        health_path=None if target_domain else health_path,
        pages_transport=pages_transport,
        health_transport=health_transport,
        clock=clock,
        sleep=sleep,
    )
    if deploy.get("state") != "live":
        return deploy

    if not target_domain:
        return deploy

    wired = purchase_and_attach_domain(
        vault, slug, target_domain,
        account_id=deploy.get("account_id") or account_id,
        forward_email_to=forward_email_to,
        health_path=health_path,
        pages_transport=pages_transport,
        dns_transport=dns_transport,
        registrar_transport=registrar_transport,
        resend_transport=resend_transport,
        health_transport=health_transport,
        clock=clock,
        sleep=sleep,
    )
    return {
        "state": wired.get("state", "deployed"),
        "slug": slug,
        "url": wired.get("url") or deploy.get("url"),
        "pages_url": deploy.get("url"),
        "deployment": deploy,
        "domain": wired,
    }
