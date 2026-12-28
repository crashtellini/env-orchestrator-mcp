"""Authenticated loopback-only management dashboard; never exposes secret values."""
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import secrets
import threading
from .downstream import validate_token
from .oauth import connect_provider, connect_global_provider
from .oneshot import check_oneshot_readiness
from .onboarding import codex_config, global_mcp_config
from .pages_direct import (
    DEFAULT_MAX_DOMAIN_CENTS,
    DEFAULT_SESSION_TTL,
    approve_oneshot_session,
    list_oneshot_sessions,
    oneshot_approval_phrase,
    quote_global_domain,
    revoke_oneshot_session,
)
from .policy import PROJECT, PolicyError, load_manifest
from .providers import ProviderError, validate_bearer_token
from .provision import provisioning_status
from .reconcile import effective_variables
from .registrar import DomainWorkflow, credential_names, validate_credentials, validate_registrant_contact
from .vault import GLOBAL_PROJECT, VaultError, check_private_file

MAX_POST_BYTES = 32768
ACTION_PATH = re.compile(
    r"^/api/projects/([a-z0-9][a-z0-9-]{0,62})/(credential|oauth/start|domain/quote|domain/approve|domain/contact)$"
)
GLOBAL_ACTION_PATH = re.compile(r"^/api/global/(credential|contact|oauth/start|oneshot/plan|oneshot/quote|oneshot/approve|oneshot/revoke)$")
GLOBAL_OAUTH_PROVIDERS = ("cloudflare", "stripe", "supabase", "vercel")
GLOBAL_CREDENTIAL_SLOTS = {
    "cloudflare_registrar": ("registrar", "CLOUDFLARE_REGISTRAR_TOKEN"),
    "porkbun_registrar": ("registrar", "PORKBUN_KEYS"),
    "cloudflare_pages": ("provider", "CLOUDFLARE_PAGES_TOKEN"),
    "cloudflare_dns": ("provider", "CLOUDFLARE_DNS_TOKEN"),
    "cloudflare": ("provider", "CLOUDFLARE_TOKEN"),
    "resend": ("provider", "RESEND_API_KEY"),
    "gmail_oauth": ("provider", "GMAIL_OAUTH_TOKEN"),
    "vercel": ("provider", "VERCEL_TOKEN"),
    "github": ("provider", "GITHUB_TOKEN"),
    "supabase": ("provider", "SUPABASE_TOKEN"),
    "supabase_edge": ("provider", "SUPABASE_EDGE_TOKEN"),
}

ASSETS = {
    "/": ("text/html; charset=utf-8", """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Env Orchestrator</title><link rel="stylesheet" href="/style.css"></head>
<body><main><header><div><p class="eyebrow">LOCAL MCP</p><h1>Env Orchestrator</h1><p>Project inventory, browser OAuth connect, credential enrollment and domain approvals.</p></div>
<button id="refresh">Refresh</button></header><section id="summary" class="summary" aria-live="polite"></section>
<p id="notice" role="status"></p><section id="projects"></section><footer>Local loopback only. Secrets flow directly into the encrypted Keychain-backed vault and are never returned to agents or the browser.</footer>
</main><script src="/app.js" defer></script></body></html>"""),
    "/style.css": ("text/css; charset=utf-8", """
:root{color-scheme:dark;--background:#0b111a;--panel:#111b27;--line:#27374a;--text:#eef4fa;--muted:#98adc1;--accent:#67e0bb;--warn:#ffd48c}
*{box-sizing:border-box}body{margin:0;background:var(--background);color:var(--text);font:15px/1.5 system-ui,sans-serif}
main{max-width:1140px;margin:auto;padding:48px 24px}header{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:30px}
h1{font-size:clamp(28px,4vw,44px);letter-spacing:-.045em;margin:0}h2{margin:0;font-size:22px}h3{font-size:15px;margin:20px 0 10px}
p{margin:6px 0;color:var(--muted)}.eyebrow{font-size:11px;letter-spacing:.17em;font-weight:700;color:var(--accent)}
button{border:1px solid var(--line);background:#193044;color:var(--text);padding:8px 14px;border-radius:9px;font:inherit;font-size:13px;cursor:pointer}
button:hover,button:focus-visible{border-color:var(--accent)}button:disabled{opacity:.55;cursor:not-allowed}
button.primary{background:#17473c;border-color:#2b7a67;color:#eafff8}
input,select,textarea{border:1px solid var(--line);background:#0b131e;color:var(--text);padding:8px 10px;border-radius:8px;font:inherit;font-size:13px}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent)}
textarea{width:100%;min-height:70px;resize:vertical}
.summary{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px}
.metric,article{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px}.metric strong{display:block;font-size:30px;color:var(--accent);letter-spacing:-.04em}
article{margin-bottom:16px}.tablewrap{overflow:auto;border:1px solid var(--line);border-radius:8px}table{width:100%;border-collapse:collapse;font-size:13px;text-align:left}
td,th{padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap}th{color:var(--muted);font-weight:500}tr:last-child td{border-bottom:none}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}.chip{background:#203248;border-radius:999px;padding:5px 11px;font-size:12px}.ok{color:var(--accent)}.missing{color:var(--warn)}
.panel-box{margin-top:14px;padding:14px;background:#0d1622;border:1px solid var(--line);border-radius:10px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px}
.row input[type=password],.row input[type=text]{min-width:220px;flex:1}
.status-msg{font-size:13px;color:var(--accent);margin-top:8px}.status-msg.err{color:#ff9b9b}
pre{overflow:auto;background:#0b131e;border:1px solid var(--line);border-radius:8px;padding:12px;font:12px/1.6 ui-monospace,monospace}details{margin-top:14px}summary{cursor:pointer;color:var(--muted)}
footer{color:var(--muted);font-size:12px;padding:18px 0}#notice{min-height:1.5em}
@media(max-width:600px){main{padding:24px 14px}.summary{grid-template-columns:1fr}.metric,article{padding:16px}header{align-items:flex-start}}
"""),
    "/app.js": ("text/javascript; charset=utf-8", """
'use strict';
const token = location.hash.slice(1);
history.replaceState(null, '', location.pathname);
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => {const node=document.createElement(tag); if(text!==undefined)node.textContent=text;if(cls)node.className=cls;return node;};
const table = (headers, rows) => {const wrap=el('div',undefined,'tablewrap'), t=el('table'), head=el('thead'), hr=el('tr');
headers.forEach(h=>hr.append(el('th',h)));head.append(hr);t.append(head);const body=el('tbody');
rows.forEach(r=>{const tr=el('tr');r.forEach(v=>tr.append(el('td',String(v))));body.append(tr)});t.append(body);wrap.append(t);return wrap;};

async function apiPost(path, payload){
  const r = await fetch(path, {
    method: 'POST',
    headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
    cache: 'no-store',
    credentials: 'omit',
  });
  const data = await r.json().catch(() => ({}));
  if(!r.ok) throw new Error(data.error || 'Request failed');
  return data;
}

function buildCredentialBox(p){
  const box = el('div', undefined, 'panel-box');
  box.append(el('h3', 'Owner Connect & Credentials'));
  const msg = el('p', '', 'status-msg');
  if(p.downstreams && p.downstreams.length){
    const oauthRow = el('div', undefined, 'row');
    for(const d of p.downstreams){
      const btn = el('button', (d.credential_enrolled ? 'Reconnect ' : 'Connect ') + d.provider + ' (Browser OAuth)', d.credential_enrolled ? '' : 'primary');
      btn.addEventListener('click', async () => {
        btn.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Starting browser OAuth for ' + d.provider + '...';
        try{
          const res = await apiPost('/api/projects/' + p.project + '/oauth/start', {provider: d.provider, target: 'downstream'});
          if(res.opened_in_browser){
            msg.textContent = 'Opened ' + d.provider + ' in your system browser. Approve there — this page will refresh automatically.';
            let tries = 0;
            const poll = setInterval(async () => {
              tries += 1;
              await load();
              if(tries >= 30) clearInterval(poll);
            }, 3000);
          } else if(res.auth_url){
            window.open(res.auth_url, '_blank', 'noopener');
            msg.textContent = 'Approve in the opened ' + d.provider + ' tab, then click Refresh.';
          } else {
            msg.textContent = 'Connected ' + d.provider + '.';
            await load();
          }
        }catch(e){
          msg.className = 'status-msg err'; msg.textContent = e.message || 'OAuth connect failed';
        }finally{ btn.disabled = false; }
      });
      oauthRow.append(btn);
    }
    box.append(oauthRow);
  }
  const targets = [];
  for(const k of Object.keys(p.credentials || {})){
    if(k !== 'infisical') targets.push({kind: 'provider', provider: k, label: k + ' (provider token)'});
  }
  if(p.domain && p.domain.registrars){
    for(const r of p.domain.registrars){
      targets.push({kind: 'registrar', provider: r, label: r + ' (registrar credential)'});
    }
  }
  if(targets.length){
    const row = el('div', undefined, 'row');
    const sel = document.createElement('select');
    for(const t of targets){
      const opt = document.createElement('option');
      opt.value = t.kind + ':' + t.provider;
      opt.textContent = t.label;
      sel.append(opt);
    }
    const input1 = document.createElement('input');
    input1.type = 'password'; input1.placeholder = 'Paste API token (stored in Keychain vault)'; input1.autocomplete = 'off';
    const input2 = document.createElement('input');
    input2.type = 'password'; input2.placeholder = 'Porkbun secret API key'; input2.autocomplete = 'off'; input2.style.display = 'none';
    const syncInputs = () => {
      const isPb = sel.value === 'registrar:porkbun';
      input1.placeholder = isPb ? 'Porkbun API key (pk1_...)' : 'Paste API token (stored in Keychain vault)';
      input2.style.display = isPb ? '' : 'none';
    };
    sel.addEventListener('change', syncInputs);
    syncInputs();
    const save = el('button', 'Save Credential', 'primary');
    save.addEventListener('click', async () => {
      const [kind, provider] = sel.value.split(':');
      const value = sel.value === 'registrar:porkbun' ? {api: input1.value.trim(), secret: input2.value.trim()} : input1.value.trim();
      save.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Encrypting and storing...';
      try{
        await apiPost('/api/projects/' + p.project + '/credential', {kind, provider, value});
        input1.value = ''; input2.value = '';
        msg.textContent = 'Stored ' + provider + ' credential in local encrypted vault.';
        await load();
      }catch(e){
        msg.className = 'status-msg err'; msg.textContent = e.message || 'Unable to store credential';
      }finally{ save.disabled = false; }
    });
    row.append(sel, input1, input2, save);
    box.append(row);
  }
  box.append(msg);
  return box;
}

function buildDomainBox(p){
  const box = el('div', undefined, 'panel-box');
  const d = p.domain;
  box.append(el('h3', 'Domain Registration (' + d.mode + ')'));
  box.append(el('p', 'Candidates: ' + d.candidates.join(', ') + ' · Cap: $' + (d.max_registration_cents/100).toFixed(2) + ' · Contact: ' + (d.registrant_contact_enrolled ? 'saved' : 'not set') + ' · Status: ' + (d.registration ? d.registration.state : 'not_attempted')));
  const msg = el('p', '', 'status-msg');
  if(d.cloudflare_account){
    const linkRow = el('div', undefined, 'row');
    const bill = document.createElement('a');
    bill.href = 'https://dash.cloudflare.com/' + d.cloudflare_account + '/billing/payment-info';
    bill.target = '_blank'; bill.rel = 'noopener'; bill.textContent = 'Verify Cloudflare Billing Card';
    bill.style.color = 'var(--accent)'; bill.style.fontSize = '13px';
    linkRow.append(bill);
    box.append(linkRow);
  }
  const contactDetails = el('details');
  contactDetails.append(el('summary', d.registrant_contact_enrolled ? 'Update ICANN Registrant Contact (encrypted in vault)' : 'Set ICANN Registrant Contact (required for Cloudflare Registrar)'));
  const fields = [
    ['name', 'Full name'], ['email', 'Email'], ['phone', 'Phone (+1.5555555555)'],
    ['street', 'Street address'], ['city', 'City'], ['state', 'State (e.g. CA)'],
    ['postal_code', 'ZIP / Postal code'], ['country_code', 'Country (US)'],
  ];
  const inputs = {};
  const formGrid = el('div', undefined, 'row');
  for(const [k, label] of fields){
    const inp = document.createElement('input');
    inp.type = 'text'; inp.placeholder = label;
    if(k === 'country_code') inp.value = 'US';
    inputs[k] = inp; formGrid.append(inp);
  }
  const saveContact = el('button', 'Save Registrant Contact', 'primary');
  saveContact.addEventListener('click', async () => {
    saveContact.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Encrypting registrant contact...';
    try{
      await apiPost('/api/projects/' + p.project + '/domain/contact', {
        email: inputs.email.value, phone: inputs.phone.value,
        postal_info: {
          name: inputs.name.value,
          address: {
            street: inputs.street.value, city: inputs.city.value, state: inputs.state.value,
            postal_code: inputs.postal_code.value, country_code: inputs.country_code.value.toUpperCase(),
          },
        },
      });
      msg.textContent = 'Registrant contact encrypted and saved.';
      await load();
    }catch(e){
      msg.className = 'status-msg err'; msg.textContent = e.message || 'Invalid registrant contact';
    }finally{ saveContact.disabled = false; }
  });
  contactDetails.append(formGrid, el('div', undefined, 'row'));
  contactDetails.lastChild.append(saveContact);
  box.append(contactDetails);
  const quotesWrap = el('div');
  const quoteBtn = el('button', 'Fetch Live Quotes', 'primary');
  quoteBtn.style.marginTop = '10px';
  quoteBtn.addEventListener('click', async () => {
    quoteBtn.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Fetching live registrar quotes...';
    quotesWrap.replaceChildren();
    try{
      const res = await apiPost('/api/projects/' + p.project + '/domain/quote', {});
      const quotes = res.quotes || [];
      if(!quotes.length){ msg.textContent = 'No quotes returned.'; return; }
      for(const q of quotes){
        const qRow = el('div', undefined, 'row');
        const price = q.registration_cents ? ('$' + (q.registration_cents/100).toFixed(2) + '/yr (renewal $' + (q.renewal_cents/100).toFixed(2) + ')') : q.state;
        qRow.append(el('span', q.domain + ' via ' + q.registrar + ' — ' + price, 'chip ' + (q.state === 'eligible' ? 'ok' : 'missing')));
        if(q.state === 'eligible'){
          const expected = 'APPROVE ' + q.mode + ' ' + q.registrar + ' ' + q.domain + ' ' + q.registration_cents;
          const confirmInput = document.createElement('input');
          confirmInput.type = 'text'; confirmInput.placeholder = expected; confirmInput.style.minWidth = '340px';
          const approveBtn = el('button', 'Approve Purchase', 'primary');
          approveBtn.addEventListener('click', async () => {
            approveBtn.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Recording owner approval...';
            try{
              const a = await apiPost('/api/projects/' + p.project + '/domain/approve', {
                registrar: q.registrar, domain: q.domain, confirm: confirmInput.value.trim(),
              });
              msg.textContent = 'Approved ' + a.domain + ' via ' + a.registrar + ' for 10 minutes.';
              await load();
            }catch(e){
              msg.className = 'status-msg err'; msg.textContent = e.message || 'Approval failed';
            }finally{ approveBtn.disabled = false; }
          });
          qRow.append(confirmInput, approveBtn);
        }
        quotesWrap.append(qRow);
      }
      msg.textContent = 'Live quotes updated.';
    }catch(e){
      msg.className = 'status-msg err'; msg.textContent = e.message || 'Failed to fetch quotes';
    }finally{ quoteBtn.disabled = false; }
  });
  box.append(quoteBtn, quotesWrap, msg);
  return box;
}

async function startGlobalOAuth(provider, btn, msg){
  btn.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Starting global browser OAuth for ' + provider + '...';
  try{
    const res = await apiPost('/api/global/oauth/start', {provider});
    if(res.opened_in_browser){
      msg.textContent = 'Opened ' + provider + ' in your system browser. Approve there — this page will refresh automatically.';
      let tries = 0;
      const poll = setInterval(async () => {
        tries += 1;
        await load();
        if(tries >= 30) clearInterval(poll);
      }, 3000);
    } else if(res.auth_url){
      window.open(res.auth_url, '_blank', 'noopener');
      msg.textContent = 'Approve in the opened ' + provider + ' tab, then click Refresh.';
    } else {
      msg.textContent = 'Connected ' + provider + ' globally.';
      await load();
    }
  }catch(e){
    msg.className = 'status-msg err'; msg.textContent = e.message || 'Global OAuth failed';
  }finally{ btn.disabled = false; }
}

function buildOneshotCard(g){
  const card = el('article');
  card.append(el('h2', 'One-Shot Webapp Planner & Upfront Approval'));
  card.append(el('p', 'Describe what you want to build, OAuth any missing connectors, and approve a bounded one-shot session once at startup so your coding agent can build and deploy straight to a live URL without interruptions.'));
  const box = el('div', undefined, 'panel-box');
  const ta = document.createElement('textarea');
  ta.placeholder = 'e.g. A SaaS store with Stripe checkout, Supabase user auth, a custom domain, and support email';
  const row = el('div', undefined, 'row');
  const analyzeBtn = el('button', 'Analyze Architecture & Blockers', 'primary');
  const msg = el('p', '', 'status-msg');
  const out = el('div');
  analyzeBtn.addEventListener('click', async () => {
    analyzeBtn.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Analyzing architecture and checking blockers...';
    out.replaceChildren();
    try{
      const plan = await apiPost('/api/global/oneshot/plan', {description: ta.value});
      msg.className = 'status-msg' + (plan.ready ? '' : ' err');
      msg.textContent = plan.ready ? 'READY TO WRITE & DEPLOY — ' + plan.summary : plan.summary;
      const archChips = el('div', undefined, 'chips');
      for(const [layer, choice] of Object.entries(plan.architecture || {})){
        if(choice) archChips.append(el('span', layer + ': ' + choice, 'chip ok'));
      }
      out.append(el('h3', 'Recommended Architecture'), archChips);
      if(plan.cleared && plan.cleared.length){
        const cChips = el('div', undefined, 'chips');
        for(const item of plan.cleared) cChips.append(el('span', '✓ ' + item.title, 'chip ok'));
        out.append(el('h3', 'Already Cleared'), cChips);
      }
      if(plan.blockers && plan.blockers.length){
        out.append(el('h3', 'Blockers to Clear Upfront'));
        for(const b of plan.blockers){
          const bRow = el('div', undefined, 'row');
          bRow.append(el('span', b.title + ' — ' + b.reason, 'chip missing'));
          if(b.oauth_provider && ['cloudflare','stripe','supabase','vercel'].includes(b.oauth_provider)){
            const oBtn = el('button', 'Connect ' + b.oauth_provider + ' (Browser OAuth)', 'primary');
            oBtn.addEventListener('click', () => startGlobalOAuth(b.oauth_provider, oBtn, msg));
            bRow.append(oBtn);
          }
          out.append(bRow);
        }
      }
      if(plan.next_command){
        out.append(el('h3', 'Or Clear All Blockers in One CLI Command'), el('pre', plan.next_command));
      }
    }catch(e){
      msg.className = 'status-msg err'; msg.textContent = e.message || 'Unable to analyze project';
    }finally{ analyzeBtn.disabled = false; }
  });
  row.append(analyzeBtn);
  box.append(ta, row, msg, out);

  // Upfront One-Shot Session Approval section
  const sessBox = el('div', undefined, 'panel-box');
  sessBox.append(el('h3', 'Upfront One-Shot Deploy & Domain Purchase Approval (Approve Once at Startup)'));
  const payRow = el('div', undefined, 'row');
  const billLink = document.createElement('a');
  billLink.href = 'https://dash.cloudflare.com/?to=/:account/billing/payment-info';
  billLink.target = '_blank'; billLink.rel = 'noopener';
  billLink.textContent = '1. Verify Cloudflare Billing Card on File';
  billLink.style.color = 'var(--accent)'; billLink.style.fontSize = '13px';
  const termsLink = document.createElement('a');
  termsLink.href = 'https://www.cloudflare.com/domain-registration-agreement/';
  termsLink.target = '_blank'; termsLink.rel = 'noopener';
  termsLink.textContent = 'Cloudflare Registrar Agreement';
  termsLink.style.color = 'var(--muted)'; termsLink.style.fontSize = '13px';
  payRow.append(billLink, termsLink);
  sessBox.append(payRow);

  const sMsg = el('p', '', 'status-msg');
  const sRow1 = el('div', undefined, 'row');
  const slugInp = document.createElement('input'); slugInp.type = 'text'; slugInp.placeholder = 'Project slug (e.g. my-app)';
  const domInp = document.createElement('input'); domInp.type = 'text'; domInp.placeholder = 'Custom domain (e.g. myapp.com)';
  const capInp = document.createElement('input'); capInp.type = 'text'; capInp.value = '15.00'; capInp.placeholder = 'Max domain USD (e.g. 15.00)'; capInp.style.maxWidth = '140px';
  const regSel = document.createElement('select');
  for(const r of ['cloudflare', 'porkbun']){ const o = document.createElement('option'); o.value = r; o.textContent = r; regSel.append(o); }
  const buyLbl = document.createElement('label'); buyLbl.style.display = 'inline-flex'; buyLbl.style.alignItems = 'center'; buyLbl.style.gap = '6px'; buyLbl.style.fontSize = '13px';
  const buyChk = document.createElement('input'); buyChk.type = 'checkbox'; buyChk.checked = true;
  buyLbl.append(buyChk, document.createTextNode('Auto-purchase domain within cap'));
  const quoteBtn = el('button', 'Check Domain Price');
  quoteBtn.addEventListener('click', async () => {
    const domain = domInp.value.trim().toLowerCase();
    const maxCents = Math.round(parseFloat(capInp.value || '15') * 100);
    if(!domain){ sMsg.className = 'status-msg err'; sMsg.textContent = 'Enter a domain first (e.g. myapp.com).'; return; }
    quoteBtn.disabled = true; sMsg.className = 'status-msg'; sMsg.textContent = 'Checking live registrar quote...';
    try{
      const q = await apiPost('/api/global/oneshot/quote', {domain, registrar: regSel.value, max_domain_cents: maxCents});
      if(q.registration_cents){
        sMsg.className = 'status-msg' + (q.state === 'eligible' ? '' : ' err');
        sMsg.textContent = q.domain + ' via ' + q.registrar + ': $' + (q.registration_cents/100).toFixed(2) + '/yr (renewal $' + (q.renewal_cents/100).toFixed(2) + '/yr) — ' + q.state;
      } else {
        sMsg.className = 'status-msg err';
        sMsg.textContent = q.domain + ': ' + (q.state || 'unavailable');
      }
    }catch(e){
      sMsg.className = 'status-msg err'; sMsg.textContent = e.message || 'Quote failed';
    }finally{ quoteBtn.disabled = false; }
  });
  sRow1.append(slugInp, domInp, capInp, regSel, buyLbl, quoteBtn);

  const sRow2 = el('div', undefined, 'row');
  const confInp = document.createElement('input'); confInp.type = 'text'; confInp.style.minWidth = '380px';
  const syncPhrase = () => {
    const s = slugInp.value.trim().toLowerCase() || '<slug>';
    const d = domInp.value.trim().toLowerCase();
    const cap = parseFloat(capInp.value || '15');
    if(buyChk.checked && d && !isNaN(cap) && cap > 0){
      confInp.placeholder = 'Type: APPROVE ONESHOT ' + s + ' BUY ' + d + ' MAX $' + cap.toFixed(2);
    } else {
      confInp.placeholder = 'Type: APPROVE ONESHOT ' + s;
    }
  };
  slugInp.addEventListener('input', syncPhrase); domInp.addEventListener('input', syncPhrase);
  capInp.addEventListener('input', syncPhrase); buyChk.addEventListener('change', syncPhrase);
  syncPhrase();
  const appBtn = el('button', 'Approve 2h One-Shot Session', 'primary');
  appBtn.addEventListener('click', async () => {
    const slug = slugInp.value.trim().toLowerCase();
    const domain = domInp.value.trim().toLowerCase() || null;
    const buy = Boolean(buyChk.checked && domain);
    const maxCents = buy ? Math.round(parseFloat(capInp.value || '15') * 100) : null;
    appBtn.disabled = true; sMsg.className = 'status-msg'; sMsg.textContent = 'Recording upfront approval...';
    try{
      await apiPost('/api/global/oneshot/approve', {
        slug,
        custom_domain: domain,
        allow_purchase_domain: buy,
        max_domain_cents: maxCents,
        registrar: regSel.value,
        allow_email: Boolean(domain),
        confirm: confInp.value.trim(),
      });
      confInp.value = '';
      sMsg.textContent = 'Approved one-shot deploy session for ' + slug + (buy ? ' (including domain purchase up to $' + (maxCents/100).toFixed(2) + ')' : '') + '. Your agent can build and deploy without stopping.';
      await load();
    }catch(e){
      sMsg.className = 'status-msg err'; sMsg.textContent = e.message || 'Approval failed';
    }finally{ appBtn.disabled = false; }
  });
  sRow2.append(confInp, appBtn);
  sessBox.append(sRow1, sRow2, sMsg);
  const active = (g && g.active_oneshot_sessions) || [];
  if(active.length){
    const listWrap = el('div');
    for(const s of active){
      const aRow = el('div', undefined, 'row');
      const domLabel = s.custom_domain ? (' · ' + s.custom_domain + (s.allow_purchase_domain ? ' [BUY <= $' + (s.max_domain_cents/100).toFixed(2) + ']' : '')) : '';
      aRow.append(el('span', 'ACTIVE: ' + s.slug + domLabel + ' — expires ' + new Date(s.expires_at * 1000).toLocaleTimeString(), 'chip ok'));
      const revBtn = el('button', 'Revoke');
      revBtn.addEventListener('click', async () => {
        revBtn.disabled = true;
        try{ await apiPost('/api/global/oneshot/revoke', {slug: s.slug}); await load(); }
        finally{ revBtn.disabled = false; }
      });
      aRow.append(revBtn);
      listWrap.append(aRow);
    }
    sessBox.append(listWrap);
  }
  if(g && g.global_mcp_config){
    const cfg = el('details');
    cfg.append(el('summary', 'Permanent Global MCP Config (Configure Once for All Webapps)'), el('pre', g.global_mcp_config));
    const copy = el('button', 'Copy Global MCP Config');
    copy.addEventListener('click', async () => {
      try{ await navigator.clipboard.writeText(g.global_mcp_config); copy.textContent = 'Copied'; }
      catch{ copy.textContent = 'Copy from the code block'; }
    });
    cfg.append(copy);
    sessBox.append(cfg);
  }
  card.append(box, sessBox);
  return card;
}

function buildGlobalCard(g){
  const card = el('article');
  card.append(el('h2', 'Global Account Profile (Shared Across All Projects)'));
  card.append(el('p', 'Connect OAuth providers, API tokens, and ICANN registrant contact once here — every current and future project inherits them automatically.'));
  const chips = el('div', undefined, 'chips');
  for(const [k, v] of Object.entries(g.oauth || {})){
    chips.append(el('span', 'oauth/' + k + ': ' + (v ? 'connected' : 'not connected'), 'chip ' + (v ? 'ok' : 'missing')));
  }
  for(const [k, v] of Object.entries(g.credentials || {})){
    chips.append(el('span', k + ': ' + (v ? 'enrolled' : 'not set'), 'chip ' + (v ? 'ok' : 'missing')));
  }
  chips.append(el('span', 'registrant_contact: ' + (g.registrant_contact ? 'saved' : 'not set'), 'chip ' + (g.registrant_contact ? 'ok' : 'missing')));
  card.append(chips);
  const box = el('div', undefined, 'panel-box');
  const msg = el('p', '', 'status-msg');
  const oauthRow = el('div', undefined, 'row');
  for(const [prov, connected] of Object.entries(g.oauth || {})){
    const oBtn = el('button', (connected ? 'Reconnect ' : 'Connect ') + prov + ' (Browser OAuth)', connected ? '' : 'primary');
    oBtn.addEventListener('click', () => startGlobalOAuth(prov, oBtn, msg));
    oauthRow.append(oBtn);
  }
  box.append(oauthRow);
  const row = el('div', undefined, 'row');
  const sel = document.createElement('select');
  for(const k of Object.keys(g.credentials || {})){
    const opt = document.createElement('option');
    opt.value = k; opt.textContent = k;
    sel.append(opt);
  }
  const inp1 = document.createElement('input');
  inp1.type = 'password'; inp1.placeholder = 'Paste account API token (stored once in encrypted vault)'; inp1.autocomplete = 'off';
  const inp2 = document.createElement('input');
  inp2.type = 'password'; inp2.placeholder = 'Porkbun secret API key'; inp2.autocomplete = 'off'; inp2.style.display = 'none';
  const sync = () => {
    const isPb = sel.value === 'porkbun_registrar';
    inp1.placeholder = isPb ? 'Porkbun API key (pk1_...)' : 'Paste account API token (stored once in encrypted vault)';
    inp2.style.display = isPb ? '' : 'none';
  };
  sel.addEventListener('change', sync); sync();
  const save = el('button', 'Save Global Credential', 'primary');
  save.addEventListener('click', async () => {
    const value = sel.value === 'porkbun_registrar' ? {api: inp1.value.trim(), secret: inp2.value.trim()} : inp1.value.trim();
    save.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Encrypting...';
    try{
      await apiPost('/api/global/credential', {slot: sel.value, value});
      inp1.value = ''; inp2.value = '';
      msg.textContent = 'Saved global ' + sel.value + ' credential for all projects.';
      await load();
    }catch(e){
      msg.className = 'status-msg err'; msg.textContent = e.message || 'Unable to save global credential';
    }finally{ save.disabled = false; }
  });
  row.append(sel, inp1, inp2, save);
  box.append(row);
  const contactDetails = el('details');
  contactDetails.append(el('summary', g.registrant_contact ? 'Update Global ICANN Registrant Contact' : 'Set Global ICANN Registrant Contact (for one-shot domain registration)'));
  const fields = [
    ['name', 'Full name'], ['email', 'Email'], ['phone', 'Phone (+1.5555555555)'],
    ['street', 'Street address'], ['city', 'City'], ['state', 'State (e.g. CA)'],
    ['postal_code', 'ZIP / Postal code'], ['country_code', 'Country (US)'],
  ];
  const inputs = {};
  const formGrid = el('div', undefined, 'row');
  for(const [k, label] of fields){
    const inp = document.createElement('input');
    inp.type = 'text'; inp.placeholder = label;
    if(k === 'country_code') inp.value = 'US';
    inputs[k] = inp; formGrid.append(inp);
  }
  const saveContact = el('button', 'Save Global Registrant Contact', 'primary');
  saveContact.addEventListener('click', async () => {
    saveContact.disabled = true; msg.className = 'status-msg'; msg.textContent = 'Encrypting registrant contact...';
    try{
      await apiPost('/api/global/contact', {
        email: inputs.email.value, phone: inputs.phone.value,
        postal_info: {
          name: inputs.name.value,
          address: {
            street: inputs.street.value, city: inputs.city.value, state: inputs.state.value,
            postal_code: inputs.postal_code.value, country_code: inputs.country_code.value.toUpperCase(),
          },
        },
      });
      msg.textContent = 'Global registrant contact encrypted and saved.';
      await load();
    }catch(e){
      msg.className = 'status-msg err'; msg.textContent = e.message || 'Invalid registrant contact';
    }finally{ saveContact.disabled = false; }
  });
  const cBtnRow = el('div', undefined, 'row'); cBtnRow.append(saveContact);
  contactDetails.append(formGrid, cBtnRow);
  box.append(contactDetails, msg);
  card.append(box);
  return card;
}

function render(data){
const projects=data.projects;$('summary').replaceChildren();$('projects').replaceChildren();
const metrics=[['Projects',projects.length],['Declared variables',projects.reduce((n,p)=>n+p.variables.length,0)],['Enrolled providers',projects.reduce((n,p)=>n+Object.values(p.credentials).filter(Boolean).length,0)]];
metrics.forEach(([label,count])=>{let box=el('div',undefined,'metric');box.append(el('strong',String(count)),el('p',label));$('summary').append(box)});
$('projects').append(buildOneshotCard(data.global));
if(data.global) $('projects').append(buildGlobalCard(data.global));
for(const p of projects){
let card=el('article');card.append(el('h2',p.project),el('p',p.repository+' · '+p.provisioning.state));
const chips=el('div',undefined,'chips');
for(const [k,v] of Object.entries(p.credentials)){chips.append(el('span',k+': '+(v?'enrolled':'not enrolled'),'chip '+(v?'ok':'missing')))}
for(const d of (p.downstreams||[])){chips.append(el('span','mcp/'+d.provider+': '+(d.credential_enrolled?'connected':'not connected'),'chip '+(d.credential_enrolled?'ok':'missing')))}
if(p.domain && p.domain.credentials){for(const [r,v] of Object.entries(p.domain.credentials)){chips.append(el('span','registrar/'+r+': '+(v?'enrolled':'not enrolled'),'chip '+(v?'ok':'missing')))}}
card.append(chips);
card.append(el('p','Writable environments: '+(p.auto_create.join(', ')||'none')+' · Preview branch: '+(p.deploy_branch||'not enrolled')));
card.append(buildCredentialBox(p));
if(p.domain) card.append(buildDomainBox(p));
card.append(el('h3','Variables'),table(['Name','Source','Environments','Destinations','Local value'],p.variables.map(v=>[v.name,v.source,v.environments.join(', '),v.destinations.join(', '),v.present.join(', ')||'not enrolled'])));
const ops=el('details'), os=el('summary','Recent operation receipts');ops.append(os,table(['Operation','State','Receipt','Time'],p.operations.map(o=>[o.operation,o.state,o.receipt||'—',o.timestamp])));card.append(ops);
const audit=el('details');audit.append(el('summary','Recent audit events'),table(['Time','Environment','Name','Action'],p.audit));card.append(audit);
const config=el('details');config.append(el('summary','Codex MCP configuration'),el('pre',p.codex_config));const copy=el('button','Copy configuration');copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(p.codex_config);copy.textContent='Copied'}catch{copy.textContent='Copy from the code block'}});config.append(copy);card.append(config);
$('projects').append(card)}
if(!projects.length)$('projects').append(el('article','No projects registered. Run the owner onboarding steps in the README.'));
$('notice').textContent=data.invalid_count?'Some registered policies could not be loaded.':'Inventory updated.';
}
async function load(){if(!token){$('notice').textContent='Open the authenticated URL printed by the local dashboard command.';return}
$('refresh').disabled=true;try{const r=await fetch('/api/status',{headers:{Authorization:'Bearer '+token},cache:'no-store',credentials:'omit'});if(!r.ok)throw Error();render(await r.json())}catch{$('notice').textContent='Unable to load inventory. Reopen the URL from the dashboard terminal.'}finally{$('refresh').disabled=false}}
$('refresh').addEventListener('click',load);load();
"""),
}


def _load_registered_project(vault, slug):
    if not PROJECT.fullmatch(slug):
        raise PolicyError("Invalid project")
    path = vault.state / "projects" / f"{slug}.json"
    check_private_file(path)
    project = load_manifest(path)
    if project.slug != slug:
        raise PolicyError("Project mismatch")
    return project


def snapshot(vault):
    projects, invalid = [], 0
    for path in sorted((vault.state / "projects").glob("*.json")):
        try:
            check_private_file(path)
            project = load_manifest(path)
            if path.stem != project.slug:
                raise ValueError()
            project = effective_variables(project, vault)
            providers = {"vercel": bool(project.project_id or project.provision_name), "supabase": bool(project.supabase_refs),
                         "github": bool(project.github_environments or project.deploy_branch), "cloudflare": bool(project.cloudflare_workers), "cloudflare_pages": bool(project.pages_project), "supabase_edge": project.supabase_edge_write}
            creds = {k: vault.exists_or_global(project.slug, "provider", k.upper()+"_TOKEN") for k,v in providers.items() if v}
            if project.infisical_project:
                creds["infisical"] = all(vault.exists(project.slug, "provider", key)
                                         for key in ("INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET"))
            domain_info = None
            if project.domain:
                wf = DomainWorkflow(project, vault)
                domain_info = {
                    **wf.enrollment(),
                    "registration": wf.public(vault.domain_registration(project.slug, project.domain.mode)),
                }
            downstreams = [
                {"provider": s.provider, "environment": s.environment,
                 "credential_enrolled": vault.exists_or_global(project.slug, "downstream", s.provider)}
                for s in project.downstreams
            ]
            projects.append({"project": project.slug, "repository": project.repository,
                "provisioning": provisioning_status(project, vault), "auto_create": sorted(project.auto_create),
                "deploy_branch": project.deploy_branch,
                "credentials": creds,
                "downstreams": downstreams,
                "domain": domain_info,
                "variables": [{"name": v.name, "source": v.source, "environments": sorted(v.environments),
                               "destinations": sorted(v.destinations),
                               "present": [e for e in sorted(v.environments) if vault.exists(project.slug,e,v.name)]}
                              for v in project.variables],
                "operations": [{"operation": op, "state": state, "receipt": receipt, "timestamp": ts}
                               for _,op,state,receipt,ts in vault.recent_operations(project.slug)],
                "audit": vault.recent_audit(project.slug), "codex_config": codex_config(project,vault.state)})
        except (ValueError, OSError, RuntimeError):
            invalid += 1
    global_profile = {
        "oauth": {p: vault.exists(GLOBAL_PROJECT, "downstream", p) for p in GLOBAL_OAUTH_PROVIDERS},
        "credentials": {slot: vault.exists(GLOBAL_PROJECT, env, key)
                        for slot, (env, key) in GLOBAL_CREDENTIAL_SLOTS.items()},
        "registrant_contact": vault.exists(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT"),
        "active_oneshot_sessions": list_oneshot_sessions(vault),
        "global_mcp_config": global_mcp_config(vault.state),
    }
    return {"projects": projects, "invalid_count": invalid, "global": global_profile}


def _store_credential(project, vault, payload):
    kind = payload.get("kind")
    provider = payload.get("provider")
    value = payload.get("value")
    if kind == "provider":
        allowed = {
            "vercel": bool(project.project_id or project.provision_name),
            "supabase": bool(project.supabase_refs),
            "supabase_edge": project.supabase_edge_write,
            "github": bool(project.github_environments or project.deploy_branch or project.launch),
            "cloudflare": bool(project.cloudflare_workers),
            "cloudflare_pages": bool(project.pages_project),
        }
        if provider not in allowed or not allowed[provider]:
            raise PolicyError("Provider not enrolled in project policy")
        validate_bearer_token(value)
        vault._write(project.slug, "provider", f"{provider.upper()}_TOKEN", value, replace=True)
        return {"status": "stored", "kind": kind, "provider": provider}
    if kind == "registrar":
        if not project.domain or provider not in project.domain.registrars:
            raise PolicyError("Registrar not enrolled in project policy")
        if vault.domain_registration(project.slug, project.domain.mode):
            raise PolicyError("Registration already recorded; credential cannot be changed")
        raw = json.dumps(value, separators=(",", ":")) if provider == "porkbun" and isinstance(value, dict) else value
        validate_credentials(project.domain, provider, raw)
        vault._write(project.slug, "registrar", credential_names(provider)[0], raw, replace=True)
        return {"status": "stored", "kind": kind, "provider": provider}
    if kind == "downstream":
        if not any(s.provider == provider for s in project.downstreams):
            raise PolicyError("Downstream provider not enrolled in project policy")
        validate_token(provider, value)
        vault._write(project.slug, "downstream", provider, value, replace=True)
        return {"status": "stored", "kind": kind, "provider": provider}
    raise PolicyError("Unsupported credential kind")


def _start_global_oauth_flow(vault, payload, *, oauth_transport=None):
    provider = payload.get("provider")
    client_id = payload.get("client_id")
    scopes = payload.get("scopes")
    ready = threading.Event()
    box = {}

    def on_url(url):
        box["auth_url"] = url
        ready.set()

    def worker():
        try:
            box["result"] = connect_global_provider(
                vault, provider, client_id=client_id, scopes=scopes,
                open_browser=(oauth_transport is None),
                on_url=on_url, transport=oauth_transport,
            )
        except (PolicyError, ProviderError, VaultError) as exc:
            box["error"] = str(exc)
        finally:
            ready.set()

    threading.Thread(target=worker, daemon=True).start()
    ready.wait(timeout=15)
    if "error" in box:
        raise PolicyError(box["error"])
    if "auth_url" in box:
        return {"status": "authorize", "auth_url": box["auth_url"], "provider": provider,
                "opened_in_browser": oauth_transport is None}
    if "result" in box:
        return box["result"]
    raise ProviderError("Timed out initializing global browser OAuth")


def _start_oauth_flow(project, vault, payload, *, oauth_transport=None):
    provider = payload.get("provider")
    target = payload.get("target", "downstream")
    client_id = payload.get("client_id")
    scopes = payload.get("scopes")
    ready = threading.Event()
    box = {}

    def on_url(url):
        box["auth_url"] = url
        ready.set()

    def worker():
        try:
            box["result"] = connect_provider(
                project, vault, provider, target=target,
                client_id=client_id, scopes=scopes,
                open_browser=(oauth_transport is None),
                on_url=on_url, transport=oauth_transport,
            )
        except (PolicyError, ProviderError, VaultError) as exc:
            box["error"] = str(exc)
        finally:
            ready.set()

    threading.Thread(target=worker, daemon=True).start()
    ready.wait(timeout=15)
    if "error" in box:
        raise PolicyError(box["error"])
    if "auth_url" in box:
        return {"status": "authorize", "auth_url": box["auth_url"], "provider": provider,
                "opened_in_browser": oauth_transport is None}
    if "result" in box:
        return box["result"]
    raise ProviderError("Timed out initializing browser OAuth")


def create_dashboard(vault, port=0, token=None, *, registrar_transport=None, oauth_transport=None):
    token = token or secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def setup(self):
            super().setup()
            self.request.settimeout(15)

        def log_message(self, *_):
            pass

        def _send(self, status, content_type, body, extra_headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _check_headers(self, *, require_origin=False, require_auth=False):
            host = f"127.0.0.1:{self.server.server_port}"
            hosts = self.headers.get_all("Host") or []
            origins = self.headers.get_all("Origin") or []
            forwarded = any(self.headers.get_all(h) for h in ("Forwarded", "X-Forwarded-Host", "X-Forwarded-For", "X-Forwarded-Proto"))
            if hosts != [host] or len(origins) > 1 or forwarded:
                self._send(403, "application/json", '{"error":"forbidden"}')
                return False
            if require_origin:
                if origins != ["http://" + host]:
                    self._send(403, "application/json", '{"error":"forbidden"}')
                    return False
            elif origins and origins[0] != "http://" + host:
                self._send(403, "application/json", '{"error":"forbidden"}')
                return False
            if require_auth:
                auth = self.headers.get_all("Authorization") or []
                if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), ("Bearer " + token).encode()):
                    self._send(401, "application/json", '{"error":"unauthorized"}', {"WWW-Authenticate": "Bearer"})
                    return False
            return True

        def do_GET(self):
            if not self._check_headers():
                return
            if self.path == "/api/status":
                if not self._check_headers(require_auth=True):
                    return
                content_type, body = "application/json", json.dumps(snapshot(vault))
            elif self.path in ASSETS:
                content_type, body = ASSETS[self.path]
            else:
                self._send(404, "application/json", '{"error":"not found"}')
                return
            self._send(200, content_type, body)

        def do_POST(self):
            gmatch = GLOBAL_ACTION_PATH.fullmatch(self.path)
            match = ACTION_PATH.fullmatch(self.path) if not gmatch else None
            if not gmatch and not match:
                self._send(501, "application/json", '{"error":"not implemented"}')
                return
            if not self._check_headers(require_origin=True, require_auth=True):
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(400, "application/json", '{"error":"invalid length"}')
                return
            if not 0 <= length <= MAX_POST_BYTES:
                self._send(413, "application/json", '{"error":"payload too large"}')
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if not isinstance(payload, dict):
                    raise ValueError
            except (UnicodeError, ValueError):
                self._send(400, "application/json", '{"error":"invalid json"}')
                return
            if gmatch:
                try:
                    if gmatch[1] == "credential":
                        slot = payload.get("slot")
                        value = payload.get("value")
                        if slot not in GLOBAL_CREDENTIAL_SLOTS:
                            raise PolicyError("Unsupported global credential slot")
                        env, key = GLOBAL_CREDENTIAL_SLOTS[slot]
                        if slot == "porkbun_registrar":
                            raw = json.dumps(value, separators=(",", ":")) if isinstance(value, dict) else value
                            keys = json.loads(raw)
                            if (not isinstance(keys, dict) or set(keys) != {"api", "secret"}
                                    or not all(isinstance(keys[k], str) and len(keys[k]) >= 8 for k in ("api", "secret"))):
                                raise PolicyError("Invalid Porkbun keys")
                            vault._write(GLOBAL_PROJECT, env, key, raw, replace=True)
                        else:
                            validate_bearer_token(value)
                            vault._write(GLOBAL_PROJECT, env, key, value, replace=True)
                        result = {"status": "stored", "scope": "global", "slot": slot}
                    elif gmatch[1] == "oauth/start":
                        result = _start_global_oauth_flow(vault, payload, oauth_transport=oauth_transport)
                    elif gmatch[1] == "oneshot/plan":
                        desc = payload.get("description")
                        conns = payload.get("connectors")
                        preset = payload.get("preset")
                        proj_slug = payload.get("project")
                        proj_obj = _load_registered_project(vault, proj_slug) if isinstance(proj_slug, str) and proj_slug else None
                        result = check_oneshot_readiness(
                            vault, project=proj_obj,
                            description=desc if isinstance(desc, str) else None,
                            connectors=conns if isinstance(conns, list) else None,
                            preset=preset if isinstance(preset, str) else None,
                        )
                    elif gmatch[1] == "oneshot/quote":
                        domain = payload.get("domain")
                        if not isinstance(domain, str):
                            raise PolicyError("Domain required")
                        registrar = payload.get("registrar", "cloudflare")
                        max_cents = payload.get("max_domain_cents", DEFAULT_MAX_DOMAIN_CENTS)
                        mode = payload.get("domain_mode", "live")
                        result = quote_global_domain(
                            vault, domain, registrar=registrar,
                            max_domain_cents=max_cents, mode=mode,
                            account_id=payload.get("account_id") or None,
                            registrar_transport=registrar_transport,
                        )
                    elif gmatch[1] == "oneshot/approve":
                        slug = payload.get("slug")
                        confirm_text = payload.get("confirm", "")
                        if not isinstance(slug, str) or not isinstance(confirm_text, str):
                            raise PolicyError("Invalid one-shot approval request")
                        custom_domain = payload.get("custom_domain") or None
                        allow_purchase = bool(payload.get("allow_purchase_domain", False))
                        max_cents = payload.get("max_domain_cents") if allow_purchase else None
                        if allow_purchase and max_cents is None:
                            max_cents = DEFAULT_MAX_DOMAIN_CENTS
                        expected = oneshot_approval_phrase(
                            slug, custom_domain=custom_domain,
                            allow_purchase_domain=allow_purchase,
                            max_domain_cents=max_cents,
                        )
                        if not hmac.compare_digest(confirm_text, expected):
                            raise PolicyError(f"Confirmation mismatch; type: {expected}")
                        ttl = payload.get("ttl_seconds", DEFAULT_SESSION_TTL)
                        result = approve_oneshot_session(
                            vault, slug,
                            ttl_seconds=ttl if isinstance(ttl, int) else DEFAULT_SESSION_TTL,
                            custom_domain=custom_domain,
                            allow_purchase_domain=allow_purchase,
                            max_domain_cents=max_cents,
                            registrar=payload.get("registrar", "cloudflare"),
                            domain_mode=payload.get("domain_mode", "live"),
                            allow_email=bool(payload.get("allow_email", False)),
                            account_id=payload.get("account_id") or None,
                        )
                    elif gmatch[1] == "oneshot/revoke":
                        slug = payload.get("slug")
                        if not isinstance(slug, str):
                            raise PolicyError("Invalid project slug")
                        result = {"slug": slug, "revoked": revoke_oneshot_session(vault, slug)}
                    else:
                        clean = validate_registrant_contact(payload)
                        vault._write(GLOBAL_PROJECT, "registrar", "REGISTRANT_CONTACT",
                                     json.dumps(clean, separators=(",", ":")), replace=True)
                        result = {"status": "stored", "scope": "global", "registrant_contact": True}
                    self._send(200, "application/json", json.dumps(result))
                except (PolicyError, ProviderError, VaultError, ValueError, TypeError) as exc:
                    self._send(400, "application/json", json.dumps({"error": str(exc)}))
                return
            slug, action = match[1], match[2]
            try:
                project = _load_registered_project(vault, slug)
                if action == "credential":
                    result = _store_credential(project, vault, payload)
                elif action == "oauth/start":
                    result = _start_oauth_flow(project, vault, payload, oauth_transport=oauth_transport)
                elif action == "domain/quote":
                    result = DomainWorkflow(project, vault, registrar_transport).quotes()
                elif action == "domain/contact":
                    if not project.domain:
                        raise PolicyError("Domain policy not enrolled")
                    clean = validate_registrant_contact(payload)
                    vault._write(project.slug, "registrar", "REGISTRANT_CONTACT",
                                 json.dumps(clean, separators=(",", ":")), replace=True)
                    result = {"status": "stored", "registrant_contact_enrolled": True}
                elif action == "domain/approve":
                    registrar = payload.get("registrar")
                    domain = payload.get("domain")
                    confirm_text = payload.get("confirm", "")
                    if not isinstance(registrar, str) or not isinstance(domain, str) or not isinstance(confirm_text, str):
                        raise PolicyError("Invalid domain approval request")
                    def confirm(quote):
                        expected = f"APPROVE {quote['mode']} {registrar} {domain} {quote['registration_cents']}"
                        return hmac.compare_digest(confirm_text, expected)
                    result = DomainWorkflow(project, vault, registrar_transport).approve(registrar, domain, confirm)
                else:
                    self._send(404, "application/json", '{"error":"not found"}')
                    return
                self._send(200, "application/json", json.dumps(result))
            except (PolicyError, ProviderError, VaultError) as exc:
                self._send(400, "application/json", json.dumps({"error": str(exc)}))
            except OSError:
                self._send(404, "application/json", '{"error":"project not found"}')
    server = ThreadingHTTPServer(("127.0.0.1",port),Handler)
    return server, token


def run_dashboard(vault, port):
    server, token = create_dashboard(vault, port)
    print(f"Local dashboard: http://127.0.0.1:{server.server_port}/#{token}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
