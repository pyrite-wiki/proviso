"""The gate worklist page. Kept apart from the server so the markup stays legible."""
from __future__ import annotations

import base64
import html
import json
from pathlib import Path

from .archive import default_archive_path

_ALLOWED_IMAGE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".webp"})


def _safe_url(u: str) -> str:
    """Only http(s) survives into an href.

    html.escape stops an attacker breaking OUT of the attribute, but a
    `javascript:` or `data:` value needs no quotes to be dangerous. Gate URLs
    come from our own source clients today; this keeps that assumption from
    becoming load-bearing if a future source echoes back a supplied URL.
    """
    return u if u.lower().startswith(("http://", "https://")) else "#"

CSS = """
*,*::before,*::after{box-sizing:border-box}
:root{
  --ink:#12100E; --paper:#F7F4EC; --stamp:#8B2F1D; --verified:#2E5E4E;
  --rule:#C9C2B2; --muted:#6E6759; --card:#FFFDF7;
  --shadow:0 1px 0 var(--rule), 0 12px 28px -20px rgba(18,16,14,.5);
}
html{-webkit-text-size-adjust:100%}
body{
  margin:0; background:var(--paper); color:var(--ink);
  font-family:"Newsreader",Georgia,"Times New Roman",serif;
  font-size:17px; line-height:1.55;
  background-image:linear-gradient(var(--paper) 0 0);
}
.mono{font-family:"IBM Plex Mono",ui-monospace,SFMono-Regular,Menlo,monospace}

/* ---- masthead: a docket header, not a dashboard hero ---- */
header{
  border-bottom:2px solid var(--ink); padding:28px 24px 18px;
  max-width:1080px; margin:0 auto;
}
.kicker{
  font-family:"IBM Plex Mono",monospace; font-size:11px; letter-spacing:.22em;
  text-transform:uppercase; color:var(--stamp); margin:0 0 10px;
}
h1{font-size:clamp(30px,5vw,46px); line-height:1.02; margin:0; font-weight:600; letter-spacing:-.02em}
.standfirst{margin:12px 0 0; max-width:60ch; color:var(--muted); font-size:18px}
.count{font-variant-numeric:tabular-nums}

main{max-width:1080px; margin:0 auto; padding:28px 24px 8px}

/* ---- the card is a case file ---- */
.gate{
  background:var(--card); border:1px solid var(--rule); border-left:4px solid var(--stamp);
  box-shadow:var(--shadow); margin:0 0 26px; padding:22px 24px 20px;
}
.gate[data-done="1"]{border-left-color:var(--verified); opacity:.62}
.gate-top{display:flex; flex-wrap:wrap; gap:10px 16px; align-items:baseline; justify-content:space-between}
.seeking{font-size:21px; line-height:1.28; margin:0; max-width:52ch; font-weight:500}
.age{font-family:"IBM Plex Mono",monospace; font-size:12px; color:var(--muted); white-space:nowrap}
.meta{margin:14px 0 0; padding:0; list-style:none; display:grid; gap:6px 22px;
      grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); font-size:13px}
.meta dt{font-family:"IBM Plex Mono",monospace; font-size:10.5px; letter-spacing:.14em;
         text-transform:uppercase; color:var(--muted)}
.meta dd{margin:2px 0 0; word-break:break-word}
.dupe{display:inline-block; margin-left:8px; padding:2px 8px; background:var(--stamp);
      color:var(--paper); font-family:"IBM Plex Mono",monospace; font-size:10.5px;
      letter-spacing:.08em; text-transform:uppercase}

/* ---- the two-step: open, then hand back ---- */
.steps{display:grid; gap:14px; grid-template-columns:minmax(230px,.62fr) 1fr; margin-top:20px}
@media(max-width:720px){.steps{grid-template-columns:1fr}}
.step{border:1px solid var(--rule); padding:14px 16px 16px; background:var(--paper)}
.step.act{background:var(--card); border-color:var(--ink)}
.step h3{margin:0 0 8px; font-family:"IBM Plex Mono",monospace; font-size:11px;
         letter-spacing:.16em; text-transform:uppercase; color:var(--muted); font-weight:500}
.btn{
  display:inline-block; border:1.5px solid var(--ink); background:var(--ink); color:var(--paper);
  padding:10px 18px; font:inherit; font-size:15px; cursor:pointer; text-decoration:none;
  transition:background .12s ease,color .12s ease;
}
.btn:hover{background:transparent; color:var(--ink)}
.btn.ghost{background:transparent; color:var(--ink)}
.btn.ghost:hover{background:var(--ink); color:var(--paper)}
.btn:focus-visible,.drop:focus-visible,summary:focus-visible{outline:3px solid var(--stamp); outline-offset:2px}
.hint{margin:10px 0 0; font-size:13.5px; color:var(--muted)}
.linkish{border:0; background:none; padding:0; font:inherit; color:var(--stamp);
         text-decoration:underline; text-underline-offset:2px; cursor:pointer}
.linkish:hover{color:var(--ink)}
.linkish:focus-visible{outline:3px solid var(--stamp); outline-offset:2px}

.drop{
  border:1.5px dashed var(--stamp); background:var(--card); padding:18px; min-height:118px;
  display:flex; align-items:center; justify-content:center; text-align:center;
  font-size:14px; color:var(--muted); cursor:text; transition:border-color .12s,background .12s;
}
.drop:hover,.drop.over{border-color:var(--ink); background:#fff; color:var(--ink)}
.drop.over{border-style:solid}

.verdict{margin:14px 0 0; padding:12px 14px; font-size:14.5px; border-left:3px solid var(--rule); display:none}
.verdict.ok{display:block; border-left-color:var(--verified); background:rgba(46,94,78,.07)}
.verdict.bad{display:block; border-left-color:var(--stamp); background:rgba(139,47,29,.07)}
.verdict .sha{display:block; margin-top:6px; font-family:"IBM Plex Mono",monospace;
              font-size:11.5px; color:var(--muted); word-break:break-all}

.empty{border:1px solid var(--rule); padding:44px 28px; text-align:center; background:var(--card)}
.empty h2{margin:0 0 8px; font-size:26px; font-weight:500}
.empty p{margin:0; color:var(--muted)}
footer{max-width:1080px; margin:0 auto; padding:20px 24px 48px; color:var(--muted); font-size:13px;
       border-top:1px solid var(--rule)}
footer code{font-family:"IBM Plex Mono",monospace; background:var(--card);
            border:1px solid var(--rule); padding:1px 5px}
@media(prefers-reduced-motion:reduce){*{transition:none!important; animation:none!important}}
"""

JS = """
async function hand(token, text, source, extra){
  const card = document.querySelector(`[data-token="${token}"]`);
  const v = card.querySelector('.verdict');
  v.className = 'verdict'; v.textContent = 'Checking\\u2026'; v.classList.add('ok');
  const payload = Object.assign({token, body:text, source}, extra || {});
  const r = await fetch('/resume', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify(payload)
  });
  const d = await r.json();
  v.className = 'verdict ' + (d.ok ? 'ok' : 'bad');
  v.textContent = d.message;
  if (d.ok){
    card.dataset.done = '1';
    const s = document.createElement('span');
    s.className = 'sha';
    s.textContent = d.sha ? ('archived \\u00b7 sha256 ' + d.sha) : '';
    v.appendChild(s);
    card.querySelectorAll('button,.drop').forEach(el => el.setAttribute('disabled',''));
  }
}
function wire(card){
  const token = card.dataset.token;
  const drop = card.querySelector('.drop');
  if (drop){
    drop.addEventListener('paste', e => {
      e.preventDefault();
      const cd = e.clipboardData || window.clipboardData;
      const plain = cd ? (cd.getData('text') || cd.getData('text/plain') || '') : '';
      const html = cd ? (cd.getData('text/html') || '') : '';
      const rawHtml = /<\\s*(?:!doctype|html|head|body|table|tr|a\\b)/i.test(plain);
      const body = rawHtml ? plain : (html || plain);
      const extra = {};
      if (html) extra.html = html;
      if (plain) extra.text = plain;
      hand(token, body, 'paste', extra);
    });
    ['dragenter','dragover'].forEach(n => drop.addEventListener(n, e => {
      e.preventDefault(); drop.classList.add('over');
    }));
    ['dragleave','drop'].forEach(n => drop.addEventListener(n, e => {
      e.preventDefault(); drop.classList.remove('over');
    }));
    drop.addEventListener('drop', async e => {
      const f = e.dataTransfer.files[0];
      if (f) hand(token, await f.text(), 'file:' + f.name);
    });
  }
  const pick = card.querySelector('.pick');
  if (pick) pick.addEventListener('click', () => {
    const i = document.createElement('input');
    i.type = 'file'; i.accept = '.html,.htm,.txt';
    i.onchange = async () => { if (i.files[0]) hand(token, await i.files[0].text(), 'file:' + i.files[0].name); };
    i.click();
  });
  async function submitReview(verdict){
    const noteEl = card.querySelector('.review-note');
    const note = noteEl ? noteEl.value : '';
    const v = card.querySelector('.verdict');
    v.className = 'verdict ok'; v.textContent = 'Recording review\u2026';
    const r = await fetch('/review', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({token, verdict, note})
    });
    const d = await r.json();
    v.className = 'verdict ' + (d.ok ? 'ok' : 'bad');
    v.textContent = d.message;
    if (d.ok){
      card.dataset.done = '1';
      card.querySelectorAll('button,input').forEach(el => el.setAttribute('disabled',''));
    }
  }
  const app = card.querySelector('.approve-btn');
  if (app) app.addEventListener('click', () => submitReview('approve'));
  const rej = card.querySelector('.reject-btn');
  if (rej) rej.addEventListener('click', () => submitReview('reject'));
  const dis = card.querySelector('.dismiss');
  if (dis) dis.addEventListener('click', async () => {
    const r = await fetch('/cancel', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({token, reason:'dismissed in gate ui'})
    });
    const d = await r.json();
    const v = card.querySelector('.verdict');
    v.className = 'verdict ' + (d.ok ? 'ok' : 'bad');
    v.textContent = d.message;
    if (d.ok){
      card.dataset.done = '1';
      card.querySelectorAll('button,.drop').forEach(el => el.setAttribute('disabled',''));
    }
  });
}
document.querySelectorAll('.gate').forEach(wire);
"""


def render(gates: list[dict]) -> str:
    if gates:
        n = len(gates)
        cards = "\n".join(_card(g) for g in gates)
        body = f"""<main>{cards}</main>"""
        stand = (f'<p class="standfirst">{n} search{"es" if n != 1 else ""} '
                 f'automated up to a wall only a person can pass. '
                 f'Clear one and the pipeline picks it back up.</p>')
    else:
        body = """<main><div class="empty">
          <h2>Nothing is waiting on you.</h2>
          <p>Gates appear here when a search hits a challenge a browser cannot clear.</p>
        </div></main>"""
        stand = '<p class="standfirst">The queue is empty.</p>'

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gates awaiting a human · proviso</title>
<style>{CSS}</style></head><body>
<header>
  <p class="kicker">proviso · humanomation</p>
  <h1>Gates awaiting a human</h1>
  {stand}
</header>
{body}
<footer>
  <p>Each capture is archived with a SHA-256 and a manifest line, exactly as
  <code>gate resume</code> would. Close this window when you are done —
  the queue lives in the shared store, not in the page.</p>
</footer>
<script>{JS}</script></body></html>"""


def _card(g: dict) -> str:
    e = html.escape
    also = g.get("also") or []
    dupe = (f'<span class="dupe">solve once · clears {len(also) + 1}</span>'
            if also else "")
    if g.get("gate") == "safety-review":
        return _safety_card(g, dupe)
    return f"""
<article class="gate" data-token="{e(g['token'])}">
  <div class="gate-top">
    <p class="seeking">{e(g['seeking'])}{dupe}</p>
    <span class="age">parked {e(g['age'])}</span>
  </div>
  <dl class="meta">
    <div><dt>Source</dt><dd class="mono">{e(g['source'])}</dd></div>
    <div><dt>Gate</dt><dd>{e(g['gate'])}</dd></div>
    <div><dt>Bring back</dt><dd>{e(g['capture'][0])}</dd></div>
    <div><dt>Token</dt><dd class="mono">{e(g['token'])}</dd></div>
  </dl>
  <div class="steps">
    <div class="step">
      <h3>1 · Pass the challenge</h3>
      <a class="btn" href="{e(_safe_url(g['url']))}" target="_blank" rel="noopener">Open the search</a>
      <p class="hint">Opens in a new tab. Solve it, and let the results load.</p>
    </div>
    <div class="step act">
      <h3>2 · Hand the page back</h3>
      <div class="drop" tabindex="0" role="button"
           aria-label="Paste the page here, or drop a saved file">
        Select all on that tab, copy, and paste here.<br>Or drop the saved file.
      </div>
      <p class="hint">No clipboard? <button class="linkish pick" type="button">choose a saved file</button> · <button class="linkish dismiss" type="button">dismiss gate</button>.</p>
    </div>
  </div>
  <div class="verdict" role="status" aria-live="polite"></div>
</article>"""


def _safety_card(g: dict, dupe: str) -> str:
    e = html.escape
    mc = g.get("mechanical_checks") or {}
    spans = mc.get("quarantined_spans") or []
    span_lines: list[str] = []
    for sp in spans[:10]:
        if not isinstance(sp, dict):
            continue
        mech = str(sp.get("mechanism") or "?")
        tag = str(sp.get("tag") or "?")
        chars = sp.get("chars") or 0
        sha = str(sp.get("sha256") or "")[:12]
        prev = str(sp.get("preview") or "")
        span_lines.append(f"[{mech} · {tag} · {chars} chars · sha256={sha}]\n{prev}")
    spans_block = "\n---\n".join(span_lines) if span_lines else "(no hidden spans recorded)"

    cls_trace = g.get("classifier_trace")
    cls_block = json.dumps(cls_trace, indent=2) if cls_trace else "(classifier disabled / not run)"
    ext_prev = str(g.get("extracted_preview") or "")[:2000] or "(empty extracted text)"

    arch_ref = g.get("archive_ref") or {}
    shot_html = ""
    shot_obj = arch_ref.get("screenshot") if isinstance(arch_ref.get("screenshot"), dict) else None
    if shot_obj and shot_obj.get("path"):
        try:
            sp_path = Path(str(shot_obj["path"]))
            arch_root = default_archive_path(announce=False).resolve()
            resolved = sp_path.resolve()
            if (
                not sp_path.is_symlink()
                and resolved.is_relative_to(arch_root)
                and resolved.suffix.lower() in _ALLOWED_IMAGE_SUFFIXES
                and resolved.is_file()
                and resolved.stat().st_size <= 2 * 1024 * 1024
            ):
                b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
                suf = resolved.suffix.lower()
                mime = (
                    "image/jpeg" if suf in (".jpg", ".jpeg") else ("image/webp" if suf == ".webp" else "image/png")
                )
                shot_html = (
                    f'<p class="hint">Rendered screenshot snapshot:</p>'
                    f'<img src="data:{mime};base64,{e(b64)}" alt="Captured page screenshot" '
                    f'style="max-width:100%;border:1px solid var(--rule);margin-top:8px">'
                )
        except OSError:
            shot_html = ""

    raw_sha = str(g.get("raw_sha256") or "")[:16]
    ext_sha = str(g.get("extracted_sha256") or "")[:16]
    return f"""
<article class="gate" data-token="{e(g['token'])}" data-gate="safety-review">
  <div class="gate-top">
    <p class="seeking">{e(g['seeking'])}{dupe}</p>
    <span class="age">parked {e(g['age'])}</span>
  </div>
  <dl class="meta">
    <div><dt>Source</dt><dd class="mono">{e(g['source'])}</dd></div>
    <div><dt>Gate</dt><dd>{e(g['gate'])}</dd></div>
    <div><dt>Capture ID</dt><dd class="mono">{e(str(g.get('capture_id') or '-'))}</dd></div>
    <div><dt>Token</dt><dd class="mono">{e(g['token'])}</dd></div>
    <div><dt>Raw / Extracted SHA-256</dt><dd class="mono">{e(raw_sha or '-')} / {e(ext_sha or '-')}</dd></div>
    <div><dt>URL / Target</dt><dd class="mono">{e(str(g.get('url') or ''))}</dd></div>
  </dl>
  <div style="margin-top:16px">
    <p class="hint"><strong>Quarantined Hidden Spans (escaped verbatim):</strong></p>
    <pre class="mono" style="white-space:pre-wrap;border:1px solid var(--rule);padding:10px;background:var(--paper)">{e(spans_block)}</pre>
    <p class="hint"><strong>Bidirectional Classifier Trace:</strong></p>
    <pre class="mono" style="white-space:pre-wrap;border:1px solid var(--rule);padding:10px;background:var(--paper)">{e(cls_block)}</pre>
    <p class="hint"><strong>Stripped Extracted Text Preview:</strong></p>
    <pre class="mono" style="white-space:pre-wrap;border:1px solid var(--rule);padding:10px;background:var(--paper)">{e(ext_prev)}</pre>
    {shot_html}
  </div>
  <div style="margin-top:14px">
    <input class="review-note" type="text" placeholder="Optional operator calibration note"
           style="width:100%;padding:8px;border:1px solid var(--rule);font:inherit;margin-bottom:10px">
    <button class="btn approve-btn" type="button">Approve &amp; Release Stripped Text</button>
    <button class="btn ghost reject-btn" type="button" style="margin-left:8px">Reject (Confirm Adversarial)</button>
  </div>
  <div class="verdict" role="status" aria-live="polite"></div>
</article>"""
