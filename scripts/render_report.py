#!/usr/bin/env python3
"""Render web/data/crypto_audit_report.json to one self-contained HTML file.

Usage: python3 -I scripts/render_report.py [report.json] [out.html]
Optional: web/data/pfsense_manual.json adds a pfSense section (see PFSENSE_KEYS).
"""
import json, sys, os, collections, html
from datetime import datetime, timezone

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, 'web/data/crypto_audit_report.json')
dst = sys.argv[2] if len(sys.argv) > 2 else os.path.join(root, 'web/crypto_audit_report.html')
pf_path = os.path.join(os.path.dirname(src), 'pfsense_manual.json')

e = lambda x: html.escape(str(x))
r = json.load(open(src))
pf = json.load(open(pf_path)) if os.path.exists(pf_path) else None
hosts = sorted(r['hosts'], key=lambda h: (-h['critical_count'], -h['high_count'], h['hostname']))
S = r['summary']
SEV = ['critical', 'high', 'medium']
LABEL = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium'}
MEANING = {'critical': 'disallowed now', 'high': 'disallowed Dec 31, 2027', 'medium': 'deprecated Dec 31, 2028'}

# group identical findings across hosts
groups = collections.OrderedDict()
for h in hosts:
    for f in h['findings']:
        det = f['detail']
        algo = None
        # One row for all Dec 2028 key exchange findings. They share one fix.
        if f['severity'] == 'medium' and f['type'] == 'sshd_kex':
            det = 'Classical key exchange offered (acceptable through Dec 2028, then deprecated)'
            algo = f.get('item')
        key = (f['severity'], f['type'], det)
        g = groups.setdefault(key, {'fix': f.get('fix', ''), 'hosts': [], 'items': collections.defaultdict(set)})
        g['hosts'].append(h['hostname'].split('.')[0])
        if algo:
            g['items'][algo].add(h['hostname'].split('.')[0])
grouped = sorted(groups.items(), key=lambda kv: (SEV.index(kv[0][0]), -len(kv[1]['hosts']), kv[0][2]))

def badge(s): return f'<span class="b {s}">{LABEL.get(s, s)}</span>'

def bar(h):
    tot = max(1, h['critical_count'] + h['high_count'] + h['medium_count'])
    return ''.join(f'<i class="{s}" style="width:{100*h[s+"_count"]/tot:.1f}%"></i>' for s in SEV if h[s + '_count'])

css = """
:root{--bg:#fff;--fg:#1a1d21;--mut:#5b6470;--card:#f5f6f8;--line:#dde0e5;--crit:#b3261e;--high:#b45309;--med:#8a6d00;--ok:#1b6e3c}
@media(prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaed;--mut:#9aa3ad;--card:#1e2126;--line:#2e333a;--crit:#ff8a80;--high:#ffb366;--med:#e6cf6b;--ok:#6fcf97}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.sub{color:var(--mut);margin:0 0 20px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}.card b{display:block;font-size:28px;line-height:1.1}.card span{color:var(--mut);font-size:13px}
.card.critical b{color:var(--crit)}.card.high b{color:var(--high)}.card.medium b{color:var(--med)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:600;font-size:13px}
th.n,td.n{text-align:right;font-variant-numeric:tabular-nums}table.fx{table-layout:fixed}table.fx td,table.fx th{overflow-wrap:anywhere}.bar{margin-top:3px}.b{display:inline-block;font-size:12px;font-weight:600;border:1px solid currentColor;border-radius:4px;padding:0 6px}
.b.critical{color:var(--crit)}.b.high{color:var(--high)}.b.medium{color:var(--med)}.b.ok{color:var(--ok)}
.bar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--line);min-width:90px}.bar i.critical{background:var(--crit)}.bar i.high{background:var(--high)}.bar i.medium{background:var(--med)}
details{border:1px solid var(--line);border-radius:8px;margin:8px 0;background:var(--card)}summary{cursor:pointer;padding:9px 12px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
details .in{padding:0 12px 10px}code{font:13px ui-monospace,monospace;background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:0 4px;word-break:break-all}
summary{list-style:none}summary::-webkit-details-marker{display:none}summary::before{content:'\\25B8';display:inline-block;width:1em;color:var(--mut)}details[open]>summary::before{content:'\\25BE'}
.tw{border:0;background:none;margin:4px 0 0}.tw summary{padding:2px 0;font-size:13px;color:var(--mut)}.tw ul{margin:4px 0 2px;padding-left:22px;columns:3 170px;font-size:13px}.hn{flex:0 0 19em}.ct{flex:0 0 7.5em;white-space:nowrap}.ct.zero{opacity:.45}.note{background:var(--card);border-left:4px solid var(--high);padding:10px 14px;border-radius:4px;margin:12px 0}.mut{color:var(--mut)}.hosts{font-size:13px;color:var(--mut)}
"""

o = []
o.append(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Public-key crypto audit</title><style>{css}</style></head><body><main>')
o.append('<h1>Public-key crypto audit</h1>')
gen = r.get('generated_at', '')
o.append(f'<p class="sub">Basis: {e(r.get("nist_reference",""))}. Audit run {e(gen[:19].replace("T"," "))} UTC. Report built {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")} UTC.</p>')

# ---- summary
o.append('<h2>Summary</h2><div class="cards">')
o.append(f'<div class="card"><b>{S["hosts_checked"]}</b><span>hosts checked</span></div>')
o.append(f'<div class="card"><b>{len(S.get("hosts_skipped",[]))}</b><span>hosts skipped</span></div>')
if S.get('hosts_unreachable'):
    o.append(f'<div class="card high"><b>{len(S["hosts_unreachable"])}</b><span>hosts unreachable</span></div>')
for s in SEV:
    o.append(f'<div class="card {s}"><b>{S[s]}</b><span>{LABEL[s]}: {MEANING[s]}</span></div>')
o.append('</div>')
crit_types = collections.Counter(k[1] for k in groups if k[0] == 'critical')
o.append('<div class="note"><b>Read this first.</b> ')
dsa = [k for k in groups if k[0] == 'critical' and 'DSA' in k[2]]
ncrit = S['critical']
if ncrit == 0:
    o.append('No finding is disallowed now. ')
else:
    o.append(f'{ncrit} finding(s) are disallowed now. ')
    if dsa:
        o.append(f'DSA host keys: {sum(len(groups[k]["hosts"]) for k in dsa)} host(s). ')
def _hosts_with(*needles):
    return sorted({h for k, g in groups.items() if k[0] == 'high' and all(n in k[2] for n in needles) for h in g['hosts']})
_p256 = _hosts_with('P-256', 'host key'); _ed = _hosts_with('Ed25519 host key')
_parts = []
if _p256: _parts.append(f'{len(_p256)} host(s) still have a P-256 ECDSA host key')
if _ed: _parts.append(f'{len(_ed)} host(s) still have an Ed25519 host key')
if _parts:
    o.append(' and '.join(_parts) + '. NIST deprecates them now and disallows them on Dec 31 2027. ')
if any(k[1] == 'sshd_mac' for k in groups):
    o.append('Weak MACs (<code>hmac-sha1</code>, <code>umac-64</code>) rate Medium. The advisory does not name any MAC.')
o.append('</div>')

# ---- deadlines
o.append('<h2>Deadlines</h2><table><tr><th>Date</th><th>What</th></tr>')
_DL = [('disallowed_now', 'Disallowed now'), ('disallowed_dec_2027', 'Disallowed Dec 31, 2027'),
       ('deprecated_dec_2028', 'Deprecated Dec 31, 2028'), ('disallowed_dec_2032', 'Disallowed Dec 31, 2032')]
_dl = r.get('deadlines', {})
for k, label in _DL:
    if k in _dl:
        o.append(f'<tr><td>{e(label)}</td><td>{e(_dl[k])}</td></tr>')
o.append('</table>')

# ---- grouped findings
if not grouped:
    o.append('<h2>Findings by type</h2><p>No findings.</p>')
else:
    o.append('<h2>Findings by type</h2><table><tr><th>Severity</th><th>Finding</th><th class="n">Hosts</th><th>Fix</th></tr>')
    for (sev, typ, det), g in grouped:
        hs = sorted(set(g['hosts']))
        twisty = (f'<details class="tw"><summary>{len(hs)} host{"s" if len(hs) != 1 else ""}</summary>'
                  f'<ul>{"".join("<li>" + e(x) + "</li>" for x in hs)}</ul></details>')
        algos = ''
        if g.get('items'):
            parts = sorted(g['items'].items(), key=lambda kv: (-len(kv[1]), kv[0]))
            algos = '<div class="hosts">' + e(', '.join(f'{a} ({len(hh)})' for a, hh in parts)) + '</div>'
        o.append(f'<tr><td>{badge(sev)}</td><td>{e(det)}{algos}<div class="hosts">{e(typ)}</div>{twisty}</td><td class="n">{len(hs)}</td><td>{e(g["fix"])}</td></tr>')
    o.append('</table>')

# ---- host keys with no post-quantum replacement yet
_hk = collections.defaultdict(set)
for h in hosts:
    for k in h.get('ssh_keys', []):
        if k.get('offered') is not False and k['algo'] in ('ECDSA', 'RSA'):
            _hk[(k['algo'], k['bits'])].add(h['hostname'].split('.')[0])
if _hk:
    o.append('<h2>Host keys with no replacement yet</h2>')
    o.append('<p class="mut">These host keys are fine for now. NIST deprecates them on Dec 31, 2028. OpenSSH has no post-quantum host key type yet, so there is nothing to switch to. Check the OpenSSH release notes for one.</p>')
    o.append('<table><tr><th>Host key</th><th class="n">Hosts</th><th>Status</th></tr>')
    for (algo, bits), hh in sorted(_hk.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        hl = sorted(hh)
        tw = (f'<details class="tw"><summary>{len(hl)} host{"s" if len(hl) != 1 else ""}</summary>'
              f'<ul>{"".join("<li>" + e(x) + "</li>" for x in hl)}</ul></details>')
        o.append(f'<tr><td>{e(algo)}-{bits}{tw}</td><td class="n">{len(hl)}</td><td>Deprecated Dec 31, 2028</td></tr>')
    o.append('</table>')

# ---- per host
o.append('<h2>Hosts</h2><table class="fx"><colgroup><col style="width:26%"><col style="width:26%"><col style="width:8%"><col style="width:8%"><col style="width:8%"><col style="width:24%"></colgroup><tr><th>Host</th><th>OS</th><th class="n">Crit</th><th class="n">High</th><th class="n">Med</th><th>Mix</th></tr>')
for h in hosts:
    o.append(f'<tr><td>{e(h["hostname"])}</td><td>{e(h.get("distribution","").strip())}</td><td class="n">{h["critical_count"]}</td><td class="n">{h["high_count"]}</td><td class="n">{h["medium_count"]}</td><td><div class="bar">{bar(h)}</div></td></tr>')
for un in S.get('hosts_unreachable', []):
    o.append(f'<tr><td>{e(un)}</td><td class="mut" colspan="5">Unreachable: SSH connection failed. Not audited.</td></tr>')
for sk in S.get('hosts_skipped', []):
    o.append(f'<tr><td>{e(sk)}</td><td class="mut" colspan="5">Skipped: Python older than 3.9 on the host. Not audited.</td></tr>')
o.append('</table>')

o.append('<h2>Host details</h2>')
for h in hosts:
    keys = ', '.join(f'{k["algo"]}-{k["bits"]}' + (' (not offered by sshd)' if k.get('offered') is False else '') for k in h.get('ssh_keys', []))
    cells = ''.join(
        f'<span class="ct{" zero" if not h[sv + "_count"] else ""}">{badge(sv)} {h[sv + "_count"]}</span>'
        for sv in SEV)
    o.append(f'<details><summary><b class="hn">{e(h["hostname"])}</b>{cells}</summary><div class="in">')
    o.append(f'<p class="mut">{e(h.get("distribution","").strip())}. {e(h.get("openssl_version",""))}. Crypto policy: {e(h.get("crypto_policy") or "n/a")}. SSH host keys: {e(keys or "none found")}. Algorithms from: {e(h.get("sshd_source") or "unknown (no sshd data)")}.</p>')
    o.append('<table><tr><th>Severity</th><th>Type</th><th>Detail</th><th>Fix</th></tr>')
    for f in sorted(h['findings'], key=lambda f: (SEV.index(f['severity']), f['type'])):
        o.append(f'<tr><td>{badge(f["severity"])}</td><td>{e(f["type"])}</td><td>{e(f["detail"])}<div class="hosts">{e(f.get("item",""))}</div></td><td>{e(f.get("fix",""))}</td></tr>')
    o.append('</table></div></details>')

# ---- pfSense
o.append('<h2>pfSense</h2>')
ps = r.get('pfsense', {})
o.append(f'<p>REST API audit: HTTP {e(ps.get("api_status","?"))}. ' + ('Done.' if ps.get('reachable') else 'The API rejected the key, so the playbook did not audit pfSense.') + '</p>')
if pf:
    o.append(f'<p>Manual read-only check over SSH (config.xml, {e(pf.get("version","?"))}, {e(pf.get("date",""))}). Only crypto fields were read.</p><table><tr><th>Area</th><th>Result</th><th>Rating</th></tr>')
    for row in pf['rows']:
        o.append(f'<tr><td>{e(row[0])}</td><td>{e(row[1])}</td><td>{badge(row[2]) if row[2] in SEV else "<span class=\'b ok\'>OK</span>"}</td></tr>')
    o.append('</table>')

# ---- next steps
o.append('<h2>Next steps</h2><ol>')
o.append('<li>Run <code>crypto_mitigate.yml --check --diff</code> on one lab host. Then apply to the rest. Keep a second SSH session open. The default run removes DSA keys and replaces P-256 ECDSA host keys. Clients then see a new host key.</li>')
o.append('<li>Decide on Ed25519 host keys. <code>-e remove_ed25519_host_key=true</code> removes them. <code>-e restrict_client_key_algos=true</code> also blocks users with Ed25519 login keys.</li>')
o.append('<li>Fix hosts the audit skipped. Install Python 3.9 or later, or check them by hand.</li>')
o.append('<li>Reissue any CA-signed P-256 TLS certificates before March 2027. The playbooks do not do this.</li></ol>')
o.append('<p class="mut">Limits: host-level SSH and TLS files only. Not checked: Docker container certs, DNSSEC keys, user authorized_keys, application TLS cipher strings.</p>')
o.append('</main></body></html>')
open(dst, 'w').write('\n'.join(o))
print('wrote', dst)
