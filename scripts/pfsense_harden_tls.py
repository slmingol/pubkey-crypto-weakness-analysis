#!/usr/bin/env python3
"""Limit the TLS key exchange groups on the SSL listeners of pfSense HAProxy frontends.

Usage:
  python3 -I scripts/pfsense_harden_tls.py --env-file FILE                 # dry run, all frontends
  python3 -I scripts/pfsense_harden_tls.py --env-file FILE --frontend NAME --apply

For each SSL listen address of the chosen frontends it adds the bind option
"curves X25519MLKEM768:X25519". The firewall then accepts only the post-quantum hybrid
and X25519 for key exchange, and no P-256, P-384 or P-521. It needs HAProxy 2.5 or later
and OpenSSL 3.5 or later on the firewall for the hybrid group.

A client that supports neither X25519MLKEM768 nor X25519 can no longer connect. That is
only very old software. Apply to one frontend first, test, then the others.

Without --apply it changes nothing. With --apply it PATCHes each listen address through
/services/haproxy/frontend/address (patching the whole frontend fails when it has no default
backend), then applies the HAProxy config. pfSense checks the config before it reloads HAProxy.
Undo: clear the "Advanced" field of the listen address in the frontend, then apply.

--curves LIST     groups to allow (default X25519MLKEM768:X25519)
--frontend NAME   a frontend to change. Repeat it. Default: every frontend with an SSL listener.
"""
import argparse
import json
import os
import re
import ssl
import sys
import urllib.request

OPTION = 'curves'


def read_env(path):
    env = {}
    for l in open(os.path.expanduser(path)):
        m = re.match(r'(?:export )?(PFSENSE_HOST|PFSENSE_API_SECRET)=(.*)$', l.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"\'')
    return env


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--env-file')
    ap.add_argument('--frontend', action='append')
    ap.add_argument('--curves', default='X25519MLKEM768:X25519')
    ap.add_argument('--apply', action='store_true')
    a = ap.parse_args()
    env = read_env(a.env_file) if a.env_file else {}
    host = env.get('PFSENSE_HOST') or os.environ.get('PFSENSE_HOST')
    secret = env.get('PFSENSE_API_SECRET') or os.environ.get('PFSENSE_API_SECRET')
    if not host or not secret:
        print('set PFSENSE_HOST and PFSENSE_API_SECRET, or pass --env-file', file=sys.stderr)
        return 2
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def call(method, path, body=None):
        req = urllib.request.Request(host.rstrip('/') + '/api/v2' + path, method=method,
                                     headers={'x-api-key': secret, 'Content-Type': 'application/json'},
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=90) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b'{}')
            except ValueError:
                return e.code, {}

    st, d = call('GET', '/services/haproxy/frontends')
    if st != 200:
        print(f'API answered HTTP {st}', file=sys.stderr)
        return 2
    want = f'{OPTION} {a.curves}'
    changes = []
    for f in d['data']:
        if a.frontend and f['name'] not in a.frontend:
            continue
        addrs = f.get('a_extaddr') or []
        if not any(x.get('extaddr_ssl') for x in addrs):
            continue
        todo = []
        for i, x in enumerate(addrs):
            cur = (x.get('extaddr_advanced') or '').strip()
            if x.get('extaddr_ssl') and f'{OPTION} ' not in cur:
                todo.append((i, (cur + ' ' + want).strip()))
        status = 'change' if todo else 'already has a curves option'
        print(f'{f["name"]:24} listeners {len(addrs)}  {status}' + (f'  ({len(todo)} SSL bind lines)' if todo else ''))
        if todo:
            changes.append((f, todo))
    if not changes:
        print('nothing to change')
        return 0
    if not a.apply:
        print(f'\nDry run. Would add "{want}" to those bind lines. Use --apply to do it.')
        return 0
    for f, todo in changes:
        for i, adv in todo:
            st, r = call('PATCH', '/services/haproxy/frontend/address',
                         {'parent_id': f['id'], 'id': i, 'extaddr_advanced': adv})
            print(f'PATCH {f["name"]} address {i}: HTTP {st} {r.get("message", "")}')
            if st >= 300:
                print(json.dumps(r)[:400])
                return 1
    st, r = call('POST', '/services/haproxy/apply', {})
    print(f'apply: HTTP {st} {r.get("message", "")}')
    return 0 if st < 300 else 1


if __name__ == '__main__':
    sys.exit(main())
