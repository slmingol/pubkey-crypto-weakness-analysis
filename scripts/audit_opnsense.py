#!/usr/bin/env python3
"""Audit an OPNsense firewall: its certificates, its TLS, its SSH, and its VPN settings.

Usage:
  OPNSENSE_HOST=https://fw.example.lan OPNSENSE_API_KEY=... OPNSENSE_API_SECRET=... python3 -I scripts/audit_opnsense.py
  python3 -I scripts/audit_opnsense.py --env-file ~/path/to/.env

It prints one JSON object on stdout, shaped like one host of the audit report, so the
report shows the firewall as a host. Secrets are never printed.

What it checks:
  * Certificates and CAs (API): key type and size, curve, signature hash.
  * TLS on the web GUI (handshake): accepted protocol versions and key exchange groups.
    Needs OpenSSL 3 (set OPENSSL=/path/to/openssl if needed).
  * SSH on the firewall (handshake): key exchange, host key algorithms, MACs.
  * IPsec IKE and ESP proposals (API, swanctl connections, OPNsense 24.1 or later).
  * OpenVPN instances (API).

Reads only. Changes nothing. It shares its checks with scripts/audit_pfsense.py.
"""
import argparse
import base64
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_pfsense as common  # noqa: E402  (certificates, TLS probe, SSH audit, result summary)

finding = common.finding

# DH tokens in strongSwan proposal strings. A token such as "modp2048" sits between "-" signs.
DH_TOKENS = {
    'modp768': 'critical', 'modp1024': 'critical', 'modp1536': 'critical',
    'modp1024s160': 'critical', 'modp2048s224': 'critical', 'modp2048s256': 'critical',
    'ecp256': 'high', 'modp2048': 'medium',
}
WEAK_CURVES = ('prime256v1', 'secp256r1', 'P-256', 'secp224r1', 'P-224')


class Api:
    def __init__(self, host, key, secret):
        self.host = host.rstrip('/')
        self.auth = 'Basic ' + base64.b64encode(f'{key}:{secret}'.encode()).decode()
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        self.status = 0

    def get(self, path):
        req = urllib.request.Request(self.host + path, headers={'Authorization': self.auth})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                self.status = r.status
                return json.load(r)
        except urllib.error.HTTPError as e:
            self.status = e.code
        except Exception:
            self.status = self.status or 0
        return None

    def rows(self, path):
        d = self.get(path)
        return (d or {}).get('rows') or []


def selected(field):
    """The chosen values of an OPNsense option field: {key: {selected: 1}} or a string."""
    if isinstance(field, dict):
        return [k for k, v in field.items() if isinstance(v, dict) and v.get('selected') in (1, '1', True) and k]
    if isinstance(field, str):
        return [x for x in field.split(',') if x]
    return []


def read_env_file(path):
    env = {}
    for l in open(os.path.expanduser(path)):
        m = re.match(r'(?:export )?(OPNSENSE_HOST|OPNSENSE_API_KEY|OPNSENSE_API_SECRET)=(.*)$', l.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"\'')
    return env


def pem_of(api, kind, row):
    """The certificate as PEM text. Try the detail call first, then the base64 field of the list row."""
    d = api.get(f'/api/trust/{kind}/get/{row.get("uuid")}') or {}
    pem = (d.get(kind) or d.get('cert') or {}).get('crt_payload')
    if isinstance(pem, str) and 'BEGIN CERTIFICATE' in pem:
        return pem
    try:
        return base64.b64decode(row.get('crt') or '').decode()
    except Exception:
        return None


def proposal_findings(label, name, proposals):
    out = []
    for p in proposals:
        if '-ke1_' in p or p.startswith('ke1_'):
            continue  # a post-quantum hybrid part is present
        for tok in p.split('-'):
            if tok in DH_TOKENS:
                out.append(finding(DH_TOKENS[tok], 'ipsec', f'IPsec {name}', f'IPsec {label} "{name}" proposal "{p}" uses the DH group {tok}',
                                   'Use ecp384 (group 20) or ecp521 (group 21), or a hybrid with ML-KEM'))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--env-file')
    a = ap.parse_args()
    env = read_env_file(a.env_file) if a.env_file else {}
    g = lambda k: env.get(k) or os.environ.get(k)
    host, key, secret = g('OPNSENSE_HOST'), g('OPNSENSE_API_KEY'), g('OPNSENSE_API_SECRET')
    if not (host and key and secret):
        print(json.dumps({'error': 'set OPNSENSE_HOST, OPNSENSE_API_KEY and OPNSENSE_API_SECRET, or pass --env-file'}))
        return 2
    u = urllib.parse.urlparse(host)
    name = u.hostname
    web_port = u.port or (80 if u.scheme == 'http' else 443)

    api = Api(host, key, secret)
    findings, notes, tls_inventory = [], [], []
    certs = api.get('/api/trust/cert/search')
    api_status = api.status
    result = {'hostname': name, 'os_family': 'FreeBSD', 'distribution': 'OPNsense', 'openssl_version': '',
              'crypto_policy': None, 'openssl_curves': None, 'sshd_source': 'handshake', 'api_status': api_status}

    if certs is None:
        notes.append(f'API answered HTTP {api_status}: certificates not audited')
    else:
        fw = api.get('/api/core/firmware/status') or {}
        result['openssl_version'] = 'OPNsense ' + str((fw.get('product') or {}).get('product_version', '')).split('_')[0]
        for kind, label, path in (('cert', 'certificate', '/api/trust/cert/search'), ('ca', 'CA', '/api/trust/ca/search')):
            for row in api.rows(path):
                i = common.parse_cert(pem_of(api, kind, row))
                nm = row.get('descr') or row.get('name') or row.get('uuid')
                if i:
                    tls_inventory.append({'kind': label, 'name': nm, **i})
                    findings += common.cert_findings(label, nm, i)

        # IPsec (swanctl connections)
        for row in api.rows('/api/ipsec/connections/search_connection'):
            d = (api.get('/api/ipsec/connections/get_connection/' + str(row.get('uuid'))) or {}).get('connection') or {}
            findings += proposal_findings('IKE', row.get('description') or row.get('uuid'), selected(d.get('proposals')))
        for row in api.rows('/api/ipsec/connections/search_child'):
            d = (api.get('/api/ipsec/connections/get_child/' + str(row.get('uuid'))) or {}).get('child') or {}
            findings += proposal_findings('ESP', row.get('description') or row.get('uuid'), selected(d.get('esp_proposals')))

        # OpenVPN instances
        for row in api.rows('/api/openvpn/instances/search'):
            d = (api.get('/api/openvpn/instances/get/' + str(row.get('uuid'))) or {}).get('instance') or {}
            nm = d.get('description') or row.get('description') or row.get('uuid')
            for c in selected(d.get('dh_group')) + selected(d.get('ecdh_curve')):
                if c in WEAK_CURVES:
                    findings.append(finding('high', 'openvpn', f'OpenVPN {nm}', f'OpenVPN instance "{nm}" uses the ECDH curve {c} (deprecated, disallowed Dec 2027)',
                                            'Use secp384r1 or secp521r1'))
            for dg in selected(d.get('auth')):
                if dg.upper() in ('SHA1', 'MD5'):
                    findings.append(finding('high', 'openvpn', f'OpenVPN {nm}', f'OpenVPN instance "{nm}" authenticates with {dg}', 'Use SHA256 or better'))

        # TLS on the wire: the web GUI
        result['tls'] = []
        if u.scheme == 'http':
            notes.append(f'the API URL is http://{name}:{web_port}, so it does not use TLS. Point OPNSENSE_HOST at the https web GUI to probe its TLS groups')
        elif common.OPENSSL:
            p = common.probe_tls(name, web_port, None)
            p['label'] = 'web GUI'
            result['tls'].append(p)
            if p.get('reachable'):
                findings += common.tls_findings(f'web GUI (port {web_port})', p)
        else:
            notes.append('no OpenSSL 3 found: TLS groups and versions not probed (set OPENSSL=)')

    common.audit_ssh(name, result, findings, notes, 'Set the KexAlgorithms and HostKey lines in the OPNsense SSH settings (System > Settings > Administration).')
    common.finish(result, findings, notes, tls_inventory)
    return 0


if __name__ == '__main__':
    sys.exit(main())
