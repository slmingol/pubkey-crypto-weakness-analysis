#!/usr/bin/env python3
"""Audit a pfSense firewall: its certificates, its TLS, its SSH, and its VPN settings.

Usage:
  PFSENSE_HOST=https://fw.example.lan:8443 PFSENSE_API_SECRET=... python3 -I scripts/audit_pfsense.py
  python3 -I scripts/audit_pfsense.py --env-file ~/path/to/.env

It prints one JSON object on stdout, shaped like one host of the audit report, so the
report shows the firewall as a host. Secrets are never printed.

What it checks:
  * Certificates and CAs (API): key type and size, curve, signature hash, expiry.
  * TLS on the web GUI and on each HAProxy port (handshake): accepted protocol versions
    and key exchange groups. Needs OpenSSL 3 (set OPENSSL=/path/to/openssl if needed).
  * SSH on the firewall (handshake): key exchange, host key algorithms, MACs.
  * OpenVPN servers and IPsec phase 1 and 2 (API).

Needs the pfSense REST API v2 package. Reads only. Changes nothing.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_offers  # noqa: E402  (handshake and problems for SSH)

OPENSSL = os.environ.get('OPENSSL') or shutil.which('openssl')


def finding(sev, typ, item, detail, fix):
    return {'type': typ, 'severity': sev, 'item': item, 'detail': detail, 'fix': fix}


# ── API ───────────────────────────────────────────────────────────────────────
class Api:
    def __init__(self, host, secret):
        self.host, self.secret = host.rstrip('/'), secret
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        self.status = 0

    def get(self, path):
        req = urllib.request.Request(self.host + '/api/v2' + path, headers={'x-api-key': self.secret})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                self.status = r.status
                return json.load(r).get('data')
        except urllib.error.HTTPError as e:
            self.status = e.code
        except Exception:
            self.status = self.status or 0
        return None


# ── certificates ──────────────────────────────────────────────────────────────
def parse_cert(pem):
    if not pem:
        return None
    if 'BEGIN CERTIFICATE' not in pem:
        try:
            import base64
            pem = base64.b64decode(pem).decode()
        except Exception:
            return None
    r = subprocess.run([OPENSSL or 'openssl', 'x509', '-noout', '-text', '-enddate', '-subject', '-issuer'],
                       input=pem, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    t = r.stdout
    if not t:
        return None
    g = lambda p: (re.search(p, t) or [None, ''])[1]
    end = g(r'notAfter=(.+)').strip()
    try:
        days = (datetime.datetime.strptime(end, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc)
                - datetime.datetime.now(datetime.timezone.utc)).days
    except ValueError:
        days = None
    return {'alg': g(r'Public Key Algorithm:\s*(\S+)'), 'bits': int(g(r'Public-Key:\s*\((\d+)') or 0),
            'curve': g(r'(?:ASN1 OID|NIST CURVE):\s*(\S+)'), 'sig': g(r'Signature Algorithm:\s*(\S+)'),
            'days': days, 'self_signed': g(r'subject=(.+)').strip() == g(r'issuer=(.+)').strip()}


WEAK_CURVES = {'prime256v1': ('high', 'P-256'), 'secp256r1': ('high', 'P-256'),
               'secp224r1': ('high', 'P-224'), 'secp192r1': ('critical', 'P-192'), 'prime192v1': ('critical', 'P-192')}


def cert_findings(kind, name, c):
    out = []
    fix = 'Reissue with RSA-3072 or larger, or P-384'
    if c['curve'] in WEAK_CURVES:
        sev, label = WEAK_CURVES[c['curve']]
        out.append(finding(sev, 'tls_cert', f'{kind}: {name}', f'{kind} "{name}" uses a {label} key (deprecated, disallowed Dec 2027)', fix))
    if 'sha1' in (c['sig'] or '').lower():
        out.append(finding('critical', 'tls_cert', f'{kind}: {name}', f'{kind} "{name}" is signed with SHA-1 (disallowed now)', 'Reissue with SHA-256 or better'))
    if c['alg'] == 'rsaEncryption' and 0 < c['bits'] < 2048:
        out.append(finding('critical', 'tls_cert', f'{kind}: {name}', f'{kind} "{name}" has a {c["bits"]}-bit RSA key (disallowed, minimum 2048)', fix))
    return out


# ── TLS on the wire ───────────────────────────────────────────────────────────
def s_client(host, port, sni, *extra):
    cmd = [OPENSSL, 's_client', '-connect', f'{host}:{port}'] + (['-servername', sni] if sni else []) + list(extra)
    try:
        r = subprocess.run(cmd, input='', stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=20)
    except subprocess.TimeoutExpired:
        return ''
    return r.stdout


def ok(out):
    """Did the handshake work? Certificate check lines (self-signed, expired) do not count as a failure."""
    out = '\n'.join(l for l in (out or '').splitlines() if not re.search(r'verify (error|return)|verification', l, re.I))
    return bool(out) and 'Cipher is (NONE)' not in out and 'alert' not in out.lower() and 'error' not in out.lower()


def probe_tls(host, port, sni):
    """Which protocol versions and key exchange groups does this port accept?"""
    res = {'port': port, 'protocols': [], 'groups': []}
    if not OPENSSL:
        return res
    if not ok(s_client(host, port, sni, '-brief')):
        res['reachable'] = False
        return res
    res['reachable'] = True
    for v, flag in (('TLSv1.0', '-tls1'), ('TLSv1.1', '-tls1_1'), ('TLSv1.2', '-tls1_2'), ('TLSv1.3', '-tls1_3')):
        if ok(s_client(host, port, sni, flag, '-cipher', 'ALL:@SECLEVEL=0')):
            res['protocols'].append(v)
    for g in ('X25519MLKEM768', 'X25519', 'P-256', 'P-384', 'P-521'):
        if ok(s_client(host, port, sni, '-tls1_3', '-groups', g)):
            res['groups'].append(g)
    return res


def tls_findings(label, p):
    out = []
    for v in ('TLSv1.0', 'TLSv1.1'):
        if v in p['protocols']:
            out.append(finding('high', 'tls_protocol', f'{label}: {v}', f'{label} accepts {v}', f'Set the minimum TLS version to 1.2 on {label}'))
    for g, sev, txt in (('P-256', 'high', 'P-256 (disallowed Dec 2027)'), ('P-384', 'medium', 'P-384 (deprecated Dec 2028)'),
                        ('P-521', 'medium', 'P-521 (deprecated Dec 2028)')):
        if g in p['groups']:
            out.append(finding(sev, 'tls_group', f'{label}: {g}', f'{label} accepts the TLS key exchange group {txt}',
                               'Restrict the TLS groups to X25519MLKEM768 and X25519 (HAProxy: curves on the bind line)'))
    return out


def audit_ssh(name, result, findings, notes, fix_hint):
    """What does sshd on this host offer? Adds findings, host keys and the offered algorithms."""
    offer = verify_offers.handshake(name, 22)
    keys = []
    if offer is None:
        notes.append('SSH handshake failed: sshd not audited')
    else:
        for b in verify_offers.problems(offer, keep_classical=False):
            if b.startswith('('):
                continue
            kind = 'sshd_kex' if (b.startswith(('ecdh', 'diffie')) ) else ('sshd_mac' if re.match(r'(hmac|umac)', b) else 'sshd_hka')
            sev = 'critical' if b in ('ssh-rsa', 'ssh-dss') else ('high' if b in ('ecdh-sha2-nistp256', 'ssh-ed25519', 'ecdsa-sha2-nistp256') else 'medium')
            findings.append(finding(sev, kind, b, f'The sshd offers {b}', fix_hint))
        scan = subprocess.run(['ssh-keyscan', '-T', '5', name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, stdin=subprocess.DEVNULL).stdout
        for line in scan.splitlines():
            if line.startswith('#') or not line.strip():
                continue
            fp = subprocess.run(['ssh-keygen', '-lf', '-'], input=line + '\n', stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True).stdout.split()
            if len(fp) >= 4:
                algo = fp[-1].strip('()')
                keys.append({'file': 'host key', 'bits': int(fp[0]), 'algo': algo, 'offered': True})
                if algo == 'ED25519':
                    findings.append(finding('high', 'ssh_host_key', 'ssh_host_ed25519_key', 'Ed25519 host key — deprecated now, disallowed Dec 2027', 'Use an RSA-4096 or ECDSA-521 host key'))
                elif algo == 'ECDSA' and int(fp[0]) == 256:
                    findings.append(finding('high', 'ssh_host_key', 'ssh_host_ecdsa_key', 'P-256 ECDSA host key (256-bit) — deprecated now, disallowed Dec 2027', 'Use an ECDSA-521 or RSA-4096 host key'))
        result['sshd_algos'] = {'kex': offer.get('kex', []), 'hka': offer.get('hka', []), 'macs': offer.get('macs', [])}
    result.setdefault('sshd_algos', {'kex': [], 'hka': [], 'macs': []})
    result['ssh_keys'] = keys


def finish(result, findings, notes, tls_inventory):
    """De-duplicate the findings, count them by severity, and print the result as JSON."""
    # de-duplicate
    seen, uniq = set(), []
    for f in findings:
        k = (f['type'], f['item'], f['detail'])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    result['findings'] = uniq
    result['finding_count'] = len(uniq)
    for s in ('critical', 'high', 'medium'):
        result[s + '_count'] = sum(1 for f in uniq if f['severity'] == s)
    result['notes'] = notes
    result['tls_inventory'] = tls_inventory
    print(json.dumps(result))


# ── main ──────────────────────────────────────────────────────────────────────
def read_env_file(path):
    env = {}
    for l in open(os.path.expanduser(path)):
        m = re.match(r'(?:export )?(PFSENSE_HOST|PFSENSE_API_SECRET)=(.*)$', l.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"\'')
    return env


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--env-file')
    a = ap.parse_args()
    env = read_env_file(a.env_file) if a.env_file else {}
    host = env.get('PFSENSE_HOST') or os.environ.get('PFSENSE_HOST')
    secret = env.get('PFSENSE_API_SECRET') or os.environ.get('PFSENSE_API_SECRET')
    if not host or not secret:
        print(json.dumps({'error': 'set PFSENSE_HOST and PFSENSE_API_SECRET, or pass --env-file'}))
        return 2
    u = urllib.parse.urlparse(host)
    name, web_port = u.hostname, u.port or 443

    api = Api(host, secret)
    findings = []
    notes = []
    certs = api.get('/system/certificates')
    api_status = api.status
    result = {'hostname': name, 'os_family': 'FreeBSD', 'distribution': 'pfSense', 'openssl_version': '',
              'crypto_policy': None, 'openssl_curves': None, 'sshd_source': 'handshake', 'api_status': api_status}

    tls_inventory = []
    if certs is None:
        notes.append(f'API answered HTTP {api_status}: certificates not audited')
    else:
        for c in certs:
            i = parse_cert(c.get('crt'))
            if i:
                tls_inventory.append({'kind': 'certificate', 'name': c.get('descr'), **i})
                findings += cert_findings('certificate', c.get('descr', '?'), i)
        for c in api.get('/system/certificate_authorities') or []:
            i = parse_cert(c.get('crt'))
            if i:
                tls_inventory.append({'kind': 'CA', 'name': c.get('descr'), **i})
                findings += cert_findings('CA', c.get('descr', '?'), i)

        # OpenVPN and IPsec
        for s in api.get('/vpn/openvpn/servers') or []:
            d = s.get('description') or s.get('vpnid')
            if s.get('ecdh_curve') in ('prime256v1', 'secp256r1', 'P-256', 'secp224r1', 'P-224'):
                findings.append(finding('high', 'openvpn', f'OpenVPN {d}', f'OpenVPN server "{d}" uses the ECDH curve {s["ecdh_curve"]} (deprecated, disallowed Dec 2027)', 'Set the ECDH curve to secp384r1 or secp521r1'))
            if str(s.get('digest', '')).upper() in ('SHA1', 'MD5'):
                findings.append(finding('high', 'openvpn', f'OpenVPN {d}', f'OpenVPN server "{d}" authenticates with {s["digest"]}', 'Use SHA256 or better'))
            try:
                if 0 < int(s.get('dh_length') or 0) < 2048:
                    findings.append(finding('critical', 'openvpn', f'OpenVPN {d}', f'OpenVPN server "{d}" uses {s["dh_length"]}-bit DH (disallowed, minimum 2048)', 'Use DH 2048 or larger'))
            except ValueError:
                pass
        bad_dh = {'1': 'critical', '2': 'critical', '5': 'critical', '22': 'critical', '23': 'critical', '24': 'critical', '19': 'high', '14': 'medium'}
        for p1 in api.get('/vpn/ipsec/phase1s') or []:
            for e in (p1.get('encryption') or []):
                g = str(e.get('dhgroup'))
                if g in bad_dh:
                    findings.append(finding(bad_dh[g], 'ipsec', f'IPsec {p1.get("descr")}', f'IPsec phase 1 "{p1.get("descr")}" uses DH group {g}', 'Use DH group 20 (P-384) or 21 (P-521), or a post-quantum hybrid'))
        for p2 in api.get('/vpn/ipsec/phase2s') or []:
            g = str(p2.get('pfsgroup'))
            if g in bad_dh:
                findings.append(finding(bad_dh[g], 'ipsec', f'IPsec {p2.get("descr")}', f'IPsec phase 2 "{p2.get("descr")}" uses PFS group {g}', 'Use PFS group 20 or 21'))

        # HAProxy SSL listeners with no "curves" restriction accept P-256, P-384 and P-521.
        # This reads the configuration, so it also covers listeners the controller cannot reach.
        for f in api.get('/services/haproxy/frontends') or []:
            for i, ad in enumerate(f.get('a_extaddr') or []):
                if ad.get('extaddr_ssl') and 'curves ' not in (ad.get('extaddr_advanced') or ''):
                    where = ad.get('extaddr_custom') or ad.get('extaddr') or '?'
                    findings.append(finding('high', 'haproxy_curves', f'HAProxy {f.get("name")} {where}:{ad.get("extaddr_port")}',
                        f'HAProxy frontend "{f.get("name")}" listener {where}:{ad.get("extaddr_port")} has no curves restriction: it accepts P-256 (disallowed Dec 2027), P-384 and P-521 key exchange',
                        'scripts/pfsense_harden_tls.py --frontend NAME --apply (adds the bind option "curves X25519MLKEM768:X25519")'))

        # TLS on the wire: the web GUI and each HAProxy port that does SSL
        ports = {web_port: 'web GUI'}
        for f in api.get('/services/haproxy/frontends') or []:
            for ad in f.get('a_extaddr') or []:
                if ad.get('extaddr_ssl') and str(ad.get('extaddr', '')).startswith('lan_'):
                    try:
                        ports.setdefault(int(ad.get('extaddr_port')), f'HAProxy {f.get("name")}')
                    except (TypeError, ValueError):
                        pass
        result['tls'] = []
        if OPENSSL:
            for port, label in sorted(ports.items()):
                p = probe_tls(name, port, None)
                p['label'] = label
                result['tls'].append(p)
                if p.get('reachable'):
                    findings += tls_findings(f'{label} (port {port})', p)
        else:
            notes.append('no OpenSSL 3 found: TLS groups and versions not probed (set OPENSSL=)')

    audit_ssh(name, result, findings, notes, 'pfSense writes sshd_config itself. See the README section on the firewall.')

    finish(result, findings, notes, tls_inventory)
    return 0


if __name__ == '__main__':
    sys.exit(main())
