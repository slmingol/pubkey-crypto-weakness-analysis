#!/usr/bin/env python3
"""Build the README screenshots from made-up data. No real host is used.

Usage: python3 -I scripts/make_demo_screenshots.py

It writes two synthetic audit reports (before and after the hardening) for a
pretend fleet on example.lan, renders them with scripts/render_report.py, and takes
screenshots with headless Chrome. The images go to docs/img/.

Needs Chrome and ImageMagick (magick). Set CHROME to use another browser binary.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHROME = os.environ.get('CHROME', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
OUT = os.path.join(ROOT, 'docs', 'img')

DEADLINES = {
    'disallowed_now': 'P-192, DSA, IKE groups 22/23/24, SHA-1 signing, RSA<2048',
    'disallowed_dec_2027': 'P-256, P-224, Ed25519',
    'deprecated_dec_2028': 'P-384, P-521, RSA-2048+, safe-prime FFDH-2048+',
    'disallowed_dec_2032': 'all quantum-vulnerable public-key algorithms',
}


def f(sev, typ, item, detail, fix):
    return {'type': typ, 'severity': sev, 'item': item, 'detail': detail, 'fix': fix}


FIX_KEX_MED = ('Prefer mlkem768x25519-sha256 or sntrup761x25519-sha512 (OpenSSH 9.0+ or 9.9+). Remove classical '
               'key exchange with the remove_classical_kex flag once every client supports curve25519 or a hybrid')

BEFORE = {
    'dsa': f('critical', 'ssh_host_key', '/etc/ssh/ssh_host_dsa_key.pub', 'DSA host key — disallowed NOW per NIST',
             'rm /etc/ssh/ssh_host_dsa_key*'),
    'sshrsa': f('critical', 'sshd_hka', 'ssh-rsa', 'HostKeyAlgorithm ssh-rsa signs with SHA-1 (disallowed now)',
                'HostKeyAlgorithms -ssh-rsa,ssh-rsa-cert-v01@openssh.com (rsa-sha2-256 and rsa-sha2-512 stay)'),
    'p256key': f('high', 'ssh_host_key', '/etc/ssh/ssh_host_ecdsa_key.pub', 'P-256 ECDSA host key (256-bit) — deprecated now, disallowed Dec 2027',
                 'ssh-keygen -t ecdsa -b 521 -f /etc/ssh/ssh_host_ecdsa_key -N "" (regenerates in place)'),
    'edkey': f('high', 'ssh_host_key', '/etc/ssh/ssh_host_ed25519_key.pub', 'Ed25519 host key — deprecated now, disallowed Dec 2027',
               'Add ECDSA-521 or RSA-4096 host key; remove Ed25519 before Dec 2027'),
    'kex256': f('high', 'sshd_kex', 'ecdh-sha2-nistp256', 'Deprecated KexAlgorithm ecdh-sha2-nistp256 (P-256, disallowed Dec 2027)',
                'Remove it with KexAlgorithms -ecdh-sha2-nistp256 (keeps the post-quantum hybrids and curve25519)'),
    'hka256': f('high', 'sshd_hka', 'ecdsa-sha2-nistp256', 'Deprecated HostKeyAlgorithm ecdsa-sha2-nistp256 offered by sshd',
                'Restrict HostKeyAlgorithms to ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256'),
    'hkaed': f('high', 'sshd_hka', 'ssh-ed25519', 'Deprecated HostKeyAlgorithm ssh-ed25519 offered by sshd',
               'Restrict HostKeyAlgorithms to ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256'),
    'mac1': f('medium', 'sshd_mac', 'hmac-sha1', 'Weak MAC algorithm hmac-sha1 (not named in the NIST advisory)',
              'Remove SHA-1, MD5 and 64-bit MACs from MACs in sshd_config'),
    'mac64': f('medium', 'sshd_mac', 'umac-64@openssh.com', 'Weak MAC algorithm umac-64@openssh.com (not named in the NIST advisory)',
               'Remove SHA-1, MD5 and 64-bit MACs from MACs in sshd_config'),
    'k384': f('medium', 'sshd_kex', 'ecdh-sha2-nistp384', 'KexAlgorithm ecdh-sha2-nistp384 (P-384) acceptable through Dec 2028, then deprecated', FIX_KEX_MED),
    'k521': f('medium', 'sshd_kex', 'ecdh-sha2-nistp521', 'KexAlgorithm ecdh-sha2-nistp521 (P-521) acceptable through Dec 2028, then deprecated', FIX_KEX_MED),
    'dh14': f('medium', 'sshd_kex', 'diffie-hellman-group14-sha256', 'KexAlgorithm diffie-hellman-group14-sha256 (safe-prime DH) acceptable through Dec 2028, then deprecated', FIX_KEX_MED),
}

# (name, distribution, finding keys)
FLEET = [
    ('web-01', 'Debian 11', ['sshrsa', 'p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'mac1', 'mac64', 'k384', 'k521', 'dh14']),
    ('web-02', 'Debian 11', ['sshrsa', 'p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'mac1', 'mac64', 'k384', 'k521', 'dh14']),
    ('db-01', 'Ubuntu 22.04', ['dsa', 'p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'mac1', 'mac64', 'k384', 'k521', 'dh14']),
    ('cache-01', 'Ubuntu 22.04', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'mac1', 'mac64', 'k384', 'k521', 'dh14']),
    ('mail-01', 'Ubuntu 24.04', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'k384', 'k521']),
    ('git-01', 'Ubuntu 24.04', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'k384', 'k521']),
    ('vpn-01', 'Debian 12', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'k384', 'k521', 'dh14']),
    ('nas-01', 'Debian 12', ['dsa', 'p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'mac1', 'mac64', 'k384', 'k521', 'dh14']),
    ('k8s-a', 'Ubuntu 24.04', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'k384', 'k521']),
    ('k8s-b', 'Ubuntu 24.04', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'k384', 'k521']),
    ('pi-01', 'Debian 11', ['sshrsa', 'p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'mac1', 'mac64', 'k384', 'k521', 'dh14']),
    ('pi-02', 'Debian 12', ['p256key', 'edkey', 'kex256', 'hka256', 'hkaed', 'k384', 'k521']),
]


def host(name, dist, findings, after):
    fl = [] if after else [copy.deepcopy(BEFORE[k]) for k in findings]
    keys = ([{'file': '/etc/ssh/ssh_host_ecdsa_key.pub', 'bits': 521, 'algo': 'ECDSA', 'offered': True},
             {'file': '/etc/ssh/ssh_host_rsa_key.pub', 'bits': 3072, 'algo': 'RSA', 'offered': True}] if after else
            [{'file': '/etc/ssh/ssh_host_ecdsa_key.pub', 'bits': 256, 'algo': 'ECDSA', 'offered': True},
             {'file': '/etc/ssh/ssh_host_ed25519_key.pub', 'bits': 256, 'algo': 'ED25519', 'offered': True},
             {'file': '/etc/ssh/ssh_host_rsa_key.pub', 'bits': 3072, 'algo': 'RSA', 'offered': True}])
    c = {s: sum(1 for x in fl if x['severity'] == s) for s in ('critical', 'high', 'medium')}
    return {'hostname': f'{name}.example.lan', 'os_family': 'Debian', 'distribution': dist,
            'findings': fl, 'finding_count': len(fl), 'critical_count': c['critical'], 'high_count': c['high'],
            'medium_count': c['medium'], 'ssh_keys': keys, 'sshd_algos': {'kex': [], 'hka': [], 'macs': []},
            'openssl_version': 'OpenSSL 3.0.15', 'crypto_policy': None, 'openssl_curves': None, 'sshd_source': 'sshd -T'}


def report(after, stamp):
    hosts = [host(n, d, fk, after) for n, d, fk in FLEET]
    tot = {s: sum(h[s + '_count'] for h in hosts) for s in ('critical', 'high', 'medium')}
    return {
        'generated_at': stamp, 'nist_reference': 'NIST SP 800-131A Rev 3 + NSA/CISA/NIST joint advisory Dec 30 2026',
        'deadlines': DEADLINES,
        'summary': {'hosts_checked': len(hosts), 'hosts_skipped': [], 'hosts_unreachable': [],
                    'hosts_with_findings': sum(1 for h in hosts if h['finding_count']),
                    'total_findings': sum(tot.values()), **tot},
        'hosts': hosts,
        'pfsense': {'api_status': 0, 'reachable': False, 'critical_count': 0, 'high_count': 0,
                    'ipsec_phase1': [], 'ipsec_phase2': [], 'openvpn': []},
    }


def shot(html, png, height):
    raw = png + '.raw.png'
    subprocess.run([CHROME, '--headless=new', '--disable-gpu', '--hide-scrollbars',
                    f'--window-size=1200,{height}', f'--screenshot={raw}', 'file://' + html],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    return raw


def main():
    os.makedirs(OUT, exist_ok=True)
    jobs = [('before', report(False, '2027-01-01T12:00:00+00:00'), 1668),
            ('after', report(True, '2027-01-02T09:00:00+00:00'), 1500)]
    with tempfile.TemporaryDirectory() as tmp:
        for name, data, crop_h in jobs:
            src = os.path.join(tmp, name + '.json')
            html = os.path.join(tmp, name + '.html')
            json.dump(data, open(src, 'w'))
            subprocess.run([sys.executable, '-I', os.path.join(ROOT, 'scripts', 'render_report.py'), src, html],
                           check=True, stdout=subprocess.DEVNULL)
            page = open(html).read().replace('<details class="tw">', '<details class="tw" open>', 1)
            open(html, 'w').write(page)
            raw = shot(html, os.path.join(tmp, name + '.png'), 3400)
            out = os.path.join(OUT, f'report-{name}.png')
            subprocess.run(['magick', raw, '-crop', f'1200x{crop_h}+0+0', '+repage', '-trim', '+repage',
                            '-bordercolor', '#14161a', '-border', '24', '-strip', '-colors', '128', out], check=True)
            print('wrote', os.path.relpath(out, ROOT), os.path.getsize(out) // 1024, 'KB')


if __name__ == '__main__':
    main()
