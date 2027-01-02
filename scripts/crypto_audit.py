#!/usr/bin/env python3
import subprocess, json, re, os, glob

def run(cmd, **kw):
    # A missing tool (no sshd, no update-crypto-policies) must not crash the audit.
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True, **kw)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, '', 'not found')

WEAK_CURVES  = {'prime256v1', 'P-256', 'secp256r1', 'P-224', 'secp224r1',
                'P-192', 'secp192r1', 'prime192v1'}
DEPRECATED_CURVES = {'P-384', 'secp384r1', 'P-521', 'secp521r1'}
WEAK_KEX    = {'diffie-hellman-group14-sha1', 'diffie-hellman-group1-sha1',
               'diffie-hellman-group-exchange-sha1'}  # disallowed NOW
HIGH_KEX    = {'ecdh-sha2-nistp256'}   # P-256: disallowed Dec 2027
MEDIUM_KEX  = {'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521'}   # P-384, P-521: acceptable through Dec 2028
DH_KEX_RE   = re.compile(r'diffie-hellman-group(14|15|16|17|18|-exchange)-sha(256|384|512)$')  # safe-prime DH
WEAK_HKA    = {'ecdsa-sha2-nistp256', 'ssh-ed25519'}
# MACs: the NIST advisory does not name any MAC. These are weak by general guidance,
# so they rate medium (md5: high). Do not rate them critical.
WEAK_MAC    = {'hmac-sha1', 'hmac-sha1-96', 'hmac-sha1-etm@openssh.com',
               'hmac-sha1-96-etm@openssh.com',
               'umac-64@openssh.com', 'umac-64-etm@openssh.com'}
MD5_MAC     = {'hmac-md5', 'hmac-md5-96', 'hmac-md5-etm@openssh.com',
               'hmac-md5-96-etm@openssh.com'}

def handshake_proposal(port=22):
    # Read the server algorithm lists from an SSH handshake. Needs no root.
    # Used when "sshd -T" is not allowed. -F /dev/null ignores the user's ssh config.
    r = run(['ssh', '-vv', '-F', '/dev/null', '-o', 'ControlPath=none',
             '-o', 'ControlMaster=no', '-o', 'BatchMode=yes',
             '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=no',
             '-o', 'UserKnownHostsFile=/dev/null', '-p', str(port),
             '127.0.0.1', 'true'])
    lines = r.stderr.splitlines()
    idx = [n for n, l in enumerate(lines) if 'peer server KEXINIT proposal' in l]
    if not idx:
        return None
    want = {'KEX algorithms': 'kex', 'host key algorithms': 'hka', 'MACs ctos': 'macs'}
    out = {}
    for l in lines[idx[-1]:idx[-1] + 14]:
        m = re.match(r'debug2: (KEX algorithms|host key algorithms|MACs ctos): (.*)', l)
        if m:
            out[want[m.group(1)]] = m.group(2).strip().split(',')
    return out if out else None

findings = []

def sev(label):
    if label in ('critical',): return 'critical'
    if label in ('high',): return 'high'
    if label in ('medium',): return 'medium'
    return 'info'

# ── SSH host keys ─────────────────────────────────────────────────────
# Ask the running sshd which host key types it offers. This needs no root.
# A key file that sshd does not offer is not a finding (macOS recreates
# Ed25519 keys, and the sshd drop-in can hide a type). None means unknown.
offered = None
r = run(['ssh-keyscan', '-T', '3', '127.0.0.1'])
if r.returncode == 0:
    types = {l.split()[1] for l in r.stdout.splitlines()
             if l.strip() and not l.startswith('#') and len(l.split()) >= 3}
    if types:
        offered = types

ssh_keys = []
for kfile in sorted(glob.glob('/etc/ssh/ssh_host_*_key.pub')):
    r = run(['ssh-keygen', '-l', '-f', kfile])
    if r.returncode != 0:
        continue
    parts = r.stdout.split()
    bits  = int(parts[0]) if parts else 0
    algo  = parts[-1].strip('()') if len(parts) >= 4 else 'unknown'
    tname = {'ED25519': 'ssh-ed25519', 'RSA': 'ssh-rsa', 'DSA': 'ssh-dss',
             'ECDSA': 'ecdsa-sha2-nistp%d' % bits}.get(algo, '')
    is_offered = None if offered is None else (tname in offered)
    ssh_keys.append({'file': kfile, 'bits': bits, 'algo': algo, 'offered': is_offered})

    if algo in ('ECDSA',) and bits == 256 and is_offered is not False:
        findings.append({'type': 'ssh_host_key', 'severity': 'high',
            'item': kfile,
            'detail': 'P-256 ECDSA host key (256-bit) — deprecated now, disallowed Dec 2027',
            'fix': 'ssh-keygen -t ecdsa -b 521 -f /etc/ssh/ssh_host_ecdsa_key -N "" (regenerates in place)'})
    elif algo in ('ED25519',) and is_offered is not False:
        findings.append({'type': 'ssh_host_key', 'severity': 'high',
            'item': kfile,
            'detail': 'Ed25519 host key — deprecated now, disallowed Dec 2027',
            'fix': 'Add ECDSA-521 or RSA-4096 host key; remove Ed25519 before Dec 2027'})
    elif algo in ('DSA',):
        findings.append({'type': 'ssh_host_key', 'severity': 'critical',
            'item': kfile,
            'detail': 'DSA host key — disallowed NOW per NIST',
            'fix': 'rm /etc/ssh/ssh_host_dsa_key*'})
    elif algo in ('RSA',) and bits < 2048:
        findings.append({'type': 'ssh_host_key', 'severity': 'critical',
            'item': kfile,
            'detail': f'RSA host key {bits}-bit — disallowed (minimum 2048)',
            'fix': 'ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ""'})
    elif algo in ('RSA',) and bits < 3072:
        findings.append({'type': 'ssh_host_key', 'severity': 'medium',
            'item': kfile,
            'detail': f'RSA host key {bits}-bit — acceptable through Dec 2028, upgrade to 4096 recommended',
            'fix': 'ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ""'})

# ── sshd effective configuration ──────────────────────────────────────
sshd_data = {'kex': [], 'hka': [], 'macs': []}
sshd_source = None
r = run(['sshd', '-T'])
if r.returncode == 0:
    for line in r.stdout.splitlines():
        lower = line.lower()
        if lower.startswith('kexalgorithms '):
            sshd_data['kex'] = line.split(None, 1)[1].split(',')
        elif lower.startswith('hostkeyalgorithms '):
            sshd_data['hka'] = line.split(None, 1)[1].split(',')
        elif lower.startswith('macs '):
            sshd_data['macs'] = line.split(None, 1)[1].split(',')
    sshd_source = 'sshd -T'

if not (sshd_data['kex'] or sshd_data['hka'] or sshd_data['macs']):
    hs = handshake_proposal()
    if hs:
        for k in ('kex', 'hka', 'macs'):
            sshd_data[k] = hs.get(k, [])
        sshd_source = 'handshake'

if sshd_data['kex'] or sshd_data['hka'] or sshd_data['macs']:
    for algo in sshd_data['kex']:
        a = algo.strip()
        if a in WEAK_KEX:
            findings.append({'type': 'sshd_kex', 'severity': 'critical',
                'item': a, 'detail': f'Disallowed KexAlgorithm in effective sshd config: {a}',
                'fix': 'Remove from KexAlgorithms in sshd_config.d drop-in'})
        elif a in HIGH_KEX:
            findings.append({'type': 'sshd_kex', 'severity': 'high',
                'item': a, 'detail': f'Deprecated KexAlgorithm {a} (P-256, disallowed Dec 2027)',
                'fix': 'Remove it with KexAlgorithms -ecdh-sha2-nistp256 (keeps the post-quantum hybrids and curve25519)'})
        elif a in MEDIUM_KEX or DH_KEX_RE.match(a):
            kind = {'ecdh-sha2-nistp384': 'P-384', 'ecdh-sha2-nistp521': 'P-521'}.get(a, 'safe-prime DH')
            findings.append({'type': 'sshd_kex', 'severity': 'medium',
                'item': a, 'detail': f'KexAlgorithm {a} ({kind}) acceptable through Dec 2028, then deprecated',
                'fix': 'Prefer mlkem768x25519-sha256 or sntrup761x25519-sha512 (OpenSSH 9.0+ or 9.9+). Remove classical key exchange with the remove_classical_kex flag once every client supports curve25519 or a hybrid'})

    for algo in sshd_data['hka']:
        a = algo.strip()
        if a in ('ssh-rsa', 'ssh-dss'):
            findings.append({'type': 'sshd_hka', 'severity': 'critical',
                'item': a, 'detail': f'HostKeyAlgorithm {a} signs with SHA-1 (disallowed now)',
                'fix': 'HostKeyAlgorithms -ssh-rsa,ssh-rsa-cert-v01@openssh.com (rsa-sha2-256 and rsa-sha2-512 stay)'})
        elif a in WEAK_HKA:
            sev_label = 'high'
            findings.append({'type': 'sshd_hka', 'severity': sev_label,
                'item': a, 'detail': f'Deprecated HostKeyAlgorithm {a} offered by sshd',
                'fix': 'Restrict HostKeyAlgorithms to ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256'})

    for algo in sshd_data['macs']:
        a = algo.strip()
        if a in MD5_MAC or a in WEAK_MAC:
            findings.append({'type': 'sshd_mac',
                'severity': 'high' if a in MD5_MAC else 'medium',
                'item': a,
                'detail': f'Weak MAC algorithm {a} (not named in the NIST advisory)',
                'fix': 'Remove SHA-1, MD5 and 64-bit MACs from MACs in sshd_config'})

# ── TLS certificates ──────────────────────────────────────────────────
# Skip the system trust store: its roots are not this host's certs.
SKIP_PREFIXES = ('/etc/ssl/certs', '/usr/share/ca-certificates',
                 '/usr/local/share/ca-certificates', '/etc/pki/ca-trust',
                 '/etc/pki/tls/certs')
PEM_RE = re.compile(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', re.S)

cert_paths = set()
search_dirs = [
    '/etc/ssl/private',
    '/etc/nginx', '/etc/apache2', '/etc/haproxy',
    '/etc/letsencrypt/live', '/usr/local/etc/ssl',
]
for d in search_dirs:
    for ext in ('*.crt', '*.pem', '*.cer'):
        cert_paths.update(glob.glob(os.path.join(d, '**', ext), recursive=True))

# One entry per certificate. A PEM bundle holds many certificates.
certs = []
seen = set()
for cpath in sorted(cert_paths):
    real = os.path.realpath(cpath)
    if real.startswith(SKIP_PREFIXES):
        continue
    try:
        with open(real, errors='replace') as fh:
            data = fh.read()
    except OSError:
        continue
    for pem in PEM_RE.findall(data):
        if (real, pem) in seen:
            continue
        seen.add((real, pem))
        certs.append((cpath, pem))

for cpath, pem in certs:
    r = run(
        ['openssl', 'x509', '-noout', '-text', '-subject', '-issuer', '-enddate'],
        input=pem)
    if r.returncode != 0:
        continue
    text = r.stdout

    algo_m    = re.search(r'Public Key Algorithm:\s*(\S+)', text)
    curve_m   = re.search(r'(?:ASN1 OID|NIST Curve):\s*(\S+)', text)
    keysize_m = re.search(r'Public-Key:\s*\((\d+)', text)
    sigalgo_m = re.search(r'Signature Algorithm:\s*(\S+)', text)
    subject_m = re.search(r'subject=(.+)', text)
    expiry_m  = re.search(r'notAfter=(.+)', text)

    algo    = algo_m.group(1)    if algo_m    else ''
    curve   = curve_m.group(1)  if curve_m   else ''
    keysize = int(keysize_m.group(1)) if keysize_m else 0
    sigalgo = sigalgo_m.group(1) if sigalgo_m else ''
    subject = subject_m.group(1).strip() if subject_m else cpath
    expiry  = expiry_m.group(1).strip()  if expiry_m  else 'unknown'

    if curve in WEAK_CURVES or (algo == 'id-ecPublicKey' and keysize <= 256):
        sev_label = 'critical' if curve in ('P-192', 'secp192r1', 'prime192v1') else 'high'
        findings.append({'type': 'certificate', 'severity': sev_label,
            'item': cpath, 'subject': subject, 'expiry': expiry,
            'detail': f'Certificate uses deprecated EC curve {curve or str(keysize) + "-bit"} (disallowed Dec 2027)',
            'fix': 'Reissue with secp384r1 (P-384) or RSA-3072+'})
    elif curve in DEPRECATED_CURVES:
        findings.append({'type': 'certificate', 'severity': 'medium',
            'item': cpath, 'subject': subject, 'expiry': expiry,
            'detail': f'Certificate uses {curve} — acceptable through Dec 2028, then deprecated',
            'fix': 'Plan migration to ML-DSA or larger EC before Dec 2028'})
    if 'sha1' in sigalgo.lower():
        findings.append({'type': 'certificate', 'severity': 'critical',
            'item': cpath, 'subject': subject, 'expiry': expiry,
            'detail': f'Certificate signed with SHA-1 ({sigalgo}) — disallowed for signing NOW',
            'fix': 'Reissue with SHA-384 or SHA-256 signature'})
    if algo == 'rsaEncryption' and 0 < keysize < 2048:
        findings.append({'type': 'certificate', 'severity': 'critical',
            'item': cpath, 'subject': subject, 'expiry': expiry,
            'detail': f'RSA certificate {keysize}-bit — disallowed (minimum 2048)',
            'fix': 'Reissue with RSA-3072 or larger'})

# ── OpenSSL / crypto-policy ───────────────────────────────────────────
openssl_ver = run(['openssl', 'version']).stdout.strip()

crypto_policy = None
r = run(['update-crypto-policies', '--show'])
if r.returncode == 0:
    crypto_policy = r.stdout.strip()
    # FUTURE still allows P-256 and Ed25519, so it is not a fix for those.
    # Only LEGACY (SHA-1 signatures, 1024-bit RSA) or a SHA1 subpolicy is a finding.
    base, _, subs = crypto_policy.partition(':')
    if base == 'LEGACY' or 'SHA1' in subs.split(':'):
        findings.append({'type': 'crypto_policy', 'severity': 'high',
            'item': crypto_policy,
            'detail': f'System crypto policy is {crypto_policy!r} — allows SHA-1 signatures and small keys',
            'fix': 'update-crypto-policies --set DEFAULT'})

openssl_curves = None
for cfg in ('/etc/ssl/openssl.cnf', '/etc/pki/tls/openssl.cnf'):
    if os.path.exists(cfg):
        with open(cfg) as fh:
            content = fh.read()
        m = re.search(r'Curves\s*=\s*(.+)', content)
        if m:
            openssl_curves = m.group(1).strip()
            if 'P-256' in openssl_curves or 'prime256v1' in openssl_curves:
                findings.append({'type': 'openssl_config', 'severity': 'high',
                    'item': cfg,
                    'detail': f'openssl.cnf Curves includes P-256: {openssl_curves}',
                    'fix': 'Set Curves = P-384:P-521 in openssl.cnf'})
        break

os_pretty = ''
try:
    for _l in open('/etc/os-release'):
        if _l.startswith('PRETTY_NAME='):
            os_pretty = _l.split('=', 1)[1].strip().strip('"')
except OSError:
    pass

result = {
    'os_pretty': os_pretty,
    'ssh_keys': ssh_keys,
    'sshd_algos': sshd_data,
    'sshd_source': sshd_source,
    'openssl_version': openssl_ver,
    'crypto_policy': crypto_policy,
    'openssl_curves': openssl_curves,
    'findings': findings,
    'finding_count': len(findings),
    'critical_count': sum(1 for f in findings if f['severity'] == 'critical'),
    'high_count':     sum(1 for f in findings if f['severity'] == 'high'),
    'medium_count':   sum(1 for f in findings if f['severity'] == 'medium'),
}
print('__CRYPTOJSON__' + json.dumps(result) + '__CRYPTOJSON__')

