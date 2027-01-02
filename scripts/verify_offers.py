#!/usr/bin/env python3
"""Check what each host offers on the wire. Needs no login and no root.

Usage:
  ansible-inventory -i INV --list | python3 -I scripts/verify_offers.py [--keep-classical-kex] HOST [HOST ...]

It reads the ansible-inventory JSON from stdin, opens an SSH handshake to each named
host, and reads the server's algorithm lists. It reports anything the hardening should
have removed: NIST and DH key exchange, ssh-rsa (SHA-1), Ed25519 and P-256 host key
algorithms, and weak MACs. A login is not needed, so the handshake is enough.

Options:
  --keep-classical-kex   do not flag ecdh-sha2-nistp384/521 and diffie-hellman-group*
                         (use this when you did not run remove_classical_kex)

Exit code: 0 when every host is clean, 1 when a host offers something it should not
or cannot be reached.
"""
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor


def handshake(addr, port):
    cmd = ['ssh', '-vv', '-F', '/dev/null', '-o', 'ControlPath=none', '-o', 'ControlMaster=no',
           '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=no',
           '-o', 'UserKnownHostsFile=/dev/null', '-p', str(port), addr, 'true']
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, stdin=subprocess.DEVNULL, timeout=30)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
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
    return out or None


def problems(offer, keep_classical):
    bad = []
    for a in offer.get('kex', []):
        if a == 'ecdh-sha2-nistp256' or a.startswith('diffie-hellman-group1-') or a == 'diffie-hellman-group14-sha1':
            bad.append(a)
        elif not keep_classical and (a in ('ecdh-sha2-nistp384', 'ecdh-sha2-nistp521')
                                     or re.match(r'diffie-hellman-group', a)):
            bad.append(a)
    for a in offer.get('hka', []):
        if a in ('ssh-rsa', 'ssh-dss', 'ssh-ed25519', 'ecdsa-sha2-nistp256'):
            bad.append(a)
    for a in offer.get('macs', []):
        if re.match(r'(hmac-sha1|umac-64|hmac-md5)', a):
            bad.append(a)
    modern = [a for a in offer.get('kex', []) if re.match(r'(curve25519|mlkem|sntrup)', a)]
    if not modern:
        bad.append('(no curve25519 or post-quantum key exchange offered)')
    return bad


def check(item):
    name, addr, port, keep = item
    offer = handshake(addr, port)
    if offer is None:
        return name, None, []
    return name, offer, problems(offer, keep)


def main():
    args = sys.argv[1:]
    keep = '--keep-classical-kex' in args
    names = [a for a in args if not a.startswith('--')]
    if not names:
        print('no hosts given', file=sys.stderr)
        return 2
    try:
        inv = json.load(sys.stdin)
    except ValueError:
        print('could not read the ansible-inventory JSON on stdin', file=sys.stderr)
        return 2
    hv = inv.get('_meta', {}).get('hostvars', {})
    items = []
    for n in names:
        v = hv.get(n, {})
        items.append((n, v.get('ansible_host', n), v.get('ansible_port', 22), keep))

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(check, items))

    clean = dirty = unreachable = 0
    for name, offer, bad in sorted(results):
        if offer is None:
            print(f'UNREACHABLE  {name}: no SSH handshake')
            unreachable += 1
        elif bad:
            print(f'OFFERS       {name}: {", ".join(bad)}')
            dirty += 1
        else:
            print(f'ok           {name}')
            clean += 1
    print(f'\n{clean} clean, {dirty} offer something they should not, {unreachable} unreachable'
          + (' (classical kex allowed)' if keep else ''))
    return 0 if (dirty == 0 and unreachable == 0) else 1


if __name__ == '__main__':
    sys.exit(main())
