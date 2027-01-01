# pubkey-crypto-weakness-analysis

Ansible audit and mitigation playbooks for cryptographic weaknesses disclosed in the NSA/CISA/NIST/ODNI joint advisory (December 30, 2026) and codified in NIST SP 800-131A Rev 3.

## Background

On December 30, 2026, NSA, CISA, NIST, ODNI, and the Office of the National Cyber Director issued a joint statement disclosing that advances in cryptanalysis (attributed to AI/ML techniques at U.S. frontier labs) had weakened several widely deployed public-key algorithm families beyond prior security assumptions. NIST simultaneously accelerated its crypto transition timeline.

**Sources and confidence.** The transition dates and algorithm lists come from the NIST transition page (read in full). The joint statement itself comes from press coverage: [The Register](https://www.theregister.com/security/2026/12/31/nsa-names-the-crypto-algos-ai-has-weakened-ruins-nye-plans-everywhere/5318764) and [Tom's Hardware](https://www.tomshardware.com/tech-industry/cyber-security/nsa-cisa-and-nist-confirm-ai-discovered-weaknesses-in-public-key-cryptography-us-government-urges-immediate-mitigation-as-chrome-and-firefox-prepare-to-drop-p-256-certificates-by-march-2027). The author did not read the agencies' own release. Check the dates against NIST before you act on them.

### Affected Algorithms

| Algorithm | Status | Deadline |
|-----------|--------|----------|
| DSA | **Disallowed NOW** | Immediate |
| IKE DH groups 22, 23, 24 | **Disallowed NOW** | Immediate |
| FIPS 186-type finite-field DH | **Disallowed NOW** | Immediate |
| SHA-1 (signing) | **Disallowed NOW** | Immediate |
| RSA < 2048 bits | **Disallowed NOW** | Immediate |
| P-192, K-163, B-163 | **Disallowed NOW** | Immediate |
| **P-256, P-224, Ed25519** | **Deprecated** | Disallowed Dec 31, 2027 |
| K-233, K-283, B-233, B-283 | **Deprecated** | Disallowed Dec 31, 2027 |
| P-384, P-521 | Acceptable | Deprecated Dec 31, 2028 |
| RSA-2048+ (safe-prime FFDH-2048+) | Acceptable | Deprecated Dec 31, 2028 |
| All quantum-vulnerable public-key | Plan migration | Disallowed Dec 31, 2032 |

### Replacement Algorithms (NIST FIPS)

| Use | Algorithm | Standard |
|-----|-----------|----------|
| Key establishment | **ML-KEM-768** (default) | FIPS 203 |
| Signatures | **ML-DSA-65** (default) | FIPS 204 |
| Signatures (alternative) | SLH-DSA | FIPS 205 |
| Symmetric encryption | AES-256 | FIPS 197 |

### Browser Impact

Tom's Hardware reports that Chrome and Firefox will drop trust for P-256 certificates around March 2027, ahead of the December 2027 NIST disallow date. No browser vendor has confirmed this to the author. Plan to reissue any public-facing P-256 TLS certificate before then.

---

## Playbooks

### `tasks/crypto_audit.yml` — Read-only audit

Scans all Linux hosts and queries pfSense via REST API. Emits a JSON report.

**Checks:**
- SSH host key algorithms and bit sizes
- Effective sshd KexAlgorithms, HostKeyAlgorithms, MACs (via `sshd -T`)
- TLS certificates: curve, key size, signature hash, expiry
- OpenSSL configuration and system crypto policy (Fedora `update-crypto-policies`)
- pfSense IPsec Phase 1/2 DH groups
- pfSense OpenVPN ECDH curves

**Severity levels:**
- `critical` — disallowed NOW (DSA, IKE groups 22/23/24, SHA-1 signing, RSA < 2048)
- `high` — deprecated, disallowed Dec 2027 (P-256, P-224, Ed25519)
- `medium` — acceptable through Dec 2028, plan migration (P-384, P-521, RSA-2048+)

### `tasks/crypto_mitigate.yml` — Remediation

**Default behavior (always runs):**
- Regenerates P-256 ECDSA host key to P-521 in place
- Regenerates RSA host key < 3072 bits to RSA-4096
- Removes DSA host keys (disallowed NOW)
- Deploys `/etc/ssh/sshd_config.d/10-crypto-hardening.conf` drop-in
- Restarts sshd (handler, validates with `sshd -t` first)

**Opt-in flags** (add `-e "flag=true"`):

| Flag | Effect | Targets |
|------|--------|---------|
| `remove_ed25519_host_key=true` | Removes the Ed25519 host key if a P-521 ECDSA or RSA-3072+ host key exists. Clients see a new host key | All Linux |
| `restrict_client_key_algos=true` | Drops `ssh-ed25519` from `PubkeyAcceptedAlgorithms`. **Blocks users with Ed25519 keys** | All Linux |
| `apply_crypto_policy=true` | Sets system crypto policy to `FUTURE` | Fedora/RHEL only |
| `update_openssl_config=true` | Adds MinProtocol + Curves to openssl.cnf | Debian/Ubuntu only |
| `regenerate_self_signed=true` | Regenerates self-signed P-256 certs to P-384. Keeps subject and SAN. Finds the key by public key. Skips a cert with no matching key. Backs up originals. Does not restart services | All Linux |
| `mitigate_opnsense=true` | Rewrites weak DH groups in OPNsense IPsec IKE and ESP proposals to `ecp384`. Works with `--check`. **CAUTION: renegotiates tunnels** | OPNsense 24.1+ |
| `mitigate_pfsense=true` | Patches IPsec DH groups + OpenVPN curves via pfSense API v2 — **CAUTION: restarts tunnels** | pfSense |

---

## Warning

The mitigation playbook changes live systems.

- It replaces SSH host keys. Clients see a new host key and must update `known_hosts`.
- It rewrites `sshd_config.d` and restarts `sshd`. A bad change can lock you out. Keep a second SSH session open.
- The pfSense and OPNsense plays renegotiate VPN tunnels. The remote peer must accept the new DH group.
- Run `--check --diff` first. Test on one host first.
- The OPNsense play was tested only against a mock API.
- The software comes with no warranty.

---

## Usage

### Prerequisites

```bash
pip install ansible
# Ansible 2.14+ required for ansible.builtin.* FQCNs
```

Configure your inventory in `inventory/hosts` and API credentials in `group_vars/all/vars.yml` (use `ansible-vault` for secrets).

### Quick start

```bash
# 1. Audit — read-only, safe to run anytime
ansible-playbook -i inventory/hosts tasks/crypto_audit.yml

# Review report
cat web/data/crypto_audit_report.json | python3 -m json.tool | less

# Or build one HTML page (summary, findings with collapsible host lists, host details)
python3 -I scripts/render_report.py   # writes web/crypto_audit_report.html

# 2. Dry-run mitigation
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml --check --diff

# 3. Apply defaults (SSH host keys + sshd_config drop-in)
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml

# 4. Full Fedora/RHEL hardening
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml \
  -e "apply_crypto_policy=true"

# 5. Full Debian/Ubuntu hardening
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml \
  -e "update_openssl_config=true"

# 6. Regenerate self-signed certs (backs up originals with .bak.YYYYMMDD)
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml \
  -e "regenerate_self_signed=true"

# 7. pfSense IPsec + OpenVPN remediation (CAUTION: restarts tunnels)
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml \
  -e "mitigate_pfsense=true"

# Skip a group of hosts (for example, devices with no Python 3)
ansible-playbook -i inventory/hosts tasks/crypto_audit.yml \
  -e "target_hosts='all:!kvm_devices'"

# Target a single host
ansible-playbook -i inventory/hosts tasks/crypto_audit.yml \
  -e "target_hosts=debian-server-01.example.com" \
  --limit debian-server-01.example.com
```

### pfSense API setup

Requires [pfSense-API](https://github.com/jaredhendrickson13/pfsense-api) v2 installed on pfSense. Set credentials:

```bash
# group_vars/all/vars.yml
pfsense_host: "https://pfsense.example.com:443"

# group_vars/all/vault.yml (ansible-vault encrypted)
vault_pfsense_api_secret: "your-api-key-here"
```

### OPNsense

Automated for IPsec only, with `mitigate_opnsense=true`. It uses the OPNsense REST API for the swanctl-based IPsec connections (OPNsense 24.1 or later).

1. Create an API key and secret: System > Access > Users > your user > API keys. The user needs the IPsec privilege.
2. Set `opnsense_host`, `opnsense_api_key` and `opnsense_api_secret` in `group_vars/all/vars.yml`. Keep the secret in `ansible-vault`.
3. Dry run. It reads the config, prints the plan and changes nothing:
   `ansible-playbook tasks/crypto_mitigate.yml --tags opnsense -e mitigate_opnsense=true --check`
4. Run it again without `--check`.

What it changes: in each IKE proposal and each ESP proposal it replaces the DH group tokens `modp768`, `modp1024`, `modp1536`, `modp1024s160`, `modp2048s224`, `modp2048s256` and `ecp256` with `ecp384` (group 20). It keeps the cipher and hash. It does not touch proposals that use a `ke1_` hybrid ML-KEM part. It then reconfigures the IPsec service.

Limits:
- The remote peer must accept group 20. Change both ends together. Tunnels renegotiate.
- The play cannot read the `default` proposal. Review it by hand.
- If OPNsense rejects a new proposal, the play fails and shows the reason. It changes nothing else.
- I tested the play against a mock API on a local machine. I did not test it on a real OPNsense.

Manual steps:

1. **OpenVPN** — the OPNsense API has no ECDH curve field. Check VPN > OpenVPN > Instances by hand.
2. **Web GUI cert** — System > Trust > Certificates: generate a new cert with `secp384r1` or RSA-3072; assign it at System > Settings > Administration
3. **SSH** — regenerate host key: `ssh-keygen -t ecdsa -b 521 -f /etc/ssh/ssh_host_ecdsa_key -N ""`
4. **ACME plugin** — if using os-acme-client, set key type to `EC-384` or `RSA-3072`

---

## What is NOT automated

These require manual action:

- **CA-signed TLS certificates** — submit new CSRs to your CA for P-384/RSA-3072 before March 2027
- **User SSH authorized_keys** — Ed25519 and P-256 ECDSA *client* keys are deprecated. Users must regenerate their own key pairs (`ssh-keygen -t ecdsa -b 521` or `ssh-keygen -t rsa -b 4096`)
- **Let's Encrypt / ACME** — switch key type: `certbot ... --key-type EC --elliptic-curve P-384` or `--key-type RSA --rsa-key-size 3072`
- **Docker container TLS** — certs inside containers need per-container remediation
- **Application-layer crypto** — TLS config in nginx/Apache/HAProxy cipher strings, application code using P-256 directly

---

## References

- [NIST SP 800-131A Rev 3 Crypto Transitions](https://csrc.nist.gov/projects/crypto-transitions)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/publications/detail/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/publications/detail/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/publications/detail/fips/205/final)
- [The Register — NSA names the crypto algos AI has weakened (2026-12-31)](https://www.theregister.com/security/2026/12/31/nsa-names-the-crypto-algos-ai-has-weakened-ruins-nye-plans-everywhere/5318764)
- [Tom's Hardware — NSA, CISA, and NIST confirm AI discovered weaknesses in public-key cryptography (2026-12-31)](https://www.tomshardware.com/tech-industry/cyber-security/nsa-cisa-and-nist-confirm-ai-discovered-weaknesses-in-public-key-cryptography-us-government-urges-immediate-mitigation-as-chrome-and-firefox-prepare-to-drop-p-256-certificates-by-march-2027)

## License

[MIT](LICENSE)
