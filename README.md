<p align="center">
  <img src="docs/banner.svg" alt="Public-key crypto audit: find and fix deprecated algorithms with Ansible" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-yellow.svg"></a>
  <img alt="ansible-core 2.22" src="https://img.shields.io/badge/ansible--core-2.22-1a1a1a?logo=ansible&logoColor=white">
  <img alt="NIST SP 800-131A Rev 3" src="https://img.shields.io/badge/NIST-SP%20800--131A%20Rev%203-0b5fa5">
  <img alt="Audit is read-only" src="https://img.shields.io/badge/audit-read--only-2da44e">
</p>

<p align="center">
  <b>Ansible playbooks that audit your hosts, then fix the public-key crypto that NIST now deprecates or disallows.</b>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#what-it-fixes">What it fixes</a> ·
  <a href="#firewalls">Firewalls</a> ·
  <a href="#limits">Limits</a> ·
  <a href="#references">References</a>
</p>

---

> [!WARNING]
> The mitigation playbook changes live systems. The opt-in steps replace SSH host keys and add an `sshd_config.d` drop-in, then restart `sshd`. A bad change can lock you out. Run `--check --diff` first. Test on one host first. Keep a second SSH session open. See [Before you run the mitigation](#before-you-run-the-mitigation).

## Why this exists

On December 30, 2026, NSA, CISA, NIST, ODNI, and the Office of the National Cyber Director issued a joint statement. It says advances in cryptanalysis (attributed to AI techniques at U.S. frontier labs) weakened several widely used public-key algorithm families. NIST moved its transition timeline forward at the same time.

This repo gives you two things:

1. **An audit** that scans Linux hosts and a pfSense firewall, and writes a JSON report and an HTML report.
2. **A mitigation** that fixes what it can, with opt-in flags for the riskier changes.

> [!NOTE]
> **Sources and confidence.** The transition dates and algorithm lists come from the [NIST transition page](https://csrc.nist.gov/projects/crypto-transitions), which the author read in full. The joint statement itself comes from press coverage: [The Register](https://www.theregister.com/security/2026/12/31/nsa-names-the-crypto-algos-ai-has-weakened-ruins-nye-plans-everywhere/5318764) and [Tom's Hardware](https://www.tomshardware.com/tech-industry/cyber-security/nsa-cisa-and-nist-confirm-ai-discovered-weaknesses-in-public-key-cryptography-us-government-urges-immediate-mitigation-as-chrome-and-firefox-prepare-to-drop-p-256-certificates-by-march-2027). The author did not read the agencies' own release. Check the dates against NIST before you act on them.

## How it works

```mermaid
flowchart LR
    A[Inventory] --> B[crypto_audit.yml]
    B --> C[(JSON report)]
    C --> D[render_report.py]
    D --> E[HTML report]
    C --> F[crypto_mitigate.yml]
    classDef out fill:#2da44e,stroke:#1a7f37,color:#fff
    class E out
```

The audit never changes a host. Each host gets a temporary Python script in `/tmp`, and the audit removes it after the run.

## What the report looks like

`make report` writes one HTML file. It has a summary, the findings grouped by type with a collapsible host list for each, and a table of every host. These screenshots use made-up hosts on `example.lan`.

**Before.** 12 hosts with the defaults most distros ship:

<p align="center">
  <img src="docs/img/report-before.png" alt="Audit report for 12 example hosts: 5 critical, 60 high and 43 medium findings" width="85%">
</p>

**After `make harden`.** The same hosts. The last section lists the host keys that NIST deprecates in Dec 2028 and that have no replacement yet:

<p align="center">
  <img src="docs/img/report-after.png" alt="Audit report for the same hosts after hardening: 0 findings" width="85%">
</p>

To rebuild the screenshots: `python3 -I scripts/make_demo_screenshots.py` (needs Chrome and ImageMagick).

## What it finds

| Severity | Meaning | Examples |
|---|---|---|
| 🔴 `critical` | Disallowed **now** | DSA, IKE DH groups 22/23/24, SHA-1 signing, RSA < 2048, P-192 |
| 🟠 `high` | Deprecated now, disallowed **Dec 31, 2027** | P-256, P-224, Ed25519, MD5 MACs |
| 🟡 `medium` | Acceptable until **Dec 31, 2028** | P-384, P-521, RSA-2048+, weak MACs (`hmac-sha1`, `umac-64`) |

Weak MACs rate `medium` because the advisory does not name any MAC.

**Checks on each Linux host**
- SSH host key algorithms and bit sizes. A key file that the running `sshd` does not offer is not a finding. The audit asks `sshd` with `ssh-keyscan`, which needs no root
- Effective `sshd` settings: `KexAlgorithms`, `HostKeyAlgorithms`, `MACs` (from `sshd -T`)
- TLS certificates: curve, key size, signature hash, expiry (PEM bundles are split; the system trust store is skipped)
- OpenSSL configuration and the system crypto policy (Fedora `update-crypto-policies`). Only `LEGACY` is a finding. `DEFAULT` and `FUTURE` both still allow P-256 and Ed25519

**Checks on pfSense (REST API):** IPsec Phase 1 and Phase 2 DH groups, OpenVPN ECDH curves.

The audit needs Python 3.6 or later on each host. A host with no Python 3 is listed under `summary.hosts_skipped`. An unreachable host is listed under `summary.hosts_unreachable`.

<details>
<summary><b>NIST transition timeline</b> (affected algorithms and replacements)</summary>

| Algorithm | Status | Deadline |
|-----------|--------|----------|
| DSA | **Disallowed now** | Immediate |
| IKE DH groups 22, 23, 24 | **Disallowed now** | Immediate |
| FIPS 186-type finite-field DH | **Disallowed now** | Immediate |
| SHA-1 (signing) | **Disallowed now** | Immediate |
| RSA < 2048 bits | **Disallowed now** | Immediate |
| P-192, K-163, B-163 | **Disallowed now** | Immediate |
| **P-256, P-224, Ed25519** | Deprecated | Disallowed Dec 31, 2027 |
| K-233, K-283, B-233, B-283 | Deprecated | Disallowed Dec 31, 2027 |
| P-384, P-521 | Acceptable | Deprecated Dec 31, 2028 |
| RSA-2048+ (safe-prime FFDH-2048+) | Acceptable | Deprecated Dec 31, 2028 |
| All quantum-vulnerable public-key | Plan migration | Disallowed Dec 31, 2032 |

**Replacements (NIST FIPS)**

| Use | Algorithm | Standard |
|-----|-----------|----------|
| Key establishment | **ML-KEM-768** (default) | FIPS 203 |
| Signatures | **ML-DSA-65** (default) | FIPS 204 |
| Signatures (alternative) | SLH-DSA | FIPS 205 |
| Symmetric encryption | AES-256 | FIPS 197 |

**Browser impact.** Tom's Hardware reports that Chrome and Firefox will drop trust for P-256 certificates around March 2027, ahead of the December 2027 NIST disallow date. No browser vendor has confirmed this to the author. Plan to reissue any public-facing P-256 TLS certificate before then.

</details>

## What it fixes

Hosts with Python older than 3.9 cannot run Ansible modules, so `scripts/harden_legacy.sh` does the same changes there. It runs through the same flags and supports `--check`.

`tasks/crypto_mitigate.yml` does one thing by default: it removes DSA host keys (disallowed now). It skips a host whose `sshd_config` still names the key. It does not restart `sshd`, because `sshd` does not load DSA keys.

Everything else is opt-in. Add each flag with `-e "flag=true"`.

| Flag | Effect | Targets |
|------|--------|---------|
| `rekey_host_keys` | Regenerates a P-256 ECDSA host key as P-521 and an RSA host key under 3072 bits as RSA-4096, in place. Clients see new host keys | All Linux |
| `deploy_sshd_dropin` | Adds `/etc/ssh/sshd_config.d/10-crypto-hardening.conf`. It removes `ecdh-sha2-nistp256`, SHA-1, MD5 and `umac-64` MACs from the OpenSSH defaults, and the P-256 host key algorithm when the host has another host key. It keeps post-quantum key exchange. It runs `sshd -T` to check the change took effect | All Linux |
| `remove_ed25519_host_key` | Removes the Ed25519 host key if a P-521 ECDSA or RSA-3072+ host key exists. Clients see a new host key | All Linux |
| `remove_p384_kex` | With `deploy_sshd_dropin`, also removes `ecdh-sha2-nistp384` key exchange. Fails a host that would be left with no curve25519 or post-quantum key exchange. Keeps `ecdh-sha2-nistp521` as a fallback. **Repeat the other drop-in flags on every run** | All Linux |
| `remove_classical_kex` | With `deploy_sshd_dropin`, also removes `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` and the `diffie-hellman-group*` key exchanges (all deprecated Dec 2028). Only curve25519 and the post-quantum hybrids remain. **Clients that support only NIST curves or DH groups, for example some FIPS clients, can no longer connect** | All Linux |
| `restrict_client_key_algos` | With `deploy_sshd_dropin`, also refuses `ssh-ed25519` login keys. **Blocks users with Ed25519 keys** | All Linux |
| `apply_crypto_policy` | Sets the system crypto policy to `FUTURE`. It raises the minimum RSA and DH size to 3072 bits and drops SHA-1 MACs and AES-128. It does **not** remove P-256 or Ed25519 | Fedora / RHEL |
| `update_openssl_config` | Adds `MinProtocol` and `Curves` to `openssl.cnf` | Debian / Ubuntu |
| `regenerate_self_signed` | Regenerates self-signed P-256 certs as P-384. Keeps subject and SAN. Finds the key by public key. Skips a cert with no matching key. Backs up originals. Does not restart services | All Linux |
| `mitigate_pfsense` | Changes weak DH groups in IPsec phase 1 (`encryption[].dhgroup`) and phase 2 (`pfsgroup`) to group 20, and OpenVPN ECDH curves from P-256 to `secp384r1`. Then applies IPsec. Works with `--check`. Needs `pfsense_env_file` or `pfsense_host` and `pfsense_api_secret`. Tested against a mock API and read-only against a real firewall that has no tunnels. **Renegotiates tunnels** | pfSense API v2 |
| `mitigate_opnsense` | Rewrites weak DH groups in IPsec IKE and ESP proposals to `ecp384`. Works with `--check`. **Renegotiates tunnels** | OPNsense 24.1+ |

### Before you run the mitigation

1. Run the audit and read the report.
2. Run `--check --diff` on one host.
3. Apply to that host. Open a second SSH session first.
4. Check that you can still log in, then roll out to the rest.
5. If you used `rekey_host_keys` or `remove_ed25519_host_key`, host keys change. Refresh `known_hosts` on your clients. See [Refresh known_hosts on your clients](#refresh-known_hosts-on-your-clients).

> [!CAUTION]
> The pfSense and OPNsense plays renegotiate VPN tunnels. The remote peer must accept the new DH group. The OPNsense play was tested only against a mock API. The software comes with no warranty.

## Roll out the hardening

`make harden` applies the full flag set that took the fleet to zero findings. `HARDEN_FLAGS` in the `Makefile` holds it, and you can override it in `config.mk`. It is:

```
rekey_host_keys=true deploy_sshd_dropin=true remove_ed25519_host_key=true remove_classical_kex=true
```

`remove_classical_kex` removes the NIST and DH key exchange fallbacks. A client that can only do those can no longer connect. Leave it out of `HARDEN_FLAGS` if you have such a client, and use `make verify VERIFY_ARGS=--keep-classical-kex`.

Always repeat every flag on every run. The drop-in is rewritten each time, so a run with fewer flags takes the missing lines out. `make harden` does that for you.

Go in this order:

1. **Canary.** `make harden-plan LIMIT=<host>`, then `make harden LIMIT=<host>`, then `make verify LIMIT=<host>`. Keep a second SSH session open. Check that you can still log in.
2. **The fleet.** `make harden LIMIT='all:!<last host>'`, then `make verify`.
3. **The host you cannot lose.** Do it last, on its own: `make harden LIMIT=<host>`.
4. **Audit.** `make audit`, then `make report`.

`make verify` asks each host what it offers in an SSH handshake. It needs no login and no root, and it does not trust the audit. It lists any host that still offers a NIST or DH key exchange, `ssh-rsa`, an Ed25519 or P-256 host key algorithm, or a weak MAC. It exits 1 if any host does, or if a host cannot be reached.

**Macs, and hosts that are not in the inventory.** Ansible cannot become root on a Mac over SSH, so run the script on the Mac:

```bash
sh scripts/harden_macos.sh --check     # shows what it would do. Needs no root
sudo sh scripts/harden_macos.sh        # does it. Add --keep-nist-kex to keep the NIST and DH fallbacks
```

It replaces the host keys, writes the drop-in, and checks with a handshake to `127.0.0.1`. macOS starts `sshd` for each connection, so nothing needs a restart. macOS recreates a missing Ed25519 key file, so the script pins `HostKey` and removes the Ed25519 algorithm. Host keys change, so refresh `known_hosts` on your clients afterwards.

## Refresh known_hosts on your clients

When host keys change, each client (laptop, workstation) shows "host identification has changed" or cannot connect. `scripts/refresh_known_hosts.sh` fixes that on the client. Run it there, not on the servers. It downloads and runs in one line.

Dry run first. It scans the hosts and changes nothing:

```bash
curl -fsSL https://raw.githubusercontent.com/slmingol/pubkey-crypto-weakness-analysis/main/scripts/refresh_known_hosts.sh | sh -s -- -n -d .example.lan
```

Then run it for real. Use the same line without `-n`:

```bash
curl -fsSL https://raw.githubusercontent.com/slmingol/pubkey-crypto-weakness-analysis/main/scripts/refresh_known_hosts.sh | sh -s -- -d .example.lan
```

Replace `.example.lan` with your domain. `-d SUFFIX` refreshes every host in `known_hosts` whose name ends in that suffix. To refresh named hosts instead, put their names at the end of the command. If your `known_hosts` is hashed, the suffix cannot match, so name the hosts.

What it does:
- It saves `known_hosts` as `known_hosts.bak-<time>` before any change.
- It scans each host. Only if the scan works does it replace that host's entries. A host that does not answer keeps its old entries.
- A host whose key of the **same type** changed is skipped and printed as `REVIEW`. That is what a man-in-the-middle looks like. Compare the fingerprint from the host itself with the one on the network, then add `-f` for that host:
  ```bash
  ssh root@HOST 'ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub'
  ssh-keyscan -t rsa HOST 2>/dev/null | ssh-keygen -lf -
  ```
- A key type that the host no longer offers (for example Ed25519 after `remove_ed25519_host_key`) is replaced without a prompt.

The scan trusts what each host presents, the same as answering "yes" to the first-connection prompt. Read the script before you run it on a client. It is short.

## Quick start

**Prerequisites:** `python3`, `ssh`, `make`. Run `make setup` once. It makes a `.venv` and installs `ansible-core` from `requirements.txt` (tested with 2.22). Every `make` command then uses it. Put your hosts in `inventory/hosts`, or point `INVENTORY` at your own. Keep secrets in `ansible-vault`.

**SSH keys.** Ansible logs in with your normal SSH setup. If a host needs a key with a passphrase, load it into an agent first, or every host shows as unreachable:
```bash
ssh-agent -a ~/.ssh/agent.sock >/dev/null
export SSH_AUTH_SOCK=~/.ssh/agent.sock
ssh-add -t 8h ~/.ssh/YOUR_KEY          # -t gives the key a lifetime. Leave it out to keep the key loaded
```

```bash
make setup                       # once: .venv with ansible-core
cp config.mk.example config.mk   # set INVENTORY, VAULT_ARGS, TARGET (git-ignored)

make audit                       # 1. read-only audit, writes web/data/crypto_audit_report.json
make serve                       # 2. HTML report at http://localhost:8765/ and your LAN address
make plan LIMIT=host1.example    # 3. dry run on one host (--check --diff)
make fix  LIMIT=host1.example    # 4. apply (default: remove DSA host keys)
make fix  LIMIT=host1.example FLAGS='rekey_host_keys=true deploy_sshd_dropin=true'

make harden-plan LIMIT=host1.example   # 5. dry run of the full hardening
make harden      LIMIT=host1.example   # 6. canary: apply the full flag set to one host
make verify      LIMIT=host1.example   # 7. handshake the host and list anything it still offers
```

`make help` lists every target. Variables:

| Variable | Meaning |
|---|---|
| `LIMIT` | Hosts or groups, comma-separated. The localhost plays still run, so the report is written |
| `FLAGS` | Extra variables, for example `'rekey_host_keys=true deploy_sshd_dropin=true'` |
| `TARGET` | Host pattern for every run, for example `'all:!kvm_devices'` |
| `INVENTORY`, `VAULT_ARGS` | Set once in `config.mk` |
| `PORT`, `BIND` | Report server. `BIND='*'` (the default) listens on every address, IPv4 and IPv6, so `localhost` and your LAN address both work. Use `BIND=127.0.0.1` to keep it to this machine |

<details>
<summary><b>Plain <code>ansible-playbook</code> commands</b> (what <code>make</code> runs)</summary>

```bash
# Audit, then dry-run and apply
ansible-playbook -i inventory/hosts tasks/crypto_audit.yml
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml --check --diff
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml

# Fedora / RHEL hardening
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml -e "apply_crypto_policy=true"

# Debian / Ubuntu hardening
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml -e "update_openssl_config=true"

# Regenerate self-signed certs (originals saved as .bak.YYYYMMDD)
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml -e "regenerate_self_signed=true"

# pfSense IPsec + OpenVPN (restarts tunnels)
ansible-playbook -i inventory/hosts tasks/crypto_mitigate.yml -e "mitigate_pfsense=true"

# Skip a group of hosts (for example, devices with no Python 3)
ansible-playbook -i inventory/hosts tasks/crypto_audit.yml -e "target_hosts='all:!kvm_devices'"

# One host
ansible-playbook -i inventory/hosts tasks/crypto_audit.yml \
  -e "target_hosts=debian-server-01.example.com" --limit debian-server-01.example.com
```

</details>

The HTML report has a summary, a findings table with a collapsible host list for each finding, a table of all hosts, and per-host details. It is one file with no external assets. The `web/` directory is git-ignored because the report lists your hostnames.

## Firewalls

<details>
<summary><b>pfSense: what the audit checks and how to turn it on</b></summary>

`scripts/audit_pfsense.py` audits the firewall and adds it to the report as one host. It needs the [pfSense REST API](https://github.com/jaredhendrickson13/pfsense-api) v2 package on the firewall, and it only reads.

It checks:
- **Certificates and CAs** from the API: key type and size, curve, signature hash. A P-256 key is high. SHA-1 or RSA under 2048 bits is critical.
- **TLS on the wire**, on the web GUI and on each HAProxy port that does SSL: the protocol versions and the key exchange groups it accepts. A P-256 group is high. P-384 and P-521 are medium. TLS 1.0 and 1.1 are high. This needs OpenSSL 3 (`OPENSSL=/path/to/openssl` if yours is older).
- **HAProxy listeners by configuration**: an SSL listener with no `curves` bind option accepts P-256, P-384 and P-521. This reads the API, so it also covers listeners the controller cannot reach, such as an internet-facing frontend.
- **SSH on the firewall**: key exchange, host key algorithms and MACs, from a handshake.
- **OpenVPN servers and IPsec phase 1 and 2**: weak DH groups, curves and digests.

Turn it on by giving it a credentials file, either in `config.mk` or on the command line:

```bash
# a file with two lines: PFSENSE_HOST=https://fw.example.lan:8443   and   PFSENSE_API_SECRET=...
make audit PFSENSE_ENV=~/path/to/pfsense.env
```

You can set `pfsense_host` and `pfsense_api_secret` as variables instead. Without credentials the audit prints "pfSense not audited".

**The firewall's own `sshd`.** pfSense writes `/etc/ssh/sshd_config` itself. It rewrites the file on a reboot and whenever you save the SSH settings, and the file has no `Include` line, so a manual edit does not last. `scripts/pfsense_harden_sshd.sh` handles that. It runs on the firewall from cron every 5 minutes:

- It keeps only curve25519 and the post-quantum hybrids in `KexAlgorithms`.
- It replaces the Ed25519 `HostKey` line with an ECDSA P-521 key. The RSA key stays.
- It does nothing when the file is already right. Otherwise it checks the new file with `sshd -t`, reloads `sshd` with SIGHUP (so open sessions stay up), tests that `sshd` answers, and puts the old file back if not.

Install it once. It needs `root` on the firewall and the API credentials:

```bash
ssh root@FIREWALL 'cat > /usr/local/sbin/pfsense_harden_sshd.sh && chmod 755 /usr/local/sbin/pfsense_harden_sshd.sh' < scripts/pfsense_harden_sshd.sh
ssh root@FIREWALL '/usr/local/sbin/pfsense_harden_sshd.sh --check'     # prints what it would change
ssh root@FIREWALL '/usr/local/sbin/pfsense_harden_sshd.sh'              # applies it. Keep a second SSH session open
# then add a cron job every 5 minutes for that command: Services > Cron, or POST /api/v2/services/cron/job
```

The host key changes, so refresh `known_hosts` on your clients (see above). To undo it: remove the cron job, copy `/etc/ssh/sshd_config.pre-crypto` back, and run `pfSsh.php playback svc restart sshd`.

**TLS key exchange on the firewall.** The web GUI and the HAProxy listeners accept P-256, P-384 and P-521 for key exchange next to the post-quantum hybrid. `scripts/pfsense_harden_tls.py` limits the HAProxy SSL listeners to `X25519MLKEM768` and `X25519` by adding a `curves` bind option through the API:

```bash
python3 -I scripts/pfsense_harden_tls.py --env-file PFSENSE.ENV                                   # dry run, every frontend
python3 -I scripts/pfsense_harden_tls.py --env-file PFSENSE.ENV --frontend NAME --apply            # one frontend
```

Apply it to one frontend first and test real sites through it. Applying reloads HAProxy, which briefly drops connections to everything behind it. A client that supports neither group can no longer connect. To undo it, clear the "Advanced" field of the listen addresses in the frontend and apply. The web GUI is not an HAProxy frontend. `scripts/pfsense_harden_webgui.sh` limits it the same way.

**The web GUI.** pfSense writes the nginx config of the web GUI itself (`/var/etc/nginx-webConfigurator.conf`) on every boot and web GUI restart, and it has no hook for extra settings. `scripts/pfsense_harden_webgui.sh` runs on the firewall from cron every 5 minutes. It adds `ssl_ecdh_curve X25519MLKEM768:X25519;` when the line is missing, checks it with `nginx -t`, reloads nginx, tests that the GUI answers, and restores the old file if it does not. Install it like the `sshd` script:

```bash
ssh root@FIREWALL 'cat > /usr/local/sbin/pfsense_harden_webgui.sh && chmod 755 /usr/local/sbin/pfsense_harden_webgui.sh' < scripts/pfsense_harden_webgui.sh
ssh root@FIREWALL '/usr/local/sbin/pfsense_harden_webgui.sh --check'    # dry run
ssh root@FIREWALL '/usr/local/sbin/pfsense_harden_webgui.sh'             # apply. The API is served by this nginx. Keep a second SSH session open
# then add a cron job every 5 minutes: Services > Cron, or POST /api/v2/services/cron/job
```

To undo it: remove the cron job and run `/etc/rc.restart_webgui`, which rewrites the file.

**The `mitigate_pfsense` flag** (IPsec and OpenVPN) uses the plural list paths and the `encryption[]` entries that pfSense API v2 has. It has not run against a real tunnel, because the test firewall has none. Run it with `--check` first: `ansible-playbook tasks/crypto_mitigate.yml --tags pfsense -e mitigate_pfsense=true -e pfsense_env_file=FILE --check`. It prints each change it would make. The remote peer must accept DH group 20, so change both ends together.

</details>

<details>
<summary><b>OPNsense: what the audit checks and how to turn it on</b></summary>

`scripts/audit_opnsense.py` audits an OPNsense firewall and the report shows it as a host. It reads only and changes nothing. It checks:

- Certificates and CAs (API): key type and size, curve, SHA-1 signatures.
- TLS on the web GUI (handshake): accepted protocol versions and key exchange groups.
- SSH on the firewall (handshake): key exchange, host key algorithms, MACs, host keys.
- IPsec IKE and ESP proposals (API, swanctl connections): weak DH groups. A proposal with an ML-KEM part is skipped.
- OpenVPN instances (API): P-256 curves and SHA-1 or MD5 digests.

Make an API key and secret in System > Access > Users. Put them in a file (mode 600) and point `make` at it:

```bash
# opnsense.env
OPNSENSE_HOST=https://fw.example.lan
OPNSENSE_API_KEY=...
OPNSENSE_API_SECRET=...
```

```bash
make audit OPNSENSE_ENV=~/path/to/opnsense.env     # or set OPNSENSE_ENV in config.mk
python3 -I scripts/audit_opnsense.py --env-file ~/path/to/opnsense.env    # the firewall alone
```

If `OPNSENSE_HOST` starts with `http://`, the API does not use TLS, and the audit does not probe the web GUI. It puts a note in the report. Use the `https://` address to get the TLS findings.

A new OPNsense serves its web GUI over plain HTTP. Then the API key and secret cross the network unencrypted. To fix it, set Protocol to HTTPS in System > Settings > Administration, choose a certificate, and save. If you change the setting from the shell instead (edit `<protocol>` in the `<webgui>` block of `/conf/config.xml`, then `configctl webgui restart`), also run `configctl filter reload`. The anti-lockout rule follows the GUI port only after the filter loads, and until then the new port is closed to the LAN. After the switch, change `OPNSENSE_HOST` to `https://`. The GUI certificate is self-signed, and the audit does not verify it.

**Limit the web GUI's TLS groups.** The web GUI is `lighttpd`. OPNsense generates its config, but the config includes `conf.d/*.conf`, and OPNsense leaves that folder alone. One drop-in is enough, with no cron job:

```bash
sh scripts/opnsense_harden_webgui.sh root@FIREWALL --check    # dry run: runs "lighttpd -tt" on a temp copy
sh scripts/opnsense_harden_webgui.sh root@FIREWALL            # install, restart the web GUI, roll back if 443 stops answering
```

The GUI then accepts `X25519` only for key exchange, and TLS 1.2 still works for older clients. It offers no ML-KEM hybrid, because the OpenSSL in that `lighttpd` does not know the group, and an unknown group stops `lighttpd` from starting. The drop-in repeats the global cipher settings and the certificate paths, because a per-socket block replaces the global list. If a later OPNsense release changes them, update the copy in the script. To undo it, delete `conf.d/10-crypto-hardening.conf` and run `configctl webgui restart`.

Tested against a real OPNsense 26.1 that has 1 certificate, no tunnels and no OpenVPN instances. The IPsec and OpenVPN checks ran only against a mock API.

**Fix the firewall's own `sshd`.** OPNsense rewrites `sshd_config`, but the file starts with `Include /usr/local/etc/ssh/sshd_config.d/*.conf`, and OPNsense leaves that folder alone. So one drop-in file is enough, with no cron job:

```bash
sh scripts/opnsense_harden_sshd.sh root@FIREWALL --check    # dry run: runs "sshd -t" on a temp copy
sh scripts/opnsense_harden_sshd.sh root@FIREWALL            # install, reload sshd, roll back if sshd stops answering
```

The drop-in removes the NIST key exchange algorithms, SHA-1 and 64-bit MACs, and the `ssh-rsa`, ECDSA-256 and Ed25519 host key algorithms. The host key files stay, so clients need no `known_hosts` change. Keep a second SSH session open while you run it. To undo it, delete `sshd_config.d/10-crypto-hardening.conf` on the firewall and reload sshd. I did not verify that a firmware upgrade keeps the file.

</details>

<details>
<summary><b>OPNsense: fix IPsec proposals</b></summary>

Use `mitigate_opnsense=true`. The play uses the OPNsense REST API for swanctl-based IPsec connections (OPNsense 24.1 or later).

1. Create an API key and secret: System > Access > Users > your user > API keys. The user needs the IPsec privilege.
2. Set `opnsense_host`, `opnsense_api_key`, and `opnsense_api_secret` in `group_vars/all/vars.yml`. Keep the secret in `ansible-vault`.
3. Dry run. It reads the config, prints the plan, and changes nothing:
   `ansible-playbook tasks/crypto_mitigate.yml --tags opnsense -e mitigate_opnsense=true --check`
4. Run it again without `--check`.

**What it changes.** In each IKE proposal and each ESP proposal, it replaces the DH group tokens `modp768`, `modp1024`, `modp1536`, `modp1024s160`, `modp2048s224`, `modp2048s256`, and `ecp256` with `ecp384` (group 20). It keeps the cipher and hash. It does not touch proposals with a `ke1_` hybrid ML-KEM part. Then it reconfigures the IPsec service.

**Limits**
- The remote peer must accept group 20. Change both ends together. Tunnels renegotiate.
- The play cannot read the `default` proposal. Review it by hand.
- If OPNsense rejects a new proposal, the play fails and shows the reason. It changes nothing else.
- The author tested the play against a mock API on a local machine, not on a real OPNsense.

**Manual steps**
1. **OpenVPN.** The OPNsense API has no ECDH curve field. Check VPN > OpenVPN > Instances by hand.
2. **Web GUI cert.** System > Trust > Certificates: generate a cert with `secp384r1` or RSA-3072. Assign it at System > Settings > Administration.
3. **SSH.** Regenerate the host key: `ssh-keygen -t ecdsa -b 521 -f /etc/ssh/ssh_host_ecdsa_key -N ""`
4. **ACME plugin.** If you use `os-acme-client`, set the key type to `EC-384` or `RSA-3072`.

</details>

## Limits

These need manual action:

- **CA-signed TLS certificates.** Submit new CSRs to your CA for P-384 or RSA-3072 before March 2027.
- **User SSH `authorized_keys`.** Ed25519 and P-256 ECDSA *client* keys are deprecated. Users must make new key pairs (`ssh-keygen -t ecdsa -b 521` or `ssh-keygen -t rsa -b 4096`).
- **Let's Encrypt / ACME.** Switch the key type: `certbot ... --key-type EC --elliptic-curve P-384` or `--key-type RSA --rsa-key-size 3072`.
- **Docker container TLS.** Certs inside containers need per-container fixes.
- **Application-layer crypto.** nginx, Apache, and HAProxy cipher strings, and application code that uses P-256 directly.

## References

- [NIST SP 800-131A Rev 3 — Crypto Transitions](https://csrc.nist.gov/projects/crypto-transitions)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/publications/detail/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/publications/detail/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/publications/detail/fips/205/final)
- [The Register — NSA names the crypto algos AI has weakened (2026-12-31)](https://www.theregister.com/security/2026/12/31/nsa-names-the-crypto-algos-ai-has-weakened-ruins-nye-plans-everywhere/5318764)
- [Tom's Hardware — NSA, CISA, and NIST confirm AI discovered weaknesses in public-key cryptography (2026-12-31)](https://www.tomshardware.com/tech-industry/cyber-security/nsa-cisa-and-nist-confirm-ai-discovered-weaknesses-in-public-key-cryptography-us-government-urges-immediate-mitigation-as-chrome-and-firefox-prepare-to-drop-p-256-certificates-by-march-2027)

## License

[MIT](LICENSE)
