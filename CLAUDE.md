# Project notes

Ansible playbooks that audit and fix public-key crypto that NIST SP 800-131A Rev 3 deprecates or disallows. See `README.md` for the threat background, usage, and flags.

## Layout

```
README.md                  threat analysis, flags, usage
ansible.cfg
inventory/hosts            example inventory (placeholders)
group_vars/all/vars.yml    API credential placeholders (no secrets)
tasks/crypto_audit.yml     read-only audit, writes web/data/crypto_audit_report.json
tasks/crypto_mitigate.yml  remediation, opt-in flags per play
scripts/crypto_audit.py     the audit, run on each host by the script module (Python 3.6+)
scripts/harden_legacy.sh   the mitigation for hosts with Python older than 3.9 (POSIX sh)
scripts/render_report.py   JSON report to one self-contained HTML page
scripts/serve_report.py     make serve: static server on IPv4 and IPv6 at once
scripts/audit_pfsense.py    pfSense audit: certs, TLS on the wire, SSH, VPN. Runs on the controller, joins the report as a host. Its audit_ssh and finish functions are shared
scripts/audit_opnsense.py   OPNsense audit: certs, TLS, SSH, IPsec proposals, OpenVPN. Imports audit_pfsense.py for the shared checks
scripts/opnsense_harden_sshd.sh  run from your machine: installs the sshd drop-in on OPNsense (it has an Include line, so no cron). Keep its content in step with templates/10-crypto-hardening.conf.j2
scripts/opnsense_harden_webgui.sh  run from your machine: installs a lighttpd conf.d drop-in on OPNsense that limits the web GUI key exchange groups to X25519. It copies the global ssl-conf-cmd values and cert paths from lighttpd.conf
scripts/pfsense_harden_sshd.sh  runs ON the firewall from cron: keeps sshd_config hardened after pfSense rewrites it
scripts/pfsense_harden_tls.py   limit HAProxy SSL listeners to X25519MLKEM768:X25519 through the API (dry run by default)
scripts/pfsense_harden_webgui.sh  runs ON the firewall from cron: keeps ssl_ecdh_curve in the web GUI nginx config
scripts/refresh_known_hosts.sh  client-side: replace stale host keys in known_hosts (runs piped from curl)
scripts/verify_offers.py     make verify: handshake each host, list deprecated algorithms it still offers
scripts/harden_macos.sh    run on a Mac: rekey, drop-in, and a handshake check (no Ansible)
scripts/make_demo_screenshots.py  builds docs/img/*.png from made-up hosts (never from a real report)
templates/                 sshd drop-in template
requirements.txt           ansible-core pin. make setup installs it into .venv (git-ignored)
Makefile                   short commands (make help); config.mk holds site settings (git-ignored)
```

## Design

- `crypto_audit.yml` has 4 plays: Linux hosts (`scripts/crypto_audit.py` prints JSON between `__CRYPTOJSON__` markers), pfSense over its REST API, OPNsense over its REST API, and a report play on localhost.
- `crypto_mitigate.yml` has 6 plays: SSH (default: remove DSA host keys; opt-in `rekey_host_keys`, `remove_ed25519_host_key`, `deploy_sshd_dropin`), crypto policy, OpenSSL config, self-signed certs, pfSense, OPNsense. The other 5 are opt-in (`apply_crypto_policy`, `update_openssl_config`, `regenerate_self_signed`, `mitigate_pfsense`, `mitigate_opnsense`).
- Severity: `critical` = disallowed now, `high` = disallowed Dec 31 2027, `medium` = deprecated Dec 31 2028. Weak MACs rate medium because the advisory does not name any MAC.
- Plays that run on `localhost` set `become: false`. Otherwise an inventory with `ansible_become=yes` creates the report files as root.
- The sshd drop-in only removes algorithms from the defaults (`KexAlgorithms -a,b`). One leading `-` marks the whole list. Never write `-a,-b`.
- Read-only probe tasks set `check_mode: false` so `--check` still works. `raw` and `shell` tasks are skipped in check mode otherwise.
- The audit runs `scripts/crypto_audit.py` with the `script` module, so a host needs only Python 3.6. Hosts without Python 3 go to `summary.hosts_skipped`; unreachable hosts go to `summary.hosts_unreachable`.
- Ansible modules need Python 3.9 on the host. In the mitigation play, hosts below that run `scripts/harden_legacy.sh` through the `script` module instead, with the same flags. Keep the script and the play in step.
- `ssh-rsa` (SHA-1) is a critical finding and the drop-in always removes it.
- `make harden` holds the full flag set in `HARDEN_FLAGS`. Roll out canary, then fleet, then the host you cannot lose, and run `make verify` after each step. Repeat every flag each run, or the drop-in loses lines.
- The default host pattern is `all`. Use `-e target_hosts='all:!group'` to exclude a group.

## Conventions

- Use `ansible.builtin.*` names. Keep tasks idempotent where you can.
- Write short, plain sentences in docs and commit messages.
- Do not commit `web/` (reports list hostnames) or any vault or secret file.

## Known gaps

- Not automated: CA-signed TLS certs, user `authorized_keys`, ACME key type, Docker container certs, DNSSEC keys, OpenVPN curves on OPNsense (the API has no field), PQC migration.
- The OPNsense play was tested only against a mock API.
- `mitigate_pfsense` uses the pfSense API v2 plural list paths, `encryption[].dhgroup` for phase 1, and the list index `id` for OpenVPN. Tested only against a mock API (and read-only on a real firewall with no tunnels).
- System crypto policies (Fedora): `FUTURE` still allows P-256 and Ed25519. Removing them needs a custom policy module and would break HTTPS to many sites. Not automated.
- The TLS probe (`ok()` in `scripts/audit_pfsense.py`) ignores OpenSSL certificate-verification lines. A self-signed or expired certificate prints `verify error`, and the probe used to read that as a failed handshake and report nothing.
- The audit decides whether a host key counts by asking the running sshd (`ssh-keyscan`), not by the key file alone.
- No `authorized_keys` scanner yet.
- `audit_opnsense.py` ran on a real OPNsense 26.1 with no tunnels. The IPsec and OpenVPN checks ran only against a mock API. An `http://` OPNSENSE_HOST skips the web GUI TLS probe.
- Ideas: cert expiry report, nginx/Apache cipher-string audit, DNSKEY algorithm check.
