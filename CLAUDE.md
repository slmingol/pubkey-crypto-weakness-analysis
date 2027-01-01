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
scripts/render_report.py   JSON report to one self-contained HTML page
```

## Design

- `crypto_audit.yml` has 3 plays: Linux hosts (an embedded Python script prints JSON between `__CRYPTOJSON__` markers), pfSense over its REST API, and a report play on localhost.
- `crypto_mitigate.yml` has 6 plays: SSH hardening (always runs), crypto policy, OpenSSL config, self-signed certs, pfSense, OPNsense. The last 5 are opt-in (`apply_crypto_policy`, `update_openssl_config`, `regenerate_self_signed`, `mitigate_pfsense`, `mitigate_opnsense`).
- Severity: `critical` = disallowed now, `high` = disallowed Dec 31 2027, `medium` = deprecated Dec 31 2028. Weak MACs rate medium because the advisory does not name any MAC.
- Plays that run on `localhost` set `become: false`. Otherwise an inventory with `ansible_become=yes` creates the report files as root.
- Hosts with Python older than 3.9 are skipped and listed under `summary.hosts_skipped`.
- The default host pattern is `all`. Use `-e target_hosts='all:!group'` to exclude a group.

## Conventions

- Use `ansible.builtin.*` names. Keep tasks idempotent where you can.
- Write short, plain sentences in docs and commit messages.
- Do not commit `web/` (reports list hostnames) or any vault or secret file.

## Known gaps

- Not automated: CA-signed TLS certs, user `authorized_keys`, ACME key type, Docker container certs, DNSSEC keys, OpenVPN curves on OPNsense (the API has no field), PQC migration.
- The OPNsense play was tested only against a mock API.
- No OPNsense audit play yet. No `authorized_keys` scanner yet.
- Ideas: cert expiry report, nginx/Apache cipher-string audit, DNSKEY algorithm check.
