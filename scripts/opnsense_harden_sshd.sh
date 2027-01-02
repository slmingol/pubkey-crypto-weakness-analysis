#!/bin/sh
# Harden the sshd of an OPNsense firewall. Run it from your own machine.
#
# OPNsense writes /usr/local/etc/ssh/sshd_config itself, but that file has
# "Include /usr/local/etc/ssh/sshd_config.d/*.conf" as its first setting, and OPNsense
# leaves the folder alone. So one drop-in file is enough. It needs no cron job.
#
# The drop-in removes NIST key exchange (P-256, P-384, P-521, DH groups), SHA-1 and 64-bit
# MACs, ssh-rsa (SHA-1), ECDSA-256 and Ed25519 host key algorithms. It is the same content as
# templates/10-crypto-hardening.conf.j2 with remove_classical_kex and both host key flags on.
# Keep the two in step.
#
# Steps on the firewall: stage the file, run "sshd -t" on a temp copy of the config, install
# the file, reload sshd with SIGHUP, and check that sshd still answers. If it does not, the
# script removes the file and reloads again. Nothing else changes. No host key changes.
#
# Usage:   sh scripts/opnsense_harden_sshd.sh root@FIREWALL [--check]
# Advice:  keep a second SSH session open while you run it.
# Undo:    ssh root@FIREWALL 'rm /usr/local/etc/ssh/sshd_config.d/10-crypto-hardening.conf'  then reload sshd.

set -u
TARGET="${1:-}"
[ -n "$TARGET" ] || { echo "Usage: $0 user@host [--check]"; exit 1; }
CHECK=0; [ "${2:-}" = "--check" ] && CHECK=1

# The firewall login shell is csh, so the script goes to "sh -s" on stdin. The drop-in rides
# inside it as a quoted heredoc, so nothing needs shell quoting.
ssh -o BatchMode=yes -o ControlPath=none "$TARGET" 'sh -s' <<REMOTE_SCRIPT
CHECK=$CHECK
D=/usr/local/etc/ssh/sshd_config.d; F=\$D/10-crypto-hardening.conf
T=\$(mktemp -d); mkdir \$T/d
cat > \$T/new.conf <<'EOF_DROPIN'
# NIST SP 800-131A Rev 3 crypto hardening for OPNsense. Installed by opnsense_harden_sshd.sh.
# Each line removes algorithms from the OpenSSH defaults. Post-quantum hybrids and curve25519 stay.
KexAlgorithms -ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group*
MACs -hmac-sha1,hmac-sha1-etm@openssh.com,hmac-sha1-96,hmac-sha1-96-etm@openssh.com,hmac-md5,hmac-md5-etm@openssh.com,hmac-md5-96,hmac-md5-96-etm@openssh.com,umac-64@openssh.com,umac-64-etm@openssh.com
HostKeyAlgorithms -ssh-rsa,ssh-rsa-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-ed25519,ssh-ed25519-cert-v01@openssh.com
EOF_DROPIN
if [ -f \$F ] && cmp -s \$F \$T/new.conf; then echo "OK: the drop-in is already installed. Nothing to do."; rm -rf \$T; exit 0; fi
cp \$T/new.conf \$T/d/10-crypto-hardening.conf
sed "s#^Include .*#Include \$T/d/*.conf#" /usr/local/etc/ssh/sshd_config > \$T/sshd_config
/usr/local/sbin/sshd -t -f \$T/sshd_config || { echo "REFUSED: sshd -t failed on the new file. Nothing changed."; rm -rf \$T; exit 1; }
if [ "\$CHECK" = "1" ]; then echo "WOULD: install \$F (sshd -t passes on a temp copy)"; rm -rf \$T; exit 0; fi
/usr/local/sbin/sshd -t || { echo "REFUSED: the live sshd config is already broken."; rm -rf \$T; exit 1; }
[ -f \$F ] && cp -p \$F \$T/old.conf
cp \$T/new.conf \$F; chmod 644 \$F
PID=\$(cat /var/run/sshd.pid 2>/dev/null || pgrep -o -f "sshd: /usr/local/sbin/sshd \\[listener\\]")
kill -HUP \$PID; sleep 3
if /usr/local/bin/ssh-keyscan -T 5 127.0.0.1 2>/dev/null | grep -q "ssh-"; then
  echo "APPLIED: installed \$F and reloaded sshd (pid \$PID). sshd answers."; logger -t opnsense_harden_sshd "installed \$F"; rm -rf \$T
else
  if [ -f \$T/old.conf ]; then cp -p \$T/old.conf \$F; else rm -f \$F; fi
  kill -HUP \$PID; echo "ROLLBACK: sshd did not answer. Restored the old state."; rm -rf \$T; exit 2
fi
REMOTE_SCRIPT
