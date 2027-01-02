#!/bin/sh
# Harden the sshd on a pfSense firewall. Meant to run from cron, as root, on the firewall.
#
# pfSense writes /etc/ssh/sshd_config itself. It rewrites the file on every boot and
# every time you save the SSH settings, and the file has no Include line. So this
# script checks the file and fixes it when it has drifted. It does nothing when the
# file is already right. A cron job every 5 minutes keeps it right.
#
# What it sets:
#   KexAlgorithms  curve25519 and the post-quantum hybrids only (no NIST curves, no DH groups)
#   HostKey        RSA and ECDSA P-521. The Ed25519 HostKey line is removed.
#
# It makes an ECDSA P-521 host key if there is none. It does not delete the Ed25519 key file.
# It reloads sshd with SIGHUP, so existing sessions stay up. If the new file does not pass
# "sshd -t", or sshd stops answering, it puts the old file back.
#
# Usage: pfsense_harden_sshd.sh [--check]     --check prints what it would do and changes nothing.
# To undo: remove the cron job, copy /etc/ssh/sshd_config.pre-crypto back, then run
#   /usr/local/sbin/pfSsh.php playback svc restart sshd

set -u

CFG=/etc/ssh/sshd_config
KEX="mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org"
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

[ "$(id -u)" = "0" ] || { echo "ERROR: run as root"; exit 1; }
log() { echo "$*"; [ "$CHECK" = "0" ] && logger -t pfsense_harden_sshd "$*"; }

# 1. A P-521 host key, if there is none.
if [ ! -f /etc/ssh/ssh_host_ecdsa_key ]; then
  if [ "$CHECK" = "1" ]; then echo "WOULD: make an ECDSA P-521 host key"
  else ssh-keygen -q -t ecdsa -b 521 -f /etc/ssh/ssh_host_ecdsa_key -N "" && log "made an ECDSA P-521 host key"; fi
fi

# 2. The config we want, built from the one pfSense wrote.
NEW=$(mktemp)
awk -v kex="$KEX" '
  /^KexAlgorithms[ \t]/ { print "KexAlgorithms " kex; next }
  /^HostKey[ \t].*ed25519/ { next }
  /^HostKey[ \t].*ecdsa/ { have_ecdsa = 1 }
  { print }
  /^HostKey[ \t].*ssh_host_rsa_key/ { rsa_seen = 1 }
  END { }
' "$CFG" > "$NEW"
if ! grep -q '^HostKey[[:space:]].*ecdsa' "$NEW"; then
  # put the ECDSA line right after the RSA HostKey line
  awk '{ print } /^HostKey[ \t].*ssh_host_rsa_key/ { print "HostKey /etc/ssh/ssh_host_ecdsa_key" }' "$NEW" > "$NEW.2" && mv "$NEW.2" "$NEW"
fi
grep -q '^KexAlgorithms ' "$NEW" || echo "KexAlgorithms $KEX" >> "$NEW"

if cmp -s "$NEW" "$CFG"; then
  [ "$CHECK" = "1" ] && echo "OK: sshd_config is already hardened. Nothing to do."
  rm -f "$NEW"; exit 0
fi

if [ "$CHECK" = "1" ]; then
  echo "WOULD: change sshd_config:"; diff "$CFG" "$NEW" | sed 's/^/    /'
  rm -f "$NEW"; exit 0
fi

# 3. Validate, install, reload, test, and roll back on failure.
if ! sshd -t -f "$NEW" 2>/dev/null; then
  log "ERROR: the hardened sshd_config does not pass sshd -t. Not installed."
  rm -f "$NEW"; exit 2
fi
[ -f "$CFG.pre-crypto" ] || cp -p "$CFG" "$CFG.pre-crypto"
cp -p "$CFG" "$CFG.last"
cp "$NEW" "$CFG" && rm -f "$NEW"
PID=$(cat /var/run/sshd.pid 2>/dev/null)
[ -n "$PID" ] && kill -HUP "$PID"
sleep 2
if ssh-keyscan -T 5 127.0.0.1 2>/dev/null | grep -q 'ssh-rsa\|ecdsa'; then
  log "hardened sshd_config and reloaded sshd"
else
  cp -p "$CFG.last" "$CFG"; [ -n "$PID" ] && kill -HUP "$PID"
  log "ERROR: sshd did not answer after the change. Restored the old sshd_config."
  exit 3
fi
exit 0
