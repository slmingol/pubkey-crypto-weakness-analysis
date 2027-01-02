#!/bin/sh
# Harden sshd on a Mac. Run it on the Mac itself: sudo sh harden_macos.sh
#
# It does what the playbook does on Linux, for a Mac that Ansible cannot manage
# (no root over SSH, not in the inventory):
#   - replaces a P-256 ECDSA host key with P-521, and an RSA key under 3072 bits with RSA-4096
#   - removes the DSA and Ed25519 host keys
#   - writes /etc/ssh/sshd_config.d/10-crypto-hardening.conf
#   - checks the result with a handshake to 127.0.0.1
#
# Options:
#   --check          print what it would do. Changes nothing. Needs no root.
#   --keep-nist-kex  keep ecdh-sha2-nistp384, ecdh-sha2-nistp521 and the DH groups.
#                    Use it if a client can only do NIST or DH key exchange.
#
# macOS starts sshd for each connection, so nothing needs a restart. macOS also
# recreates a missing Ed25519 key file on the next connection. The drop-in pins
# HostKey to the ECDSA and RSA keys and removes the Ed25519 algorithm, so sshd never
# offers the recreated key. Host keys change, so clients need a known_hosts refresh
# (scripts/refresh_known_hosts.sh).

set -u

CHECK=0; KEEPNIST=0
for a in "$@"; do
  case "$a" in
    --check) CHECK=1 ;;
    --keep-nist-kex) KEEPNIST=1 ;;
    *) echo "ERROR: unknown option $a"; exit 1 ;;
  esac
done

[ "$(uname -s)" = "Darwin" ] || { echo "ERROR: this script is for macOS. Use scripts/harden_legacy.sh on Linux."; exit 1; }
if [ "$CHECK" = "0" ] && [ "$(id -u)" != "0" ]; then echo "ERROR: run with sudo (or use --check)"; exit 1; fi

DIR=/etc/ssh
DROP=$DIR/sshd_config.d/10-crypto-hardening.conf
CHANGED=0
say() { echo "$*"; }

bits() { [ -f "$1" ] && ssh-keygen -l -f "$1" 2>/dev/null | awk '{print $1}'; }

# ── host keys ────────────────────────────────────────────────────────────────
for f in ssh_host_dsa_key ssh_host_ed25519_key; do
  if [ -f "$DIR/$f" ]; then
    if [ "$CHECK" = "1" ]; then say "WOULD: remove $DIR/$f"; else rm -f "$DIR/$f" "$DIR/$f.pub"; say "DONE: removed $DIR/$f"; fi
    CHANGED=1
  fi
done

ECDSA=$(bits $DIR/ssh_host_ecdsa_key.pub)
RSA=$(bits $DIR/ssh_host_rsa_key.pub)
if [ "${ECDSA:-0}" = "256" ] || [ -z "${ECDSA:-}" ]; then
  if [ "$CHECK" = "1" ]; then say "WOULD: make an ECDSA P-521 host key"
  else rm -f $DIR/ssh_host_ecdsa_key $DIR/ssh_host_ecdsa_key.pub; ssh-keygen -q -t ecdsa -b 521 -f $DIR/ssh_host_ecdsa_key -N ""; say "DONE: made an ECDSA P-521 host key"; fi
  CHANGED=1
fi
if [ -z "${RSA:-}" ] || [ "${RSA:-0}" -lt 3072 ]; then
  if [ "$CHECK" = "1" ]; then say "WOULD: make an RSA-4096 host key"
  else rm -f $DIR/ssh_host_rsa_key $DIR/ssh_host_rsa_key.pub; ssh-keygen -q -t rsa -b 4096 -f $DIR/ssh_host_rsa_key -N ""; say "DONE: made an RSA-4096 host key"; fi
  CHANGED=1
fi

# ── drop-in ──────────────────────────────────────────────────────────────────
KEX="-ecdh-sha2-nistp256"
[ "$KEEPNIST" = "0" ] && KEX="$KEX,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group*"
NEW=$(mktemp)
{
  echo "# NIST SP 800-131A Rev 3 crypto hardening. Managed by harden_macos.sh."
  echo "HostKey $DIR/ssh_host_ecdsa_key"
  echo "HostKey $DIR/ssh_host_rsa_key"
  echo "HostKeyAlgorithms -ssh-rsa,ssh-rsa-cert-v01@openssh.com,ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com"
  echo "KexAlgorithms $KEX"
  echo "MACs -hmac-sha1,hmac-sha1-etm@openssh.com,hmac-sha1-96,hmac-sha1-96-etm@openssh.com,hmac-md5,hmac-md5-etm@openssh.com,hmac-md5-96,hmac-md5-96-etm@openssh.com,umac-64@openssh.com,umac-64-etm@openssh.com"
} > "$NEW"

if [ -f $DROP ] && cmp -s "$NEW" $DROP; then
  say "OK: drop-in already up to date"
elif [ "$CHECK" = "1" ]; then
  say "WOULD: write $DROP with:"; grep -v '^#' "$NEW" | cut -c1-140 | sed 's/^/        /'
  CHANGED=1
else
  mkdir -p $DIR/sshd_config.d
  [ -f $DROP ] && cp -p $DROP $DROP.bak.crypto
  cp "$NEW" $DROP && chmod 644 $DROP
  say "DONE: wrote $DROP"; CHANGED=1
fi
rm -f "$NEW"

grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' $DIR/sshd_config 2>/dev/null || \
  say "WARN: $DIR/sshd_config has no Include line for sshd_config.d. The drop-in has no effect until you add one."

# ── check: what does sshd offer now? (no root needed) ────────────────────────
if [ "$CHECK" = "0" ]; then
  sleep 1
  OUT=$(ssh -vv -F /dev/null -o ControlPath=none -o BatchMode=yes -o ConnectTimeout=5 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null 127.0.0.1 true 2>&1 </dev/null)
  PROP=$(echo "$OUT" | grep -A14 'peer server KEXINIT proposal')
  BAD=$(echo "$PROP" | grep -E 'KEX algorithms|host key algorithms|MACs ctos' | sed 's/^debug2: [^:]*: //' | tr ',' '\n' | \
        grep -E '^(ecdh-sha2-nistp256|ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|hmac-sha1|umac-64)' | sort -u | tr '\n' ' ')
  if [ -z "$PROP" ]; then say "WARN: could not read the handshake. Is Remote Login on? (System Settings > General > Sharing)"
  elif [ -n "$BAD" ]; then say "ERROR: sshd still offers: $BAD"; exit 2
  else say "OK: sshd offers none of the deprecated algorithms"; fi
fi

[ "$CHANGED" = "1" ] && [ "$CHECK" = "0" ] && say "Host keys changed. Refresh known_hosts on your clients."
exit 0
