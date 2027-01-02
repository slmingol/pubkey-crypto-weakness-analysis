#!/bin/sh
# Harden sshd on a host that has no modern Python. Ansible runs this as root
# through the "script" module, so the host needs only a POSIX shell.
#
# It does what tasks/crypto_mitigate.yml does for other hosts:
#   default              remove DSA host keys (skips a host whose sshd_config names one)
#   --rekey              ECDSA P-256 -> P-521, RSA under 3072 -> RSA-4096
#   --remove-ed25519     remove the Ed25519 host key when a replacement key exists
#   --dropin             add /etc/ssh/sshd_config.d/10-crypto-hardening.conf
#   --p384               with --dropin, also remove ecdh-sha2-nistp384 key exchange
#   --classical-kex      with --dropin, also remove nistp384, nistp521 and diffie-hellman-group* key exchange
#   --check              print what it would do and change nothing
#
# Needs OpenSSH 7.5 or later for the drop-in ("-" prefix in algorithm lists).
# The last line is "CHANGED" when the host changed, so Ansible can report it.

set -u

CHECK=0; REKEY=0; DROPIN=0; RMED=0; P384=0; CLASSICAL=0
for a in "$@"; do
  case "$a" in
    --check) CHECK=1 ;;
    --rekey) REKEY=1 ;;
    --dropin) DROPIN=1 ;;
    --remove-ed25519) RMED=1 ;;
    --p384) P384=1 ;;
    --classical-kex) CLASSICAL=1 ;;
    *) echo "ERROR: unknown option $a"; exit 1 ;;
  esac
done

[ "$(id -u)" = "0" ] || { echo "ERROR: run as root"; exit 1; }

DIR=/etc/ssh
DROPFILE=$DIR/sshd_config.d/10-crypto-hardening.conf
CHANGED=0

say() { echo "$*"; }

# act "what this does" command args...
act() {
  desc=$1; shift
  if [ "$CHECK" = "1" ]; then
    say "WOULD: $desc"
  else
    if "$@"; then say "DONE: $desc"; else say "ERROR: $desc failed"; exit 2; fi
  fi
}

key_bits() { [ -f "$1" ] && ssh-keygen -l -f "$1" 2>/dev/null | awk '{print $1}'; }

ECDSA_BITS=$(key_bits $DIR/ssh_host_ecdsa_key.pub)
RSA_BITS=$(key_bits $DIR/ssh_host_rsa_key.pub)
ED_PRESENT=0; [ -f $DIR/ssh_host_ed25519_key ] && ED_PRESENT=1

# ── DSA host keys: disallowed now ────────────────────────────────────────────
if [ -f $DIR/ssh_host_dsa_key ]; then
  if sshd -T 2>/dev/null | grep -qE '^hostkey .*/ssh_host_dsa_key$'; then
    say "WARN: sshd_config names the DSA host key. Not removed."
  else
    act "remove DSA host keys" rm -f $DIR/ssh_host_dsa_key $DIR/ssh_host_dsa_key.pub
    CHANGED=1
  fi
fi

# ── Rekey (opt-in) ───────────────────────────────────────────────────────────
if [ "$REKEY" = "1" ]; then
  if [ "${ECDSA_BITS:-0}" = "256" ]; then
    act "regenerate the ECDSA host key as P-521" sh -c \
      "rm -f $DIR/ssh_host_ecdsa_key $DIR/ssh_host_ecdsa_key.pub && ssh-keygen -q -t ecdsa -b 521 -f $DIR/ssh_host_ecdsa_key -N ''"
    ECDSA_BITS=521; CHANGED=1
  fi
  if [ -n "${RSA_BITS:-}" ] && [ "$RSA_BITS" -lt 3072 ]; then
    act "regenerate the RSA host key as RSA-4096" sh -c \
      "rm -f $DIR/ssh_host_rsa_key $DIR/ssh_host_rsa_key.pub && ssh-keygen -q -t rsa -b 4096 -f $DIR/ssh_host_rsa_key -N ''"
    RSA_BITS=4096; CHANGED=1
  fi
fi

# ── Ed25519 host key (opt-in) ────────────────────────────────────────────────
ED_GONE=0
if [ "$RMED" = "1" ]; then
  if [ "$ED_PRESENT" = "1" ]; then
    if [ "${ECDSA_BITS:-0}" = "521" ] || { [ -n "${RSA_BITS:-}" ] && [ "$RSA_BITS" -ge 3072 ]; }; then
      act "remove the Ed25519 host key" rm -f $DIR/ssh_host_ed25519_key $DIR/ssh_host_ed25519_key.pub
      # Fedora and RHEL recreate a missing key each time sshd starts.
      if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^sshd-keygen@'; then
        act "mask sshd-keygen@ed25519.service" systemctl mask sshd-keygen@ed25519.service
      fi
      ED_GONE=1; ED_PRESENT=0; CHANGED=1
    else
      say "WARN: Ed25519 host key kept. No P-521 ECDSA or RSA>=3072 host key replaces it."
    fi
  else
    ED_GONE=1
  fi
fi

# ── Leftover HostKey line for the removed Ed25519 key ────────────────────────
# A HostKey line for a missing key makes sshd log "Unable to load host key".
if [ "$RMED" = "1" ] && [ ! -f $DIR/ssh_host_ed25519_key ] && \
   grep -qE '^[[:space:]]*HostKey[[:space:]]+[^#]*ssh_host_ed25519_key' $DIR/sshd_config; then
  if [ "$CHECK" = "1" ]; then
    say "WOULD: comment out the Ed25519 HostKey line in sshd_config"
  else
    cp -p $DIR/sshd_config $DIR/sshd_config.bak.crypto-hostkey
    sed -i 's|^\([[:space:]]*HostKey[[:space:]][^#]*ssh_host_ed25519_key.*\)$|# removed by crypto hardening: \1|' $DIR/sshd_config
    if sshd -t 2>/dev/null; then say "DONE: comment out the Ed25519 HostKey line in sshd_config"; CHANGED=1
    else mv -f $DIR/sshd_config.bak.crypto-hostkey $DIR/sshd_config; say "ERROR: sshd_config did not validate. Restored."; exit 2; fi
  fi
fi

# ── sshd_config drop-in (opt-in) ─────────────────────────────────────────────
if [ "$DROPIN" = "1" ]; then
  OTHER=0
  [ -n "${ECDSA_BITS:-}" ] && [ "$ECDSA_BITS" != "256" ] && OTHER=$((OTHER + 1))
  [ -n "${RSA_BITS:-}" ] && OTHER=$((OTHER + 1))
  [ "$ED_PRESENT" = "1" ] && OTHER=$((OTHER + 1))

  KEX="-ecdh-sha2-nistp256"
  [ "$P384" = "1" ] && KEX="$KEX,ecdh-sha2-nistp384"
  [ "$CLASSICAL" = "1" ] && KEX="-ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group*"
  # ssh-rsa signs with SHA-1 (disallowed now). rsa-sha2-256 and rsa-sha2-512 stay.
  HKA="ssh-rsa,ssh-rsa-cert-v01@openssh.com"
  [ "$OTHER" -gt 0 ] && HKA="$HKA,ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com"
  if [ "$ED_GONE" = "1" ] && [ "$OTHER" -gt 0 ]; then
    HKA="$HKA,ssh-ed25519,ssh-ed25519-cert-v01@openssh.com"
  fi

  NEW=$(mktemp)
  {
    echo "# NIST SP 800-131A Rev 3 crypto hardening. Managed by Ansible."
    echo "# Each line removes algorithms from the OpenSSH defaults."
    echo "KexAlgorithms $KEX"
    echo "MACs -hmac-sha1,hmac-sha1-etm@openssh.com,hmac-sha1-96,hmac-sha1-96-etm@openssh.com,hmac-md5,hmac-md5-etm@openssh.com,hmac-md5-96,hmac-md5-96-etm@openssh.com,umac-64@openssh.com,umac-64-etm@openssh.com"
    [ -n "$HKA" ] && echo "HostKeyAlgorithms -$HKA"
  } > "$NEW"

  # sshd uses the first value it reads, so the Include must come first.
  if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' $DIR/sshd_config; then
    if [ "$CHECK" = "1" ]; then
      say "WOULD: add 'Include /etc/ssh/sshd_config.d/*.conf' at the top of sshd_config"
    else
      cp -p $DIR/sshd_config $DIR/sshd_config.bak.crypto
      { echo "Include /etc/ssh/sshd_config.d/*.conf"; cat $DIR/sshd_config.bak.crypto; } > "$NEW.cfg"
      if sshd -t -f "$NEW.cfg"; then cp "$NEW.cfg" $DIR/sshd_config; say "DONE: add Include line to sshd_config"; CHANGED=1
      else say "ERROR: sshd_config with the Include line does not validate"; rm -f "$NEW" "$NEW.cfg"; exit 2; fi
      rm -f "$NEW.cfg"
    fi
  fi

  if [ -f $DROPFILE ] && cmp -s "$NEW" $DROPFILE; then
    say "OK: drop-in already up to date"
  else
    if [ "$CHECK" = "1" ]; then
      say "WOULD: write $DROPFILE with:"; grep -v '^#' "$NEW" | cut -c1-140 | sed 's/^/        /'
    else
      mkdir -p $DIR/sshd_config.d
      [ -f $DROPFILE ] && cp -p $DROPFILE $DROPFILE.bak.crypto
      cp "$NEW" $DROPFILE && chmod 644 $DROPFILE
      say "DONE: write $DROPFILE"; CHANGED=1
    fi
  fi
  rm -f "$NEW"

  # Check the result. On failure put the old drop-in back and stop before any restart.
  if [ "$CHECK" = "0" ]; then
    rollback() {
      if [ -f $DROPFILE.bak.crypto ]; then mv -f $DROPFILE.bak.crypto $DROPFILE; else rm -f $DROPFILE; fi
      say "ERROR: $1. Drop-in rolled back. sshd not restarted."; exit 2
    }
    sshd -t || rollback "sshd -t failed"
    PATTERN='ecdh-sha2-nistp256|hmac-sha1|umac-64'
    [ "$P384" = "1" ] && PATTERN="$PATTERN|ecdh-sha2-nistp384"
    [ "$CLASSICAL" = "1" ] && PATTERN="$PATTERN|ecdh-sha2-nistp384|ecdh-sha2-nistp521|diffie-hellman-group"
    LEFT=$(sshd -T | grep -iE '^(kexalgorithms|macs) ' | grep -E "$PATTERN")
    LEFT="$LEFT$(sshd -T | grep -i '^hostkeyalgorithms ' | cut -d' ' -f2 | tr ',' '\n' | grep -x 'ssh-rsa')"
    [ -z "$LEFT" ] || rollback "the drop-in did not take effect (sshd -T still lists removed algorithms)"
    sshd -T | grep -i '^kexalgorithms ' | grep -qE 'curve25519-sha256|mlkem|sntrup' || rollback "no curve25519 or post-quantum key exchange would remain"
    say "OK: sshd -T shows the removed algorithms are gone"
  fi
fi

# ── Restart sshd once, if anything changed ───────────────────────────────────
if [ "$CHANGED" = "1" ] && [ "$CHECK" = "0" ]; then
  sshd -t || { say "ERROR: sshd -t failed. Not restarting."; exit 2; }
  if systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null; then say "DONE: restarted sshd"
  else say "ERROR: could not restart sshd"; exit 2; fi
fi

[ "$CHANGED" = "1" ] && [ "$CHECK" = "0" ] && echo "CHANGED"
exit 0
