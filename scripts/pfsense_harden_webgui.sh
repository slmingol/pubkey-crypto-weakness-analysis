#!/bin/sh
# Limit the TLS key exchange groups of the pfSense web GUI. Run it on the firewall from cron, as root.
#
# pfSense writes /var/etc/nginx-webConfigurator.conf itself, on every boot and every
# time the web GUI restarts, and it has no hook for extra nginx settings. This script
# adds "ssl_ecdh_curve X25519MLKEM768:X25519;" to the file when it is missing. The web
# GUI then accepts only the post-quantum hybrid and X25519, and no P-256, P-384 or P-521.
#
# It checks the new file with "nginx -t" before it installs it, reloads nginx with SIGHUP
# (open connections finish), tests that the GUI port still answers, and restores the old
# file if it does not. It does nothing when the line is already there.
#
# Usage: pfsense_harden_webgui.sh [--check]     --check prints what it would do and changes nothing.
# To undo: remove the cron job, then run  /etc/rc.restart_webgui  (pfSense rewrites the file).

set -u

CFG=/var/etc/nginx-webConfigurator.conf
PIDF=/var/run/nginx-webConfigurator.pid
CURVES="X25519MLKEM768:X25519"
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

[ "$(id -u)" = "0" ] || { echo "ERROR: run as root"; exit 1; }
log() { echo "$*"; [ "$CHECK" = "0" ] && logger -t pfsense_harden_webgui "$*"; }

[ -f "$CFG" ] || { echo "ERROR: $CFG does not exist. Is the web GUI running?"; exit 1; }

if grep -q "^[[:space:]]*ssl_ecdh_curve" "$CFG"; then
  [ "$CHECK" = "1" ] && echo "OK: the web GUI already has an ssl_ecdh_curve line. Nothing to do."
  exit 0
fi

NEW="$CFG.hardened"
sed "s/^\([[:space:]]*\)ssl_session_tickets[[:space:]]*off;/&\\
\1ssl_ecdh_curve ${CURVES};/" "$CFG" > "$NEW"
if ! grep -q "ssl_ecdh_curve" "$NEW"; then
  log "ERROR: could not find the ssl_session_tickets line to add the curves after. Not changed."
  rm -f "$NEW"; exit 2
fi

if [ "$CHECK" = "1" ]; then
  echo "WOULD: add to $CFG:"; diff "$CFG" "$NEW" | sed 's/^/    /'
  rm -f "$NEW"; exit 0
fi

if ! nginx -t -c "$NEW" >/dev/null 2>&1; then
  log "ERROR: the hardened web GUI config does not pass nginx -t. Not installed."
  rm -f "$NEW"; exit 2
fi

PORT=$(grep -m1 -E '^[[:space:]]*listen[[:space:]]+[0-9]+' "$CFG" | sed -E 's/.*listen[[:space:]]+([0-9]+).*/\1/')
cp -p "$CFG" "$CFG.last"
mv "$NEW" "$CFG"
kill -HUP "$(cat $PIDF)" 2>/dev/null
sleep 2
if [ -n "$PORT" ] && ssl_ok=$(echo | openssl s_client -connect 127.0.0.1:"$PORT" 2>/dev/null | grep -c "Cipher is") && [ "${ssl_ok:-0}" -ge 1 ]; then
  log "added ssl_ecdh_curve $CURVES to the web GUI and reloaded nginx"
else
  cp -p "$CFG.last" "$CFG"; kill -HUP "$(cat $PIDF)" 2>/dev/null
  log "ERROR: the web GUI did not answer after the change. Restored the old config."
  exit 3
fi
exit 0
