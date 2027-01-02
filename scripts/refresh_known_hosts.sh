#!/bin/sh
# Refresh stale SSH host keys in known_hosts after host keys changed.
# Run it on each client (laptop, workstation), not on the servers.
#
# Usage:
#   refresh_known_hosts.sh [-n] [-f] [-d SUFFIX] [HOST ...]
#
#   -n          dry run. Scan the hosts and show what would change. Change nothing.
#   -f          also replace a host whose key of the SAME type changed. Without -f such a host
#               is skipped and listed for review, because a changed key of the same type is
#               what a man-in-the-middle looks like. A key type that the host no longer
#               offers (for example Ed25519 after removal) is not a change of this kind.
#   -d SUFFIX   also refresh every host in known_hosts whose name ends in SUFFIX,
#               for example -d .example.lan. Hashed entries ("|1|...") cannot be read,
#               so name those hosts on the command line.
#   HOST ...    hosts to refresh.
#
# For each host it scans the keys the host offers now. Only if the scan works does
# it remove the old entries and add the new ones. A host that does not answer keeps
# its old entries. The scan trusts what the host presents, the same as answering
# "yes" to the first-connection prompt. The old file is saved as known_hosts.bak-<time>.
#
# Set KNOWN_HOSTS to use another file.
#
# It also runs straight from a download:
#   curl -fsSL <url> | sh -s -- -n -d .example.lan

set -u

KH="${KNOWN_HOSTS:-$HOME/.ssh/known_hosts}"
DRY=0
FORCE=0
SUFFIX=""

while getopts "nfd:" opt; do
  case "$opt" in
    n) DRY=1 ;;
    f) FORCE=1 ;;
    d) SUFFIX=$OPTARG ;;
    *) echo "usage: $0 [-n] [-f] [-d SUFFIX] [HOST ...]" >&2; exit 1 ;;
  esac
done
shift $((OPTIND - 1))

[ -f "$KH" ] || { echo "no such file: $KH" >&2; exit 1; }

HOSTS="$*"
if [ -n "$SUFFIX" ]; then
  FOUND=$(awk -v s="$SUFFIX" '
    { n = split($1, a, ",")
      for (i = 1; i <= n; i++) {
        h = a[i]; sub(/^\[/, "", h); sub(/\]:[0-9]+$/, "", h)
        if (length(h) >= length(s) && substr(h, length(h) - length(s) + 1) == s) print h
      } }' "$KH" | sort -u)
  HOSTS="$HOSTS $FOUND"
  HASHED=$(grep -c '^|1|' "$KH" 2>/dev/null || true)
  [ "${HASHED:-0}" -gt 0 ] && echo "note: $HASHED hashed entries cannot be matched by suffix. Name those hosts on the command line."
fi

HOSTS=$(echo $HOSTS | tr ' ' '\n' | sed '/^$/d' | sort -u)
[ -n "$HOSTS" ] || { echo "no hosts to refresh"; exit 0; }

if [ "$DRY" = "0" ]; then
  BAK="$KH.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p "$KH" "$BAK" && echo "backup: $BAK"
fi

TMP=$(mktemp); EX=$(mktemp); KEYFILE=$(mktemp)
DONE=0; SKIP=0; REVIEW=0
for h in $HOSTS; do
  # </dev/null everywhere: when the script runs as "curl ... | sh", its own text is on stdin.
  ssh-keyscan -T 5 "$h" </dev/null 2>/dev/null | grep -E '^[^#]' > "$TMP"
  if [ ! -s "$TMP" ]; then
    # Some hosts refuse ssh-keyscan but answer a normal handshake. Let ssh record the key.
    rm -f "$KEYFILE"
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$KEYFILE" -o GlobalKnownHostsFile=/dev/null -o HashKnownHosts=no \
        "$h" true </dev/null >/dev/null 2>&1
    [ -f "$KEYFILE" ] && grep -E '^[^#]' "$KEYFILE" > "$TMP"
  fi
  if [ ! -s "$TMP" ]; then
    echo "skip   $h: no keys returned. Old entries kept."
    SKIP=$((SKIP + 1)); continue
  fi
  # A key of the same type that differs from the one on file needs a human to look at it.
  ssh-keygen -F "$h" -f "$KH" 2>/dev/null | awk '!/^#/ {print $2, $3}' > "$EX"
  CHANGED=$(awk 'NR==FNR { e[$1] = $2; next } ($2 in e) && (e[$2] != $3) { print $2 }' "$EX" "$TMP" | tr '\n' ' ')
  if [ -n "$CHANGED" ] && [ "$FORCE" = "0" ]; then
    echo "REVIEW $h: the key of type $CHANGED changed. Not replaced. Check it, then use -f."
    REVIEW=$((REVIEW + 1)); continue
  fi
  TYPES=$(awk '{print $2}' "$TMP" | tr '\n' ' ')
  if [ "$DRY" = "1" ]; then
    echo "would  $h: replace entries with $TYPES"
  else
    ssh-keygen -R "$h" -f "$KH" >/dev/null 2>&1
    cat "$TMP" >> "$KH"
    echo "done   $h: $TYPES"
  fi
  DONE=$((DONE + 1))
done
rm -f "$EX" "$KEYFILE"
rm -f "$TMP" "$KH.old"

echo "$DONE refreshed, $SKIP skipped, $REVIEW to review$([ "$DRY" = "1" ] && echo ' (dry run, nothing changed)')"
