#!/bin/sh
# Limit the TLS key exchange groups of the OPNsense web GUI. Run it from your own machine.
#
# The web GUI is lighttpd. OPNsense generates /usr/local/etc/lighttpd_webgui/lighttpd.conf
# itself, but that file includes conf.d/*.conf, and OPNsense leaves the folder alone. One
# drop-in file is enough. It needs no cron job.
#
# The drop-in sets "Groups" to X25519 for each web GUI socket. The web GUI then refuses
# P-256, P-384 and P-521 for key exchange. A per-socket block overrides the global
# ssl.openssl.ssl-conf-cmd list, so the drop-in repeats the other values of that list
# (protocol minimum and cipher string), and the certificate paths. If a later OPNsense
# release changes them, update the copy here.
#
# It offers X25519 only, and no ML-KEM hybrid, because the OpenSSL in the OPNsense 26.1
# lighttpd does not know that group. An unknown group would stop lighttpd from starting.
#
# Steps on the firewall: run "lighttpd -tt" on a temp copy of the config, install the
# file, restart the web GUI, and check that port 443 still answers. If it does not, the
# script removes the file and restarts the web GUI again. SSH is not touched.
#
# Usage:   sh scripts/opnsense_harden_webgui.sh root@FIREWALL [--check]
# Undo:    ssh root@FIREWALL 'rm /usr/local/etc/lighttpd_webgui/conf.d/10-crypto-hardening.conf; configctl webgui restart'

set -u
TARGET="${1:-}"
[ -n "$TARGET" ] || { echo "Usage: $0 user@host [--check]"; exit 1; }
CHECK=0; [ "${2:-}" = "--check" ] && CHECK=1

# The firewall login shell is csh, so the script goes to "sh -s" on stdin.
ssh -o BatchMode=yes -o ControlPath=none "$TARGET" 'sh -s' <<REMOTE_SCRIPT
CHECK=$CHECK
L=/usr/local/etc/lighttpd_webgui; F=\$L/conf.d/10-crypto-hardening.conf
T=\$(mktemp -d); mkdir \$T/d
cat > \$T/new.conf <<'EOF_DROPIN'
# NIST SP 800-131A Rev 3: web GUI key exchange groups. Installed by opnsense_harden_webgui.sh.
# Repeats the other values of the global ssl.openssl.ssl-conf-cmd list, because a block replaces it.
# lighttpd wants ssl.pemfile and ssl.privkey in the same socket block as any other ssl.* setting.
# Blocks with the same condition merge with the ones in lighttpd.conf, which already set ssl.engine.
\$SERVER["socket"] == "0.0.0.0:443" {
    ssl.privkey = "/usr/local/etc/lighttpd_webgui/key.pem"
    ssl.pemfile = "/usr/local/etc/lighttpd_webgui/cert.pem"
    ssl.openssl.ssl-conf-cmd = (
        "MinProtocol" => "TLSv1.2",
        "Options" => "-ServerPreference",
        "CipherString" => "EECDH+AESGCM:AES256+EECDH:CHACHA20:!SHA1:!SHA256:!SHA384",
        "Groups" => "X25519"
    )
}
\$SERVER["socket"] == "[::]:443" {
    ssl.privkey = "/usr/local/etc/lighttpd_webgui/key.pem"
    ssl.pemfile = "/usr/local/etc/lighttpd_webgui/cert.pem"
    ssl.openssl.ssl-conf-cmd = (
        "MinProtocol" => "TLSv1.2",
        "Options" => "-ServerPreference",
        "CipherString" => "EECDH+AESGCM:AES256+EECDH:CHACHA20:!SHA1:!SHA256:!SHA384",
        "Groups" => "X25519"
    )
}
EOF_DROPIN
if [ -f \$F ] && cmp -s \$F \$T/new.conf; then echo "OK: the drop-in is already installed. Nothing to do."; rm -rf \$T; exit 0; fi
cp \$T/new.conf \$T/d/10-crypto-hardening.conf
sed "s#^include \"\$L/conf.d/\*.conf\"#include \"\$T/d/*.conf\"#" \$L/lighttpd.conf > \$T/lighttpd.conf
grep -q "\$T/d" \$T/lighttpd.conf || { echo "REFUSED: could not find the include line in lighttpd.conf. Nothing changed."; rm -rf \$T; exit 1; }
/usr/local/sbin/lighttpd -tt -f \$T/lighttpd.conf >/dev/null 2>\$T/err || { echo "REFUSED: lighttpd -tt failed on the new file. Nothing changed."; head -3 \$T/err; rm -rf \$T; exit 1; }
if [ "\$CHECK" = "1" ]; then echo "WOULD: install \$F (lighttpd -tt passes on a temp copy)"; rm -rf \$T; exit 0; fi
[ -f \$F ] && cp -p \$F \$T/old.conf
cp \$T/new.conf \$F; chmod 644 \$F
configctl webgui restart >/dev/null 2>&1; sleep 8
if echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null | grep -q "Cipher is"; then
  echo "APPLIED: installed \$F and restarted the web GUI. Port 443 answers."; logger -t opnsense_harden_webgui "installed \$F"; rm -rf \$T
else
  if [ -f \$T/old.conf ]; then cp -p \$T/old.conf \$F; else rm -f \$F; fi
  configctl webgui restart >/dev/null 2>&1; sleep 8
  echo "ROLLBACK: port 443 did not answer. Restored the old state and restarted the web GUI."; rm -rf \$T; exit 2
fi
REMOTE_SCRIPT
