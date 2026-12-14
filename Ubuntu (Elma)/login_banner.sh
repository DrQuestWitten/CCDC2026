#!/usr/bin/env bash
###############################################################################
# login_banner.sh
#
#   SSH (before password prompt)  -> Banner /etc/issue.net
#   Console / Proxmox login       -> /etc/issue
#   After a successful login      -> /etc/motd
#   SMTP  (port 25/587)           -> one-line greeting (protocol allows 1 line)
#   IMAP / POP3 (143/993/110/995) -> one-line greeting
#   Roundcube login page          -> red banner injected by Apache (optional)
#
# USAGE:   sudo bash login_banner.sh
# OPTIONS: BANNER_WEB=no      skip the Roundcube page banner
#          RC_PATH=/roundcube URL path where Roundcube lives (default /roundcube)
# UNDO:    sudo bash login_banner.sh --remove
###############################################################################
set -u
umask 022
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }

BANNER_WEB="${BANNER_WEB:-yes}"
RC_PATH="${RC_PATH:-/roundcube}"
BK="/root/banner_backup_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BK"

G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'
ok()   { echo "${G}[ OK ]${N} $*"; }
warn() { echo "${Y}[WARN]${N} $*"; }
bad()  { echo "${R}[FAIL]${N} $*"; }
bak()  { [ -e "$1" ] && cp -a --parents "$1" "$BK/" 2>/dev/null; return 0; }
svc()  { systemctl list-unit-files "$1.service" 2>/dev/null | grep -q "^$1.service"; }

SHORT="AUTHORIZED USE ONLY. All activity is monitored and recorded. Unauthorized use will be investigated and may result in criminal prosecution."

# ------------------------------ UNDO ------------------------------------------
if [ "${1:-}" = "--remove" ]; then
  rm -f /etc/ssh/sshd_config.d/01-banner.conf /etc/dovecot/conf.d/99-login-banner.conf
  rm -f /etc/apache2/conf-available/login-banner.conf
  command -v a2disconf >/dev/null && a2disconf login-banner >/dev/null 2>&1
  : > /etc/motd
  command -v postconf >/dev/null && postconf -e 'smtpd_banner = $myhostname ESMTP $mail_name (Ubuntu)'
  sshd -t 2>/dev/null && systemctl reload ssh
  svc dovecot && systemctl reload dovecot
  svc postfix && systemctl reload postfix
  svc apache2 && apache2ctl configtest >/dev/null 2>&1 && systemctl reload apache2
  echo "Banner removed (SSH/Dovecot/Postfix/Apache). /etc/issue and /etc/issue.net keep the banner text; restore from your backup if wanted."
  exit 0
fi

# --------------------------- THE BANNER TEXT ----------------------------------
# Quoted heredoc = nothing inside is expanded.
read -r -d '' BANNER <<'EOF'
*************************************************************************************
ATTENTION
*************************************************************************************
By utilizing this system, you acknowledge and consent to the following:
 
Usage of this system is restricted to authorized personnel only. Any and all unauthorized usage of this system will be investigated and may result in disciplinary action, termination, civil penalties and/or criminal prosecution under applicable federal and state law.
 
All communications and data transiting, traveling to or from, or stored on this system will be monitored. You consent to the unrestricted monitoring, interception, recording, and searching of all communications and data transiting, traveling to or from, or stored on this system at any time and for any purpose by the company and any person or entity, including government entities, authorized by the company. You also consent to the unrestricted disclosure of all communications and data transiting, traveling to or from, or stored on this system at any time and for any purpose to any person or entity, including government entities, authorized by the company. You are acknowledging that you have no reasonable expectation of privacy regarding your use of this system. These acknowledgments and consents cover all use of the system, including work-related use and personal use without exception.
*************************************************************************************
EOF

# --------------------- 1. banner files (console, SSH, MOTD) -------------------
for f in /etc/issue /etc/issue.net /etc/motd; do
  bak "$f"
  printf '%s\n' "$BANNER" > "$f"
  chmod 644 "$f"
done
ok "Banner written to /etc/issue (console), /etc/issue.net (SSH), /etc/motd (after login)"

# ----------------------------- 2. SSH -----------------------------------------
if [ -x /usr/sbin/sshd ]; then
  mkdir -p /etc/ssh/sshd_config.d
  echo "Banner /etc/issue.net" > /etc/ssh/sshd_config.d/01-banner.conf
  if sshd -t 2>/dev/null; then
    systemctl reload ssh 2>/dev/null || systemctl restart ssh
    b=$(sshd -T 2>/dev/null | grep -i '^banner ')
    ok "SSH pre-login banner active ($b)"
  else
    rm -f /etc/ssh/sshd_config.d/01-banner.conf
    bad "sshd -t failed, SSH banner config removed (SSH untouched)"
  fi
else
  warn "OpenSSH server not installed"
fi

# ----------------------------- 3. Postfix (SMTP) ------------------------------
if command -v postconf >/dev/null; then
  bak /etc/postfix/main.cf
  postconf -e "smtpd_banner = \$myhostname ESMTP $SHORT"
  if postfix check 2>/dev/null; then
    systemctl reload postfix && ok "SMTP greeting updated (single line; the protocol allows only one)"
  else
    bad "postfix check failed, restoring main.cf"; cp -a "$BK/etc/postfix/main.cf" /etc/postfix/main.cf 2>/dev/null
  fi
else
  warn "Postfix not installed, skipping SMTP banner"
fi

# ----------------------------- 4. Dovecot (IMAP/POP3) -------------------------
if command -v doveconf >/dev/null; then
  echo "login_greeting = $SHORT" > /etc/dovecot/conf.d/99-login-banner.conf
  if doveconf -n >/dev/null 2>&1; then
    systemctl reload dovecot && ok "IMAP/POP3 greeting updated"
  else
    rm -f /etc/dovecot/conf.d/99-login-banner.conf
    bad "doveconf reported an error, Dovecot banner config removed"
  fi
else
  warn "Dovecot not installed, skipping IMAP/POP3 banner"
fi

# ----------------------------- 5. Roundcube web login -------------------------
if [ "$BANNER_WEB" = "yes" ] && [ -d /etc/apache2 ]; then
  a2enmod substitute filter >/dev/null 2>&1
  cat > /etc/apache2/conf-available/login-banner.conf <<EOF
# Injects the warning banner at the top of every HTML page under $RC_PATH
<Location "$RC_PATH">
    AddOutputFilterByType SUBSTITUTE text/html
    Substitute "s|(<body[^>]*>)|\$1<div style='background:#b00020;color:#fff;font:bold 12px/1.4 monospace;padding:8px 12px;text-align:center;'>ATTENTION: $SHORT By using this system you consent to monitoring, interception, recording and disclosure of all communications and data, and you have no reasonable expectation of privacy.</div>|i"
</Location>
EOF
  a2enconf login-banner >/dev/null 2>&1
  if apache2ctl configtest >/dev/null 2>&1; then
    systemctl reload apache2 && ok "Roundcube login page banner enabled at $RC_PATH"
    if command -v curl >/dev/null; then
      curl -s --max-time 5 "http://127.0.0.1$RC_PATH/" | grep -q "AUTHORIZED USE ONLY" \
        && ok "Verified: banner appears on the Roundcube page" \
        || warn "Could not see the banner on $RC_PATH/ - check the Roundcube URL path (RC_PATH=...) and open it in a browser"
    fi
  else
    a2disconf login-banner >/dev/null 2>&1; rm -f /etc/apache2/conf-available/login-banner.conf
    bad "Apache config test failed, web banner removed (Apache untouched)"
  fi
else
  warn "Skipping Roundcube web banner"
fi

# ----------------------------- 6. verify --------------------------------------
echo
echo "---- Quick verification ----"
grab() { timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1; head -n1 <&3" 2>/dev/null; }
for p in 25 143 110; do echo "port $p greeting: $(grab $p)"; done
echo
echo "SSH pre-login banner test (first lines):"
timeout 6 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
    -o PreferredAuthentications=none -o LogLevel=INFO nobody@127.0.0.1 2>&1 | head -4
echo
echo "Backups of changed files: $BK"
echo "Remove everything later with: sudo bash $0 --remove"
