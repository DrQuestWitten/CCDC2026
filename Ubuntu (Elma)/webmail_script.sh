#!/usr/bin/env bash
###############################################################################
# harden_webmail.sh  -  CCDC hardening & monitoring script
# Target : Ubuntu 24.04 webmail server (Postfix, Dovecot, Roundcube, Apache,
#          MariaDB, OpenSSH, UFW)
# Scored : SMTP, IMAP, POP3, Roundcube, SSH, ping
#
# USAGE (as root):
#   sudo bash harden_webmail.sh
#
# OPTIONS (set as environment variables, all optional):
#   TRUSTED_CIDR="10.0.0.0/24"   SSH allowed ONLY from these networks
#                                (comma separated). Empty = SSH from anywhere,
#                                rate limited.
#   SSH_PASSWORD_AUTH=yes|no     default yes  (scorer probably uses password)
#   SSH_PUBKEY_AUTH=yes|no       default no
#   EGRESS_DROP=yes|no           default yes  (default-deny outbound)
#   IMMUTABLE_AUDIT=yes|no       default no   (yes = audit rules locked until reboot)
#   HARDEN_TMP=yes|no            default yes  (noexec,nosuid,nodev on /tmp etc.)
#   CHANGE_PASSWORDS=yes|no      default yes  (asks; blank answer = skip user)
#   WIPE_AUTH_KEYS=yes|no        default yes  (empties every authorized_keys)
#   REMOVE_BLOAT=yes|no          default yes
#   RUN_ROOTKIT_SCAN=yes|no      default yes
#   MAIL_USER=mailuser           the mail account
#   SKIP_STEPS="6 7"             step numbers to skip (0-8)
#
# EXAMPLE:
#   sudo TRUSTED_CIDR="10.0.0.0/24" IMMUTABLE_AUDIT=no bash harden_webmail.sh
#
# Everything is logged to /root/hardening_<timestamp>/ (reports, backups, log).
# Read FINDINGS.txt there afterwards: those are things to investigate.
###############################################################################
set -u
umask 022
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ------------------------------ CONFIG ---------------------------------------
TRUSTED_CIDR="${TRUSTED_CIDR:-}"
SSH_PASSWORD_AUTH="${SSH_PASSWORD_AUTH:-yes}"
SSH_PUBKEY_AUTH="${SSH_PUBKEY_AUTH:-no}"
EGRESS_DROP="${EGRESS_DROP:-yes}"
IMMUTABLE_AUDIT="${IMMUTABLE_AUDIT:-no}"
HARDEN_TMP="${HARDEN_TMP:-yes}"
CHANGE_PASSWORDS="${CHANGE_PASSWORDS:-yes}"
WIPE_AUTH_KEYS="${WIPE_AUTH_KEYS:-yes}"
REMOVE_BLOAT="${REMOVE_BLOAT:-yes}"
RUN_ROOTKIT_SCAN="${RUN_ROOTKIT_SCAN:-yes}"
MAIL_USER="${MAIL_USER:-mailuser}"
SKIP_STEPS="${SKIP_STEPS:-}"

# Ports that are expected to listen on non-loopback addresses
EXPECTED_PORTS="22 25 587 465 110 995 143 993 80 443 53 68 123 323 5355"

# Packages whose files we verify
INTEGRITY_PKGS="postfix dovecot-core dovecot-imapd dovecot-pop3d roundcube roundcube-core roundcube-mysql roundcube-plugins"

# ------------------------------ HELPERS --------------------------------------
if [ -t 1 ]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_B=$'\e[36m'; C_0=$'\e[0m'
else
  C_R=""; C_G=""; C_Y=""; C_B=""; C_0=""
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo bash $0"; exit 1
fi

TS=$(date +%Y%m%d_%H%M%S)
REPORT="/root/hardening_$TS"
BK="$REPORT/backup"
LOG="$REPORT/run.log"
FIND="$REPORT/FINDINGS.txt"
mkdir -p "$REPORT" "$BK"; chmod 700 "$REPORT"
: > "$LOG"; : > "$FIND"

sec()  { printf '\n%s===== %s =====%s\n' "$C_B" "$*" "$C_0" | tee -a "$LOG"; }
ok()   { printf '%s[ OK ]%s %s\n' "$C_G" "$C_0" "$*" | tee -a "$LOG"; }
info() { printf '[INFO] %s\n' "$*" | tee -a "$LOG"; }
warn() { printf '%s[WARN]%s %s\n' "$C_Y" "$C_0" "$*" | tee -a "$LOG"; }
bad()  { printf '%s[FIND]%s %s\n' "$C_R" "$C_0" "$*" | tee -a "$LOG"; echo "$*" >> "$FIND"; }

have_pkg()    { dpkg -s "$1" >/dev/null 2>&1; }
apt_install() { apt-get install -y -qq "$@" >>"$LOG" 2>&1 || warn "apt install failed (no internet?): $*"; }
skip_step()   { case " $SKIP_STEPS " in *" $1 "*) return 0;; esac; return 1; }
bak()         { [ -e "$1" ] && cp -a --parents "$1" "$BK/" 2>/dev/null; return 0; }
svc_exists()  { systemctl list-unit-files "$1.service" 2>/dev/null | grep -q "^$1.service"; }

# setperm MODE OWNER:GROUP PATH   (silently skips missing files / groups)
setperm() {
  local m="$1" o="$2" p="$3"
  [ -e "$p" ] || return 0
  getent group "${o#*:}" >/dev/null 2>&1 || return 0
  local cur; cur=$(stat -c '%a %U:%G' "$p")
  if [ "$cur" != "$m $o" ]; then
    chown "$o" "$p" 2>>"$LOG"; chmod "$m" "$p" 2>>"$LOG"
    ok "permissions fixed: $p  ($cur -> $m $o)"
  fi
}

###############################################################################
# STEP 0  Pre-flight: backup + baseline
###############################################################################
step_0() {
  sec "0. Pre-flight: backup and baseline"
  . /etc/os-release 2>/dev/null
  info "OS: ${PRETTY_NAME:-unknown}   Host: $(hostname)   Report dir: $REPORT"
  [ "${ID:-}" = "ubuntu" ] || warn "This script is written for Ubuntu; continuing anyway."

  tar czf "$BK/etc_full_backup.tar.gz" /etc 2>/dev/null && ok "Backed up /etc -> $BK/etc_full_backup.tar.gz"

  ps aux                         > "$REPORT/baseline_ps.txt"
  ss -tulpn                      > "$REPORT/baseline_ports.txt" 2>&1
  cp /etc/passwd                   "$REPORT/baseline_passwd.txt"
  cp /etc/group                    "$REPORT/baseline_group.txt"
  lsmod                          > "$REPORT/baseline_lsmod.txt"
  find / -xdev -perm -4000 -type f 2>/dev/null | sort > "$REPORT/baseline_suid.txt"
  systemctl list-unit-files --state=enabled > "$REPORT/baseline_enabled_units.txt" 2>&1
  ufw status verbose             > "$REPORT/baseline_ufw.txt" 2>&1
  ok "Baselines saved (ps, ports, passwd, modules, SUID, units, ufw)"
}

###############################################################################
# STEP 1  OS hardening & integrity baseline
###############################################################################
step_1() {
  sec "1. OS hardening & integrity baseline"

  # ---- 1.1 mount options on temp dirs -------------------------------------
  find /tmp /var/tmp /dev/shm -type f -ls > "$REPORT/tmp_files_before_hardening.txt" 2>/dev/null
  if [ -s "$REPORT/tmp_files_before_hardening.txt" ]; then
    warn "Files exist in /tmp, /var/tmp or /dev/shm - review $REPORT/tmp_files_before_hardening.txt"
  fi
  if [ "$HARDEN_TMP" = "yes" ]; then
    bak /etc/fstab
    fstab_set() { sed -i -E "\|^[^#]*[[:space:]]$1[[:space:]]|d" /etc/fstab; echo "$2" >> /etc/fstab; }
    fstab_set /dev/shm "tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0"
    fstab_set /tmp     "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime,size=1G,mode=1777 0 0"
    fstab_set /var/tmp "/tmp /var/tmp none rw,nosuid,nodev,noexec,bind 0 0"
    systemctl daemon-reload
    if mountpoint -q /dev/shm; then mount -o remount /dev/shm 2>>"$LOG"; else mount /dev/shm 2>>"$LOG"; fi
    if mountpoint -q /tmp;     then mount -o remount /tmp 2>>"$LOG";     else mount /tmp 2>>"$LOG"; fi
    if mountpoint -q /var/tmp; then mount -o remount,bind /var/tmp 2>>"$LOG"; else mount /var/tmp 2>>"$LOG"; fi
    for mp in /tmp /var/tmp /dev/shm; do
      o=$(findmnt -no OPTIONS "$mp" 2>/dev/null)
      if echo "$o" | grep -q noexec && echo "$o" | grep -q nosuid && echo "$o" | grep -q nodev; then
        ok "$mp mounted with noexec,nosuid,nodev"
      else
        warn "$mp is missing some of noexec/nosuid/nodev (options: ${o:-not mounted})"
      fi
    done
    info "If a package install ever fails because of noexec /tmp: sudo mount -o remount,exec /tmp"
  else
    info "HARDEN_TMP=no, skipping mount options"
  fi

  # ---- 1.2 system binaries -------------------------------------------------
  for d in /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin; do
    [ -e "$d" ] || continue
    r=$(readlink -f "$d"); setperm 755 root:root "$r"
  done
  gw=$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f \( -perm -g+w -o -perm -o+w \) 2>/dev/null)
  if [ -n "$gw" ]; then
    bad "Group/world-writable system binaries (fixed with chmod go-w): $(echo "$gw" | tr '\n' ' ')"
    echo "$gw" | xargs -r chmod go-w
  else
    ok "No group/world-writable system binaries"
  fi
  nr=$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f ! -user root 2>/dev/null)
  [ -n "$nr" ] && bad "System binaries NOT owned by root (investigate): $(echo "$nr" | tr '\n' ' ')"

  # ---- 1.3 critical config permissions -------------------------------------
  setperm 644 root:root   /etc/passwd
  setperm 644 root:root   /etc/group
  setperm 640 root:shadow /etc/shadow
  setperm 640 root:shadow /etc/gshadow
  setperm 440 root:root   /etc/sudoers
  setperm 750 root:root   /etc/sudoers.d
  for f in /etc/sudoers.d/*; do [ -f "$f" ] && setperm 440 root:root "$f"; done
  setperm 644 root:root   /etc/ssh/sshd_config
  for f in /etc/ssh/ssh_host_*_key;     do [ -f "$f" ] && setperm 600 root:root "$f"; done
  for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && setperm 644 root:root "$f"; done
  setperm 644 root:root   /etc/postfix/main.cf
  setperm 644 root:root   /etc/postfix/master.cf
  setperm 600 root:root   /etc/postfix/sasl_passwd
  setperm 644 root:root   /etc/dovecot/dovecot.conf
  setperm 600 root:root   /etc/dovecot/dovecot-sql.conf.ext
  setperm 640 root:www-data /etc/roundcube/config.inc.php
  setperm 640 root:www-data /etc/roundcube/debian-db.php
  setperm 600 root:root   /etc/mysql/debian.cnf
  setperm 644 root:root   /etc/mysql/my.cnf
  setperm 644 root:root   /etc/apache2/apache2.conf
  setperm 640 root:root   /etc/ufw/user.rules
  setperm 640 root:root   /etc/ufw/user6.rules
  setperm 640 root:root   /etc/audit/auditd.conf
  setperm 644 root:root   /etc/crontab
  setperm 644 root:root   /etc/fstab
  setperm 644 root:root   /etc/hosts
  for f in /etc/netplan/*.yaml; do [ -f "$f" ] && setperm 600 root:root "$f"; done
  setperm 1777 root:root  /tmp
  setperm 1777 root:root  /var/tmp
  if id "$MAIL_USER" >/dev/null 2>&1; then
    h=$(getent passwd "$MAIL_USER" | cut -d: -f6)
    [ -d "$h" ]         && chmod 750 "$h"
    [ -d "$h/Maildir" ] && chmod 700 "$h/Maildir"
  fi
  # Anything world-writable in /etc is wrong
  ww=$(find /etc -xdev -type f -perm -0002 2>/dev/null)
  [ -n "$ww" ] && { bad "World-writable files in /etc (fixed): $(echo "$ww" | tr '\n' ' ')"; echo "$ww" | xargs -r chmod o-w; }

  # ---- 1.4 /dev must contain no regular files ------------------------------
  devf=$(find /dev -type f 2>/dev/null)
  devh=$(find /dev -name ".*" 2>/dev/null | grep -v -E '^/dev/\.(udev|lxc|lxd-mounts|mdadm|initramfs|blkid)' )
  if [ -n "$devf" ] || [ -n "$devh" ]; then
    bad "Regular/hidden files in /dev (should be none): $(echo "$devf $devh" | tr '\n' ' ')"
  else
    ok "/dev contains no regular or hidden files"
  fi

  # ---- 1.5 package integrity ------------------------------------------------
  apt_install debsums
  pk=""; for p in $INTEGRITY_PKGS; do have_pkg "$p" && pk="$pk $p"; done
  if [ -n "$pk" ]; then
    # shellcheck disable=SC2086
    dpkg -V $pk > "$REPORT/dpkg_verify_key_pkgs.txt" 2>&1
    # lines flagged ' c ' are config files you are EXPECTED to have edited
    nonconf=$(grep -vE '^\S+\s+c\s' "$REPORT/dpkg_verify_key_pkgs.txt")
    if [ -n "$nonconf" ]; then
      bad "Modified NON-config files in Postfix/Dovecot/Roundcube packages: $(echo "$nonconf" | tr '\n' ' ')"
      info "Fix by reinstalling: apt-get install --reinstall <package>"
    else
      ok "Postfix / Dovecot / Roundcube package files verify clean"
    fi
  else
    warn "None of the mail packages are installed yet - skipping package check"
  fi
  if command -v debsums >/dev/null; then
    debsums -c > "$REPORT/debsums_all_changed.txt" 2>&1
    n=$(wc -l < "$REPORT/debsums_all_changed.txt")
    if [ "$n" -gt 0 ]; then bad "debsums: $n changed package files system-wide (see $REPORT/debsums_all_changed.txt)"
    else ok "debsums: all installed package files unmodified"; fi
  fi

  # ---- kernel modules --------------------------------------------------------
  lsmod > "$REPORT/lsmod_now.txt"
  a=$(lsmod | tail -n +2 | wc -l); b=$(wc -l < /proc/modules)
  [ "$a" != "$b" ] && bad "lsmod ($a) and /proc/modules ($b) disagree - possible hidden kernel module"
  ok "Loaded kernel modules saved to $REPORT/lsmod_now.txt (compare against baseline_lsmod.txt)"
}

###############################################################################
# STEP 2  Process hygiene & malicious artifact detection (report only)
###############################################################################
step_2() {
  sec "2. Process hygiene & malicious artifact detection"

  # 2.1 deleted-but-running executables
  del=$(ls -l /proc/[0-9]*/exe 2>/dev/null | grep deleted)
  if [ -n "$del" ]; then
    bad "Processes running from DELETED executables: $(echo "$del" | tr '\n' ';')"
    info "Investigate: ls -l /proc/PID/exe ; cp /proc/PID/exe /root/evidence_PID.bin ; kill -9 PID"
  else ok "No deleted-but-running executables"; fi

  # 2.2 processes from writable paths
  wp=$(ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E "/tmp|/var/tmp|/dev/shm|/home|/run/user")
  [ -n "$wp" ] && bad "Processes running from writable paths: $(echo "$wp" | tr '\n' ';')" || ok "No processes run from /tmp, /var/tmp, /dev/shm, /home"
  ex=$(find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null)
  [ -n "$ex" ] && bad "Executable files in temp dirs: $(echo "$ex" | tr '\n' ' ')"

  # 2.3 listening ports vs expected
  ss -H -tulnp > "$REPORT/listening_ports.txt" 2>/dev/null
  while read -r proto local proc; do
    port="${local##*:}"; addr="${local%:*}"
    case "$addr" in 127.*|"[::1]") continue;; esac
    case " $EXPECTED_PORTS " in
      *" $port "*) ;;
      *) bad "Unexpected listener: $proto $local $proc";;
    esac
  done < <(ss -H -tulnp 2>/dev/null | awk '{print $1, $5, $7}')
  if ss -H -tlnp 2>/dev/null | awk '{print $4}' | grep -E ':3306$' | grep -vE '^(127\.|\[::1\])' | grep -q .; then
    bad "MariaDB (3306) is listening on a non-loopback address"
  fi
  ok "Port audit done (full list: $REPORT/listening_ports.txt)"

  # 2.4 persistence
  P="$REPORT/persistence_audit.txt"; : > "$P"
  {
    echo "### /etc/crontab";            cat /etc/crontab
    echo "### cron dirs";               ls -la /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly
    echo "### user crontabs"
    for u in $(cut -d: -f1 /etc/passwd); do echo "== $u =="; crontab -u "$u" -l 2>/dev/null; done
    echo "### /var/spool/cron/crontabs"; ls -la /var/spool/cron/crontabs/ 2>/dev/null
    echo "### systemd timers";          systemctl list-timers --all --no-pager
    echo "### enabled unit files";      systemctl list-unit-files --state=enabled --no-pager
    echo "### unit files changed < 7d"; find /etc/systemd/system /usr/lib/systemd/system -type f -mtime -7 2>/dev/null
    echo "### rc.local";                cat /etc/rc.local 2>/dev/null
    echo "### authorized_keys";         find /home /root -name authorized_keys -exec echo {} \; -exec cat {} \; 2>/dev/null
    echo "### profile.d";               ls -la /etc/profile.d/
  } >> "$P" 2>&1
  ok "Persistence audit written to $P"

  [ -e /etc/ld.so.preload ] && bad "/etc/ld.so.preload exists (rootkit technique): $(cat /etc/ld.so.preload)"
  rcg=$(grep -rEl "curl|wget|nc |bash -i|/dev/tcp" /home/*/.bashrc /home/*/.bash_profile /root/.bashrc /root/.profile 2>/dev/null)
  [ -n "$rcg" ] && bad "Suspicious commands in shell startup files: $rcg"
  nu=$(find /etc/systemd/system /usr/lib/systemd/system -type f -mtime -7 2>/dev/null | head -20)
  [ -n "$nu" ] && warn "Systemd unit files modified in last 7 days (review): $(echo "$nu" | tr '\n' ' ')"
  for f in /etc/cron.d/* /var/spool/cron/crontabs/*; do
    [ -f "$f" ] && grep -EHn "curl|wget|nc |bash -i|/dev/tcp|base64" "$f" 2>/dev/null | while read -r l; do bad "Suspicious cron entry: $l"; done
  done

  # SUID check
  find / -xdev -perm -4000 -type f 2>/dev/null | sort > "$REPORT/suid_now.txt"
  new=$(comm -13 "$REPORT/baseline_suid.txt" "$REPORT/suid_now.txt")
  [ -n "$new" ] && bad "New SUID files since baseline: $new"
  sh=$(grep -E '/(bash|sh|dash|find|vim|vi|python[0-9.]*|perl|nmap|awk|env|less|more|cp|mv)$' "$REPORT/suid_now.txt")
  if [ -n "$sh" ]; then
    bad "Dangerous SUID binaries (removing SUID bit): $(echo "$sh" | tr '\n' ' ')"
    echo "$sh" | xargs -r chmod u-s
  fi

  # 2.5 running process scan
  ps auxf > "$REPORT/ps_full.txt"
  lsof -i -n -P > "$REPORT/lsof_network.txt" 2>/dev/null
  m=$(ps aux | grep -E "xmrig|minerd|cryptonight|nc -l|ncat|socat|/tmp/" | grep -v grep)
  [ -n "$m" ] && bad "Suspicious processes: $(echo "$m" | tr '\n' ';')" || ok "No obviously malicious process names found"
  ps aux --sort=-%cpu | head -6 | tail -5 | sed 's/^/[TOP CPU] /' | tee -a "$LOG" >/dev/null
}

###############################################################################
# STEP 3  Kernel & network hardening (sysctl)
###############################################################################
step_3() {
  sec "3. Kernel & network hardening (sysctl)"
  cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
# --- Network (3.1) ---
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
# DO NOT set icmp_echo_ignore_all=1, ping is scored

# --- Memory (3.2) ---
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
  sysctl --system >>"$LOG" 2>&1
  for kv in net.ipv4.ip_forward=0 net.ipv4.tcp_syncookies=1 kernel.randomize_va_space=2 kernel.kptr_restrict=2 net.ipv4.icmp_echo_ignore_all=0; do
    k="${kv%=*}"; want="${kv#*=}"; got=$(sysctl -n "$k" 2>/dev/null)
    [ "$got" = "$want" ] && ok "$k = $got" || warn "$k is '$got' (expected $want)"
  done
}

###############################################################################
# STEP 4  Service surface reduction
###############################################################################
step_4() {
  sec "4. Service surface reduction"
  # 4.1 legacy filesystem modules (squashfs intentionally NOT disabled: snap needs it)
  cat > /etc/modprobe.d/disable-fs.conf <<'EOF'
install cramfs /bin/false
install freevxfs /bin/false
install jffs2 /bin/false
install hfs /bin/false
install hfsplus /bin/false
install udf /bin/false
EOF
  ok "Legacy filesystem modules disabled via /etc/modprobe.d/disable-fs.conf"
  if lsmod | grep -qE "^(cramfs|freevxfs|jffs2|hfs|hfsplus|udf) "; then
    warn "Some of those modules are currently loaded; they will be blocked after reboot or: modprobe -r <name>"
  fi

  # 4.2 bloat services
  if [ "$REMOVE_BLOAT" = "yes" ]; then
    cand="cups cups-daemon cups-browsed cups-client cups-common avahi-daemon bluez telnet telnetd rsh-client rsh-server vsftpd samba nfs-kernel-server xserver-xorg xserver-xorg-core"
    inst=""; for p in $cand; do have_pkg "$p" && inst="$inst $p"; done
    for s in cups cups-browsed avahi-daemon bluetooth; do
      svc_exists "$s" && systemctl disable --now "$s" >>"$LOG" 2>&1 && ok "Disabled service $s"
    done
    if [ -n "$inst" ]; then
      # shellcheck disable=SC2086
      sim=$(apt-get -s purge $inst 2>/dev/null | grep '^Remv')
      if echo "$sim" | grep -qE 'Remv (postfix|dovecot|apache2|mariadb|mysql|openssh-server|roundcube|systemd|ufw|auditd|php|libapache2)'; then
        warn "Purging [$inst ] would remove a protected package - skipped. Services were disabled instead."
      else
        # shellcheck disable=SC2086
        apt-get purge -y -qq $inst >>"$LOG" 2>&1 && ok "Purged:$inst"
        apt-get autoremove -y -qq >>"$LOG" 2>&1
      fi
    else
      ok "No bloat packages installed"
    fi
  fi
  systemctl list-units --type=service --state=running --no-pager > "$REPORT/running_services.txt"
  ok "Running services saved to $REPORT/running_services.txt"
}

###############################################################################
# STEP 5  Access control (SSH, root, users, passwords, keys)
###############################################################################
change_pw() {
  local u="$1" p1 p2
  id "$u" >/dev/null 2>&1 || return 0
  read -rsp "New password for '$u' (blank = skip): " p1; echo
  [ -z "$p1" ] && { info "skipped $u"; return 0; }
  read -rsp "Confirm: " p2; echo
  [ "$p1" != "$p2" ] && { warn "Passwords did not match, $u unchanged"; return 0; }
  echo "$u:$p1" | chpasswd && ok "Password changed for $u"
}

step_5() {
  sec "5. Access control"

  # ---- 5.1 SSH ----------------------------------------------------------------
  if have_pkg openssh-server; then
    mkdir -p /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/00-hardening.conf <<EOF
PermitRootLogin no
PasswordAuthentication $SSH_PASSWORD_AUTH
PubkeyAuthentication $SSH_PUBKEY_AUTH
AuthorizedKeysFile none
X11Forwarding no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
AllowTcpForwarding no
EOF
    [ "$SSH_PUBKEY_AUTH" = "yes" ] && sed -i 's/^AuthorizedKeysFile none/AuthorizedKeysFile .ssh\/authorized_keys/' /etc/ssh/sshd_config.d/00-hardening.conf
    if sshd -t 2>>"$LOG"; then
      systemctl restart ssh >>"$LOG" 2>&1
      eff=$(sshd -T 2>/dev/null | grep -E "^(permitrootlogin|passwordauthentication|pubkeyauthentication|x11forwarding) " | tr '\n' ' ')
      ok "SSH hardened and restarted: $eff"
    else
      warn "sshd -t FAILED - removing my config so SSH keeps working"
      rm -f /etc/ssh/sshd_config.d/00-hardening.conf
    fi
  else
    warn "openssh-server not installed"
  fi

  # ---- 5.2 UID 0 integrity ----------------------------------------------------
  for u in $(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd); do
    bad "Extra UID 0 account '$u' - LOCKED and shell set to nologin"
    usermod -L -s /usr/sbin/nologin "$u" 2>>"$LOG"
  done
  [ "$(awk -F: '$3==0' /etc/passwd | wc -l)" -eq 1 ] && ok "Only root has UID 0"

  # ---- users audit ----------------------------------------------------------------
  U="$REPORT/users_audit.txt"
  {
    echo "### human accounts (UID>=1000)"; awk -F: '$3>=1000 && $1!="nobody"{print $1,$3,$6,$7}' /etc/passwd
    echo "### accounts with login shells"; grep -vE 'nologin|/bin/false|/bin/sync' /etc/passwd
    echo "### sudo/adm groups"; getent group sudo adm
    echo "### sudoers.d"; ls -la /etc/sudoers.d/; grep -rv '^#' /etc/sudoers.d/ 2>/dev/null
    echo "### useradd events"; grep -E "useradd|new user|usermod" /var/log/auth.log 2>/dev/null
    echo "### lastlog"; lastlog | grep -v "Never"
    echo "### last 30"; last -n 30
    echo "### accounts with empty password"; awk -F: '($2==""){print $1}' /etc/shadow
  } > "$U" 2>&1
  ok "User audit saved to $U"
  diff <(cut -d: -f1 "$REPORT/baseline_passwd.txt") <(cut -d: -f1 /etc/passwd) >/dev/null || bad "User list changed during run"
  awk -F: '($2==""){print $1}' /etc/shadow | while read -r u; do bad "Account '$u' has an EMPTY password"; done
  getent group sudo | cut -d: -f4 | tr ',' '\n' | while read -r u; do [ -n "$u" ] && warn "'$u' is in the sudo group - is that expected?"; done
  for f in /etc/sudoers.d/*; do [ -f "$f" ] && grep -qE 'NOPASSWD' "$f" && bad "NOPASSWD sudo rule in $f"; done
  grep -rE 'NOPASSWD' /etc/sudoers 2>/dev/null | grep -v '^#' | while read -r l; do bad "NOPASSWD in /etc/sudoers: $l"; done

  # ---- authorized_keys (password-only) ---------------------------------------
  if [ "$WIPE_AUTH_KEYS" = "yes" ]; then
    mkdir -p "$BK/authorized_keys"
    find / -xdev -name authorized_keys -type f 2>/dev/null | while read -r f; do
      if [ -s "$f" ]; then
        bad "authorized_keys had content (backed up, then emptied): $f"
        cp -a --parents "$f" "$BK/authorized_keys/"
        : > "$f"
      fi
    done
    ok "authorized_keys check complete (copies in $BK/authorized_keys)"
  fi

  # ---- change passwords -----------------------------------------------------------
  if [ "$CHANGE_PASSWORDS" = "yes" ] && [ -t 0 ]; then
    info "Password changes. NOTE: if the scoring engine logs in as $MAIL_USER, tell your team the new password!"
    change_pw root
    for u in $(awk -F: '$3>=1000 && $1!="nobody" && $7!~/nologin|false/{print $1}' /etc/passwd); do change_pw "$u"; done

    if have_pkg mariadb-server && have_pkg roundcube-core; then
      read -rsp "New Roundcube DB password (letters/digits only, blank = skip): " dbp; echo
      if [ -n "$dbp" ]; then
        if ! [[ "$dbp" =~ ^[A-Za-z0-9]+$ ]]; then
          warn "DB password must be letters/digits only (so config files stay valid). Skipped."
        else
          dbu=$(sed -nE "s/^\\\$dbuser\s*=\s*['\"]([^'\"]+)['\"].*/\1/p" /etc/roundcube/debian-db.php 2>/dev/null | head -1)
          dbu="${dbu:-roundcube}"
          if mysql -e "ALTER USER '${dbu}'@'localhost' IDENTIFIED BY '${dbp}'; FLUSH PRIVILEGES;" 2>>"$LOG"; then
            bak /etc/roundcube/debian-db.php; bak /etc/roundcube/config.inc.php
            [ -f /etc/roundcube/debian-db.php ] && sed -i -E "s|^(\\\$dbpass\s*=\s*).*|\1'${dbp}';|" /etc/roundcube/debian-db.php
            [ -f /etc/roundcube/config.inc.php ] && sed -i -E "s|(mysql://${dbu}:)[^@]*@|\1${dbp}@|" /etc/roundcube/config.inc.php
            systemctl restart apache2 >>"$LOG" 2>&1
            ok "Roundcube DB password changed and Apache restarted. TEST Roundcube login now!"
          else
            warn "Could not ALTER the DB user (check user name). Nothing changed."
          fi
        fi
      fi
    fi
  else
    info "Skipping password changes (CHANGE_PASSWORDS=no or no terminal). Do it manually: passwd root; passwd $MAIL_USER"
  fi
}

###############################################################################
# STEP 6  Logging & auditing (auditd, Wazuh-friendly syscall rules)
###############################################################################
step_6() {
  sec "6. Logging & auditing"
  apt_install auditd audispd-plugins rsyslog
  have_pkg auditd || { warn "auditd not installed - skipping"; return; }
  systemctl enable --now auditd >>"$LOG" 2>&1
  systemctl enable --now rsyslog >>"$LOG" 2>&1

  R=/etc/audit/rules.d/99-hardening.rules
  {
    echo "-b 8192"
    echo "-f 1"
    # file/dir watches (only for paths that exist, otherwise auditctl errors)
    for e in /etc/passwd:identity /etc/shadow:identity /etc/group:identity /etc/gshadow:identity \
             /etc/sudoers:sudoers /etc/sudoers.d/:sudoers \
             /etc/ssh/sshd_config:sshd_config /etc/ssh/sshd_config.d/:sshd_config \
             /etc/postfix/:postfix_config /etc/dovecot/:dovecot_config \
             /etc/roundcube/:roundcube_config /etc/apache2/:apache_config /etc/mysql/:mysql_config \
             /etc/ufw/:firewall_config /etc/crontab:persistence /etc/cron.d/:persistence \
             /var/spool/cron/crontabs/:persistence /etc/systemd/system/:persistence \
             /etc/ld.so.preload:persistence /etc/rc.local:persistence /etc/profile.d/:persistence \
             /var/log/auth.log:log_tamper /var/log/mail.log:log_tamper \
             /var/log/wtmp:logins /var/log/btmp:logins; do
      [ -e "${e%%:*}" ] && echo "-w ${e%%:*} -p wa -k ${e##*:}"
    done
    cat <<'EOF'

# ---- syscall rules (Wazuh / SIEM friendly) ----
# every program execution
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b32 -S execve -k exec
# kernel module load/unload (rootkits)
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
# system time changes
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change
# mount operations
-a always,exit -F arch=b64 -S mount,umount2 -k mounts
# permission / ownership changes by real users
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=4294967295 -k perm_mod
# file deletion / rename by real users
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete
# outbound connections by real users (reverse shells)
-a always,exit -F arch=b64 -S connect -F auid>=1000 -F auid!=4294967295 -k network_connect
EOF
    [ "$IMMUTABLE_AUDIT" = "yes" ] && { echo; echo "# lock rules until reboot (must be LAST)"; echo "-e 2"; }
  } > "$R"
  chmod 640 "$R"
  if augenrules --load >>"$LOG" 2>&1; then
    n=$(auditctl -l 2>/dev/null | wc -l)
    ok "Audit rules loaded ($n active rules). Enabled flag: $(auditctl -s 2>/dev/null | grep -E '^enabled')"
  else
    warn "augenrules reported an error - check: auditctl -l ; tail $LOG"
  fi
  [ "$IMMUTABLE_AUDIT" = "yes" ] && info "Audit rules are IMMUTABLE: changing them now requires a reboot."
  info "Useful: ausearch -k exec -ts recent | aureport -x --summary ; aureport --auth --summary"
}

###############################################################################
# STEP 7  Host firewall (UFW) + MariaDB local-only
###############################################################################
step_7() {
  sec "7. Host-based network hardening"

  # MariaDB local only
  for f in /etc/mysql/mariadb.conf.d/50-server.cnf; do
    if [ -f "$f" ]; then
      bak "$f"
      if grep -qE '^\s*bind-address' "$f"; then
        sed -i -E 's/^\s*bind-address.*/bind-address = 127.0.0.1/' "$f"
      else
        sed -i '/^\[mysqld\]/a bind-address = 127.0.0.1' "$f"
      fi
      svc_exists mariadb && systemctl restart mariadb >>"$LOG" 2>&1
      ok "MariaDB bound to 127.0.0.1"
    fi
  done

  apt_install ufw
  have_pkg ufw || { warn "ufw missing - firewall skipped"; return; }
  grep -qE '^-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' /etc/ufw/before.rules \
    && ok "Ping (ICMP echo) accepted in /etc/ufw/before.rules" \
    || warn "echo-request ACCEPT line missing in /etc/ufw/before.rules - ping may be blocked!"

  ufw --force reset >>"$LOG" 2>&1

  # --- ingress: management (SSH) ---
  if [ -n "$TRUSTED_CIDR" ]; then
    for c in ${TRUSTED_CIDR//,/ }; do
      ufw allow from "$c" to any port 22 proto tcp >>"$LOG" 2>&1 && ok "SSH allowed from $c only"
    done
    # don't lock out the session we are running in
    cip="${SSH_CONNECTION%% *}"
    if [ -n "$cip" ]; then
      ufw allow from "$cip" to any port 22 proto tcp >>"$LOG" 2>&1
      warn "Also allowed your current SSH client $cip (remove later: ufw delete allow from $cip to any port 22 proto tcp)"
    fi
  else
    ufw limit 22/tcp >>"$LOG" 2>&1
    warn "TRUSTED_CIDR not set: SSH is open to everyone (rate limited). Re-run with TRUSTED_CIDR=x.x.x.x/yy to restrict."
  fi

  # --- ingress: scored services ---
  for p in 25 587 110 995 143 993 80 443; do
    ufw allow "$p/tcp" >>"$LOG" 2>&1
  done
  ok "Allowed inbound: SMTP 25/587, POP3 110/995, IMAP 143/993, HTTP/S 80/443"

  # --- egress allow-list ---
  ufw allow out 53 >>"$LOG" 2>&1          # DNS
  ufw allow out 123/udp >>"$LOG" 2>&1     # NTP
  ufw allow out 67/udp >>"$LOG" 2>&1      # DHCP renew (otherwise the VM loses its IP)
  ufw allow out 80/tcp >>"$LOG" 2>&1      # apt updates
  ufw allow out 443/tcp >>"$LOG" 2>&1     # apt / HTTPS
  ufw allow out 25/tcp >>"$LOG" 2>&1      # mail delivery
  ufw allow out 465/tcp >>"$LOG" 2>&1
  ufw allow out 587/tcp >>"$LOG" 2>&1
  ok "Allowed outbound: DNS, NTP, DHCP, HTTP/S (updates), SMTP"

  # --- default policies (default DROP) ---
  ufw default deny incoming >>"$LOG" 2>&1
  ufw default deny routed   >>"$LOG" 2>&1
  if [ "$EGRESS_DROP" = "yes" ]; then ufw default deny outgoing >>"$LOG" 2>&1; else ufw default allow outgoing >>"$LOG" 2>&1; warn "EGRESS_DROP=no: outbound is NOT restricted"; fi
  ufw logging medium >>"$LOG" 2>&1
  ufw --force enable >>"$LOG" 2>&1
  ufw status verbose > "$REPORT/ufw_rules_after.txt" 2>&1
  ok "UFW enabled. Rules saved to $REPORT/ufw_rules_after.txt"
  ufw status numbered | tee -a "$LOG"
}

###############################################################################
# STEP 8  Verification, rootkit scan, summary
###############################################################################
step_8() {
  sec "8. Verification & summary"
  for s in postfix dovecot apache2 mariadb ssh auditd ufw rsyslog; do
    svc_exists "$s" || { warn "$s service not found"; continue; }
    if systemctl is-active --quiet "$s"; then ok "$s is active"; else bad "$s is NOT active (scored services must be up!)"; fi
  done
  for pp in 22:SSH 25:SMTP 110:POP3 143:IMAP 80:HTTP; do
    port="${pp%%:*}"
    if timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port" 2>/dev/null; then ok "Port $port (${pp##*:}) answers locally"
    else bad "Port $port (${pp##*:}) does NOT answer locally"; fi
  done
  ping -c1 -W2 127.0.0.1 >/dev/null 2>&1 && ok "Local ping works" || warn "Local ping failed"
  if command -v curl >/dev/null; then
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1/roundcube/ 2>/dev/null)
    case "$code" in 200|301|302) ok "Roundcube answers over HTTP (code $code)";; *) bad "Roundcube HTTP check returned '$code' - test it in a browser!";; esac
  fi

  if [ "$RUN_ROOTKIT_SCAN" = "yes" ]; then
    apt_install rkhunter chkrootkit
    if command -v rkhunter >/dev/null; then
      info "Running rkhunter (can take a few minutes)..."
      timeout 900 rkhunter --check --sk --nocolors --rwo > "$REPORT/rkhunter.txt" 2>&1
      [ -s "$REPORT/rkhunter.txt" ] && bad "rkhunter warnings (see $REPORT/rkhunter.txt)" || ok "rkhunter: no warnings"
    fi
    if command -v chkrootkit >/dev/null; then
      timeout 600 chkrootkit > "$REPORT/chkrootkit.txt" 2>&1
      grep -E "INFECTED|Vulnerable" "$REPORT/chkrootkit.txt" >/dev/null && bad "chkrootkit reports INFECTED/Vulnerable (see $REPORT/chkrootkit.txt)" || ok "chkrootkit: nothing infected"
    fi
  fi

  echo
  sec "SUMMARY"
  cnt=$(wc -l < "$FIND")
  if [ "$cnt" -gt 0 ]; then
    printf '%s%s finding(s) need your attention:%s\n' "$C_R" "$cnt" "$C_0"
    nl -ba "$FIND" | cut -c1-300
  else
    ok "No suspicious findings"
  fi
  cat <<EOF

Reports, backups and the full log: $REPORT
  FINDINGS.txt          things to investigate
  backup/               copy of /etc and any wiped authorized_keys
  baseline_*.txt        clean-state snapshots to diff against later

UNDO CHEAT SHEET
  Firewall locked you out : ufw disable                 (from the Proxmox console)
  Restore a config        : tar xzf $BK/etc_full_backup.tar.gz -C / etc/<path>
  noexec /tmp problem     : mount -o remount,exec /tmp
  Roll SSH config back    : rm /etc/ssh/sshd_config.d/00-hardening.conf && systemctl restart ssh

NOW TEST FROM ANOTHER MACHINE: ping, ssh, IMAP(143), POP3(110), SMTP(25), http://<ip>/roundcube
EOF
}

###############################################################################
# MAIN
###############################################################################
echo "Hardening started $(date)  -> $REPORT"
echo "TRUSTED_CIDR='${TRUSTED_CIDR}' SSH_PASSWORD_AUTH=$SSH_PASSWORD_AUTH EGRESS_DROP=$EGRESS_DROP IMMUTABLE_AUDIT=$IMMUTABLE_AUDIT SKIP_STEPS='${SKIP_STEPS}'" | tee -a "$LOG"
for n in 0 1 2 3 4 5 6 7 8; do
  if skip_step "$n"; then info "Skipping step $n"; continue; fi
  "step_$n"
done
echo "Done $(date)" | tee -a "$LOG"
