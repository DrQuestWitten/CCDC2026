#!/usr/bin/env bash
#
# set_banner.sh - Install the authorized-use / monitoring consent banner.
#
# Writes the banner to:
#   /etc/issue      - shown before local console (TTY) logins
#   /etc/issue.net  - shown before SSH login (via sshd "Banner")
#   /etc/motd       - shown after a successful login
# Configures sshd to display /etc/issue.net, validates the config, and reloads.
# Every file it changes is backed up first with a timestamp suffix.
#
# Usage: sudo ./set_banner.sh

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[!] Run this script as root (sudo $0)" >&2
    exit 1
fi

TS="$(date +%Y%m%d-%H%M%S)"
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"

backup() {
    local f="$1"
    if [[ -f "$f" ]]; then
        cp -p "$f" "${f}.bak.${TS}"
        echo "[*] Backed up $f -> ${f}.bak.${TS}"
    fi
}

# --- Banner text (quoted heredoc: nothing inside is expanded) -----------------
read -r -d '' BANNER <<'EOF' || true
*************************************************************************************
ATTENTION
*************************************************************************************
By utilizing this system, you acknowledge and consent to the following:

Usage of this system is restricted to authorized personnel only. Any and all unauthorized usage of this system will be investigated and may result in disciplinary action, termination, civil penalties and/or criminal prosecution under applicable federal and state law.

All communications and data transiting, traveling to or from, or stored on this system will be monitored. You consent to the unrestricted monitoring, interception, recording, and searching of all communications and data transiting, traveling to or from, or stored on this system at any time and for any purpose by the company and any person or entity, including government entities, authorized by the company. You also consent to the unrestricted disclosure of all communications and data transiting, traveling to or from, or stored on this system at any time and for any purpose to any person or entity, including government entities, authorized by the company. You are acknowledging that you have no reasonable expectation of privacy regarding your use of this system. These acknowledgments and consents cover all use of the system, including work-related use and personal use without exception.
*************************************************************************************
EOF

# --- 1. Write banner files ----------------------------------------------------
for f in /etc/issue /etc/issue.net /etc/motd; do
    backup "$f"
    printf '%s\n' "$BANNER" > "$f"
    chown root:root "$f"
    chmod 644 "$f"
    echo "[+] Wrote banner to $f"
done

# --- 2. Configure SSH to show the banner before login -------------------------
SSHD_BIN="$(command -v sshd || echo /usr/sbin/sshd)"

if [[ -f "$SSHD_CONFIG" && -x "$SSHD_BIN" ]]; then
    backup "$SSHD_CONFIG"

    # Comment out any existing Banner directives (main file + drop-ins) so ours wins.
    sed -i -E 's/^[[:space:]]*Banner[[:space:]]+/# &/I' "$SSHD_CONFIG"
    if [[ -d "$SSHD_DROPIN_DIR" ]]; then
        for f in "$SSHD_DROPIN_DIR"/*.conf; do
            [[ -f "$f" ]] || continue
            if grep -qiE '^[[:space:]]*Banner[[:space:]]+' "$f"; then
                backup "$f"
                sed -i -E 's/^[[:space:]]*Banner[[:space:]]+/# &/I' "$f"
            fi
        done
    fi

    # Put our directive on line 1: sshd uses the first value it reads, and this
    # keeps it out of any Match block at the bottom of the file.
    sed -i '1i Banner /etc/issue.net' "$SSHD_CONFIG"
    echo "[+] Set 'Banner /etc/issue.net' in $SSHD_CONFIG"

    # Validate before reloading; roll back if the config is broken.
    if "$SSHD_BIN" -t; then
        if command -v systemctl >/dev/null 2>&1; then
            systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null \
                || echo "[!] Could not reload sshd via systemctl; reload it manually."
        else
            service sshd reload 2>/dev/null || service ssh reload 2>/dev/null \
                || echo "[!] Could not reload sshd; reload it manually."
        fi
        echo "[+] sshd config valid and reloaded"
    else
        echo "[!] sshd config test failed - restoring backup" >&2
        cp -p "${SSHD_CONFIG}.bak.${TS}" "$SSHD_CONFIG"
        exit 1
    fi
else
    echo "[-] sshd not found; skipped SSH banner configuration"
fi

echo "[+] Done. Test with: ssh localhost   (banner should appear before the password prompt)"
