#!/bin/bash

#=================================================
# COMMON VARIABLES AND CUSTOM HELPERS
#=================================================

APPLY_BIN="/usr/local/bin/anubis-ynh-apply"
SUDOERS_FILE="/etc/sudoers.d/$app"

# app-owned, no world bits (CI unsafe-perms gate); both units run as $app
# nginx workers (www-data) load gate.lua by name, so install_dir itself must
# stay traversable for them (issue #1: 0700 here -> 503 on protected domains).
# g+x only: traverse-by-name allowed, listing is not; file-level go= still
# hides everything but the world-readable gate.lua (0644, no secrets).
_anubis_perms() {
    chown -R "$app:$app" "$install_dir"
    chmod -R "u=rwX,go=" "$install_dir"
    chmod 0700 "$install_dir/bin/anubis"
    chgrp www-data "$install_dir"
    chmod 0710 "$install_dir"
}

# Idempotent: regenerates fragments + env and reloads nginx; safe to call from any script.
run_apply() {
	ANUBIS_APP="$app" "$APPLY_BIN" "$@" || ynh_die "anubis-ynh-apply failed"
}

# Jail on the "explicit deny" journal lines; challenges are not banned.
_anubis_fail2ban() {
	ynh_config_add --template="f2b_jail.conf" --destination="/etc/fail2ban/jail.d/$app.conf"
	ynh_config_add --template="f2b_filter.conf" --destination="/etc/fail2ban/filter.d/$app.conf"
	ynh_systemctl --service=fail2ban --action=reload
}
