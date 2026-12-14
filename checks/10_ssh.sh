# DESC: SSH daemon hardening (root login, password auth, empty passwords, X11, retries)

declare -A _SSH_DEFAULTS=([permitrootlogin]=prohibit-password [passwordauthentication]=yes
  [permitemptypasswords]=no [x11forwarding]=no [maxauthtries]=6)

sshd_get() {   # effective value of a directive, lowercased
  local key=${1,,} v=""
  if need_root && have sshd; then
    v=$(sshd -T -f "$SSHD_CONFIG" 2>/dev/null | awk -v k="$key" '$1==k{$1="";sub(/^ /,"");print;exit}')
  fi
  if [[ -z $v && -r $SSHD_CONFIG ]]; then   # fallback: first match wins in sshd
    v=$(awk -v k="$key" 'tolower($1)=="match"{exit} /^[[:space:]]*#/{next} tolower($1)==k{$1="";sub(/^ /,"");print;exit}' "$SSHD_CONFIG")
  fi
  [[ -z $v ]] && v=${_SSH_DEFAULTS[$key]:-}
  printf '%s' "${v,,}"
}

reload_sshd() {
  need_root || return 0
  have systemctl || return 0
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
}

fix_sshd_option() {   # fix_sshd_option Key value
  local key=$1 val=$2 target
  if grep -qiE '^[[:space:]]*Include[[:space:]]' "$SSHD_CONFIG" && [[ -d $SSHD_DROPIN_DIR ]]; then
    target="$SSHD_DROPIN_DIR/00-secaudit.conf"   # drop-ins sort first => first-match-wins
  else
    target=$SSHD_CONFIG
  fi
  backup_file "$target" || return 1
  [[ $target != "$SSHD_CONFIG" ]] && { backup_file "$SSHD_CONFIG" || return 1; }

  if [[ $target == "$SSHD_CONFIG" ]]; then
    sed -i -E "s/^([[:space:]]*${key}[[:space:]].*)$/# secaudit-disabled: \1/I" "$target"
    sed -i "1i ${key} ${val}" "$target"            # top of file, before any Match block
  else
    touch "$target"; chmod 600 "$target"
    sed -i -E "/^[[:space:]]*${key}[[:space:]]/Id" "$target"
    printf '%s %s\n' "$key" "$val" >>"$target"
  fi

  if need_root && have sshd && ! sshd -t -f "$SSHD_CONFIG" 2>>"$LOG_FILE"; then
    log_line ERROR "sshd -t failed after changing $key; restoring backups"
    restore_from_backup "$target"; [[ $target != "$SSHD_CONFIG" ]] && restore_from_backup "$SSHD_CONFIG"
    return 1
  fi
  log_line FIX "set $key $val in $target"
  reload_sshd
  return 0
}

_ssh_expect() {   # _ssh_expect ID SEV Key expected explanation
  local id=$1 sev=$2 key=$3 want=${4,,} why=$5 cur
  cur=$(sshd_get "$key")
  if [[ $cur == "$want" ]]; then pass_check "$id" "$key = $want"
  else report_finding "$id" "$sev" "SSH: $key is '$cur' (policy: '$want')" "$why" \
       "Set '$key $want' in sshd_config and reload sshd" fix_sshd_option "$key" "$want"; fi
}

check_ssh() {
  if [[ ! -r $SSHD_CONFIG ]]; then log_line INFO "SSH-000 | SKIP | $SSHD_CONFIG not readable/absent"; vsay "  [SKIP] no sshd config"; return 0; fi
  _ssh_expect SSH-001 HIGH   PermitRootLogin        "$SSH_PERMIT_ROOT_LOGIN"      "Direct root login enables brute-force against a known account."
  _ssh_expect SSH-002 MEDIUM PasswordAuthentication "$SSH_PASSWORD_AUTH"          "Password logins are vulnerable to guessing; prefer keys."
  _ssh_expect SSH-003 CRITICAL PermitEmptyPasswords "$SSH_PERMIT_EMPTY_PASSWORDS" "Accounts with empty passwords could log in remotely."
  _ssh_expect SSH-004 LOW    X11Forwarding          "$SSH_X11_FORWARDING"         "X11 forwarding widens the attack surface."
  local tries; tries=$(sshd_get MaxAuthTries)
  if [[ $tries =~ ^[0-9]+$ ]] && (( tries <= SSH_MAX_AUTH_TRIES )); then pass_check SSH-005 "MaxAuthTries = $tries"
  else report_finding SSH-005 LOW "SSH: MaxAuthTries is '$tries' (policy: <= $SSH_MAX_AUTH_TRIES)" "Many attempts per connection ease brute force." \
       "Set 'MaxAuthTries $SSH_MAX_AUTH_TRIES'" fix_sshd_option MaxAuthTries "$SSH_MAX_AUTH_TRIES"; fi
}
