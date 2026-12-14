# DESC: Password policy (login.defs), empty passwords, extra UID 0 accounts, sudo NOPASSWD

login_defs_get() { awk -v k="$1" '/^[[:space:]]*#/{next} $1==k{print $2;exit}' "$LOGIN_DEFS" 2>/dev/null; }

fix_login_defs() {   # fix_login_defs KEY value
  local key=$1 val=$2
  backup_file "$LOGIN_DEFS" || return 1
  if grep -qE "^[[:space:]]*${key}[[:space:]]" "$LOGIN_DEFS"; then
    sed -i -E "s/^[[:space:]]*${key}[[:space:]].*/${key}\t${val}/" "$LOGIN_DEFS"
  else
    printf '%s\t%s\n' "$key" "$val" >>"$LOGIN_DEFS"
  fi
  log_line FIX "set $key=$val in $LOGIN_DEFS"
}

fix_lock_account() {
  backup_file /etc/shadow || return 1
  passwd -l "$1" >/dev/null 2>&1 && log_line FIX "locked account $1 (empty password)"
}

# _pw_check ID KEY comparator(le|ge) limit severity why
_pw_check() {
  local id=$1 key=$2 op=$3 lim=$4 sev=$5 why=$6 cur
  cur=$(login_defs_get "$key")
  if [[ -n $cur && $cur =~ ^[0-9]+$ ]]; then
    if { [[ $op == le ]] && (( cur <= lim )); } || { [[ $op == ge ]] && (( cur >= lim )); }; then
      pass_check "$id" "$key = $cur"; return
    fi
  fi
  report_finding "$id" "$sev" "Password policy: $key is '${cur:-unset}' (policy: $op $lim)" "$why" \
    "Set $key to $lim in $LOGIN_DEFS" fix_login_defs "$key" "$lim"
}

check_accounts() {
  if [[ -r $LOGIN_DEFS ]]; then
    _pw_check ACC-010 PASS_MAX_DAYS le "$PASS_MAX_DAYS_LIMIT" MEDIUM "Passwords never expiring give stolen credentials unlimited lifetime."
    _pw_check ACC-011 PASS_MIN_DAYS ge "$PASS_MIN_DAYS_LIMIT" LOW    "Without a minimum age users can cycle back to old passwords."
    _pw_check ACC-012 PASS_MIN_LEN  ge "$PASS_MIN_LEN_LIMIT"  MEDIUM "Short passwords are easy to brute-force."
    _pw_check ACC-013 PASS_WARN_AGE ge "$PASS_WARN_AGE_LIMIT" LOW    "Users should be warned before their password expires."
  else log_line INFO "ACC-010 | SKIP | $LOGIN_DEFS not readable"; fi

  if [[ -r $PWQUALITY_CONF ]]; then
    local ml; ml=$(awk -F'=' '/^[[:space:]]*minlen/{gsub(/[[:space:]]/,"",$2);print $2;exit}' "$PWQUALITY_CONF")
    if [[ $ml =~ ^[0-9]+$ ]] && (( ml >= PASS_MIN_LEN_LIMIT )); then pass_check ACC-020 "pwquality minlen = $ml"
    else report_finding ACC-020 MEDIUM "pwquality minlen is '${ml:-unset}' (policy >= $PASS_MIN_LEN_LIMIT)" "PAM enforces this at password change time." \
         "Set 'minlen = $PASS_MIN_LEN_LIMIT' in $PWQUALITY_CONF"; fi
  fi

  # Empty password hashes
  if [[ -r /etc/shadow ]]; then
    local u found=0
    while read -r u; do
      found=1
      report_finding ACC-001 CRITICAL "Account '$u' has an empty password" "Anyone can log in to this account without a password." \
        "Lock the account: passwd -l $u (then set a password or remove the user)" fix_lock_account "$u"
    done < <(awk -F: '$2==""{print $1}' /etc/shadow)
    (( found )) || pass_check ACC-001 "no accounts with empty passwords"
  else vsay "  [SKIP] ACC-001 needs root to read /etc/shadow"; fi

  # Extra UID 0 accounts
  local extra; extra=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | paste -sd, -)
  if [[ -n $extra ]]; then
    report_finding ACC-002 CRITICAL "Non-root accounts with UID 0: $extra" "Each UID 0 account has full root privileges." \
      "Remove the accounts or assign unique UIDs (manual review required)"
  else pass_check ACC-002 "only root has UID 0"; fi

  # sudo NOPASSWD
  local hits
  hits=$(grep -rEsl '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | paste -sd, -)
  if [[ -n $hits ]]; then
    report_finding ACC-030 MEDIUM "sudo NOPASSWD rules found in: $hits" "Passwordless sudo removes a barrier if an account is compromised." \
      "Review with visudo and drop NOPASSWD where not strictly needed"
  else pass_check ACC-030 "no sudo NOPASSWD rules"; fi
}
