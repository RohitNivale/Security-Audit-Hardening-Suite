# DESC: Kernel network/memory hardening via sysctl

fix_sysctl() {   # fix_sysctl key value
  local key=$1 val=$2 old
  old=$(sysctl -n "$key" 2>/dev/null) || return 1
  manifest_add SYSCTL "$key" "$old"
  backup_file "$SYSCTL_DROPIN" || return 1
  mkdir -p "$(dirname "$SYSCTL_DROPIN")"; touch "$SYSCTL_DROPIN"
  sed -i "/^${key//./\\.}[[:space:]]*=/d" "$SYSCTL_DROPIN"
  printf '%s = %s\n' "$key" "$val" >>"$SYSCTL_DROPIN"
  sysctl -w "$key=$val" >/dev/null 2>&1 || return 1
  log_line FIX "sysctl $key: $old -> $val (persisted in $SYSCTL_DROPIN)"
}

check_kernel() {
  have sysctl || { log_line WARN "KRN | SKIP | sysctl not found"; return 0; }
  local i=0 entry key want cur id
  for entry in "${SYSCTL_POLICY[@]}"; do
    ((i++)); key=${entry%%=*}; want=${entry#*=}; id=$(printf 'KRN-%03d' "$i")
    cur=$(sysctl -n "$key" 2>/dev/null) || { log_line INFO "$id | SKIP | $key not present on this kernel"; continue; }
    cur=${cur//[[:space:]]/ }
    if [[ $cur == "$want" ]]; then pass_check "$id" "$key = $want"
    else report_finding "$id" MEDIUM "Kernel parameter $key is '$cur' (policy '$want')" "Insecure sysctl default." \
         "sysctl -w $key=$want and persist in $SYSCTL_DROPIN" fix_sysctl "$key" "$want"; fi
  done
}
