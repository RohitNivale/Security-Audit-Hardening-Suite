# DESC: Pending security updates (apt or dnf/yum; uses cached metadata, no network refresh)

check_updates() {
  local n="" mgr=""
  if have apt-get; then
    mgr=apt; n=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst.*[Ss]ecurity')
  elif have dnf || have yum; then
    mgr=$(have dnf && echo dnf || echo yum)
    n=$($mgr -q -C updateinfo list security 2>/dev/null | grep -Ec '^[A-Za-z]+-[0-9]{4}:' )
  else log_line INFO "UPD-001 | SKIP | no supported package manager"; return 0; fi
  [[ $n =~ ^[0-9]+$ ]] || { log_line WARN "UPD-001 | SKIP | could not determine update count"; return 0; }
  if (( n > PENDING_SECURITY_UPDATES_MAX )); then
    report_finding UPD-001 HIGH "$n pending security update(s) ($mgr, from cached metadata)" "Known vulnerabilities remain unpatched." \
      "Run: $( [[ $mgr == apt ]] && echo 'apt-get update && apt-get upgrade' || echo "$mgr update --security" )"
  else pass_check UPD-001 "no pending security updates (cached metadata)"; fi
}
