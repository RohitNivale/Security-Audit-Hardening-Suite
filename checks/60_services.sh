# DESC: Insecure/legacy services that should not be enabled or running

fix_disable_service() {
  local svc=$1 en=0 ac=0
  systemctl is-enabled --quiet "$svc" 2>/dev/null && en=1
  systemctl is-active  --quiet "$svc" 2>/dev/null && ac=1
  manifest_add SERVICE "$svc" "$en" "$ac"
  systemctl disable --now "$svc" >/dev/null 2>&1 && log_line FIX "disabled service $svc"
}

check_services() {
  have systemctl || { log_line WARN "SVC | SKIP | systemctl not available"; return 0; }
  local s found=0
  for s in $SERVICES_DISABLE; do
    if systemctl is-enabled --quiet "$s" 2>/dev/null || systemctl is-active --quiet "$s" 2>/dev/null; then
      found=1
      report_finding SVC-001 MEDIUM "Insecure/legacy service enabled or running: $s" "Listed in SERVICES_DISABLE." \
        "systemctl disable --now $s" fix_disable_service "$s"
    fi
  done
  (( found )) || pass_check SVC-001 "no listed insecure services active"
}
