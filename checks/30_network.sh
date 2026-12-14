# DESC: Listening ports (vs. allow-list / risky list) and host firewall status

_is_allowed_port() { local p x; p=$1; for x in "${ALLOWED_PORTS[@]}"; do [[ $x == "$p" ]] && return 0; done; return 1; }
_risky_name()      { local e; for e in "${RISKY_PORTS[@]}"; do [[ ${e%%:*} == "$1" ]] && { echo "${e#*:}"; return 0; }; done; return 1; }

check_network() {
  if have ss; then
    local flags=-H; flags+=" -tuln"; need_root && flags+="p"
    declare -A seen=()
    local netid state rq sq local_addr rest addr port proc risky n=0
    while read -r netid state rq sq local_addr rest; do
      [[ $netid == tcp || $netid == udp ]] || continue
      port=${local_addr##*:}; addr=${local_addr%:*}
      [[ $addr =~ ^(127\.|\[?::1\]?$) ]] && continue          # loopback only: not exposed
      [[ -n ${seen[$netid/$port]:-} ]] && continue; seen[$netid/$port]=1
      _is_allowed_port "$port" && { pass_check NET-001 "$netid/$port is on the allow-list"; continue; }
      proc=$(grep -o 'users:(("[^"]*"' <<<"$rest" | head -1 | sed 's/.*("//;s/"$//')
      if risky=$(_risky_name "$port"); then
        report_finding NET-001 HIGH "Risky service exposed: $netid/$port ($risky) bound to $addr" "process: ${proc:-unknown}" \
          "Stop/disable the service or restrict it with the firewall; add to ALLOWED_PORTS only if required"
      else
        report_finding NET-001 MEDIUM "Unexpected listening port $netid/$port bound to $addr" "process: ${proc:-unknown}" \
          "Verify the service is needed; otherwise disable it, or add $port to ALLOWED_PORTS"
      fi
      ((n++))
    done < <(ss $flags 2>/dev/null)
    (( n )) || vsay "  no unexpected listening ports"
  elif have netstat; then
    log_line WARN "NET-001 | SKIP | ss missing; netstat fallback not implemented"
  else
    log_line WARN "NET-001 | SKIP | neither ss nor netstat available"
  fi

  # Firewall
  local fw=""
  if have ufw && { ufw status 2>/dev/null | grep -q 'Status: active'; }; then fw=ufw
  elif have systemctl && systemctl is-active --quiet firewalld 2>/dev/null; then fw=firewalld
  elif have nft && need_root && [[ $(nft list ruleset 2>/dev/null | grep -c 'chain') -gt 0 ]]; then fw=nftables
  elif have iptables && need_root && [[ $(iptables -S 2>/dev/null | wc -l) -gt 3 ]]; then fw=iptables
  fi
  if [[ -n $fw ]]; then pass_check NET-010 "firewall active ($fw)"
  elif ! need_root; then vsay "  [SKIP] NET-010 firewall check needs root"
  else report_finding NET-010 HIGH "No active host firewall detected" "All listening services are reachable from the network." \
       "Enable one: 'ufw enable' (Ubuntu) or 'systemctl enable --now firewalld' (RHEL/CentOS). Allow SSH first to avoid lockout."; fi
}
