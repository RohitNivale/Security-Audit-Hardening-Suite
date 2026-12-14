# DESC: Sensitive file permissions, world-writable files/dirs, unowned files, unexpected SUID/SGID

fix_chmod()  { record_perm "$1" && chmod "$2" "$1" && log_line FIX "chmod $2 $1"; }
fix_sticky() { record_perm "$1" && chmod +t "$1"   && log_line FIX "chmod +t $1"; }

_scan_paths() { local p; for p in "${WW_SCAN_PATHS[@]}"; do [[ -d $p ]] && printf '%s\n' "$p"; done; }

_find() {   # _find <find-args...> ; honours timeout, excludes, cap
  local -a roots; mapfile -t roots < <(_scan_paths)
  (( ${#roots[@]} )) || return 0
  timeout "$FIND_TIMEOUT" find "${roots[@]}" -xdev "$@" 2>/dev/null \
    | grep -Ev "$WW_EXCLUDE_REGEX" | head -n "$MAX_FINDINGS_PER_CHECK"
}

check_filesystem() {
  # FS-001 sensitive files
  local entry path max mode
  for entry in "${SENSITIVE_FILES[@]}"; do
    path=${entry%%:*}; max=${entry##*:}
    [[ -e $path ]] || continue
    mode=$(stat -c '%a' "$path")
    if (( (8#$mode & ~8#$max) != 0 )); then
      report_finding FS-001 HIGH "Too-permissive mode on $path: $mode (max $max)" "owner $(stat -c '%U:%G' "$path")" \
        "chmod $max $path" fix_chmod "$path" "$max"
    else pass_check FS-001 "$path mode $mode <= $max"; fi
  done

  # FS-010 world-writable regular files
  local f n=0
  while IFS= read -r f; do
    [[ -n $f ]] || continue; ((n++))
    report_finding FS-010 MEDIUM "World-writable file: $f" "mode $(stat -c '%a %U:%G' "$f")" "chmod o-w '$f'" \
      fix_chmod "$f" "$(printf '%o' $(( 8#$(stat -c '%a' "$f") & ~8#002 )))"
  done < <(_find -type f -perm -0002)
  (( n )) || pass_check FS-010 "no world-writable files in scanned paths"

  # FS-011 world-writable directories without sticky bit
  n=0
  while IFS= read -r f; do
    [[ -n $f ]] || continue; ((n++))
    report_finding FS-011 MEDIUM "World-writable directory without sticky bit: $f" "mode $(stat -c '%a %U:%G' "$f")" \
      "chmod +t '$f' (or remove world-write)" fix_sticky "$f"
  done < <(_find -type d -perm -0002 ! -perm -1000)
  (( n )) || pass_check FS-011 "no unprotected world-writable directories"

  # FS-020 unowned files
  n=0
  while IFS= read -r f; do
    [[ -n $f ]] || continue; ((n++))
    report_finding FS-020 LOW "File with no valid owner/group: $f" "uid $(stat -c '%u:%g' "$f")" "Assign an owner with chown or delete the file (manual review)"
  done < <(_find \( -nouser -o -nogroup \))
  (( n )) || pass_check FS-020 "no unowned files"

  # FS-030 SUID/SGID outside whitelist
  n=0
  while IFS= read -r f; do
    [[ -n $f ]] || continue
    [[ $f =~ $SUID_WHITELIST ]] && continue; ((n++))
    report_finding FS-030 LOW "Unexpected SUID/SGID binary: $f" "mode $(stat -c '%a %U:%G' "$f")" "Verify it is required; otherwise 'chmod u-s,g-s $f' (manual review)"
  done < <(_find -type f \( -perm -4000 -o -perm -2000 \))
  (( n )) || pass_check FS-030 "no unexpected SUID/SGID binaries"
}
