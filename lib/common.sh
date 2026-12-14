#!/usr/bin/env bash
# lib/common.sh - logging, findings, backup/rollback helpers for secaudit.
# Sourced by secaudit.sh; not executable on its own.

declare -A _BACKED_UP=()
declare -A SEV_COUNT=([INFO]=0 [LOW]=0 [MEDIUM]=0 [HIGH]=0 [CRITICAL]=0)
COUNT_PASS=0; COUNT_OPEN=0; COUNT_FIXED=0; COUNT_FIXFAILED=0; COUNT_WOULD=0
FINDINGS_JSON=()
SESSION_READY=0

# ---------- severity ----------
sev_rank() {
  case "$1" in INFO) echo 0;; LOW) echo 1;; MEDIUM) echo 2;; HIGH) echo 3;; CRITICAL) echo 4;; *) echo 0;; esac
}

# ---------- output ----------
setup_colors() {
  if [[ -t 1 && "${NO_COLOR:-0}" != 1 ]]; then
    C_RED=$'\e[31m'; C_YEL=$'\e[33m'; C_GRN=$'\e[32m'; C_BLU=$'\e[34m'; C_MAG=$'\e[35m'; C_DIM=$'\e[2m'; C_RST=$'\e[0m'; C_BLD=$'\e[1m'
  else
    C_RED=''; C_YEL=''; C_GRN=''; C_BLU=''; C_MAG=''; C_DIM=''; C_RST=''; C_BLD=''
  fi
}
say()  { (( QUIET )) || printf '%s\n' "$*"; }
vsay() { (( VERBOSE )) && say "$*"; return 0; }
die()  { printf 'secaudit: error: %s\n' "$*" >&2; exit 2; }
warn() { printf 'secaudit: warning: %s\n' "$*" >&2; log_line WARN "$*"; }

log_line() {   # log_line LEVEL message...
  local lvl=$1; shift
  [[ -n "${LOG_FILE:-}" ]] && printf '%s | %-8s | %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$lvl" "$*" >>"$LOG_FILE"
  return 0
}

json_escape() {
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}
  printf '%s' "$s"
}

sev_color() {
  case "$1" in CRITICAL) printf '%s' "$C_MAG";; HIGH) printf '%s' "$C_RED";; MEDIUM) printf '%s' "$C_YEL";; LOW) printf '%s' "$C_BLU";; *) printf '%s' "$C_DIM";; esac
}

# ---------- policy ----------
fix_allowed() {   # is this finding ID in the auto-fix policy?
  local id=$1 x
  for x in $AUTO_FIX_IDS; do
    [[ $x == ALL || $x == "$id" ]] && return 0
    [[ $x == *-ALL && $id == "${x%ALL}"* ]] && return 0   # prefix wildcard, e.g. KRN-ALL
  done
  return 1
}

# pass_check ID "title"
pass_check() {
  ((COUNT_PASS++))
  log_line PASS "$1 | PASS | $2"
  vsay "  ${C_GRN}[PASS]${C_RST} $1 $2"
}

# report_finding ID SEVERITY "title" "detail" "remediation text" [fix_function [args...]]
report_finding() {
  local id=$1 sev=$2 title=$3 detail=$4 remediation=$5 fix=${6:-}
  local -a fargs=("${@:7}")
  (( $(sev_rank "$sev") < $(sev_rank "$MIN_SEVERITY") )) && return 0

  local status="OPEN" auto="no"
  if [[ -n $fix ]]; then
    auto="available"
    if fix_allowed "$id"; then
      auto="policy-allowed"
      if (( REMEDIATE )); then
        if (( DRY_RUN )); then
          status="WOULD_FIX"; ((COUNT_WOULD++))
        elif "$fix" "${fargs[@]}"; then
          status="FIXED"; ((COUNT_FIXED++))
        else
          status="FIX_FAILED"; ((COUNT_FIXFAILED++))
        fi
      fi
    fi
  fi
  [[ $status == OPEN ]] && ((COUNT_OPEN++))
  ((SEV_COUNT[$sev]++))

  # Log format: timestamp | severity | id | status | title | detail | remediation
  log_line "$sev" "$id | $status | $title | $detail | remediation: $remediation"
  FINDINGS_JSON+=("{\"timestamp\":\"$(date '+%Y-%m-%dT%H:%M:%S%z')\",\"id\":\"$id\",\"severity\":\"$sev\",\"status\":\"$status\",\"title\":\"$(json_escape "$title")\",\"detail\":\"$(json_escape "$detail")\",\"remediation\":\"$(json_escape "$remediation")\",\"autofix\":\"$auto\"}")

  local sc; sc=$(sev_color "$sev")
  say "  ${sc}[$sev]${C_RST} $id $title"
  [[ -n $detail ]] && say "      ${C_DIM}$detail${C_RST}"
  case $status in
    FIXED)      say "      ${C_GRN}-> FIXED:${C_RST} $remediation" ;;
    WOULD_FIX)  say "      ${C_YEL}-> dry-run, would fix:${C_RST} $remediation" ;;
    FIX_FAILED) say "      ${C_RED}-> auto-fix FAILED${C_RST} (see log); manual: $remediation" ;;
    *)          say "      -> remediation: $remediation" ;;
  esac
}

# ---------- backup / rollback ----------
ensure_session() {
  (( SESSION_READY )) && return 0
  BACKUP_SESSION_DIR="$BACKUP_DIR/$SESSION_ID"
  mkdir -p "$BACKUP_SESSION_DIR/files" || die "cannot create backup dir $BACKUP_SESSION_DIR"
  chmod 700 "$BACKUP_DIR" "$BACKUP_SESSION_DIR"
  : >"$BACKUP_SESSION_DIR/manifest.tsv"
  SESSION_READY=1
}

manifest_add() { ensure_session; ( IFS=$'\t'; printf '%s\n' "$*" ) >>"$BACKUP_SESSION_DIR/manifest.tsv"; }

backup_file() {   # copy a file once per session so it can be restored
  local f=$1
  [[ -n "${_BACKED_UP[$f]:-}" ]] && return 0
  _BACKED_UP[$f]=1; ensure_session
  if [[ -e $f ]]; then
    local b="$BACKUP_SESSION_DIR/files/${f//\//__}"
    cp -a "$f" "$b" || return 1
    manifest_add FILE "$f" "$b"
  else
    manifest_add NEWFILE "$f"
  fi
}

record_perm() {   # remember mode + owner of a path before chmod/chown
  local p=$1
  [[ -n "${_BACKED_UP[perm:$p]:-}" ]] && return 0
  _BACKED_UP[perm:$p]=1
  manifest_add PERM "$p" "$(stat -c '%a' "$p")" "$(stat -c '%U:%G' "$p")"
}

restore_from_backup() {   # restore one file from this session (used for failed validation)
  local f=$1 b="$BACKUP_SESSION_DIR/files/${1//\//__}"
  if [[ -e $b ]]; then cp -a "$b" "$f"; else rm -f "$f"; fi
}

list_backups() {
  [[ -d $BACKUP_DIR ]] || { echo "No backups in $BACKUP_DIR"; return 0; }
  local d
  for d in "$BACKUP_DIR"/*/; do
    [[ -f ${d}manifest.tsv ]] || continue
    printf '%s  (%s actions)\n' "$(basename "$d")" "$(wc -l <"${d}manifest.tsv")"
  done
}

rollback_session() {
  local id=$1
  [[ $id == latest ]] && id=$(ls -1 "$BACKUP_DIR" 2>/dev/null | sort | tail -1)
  local dir="$BACKUP_DIR/$id" manifest="$BACKUP_DIR/$id/manifest.tsv"
  [[ -n $id && -f $manifest ]] || die "no such backup session: '$id' (try --list-backups)"
  say "Rolling back session $id ..."
  local kind a b c ssh_touched=0
  while IFS=$'\t' read -r kind a b c; do
    case $kind in
      FILE)    cp -a "$b" "$a" && say "  restored file   $a"; [[ $a == *sshd_config* ]] && ssh_touched=1 ;;
      NEWFILE) rm -f "$a"      && say "  removed new file $a"; [[ $a == *sshd_config* ]] && ssh_touched=1 ;;
      PERM)    chmod "$b" "$a"; chown "$c" "$a" 2>/dev/null; say "  restored perms  $a -> $b $c" ;;
      SYSCTL)  sysctl -w "$a=$b" >/dev/null 2>&1 && say "  restored sysctl $a=$b" ;;
      SERVICE) command -v systemctl >/dev/null || continue
               [[ $b == 1 ]] && systemctl enable "$a" >/dev/null 2>&1
               [[ $c == 1 ]] && systemctl start  "$a" >/dev/null 2>&1
               say "  restored service $a (enabled=$b active=$c)" ;;
    esac
  done < <(tac "$manifest")
  (( ssh_touched )) && declare -F reload_sshd >/dev/null && reload_sshd
  say "Rollback complete."
}

# ---------- misc ----------
need_root() { [[ $EUID -eq 0 ]]; }
have() { command -v "$1" >/dev/null 2>&1; }
