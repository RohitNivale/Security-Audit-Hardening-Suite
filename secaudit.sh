#!/usr/bin/env bash
# secaudit.sh - Security Audit & Hardening Automation Suite (main orchestrator)
# Usage: secaudit.sh [options]   (see --help or README.md)
set -o pipefail
umask 077

VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

# ---------- built-in defaults (lowest precedence) ----------
CONFIG_FILE="$SCRIPT_DIR/conf/secaudit.conf"
PROFILE="standard"
CHECKS=""; EXCLUDE=""
MIN_SEVERITY="LOW"; LOG_DIR=""; BACKUP_DIR=""
REMEDIATE=0; DRY_RUN=0; ASSUME_YES=0; QUIET=0; VERBOSE=0; NO_COLOR=0
ALLOW_NONROOT_FIX=0; FAIL_ON="HIGH"; FORMAT="text"
FIND_TIMEOUT=120; MAX_FINDINGS_PER_CHECK=50
AUTO_FIX_IDS=""
ROLLBACK_ID=""; ACTION="audit"
# CLI overrides (empty = not given)
O_PROFILE="" O_CONFIG="" O_CHECKS="" O_EXCLUDE="" O_SEV="" O_LOG="" O_BACKUP="" O_FAIL="" O_FORMAT=""

usage() { cat <<USAGE
secaudit $VERSION - Linux security audit & hardening suite

Usage: $0 [options]

Scan options:
  -p, --profile NAME     scan profile: quick | standard | strict | <file in profiles/> (default: standard)
  -c, --config FILE      configuration file (default: conf/secaudit.conf)
  -m, --checks LIST      comma-separated checks to run (overrides profile), e.g. ssh,accounts
  -x, --exclude LIST     comma-separated checks to skip
  -s, --min-severity S   report only INFO|LOW|MEDIUM|HIGH|CRITICAL and above
      --fail-on S        exit 1 if any open finding >= S (default HIGH)
  -f, --format FMT       report format written next to the log: text | json | both (default text)
  -l, --log-dir DIR      where logs/reports are stored

Remediation:
  -r, --remediate        apply fixes for findings allowed by AUTO_FIX_IDS (root only)
  -n, --dry-run          show what --remediate would change; modifies nothing
  -y, --yes              do not ask for confirmation before remediating
      --rollback ID      undo a remediation session ('latest' for the newest)
      --list-backups     list remediation sessions available for rollback
  -b, --backup-dir DIR   where pre-change backups are stored

Other:
      --list-checks      list available checks and profiles
  -q, --quiet            only print the summary         -v, --verbose   also print passed checks
      --no-color         disable colours                -h, --help      this text
      --version

Exit codes: 0 clean | 1 open findings >= --fail-on | 2 usage/runtime error
USAGE
}

# ---------- argument parsing ----------
while (( $# )); do
  case "$1" in
    -p|--profile) O_PROFILE=${2:?}; shift 2;;
    -c|--config) O_CONFIG=${2:?}; shift 2;;
    -m|--checks) O_CHECKS=${2:?}; shift 2;;
    -x|--exclude) O_EXCLUDE=${2:?}; shift 2;;
    -s|--min-severity) O_SEV=${2^^}; shift 2;;
    --fail-on) O_FAIL=${2^^}; shift 2;;
    -f|--format) O_FORMAT=${2:?}; shift 2;;
    -l|--log-dir) O_LOG=${2:?}; shift 2;;
    -b|--backup-dir) O_BACKUP=${2:?}; shift 2;;
    -r|--remediate) REMEDIATE=1; shift;;
    -n|--dry-run) REMEDIATE=1; DRY_RUN=1; shift;;
    -y|--yes) ASSUME_YES=1; shift;;
    --rollback) ACTION=rollback; ROLLBACK_ID=${2:?}; shift 2;;
    --list-backups) ACTION=list-backups; shift;;
    --list-checks) ACTION=list-checks; shift;;
    -q|--quiet) QUIET=1; shift;;
    -v|--verbose) VERBOSE=1; shift;;
    --no-color) NO_COLOR=1; shift;;
    --version) echo "secaudit $VERSION"; exit 0;;
    -h|--help) usage; exit 0;;
    *) usage >&2; die "unknown option: $1";;
  esac
done
setup_colors

# ---------- config + profile loading ----------
load_file() {   # refuse to source files that non-owners could have tampered with
  local f=$1
  [[ -r $f ]] || die "cannot read $f"
  if need_root; then
    local mode owner; mode=$(stat -c '%a' "$f"); owner=$(stat -c '%u' "$f")
    (( (8#$mode & 8#022) == 0 )) && [[ $owner == 0 ]] || die "$f must be owned by root and not group/world-writable (mode $mode)"
  fi
  # shellcheck disable=SC1090
  source "$f"
}
[[ -n $O_CONFIG ]] && CONFIG_FILE=$O_CONFIG
load_file "$CONFIG_FILE"
[[ -n $O_PROFILE ]] && PROFILE=$O_PROFILE
if [[ -f $PROFILE ]]; then PROFILE_FILE=$PROFILE; else PROFILE_FILE="$SCRIPT_DIR/profiles/$PROFILE.profile"; fi
[[ -f $PROFILE_FILE ]] || die "unknown profile '$PROFILE' (see --list-checks)"
load_file "$PROFILE_FILE"
# CLI wins over config/profile
[[ -n $O_CHECKS  ]] && CHECKS=${O_CHECKS//,/ }
[[ -n $O_EXCLUDE ]] && EXCLUDE=${O_EXCLUDE//,/ }
[[ -n $O_SEV     ]] && MIN_SEVERITY=$O_SEV
[[ -n $O_FAIL    ]] && FAIL_ON=$O_FAIL
[[ -n $O_FORMAT  ]] && FORMAT=$O_FORMAT
[[ -n $O_LOG     ]] && LOG_DIR=$O_LOG
[[ -n $O_BACKUP  ]] && BACKUP_DIR=$O_BACKUP
EXCLUDE=${EXCLUDE//,/ }
[[ -z $CHECKS ]] && CHECKS="ssh accounts network filesystem kernel services updates"

for s in "$MIN_SEVERITY" "$FAIL_ON"; do
  [[ $s =~ ^(INFO|LOW|MEDIUM|HIGH|CRITICAL)$ ]] || die "invalid severity '$s'"
done
[[ $FORMAT =~ ^(text|json|both)$ ]] || die "invalid format '$FORMAT'"

if need_root; then : "${LOG_DIR:=/var/log/secaudit}"; : "${BACKUP_DIR:=/var/backups/secaudit}"
else base="${XDG_DATA_HOME:-$HOME/.local/share}/secaudit"; : "${LOG_DIR:=$base/logs}"; : "${BACKUP_DIR:=$base/backups}"; fi

# ---------- discover check modules ----------
declare -A CHECK_FILE=() CHECK_DESC=()
CHECK_ORDER=()
for f in "$SCRIPT_DIR"/checks/*.sh; do
  n=$(basename "$f" .sh); n=${n#[0-9][0-9]_}
  CHECK_FILE[$n]=$f; CHECK_ORDER+=("$n")
  CHECK_DESC[$n]=$(sed -n 's/^# DESC: *//p;' "$f" | head -1)
done

case $ACTION in
  list-checks)
    echo "Checks:"; for n in "${CHECK_ORDER[@]}"; do printf '  %-12s %s\n' "$n" "${CHECK_DESC[$n]}"; done
    echo; echo "Profiles:"; for p in "$SCRIPT_DIR"/profiles/*.profile; do printf '  %-10s %s\n' "$(basename "$p" .profile)" "$(sed -n '1s/^# *//p' "$p")"; done
    exit 0;;
  list-backups) list_backups; exit 0;;
  rollback)
    need_root || (( ALLOW_NONROOT_FIX )) || die "rollback requires root"
    rollback_session "$ROLLBACK_ID"; exit 0;;
esac

# ---------- preflight ----------
for c in awk sed grep find stat; do have "$c" || die "required command missing: $c"; done
if (( REMEDIATE && ! DRY_RUN )); then
  need_root || (( ALLOW_NONROOT_FIX )) || die "--remediate requires root (use sudo), or use --dry-run"
fi
mkdir -p "$LOG_DIR" || die "cannot create log dir $LOG_DIR"
chmod 700 "$LOG_DIR" 2>/dev/null
HOST=$(hostname -s 2>/dev/null || echo unknown)
SESSION_ID="$(date +%Y%m%d-%H%M%S)-$$"
LOG_FILE="$LOG_DIR/secaudit-$HOST-$SESSION_ID.log"
: >"$LOG_FILE" || die "cannot write $LOG_FILE"

for c in $CHECKS; do
  [[ -n ${CHECK_FILE[$c]:-} ]] || die "unknown check '$c' (see --list-checks)"
done
for c in $CHECKS; do
  [[ " $EXCLUDE " == *" $c "* ]] && continue
  # shellcheck disable=SC1090
  source "${CHECK_FILE[$c]}"
done

if (( REMEDIATE && ! DRY_RUN && ! ASSUME_YES )); then
  if [[ -t 0 ]]; then
    printf 'Remediation will modify this system (backups: %s).\nFix policy: %s\nProceed? [y/N] ' "$BACKUP_DIR" "$AUTO_FIX_IDS"
    read -r ans; [[ $ans =~ ^[Yy] ]] || die "aborted by user"
  else die "remediation needs confirmation; pass --yes in non-interactive mode"; fi
fi

# ---------- run ----------
mode="AUDIT"; (( REMEDIATE )) && mode="REMEDIATE"; (( DRY_RUN )) && mode="DRY-RUN"
log_line INFO "secaudit $VERSION start host=$HOST mode=$mode profile=$PROFILE user=$(id -un) checks='$CHECKS'"
say "${C_BLD}secaudit $VERSION${C_RST} | host=$HOST | mode=$mode | profile=$PROFILE | $(date '+%F %T')"
say "log: $LOG_FILE"
need_root || say "${C_YEL}note: running without root - some checks will be skipped or limited${C_RST}"

for c in "${CHECK_ORDER[@]}"; do
  [[ " $CHECKS " == *" $c "* ]] || continue
  [[ " $EXCLUDE " == *" $c "* ]] && { say; say "== $c (excluded)"; continue; }
  say; say "${C_BLD}== $c${C_RST} - ${CHECK_DESC[$c]}"
  log_line INFO "running check: $c"
  "check_$c"
done

# ---------- reports ----------
if [[ $FORMAT == json || $FORMAT == both ]]; then
  JSON_FILE="${LOG_FILE%.log}.json"
  { printf '{"host":"%s","version":"%s","mode":"%s","profile":"%s","generated":"%s","session":"%s","findings":[\n' "$HOST" "$VERSION" "$mode" "$PROFILE" "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$SESSION_ID"
    (IFS=,; printf '%s\n' "${FINDINGS_JSON[*]}" | sed 's/},{/},\n{/g'); printf ']}\n'; } >"$JSON_FILE"
fi

say; say "${C_BLD}== Summary${C_RST}"
say "  passed: $COUNT_PASS | open: $COUNT_OPEN | fixed: $COUNT_FIXED | fix failed: $COUNT_FIXFAILED | would fix (dry-run): $COUNT_WOULD"
say "  by severity: CRITICAL=${SEV_COUNT[CRITICAL]} HIGH=${SEV_COUNT[HIGH]} MEDIUM=${SEV_COUNT[MEDIUM]} LOW=${SEV_COUNT[LOW]}"
say "  log: $LOG_FILE"; [[ -n ${JSON_FILE:-} ]] && say "  json: $JSON_FILE"
(( SESSION_READY )) && say "  rollback: $0 --rollback $SESSION_ID"
log_line INFO "finished passed=$COUNT_PASS open=$COUNT_OPEN fixed=$COUNT_FIXED failed=$COUNT_FIXFAILED"

# exit status: open (or failed-to-fix) findings at/above threshold
rc=0; t=$(sev_rank "$FAIL_ON")
for sv in INFO LOW MEDIUM HIGH CRITICAL; do
  (( $(sev_rank $sv) >= t )) || continue
  # a finding is "still open" if not fixed; recompute from JSON records
  for rec in "${FINDINGS_JSON[@]}"; do
    [[ $rec == *"\"severity\":\"$sv\""* && $rec != *'"status":"FIXED"'* ]] && rc=1
  done
done
exit $rc
