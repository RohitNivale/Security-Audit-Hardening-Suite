#!/usr/bin/env bash
# Sandbox tests: audit -> dry-run -> remediate -> verify -> rollback, using throw-away config files.
# Never touches real system files (SSHD_CONFIG, LOGIN_DEFS and SENSITIVE_FILES point into a temp dir).
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0; fail=0
ok()  { echo "  ok   - $1"; ((pass++)); }
bad() { echo "  FAIL - $1"; ((fail++)); }
assert() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

cat >"$T/sshd_config" <<'S'
PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
S
printf 'PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\n' >"$T/login.defs"
echo secret >"$T/shadowlike"; chmod 666 "$T/shadowlike"

# test config = real config + overrides pointing at the sandbox
cp "$ROOT/conf/secaudit.conf" "$T/test.conf"
cat >>"$T/test.conf" <<C
SSHD_CONFIG="$T/sshd_config"; SSHD_DROPIN_DIR="$T/none"
LOGIN_DEFS="$T/login.defs"; PWQUALITY_CONF="$T/none"
SENSITIVE_FILES=("$T/shadowlike:640")
ALLOW_NONROOT_FIX=1
C
run() { "$ROOT/secaudit.sh" -c "$T/test.conf" --no-color -q -l "$T/logs" -b "$T/bk" "$@"; }

echo "[1] audit only"
run -m ssh,accounts,filesystem -x filesystem -f json >/dev/null; rc=$?
assert "exit code 1 when HIGH findings are open" "[[ $rc -eq 1 ]]"
assert "log file written with severity + timestamp" "grep -qE '^20[0-9]{2}-.* \| HIGH +\| SSH-001' $T/logs/*.log"
assert "json report written" "grep -q '\"id\":\"SSH-001\"' $T/logs/*.json"
assert "audit does not modify files" "grep -q 'PermitRootLogin yes' $T/sshd_config"

echo "[2] dry-run"
run -m ssh,accounts -n >/dev/null
assert "dry-run changes nothing" "grep -q 'PermitRootLogin yes' $T/sshd_config && grep -q 99999 $T/login.defs"
assert "dry-run logged WOULD_FIX" "grep -q WOULD_FIX $T/logs/*.log"

echo "[3] remediate"
run -m ssh,accounts -r -y >/dev/null
first_val() { awk -v k="$2" '$1==k{print $2; exit}' "$1"; }
assert "PermitRootLogin now 'no'" "[[ \$(first_val $T/sshd_config PermitRootLogin) == no ]]"
assert "old directive commented out" "grep -q 'secaudit-disabled: PermitRootLogin yes' $T/sshd_config"
assert "PASS_MAX_DAYS now 90" "grep -qE '^PASS_MAX_DAYS[[:space:]]+90' $T/login.defs"
assert "FIXED recorded in log" "grep -q '| FIXED |' $T/logs/*.log"
run -m filesystem -r -y -s HIGH >/dev/null
assert "sensitive file chmod to 640" "[[ \$(stat -c %a $T/shadowlike) == 640 ]]"

echo "[4] re-audit is clean for fixed items"
out=$(run -m ssh,accounts -s MEDIUM -v 2>&1); 
assert "SSH-001 no longer reported" "! grep -q 'SSH-001' <<<\"\$(run -m ssh,accounts -s MEDIUM; true)\""

echo "[5] rollback"
for id in $(ls "$T/bk"); do run --rollback "$id" >/dev/null; done
assert "sshd_config restored" "grep -q '^PermitRootLogin yes' $T/sshd_config && ! grep -q secaudit $T/sshd_config"
assert "login.defs restored" "grep -q 99999 $T/login.defs"
assert "file mode restored to 666" "[[ \$(stat -c %a $T/shadowlike) == 666 ]]"

echo; echo "passed=$pass failed=$fail"; [[ $fail -eq 0 ]]
