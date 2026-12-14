# secaudit - Security Audit & Hardening Automation Suite

A modular Bash tool that audits a Linux server for common misconfigurations, logs every
finding with a timestamp, severity and remediation action, and can **automatically fix a
policy-approved subset with full backup and rollback**.

Tested design target: Ubuntu 20.04+/Debian 11+ and CentOS/RHEL/Rocky 7+ (bash 4.2+, GNU coreutils,
`awk`, `sed`, `grep`, `find`, `stat`; `ss`, `systemctl`, `sysctl` used when present). No packages to install.

## Quick start

```bash
unzip secaudit.zip && cd secaudit
./secaudit.sh                         # audit only (safe; works without root, with reduced coverage)
sudo ./secaudit.sh -p quick           # fast scan
sudo ./secaudit.sh -n                 # dry-run: show what remediation WOULD change
sudo ./secaudit.sh -r                 # remediate (asks for confirmation; backs up everything first)
sudo ./secaudit.sh --list-backups
sudo ./secaudit.sh --rollback latest  # undo
bash tests/run_tests.sh               # sandbox test-suite (touches no real system files)
```

## Layout

| Path | Purpose |
|------|---------|
| `secaudit.sh` | Orchestrator: option parsing, config/profile loading, check dispatch, reports, exit code |
| `lib/common.sh` | Logging, `report_finding`, policy gate, backup / rollback engine |
| `checks/NN_name.sh` | One module per check family; each defines `check_<name>` (auto-discovered) |
| `conf/secaudit.conf` | Thresholds, allow-lists and the auto-fix policy (`AUTO_FIX_IDS`) |
| `profiles/*.profile` | Scan profiles: `quick`, `standard`, `strict` (or pass your own file) |
| `tests/run_tests.sh` | Audit -> dry-run -> remediate -> rollback tests in a temp sandbox |

## Checks (7 modules, 25+ individual checks)

| ID | Check | Severity | Auto-fix |
|----|-------|----------|----------|
| SSH-001..005 | PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, X11Forwarding, MaxAuthTries | HIGH/MED/CRIT/LOW | yes (drop-in or top-of-file, validated with `sshd -t`) |
| ACC-010..013 | `login.defs` PASS_MAX_DAYS / MIN_DAYS / MIN_LEN / WARN_AGE | MED/LOW | yes |
| ACC-001 | Accounts with empty passwords | CRITICAL | opt-in (locks account) |
| ACC-002 / 020 / 030 | Extra UID 0 accounts, pwquality minlen, sudo NOPASSWD | CRIT/MED | report only |
| NET-001 | Listening ports vs. `ALLOWED_PORTS`; `RISKY_PORTS` flagged HIGH | MED/HIGH | report only |
| NET-010 | Host firewall active (ufw/firewalld/nftables/iptables) | HIGH | report only (lock-out risk) |
| FS-001 | Sensitive file modes (`/etc/shadow`, `sshd_config`, ...) | HIGH | yes |
| FS-010 / 011 | World-writable files / dirs without sticky bit | MEDIUM | yes |
| FS-020 / 030 | Unowned files, unexpected SUID/SGID binaries | LOW | report only |
| KRN-001..n | sysctl policy (redirects, rp_filter, ASLR, ...) | MEDIUM | yes (persisted in `/etc/sysctl.d/99-secaudit.conf`) |
| SVC-001 | Legacy services (telnet, rsh, vsftpd, ...) enabled/running | MEDIUM | opt-in |
| UPD-001 | Pending security updates (apt / dnf / yum, cached metadata) | HIGH | report only |

## Command-line options

```
-p, --profile NAME     quick | standard | strict | path-to-profile
-c, --config FILE      alternate config file
-m, --checks LIST      e.g. ssh,accounts         -x, --exclude LIST   skip checks
-s, --min-severity S   INFO|LOW|MEDIUM|HIGH|CRITICAL
    --fail-on S        exit 1 if an unfixed finding >= S exists (default HIGH)
-f, --format FMT       text | json | both (json report beside the log)
-r, --remediate  -n, --dry-run  -y, --yes
    --rollback ID|latest   --list-backups   --list-checks
-l, --log-dir DIR  -b, --backup-dir DIR  -q  -v  --no-color
```
Precedence: built-in defaults < `secaudit.conf` < profile < command line.
Exit codes: `0` clean, `1` open findings >= `--fail-on`, `2` error.

## Log format

Written to `/var/log/secaudit/secaudit-<host>-<session>.log` (or `~/.local/share/secaudit/logs` when not root):

```
2026-12-14T16:18:55+0000 | HIGH     | SSH-001 | FIXED | SSH: PermitRootLogin is 'yes' (policy: 'no') | <why> | remediation: Set 'PermitRootLogin no' in sshd_config and reload sshd
```
`timestamp | severity | id | status | title | detail | remediation`. Status is `OPEN`, `FIXED`, `FIX_FAILED`
or `WOULD_FIX`. With `--format json` a machine-readable report is written alongside for SIEM/fleet aggregation.

## Safe, reversible remediation

1. **Policy gate** - only IDs in `AUTO_FIX_IDS` are ever changed (`ALL`, exact IDs and prefix wildcards like `KRN-ALL`).
2. **Dry-run** - `--dry-run` lists every change without making it.
3. **Confirmation** - interactive prompt, or `--yes` for automation; refuses to run unattended without it.
4. **Backups** - before any change the original file / mode / owner / sysctl value / service state is recorded in
   `/var/backups/secaudit/<session>/manifest.tsv`.
5. **Validation** - `sshd -t` runs after SSH edits; on failure the files are restored automatically.
6. **Rollback** - `--rollback <session>` replays the manifest in reverse (files, permissions, sysctl, services).

## Fleet use

```bash
for h in $(cat hosts.txt); do
  scp -qr secaudit "$h":/tmp/ && ssh "$h" 'sudo /tmp/secaudit/secaudit.sh -q -f json --no-color' ; done
# or cron:  0 3 * * 1  root  /opt/secaudit/secaudit.sh -q -f json -p standard
```

## Limitations (please read)

- Not a replacement for CIS/OpenSCAP/Lynis; it covers a focused, commonly-exploited baseline.
- SSH password-auth policy defaults to `no`: **make sure key-based login works before remediating** or set
  `SSH_PASSWORD_AUTH="yes"` in the config. The firewall check is report-only to avoid lock-outs.
- Filesystem scans stay on one filesystem (`-xdev`), cover only `WW_SCAN_PATHS`, are time-limited and capped.
- Update check reads cached package metadata; run `apt update` / `dnf makecache` first for accuracy.
- Rollback restores recorded state; it cannot undo changes made by other tools afterwards. Locked accounts
  (ACC-001) are restored via the `/etc/shadow` backup.
- Config and profiles are *sourced as bash*; as root the tool refuses files that are not root-owned and
  non-group/world-writable. Treat them as code.
- Some checks need root (shadow, `sshd -T`, firewall state); without root they are skipped and noted.
- Tested on a modern Ubuntu sandbox; CentOS/RHEL paths (dnf/yum, firewalld) follow the same logic but
  validate on your own image before wide rollout.

## Extending

Add `checks/80_mycheck.sh` with a `# DESC:` line and a `check_mycheck` function that calls
`pass_check ID "title"` or `report_finding ID SEV "title" "detail" "remediation" [fix_fn args...]`.
It is auto-discovered; add the name to a profile's `CHECKS`.
