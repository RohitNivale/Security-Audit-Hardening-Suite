# strict: all checks with tighter thresholds (e.g. for internet-facing servers).
CHECKS="ssh accounts network filesystem kernel services updates"
MIN_SEVERITY="LOW"
PASS_MAX_DAYS_LIMIT=60
PASS_MIN_LEN_LIMIT=14
SSH_MAX_AUTH_TRIES=3
PENDING_SECURITY_UPDATES_MAX=0
AUTO_FIX_IDS="ALL"
