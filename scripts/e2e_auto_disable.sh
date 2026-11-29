#!/bin/bash
# End-to-end: an auto_disable rule really removes the person (Phase 2 S5 of
# ldap_manager/design_documents/PLAN_security_and_function_gaps.md).
#
# The full flow, across every service involved:
#   rule (audit-api) -> events (ldap_manager publishes to fileengine:audit)
#   -> incident (audit-rules) -> POST /internal/users/suspend (ldap_manager)
#   -> roles gone in LDAP, tenant keys purged, revocation epoch in Redis
#   -> the person's existing bearer refused by every door.
#
# A disposable user is created, so nothing real is suspended. The rule matches
# `auth / webdav_cred_create / ok` — a service-credential creation, which only
# the disposable user does during the run — at threshold 3, grouped by actor.
# NOTE: while the rule exists (about a minute) ANY member of the tenant who
# creates 3 WebDAV/MCP keys within 5 minutes would be removed too. Do not run
# this while someone is creating keys in the tenant.
#
# Asserts:
#   1. capabilities.auto_disable is true (audit-api has AUDIT_ENFORCER_*);
#   2. the disposable user's session works at the bridge, csai, discussion, share;
#   3. after 3 key creations an incident for the rule appears with
#      action_taken=disabled and detail.removed_roles containing "users";
#   4. the user is no longer a member of cn=users in the tenant (LDAP);
#   5. the user's OLD bearer -> 401 at bridge :8090, csai :8092,
#      discussion :8094, share :8101;
#   6. the WebDAV key it created no longer verifies (when the internal secret
#      is available);
#   7. testuser (the tenant admin who made the rule) is unaffected everywhere.
# Cleanup (trap): rule deleted, sessions signed out, user deleted from LDAP,
# revocation-epoch and WebDAV-session keys deleted. The incident row is left:
# it is the audit record of what happened.
#
# Preconditions: the dev stack running WITH this branch's code in audit-rules,
# audit-api, ldap_manager and every door (restart after pulling);
# audit_service/.env has AUDIT_ENFORCER_URL + AUDIT_ENFORCER_SECRET and
# ldap_manager accepts that secret (SUSPEND_INTERNAL_SECRET, else its
# MFA_INTERNAL_SECRET); MailHog (:8025) if the tenant requires 2FA.
#
# Usage:  ./scripts/e2e_auto_disable.sh
# Env: BASE (:8090), AUDIT_URL (:8097), IDM_URL (:8093), CSAI_URL (:8092),
#      DISCUSSION_URL (:8094), SHARE_URL (:8101), FE_TENANT (default),
#      ADMIN_USER/ADMIN_PASS (testuser), SUBJECT_USER/SUBJECT_PASS,
#      LDAP_URL (ldap://localhost:1389), LDAP_ROOT_DN/LDAP_ROOT_PW,
#      LDAP_BASE (dc=rationalboxes,dc=com), REDIS_CLI,
#      IDM_INTERNAL_SECRET (default: read from ../ldap_manager/.env),
#      RULE_CACHE_WAIT (> the engine's 30 s rule cache), INCIDENT_WAIT,
#      CACHE_WAIT (> AUTH_REVOCATION_CACHE_TTL_SECONDS).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=../../http_bridge/tests/lib_login.sh
. "$ROOT/http_bridge/tests/lib_login.sh"

BASE="${BASE:-http://localhost:8090}"; export BASE
AUDIT_URL="${AUDIT_URL:-http://localhost:8097}"
IDM_URL="${IDM_URL:-http://localhost:8093}"
CSAI_URL="${CSAI_URL:-http://localhost:8092}"
DISCUSSION_URL="${DISCUSSION_URL:-http://localhost:8094}"
SHARE_URL="${SHARE_URL:-http://localhost:8101}"
FE_TENANT="${FE_TENANT:-default}"
ADMIN_USER="${ADMIN_USER:-testuser@rationalboxes.com}"
ADMIN_PASS="${ADMIN_PASS:-P@ssword1234567890*}"
SUBJECT_USER="${SUBJECT_USER:-suspendtest@rationalboxes.com}"
SUBJECT_PASS="${SUBJECT_PASS:-Susp3ndTest!23456789}"
LDAP_URL="${LDAP_URL:-ldap://localhost:1389}"
LDAP_ROOT_DN="${LDAP_ROOT_DN:-cn=admin,dc=rationalboxes,dc=com}"
LDAP_ROOT_PW="${LDAP_ROOT_PW:-admin}"
LDAP_BASE="${LDAP_BASE:-dc=rationalboxes,dc=com}"
REDIS_CLI="${REDIS_CLI:-redis-cli -h localhost -p 6379 -a password1 --no-auth-warning}"
RULE_CACHE_WAIT="${RULE_CACHE_WAIT:-35}"
INCIDENT_WAIT="${INCIDENT_WAIT:-30}"
CACHE_WAIT="${CACHE_WAIT:-7}"
if [ -z "${IDM_INTERNAL_SECRET:-}" ] && [ -r "$ROOT/ldap_manager/.env" ]; then
    IDM_INTERNAL_SECRET=$(grep -E '^SERVICE_CRED_INTERNAL_SECRET=' "$ROOT/ldap_manager/.env" | tail -1 | cut -d= -f2-)
    [ -z "$IDM_INTERNAL_SECRET" ] && \
        IDM_INTERNAL_SECRET=$(grep -E '^MFA_INTERNAL_SECRET=' "$ROOT/ldap_manager/.env" | tail -1 | cut -d= -f2-)
fi
IDM_INTERNAL_SECRET="${IDM_INTERNAL_SECRET:-}"

USER_DN="uid=$SUBJECT_USER,ou=users,$LDAP_BASE"
GROUP_DN="cn=users,ou=$FE_TENANT,ou=tenants,$LDAP_BASE"
RULE_ID="e2e_auto_disable_$$"
lc(){ printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }
T=$(lc "$FE_TENANT")

PASS=0; FAIL=0
chk(){ if [ "$2" = "$1" ]; then printf '  \033[32m✓\033[0m %s (-> %s)\n' "$3" "$2"; PASS=$((PASS+1));
       else printf '  \033[31m✗\033[0m %s (want %s got %s)\n' "$3" "$1" "$2"; FAIL=$((FAIL+1)); fi; }
code(){ curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
bearer(){ printf 'Authorization: Bearer %s' "$1"; }
jq_py(){ python3 -c "import sys,json; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
ldap(){ "$1" -x -H "$LDAP_URL" -D "$LDAP_ROOT_DN" -w "$LDAP_ROOT_PW" "${@:2}"; }

# One authenticated GET per door. Each must be a route that verifies the bearer.
door_codes(){  # <token> -> "bridge csai discussion share"
    local h; h=$(bearer "$1")
    printf '%s %s %s %s' \
      "$(code "$BASE/v1/whoami" -H "$h" -H "X-Tenant: $FE_TENANT")" \
      "$(code "$CSAI_URL/whoami" -H "$h" -H "X-Tenant: $FE_TENANT")" \
      "$(code "$DISCUSSION_URL/whoami" -H "$h" -H "X-Tenant: $FE_TENANT")" \
      "$(code "$SHARE_URL/share/v1/links/mine/inbox" -H "$h" -H "X-Tenant: $FE_TENANT")"
}

# ---------------------------------------------------------------- preflight
curl -s -o /dev/null --max-time 3 "$BASE/v1/whoami" || { echo "SKIP: bridge not reachable at $BASE"; exit 0; }
curl -s -o /dev/null --max-time 3 "$AUDIT_URL/healthz" || { echo "SKIP: audit-api not reachable at $AUDIT_URL"; exit 0; }
$REDIS_CLI PING >/dev/null 2>&1 || { echo "SKIP: Redis not reachable via: $REDIS_CLI"; exit 0; }
ldap ldapsearch -b "$LDAP_BASE" -s base dn >/dev/null 2>&1 || { echo "SKIP: LDAP not reachable at $LDAP_URL"; exit 0; }

TOKENS=()
CREATED_USER=0
cleanup(){
    echo "--- cleanup"
    [ -n "${ADMIN_TOKEN:-}" ] && curl -s -o /dev/null --max-time 5 -X DELETE \
        "$AUDIT_URL/v1/security/rules/$RULE_ID?tenant=$FE_TENANT" -H "$(bearer "$ADMIN_TOKEN")"
    for t in "${TOKENS[@]}"; do
        curl -s -o /dev/null --max-time 5 -X DELETE "$BASE/v1/auth/token" -H "$(bearer "$t")"
    done
    if [ "$CREATED_USER" = 1 ]; then
        printf 'dn: %s\nchangetype: modify\ndelete: member\nmember: %s\n' "$GROUP_DN" "$USER_DN" \
            | ldap ldapmodify >/dev/null 2>&1
        ldap ldapdelete "$USER_DN" >/dev/null 2>&1
    fi
    local s; s=$(lc "$SUBJECT_USER")
    for pat in "auth:revoked_user:*:$s" "webdav:session:*:$s"; do
        $REDIS_CLI --scan --pattern "$pat" 2>/dev/null | while read -r k; do
            [ -n "$k" ] && $REDIS_CLI DEL "$k" >/dev/null 2>&1
        done
    done
}
trap cleanup EXIT

echo "=== auto_disable end to end: rule -> incident -> suspend -> every door refuses ==="

# -------------------------------------------------------- disposable subject
if ldap ldapsearch -b "$USER_DN" -s base dn 2>/dev/null | grep -q "^dn:"; then
    echo "FAIL: $USER_DN already exists — remove it (a previous run's leftover?) and re-run"; exit 1
fi
ldap ldapadd >/dev/null <<EOF || { echo "FAIL: could not create $USER_DN"; exit 1; }
dn: $USER_DN
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
objectClass: top
cn: Suspend Test
sn: Test
uid: $SUBJECT_USER
mail: $SUBJECT_USER
userPassword: $SUBJECT_PASS
EOF
CREATED_USER=1
printf 'dn: %s\nchangetype: modify\nadd: member\nmember: %s\n' "$GROUP_DN" "$USER_DN" \
    | ldap ldapmodify >/dev/null || { echo "FAIL: could not add $SUBJECT_USER to $GROUP_DN"; exit 1; }
echo "  created $SUBJECT_USER, member of $GROUP_DN"

ADMIN_TOKEN=$(fe_login "$ADMIN_USER" "$ADMIN_PASS" "$FE_TENANT") || { echo "FAIL: could not log in $ADMIN_USER"; exit 1; }
TOKENS+=("$ADMIN_TOKEN")
SUBJ_TOKEN=$(fe_login "$SUBJECT_USER" "$SUBJECT_PASS" "$FE_TENANT") || { echo "FAIL: could not log in $SUBJECT_USER"; exit 1; }
TOKENS+=("$SUBJ_TOKEN")

# ------------------------------------------------------------------ 1, 2
CAPS=$(curl -s --max-time 10 "$AUDIT_URL/v1/security/rules?tenant=$FE_TENANT" -H "$(bearer "$ADMIN_TOKEN")" \
       | jq_py 'd.get("capabilities",{}).get("auto_disable")')
chk True "$CAPS" "audit-api reports capabilities.auto_disable"
[ "$CAPS" = "True" ] || { echo "  audit-api has no AUDIT_ENFORCER_URL/SECRET — nothing to test"; exit 1; }

chk "200 200 200 200" "$(door_codes "$SUBJ_TOKEN")" "$SUBJECT_USER's session works at bridge csai discussion share"
chk "200 200 200 200" "$(door_codes "$ADMIN_TOKEN")" "$ADMIN_USER's session works at bridge csai discussion share"

# ------------------------------------------------------------------ the rule
RULE=$(cat <<EOF
{"id":"$RULE_ID","description":"e2e: three key creations remove the person",
 "category":"auth","action":"webdav_cred_create","outcome":"ok","group_by":"actor",
 "window_s":300,"threshold":3,"severity":"warn","response":"auto_disable",
 "dry_run":false,"cooldown_s":300,"enabled":true}
EOF
)
chk 200 "$(code -X PUT "$AUDIT_URL/v1/security/rules?tenant=$FE_TENANT" -H "$(bearer "$ADMIN_TOKEN")" \
            -H 'Content-Type: application/json' -d "$RULE")" "tenant rule $RULE_ID saved"
echo "  waiting ${RULE_CACHE_WAIT}s for audit-rules' rule cache to pick it up"
sleep "$RULE_CACHE_WAIT"

# ------------------------------------------------------------------ the events
KEY_ID=""; KEY_SECRET=""
for i in 1 2 3; do
    out=$(curl -s --max-time 10 -X POST "$IDM_URL/v1/me/service-credentials" -H "$(bearer "$SUBJ_TOKEN")" \
          -H "X-Tenant: $FE_TENANT" -H 'Content-Type: application/json' \
          -d "{\"label\":\"e2e-auto-disable-$i\",\"scopes\":[\"webdav\"]}")
    kid=$(printf '%s' "$out" | jq_py 'd.get("key_id","")')
    [ -z "$KEY_ID" ] && { KEY_ID="$kid"; KEY_SECRET=$(printf '%s' "$out" | jq_py 'd.get("secret","")'); }
    chk 1 "$([ -n "$kid" ] && echo 1 || echo 0)" "key creation $i by $SUBJECT_USER (event webdav_cred_create)"
done
if [ -n "$IDM_INTERNAL_SECRET" ] && [ -n "$KEY_ID" ]; then
    VERIFY_BODY="{\"key_id\":\"$KEY_ID\",\"secret\":\"$KEY_SECRET\",\"tenant\":\"$FE_TENANT\",\"scope\":\"webdav\"}"
fi

# ------------------------------------------------------------------ 3
INC=""
for _ in $(seq 1 "$INCIDENT_WAIT"); do
    INC=$(curl -s --max-time 10 "$AUDIT_URL/v1/security/incidents?tenant=$FE_TENANT" -H "$(bearer "$ADMIN_TOKEN")" \
          | python3 -c "
import sys, json
for i in json.load(sys.stdin).get('incidents', []):
    if i.get('rule_id') == '$RULE_ID' and i.get('action_taken') != 'disable_pending':
        print(json.dumps(i)); break" 2>/dev/null)
    [ -n "$INC" ] && break
    sleep 1
done
chk 1 "$([ -n "$INC" ] && echo 1 || echo 0)" "an incident for $RULE_ID was recorded"
[ -z "$INC" ] && INC='{}'
chk "$(lc "$SUBJECT_USER")" "$(lc "$(printf '%s' "$INC" | jq_py 'd.get("group_key","")')")" "the incident's group key is the subject"
chk disabled "$(printf '%s' "$INC" | jq_py 'd.get("action_taken","")')" "incident action_taken"
chk True "$(printf '%s' "$INC" | jq_py '"users" in (d.get("detail") or {}).get("removed_roles",[])')" \
    "incident detail.removed_roles includes users"

# ------------------------------------------------------------------ 4
chk 0 "$(ldap ldapsearch -b "$GROUP_DN" -s base "(member=$USER_DN)" dn 2>/dev/null | grep -c '^dn:')" \
    "$SUBJECT_USER is no longer a member of $GROUP_DN"

# ------------------------------------------------------------------ 5, 6, 7
sleep "$CACHE_WAIT"
chk "401 401 401 401" "$(door_codes "$SUBJ_TOKEN")" "$SUBJECT_USER's old bearer at bridge csai discussion share"
chk 401 "$(code -X POST "$BASE/v1/auth/refresh" -H "$(bearer "$SUBJ_TOKEN")" -H "X-Tenant: $FE_TENANT")" \
    "$SUBJECT_USER's old bearer cannot refresh"
if [ -n "${VERIFY_BODY:-}" ]; then
    chk 401 "$(code -X POST "$IDM_URL/internal/service-cred/verify" -H "X-Internal-Auth: $IDM_INTERNAL_SECRET" \
                -H 'Content-Type: application/json' -d "$VERIFY_BODY")" "the WebDAV key it created no longer verifies"
else
    echo "  (skipped the WebDAV key check: no internal secret or no key)"
fi
chk 1 "$($REDIS_CLI EXISTS "auth:revoked_user:$T:$(lc "$SUBJECT_USER")" 2>/dev/null)" \
    "revocation epoch auth:revoked_user:$T:$(lc "$SUBJECT_USER") written"
chk "200 200 200 200" "$(door_codes "$ADMIN_TOKEN")" "$ADMIN_USER is unaffected at bridge csai discussion share"
chk 1 "$(ldap ldapsearch -b "$GROUP_DN" -s base "(member=uid=$ADMIN_USER,ou=users,$LDAP_BASE)" dn 2>/dev/null | grep -c '^dn:')" \
    "$ADMIN_USER is still a member of $GROUP_DN"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
