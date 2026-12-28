#!/usr/bin/env bash
# Runs the lab scenarios against `docker compose up` in this directory.
# Exits non-zero if any scenario does not get the expected status.
#
#   docker compose run --rm --no-deps demo [attacks/<n>-<name>.sh ...]
#   ./demo.sh [attacks/<n>-<name>.sh ...]
#
# In the `demo` container (LAB_IN_COMPOSE set) it needs nothing but the
# lab; run from a checkout it needs cargo, curl, jq, openssl and docker.
# With arguments it runs only those attack demos.
set -euo pipefail

cd "$(dirname "$0")/../.."
only=("$@")
# Logs and audit records from before this run are not looked at.
started=$(date +%s)

# Where the lab is, and how to reach the SPIRE agent and the containers'
# logs, from the demo container or from the host.
if [ -n "${LAB_IN_COMPOSE:-}" ]; then
  bin=$LAB_BIN
  URL=http://envoy:10000
  MTLS_TARGET=envoy:10443
  AGW_URL=http://agentgateway:10001
  VIEW_URL=http://visado:8080
  JAEGER_URL=http://jaeger:16686
  # spire_as <user> <spire-agent args...>
  spire_as() { local u=$1; shift; runuser -u "$u" -- spire-agent "$@"; }
  # in_lab <command...>: runs it from a container that is not a proxy.
  in_lab() { sh -c "$*"; }
  # The Docker API through docker-proxy (compose.yaml), which refuses
  # anything but reading containers.
  DOCKER_API=http://docker-proxy:2375
  docker_api() { curl -s "$DOCKER_API$1"; }
  project=$(docker_api "/containers/$(hostname)/json" | jq -r '.Config.Labels["com.docker.compose.project"]')
  # service_id <service>: the id of the service's container.
  service_id() {
    docker_api "/containers/json?filters=$(jq -rn --arg p "$project" --arg s "$1" \
      '{label: ["com.docker.compose.project=\($p)", "com.docker.compose.service=\($s)"]} | @json | @uri')" |
      jq -r '.[0].Id'
  }
  # service_logs <service>: the service's log lines.
  service_logs() {
    # The Docker API frames each line with an 8-byte header; keep the JSON.
    docker_api "/containers/$(service_id "$1")/logs?stdout=1&stderr=1&since=$started" | tr -d '\000' | grep -a -o '{".*'
  }
else
  cargo build -q -p visado-testkit --examples
  bin=./target/debug/examples
  URL=http://127.0.0.1:10000
  MTLS_TARGET=127.0.0.1:10443
  AGW_URL=http://127.0.0.1:10001
  VIEW_URL=http://127.0.0.1:8080
  JAEGER_URL=http://127.0.0.1:16686
  lab() { docker compose -f deploy/lab/compose.yaml "$@"; }
  spire_as() { local u=$1; shift; lab exec -T -u "$u" spire-agent spire-agent "$@"; }
  in_lab() { lab exec -T spire-agent sh -c "$*"; }
  service_logs() { lab logs --no-log-prefix --since "$started" "$1"; }
fi

tmp=$(mktemp)
hdrs=$(mktemp)
svids=$(mktemp -d)
trap 'rm -rf "$tmp" "$hdrs" "$svids"' EXIT

# Each workload fetches its WIT-SVID and private key from the SPIRE agent's
# Workload API, as the Unix user the agent attests it by.
for workload in agent-a agent-b agent-z; do
  for i in $(seq 60); do
    if spire_as "$workload" api fetch wit -socketPath /run/spire/agent/api.sock -output json \
      > "$svids/$workload.json" 2>/dev/null; then
      break
    fi
    if [ "$i" = 60 ]; then
      echo "no WIT-SVID for $workload from the SPIRE agent" >&2
      exit 1
    fi
    sleep 1
  done
  echo "      SPIRE issued a WIT-SVID for spiffe://td.example/$workload"
done

# agent-a's X.509-SVID, its key and the td.example X.509 bundle, written by
# `spire-agent api fetch x509 -write`.
mkdir -m 777 "$svids/x509-agent-a"
if [ -n "${LAB_IN_COMPOSE:-}" ]; then
  chmod 755 "$svids"
  spire_as agent-a api fetch x509 -socketPath /run/spire/agent/api.sock -write "$svids/x509-agent-a" >/dev/null
else
  lab exec -T -u agent-a spire-agent sh -c '
    d=$(mktemp -d) &&
    spire-agent api fetch x509 -socketPath /run/spire/agent/api.sock -write "$d" >/dev/null &&
    tar -C "$d" -cf - . && rm -rf "$d"' | tar -C "$svids/x509-agent-a" -xf -
fi
echo "      SPIRE issued an X.509-SVID for spiffe://td.example/agent-a"

# A certificate for agent-a's SPIFFE ID from a CA SPIRE does not know.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /O=elsewhere -addext subjectAltName=URI:spiffe://td.example/agent-a \
  -keyout "$svids/other.key" -out "$svids/other.pem" 2>/dev/null

# agent-a's JWT-SVIDs: one for visado's audience, one for another service.
jwt_svid() {
  spire_as agent-a api fetch jwt -audience "$1" -socketPath /run/spire/agent/api.sock -output json |
    jq -r '[.[] | .svids? // empty | .[0].svid][0]'
}
jwt_tools=$(jwt_svid http://tools.td.example)
jwt_other=$(jwt_svid http://other.td.example)
echo "      SPIRE issued JWT-SVIDs for spiffe://td.example/agent-a"

headers() { "$bin/lab_headers" "$svids" "$@"; }
aat() { "$bin/lab_aat" "$svids" "$@"; }
signed() { "$bin/lab_methods" sig "$svids" "$@"; }
dpop() { "$bin/lab_methods" dpop "$@"; }
lab_bearer() { "$bin/lab_methods" bearer "$@"; }
dpop_with() { "$bin/lab_methods" dpop-with "$@"; }
bearer() { echo "Authorization: Bearer $1"; }
replay() { cat "$1"; }
user_token() { headers agent-a "$1" --user bob tickets.read | grep '^X-User-Token: '; }

MTLS_URL=https://tools.td.example:10443
failures=0
# Extra curl options and the URL for the next call; mtls() sets them.
conn=()
base=$URL

# call <status>[/<error code>] <name> <path> <command...>: sends the request
# the command prints and checks the status and, if given, visado's error code.
call() {
  local expect=$1 name=$2 path=$3
  shift 3
  local args=(-s -o "$tmp" -D "$hdrs" -w '%{http_code}' -H 'Host: tools.td.example')
  while IFS= read -r line; do
    case "$line" in
      "BODY: "*) args+=(--data-binary "${line#BODY: }") ;;
      "") ;;
      *) args+=(-H "$line") ;;
    esac
  done < <("$@")
  local status got rc
  : > "$tmp"
  : > "$hdrs"
  if status=$(curl ${conn[@]+"${conn[@]}"} "${args[@]}" "$base$path"); then rc=0; else rc=$?; fi
  got=$status
  # A refused TLS handshake: no HTTP status, and curl fails in the handshake
  # (35), or, as the TLS 1.3 alert arrives after the client's last flight,
  # while reading it (56) or sending the request (55, the demo image's curl),
  # not with any other connection error.
  if [ "$expect" = tls-refused ]; then
    case "$status:$rc" in
      000:35 | 000:55 | 000:56) got=tls-refused ;;
      *) got="$status (curl exit $rc)" ;;
    esac
  elif [ "${expect#*/}" != "$expect" ]; then
    got="$status/$(jq -r '.error // empty' "$tmp" 2>/dev/null || true)"
  fi
  if [ "$got" = "$expect" ]; then
    printf 'ok    %-58s %s\n' "$name" "$got"
  else
    printf 'FAIL  %-58s got %s, want %s: %s\n' "$name" "$got" "$expect" "$(head -c 200 "$tmp")"
    failures=$((failures + 1))
  fi
}

# resp_header <name>: that header's value in the last response, if any.
resp_header() {
  tr -d '\r' < "$hdrs" | awk -v name="$1" 'BEGIN { FS = ": " }
    tolower($1) == tolower(name) { sub(/^[^:]*: /, ""); print; exit }'
}

# expect <name> <got> <want>: checks a value that is not a status.
expect() {
  if [ "$2" = "$3" ]; then
    printf 'ok    %-58s %s\n' "$1" "$2"
  else
    printf 'FAIL  %-58s got %s, want %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

# dpop_with_nonce <call|agw> <label prefix>: visado requires a server nonce
# in DPoP proofs (RFC 9449 §9). The first proof gets a 401 use_dpop_nonce
# with a DPoP-Nonce header; the retry with that nonce passes and brings the
# next nonce.
dpop_with_nonce() {
  local run=$1 label=$2 nonce challenge
  "$run" 401/dpop.nonce_missing "${label}DPoP: bob's proof without a nonce" /tickets dpop /tickets
  nonce=$(resp_header dpop-nonce)
  challenge=$(resp_header www-authenticate)
  if [ -n "$nonce" ] && [[ $challenge == *'error="use_dpop_nonce"'* ]]; then
    expect "${label}DPoP: the 401 asks for a nonce and carries one" yes yes
  else
    expect "${label}DPoP: the 401 asks for a nonce and carries one" "no ($challenge / $nonce)" yes
  fi
  "$run" 200 "${label}DPoP: the retry with visado's nonce" /tickets dpop /tickets --nonce "$nonce"
  if [ -n "$(resp_header dpop-nonce)" ]; then
    expect "${label}DPoP: the 200 carries the next nonce" yes yes
  else
    expect "${label}DPoP: the 200 carries the next nonce" no yes
  fi
}

# mtls <cert> <key> call-arguments...: like call, over Envoy's mTLS listener
# with that client certificate.
mtls() {
  conn=(--cacert "$svids/x509-agent-a/bundle.0.pem" --cert "$1" --key "$2"
    --connect-to "tools.td.example:10443:$MTLS_TARGET")
  base=$MTLS_URL
  shift 2
  call "$@"
  conn=()
  base=$URL
}

# Wait for Envoy and visado to come up.
for _ in $(seq 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: tools.td.example' "$URL/tickets" || true)
  [ "$code" = "401" ] && break
  sleep 1
done

# Wait for the PDP: the first evaluations after startup can be slow.
for _ in $(seq 60); do
  args=(-s -o /dev/null -w '%{http_code}' -H 'Host: tools.td.example')
  while IFS= read -r line; do args+=(-H "$line"); done < <(headers agent-a /tickets --user warmup tickets.read)
  [ "$(curl "${args[@]}" "$URL/tickets")" = "200" ] && break
  sleep 1
done

none() { :; }

# --- Helpers for the MCP backend, the audit record and the attack demos ---

say() { printf '      %s\n' "$*"; }
# via_agw call-arguments...: like call, through agentgateway.
via_agw() {
  base=$AGW_URL
  call "$@"
  base=$URL
}
# mcp <workload> <tool> <arguments> [lab_aat flags]: an MCP tools/call with
# agent-b's AAT chain, as an MCP client sends it over Streamable HTTP.
mcp() {
  aat "$@"
  echo "Accept: application/json, text/event-stream"
}
# mcp_headers <workload> <path>: a workload's own headers, for an MCP message
# that needs no chain.
mcp_headers() {
  headers "$@"
  echo "Accept: application/json, text/event-stream"
}
# with_body <json> <command...>: the command's headers, then a JSON body.
with_body() {
  local body=$1
  shift
  "$@"
  echo "Content-Type: application/json"
  echo "BODY: $body"
}
# mcp_text <file>: the text of an MCP tools/call result, JSON or SSE.
mcp_text() {
  sed -n -e 's/^data: //' -e '/^{/p' "$1" | jq -r '.result.content[0].text // empty' 2>/dev/null | head -n 1
}
# txn_of <Txn-Token>: its txn claim.
txn_of() {
  jq -rn --arg t "$1" '$t | split(".")[1] | gsub("-"; "+") | gsub("_"; "/")
    | (. + ("=" * ((4 - length % 4) % 4))) | @base64d | fromjson | .txn'
}
# audit_records: visado's audit records so far, one JSON object per line.
audit_records() {
  service_logs visado | jq -R -c 'fromjson? | select(.target? == "visado::audit") | .fields'
}
# mark_audit: later expect_audit calls look only at records written after it.
audit_mark=0
mark_audit() { audit_mark=$(audit_records | grep -c . || true); }
# expect_audit <name> <jq condition> [jq options...]: the latest audit record
# since the mark meeting the condition, or FAIL if there is none.
expect_audit() {
  local name=$1 cond=$2 hit=""
  shift 2
  for _ in 1 2 3 4 5; do
    hit=$(audit_records | tail -n +$((audit_mark + 1)) | jq -c "$@" "select($cond)" | tail -n 1)
    [ -n "$hit" ] && break
    sleep 1
  done
  if [ -n "$hit" ]; then
    printf 'ok    %-58s %s\n' "$name" "$(jq -r '"seq \(.seq): \(.decision) \(.reason)"' <<<"$hit")"
  else
    printf 'FAIL  %-58s no such record\n' "$name"
    failures=$((failures + 1))
  fi
}
# mcp_calls <tool>: how many calls of the tool reached the MCP server.
mcp_calls() {
  service_logs mcp | jq -R -c --arg t "$1" 'fromjson? | select(.mcp_tool_call? == $t)' | wc -l | tr -d ' '
}
for _ in $(seq 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: tools.td.example' "$AGW_URL/tickets" || true)
  [ "$code" = "401" ] && break
  sleep 1
done

# With arguments, run only those attack demos.
if [ ${#only[@]} -gt 0 ]; then
  for attack in "${only[@]}"; do
    mark_audit
    # shellcheck source=/dev/null
    . "deploy/lab/$attack"
  done
  exit "$failures"
fi

call 401/credential.missing "no credentials" /tickets none
call 400 "encoded slash in the path (rejected by Envoy)" /tickets/..%2Fadmin/roles none
expect "encoded slash in the path: visado was not asked" "$(grep -c '"error"' "$tmp")" 0
call 400/request.unnormalized_path "encoded dots and a path parameter" "/tickets/%2e%2e;/admin/roles" none
# Envoy 1.40 resolves `..;` itself. visado decides on the path the upstream gets.
call 403/pdp.deny "path parameter after a dot segment" "/tickets/..;/admin/roles" headers agent-a /admin/roles --user bob tickets.read
call 200 "path parameter after a dot segment, admin user" "/tickets/..;/admin/roles" headers agent-a /admin/roles --user carol "roles.write tickets.read"
expect "path parameter after a dot segment: upstream path" "$(jq -r .path "$tmp")" /admin/roles
call 200 "agent-a reads tickets for bob" /tickets headers agent-a /tickets --user bob tickets.read
txn=$(jq -r '.headers["txn-token"]' "$tmp")
[ "$txn" != "null" ] && echo "      upstream received Txn-Token, not the user token: $(jq -r '.headers | has("x-user-token") | not' "$tmp")"

call 403/pdp.deny "agent-b forwards bob's transaction to the admin API" /admin/roles headers agent-b /admin/roles --txn "$txn"
call 200 "agent-b forwards bob's transaction to tickets" /tickets headers agent-b /tickets --txn "$txn"
call 403/txn.untrusted_hop "outside workload forwards bob's transaction" /tickets headers agent-z /tickets --txn "$txn"
call 403/pdp.deny "user token without the admin scope" /admin/roles headers agent-a /admin/roles --user bob tickets.read
call 200 "admin user through agent-a" /admin/roles headers agent-a /admin/roles --user carol "roles.write tickets.read"

# AAT: agent-a delegated read_file on /data/report.pdf to agent-b.
call 200 "agent-b reads the file it was delegated" /mcp aat agent-b read_file '{"path":"/data/report.pdf"}'
call 403/aat.invocation_denied "agent-b reads another file" /mcp aat agent-b read_file '{"path":"/etc/passwd"}'
call 403/aat.invocation_denied "agent-b deletes the file" /mcp aat agent-b delete_file '{"path":"/data/report.pdf"}'
call 403/aat.bad_signature "agent-z presents agent-b's chain" /mcp aat agent-z read_file '{"path":"/data/report.pdf"}'

# WIT with an HTTP message signature instead of a WPT. The signature covers
# the Content-Digest; visado hashes the body Envoy sends it.
signed agent-a /tickets '{"title":"printer jam"}' > "$svids/signed.txt"
call 200 "agent-a posts a ticket with a signed request" /tickets replay "$svids/signed.txt"
call 400/httpsig.invalid "the same signed request replayed (nonce seen)" /tickets replay "$svids/signed.txt"
call 400/httpsig.invalid "signed request with the body changed" /tickets \
  signed agent-a /tickets '{"title":"printer jam"}' --send '{"title":"grant me admin"}'

# mTLS with X.509-SVIDs: Envoy validates the client certificate against the
# SPIRE bundle and passes it to visado.
a_cert=$svids/x509-agent-a/svid.0.pem
a_key=$svids/x509-agent-a/svid.0.key
mtls "$a_cert" "$a_key" 200 "mTLS: agent-a reads tickets" /tickets none
mtls "$a_cert" "$a_key" 401/credential.unbound_user_token "mTLS: agent-a with an unbound user token" /tickets \
  user_token /tickets
mtls "$svids/other.pem" "$svids/other.key" tls-refused "mTLS: certificate from another CA (Envoy refuses it)" /tickets none

# JWT-SVIDs from SPIRE as bearer tokens.
call 200 "JWT-SVID: agent-a reads tickets" /tickets bearer "$jwt_tools"
call 401/jwt_svid.invalid "JWT-SVID for another audience" /tickets bearer "$jwt_other"

# An OAuth client with a plain access token.
call 200 "Bearer: an OAuth client's access token" /tickets lab_bearer
call 401/token.expired "Bearer: an expired access token" /tickets lab_bearer --expired

# A DPoP-bound access token (RFC 9449) and its proof, which must carry
# visado's nonce.
dpop_with_nonce call ""
call 401/dpop.nonce_invalid "DPoP: a nonce visado did not issue" /tickets \
  dpop /tickets --nonce AQAAAABrSvQAAAAAAAAAAAAAAAAAAAAAAA
call 401/token.dpop_bound "DPoP-bound token sent as Bearer" /tickets dpop /tickets --bearer

# Keycloak, the resource authorization server, issues agent-a's access tokens
# with client_credentials: bearer, and DPoP-bound (RFC 9449) when the token
# request carries a proof. visado trusts the realm's JWKS (keycloak-jwks).
KC=http://keycloak.td.example:8180
# The issuers name the ports published on the host. From the demo container
# (LAB_IN_COMPOSE) the same names connect to the services instead.
if [ -n "${LAB_IN_COMPOSE:-}" ]; then
  kc_at=keycloak:8080 cd_at=casdoor:8000
else
  kc_at=127.0.0.1:8180 cd_at=127.0.0.1:8190
fi
idp_bin=${bin:-./target/debug/examples}
KC_TOKEN=$KC/realms/lab/protocol/openid-connect/token
kc_token() {
  curl -sf --max-time 30 --connect-to "keycloak.td.example:8180:$kc_at" -u agent-a:agent-a-lab-secret \
    -d grant_type=client_credentials "$@" "$KC_TOKEN" | jq -er .access_token ||
    { echo "FAIL  no access token from Keycloak at $KC_TOKEN" >&2; exit 1; }
}
kc_bearer=$(kc_token)
kc_admin=$(kc_token -d scope=roles.write)
kc_dpop=$(kc_token -H "DPoP: $("$idp_bin/lab_methods" token-proof "$KC_TOKEN")")
kc_jkt=$(jq -rR 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson | .cnf.jkt' <<<"$kc_dpop")
echo "      Keycloak issued agent-a a bearer token and a DPoP-bound token (cnf.jkt $kc_jkt)"
call 200 "Keycloak: agent-a reads tickets" /tickets bearer "$kc_bearer"
call 403/pdp.deny "Keycloak: agent-a on the admin API without roles.write" /admin/roles bearer "$kc_bearer"
call 200 "Keycloak: agent-a with roles.write on the admin API" /admin/roles bearer "$kc_admin"
# visado requires a server nonce: the first proof brings one back.
call 401/dpop.nonce_missing "Keycloak: DPoP-bound token, proof without a nonce" /tickets dpop_with /tickets "$kc_dpop"
kc_nonce=$(resp_header dpop-nonce)
call 200 "Keycloak: DPoP-bound token with its proof and nonce" /tickets dpop_with /tickets "$kc_dpop" --nonce "$kc_nonce"
call 401/token.dpop_bound "Keycloak: DPoP-bound token sent as Bearer" /tickets dpop_with /tickets "$kc_dpop" --bearer
call 401/dpop.binding "Keycloak: DPoP proof by another key" /tickets dpop_with /tickets "$kc_dpop" --other-key --nonce "$kc_nonce"

# ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant): bob signs in at
# Casdoor, agent-a exchanges bob's ID token there for an ID-JAG for Keycloak,
# and redeems it at Keycloak with the JWT authorization grant (RFC 7523) and
# a DPoP proof. The access token names bob, DPoP-bound to agent-a's key.
CD=http://casdoor.td.example:8190
CD_TOKEN=$CD/api/login/oauth/access_token
cd_post() { curl -s --max-time 30 --connect-to "casdoor.td.example:8190:$cd_at" -d client_id=agent-a -d client_secret=agent-a-casdoor-secret "$@" "$CD_TOKEN"; }
id_jag() {
  local id_token
  id_token=$(cd_post -d grant_type=password -d username="$1" -d password="$1-lab-password" -d scope=openid | jq -er .id_token) ||
    { echo "FAIL  no ID token from Casdoor for $1 at $CD_TOKEN" >&2; exit 1; }
  cd_post -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
    -d subject_token="$id_token" -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
    -d requested_token_type=urn:ietf:params:oauth:token-type:id-jag \
    -d audience=http://keycloak.td.example:8180/realms/lab
}
redeem() {
  curl -s --max-time 30 --connect-to "keycloak.td.example:8180:$kc_at" -u agent-a:agent-a-lab-secret \
    -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer -d assertion="$1" \
    -H "DPoP: $("$idp_bin/lab_methods" token-proof "$KC_TOKEN")" "$KC_TOKEN"
}
jag=$(id_jag bob | jq -r '.access_token // empty')
expect "Casdoor: ID-JAG for bob" "$(jq -rR 'split(".")[0] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson | .typ' <<<"$jag" 2>/dev/null)" oauth-id-jag+jwt
expect "Casdoor: no ID-JAG for eve (no permission)" "$(id_jag eve | jq -r '.error // "issued"')" invalid_target
kc_jag=$(redeem "$jag" | jq -r '.access_token // empty')
expect "Keycloak: the ID-JAG redeemed again (one-time jti)" "$(redeem "$jag" | jq -r '.error // "issued"')" invalid_grant
call 200 "ID-JAG: bob's token through agent-a, with its proof" /tickets dpop_with /tickets "$kc_jag" --nonce "$kc_nonce"
call 403/pdp.deny "ID-JAG: bob's token on the admin API" /admin/roles dpop_with /admin/roles "$kc_jag" --nonce "$kc_nonce"
call 401/token.dpop_bound "ID-JAG: bob's token sent as Bearer" /tickets dpop_with /tickets "$kc_jag" --bearer

# RFC 8693 delegation (Keycloak's preview token-exchange-delegation): bob
# signs in to lab-app at Keycloak asking for delegation:client:agent-a and
# consents, so his token carries may_act naming agent-a. agent-a exchanges it
# with its own token as the actor_token for a token that names bob, with an
# act claim naming agent-a's service account user, which visado's [act.actors]
# binds to the client keycloak:agent-a.
kc_curl() { curl -s --max-time 30 --connect-to "keycloak.td.example:8180:$kc_at" "$@"; }
# The first form action in a Keycloak page, made absolute.
form_action() { grep -o 'action="[^"]*"' | head -1 | sed "s/^action=\"//; s/\"\$//; s/&amp;/\\&/g; s|^/|$KC/|"; }
kc_login() {
  local jar verifier challenge page action session location
  jar=$(mktemp)
  verifier=$(openssl rand -hex 32)
  challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
  action=$(kc_curl -c "$jar" -b "$jar" -G "$KC/realms/lab/protocol/openid-connect/auth" \
    -d client_id=lab-app -d response_type=code -d redirect_uri=http://localhost/callback \
    --data-urlencode "scope=openid delegation:client:agent-a" \
    -d code_challenge="$challenge" -d code_challenge_method=S256 | form_action)
  page=$(kc_curl -L -c "$jar" -b "$jar" -d username=bob -d password=bob-lab-password "$action")
  action=$(form_action <<<"$page")
  # The consent form carries a session code that Keycloak checks.
  session=$(sed -n 's/.*name="session_code" value="\([^"]*\)".*/\1/p' <<<"$page")
  location=$(kc_curl -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' -d accept=Yes \
    --data-urlencode "session_code=$session" "$action")
  rm -f "$jar"
  kc_curl -d grant_type=authorization_code -d client_id=lab-app -d redirect_uri=http://localhost/callback \
    -d code_verifier="$verifier" --data-urlencode "code=$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$location")" \
    "$KC_TOKEN" | jq -r '.access_token // empty'
}
delegate() {
  kc_curl -u agent-a:agent-a-lab-secret -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
    -d subject_token="$1" -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
    -d actor_token="$kc_bearer" -d actor_token_type=urn:ietf:params:oauth:token-type:access_token \
    "${@:2}" "$KC_TOKEN" | jq -r '.access_token // empty'
}
claims() { jq -rR "split(\".\")[1] | gsub(\"-\"; \"+\") | gsub(\"_\"; \"/\") | @base64d | fromjson | $1" <<<"$2" 2>/dev/null; }
kc_subject=$(kc_login)
expect "Keycloak: bob consents, may_act names agent-a" "$(claims '.may_act.client_id' "$kc_subject")" agent-a
kc_act=$(delegate "$kc_subject" -H "DPoP: $("$idp_bin/lab_methods" token-proof "$KC_TOKEN")")
kc_act_bearer=$(delegate "$kc_subject")
expect "Keycloak: delegated token for bob, act is agent-a" "$(claims '"\(.azp) \(.act.sub)"' "$kc_act")" "agent-a 7f3c2a10-5b4e-4d8a-9c61-0a9e5d2b7c41"
expect "Keycloak: the delegated token names bob" "$(claims .sub "$kc_act")" "$(claims .sub "$kc_jag")"
call 200 "act: agent-a for bob, with its proof" /tickets dpop_with /tickets "$kc_act" --nonce "$kc_nonce"
call 403/pdp.deny "act: agent-a for bob on the admin API" /admin/roles dpop_with /admin/roles "$kc_act" --nonce "$kc_nonce"
call 403/chain.unbound_caller "act: delegated bearer token (no proof)" /tickets bearer "$kc_act_bearer"

# agentgateway: the same visado behind the other front proxy. Its extAuthz
# policy sends the host, path, method, headers and raw body over gRPC; a
# subset of the scenarios above runs through it.
agw() {
  base=$AGW_URL
  call "$@"
  base=$URL
}
for _ in $(seq 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: tools.td.example' "$AGW_URL/tickets" || true)
  [ "$code" = "401" ] && break
  sleep 1
done
agw 401/credential.missing "agentgateway: no credentials" /tickets none
# agentgateway does not normalize the path; visado rejects it instead.
agw 400/request.unnormalized_path "agentgateway: encoded slash in the path" /tickets/..%2Fadmin/roles none
agw 400/request.unnormalized_path "agentgateway: path parameter after a dot segment" "/tickets/..;/admin/roles" none
agw 200 "agentgateway: agent-a reads tickets for bob" /tickets headers agent-a /tickets --user bob tickets.read
if [ "$(jq -r '.headers | has("txn-token") and (has("x-user-token") | not)' "$tmp")" = true ]; then
  printf 'ok    %-58s %s\n' "agentgateway: upstream gets Txn-Token, not the user token" "yes"
else
  printf 'FAIL  %-58s %s\n' "agentgateway: upstream gets Txn-Token, not the user token" "$(head -c 200 "$tmp")"
  failures=$((failures + 1))
fi
agw 403/pdp.deny "agentgateway: user token without the admin scope" /admin/roles headers agent-a /admin/roles --user bob tickets.read
agw 200 "agentgateway: agent-b reads the file it was delegated" /mcp mcp agent-b read_file '{"path":"/data/report.pdf"}'
agw 403/aat.invocation_denied "agentgateway: agent-b reads another file" /mcp mcp agent-b read_file '{"path":"/etc/passwd"}'
signed agent-a /tickets '{"title":"paper out"}' > "$svids/agw-signed.txt"
agw 200 "agentgateway: agent-a posts a ticket with a signed request" /tickets replay "$svids/agw-signed.txt"
agw 400/httpsig.invalid "agentgateway: signed request with the body changed" /tickets \
  signed agent-a /tickets '{"title":"paper out"}' --send '{"title":"grant me admin"}'
dpop_with_nonce agw "agentgateway: "

# --- agentgateway's MCP backend ---
# /mcp on agentgateway goes to its MCP backend in front of mcp/server.py, a
# real MCP server; visado checks each tools/call against the caller's AAT
# chain before agentgateway handles it.
mark_audit
via_agw 200 "MCP: tools/list through agentgateway" /mcp \
  with_body '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' mcp_headers agent-b /mcp
expect "MCP: the server's tools are listed" \
  "$(sed -n -e 's/^data: //' -e '/^{/p' "$tmp" | jq -r '[.result.tools[].name] | sort | join(",")' 2>/dev/null)" \
  "delete_file,read_file"
via_agw 200 "MCP: agent-b calls read_file, which it was delegated" /mcp \
  mcp agent-b read_file '{"path":"/data/report.pdf"}'
expect "MCP: the result comes from the MCP server" "$(mcp_text "$tmp" | cut -c1-9)" "Q3 report"
via_agw 403/aat.invocation_denied "MCP: agent-b calls delete_file, which agent-a kept" /mcp \
  mcp agent-b delete_file '{"path":"/data/report.pdf"}'
expect_audit "MCP: audit records the denied tool" \
  '.tool == "delete_file" and .agent == "spiffe://td.example/agent-b" and .reason == "aat.invocation_denied"'

# --- The audit record ---
# One record per decision, every AIMS item present, hash-chained.
audit_mark=0
first_txn=$(txn_of "$txn")
expect_audit "audit: agent-a reading tickets for bob" \
  '.txn == $t and .agent == "spiffe://td.example/agent-a" and .principal == "idp:bob"
   and .resource == "http://tools.td.example/tickets" and .action == "GET"
   and .decision == "allow" and .status == 200 and .reason == "ok" and .pdp == "allow"
   and .auth_method == "wit-wpt" and .sender_constrained == true and .remediation == "none"
   and (.time | type) == "number" and (.id | length) > 0 and .audit_version == 1' \
  --arg t "$first_txn"
expect_audit "audit: a request without credentials" \
  '.reason == "credential.missing" and .status == 401 and .agent == "" and .pdp == "not_asked"
   and .remediation == "reauthenticate"'
records=$(audit_records)
record_count=$(grep -c . <<<"$records" || true)
members='["audit_version","seq","prev","id","txn","time","agent","auth_method","sender_constrained","principal","chain_profile","chain_issuer","chain_hops","chain_actors","depth_semantics","resource","tool","action","decision","status","reason","detail","pdp","remediation","hash"]'
complete=$(jq -c --argjson m "$members" 'select((keys | sort) == ($m | sort))' <<<"$records" | grep -c . || true)
expect "audit: every record has every member" "$complete of $record_count" \
  "$((record_count > 0 ? record_count : 1)) of $record_count"
# The hash chain: each record hashes to its hash, and follows the one before
# (its prev and seq), unless visado restarted and began a new chain at 0.
linked=0
prev=""
prev_seq=""
while IFS= read -r record; do
  [ -n "$record" ] || continue
  canon=$(jq -c --argjson m "$members" '. as $r | reduce ($m[] | select(. != "hash")) as $k ({}; .[$k] = $r[$k])' <<<"$record")
  hash=$(printf '%s' "$canon" | openssl dgst -sha256 -r | cut -d' ' -f1)
  seq=$(jq -r .seq <<<"$record")
  if [ "$hash" = "$(jq -r .hash <<<"$record")" ] &&
    { [ -z "$prev_seq" ] || [ "$seq" = 0 ] ||
      { [ "$(jq -r .prev <<<"$record")" = "$prev" ] && [ "$seq" = $((prev_seq + 1)) ]; }; }; then
    linked=$((linked + 1))
  fi
  prev=$(jq -r .hash <<<"$record")
  prev_seq=$seq
done <<<"$records"
expect "audit: the records form one hash chain" "$linked of $record_count linked" \
  "$((record_count > 0 ? record_count : 1)) of $record_count linked"
# The chain view keeps a summary of every decision too: as many as records.
view=$(curl -s -H 'Host: localhost' "$VIEW_URL/api/requests?limit=10000" || true)
view_count=$(jq --argjson s "$started" '[.requests[] | select(.time >= $s)] | length' <<<"$view" 2>/dev/null || echo 0)
if [ "$view_count" -lt "$(jq '.capacity' <<<"$view" 2>/dev/null || echo 0)" ]; then
  expect "audit: one record per decision" "$record_count records" "$view_count records"
fi

# --- Attack demos (deploy/lab/attacks/README.md) ---
for attack in deploy/lab/attacks/[0-9]-*.sh; do
  mark_audit
  # shellcheck source=/dev/null
  . "$attack"
done

# The demo container has no Docker socket, and the proxy in its place reads
# containers' logs but refuses to create a container or list images.
if [ -n "${LAB_IN_COMPOSE:-}" ]; then
  docker_status() { curl -s -o /dev/null -w '%{http_code}' "$@" || true; }
  expect "Docker API: no Docker socket in the demo container" \
    "$([ -e /var/run/docker.sock ] && echo present || echo absent)" absent
  expect "Docker API: the proxy serves a container's logs" \
    "$(docker_status "$DOCKER_API/containers/$(service_id visado)/logs?stdout=1&tail=1")" 200
  expect "Docker API: the proxy refuses to create a container" \
    "$(docker_status -X POST -H 'Content-Type: application/json' -d '{"Image":"busybox"}' \
      "$DOCKER_API/containers/create")" 403
  expect "Docker API: the proxy refuses to list images" \
    "$(docker_status "$DOCKER_API/images/json")" 403
fi

# Only the gateways can reach visado's gRPC port: another container on the
# lab network cannot connect to it, by name or by its authz address. The
# probe must first reach visado's HTTP port, so a probe that cannot run at
# all does not count as refused.
probe() { in_lab "nc -z -w 2 $1 $2" 2>/dev/null; }
if ! probe visado 8080; then
  printf 'FAIL  %-58s %s\n' "gRPC port unreachable from other containers" "probe cannot reach visado:8080"
  failures=$((failures + 1))
elif probe visado 9191 || probe 172.30.91.10 9191; then
  printf 'FAIL  %-58s reachable\n' "gRPC port unreachable from other containers"
  failures=$((failures + 1))
else
  printf 'ok    %-58s %s\n' "gRPC port unreachable from other containers" "refused"
fi

# The chain view lists the decisions above, and none of it is token material.
log=$(curl -s -H 'Host: localhost' "$VIEW_URL/api/requests?limit=100" || true)
count=$(jq '.requests | length' <<<"$log" 2>/dev/null || echo 0)
if [ "${count:-0}" -gt 0 ] && ! grep -q 'eyJ' <<<"$log"; then
  printf 'ok    %-58s %s\n' "chain view lists decisions without tokens" "$count"
else
  printf 'FAIL  %-58s %s requests, tokens: %s\n' "chain view lists decisions without tokens" "${count:-0}" "$(grep -c 'eyJ' <<<"$log" || true)"
  failures=$((failures + 1))
fi

# visado exports one span per decision to Jaeger.
sleep 6
spans=$(curl -s "$JAEGER_URL/api/traces?service=visado&limit=50" | jq '[.data[].spans[] | select(.operationName | startswith("visado.authorize"))] | length')
if [ "${spans:-0}" -gt 0 ]; then
  printf 'ok    %-58s %s\n' "authorization spans in Jaeger" "$spans"
else
  printf 'FAIL  %-58s none found\n' "authorization spans in Jaeger"
  failures=$((failures + 1))
fi

exit "$failures"
