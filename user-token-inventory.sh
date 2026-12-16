#!/usr/bin/env bash
set -euo pipefail

# Single report date (YYYY-MM-DD): tokens created before 00:00 local time on this date are highlighted.
CUTOFF_DATE="${CUTOFF_DATE:-2026-12-15}"

OUTPUT_JSON=false
OUTPUT_FILE=""
SORT_BY=expiry
REVOKE=false
ASSUME_YES=false

usage() {
  echo "Usage: TFE_TOKEN=<user-token> [CUTOFF_DATE=YYYY-MM-DD] bash user-token-inventory.sh [options]"
  echo "Lists all user tokens, highlighting those created before CUTOFF_DATE (default $CUTOFF_DATE, local time)."
  echo "  --cutoff-date DATE     Cutoff date (YYYY-MM-DD); overrides CUTOFF_DATE."
  echo "  --sort created|expiry  Sort by expiration date (default; tokens without an expiry go last) or creation date."
  echo "  --output FILE          Also write the report (user details, hashes, tokens) to FILE as JSON (overwrites an existing file)."
  echo "  --json                 Print the JSON report to stdout instead of a table."
  echo "  --revoke               Dry run: show the active tokens created before the cutoff that would be revoked."
  echo "  --yes                  With --revoke, actually revoke them. The token used to run this script is never revoked."
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --json) OUTPUT_JSON=true; shift ;;
    --revoke) REVOKE=true; shift ;;
    --yes) ASSUME_YES=true; shift ;;
    --cutoff-date)
      if [[ -z "${2:-}" ]]; then
        echo "Error: --cutoff-date requires a date (YYYY-MM-DD)." >&2
        exit 1
      fi
      CUTOFF_DATE=$2; shift 2 ;;
    --sort)
      if [[ "${2:-}" != "created" && "${2:-}" != "expiry" ]]; then
        echo "Error: --sort requires 'created' or 'expiry'." >&2
        exit 1
      fi
      SORT_BY=$2; shift 2 ;;
    --output)
      if [[ -z "${2:-}" ]]; then
        echo "Error: --output requires a file path." >&2
        exit 1
      fi
      OUTPUT_FILE=$2; shift 2 ;;
    *) echo "Error: unexpected argument '$1'. Use --help for usage." >&2; exit 1 ;;
  esac
done

if [[ "$ASSUME_YES" == true && "$REVOKE" != true ]]; then
  echo "Error: --yes only applies with --revoke." >&2
  exit 1
fi
if [[ -n "$OUTPUT_FILE" && -d "$OUTPUT_FILE" ]]; then
  echo "Error: --output path is a directory." >&2
  exit 1
fi

for command in curl jq column; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Error: $command is required." >&2
    exit 1
  fi
done
if command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 | cut -d' ' -f1; }
elif command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum | cut -d' ' -f1; }
else
  echo "Error: shasum or sha256sum is required." >&2
  exit 1
fi

if [[ -z "${TFE_TOKEN:-}" ]]; then
  echo "Error: set TFE_TOKEN to an HCP Terraform user token." >&2
  exit 1
fi
if [[ "$TFE_TOKEN" =~ [[:space:][:cntrl:]] ]]; then
  echo "Error: TFE_TOKEN must not contain whitespace or control characters." >&2
  exit 1
fi

api_get() {
  local escaped_token
  escaped_token=${TFE_TOKEN//\\/\\\\}
  escaped_token=${escaped_token//\"/\\\"}
  printf 'header = "Authorization: Bearer %s"\n' "$escaped_token" |
    curl -q --fail --silent --show-error --config - \
      --header "Accept: application/vnd.api+json" "$1"
}

# Prints the HTTP status code of a DELETE request.
api_delete() {
  local escaped_token
  escaped_token=${TFE_TOKEN//\\/\\\\}
  escaped_token=${escaped_token//\"/\\\"}
  printf 'header = "Authorization: Bearer %s"\n' "$escaped_token" |
    curl -q --silent --show-error --config - --request DELETE \
      --header "Content-Type: application/vnd.api+json" \
      --output /dev/null --write-out '%{http_code}' "$1" || true
}

account=$(api_get "https://app.terraform.io/api/v2/account/details")
user_id=$(printf '%s' "$account" | jq -er '
  .data as $user |
  $user.relationships["authenticated-resource"].data as $auth |
  if ($user.type == "users" and
      ($user.id | type == "string" and test("^user-[A-Za-z0-9]+$")) and
      $auth.type == "users" and $auth.id == $user.id)
  then $user.id
  else error("Expected an authenticated user account; use a user token, not a team or organization token.")
  end
')
user_json=$(printf '%s' "$account" | jq -c '{
  id: .data.id,
  username: .data.attributes.username,
  email: .data.attributes.email,
  "auth-method": .data.attributes["auth-method"],
  "is-sso-login": .data.attributes["is-sso-login"],
  "is-service-account": .data.attributes["is-service-account"]
}')
# The account response links to the token used for this request; it must never be revoked.
current_token_id=$(printf '%s' "$account" | jq -r '
  ((.data.links["auth-token"] // "") | capture("/authentication-tokens/(?<id>at-[A-Za-z0-9]+)$").id)? // ""')

tokens=$(api_get "https://app.terraform.io/api/v2/users/$user_id/authentication-tokens")

cutoff=""
if [[ "$CUTOFF_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  cutoff=$(date -j -f "%Y-%m-%d %H:%M:%S" "$CUTOFF_DATE 00:00:00" +%s 2>/dev/null ||
    date -d "$CUTOFF_DATE 00:00:00" +%s 2>/dev/null || true)
fi
# Round-trip the date to reject impossible dates that BSD date silently rolls over.
if [[ -z "$cutoff" ]] ||
   [[ "$(date -r "$cutoff" +%Y-%m-%d 2>/dev/null || date -d "@$cutoff" +%Y-%m-%d 2>/dev/null)" != "$CUTOFF_DATE" ]]; then
  echo "Error: CUTOFF_DATE must be a valid date in YYYY-MM-DD format." >&2
  exit 1
fi

report=$(printf '%s' "$tokens" |
  jq -e --argjson cutoff "$cutoff" --arg sort "$SORT_BY" '
    def timestamp:
      if type != "string" or
         (test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$") | not)
      then error("Invalid token timestamp.")
      else
        capture("^(?<base>[^.Z+]+)(?<fraction>\\.[0-9]+)?(?<zone>Z|[+-][0-9]{2}:[0-9]{2})$") as $parts |
        ($parts.base + "Z" | fromdateiso8601) +
        (if $parts.fraction then ("0" + $parts.fraction | tonumber) else 0 end) -
        (if $parts.zone == "Z" then 0 else
          (($parts.zone[1:3] | tonumber) * 3600 + ($parts.zone[4:6] | tonumber) * 60) *
          (if $parts.zone[0:1] == "+" then 1 else -1 end)
        end)
      end;
    now as $now |
    if (.data | type) != "array" then
      error("Invalid token inventory response: data is not an array.")
    else
      [.data[] |
      if (.attributes | type) != "object" or
         (.attributes | has("created-at") and has("expired-at") | not)
      then error("Invalid token inventory response: missing token timestamps.")
      else . end |
      {
        id: .id,
        description: .attributes.description,
        "created-at": .attributes["created-at"],
        "last-used-at": .attributes["last-used-at"],
        "expired-at": .attributes["expired-at"],
        "created-by": (.relationships["created-by"].data.id? // null),
        "before-cutoff": ((.attributes["created-at"] | timestamp) < $cutoff),
        status: (if .attributes["expired-at"] != null and
                    (.attributes["expired-at"] | timestamp) <= $now
                 then "expired" else "active" end),
        sort_created: (.attributes["created-at"] | timestamp),
        sort_expiry: (if .attributes["expired-at"] == null then infinite
                      else (.attributes["expired-at"] | timestamp) end)
      }] |
      sort_by(if $sort == "expiry" then [.sort_expiry, .sort_created] else [.sort_created] end) |
      map(del(.sort_created, .sort_expiry))
    end
  ')

revoke_mode=none
revoke_failed=0
if [[ "$REVOKE" == true ]]; then
  if [[ -z "$current_token_id" ]]; then
    echo "Error: could not determine which token is in use; refusing to revoke." >&2
    exit 1
  fi
  revoke_mode=$([[ "$ASSUME_YES" == true ]] && echo revoke || echo dry-run)
  results='{}'
  candidates=$(printf '%s' "$report" | jq -r --arg current "$current_token_id" '
    .[] | select(.["before-cutoff"] and .status == "active" and .id != $current) | .id')
  while IFS= read -r token_id; do
    [[ -z "$token_id" ]] && continue
    if [[ "$revoke_mode" == dry-run ]]; then
      result="would revoke"
    elif [[ ! "$token_id" =~ ^at-[A-Za-z0-9]+$ ]]; then
      result="failed (invalid token ID)"
    else
      status_code=$(api_delete "https://app.terraform.io/api/v2/authentication-tokens/$token_id")
      if [[ "$status_code" == 204 ]]; then
        result="revoked"
      else
        result="failed (HTTP ${status_code:-000})"
        revoke_failed=$((revoke_failed + 1))
      fi
    fi
    results=$(printf '%s' "$results" | jq -c --arg id "$token_id" --arg r "$result" '. + {($id): $r}')
  done <<< "$candidates"
  report=$(printf '%s' "$report" | jq -c --argjson results "$results" --arg current "$current_token_id" '
    map(. + {revocation: ($results[.id] //
      (if .id == $current and .["before-cutoff"] and .status == "active" then "skipped (token in use)" else null end))})')
fi

generated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cutoff_utc=$(date -u -r "$cutoff" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$cutoff" +%Y-%m-%dT%H:%M:%SZ)
script_sha256=$(sha256 < "${BASH_SOURCE[0]}")
response_sha256=$(printf '%s' "$tokens" | sha256)

# The report block records who ran the report, where, when, and with which script and API data.
document=$(jq -n \
  --argjson tokens "$report" --argjson user "$user_json" \
  --arg generated_at "$generated_at" --arg host "$(hostname)" --arg os_user "$(id -un)" \
  --arg cutoff_date "$CUTOFF_DATE" --arg cutoff_utc "$cutoff_utc" \
  --arg zone "$(date +%Z) $(date +%z)" --arg sort "$SORT_BY" \
  --arg script_sha256 "$script_sha256" --arg response_sha256 "$response_sha256" \
  --arg script_name "$(basename "${BASH_SOURCE[0]}")" --arg revoke_mode "$revoke_mode" '
  def count(f): [$tokens[] | select(.revocation != null and (.revocation | f))] | length;
  {
    report: ({
      user: $user,
      "generated-at": $generated_at,
      "generated-on-host": $host,
      "generated-by-os-user": $os_user,
      "api-url": "https://app.terraform.io/api/v2",
      "cutoff-date": $cutoff_date,
      "cutoff-utc": $cutoff_utc,
      "local-time-zone": $zone,
      sort: $sort,
      script: $script_name,
      "script-sha256": $script_sha256,
      "api-response-sha256": $response_sha256,
      "total-tokens": ($tokens | length),
      "tokens-before-cutoff": ([$tokens[] | select(.["before-cutoff"])] | length)
    } + (if $revoke_mode == "none" then {} else {
      revocation: {
        mode: $revoke_mode,
        "would-revoke": count(. == "would revoke"),
        revoked: count(. == "revoked"),
        failed: count(startswith("failed")),
        skipped: count(startswith("skipped"))
      }
    } end)),
    tokens: $tokens
  }')

if [[ -n "$OUTPUT_FILE" ]]; then
  (umask 077; printf '%s\n' "$document" > "$OUTPUT_FILE")
  echo "Wrote $(printf '%s' "$report" | jq 'length') tokens to $OUTPUT_FILE" >&2
fi

if [[ "$OUTPUT_JSON" == true ]]; then
  printf '%s\n' "$document"
  if [[ "$revoke_failed" -ne 0 ]]; then
    echo "Error: $revoke_failed token(s) could not be revoked." >&2
    exit 1
  fi
  exit 0
fi

# Strip control characters so descriptions cannot inject terminal escape sequences.
details=$(printf '%s' "$document" | jq -r '
  def clean: if . == null or . == "" then "-" else tostring | gsub("[\u0001-\u001f\u007f]"; " ") end;
  .report as $r |
  "User:                 \($r.user.username | clean) <\($r.user.email | clean)>",
  "User ID:              \($r.user.id | clean) (auth method: \($r.user["auth-method"] | clean), SSO login: \($r.user["is-sso-login"] | clean))",
  "Generated (UTC):      \($r["generated-at"] | clean) on \($r["generated-on-host"] | clean) by \($r["generated-by-os-user"] | clean)",
  "Cutoff:               \($r["cutoff-date"] | clean) 00:00 \($r["local-time-zone"] | clean) = \($r["cutoff-utc"] | clean)",
  "Script SHA-256:       \($r["script-sha256"])",
  "API response SHA-256: \($r["api-response-sha256"])"
')
rows=$(printf '%s' "$report" | jq -r --arg revoke "$REVOKE" '
  def clean: if . == null or . == "" then "-" else tostring | gsub("[\u0001-\u001f\u007f]"; " ") end;
  .[] | [.id, .description, .["created-at"], .["last-used-at"], .["expired-at"], .status,
         (if .["before-cutoff"] then "BEFORE " + $d else "-" end)] +
        (if $revoke == "true" then [.revocation] else [] end) | map(clean) | @tsv
' --arg d "$CUTOFF_DATE")
flags=$(printf '%s' "$report" | jq -r '.[] | .["before-cutoff"]')
table_header='ID\tDESCRIPTION\tCREATED\tLAST USED\tEXPIRES\tSTATUS\tFLAG'
[[ "$REVOKE" == true ]] && table_header="$table_header\\tACTION"

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  highlight=$'\033[1;33m'
  reset=$'\033[0m'
else
  highlight=""
  reset=""
fi

total=$(printf '%s' "$report" | jq 'length')
before=$(printf '%s' "$report" | jq '[.[] | select(.["before-cutoff"])] | length')
echo "HCP Terraform user token report"
printf '%s\n' "$details"
echo
echo "$total tokens total, $before created before $CUTOFF_DATE (marked with * and highlighted)"
echo

if [[ "$total" -gt 0 ]]; then
  table=$(printf "$table_header\\n%s\\n" "$rows" |
    column -t -s $'\t')
  line_number=0
  while IFS= read -r line; do
    if [[ $line_number -eq 0 ]]; then
      printf '  %s\n' "$line"
    elif [[ "$(printf '%s\n' "$flags" | sed -n "${line_number}p")" == true ]]; then
      printf '%s* %s%s\n' "$highlight" "$line" "$reset"
    else
      printf '  %s\n' "$line"
    fi
    line_number=$((line_number + 1))
  done <<< "$table"
fi

case "$revoke_mode" in
  dry-run)
    echo
    echo "Dry run: $(printf '%s' "$report" | jq '[.[] | select(.revocation == "would revoke")] | length') active token(s) created before $CUTOFF_DATE would be revoked. Nothing was changed."
    echo "Re-run with --revoke --yes to revoke them. The token used to run this script is never revoked."
    ;;
  revoke)
    echo
    echo "Revoked $(printf '%s' "$report" | jq '[.[] | select(.revocation == "revoked")] | length') token(s); $revoke_failed failed."
    ;;
esac
if [[ "$revoke_failed" -ne 0 ]]; then
  echo "Error: $revoke_failed token(s) could not be revoked." >&2
  exit 1
fi
