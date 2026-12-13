#!/usr/bin/env bash
#
# Find which clients (by user_agent) negotiated a classical (non-PQ) TLS key
# exchange with the ALB, over a given lookback window.
#
# Connection logs have tls_keyexchange but not user_agent; access logs have
# user_agent but not tls_keyexchange. This joins the two on conn_trace_id,
# which both log types share.
#
# Requires: aws cli, jq
#
# Usage:
#   ./find_legacy_clients.sh --profile admin --region eu-west-1 \
#       --connection-log-group /aws/alb/pq/connection \
#       --access-log-group /aws/alb/pq \
#       --days 1

set -euo pipefail

PROFILE=""
REGION=""
CONNECTION_LOG_GROUP=""
ACCESS_LOG_GROUP=""
DAYS=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --connection-log-group) CONNECTION_LOG_GROUP="$2"; shift 2 ;;
    --access-log-group) ACCESS_LOG_GROUP="$2"; shift 2 ;;
    --days) DAYS="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$REGION" || -z "$CONNECTION_LOG_GROUP" || -z "$ACCESS_LOG_GROUP" ]]; then
  echo "Usage: $0 --region <region> --connection-log-group <name> --access-log-group <name> [--profile <name>] [--days <n>]" >&2
  exit 1
fi

AWS_ARGS=(--region "$REGION")
[[ -n "$PROFILE" ]] && AWS_ARGS+=(--profile "$PROFILE")

END_TIME=$(date -u +%s)
START_TIME=$(( END_TIME - DAYS * 86400 ))

CLASSICAL_FILTER='tls_keyexchange = "x25519" or tls_keyexchange = "secp256r1" or tls_keyexchange = "secp384r1" or tls_keyexchange = "secp521r1"'

# Polls get-query-results until the query reaches a terminal state, then
# prints the raw JSON result on stdout.
run_query() {
  local log_group="$1"
  local query="$2"
  local query_id
  query_id=$(aws logs start-query "${AWS_ARGS[@]}" \
    --log-group-name "$log_group" \
    --start-time "$START_TIME" \
    --end-time "$END_TIME" \
    --query-string "$query" \
    --query 'queryId' --output text)

  while true; do
    local result
    result=$(aws logs get-query-results "${AWS_ARGS[@]}" --query-id "$query_id")
    local status
    status=$(echo "$result" | jq -r '.status')
    case "$status" in
      Complete) echo "$result"; return 0 ;;
      Failed|Cancelled|Timeout) echo "Query $query_id ended with status $status" >&2; return 1 ;;
      *) sleep 1 ;;
    esac
  done
}

echo "Querying $CONNECTION_LOG_GROUP for legacy (non-PQ) connections in the last $DAYS day(s)..." >&2

CONN_QUERY="fields conn_trace_id, tls_keyexchange, client_ip, time
| filter $CLASSICAL_FILTER"

CONN_RESULT=$(run_query "$CONNECTION_LOG_GROUP" "$CONN_QUERY")

# Flatten each result row's [{field,value},...] into one JSON object.
# from_entries expects {key,value} pairs, not {field,value}, hence the map.
LEGACY_CONNECTIONS=$(echo "$CONN_RESULT" | jq '[.results[] | map(select(.field != "@ptr")) | map({key: .field, value: .value}) | from_entries]')

CONN_COUNT=$(echo "$LEGACY_CONNECTIONS" | jq 'length')

if [[ "$CONN_COUNT" -eq 0 ]]; then
  echo "No legacy (non-PQ) connections found in the last $DAYS day(s)."
  exit 0
fi

CONN_TRACE_IDS=$(echo "$LEGACY_CONNECTIONS" | jq -r '[.[].conn_trace_id] | unique')

echo "Found $CONN_COUNT legacy connection(s). Looking up user_agent in $ACCESS_LOG_GROUP..." >&2

IDS_LITERAL=$(echo "$CONN_TRACE_IDS" | jq -r 'map("\"" + . + "\"") | join(", ")')

ACCESS_QUERY="fields conn_trace_id, user_agent, time
| filter conn_trace_id in [$IDS_LITERAL]"

ACCESS_RESULT=$(run_query "$ACCESS_LOG_GROUP" "$ACCESS_QUERY")
ACCESS_ROWS=$(echo "$ACCESS_RESULT" | jq '[.results[] | map(select(.field != "@ptr")) | map({key: .field, value: .value}) | from_entries]')

# Join on conn_trace_id, group by user_agent, print counts + per-connection detail.
echo "$LEGACY_CONNECTIONS" | jq \
  --argjson access "$ACCESS_ROWS" \
  --arg days "$DAYS" '
  def access_for($id): $access | map(select(.conn_trace_id == $id)) | first;

  (map(. + {access: access_for(.conn_trace_id)})) as $joined |

  ($joined | map(select(.access != null))) as $matched |
  ($joined | map(select(.access == null))) as $unmatched |

  "Legacy (non-PQ) connections in the last \($days) day(s): \($joined | length)",
  "Distinct user agents: \($matched | map(.access.user_agent) | unique | length)",
  "",
  (
    $matched
    | group_by(.access.user_agent)
    | sort_by(-(. | length))
    | .[]
    | "\(.[0].access.user_agent)  (\(. | length) connection(s))",
      (sort_by(.time)[] | "    \(.time)  \(.client_ip)  \(.tls_keyexchange)"),
      ""
  ),
  (
    if ($unmatched | length) > 0 then
      "\($unmatched | length) connection(s) had no matching access log entry (e.g. health checks, or outside the access log window):",
      ($unmatched[] | "    \(.time)  \(.client_ip)  \(.tls_keyexchange)  conn_trace_id=\(.conn_trace_id)")
    else empty end
  )
  ' -r
