# PQ-TLS behaviour — commands and results


```
curl -s https://pq.carriagereturn.nl/ | python3 -m json.tool
{
    "httpMethod": "GET",
    "path": "/",
    "multiValueQueryStringParameters": {},
    "multiValueHeaders": {
        "accept": ["*/*"],
        "host": ["pq.carriagereturn.nl"],
        "user-agent": ["curl/8.7.1"],
        "x-amzn-tls-cipher-suite": ["TLS_AES_128_GCM_SHA256"],
        "x-amzn-tls-kx": ["x25519"],
        "x-amzn-tls-version": ["TLSv1.3"],
        "x-amzn-trace-id": ["Root=1-6b1e6cc0-64cb91147df8a9031a7b76fb"],
        "x-forwarded-for": ["1.2.3.4"],
        "x-forwarded-port": ["443"],
        "x-forwarded-proto": ["https"]
    },
    "isBase64Encoded": false,
    "body": "",
    "requestContext": {
        "elb": {
            "targetGroupArn": "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/pq-stat/a432662828d19e12"
        }
    }
}
```

The `x-amzn-tls-*` headers are present because
`LoadBalancerAttributes` on the ALB has the two opt-in flags enabled

* `routing.http.x_amzn_tls_kx.enabled`
*  `routing.http.x_amzn_tls_version_and_cipher_suite.enabled`

Without them these headers would not be there, regardless of what the
client negotiated.


`x25519` is the classical-only group, not a PQ hybrid
(`X25519MLKEM768` / `SecP256r1MLKEM768` would indicate PQ). This is the
client's limit, not the server's: the test client here is `curl/8.7.1` backed by LibreSSL, which doesn't offer ML-KEM groups during the handshake. The ALB's security policy (`ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`) is willing to negotiate PQ — it just can't negotiate what the client never offers.

Found matching entry from ALB logs:

```
aws logs tail "/aws/alb/pq/connection" --since 5m --follow
...
{ "time":"2026-12-13T10:00:32.697665Z",
  "client_ip":"1.2.3.4",
  "client_port":"59676",
  "listener_port":"443",
  "tls_protocol":"TLSv1.3",
  "tls_cipher":"TLS_AES_128_GCM_SHA256",
  "tls_handshake_latency":"0.058",
  "tls_verify_status":"Success",
  "conn_trace_id":"TID_ff86e06307684745b5a3fda66ae4e18c",
  "tls_keyexchange":"x25519",
  "elb":"app/pq-alb/9c5a29fe4e8ae43e"
}
```

`tls_keyexchange: x25519` agrees with the Lambda's
`x-amzn-tls-kx` header.

`curl` was limited by its TLS backend (LibreSSL via
SecureTransport), not by `curl` itself — Homebrew's `openssl@3` here is
**3.5.2**, which added native ML-KEM support. `openssl s_client` can
negotiate PQ directly to demostrate how post quantum key exchange shows:

```
openssl list -tls-groups
...:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024
```

Negotiate a post quantum hybrid handshake explicitly with `-groups`, and send a real HTTP request over it:

```
printf 'GET / HTTP/1.1\r\nHost: pq.carriagereturn.nl\r\nConnection: close\r\n\r\n' | \
  /opt/homebrew/bin/openssl s_client -connect pq.carriagereturn.nl:443 \
  -servername pq.carriagereturn.nl -groups X25519MLKEM768 -tls1_3 -quiet
HTTP/1.1 200 OK
...
"x-amzn-tls-kx": ["X25519MLKEM768"],
"x-amzn-tls-version": ["TLSv1.3"],
"x-amzn-tls-cipher-suite": ["TLS_AES_128_GCM_SHA256"],
```

And the matching connection log entry from Cloudwatch Logs:

```json
{
...
"tls_protocol":"TLSv1.3",
"tls_cipher":"TLS_AES_128_GCM_SHA256",
"tls_verify_status":"Success",
"tls_keyexchange":"X25519MLKEM768",
...
}
```

## Tracking legacy (non-PQ) clients: metric filter + alarm

Manually tailing logs doesn't scale, so `template.yaml` also defines a
CloudWatch metric filter and alarm on `/aws/alb/pq/connection` to flag
classical-only key exchange automatically.

**Metric filter** (`LegacyKeyExchangeMetricFilter`): counts connection log
entries where `tls_keyexchange` is a completed, classical-only TLS 1.3
group:

```
{ $.tls_keyexchange = "x25519" || $.tls_keyexchange = "secp256r1" ||
  $.tls_keyexchange = "secp384r1" || $.tls_keyexchange = "secp521r1" }
```

JSON metric filter patterns can't express "does not contain MLKEM", so this
matches the closed set of classical group names TLS 1.3 can fall back to
instead — every PQ hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) contains `MLKEM` and so never matches any of these
exact values. `DefaultValue: 0` means a period with no matches still
produces a real `0` datapoint, not silence.

Published metric: `LegacyKeyExchangeCount` in namespace `pq/TLS`.

**Alarm** (`LegacyKeyExchangeAlarm`): `Period: 300` (5 min),
`EvaluationPeriods: 288` (288 × 5 min = 1 day), `DatapointsToAlarm: 1`,
`Statistic: Sum`, `Threshold: 0`, `ComparisonOperator: GreaterThanThreshold`.
In practice: ALARM fires as soon as any single 5-minute bucket in the
trailing day has a legacy handshake; OK once a full day passes with none.
`TreatMissingData: ignore` means if the metric never fires at all, the
alarm holds whatever state it was last in instead of flipping to
INSUFFICIENT_DATA. No alarm actions or SNS topic are attached — this is
visibility only, via the CloudWatch console/API.

300 × 288 = 86400 is deliberate, not arbitrary: CloudWatch caps
`Period × EvaluationPeriods` at 86400 (1 day) for any alarm using
`Period < 3600`. A 7-day lookback at 5-minute granularity isn't possible in
a single alarm — it would need `Period ≥ 3600` instead, trading
responsiveness for a longer window. 1 day was chosen to match the
log groups' own 1-day retention.

**Verified live** (2026-12-13): sent 3 plain `curl` requests (classical
`x25519`, same as throughout this README). Within about 90 seconds of the
connection log entries landing, the alarm transitioned:

```
INSUFFICIENT_DATA -> ALARM
"Threshold Crossed: 2 out of the last 288 datapoints
 [3.0 (11:50:00), 3.0 (11:35:00)] were greater than the threshold (0.0)
 (minimum 1 datapoint for OK -> ALARM transition)."
```

**Comment:** the metric genuinely has no memory of log retention — a
metric filter emits its datapoint at ingestion time, and that datapoint
then lives on in CloudWatch metrics storage (15-day retention at 1-minute
resolution) independent of how long the underlying log line survives.
Deleting the 1-day-old log line tomorrow does not delete today's metric
datapoint. Also worth knowing: a brand-new alarm with a long `Period`
(we first tried `Period: 604800`, `EvaluationPeriods: 1` for a native
7-day window) only gets evaluated once per period — so a week-long-period
alarm could sit unnoticed for up to 7 days before its first real check,
reporting `INSUFFICIENT_DATA: Unchecked: Initial alarm creation` the whole
time even with qualifying data already in the metric. The 5-minute-period
version above avoids that entirely.

## Dashboard

`LegacyKeyExchangeDashboard` (CloudWatch dashboard `pq-pq-tls`) gives an
at-a-glance view without running any command:

1. **Alarm widget** — `LegacyKeyExchangeAlarm`'s live state (ALARM/OK/
   INSUFFICIENT_DATA).
2. **Metric widget** — `LegacyKeyExchangeCount` as a time series (5-min
   period, Sum), the same data the alarm evaluates.
3. **Log table widget** — a Logs Insights query against
   `AlbConnectionLogGroup` alone, filtered to the same classical-group
   match used by the metric filter, showing the most recent 50 legacy
   connection events: `time`, `client_ip`, `tls_keyexchange`,
   `tls_protocol`, `conn_trace_id`, `@aws.region`, `@aws.tag.Name`.
   `@aws.region` and `@aws.tag.Name` are metadata CloudWatch attaches to
   vended-log entries automatically (confirmed live: `eu-west-1` and
   `pq-alb`) — not fields in the raw log line itself, but queryable with
   `fields` like any other.

**Deliberately missing: `user_agent`.** A Logs Insights dashboard widget
queries one log group's raw fields at a time, with no relational join
across log groups — so this widget can only ever show what's already on
each connection log line, and `user_agent` lives in the separate access
log group. That's why it was ruled out for *this* widget and handled by a
script instead (below), rather than trying to fake it with a second,
un-joined widget next to this one.

## Identifying who the legacy clients are

Knowing a legacy connection happened isn't the same as knowing who to tell
to upgrade. Connection logs carry `client_ip`, `tls_keyexchange`, and
`conn_trace_id`, but not `user_agent` — that field only exists in **access**
logs (`/aws/alb/pq`). The two log types share `conn_trace_id`, so joining on
it gets you from "a legacy handshake happened" to "here's the browser/tool
that did it."

**`find_legacy_clients.sh`** (next to this README) wraps the two-query
workflow: queries the connection log group for legacy `tls_keyexchange`
values, collects their `conn_trace_id`s, queries the access log group for
those same IDs, joins the two result sets on `conn_trace_id` in `jq`, and
prints the result grouped by `user_agent`. Requires only `aws` CLI and
`jq` — no Python, no extra dependencies.

```
./find_legacy_clients.sh \
  --profile admin --region eu-west-1 \
  --connection-log-group /aws/alb/pq/connection \
  --access-log-group /aws/alb/pq \
  --days 1
```

Run for real against live traffic on 2026-12-13:

```
Legacy (non-PQ) connections in the last 1 day(s): 15
Distinct user agents: 1

curl/8.7.1  (15 connection(s))
    2026-12-13T08:22:50.221470Z  1.2.3.4  x25519
    2026-12-13T08:22:54.810912Z  1.2.3.4  x25519
    2026-12-13T08:23:03.662574Z  1.2.3.4  x25519
    ... (15 total)
```

**Comment:** all 15 legacy connections joined cleanly and traced back to
`user_agent: curl/8.7.1` — every classical-key-exchange test request sent
throughout this README, correctly aggregated into one entry instead of 15
separate log lines. In a real fleet with mixed traffic, this output is
literally the outreach list: one line per distinct user agent, with a
count and the timestamp/IP of each occurrence, so you know which
browser/library versions are still negotiating classically and when they
last connected.

If a connection log entry has no matching access log entry (e.g. a health
check or probe with no corresponding HTTP request, or a request that fell
outside the `--days` window on the access-log side), the script reports it
separately under "no matching access log entry" rather than silently
dropping it.

Not scheduled — run on demand for now. Turning this into a recurring
report (EventBridge + Lambda running the same two queries, writing results
to S3 or notifying a channel) is a reasonable next step if this becomes a
regular need, but isn't built yet. See "Automating this" below for the
fuller plan.

### Automating this (not yet built)

1. **EventBridge scheduled rule** (e.g. daily) triggering a Lambda that
   runs the same two-query logic as `find_legacy_clients.sh` via the
   `logs:StartQuery`/`GetQueryResults` API, scoped by IAM to the two log
   group ARNs.
2. **Report destination** — S3 (dated JSON/CSV, queryable later) and/or
   SNS/Slack for a short summary. This is a separate decision from the
   alarm's "no actions" choice above: the alarm is for alerting, this
   would be an informational report.
3. Keep the report's lookback window aligned with the alarm's (currently
   1 day), so both describe the same period.
4. The at-a-glance-browsing step is already built — see "Dashboard" above.
   This remaining plan is only for the user-agent-level detail, which the
   dashboard can't show.

