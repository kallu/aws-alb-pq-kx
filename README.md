NOTE: See also the blog post about the same topic

https://carriagereturn.nl/aws/tls/post-quantum/key-exchange/2026/12/13/post-quantum.html

# AWS ALB post-quantum key exchange demo

AWS ALB security policies with "PQ" in the name (e.g.
`ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`) can negotiate a post-quantum
hybrid key exchange — a classical group (like `x25519`) combined with
ML-KEM, a lattice-based algorithm resistant to quantum attacks. This
protects against "harvest now, decrypt later": someone recording encrypted
traffic today, to decrypt later once a quantum computer can break classical
key exchange.

**It's the key exchange that's post-quantum here, not TLS as a whole.**
TLS 1.3's protocol, certificates, and symmetric ciphers are unchanged;
only the key-exchange step gets a quantum-resistant upgrade, and only if
both the server's policy *and* the connecting client support it.

This repo demonstrates:
- Where that key exchange is actually visible
- How to tell, from the command line, whether a given client used it.
- How to detect and investigate clients that are still falling back to
  classical key exchange.

## Deploying

```
aws cloudformation deploy \
  --stack-name <stack-name> \
  --template-file template.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND \
  --parameter-overrides \
      DomainName=<your-domain> \
      HostedZoneId=<your-hosted-zone-id>
```

**Requirements:** a Route 53 public hosted zone already in the account for a domain you control.

**Parameters:**

| Parameter | Required? | What it does |
|---|---|---|
| `DomainName` | yes | FQDN to create (e.g. `app.example.com`), no trailing dot. Must fall within the hosted zone below. |
| `HostedZoneId` | yes | The Route 53 public hosted zone `DomainName` belongs to. Rendered as a dropdown of existing hosted zones in the console — no need to look up the zone ID by hand. |
| `AlbSecurityPolicy` | no | ALB HTTPS listener's TLS security policy. Defaults to the strictest post-quantum policy, `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`. |
| `AllowedCidr` | no | Restricts ALB ingress (ports 80/443) to one CIDR block. Left empty, defaults to `0.0.0.0/0`. |

**What it creates:**

* VPC with two public subnets
* Internet-facing ALB (HTTP listener redirecting to HTTPS)
* ACM certificate (DNS-validated against the hosted zone above)
* Matching Route 53 alias record
* Lambda function (Python, inline via the SAM transform) that echoes back the requests
* CloudWatch Log-groups (access + connection logs, 1-day retention)
* Legacy-key-exchange metric filter for ALB logs and alarm
* CloudWatch dashboard

**Outputs:** `SiteUrl` (the deployed HTTPS URL), `LogGroupName` (the
access log group's name) and `DashboardUrl` (console link to the CloudWatch
dashboard).

## Where the key exchange shows up

Key exchange shows up in two places, both require opting in:

1. **Request headers** (`x-amzn-tls-kx`, `x-amzn-tls-version`,
   `x-amzn-tls-cipher-suite`), injected into every request ALB forwards to
   a target, but only once two load balancer attributes are enabled. The
   demo's Lambda echoes these back in its JSON response for inspection:

   <a href="lambda-response.png"><img src="lambda-response.png" width="480" alt="Lambda response JSON showing x-amzn-tls-kx, x-amzn-tls-version and x-amzn-tls-cipher-suite headers"></a>

   *(click to zoom)*

2. **ALB connection logs** — a separate log type from the familiar access
   logs, with its own field `tls_keyexchange`. Access logs never carry
   this field, regardless of configuration.

Both are disabled by default. This template enables them (see
`template.yaml`: `LoadBalancerAttributes` on the `LoadBalancer` resource,
and the `AlbConnectionLog*` resources).

## Checking from the command line

Many `curl` builds don't support ML-KEM and will negotiate classic key-exchange.
To verify a post-quantum handshake, use `openssl s_client` with OpenSSL 3.5+,
which added native ML-KEM support:

```
$ openssl list -tls-groups | tr ':' '\n' | grep MLKEM
MLKEM512
MLKEM768
MLKEM1024
SecP256r1MLKEM768
X25519MLKEM768
SecP384r1MLKEM1024
```

```
$ printf 'GET / HTTP/1.1\r\nHost: <your-domain>\r\nConnection: close\r\n\r\n' | \
  openssl s_client -connect <your-domain>:443 -servername <your-domain> \
  -groups X25519MLKEM768 -tls1_3 -quiet
depth=2 C=US, O=Amazon, CN=Amazon Root CA 1
verify return:1
depth=1 C=US, O=Amazon, CN=Amazon RSA 2048 S25
verify return:1
depth=0 CN=<your-domain>
verify return:1
HTTP/1.1 200 OK
Server: awselb/2.0
Content-Type: application/json
Content-Length: 807

{
  "httpMethod": "GET",
  "path": "/",
  "multiValueHeaders": {
    "host": ["<your-domain>"],
    "x-amzn-tls-cipher-suite": ["TLS_AES_128_GCM_SHA256"],
    "x-amzn-tls-kx": ["X25519MLKEM768"],
    "x-amzn-tls-version": ["TLSv1.3"],
    ...
  },
  "body": "",
  ...
}
```

`x-amzn-tls-kx: X25519MLKEM768` confirms the hybrid post-quantum group was
actually negotiated — compare against a plain `curl` request to the same
endpoint, which will show a classic group like `x25519` instead.

## Detecting legacy (non-PQ) clients

A PQ security policy only makes the ALB willing to negotiate post-quantum
key exchange — a client without ML-KEM falls back
to classic key exchange, and the handshake still succeeds silently, with
no error logged. To answer questions *has this happened recently*, and
*who's causing it* template created a dashboard with alarm widget
for yes/no, metric graph for frequency, log table for the individual
connections. `find_legacy_clients.sh` shows the user-agents who continue
using classic key exchange.

<a href="dashboard.png"><img src="dashboard.png" width="480" alt="CloudWatch dashboard showing alarm status, legacy key exchange count metric, and a table of recent legacy connection events"></a>

  *(click to zoom)*

The dashboard's log table can't show *who* a legacy client is — connection
logs have `client_ip` and `tls_keyexchange` but not `user_agent`, which
only exists in the separate access log group. For that, use:

```
./find_legacy_clients.sh \
  --profile <profile> --region <region> \
  --connection-log-group <connection-log-group> \
  --access-log-group <access-log-group> \
  --days 1
```

This script joins the two log groups on `conn_trace_id` (a field they
share) and prints legacy connections grouped by `user_agent` — the actual
list of who to tell to upgrade. Sample output from a real run:

```
Legacy (non-PQ) connections in the last 1 day(s): 15
Distinct user agents: 1

curl/8.7.1  (15 connection(s))
    2026-12-13T08:22:50.221470Z  1.2.3.4  x25519
    2026-12-13T08:22:54.810912Z  1.2.3.4  x25519
    2026-12-13T08:23:03.662574Z  1.2.3.4  x25519
    2026-12-13T09:47:39.973600Z  1.2.3.4  x25519
    2026-12-13T09:59:17.665733Z  1.2.3.4  x25519
    2026-12-13T10:00:32.697665Z  1.2.3.4  x25519
    2026-12-13T10:00:33.009918Z  1.2.3.4  x25519
    2026-12-13T10:48:11.023322Z  1.2.3.4  x25519
    2026-12-13T10:48:11.485951Z  1.2.3.4  x25519
    2026-12-13T11:36:07.707781Z  1.2.3.4  x25519
    2026-12-13T11:36:09.968957Z  1.2.3.4  x25519
    2026-12-13T11:36:12.201750Z  1.2.3.4  x25519
    2026-12-13T11:54:17.017052Z  1.2.3.4  x25519
    2026-12-13T11:54:19.473356Z  1.2.3.4  x25519
    2026-12-13T11:54:21.735849Z  1.2.3.4  x25519
```

In a fleet with mixed traffic, this groups by every distinct user agent
seen, so each line is effectively an outreach entry: who's still on
classic-only key exchange, how often, and when they last connected.

## Files

| File | What it is |
|---|---|
| `template.yaml` | The full CloudFormation stack: VPC, ALB, ACM cert, Lambda backend, log pipelines, metric filter, alarm, dashboard. |
| `find_legacy_clients.sh` | Joins connection + access logs to identify legacy clients by user agent. Needs only `aws` CLI and `jq`. |
| `dashboard.png`, `lambda-response.png` | Screenshots referenced above. |
| `README.md` | This file. |

## Notes and gotchas

- A CloudWatch alarm with a long `Period` (e.g. a native 7-day window) is
  only evaluated once per period — it can sit in `INSUFFICIENT_DATA` for
  up to that long even with qualifying data already present. This
  template uses a short period (5 min) with enough evaluation periods to
  cover a day instead, trading maximum lookback for fast detection.
- A metric filter's datapoints live on in CloudWatch metrics (15-day
  retention) independently of log retention — deleting an old log line
  doesn't delete the metric data point it already produced.
- JSON metric filter patterns can't express "does not contain X", so the
  filter matches the closed set of known classical group names instead of
  trying to exclude `MLKEM`.
- A CloudWatch dashboard's Logs Insights widgets can only query one log
  group's own fields — no relational join across log groups — which is
  why the dashboard can't show `user_agent` and the script exists.
