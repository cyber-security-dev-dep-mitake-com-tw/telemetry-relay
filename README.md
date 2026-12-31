# Telemetry Relay

Agentless, budget-aware telemetry exporter for integration labs. Send explicit logs, metrics and traces directly from scripts, applications or CI without installing an EDR/SIEM agent. This is an MVP, not a general SIEM or a full OpenTelemetry collector.

**Safety:** all destinations are disabled by default. No real credential or endpoint is included. The example quota policy is a deliberately conservative local cap, not a vendor billing guarantee. For real deployments use an isolated free-only account, obtain approval for cloud egress, and send synthetic or explicitly authorized data only.

## Targets

| Provider | Profiles | Protocol / authentication | Verified |
|---|---|---|---|
| Grafana Cloud | grafana-loki, grafana-prometheus, grafana-otlp-{logs,metrics,traces} | Loki, remote write, OTLP HTTPS / Basic | Offline payload tests, live pending |
| Axiom | axiom-hec, axiom-otlp-{logs,metrics,traces} | HEC / Splunk token, OTLP / Bearer + dataset | Offline, live pending |
| Cribl Cloud | cribl-hec, cribl-loki, cribl-prometheus, cribl-otlp-{logs,metrics,traces} | HEC, Loki Snappy protobuf, remote write, OTLP HTTPS | Offline, live pending |
| New Relic | newrelic-{logs,metrics,traces} | OTLP / api-key | Offline, live pending |
| Honeycomb | honeycomb-{logs,metrics,traces} | OTLP / x-honeycomb-team, metric dataset | Offline, live pending |
| Better Stack | betterstack-{logs,metrics,traces}, betterstack-http | OTLP or HTTP JSON / Bearer | Offline, live pending |
| Splunk | splunk-hec | HEC / Splunk token | Offline, live pending |
| Alloy / Collector | alloy-hec, collector-hec | HEC / Splunk token (configure authentication at receiver or TLS proxy) | Offline, live pending |

Cribl is primarily a pipeline, not an automatically free retention backend. Configure compatible source and destination in its UI, including allowed managed ports, TLS, authentication and downstream quotas. Axiom / Cribl HEC compatibility is not equivalent to full Splunk SPL or indexer acknowledgement. This relay does not implement HEC indexer ACK.

## Quick start (no dependencies, Python 3.12+)

```sh
python -m unittest discover -s tests -v
python -m relay send axiom-hec --event '{"message":"synthetic smoke test","severity":"INFO","service":"demo"}' --dry-run
python -m relay send grafana-prometheus --event '{"kind":"metric","name":"demo_latency_ms","value":12.3,"service":"demo"}' --dry-run
python -m relay send grafana-otlp-traces --event '{"kind":"trace","name":"demo_operation","duration_ms":15,"service":"demo"}' --dry-run
```

Dry runs do not hit the network. Outbound requests use configured HTTPS destinations, no redirects and no automatic retries. Actual sending requires explicit enablement and environment variables.

## IaC / GitOps

```sh
terraform -chdir=infra init
terraform -chdir=infra apply -var='enabled_targets=["axiom-hec"]'
terraform -chdir=infra output -json policy > config/policy.local.json
```

Alternatively copy config/policy.json to config/policy.local.json and enable **only** intended destinations in the local copy. Review quota and service terms before enabling. Configure destination-specific URL/token in environment (see .env.example); credentials are not Terraform variables or state.

For Axiom HEC use your actual edge region and dataset, e.g.
```sh
export AXIOM_HEC_URL='https://hec.us-east-1.aws.edge.axiom.co/services/collector/event?index=synthetic-test'
# Set AXIOM_HEC_TOKEN via your local secret manager, not shell history.
python -m relay --config config/policy.local.json send axiom-hec --event '{"message":"synthetic test"}'
python -m relay usage
```

For Grafana, copy the full Loki / Prometheus push URL and basic auth details from the portal. For OTLP targets use the OTLP base URL (including vendor base path if any, excluding /v1/logs etc.). For Cribl use the configured cloud source URL; choose supported managed ports. For Better Stack HTTP use the log source ingest URL, not its OTLP source. Local Splunk/Alloy/OTel Collector targets must be available over trusted HTTPS; do not expose an unauthenticated receiver.

## HTTP gateway

```sh
# Set RELAY_API_TOKEN (random 32+ character secret) and destination env vars.
python -m relay --config config/policy.local.json serve
curl --fail-with-body -X POST http://127.0.0.1:8080/v1/send/axiom-hec \
  -H "Authorization: Bearer $RELAY_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"message":"synthetic integration test","service":"ci","severity":"INFO"}'
```

CLI and gateway must use the same persistent ledger. Docker Compose: copy .env.example to .env, populate approved values, generate config/policy.local.json, then run `docker compose up --build`. Host port is loopback-only; use a properly authenticated HTTPS reverse proxy if remote access is required. Only one relay instance should be deployed per provider account/policy set; do not delete the ledger or rename quota groups.

## Quota admission

```mermaid
flowchart LR
  A[CLI or application] --> B[Authenticated relay]
  B --> C[Normalize and serialize]
  C --> D[Atomic SQLite reserve]
  D -->|Within cap| E[HTTPS provider]
  D -->|Exceeded| F[Reject before network]
  E --> G[Return result]
```

* Daily and monthly UTC byte and event limits are reserved before network I/O.
* Shared quota buckets prevent duplicate allowances across protocols for one provider.
* Axiom additionally has a conservative cumulative lifetime estimate (no automated release).
* Metric profiles limit distinct local service/name combinations per month.
* Failed / uncertain requests retain reservations; no hidden retry or failover.
* Concurrent access uses SQLite BEGIN IMMEDIATE; disk failures prevent dispatch.
* UTC rollover is local policy only; actual billing windows and usage semantics may differ.
* Payload byte estimates are not actual vendor ingest, retention, query compute, active series, or Cribl downstream throughput. Other clients, duplicate ingestion, transformed sizes, server-side cardinality, pricing drift and billing account state are outside this ledger.
* This does not set vendor hard-spend limits or provision provider resources. Use no-payment/free-only accounts, apply provider-side limits where available, and verify usage before enabling. The Better Stack cap is an illustrative pilot cap, not a claim about its current free quota.

| Group | Example local cap | Notes |
|---|---:|---|
| Grafana logs/traces | 40 GB/month each | Official 50 GB/month each |
| Grafana metrics | 5,000 distinct local series/month | Official 10k active series; not equivalent |
| Axiom | 100 GB/month, 15 GB lifetime estimate | Storage estimate precaution; official 500 GB loading, 25 GB storage |
| Cribl | 100 GB/day | Official 1 TB/day ingress+egress; downstream billed separately |
| New Relic | 70 GB/month | Official 100 GB/month |
| Honeycomb | 10M events/month, 50M points/month, independent byte caps | Official 20M events, 100M points |
| Better Stack | 100 MB/month | Pilot only; check plan and retention |
| Splunk Free | 200 MB/day | Official 500 MB/day; confirm HEC and auth configuration |

Official references (pricing snapshot 2026-12-31):
- https://grafana.com/pricing/
- https://axiom.co/pricing
- https://axiom.co/docs/send-data/splunk-hec
- https://axiom.co/docs/send-data/opentelemetry
- https://docs.cribl.io/stream/deploy-cloud/
- https://newrelic.com/pricing/free-tier
- https://www.honeycomb.io/pricing
- https://betterstack.com/pricing
- https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free

## Known limitations / next release

- Normalized single event per request; no raw arbitrary log or batch forwarding, no automatic host collection.
- OTLP HTTP exporter implements a narrow log/gauge/standalone span subset; no gRPC, custom metric labels, counters/histograms or trace context propagation.
- Protocol encoders are minimal; independent wire-conformance tests and live provider smoke tests are needed before claiming production compatibility.
- Quota reconciliation, server-side spend limits, account-aware billing checks, retention and route filtering, distributed shared quota storage, audited policy updates and provider provisioning are not implemented.
- API uses the Python standard library HTTP server for local lab use, not internet-facing production. Rate limiting, durable delivery queue, structured audit logs, granular authentication and secure secret management are required for production.
- Field-name screening is only a basic safeguard and cannot detect sensitive contents inside a message. Never send confidential data to a third party without authorization.
- CI is offline only. Do not add live credential tests to public workflows; run approved synthetic smoke tests manually.

```
relay/            core, CLI, HTTP API
config/           declarative targets and local budget caps
infra/            Terraform policy generation
tests/            offline unit and transport tests
compose.yaml      local deployment
.github/workflows offline CI
```
