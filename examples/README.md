# Sluice Example Manifests & Payloads

This directory contains production-ready, schema-validated `ServiceSpec` manifests and control-plane payloads for `sluiced` and the `sluice` CLI. Every `examples/*.toml` manifest and `examples/batch-cutover.json` is parsed and contract-verified by `cargo test -p sluice-proto --test proto_contracts` and `cargo test -p sluice-ctrl --test v08_observability_and_scale`.

## Files

| File | Scenario | Key Sluice Controls Demonstrated |
|---|---|---|
| [`payments-grpc.toml`](payments-grpc.toml) | Internal gRPC microservice over HTTP/2 (`h2c_grpc`) | Zero egress (`egress_mode.mode = "none"`), `grpc.health.v1.Health/Check` dry-boot restore drill, warm-Point `DiskBank` (`disk_bank_size = 4`), RFC 9113 two-step `GOAWAY`, 10s canary SLO auto-rollback (`max_5xx_ratio = 0.01`, `max_p99_ms = 250`) |
| [`nginx-blue-green.toml`](nginx-blue-green.toml) | Unmodified official `nginx:alpine` edge tier | Zero egress (`mode = "none"`), `host_and_path` routing, HTTP `/` probe, blue/green hitless cutover (`--keep-old`) with instant zero-drop switchback (`sluice cutover --to blue`) |
| [`zero-egress-api.toml`](zero-egress-api.toml) | Scale-to-zero API with strict DB/cache allowlist | Explicit Virtax eBPF CIDR/port allowlist (`egress_mode.mode = "rules"` for TCP `5432` & `6379`), `min_replicas = 0` hibernation (`idle_hibernate_after_s = 120`), bounded `HoldGate` (`max_held_requests = 256`, `503 Retry-After: 1` overflow) |
| [`batch-cutover.json`](batch-cutover.json) | Multi-service fleet cutover payload | `POST /v1/cutover-batch` with `max_concurrency = 2`, per-service drain isolation, and mixed `stop_old` policies across all three services |

## Applying & Testing Examples

Ensure `SLUICE_API` (default `http://127.0.0.1:9480`) and `SLUICE_API_TOKEN` are set in your shell (or pass `--api` and `--token`):

```bash
export SLUICE_API="http://127.0.0.1:9480"
export SLUICE_API_TOKEN="<your-operator-token>"

# 1. Dry-run declarative diff (exit code 2 when drift exists, 0 when in sync)
sluice diff examples/payments-grpc.toml --exit-code

# 2. Register all three services declaratively
sluice up -f examples/payments-grpc.toml
sluice up -f examples/nginx-blue-green.toml
sluice up -f examples/zero-egress-api.toml

# 3. Deploy initial revisions and capture verified golden Points
sluice deploy payments-grpc --revision v1 --image 127.0.0.1:5000/payments:v1 --replicas 2 --capture-point
sluice deploy nginx-blue-green --revision blue --image nginx:alpine --replicas 2 --capture-point
sluice deploy zero-egress-api --revision v1 --image 127.0.0.1:5000/api:v1 --replicas 1 --capture-point

# 4. Run a multi-service concurrent hitless batch cutover
curl -fsS -X POST "${SLUICE_API}/v1/cutover-batch" \
  -H "Authorization: Bearer ${SLUICE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data-binary @examples/batch-cutover.json
```

> **Live Virtax `v0.1.20` local registry note:** When pulling from a local registry on live Virtax `v0.1.20`, replace `127.0.0.1:5000/...` with the host Docker bridge gateway IP (`${BRIDGE_IP}:5000/...`) and pass `--registry-cred <ID>` (or set `SLUICE_REGISTRY_CRED` on `sluiced`).

## Schema Validation Contract

Every manifest in `examples/` adheres to `sluice_proto::ServiceSpec` (`#[serde(deny_unknown_fields)]`), and `examples/batch-cutover.json` deserializes directly into `sluice_ctrl::CutoverBatchRequest`, verified in CI by:

```bash
cargo test -p sluice-proto --test proto_contracts
cargo test -p sluice-ctrl --test v08_observability_and_scale example_batch_cutover_json_deserializes_into_cutover_batch_request
```

For full `sluiced` daemon configuration, CLI subcommand flags, Prometheus/Grafana observability, and recovery runbooks, see [`docs/OPERATORS_GUIDE.md`](../docs/OPERATORS_GUIDE.md). For trust boundaries and security invariants enforced by these manifests, see [`docs/SECURITY_THREAT_MODEL.md`](../docs/SECURITY_THREAT_MODEL.md).
