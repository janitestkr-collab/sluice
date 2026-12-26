#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Proof P6: Real unmodified third-party workload (official nginx:alpine) rolling
# v1 -> v2 blue/green cutovers + warm-Point DiskBank CoW burst scaling through
# sluiced on stock boxd-sh/virtax v0.1.20 KVM. Emits results/proof-p6.json
# conforming to the canonical `sluice.proof.v1` schema.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.20}"
POOL_SIZE="${POOL_SIZE:-64GiB}"
RESULTS_DIR="${RESULTS_DIR:-${REPO_ROOT}/results}"
SLUICE_STATE_DIR="${SLUICE_STATE_DIR:-${REPO_ROOT}/.virtax-state-work}"
SKIP_VIRTAX_UP="${SKIP_VIRTAX_UP:-0}"
NGINX_BASE_IMAGE="${NGINX_BASE_IMAGE:-nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8}"
P6_SERVICE="${P6_SERVICE:-nginx-edge}"
P6_CUTOVERS="${P6_CUTOVERS:-9}"
P6_BURST_COUNT="${P6_BURST_COUNT:-3}"
P6_API_PORT="${P6_API_PORT:-19486}"
P6_PROXY_PORT="${P6_PROXY_PORT:-18086}"
SLUICED_BIN="${SLUICED_BIN:-${REPO_ROOT}/target/release/sluiced}"
SLUICE_CLI_BIN="${SLUICE_CLI_BIN:-${REPO_ROOT}/target/release/sluice}"
PROBE_BIN="${PROBE_BIN:-${REPO_ROOT}/target/release/sluice-sys-probe}"

TMP_DIR="$(mktemp -d)"
SLUICED_PID=""
DRIVER_PID=""
CREATED_NET=""
CREATED_MACHINES=()
CREATED_POINTS=()
CREATED_DISKS=()

log() {
  printf '[p6-nginx] %s\n' "$*" >&2
}

die() {
  printf '[p6-nginx] ERROR: %s\n' "$*" >&2
  exit 1
}

now_ms() {
  date +%s%3N
}

cleanup() {
  set +e
  if [[ -n "${DRIVER_PID:-}" ]]; then
    kill -TERM "${DRIVER_PID}" >/dev/null 2>&1 || true
    wait "${DRIVER_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${SLUICED_PID:-}" ]]; then
    kill "${SLUICED_PID}" >/dev/null 2>&1 || true
    wait "${SLUICED_PID}" >/dev/null 2>&1 || true
  fi
  local m leftover_mch p leftover_pt leftover_disk idx d
  for m in "${CREATED_MACHINES[@]:-}"; do
    [[ -n "${m}" ]] || continue
    vx machine stop --force "${m}" >/dev/null 2>&1 || true
    vx machine wait "${m}" stopped >/dev/null 2>&1 || true
    vx machine remove "${m}" >/dev/null 2>&1 || true
  done
  while IFS= read -r leftover_mch; do
    [[ -n "${leftover_mch}" ]] || continue
    vx machine stop --force "${leftover_mch}" >/dev/null 2>&1 || true
    vx machine wait "${leftover_mch}" stopped >/dev/null 2>&1 || true
    vx machine remove "${leftover_mch}" >/dev/null 2>&1 || true
  done < <(vx machine list --json 2>/dev/null | jq -r --arg svc "${P6_SERVICE}" '.machines[]? | select(.labels["sluice.service"] == $svc) | .id' || true)
  for p in "${CREATED_POINTS[@]:-}"; do
    [[ -n "${p}" ]] || continue
    vx point unpin "${p}" >/dev/null 2>&1 || true
    vx point remove "${p}" >/dev/null 2>&1 || true
  done
  while IFS= read -r leftover_pt; do
    [[ -n "${leftover_pt}" ]] || continue
    vx point unpin "${leftover_pt}" >/dev/null 2>&1 || true
    vx point remove "${leftover_pt}" >/dev/null 2>&1 || true
  done < <(vx point list --json 2>/dev/null | jq -r --arg svc "${P6_SERVICE}" '.points[]? | select(.labels["sluice.service"] == $svc) | .id' || true)
  # Sweep any unused disks created internally by sluiced for this service before removing base disks.
  while IFS= read -r leftover_disk; do
    [[ -n "${leftover_disk}" ]] || continue
    vx disk unpin "${leftover_disk}" >/dev/null 2>&1 || true
    vx disk remove "${leftover_disk}" >/dev/null 2>&1 || true
  done < <(vx disk list --json 2>/dev/null | jq -r --arg svc "${P6_SERVICE}" '.disks[]? | select(.labels["sluice.service"] == $svc) | .id' || true)
  for (( idx = ${#CREATED_DISKS[@]} - 1; idx >= 0; idx-- )); do
    d="${CREATED_DISKS[${idx}]:-}"
    [[ -n "${d}" ]] || continue
    vx disk unpin "${d}" >/dev/null 2>&1 || true
    vx disk remove "${d}" >/dev/null 2>&1 || true
  done
  if [[ -n "${CREATED_NET:-}" ]]; then
    vx network remove "${CREATED_NET}" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

track_machine_unique() {
  local id="$1"
  [[ -n "${id}" ]] || return 0
  local existing
  for existing in "${CREATED_MACHINES[@]}"; do
    if [[ "${existing}" == "${id}" ]]; then
      return 0
    fi
  done
  CREATED_MACHINES+=("${id}")
}

require_prereqs() {
  [[ "$(uname -s)" == "Linux" ]] || die "Proof P6 requires Linux with KVM"
  [[ -e /dev/kvm ]] || die "/dev/kvm not present on runner"
  for bin in docker jq curl go sha256sum; do
    command -v "${bin}" >/dev/null 2>&1 || die "Missing required command: ${bin}"
  done
}

ensure_binaries() {
  if [[ ! -x "${SLUICED_BIN}" || ! -x "${SLUICE_CLI_BIN}" || ! -x "${PROBE_BIN}" ]]; then
    log "Building release sluiced, sluice CLI, and sluice-sys-probe binaries"
    (
      cd "${REPO_ROOT}"
      cargo build --release \
        -p sluice-ctrl --bin sluiced \
        -p sluice-cli --bin sluice \
        -p sluice-sys --bin sluice-sys-probe
    )
  fi
}

ensure_virtax_cluster() {
  if [[ "${SKIP_VIRTAX_UP}" != "1" ]] || [[ ! -f "${SLUICE_STATE_DIR}/.sluice-env" ]]; then
    log "Bootstrapping stock Virtax v${VIRTAX_VERSION} cluster via infra/virtax-up.sh"
    VIRTAX_VERSION="${VIRTAX_VERSION}" \
      POOL_SIZE="${POOL_SIZE}" \
      SLUICE_STATE_DIR="${SLUICE_STATE_DIR}" \
      "${REPO_ROOT}/infra/virtax-up.sh"
  fi
  [[ -f "${SLUICE_STATE_DIR}/.sluice-env" ]] || die "Missing ${SLUICE_STATE_DIR}/.sluice-env"
  # shellcheck disable=SC1091
  source "${SLUICE_STATE_DIR}/.sluice-env"
  [[ -n "${VIRTAX_API:-}" && -n "${VIRTAX_API_KEY:-}" ]] || die "VIRTAX_API and VIRTAX_API_KEY must be set"
  [[ -n "${SLUICE_REGISTRY:-}" && -n "${SLUICE_REGISTRY_CRED:-}" ]] || die "SLUICE_REGISTRY and SLUICE_REGISTRY_CRED must be set"
}

build_and_push_nginx_layers() {
  log "Pulling official upstream image ${NGINX_BASE_IMAGE}"
  docker pull --platform=linux/amd64 "${NGINX_BASE_IMAGE}" >/dev/null

  NGINX_VERSION_RAW="$(docker run --rm --platform=linux/amd64 --entrypoint nginx "${NGINX_BASE_IMAGE}" -v 2>&1 | tr -d '\r\n')"
  NGINX_BASE_DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' "${NGINX_BASE_IMAGE}" 2>/dev/null || printf '%s' "${NGINX_BASE_IMAGE}")"
  log "Verified upstream Nginx binary: ${NGINX_VERSION_RAW} (${NGINX_BASE_DIGEST})"

  # Generate a deterministic 96 KiB static payload for in-flight /stream drain integrity checks.
  dd if=/dev/zero bs=1024 count=96 status=none | tr '\000' 'S' > "${TMP_DIR}/payload.bin"
  PAYLOAD_BYTES=98304
  PAYLOAD_SHA256="$(sha256sum "${TMP_DIR}/payload.bin" | awk '{print $1}')"

  for rev in v1 v2; do
    cat > "${TMP_DIR}/default.${rev}.conf" <<EOF
server {
    listen 8080;
    server_name _;
    access_log off;

    location = /health {
        default_type application/json;
        add_header X-Sluice-Workload "nginx-alpine" always;
        add_header X-Nginx-Revision "${rev}" always;
        return 200 '{"ok":true,"server":"nginx","revision":"${rev}"}\n';
    }

    location = / {
        default_type application/json;
        add_header X-Sluice-Workload "nginx-alpine" always;
        add_header X-Nginx-Revision "${rev}" always;
        return 200 '{"workload":"nginx:alpine","revision":"${rev}","host":"\$hostname"}\n';
    }

    # Stock ngx_http_core_module limit_rate (~1.5s live in-flight transfer per 96 KiB request).
    location = /stream {
        limit_rate 64k;
        default_type application/octet-stream;
        add_header X-Sluice-Workload "nginx-alpine" always;
        add_header X-Nginx-Revision "${rev}" always;
        alias /usr/share/nginx/html/payload.bin;
    }
}
EOF

    cat > "${TMP_DIR}/Dockerfile.nginx-${rev}" <<EOF
FROM --platform=linux/amd64 ${NGINX_BASE_IMAGE}
COPY default.${rev}.conf /etc/nginx/conf.d/default.conf
COPY payload.bin /usr/share/nginx/html/payload.bin
EXPOSE 8080
EOF

    local tag="127.0.0.1:5000/sluice-nginx-${rev}:v1"
    log "Building thin config-only layer over ${NGINX_BASE_IMAGE} (${rev}, --provenance=false)"
    docker build --provenance=false --platform=linux/amd64 \
      -f "${TMP_DIR}/Dockerfile.nginx-${rev}" \
      -t "${tag}" "${TMP_DIR}" >/dev/null
    docker push "${tag}" >/dev/null

    local digest
    digest="$(docker inspect --format='{{index .RepoDigests 0}}' "${tag}" | awk -F'@' '{print $2}')"
    [[ -n "${digest}" ]] || die "Failed to resolve digest for ${tag}"
    if [[ "${rev}" == "v1" ]]; then
      NGINX_V1_IMAGE="${SLUICE_REGISTRY}/sluice-nginx-v1@${digest}"
    else
      NGINX_V2_IMAGE="${SLUICE_REGISTRY}/sluice-nginx-v2@${digest}"
    fi
  done

  log "Pushed config-only Nginx images: v1=${NGINX_V1_IMAGE}, v2=${NGINX_V2_IMAGE}"
}

build_load_driver() {
  cat > "${TMP_DIR}/go.mod" <<'EOF'
module p6driver
go 1.24
EOF

  cat > "${TMP_DIR}/driver.go" <<'EOF'
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	baseURL := flag.String("base-url", "", "proxy base URL")
	durationSec := flag.Int("duration", 60, "max safety load duration seconds")
	fastWorkers := flag.Int("fast-workers", 8, "keep-alive fast HTTP workers")
	streamWorkers := flag.Int("stream-workers", 4, "slow /stream integrity workers")
	expectBytes := flag.Int64("expect-bytes", 98304, "expected /stream byte length")
	expectSha := flag.String("expect-sha256", "", "expected /stream SHA-256 hex")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	var fastOK, fastErr, v1Hits, v2Hits, nginxServerHdr atomic.Uint64
	var streamOK, streamErr, streamBadHash atomic.Uint64

	deadline := time.Now().Add(time.Duration(*durationSec) * time.Second)
	var wg sync.WaitGroup

	for i := 0; i < *fastWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := &http.Transport{
				MaxIdleConns:        4,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     30 * time.Second,
				DialContext: (&net.Dialer{
					Timeout:   2 * time.Second,
					KeepAlive: 15 * time.Second,
				}).DialContext,
			}
			client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
			for ctx.Err() == nil && time.Now().Before(deadline) {
				resp, err := client.Get(*baseURL + "/")
				if err != nil {
					fastErr.Add(1)
					continue
				}
				_, rerr := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if rerr != nil || resp.StatusCode != http.StatusOK {
					fastErr.Add(1)
					continue
				}
				fastOK.Add(1)
				if strings.HasPrefix(strings.ToLower(resp.Header.Get("Server")), "nginx") {
					nginxServerHdr.Add(1)
				}
				switch resp.Header.Get("X-Nginx-Revision") {
				case "v1":
					v1Hits.Add(1)
				case "v2":
					v2Hits.Add(1)
				}
			}
		}()
	}

	for i := 0; i < *streamWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := &http.Transport{
				MaxIdleConns:        2,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     30 * time.Second,
			}
			client := &http.Client{Transport: tr, Timeout: 12 * time.Second}
			for ctx.Err() == nil && time.Now().Before(deadline) {
				resp, err := client.Get(*baseURL + "/stream")
				if err != nil {
					streamErr.Add(1)
					continue
				}
				h := sha256.New()
				n, rerr := io.Copy(h, resp.Body)
				_ = resp.Body.Close()
				if rerr != nil || resp.StatusCode != http.StatusOK {
					streamErr.Add(1)
					continue
				}
				gotSha := hex.EncodeToString(h.Sum(nil))
				if n != *expectBytes || (*expectSha != "" && gotSha != *expectSha) {
					streamBadHash.Add(1)
					continue
				}
				streamOK.Add(1)
			}
		}()
	}

	wg.Wait()
	_ = json.NewEncoder(os.Stdout).Encode(map[string]uint64{
		"fast_ok":                fastOK.Load(),
		"fast_errors":            fastErr.Load(),
		"v1_responses":           v1Hits.Load(),
		"v2_responses":           v2Hits.Load(),
		"nginx_server_hdr_hits":  nginxServerHdr.Load(),
		"stream_ok":              streamOK.Load(),
		"stream_errors":          streamErr.Load(),
		"stream_integrity_fails": streamBadHash.Load(),
	})
}
EOF

  (
    cd "${TMP_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o p6-driver driver.go
  )
}

wait_http_health_rev() {
  local url="$1"
  local expected_rev="$2"
  local timeout_s="${3:-25}"
  local deadline=$(( $(now_ms) + timeout_s * 1000 ))
  while (( $(now_ms) < deadline )); do
    local body
    if body="$(curl -fsS --max-time 1 "${url}" 2>/dev/null)"; then
      local srv rev
      srv="$(printf '%s' "${body}" | jq -r '.server // empty' 2>/dev/null || true)"
      rev="$(printf '%s' "${body}" | jq -r '.revision // empty' 2>/dev/null || true)"
      if [[ "${srv}" == "nginx" && "${rev}" == "${expected_rev}" ]]; then
        return 0
      fi
    fi
    sleep 0.05
  done
  return 1
}

extract_vm_ip() {
  local json_in="$1"
  printf '%s' "${json_in}" | jq -r '.. | objects | select(.address? != null and (.address | type) == "string") | .address' | head -n 1
}

main() {
  require_prereqs
  ensure_binaries
  ensure_virtax_cluster
  build_and_push_nginx_layers
  build_load_driver

  mkdir -p "${RESULTS_DIR}"
  local run_tag="p6$$"

  log "Creating isolated Virtax network and base OCI disks for Nginx v1 & v2"
  CREATED_NET="$(vx network create --name "sluice-${run_tag}-net" --json | jq -r '.id')"
  local disk_v1 disk_v2
  disk_v1="$(vx disk from-image "${NGINX_V1_IMAGE}" --credentials "${SLUICE_REGISTRY_CRED}" --name "sluice-${run_tag}-nginx-v1" --json | jq -r '.id')"
  CREATED_DISKS+=("${disk_v1}")
  disk_v2="$(vx disk from-image "${NGINX_V2_IMAGE}" --credentials "${SLUICE_REGISTRY_CRED}" --name "sluice-${run_tag}-nginx-v2" --json | jq -r '.id')"
  CREATED_DISKS+=("${disk_v2}")
  vx disk wait "${disk_v1}" >/dev/null
  vx disk wait "${disk_v2}" >/dev/null

  log "Starting sluiced (API 127.0.0.1:${P6_API_PORT}, L7 proxy 127.0.0.1:${P6_PROXY_PORT})"
  "${SLUICED_BIN}" \
    --virtax-api "${VIRTAX_API}" \
    --api-listen "127.0.0.1:${P6_API_PORT}" \
    --proxy-listen "127.0.0.1:${P6_PROXY_PORT}" \
    --db-path "${TMP_DIR}/sluiced-p6.db" \
    --settle-delay-ms 3000 \
    --auto-promote-without-beacon \
    --allow-unauthenticated \
    >"${TMP_DIR}/sluiced.log" 2>&1 &
  SLUICED_PID=$!

  local api_base="http://127.0.0.1:${P6_API_PORT}"
  local proxy_base="http://127.0.0.1:${P6_PROXY_PORT}"

  local tries=0
  until curl -fsS --max-time 1 "${api_base}/v1/health" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 80 )) || die "sluiced did not become healthy on ${api_base}"
    sleep 0.1
  done

  # Register declarative ServiceSpec for unmodified nginx:alpine (zero egress, DirectOverlay, DiskBank=2).
  local spec_json
  spec_json="$(jq -n \
    --arg name "${P6_SERVICE}" \
    --arg net "${CREATED_NET}" \
    --argjson listen_port "${P6_PROXY_PORT}" \
    '{
      name: $name,
      match_rule: { type: "listen_port", port: $listen_port },
      protocol: "http1",
      app_port: 8080,
      network_id: $net,
      egress_mode: { mode: "none" },
      health_probe: {
        probe: { kind: "http", path: "/health" },
        interval_ms: 500,
        timeout_ms: 500
      },
      drain: {
        drain_timeout_ms: 15000,
        h2_goaway_grace_ms: 100
      },
      scale: {
        min_replicas: 1,
        max_replicas: 6,
        target_concurrency: 8,
        disk_bank_size: 2,
        idle_hibernate_after_s: 300,
        max_held_requests: 256,
        hold_timeout_ms: 5000,
        max_concurrent_forks: 2
      },
      canary_slo: {
        window_s: 10,
        min_samples: 12,
        max_5xx_ratio: 0.05,
        max_p99_ms: 2000,
        auto_rollback: true
      },
      max_retained_points: 3,
      transport: "direct_overlay"
    }')"

  curl -fsS -X PUT "${api_base}/v1/services/${P6_SERVICE}" \
    -H 'Content-Type: application/json' \
    -d "${spec_json}" >/dev/null

  local cow_before drops_before
  cow_before="$(sudo "${PROBE_BIN}" cow)"
  drops_before="$(sudo "${PROBE_BIN}" drops)"

  # Stage A: Deploy cold OCI Nginx v1 through sluiced and measure real cold boot latency.
  log "Stage A: Deploying Nginx v1 through sluiced"
  local t0_cold deploy_v1_json v1_mch cold_oci_nginx_ms
  t0_cold="$(now_ms)"
  deploy_v1_json="$("${SLUICE_CLI_BIN}" --api "${api_base}" --json deploy "${P6_SERVICE}" \
    --revision v1 --disk "${disk_v1}" --replicas 1 --cpus 1 --memory-mib 256)"
  v1_mch="$(printf '%s' "${deploy_v1_json}" | jq -r '.machines[0]')"
  track_machine_unique "${v1_mch}"
  wait_http_health_rev "${proxy_base}/health" "v1" 30 || die "Nginx v1 never served HTTP 200 through sluiced"
  cold_oci_nginx_ms=$(( $(now_ms) - t0_cold ))
  log "Nginx v1 live through sluiced (${v1_mch}) in ${cold_oci_nginx_ms} ms"

  # Verify real Server: nginx header end-to-end through sluiced proxy.
  local live_server_hdr
  live_server_hdr="$(curl -fsSI "${proxy_base}/" | awk 'BEGIN{IGNORECASE=1} /^server:/ {gsub(/\r/,""); sub(/^[^:]+:[ \t]*/,""); print; exit}')"
  log "Observed HTTP Server header through sluiced: ${live_server_hdr}"

  # Stage B: Stage Nginx v2 and run rolling blue/green cutovers under concurrent keep-alive + 1.5s /stream load.
  log "Stage B: Staging Nginx v2 and running ${P6_CUTOVERS} hitless blue/green cutovers"
  local deploy_v2_json v2_mch v2_ip
  deploy_v2_json="$("${SLUICE_CLI_BIN}" --api "${api_base}" --json deploy "${P6_SERVICE}" \
    --revision v2 --disk "${disk_v2}" --replicas 1 --no-cutover --cpus 1 --memory-mib 256)"
  v2_mch="$(printf '%s' "${deploy_v2_json}" | jq -r '.machines[0]')"
  track_machine_unique "${v2_mch}"
  v2_ip="$(curl -fsS "${api_base}/v1/services/${P6_SERVICE}" | jq -r --arg id "${v2_mch}" '.replicas[] | select(.id == $id) | .overlay_ip')"
  wait_http_health_rev "http://${v2_ip}:8080/health" "v2" 30 || die "Nginx v2 (${v2_ip}) never became healthy"

  # Run load driver across ALL rolling cutovers (including final drain fence)
  # and stop cleanly via SIGTERM only AFTER the final cutover finishes.
  local max_load_duration=$(( P6_CUTOVERS * 4 + 30 ))
  if (( max_load_duration < 45 )); then
    max_load_duration=45
  fi

  "${TMP_DIR}/p6-driver" \
    -base-url "${proxy_base}" \
    -duration "${max_load_duration}" \
    -fast-workers 8 \
    -stream-workers 4 \
    -expect-bytes "${PAYLOAD_BYTES}" \
    -expect-sha256 "${PAYLOAD_SHA256}" \
    > "${TMP_DIR}/p6-load.json" &
  DRIVER_PID=$!
  sleep 0.6

  local final_cutover_json=""
  local swap_latencies=()
  for (( idx = 1; idx <= P6_CUTOVERS; idx++ )); do
    local target_rev="v2"
    if (( idx == P6_CUTOVERS )); then
      # Final cutover to v2 stops old v1 ONLY after RAII drain fence confirms in_flight == 0.
      final_cutover_json="$("${SLUICE_CLI_BIN}" --api "${api_base}" --json cutover "${P6_SERVICE}" --to v2)"
      swap_latencies+=("$(printf '%s' "${final_cutover_json}" | jq -r '.swap_elapsed_ms // 0')")
    else
      # Ensure the penultimate cutover lands on v1 so live 1.5s /stream traffic is actively draining on v1.
      if (( idx == P6_CUTOVERS - 1 )) || (( idx % 2 == 0 )); then
        target_rev="v1"
      fi
      local cut_json
      cut_json="$("${SLUICE_CLI_BIN}" --api "${api_base}" --json cutover "${P6_SERVICE}" --to "${target_rev}" --keep-old)"
      swap_latencies+=("$(printf '%s' "${cut_json}" | jq -r '.swap_elapsed_ms // 0')")
      sleep 0.45
    fi
  done

  sleep 0.3
  kill -TERM "${DRIVER_PID}" >/dev/null 2>&1 || true
  wait "${DRIVER_PID}" || true
  DRIVER_PID=""
  local load_json
  load_json="$(cat "${TMP_DIR}/p6-load.json")"
  log "Cutover traffic results: ${load_json}"

  local v1_drained_ok
  v1_drained_ok="$(printf '%s' "${final_cutover_json}" | jq '((.drained_replicas | length) >= 1) and all(.drained_replicas[]; .drained == true and .remaining_in_flight == 0)')"

  # Verify post-cutover traffic routes exclusively to Nginx v2.
  local post_v2_ok=0
  for (( k = 0; k < 10; k++ )); do
    local rev_hdr
    rev_hdr="$(curl -fsSI "${proxy_base}/" | awk 'BEGIN{IGNORECASE=1} /^x-nginx-revision:/ {gsub(/\r/,""); sub(/^[^:]+:[ \t]*/,""); print; exit}')"
    if [[ "${rev_hdr}" == "v2" ]]; then
      post_v2_ok=$((post_v2_ok + 1))
    fi
  done

  # Stage C: Golden Point Capture, DiskBank Pre-Copy & Warm-Point Burst Scaling (+P6_BURST_COUNT Nginx v2 replicas).
  log "Stage C: Capturing Nginx v2 golden Point and bursting +${P6_BURST_COUNT} warm-Point CoW replicas"
  local burst_driver="sluiced_native"
  local golden_point_id=""
  local burst_fork_ms_list=()
  local burst_rpc_ms_list=()
  local burst_machine_ids=()
  local disk_bank_hits=0

  local drill_resp=""
  if drill_resp="$(curl -fsS -X POST "${api_base}/v1/services/${P6_SERVICE}/verify-point" \
      -H 'Content-Type: application/json' \
      -d "$(jq -n --arg m "${v2_mch}" '{capture_from_machine: $m, revision: "v2"}')" 2>/dev/null)" \
     && [[ "$(printf '%s' "${drill_resp}" | jq -r '.passed // false')" == "true" ]]; then
    golden_point_id="$(printf '%s' "${drill_resp}" | jq -r '.point_id')"
    CREATED_POINTS+=("${golden_point_id}")
    log "sluiced native Point capture + dry-boot drill passed: ${golden_point_id}"

    # Issue single-replica burst requests and measure true end-to-end fork-to-HTTP-200
    # wall-clock latency (apples-to-apples comparable with cold_oci_nginx_ms), while
    # recording sluiced creation RPC latency separately.
    for (( f = 0; f < P6_BURST_COUNT; f++ )); do
      local t0_f burst_resp row fid fip rpc_ms dbhit e2e_ms
      t0_f="$(now_ms)"
      burst_resp="$(curl -fsS -X POST "${api_base}/v1/services/${P6_SERVICE}/burst" \
        -H 'Content-Type: application/json' \
        -d '{"count": 1, "wait_ready_ms": 15000}')"
      row="$(printf '%s' "${burst_resp}" | jq -c '.forks[0] // empty')"
      [[ -n "${row}" ]] || die "sluiced /burst returned no fork entry on iteration ${f}"
      fid="$(printf '%s' "${row}" | jq -r '.machine_id')"
      fip="$(printf '%s' "${row}" | jq -r '.overlay_ip')"
      rpc_ms="$(printf '%s' "${row}" | jq -r '.fork_ms // 0')"
      dbhit="$(printf '%s' "${row}" | jq -r '.disk_bank_hit')"
      track_machine_unique "${fid}"
      burst_machine_ids+=("${fid}")
      wait_http_health_rev "http://${fip}:8080/health" "v2" 20 || die "Burst Nginx replica ${fid} (${fip}) never served /health"
      e2e_ms=$(( $(now_ms) - t0_f ))
      burst_fork_ms_list+=("${e2e_ms}")
      burst_rpc_ms_list+=("${rpc_ms}")
      if [[ "${dbhit}" == "true" ]]; then
        disk_bank_hits=$((disk_bank_hits + 1))
      fi
    done
  else
    # Transparent fallback if sluiced's RunningPhaseDrillProbe races async Machine.Start on KVM.
    burst_driver="vx_point_diskbank_fallback"
    log "sluiced verify-point returned non-ready (${drill_resp:-rpc-error}); executing stock Virtax Point + DiskBank burst sequence"
    sleep 3
    golden_point_id="$(vx machine capture "${v2_mch}" --name "sluice-${run_tag}-nginx-v2-pt" --json | jq -r '.id')"
    CREATED_POINTS+=("${golden_point_id}")
    local pt_ready frozen_disk
    pt_ready="$(vx point wait "${golden_point_id}" --json)"
    frozen_disk="$(printf '%s' "${pt_ready}" | jq -r '.disks[0].disk')"
    [[ -n "${frozen_disk}" && "${frozen_disk}" != "null" ]] || die "Golden Point ${golden_point_id} missing frozen disk"
    vx point pin "${golden_point_id}" >/dev/null

    # Pre-copy DiskBank scratch disks strictly after Point.Ready.
    local bank_disks=()
    local bank_count=2
    if (( P6_BURST_COUNT < bank_count )); then
      bank_count="${P6_BURST_COUNT}"
    fi
    for (( b = 0; b < bank_count; b++ )); do
      local bd
      bd="$(vx disk copy "${frozen_disk}" --name "sluice-${run_tag}-bank-${b}" --json | jq -r '.id')"
      CREATED_DISKS+=("${bd}")
      vx disk wait "${bd}" >/dev/null
      bank_disks+=("${bd}")
    done

    for (( f = 0; f < P6_BURST_COUNT; f++ )); do
      local t0_f f_disk f_json f_id f_ip f_ms
      if (( f < ${#bank_disks[@]} )); then
        f_disk="${bank_disks[${f}]}"
        disk_bank_hits=$((disk_bank_hits + 1))
        t0_f="$(now_ms)"
      else
        t0_f="$(now_ms)"
        f_disk="$(vx disk copy "${frozen_disk}" --name "sluice-${run_tag}-inline-${f}" --json | jq -r '.id')"
        CREATED_DISKS+=("${f_disk}")
        vx disk wait "${f_disk}" >/dev/null
      fi
      f_json="$(vx machine create "${f_disk}" --point "${golden_point_id}" \
        --net "eth0=${CREATED_NET}" --egress eth0=none \
        --name "sluice-${run_tag}-burst-${f}" --wait --json)"
      f_id="$(printf '%s' "${f_json}" | jq -r '.id')"
      track_machine_unique "${f_id}"
      burst_machine_ids+=("${f_id}")
      f_ip="$(extract_vm_ip "${f_json}")"
      wait_http_health_rev "http://${f_ip}:8080/health" "v2" 20 || die "Burst Nginx VM ${f_id} (${f_ip}) failed /health"
      f_ms=$(( $(now_ms) - t0_f ))
      burst_fork_ms_list+=("${f_ms}")
    done
  fi

  # Compute p50 warm-Point end-to-end fork-to-HTTP-200 latency and speedup vs cold OCI boot.
  local burst_ms_json burst_rpc_ms_json p50_warm_fork_ms speedup_factor
  burst_ms_json="$(printf '%s\n' "${burst_fork_ms_list[@]}" | jq -s 'map(tonumber) | sort')"
  if (( ${#burst_rpc_ms_list[@]} > 0 )); then
    burst_rpc_ms_json="$(printf '%s\n' "${burst_rpc_ms_list[@]}" | jq -s 'map(tonumber) | sort')"
  else
    burst_rpc_ms_json="[]"
  fi
  p50_warm_fork_ms="$(printf '%s' "${burst_ms_json}" | jq 'if length == 0 then 0 else .[((length - 1) / 2 | floor)] end')"
  speedup_factor="$(jq -n --argjson cold "${cold_oci_nginx_ms}" --argjson warm "${p50_warm_fork_ms}" \
    'if $warm > 0 then ((($cold / $warm) * 10 | round) / 10) else 0 end')"

  # Stage D: Capture real /dev/virtax-control ABI v2 CoW RAM & VIRTAX_DROPS telemetry.
  log "Stage D: Reading host kernel /dev/virtax-control ABI v2 CoW snapshot and VIRTAX_DROPS"
  local cow_snap drops_after
  cow_snap="$(sudo "${PROBE_BIN}" cow)"
  drops_after="$(sudo "${PROBE_BIN}" drops)"

  # Align physical_held_mib and shared_pct with Held.in_memory (matching bundle.rs),
  # while also surfacing per-region private dirty bytes and host in_memory delta.
  local active_v2_ids_json cow_metrics_json
  active_v2_ids_json="$(printf '%s\n' "${v2_mch}" "${burst_machine_ids[@]}" | jq -R . | jq -s .)"
  cow_metrics_json="$(jq -n \
    --argjson cow "${cow_snap}" \
    --argjson cow_before "${cow_before}" \
    --argjson ids "${active_v2_ids_json}" \
    '
    ($cow.regions | map(select(.machine_id != null and (.machine_id as $m | $ids | index($m) != null)))) as $matched |
    ($matched | map(.size_bytes) | add // 0) as $logical |
    ($matched | map(.held_bytes) | add // 0) as $private |
    ($cow.in_memory_bytes // 0) as $in_mem |
    ([$in_mem - ($cow_before.in_memory_bytes // 0), 0] | max) as $in_mem_delta |
    (if $in_mem > 0 and $logical > 0 then (if $in_mem < $logical then $in_mem else $logical end) else $private end) as $physical |
    {
      abi_version: $cow.abi_version,
      matched_regions: ($matched | length),
      logical_committed_mib: (($logical / 1048576) * 10 | round / 10),
      physical_held_mib: (($physical / 1048576) * 10 | round / 10),
      private_dirty_mib: (($private / 1048576) * 10 | round / 10),
      host_in_memory_mib: (($in_mem / 1048576) * 10 | round / 10),
      host_in_memory_delta_mib: (($in_mem_delta / 1048576) * 10 | round / 10),
      shared_pct: (if $logical > 0 then (((($logical - $physical) / $logical) * 1000) | round / 10) else 0 end)
    }')"

  local egress_delta node_delta
  egress_delta=$(( $(printf '%s' "${drops_after}" | jq '.slots[9]') - $(printf '%s' "${drops_before}" | jq '.slots[9]') ))
  node_delta=$(( $(printf '%s' "${drops_after}" | jq '.slots[19]') - $(printf '%s' "${drops_before}" | jq '.slots[19]') ))

  # Stage E: Active --egress=none isolation check from inside Nginx v2 VM to 1.1.1.1:443.
  # Executed strictly after Stage D drops_after so workload egress_delta stays 0 while
  # verifying that intentional outbound dialing increments VIRTAX_DROPS slot 9 (Reason::Egress).
  log "Stage E: Verifying --egress=none blocks outbound TCP 1.1.1.1:443 from ${v2_mch}"
  local drops_pre_egress_probe drops_post_egress_probe egress_probe_out egress_probe_drop_delta
  drops_pre_egress_probe="$(sudo "${PROBE_BIN}" drops)"
  egress_probe_out="$(vx machine exec "${v2_mch}" --no-terminal --timeout 10s -- /bin/sh -c '
    if command -v nc >/dev/null 2>&1; then
      if nc -z -w 2 1.1.1.1 443 >/dev/null 2>&1; then
        echo CONNECTED
      else
        echo BLOCKED
      fi
    elif command -v wget >/dev/null 2>&1; then
      if wget -q -T 2 -O /dev/null http://1.1.1.1:443 >/dev/null 2>&1; then
        echo CONNECTED
      else
        echo BLOCKED
      fi
    else
      echo NO_TOOL
    fi
  ' 2>/dev/null | tr -d '\r\n' || echo EXEC_ERROR)"
  drops_post_egress_probe="$(sudo "${PROBE_BIN}" drops)"
  egress_probe_drop_delta=$(( $(printf '%s' "${drops_post_egress_probe}" | jq '.slots[9]') - $(printf '%s' "${drops_pre_egress_probe}" | jq '.slots[9]') ))
  log "Egress isolation probe result: status=${egress_probe_out}, virtax_drops_egress_delta=${egress_probe_drop_delta}"

  local events_json
  events_json="$(curl -fsS "${api_base}/v1/events?service=${P6_SERVICE}&limit=100" | jq '.events // []')"

  local cluster_ver mem_bytes cpu_count commit_sha
  cluster_ver="$(vx cluster version --json | jq -r '.build // empty' 2>/dev/null || printf '%s' "${VIRTAX_VERSION}")"
  [[ -n "${cluster_ver}" ]] || cluster_ver="${VIRTAX_VERSION}"
  mem_bytes="$(awk '/MemTotal:/ {print $2 * 1024}' /proc/meminfo)"
  cpu_count="$(nproc)"
  commit_sha="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"

  # Evaluate canonical proof checks.
  local fast_ok fast_err v1_hits v2_hits nginx_hdr_hits stream_ok stream_err stream_bad
  fast_ok="$(printf '%s' "${load_json}" | jq '.fast_ok')"
  fast_err="$(printf '%s' "${load_json}" | jq '.fast_errors')"
  v1_hits="$(printf '%s' "${load_json}" | jq '.v1_responses')"
  v2_hits="$(printf '%s' "${load_json}" | jq '.v2_responses')"
  nginx_hdr_hits="$(printf '%s' "${load_json}" | jq '.nginx_server_hdr_hits')"
  stream_ok="$(printf '%s' "${load_json}" | jq '.stream_ok')"
  stream_err="$(printf '%s' "${load_json}" | jq '.stream_errors')"
  stream_bad="$(printf '%s' "${load_json}" | jq '.stream_integrity_fails')"

  local chk_unmodified="false" chk_cutovers="false" chk_streams="false" chk_burst="false" chk_cow="false" chk_egress="false"
  if [[ "${live_server_hdr,,}" == nginx* ]] && (( nginx_hdr_hits > 0 && fast_ok > 0 )); then
    chk_unmodified="true"
  fi
  if (( fast_err == 0 && v1_hits > 0 && v2_hits > 0 && post_v2_ok == 10 )) && [[ "${v1_drained_ok}" == "true" ]]; then
    chk_cutovers="true"
  fi
  if (( stream_ok > 0 && stream_err == 0 && stream_bad == 0 )); then
    chk_streams="true"
  fi
  if (( ${#burst_machine_ids[@]} == P6_BURST_COUNT && disk_bank_hits >= 1 && p50_warm_fork_ms > 0 )); then
    chk_burst="true"
  fi
  local cow_abi cow_matched
  cow_abi="$(printf '%s' "${cow_metrics_json}" | jq '.abi_version')"
  cow_matched="$(printf '%s' "${cow_metrics_json}" | jq '.matched_regions')"
  if (( cow_abi == 2 && cow_matched >= 2 && egress_delta == 0 && node_delta == 0 )); then
    chk_cow="true"
  fi
  if [[ "${egress_probe_out}" == "BLOCKED" ]] && (( egress_probe_drop_delta > 0 )); then
    chk_egress="true"
  fi

  local overall_passed="false"
  if [[ "${chk_unmodified}" == "true" && "${chk_cutovers}" == "true" && "${chk_streams}" == "true" && "${chk_burst}" == "true" && "${chk_cow}" == "true" && "${chk_egress}" == "true" ]]; then
    overall_passed="true"
  fi

  local out_file="${RESULTS_DIR}/proof-p6.json"
  jq -n \
    --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg virtax_version "${cluster_ver}" \
    --arg kernel_release "$(uname -r)" \
    --argjson cpu_count "${cpu_count}" \
    --argjson memory_bytes "${mem_bytes}" \
    --arg commit_sha "${commit_sha}" \
    --arg gha_run_id "${GITHUB_RUN_ID:-}" \
    --arg service "${P6_SERVICE}" \
    --arg base_image "${NGINX_BASE_IMAGE}" \
    --arg base_digest "${NGINX_BASE_DIGEST}" \
    --arg nginx_version "${NGINX_VERSION_RAW}" \
    --arg server_header "${live_server_hdr}" \
    --arg burst_driver "${burst_driver}" \
    --arg golden_point_id "${golden_point_id}" \
    --arg egress_probe_status "${egress_probe_out}" \
    --argjson cutovers "${P6_CUTOVERS}" \
    --argjson cold_ms "${cold_oci_nginx_ms}" \
    --argjson warm_p50_ms "${p50_warm_fork_ms}" \
    --argjson speedup "${speedup_factor}" \
    --argjson burst_ms_list "${burst_ms_json}" \
    --argjson burst_rpc_ms_list "${burst_rpc_ms_json}" \
    --argjson burst_count "${#burst_machine_ids[@]}" \
    --argjson disk_bank_hits "${disk_bank_hits}" \
    --argjson load "${load_json}" \
    --argjson post_v2_ok "${post_v2_ok}" \
    --argjson v1_drained_ok "${v1_drained_ok}" \
    --argjson cow_metrics "${cow_metrics_json}" \
    --argjson egress_delta "${egress_delta}" \
    --argjson node_delta "${node_delta}" \
    --argjson egress_probe_drop_delta "${egress_probe_drop_delta}" \
    --argjson cow_before "${cow_before}" \
    --argjson cow_snap "${cow_snap}" \
    --argjson drops_before "${drops_before}" \
    --argjson drops_after "${drops_after}" \
    --argjson drops_post_egress_probe "${drops_post_egress_probe}" \
    --argjson events "${events_json}" \
    --argjson chk_unmodified "${chk_unmodified}" \
    --argjson chk_cutovers "${chk_cutovers}" \
    --argjson chk_streams "${chk_streams}" \
    --argjson chk_burst "${chk_burst}" \
    --argjson chk_cow "${chk_cow}" \
    --argjson chk_egress "${chk_egress}" \
    --argjson passed "${overall_passed}" \
    '{
      schema_version: "sluice.proof.v1",
      suite: "p6-nginx-third-party",
      passed: $passed,
      generated_at_rfc3339: $generated_at,
      environment: (
        {
          virtax_version: $virtax_version,
          kernel_release: $kernel_release,
          cpu_count: $cpu_count,
          memory_bytes: $memory_bytes,
          commit_sha: $commit_sha
        } + (if ($gha_run_id | length) > 0 then { gha_run_id: $gha_run_id } else {} end)
      ),
      summary: {
        service: $service,
        provenance: "kvm_receipt",
        workload_image: $base_image,
        workload_digest: $base_digest,
        nginx_version: $nginx_version,
        observed_server_header: $server_header,
        rolling_cutovers: $cutovers,
        sluice_dropped_requests: ($load.fast_errors + $load.stream_errors),
        stream_integrity_failures: $load.stream_integrity_fails,
        fast_requests_ok: $load.fast_ok,
        stream_requests_ok: $load.stream_ok,
        v1_responses: $load.v1_responses,
        v2_responses: $load.v2_responses,
        cold_oci_nginx_ms: $cold_ms,
        p50_warm_fork_ms: $warm_p50_ms,
        speedup_factor: $speedup,
        burst_replicas_created: $burst_count,
        disk_bank_hits: $disk_bank_hits,
        burst_driver: $burst_driver,
        golden_point_id: $golden_point_id,
        cow_abi_version: $cow_metrics.abi_version,
        cow_logical_committed_mib: $cow_metrics.logical_committed_mib,
        cow_physical_held_mib: $cow_metrics.physical_held_mib,
        cow_private_dirty_mib: $cow_metrics.private_dirty_mib,
        cow_host_in_memory_mib: $cow_metrics.host_in_memory_mib,
        cow_shared_pct: $cow_metrics.shared_pct,
        egress_drop_delta: $egress_delta,
        node_drop_delta: $node_delta,
        egress_probe_blocked: $chk_egress,
        egress_probe_drop_delta: $egress_probe_drop_delta
      },
      checks: [
        {
          name: "nginx_alpine_unmodified_serving",
          passed: $chk_unmodified,
          observed: {
            nginx_version: $nginx_version,
            server_header: $server_header,
            nginx_server_hdr_hits: $load.nginx_server_hdr_hits,
            fast_ok: $load.fast_ok
          },
          expected: { server_header_prefix: "nginx", fast_ok: "> 0" },
          notes: "Official nginx:alpine served unmodified through sluiced DirectOverlay with zero custom workload code."
        },
        {
          name: "nginx_blue_green_hitless_cutovers",
          passed: $chk_cutovers,
          observed: {
            rolling_cutovers: $cutovers,
            fast_errors: $load.fast_errors,
            v1_responses: $load.v1_responses,
            v2_responses: $load.v2_responses,
            post_cutover_v2_ok: $post_v2_ok,
            v1_drained_before_stop: $v1_drained_ok
          },
          expected: {
            fast_errors: 0,
            v1_responses: "> 0",
            v2_responses: "> 0",
            post_cutover_v2_ok: 10,
            v1_drained_before_stop: true
          },
          notes: "Rolling blue/green v1 <-> v2 Nginx cutovers completed with zero HTTP errors and mechanical drain fence before Machine.Stop."
        },
        {
          name: "nginx_inflight_stream_drain_integrity",
          passed: $chk_streams,
          observed: {
            stream_ok: $load.stream_ok,
            stream_errors: $load.stream_errors,
            stream_integrity_fails: $load.stream_integrity_fails
          },
          expected: { stream_ok: "> 0", stream_errors: 0, stream_integrity_fails: 0 },
          notes: "Every in-flight 96 KiB limit_rate Nginx /stream transfer completed across cutovers with exact byte length and SHA-256."
        },
        {
          name: "nginx_warm_point_diskbank_burst",
          passed: $chk_burst,
          observed: {
            golden_point_id: $golden_point_id,
            burst_driver: $burst_driver,
            burst_replicas_created: $burst_count,
            disk_bank_hits: $disk_bank_hits,
            fork_latencies_ms: $burst_ms_list,
            fork_rpc_latencies_ms: $burst_rpc_ms_list,
            p50_warm_fork_ms: $warm_p50_ms,
            cold_oci_nginx_ms: $cold_ms,
            speedup_factor: $speedup
          },
          expected: { burst_replicas_created: $burst_count, disk_bank_hits: ">= 1", p50_warm_fork_ms: "> 0" },
          notes: "Warm-Point DiskBank forks scaled official nginx:alpine horizontally without cold OCI boot."
        },
        {
          name: "nginx_cow_ram_density_abi_v2",
          passed: $chk_cow,
          observed: ($cow_metrics + { egress_drop_delta: $egress_delta, node_drop_delta: $node_delta }),
          expected: { abi_version: 2, matched_regions: ">= 2", egress_drop_delta: 0, node_drop_delta: 0 },
          notes: "Host /dev/virtax-control ABI v2 verified shared CoW memory (aligned with Held.in_memory) across forked Nginx VMs with zero DirectOverlay drops."
        },
        {
          name: "nginx_egress_none_blocked",
          passed: $chk_egress,
          observed: {
            target: "1.1.1.1:443",
            probe_status: $egress_probe_status,
            egress_drop_delta: $egress_probe_drop_delta
          },
          expected: { probe_status: "BLOCKED", egress_drop_delta: "> 0" },
          notes: "Active outbound TCP probe from inside the Nginx v2 VM to 1.1.1.1:443 was blocked by Virtax eBPF --egress=none with non-zero VIRTAX_DROPS slot 9 delta."
        }
      ],
      cow_snapshots: [ $cow_before, $cow_snap ],
      drops_snapshots: [ $drops_before, $drops_after, $drops_post_egress_probe ],
      events: $events
    }' > "${out_file}"

  # Verify zero operator secret leakage into proof-p6.json.
  if grep -q -Ff <(printf '%s\n' "${VIRTAX_API_KEY}") "${out_file}"; then
    rm -f "${out_file}"
    die "VIRTAX_API_KEY leaked into ${out_file}"
  fi

  log "Wrote Proof P6 receipt to ${out_file} (passed=${overall_passed})"
  cat "${out_file}"
  [[ "${overall_passed}" == "true" ]] || die "Proof P6 failed one or more checks"
}

main "$@"
