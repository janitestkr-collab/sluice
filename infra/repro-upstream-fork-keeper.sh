#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Standalone 1-command reproducer on stock boxd-sh/virtax v0.1.20 KVM proving
# the upstream guest-init bug at `guest/init/src/services.rs:180-192` & `:488`:
# `Services::keep_from` never updates `Keeper.machine` or re-runs `Guest.Configure`
# across `FromPoint` forks, leaving the parent VM's machine ID inside every forked
# guest service (even after mutating service config via `Inside.Services`).
#
# Emits canonical evidence to `results/upstream-bug-repro.json`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.20}"
POOL_SIZE="${POOL_SIZE:-64GiB}"
RESULTS_DIR="${RESULTS_DIR:-${REPO_ROOT}/results}"
SLUICE_STATE_DIR="${SLUICE_STATE_DIR:-${REPO_ROOT}/.virtax-state-work}"
SKIP_VIRTAX_UP="${SKIP_VIRTAX_UP:-0}"
HOSTD_ADDR="${HOSTD_ADDR:-10.64.255.205}"
HOSTD_PORT="${HOSTD_PORT:-7490}"
HOSTD_URL="http://${HOSTD_ADDR}:${HOSTD_PORT}"

TMP_DIR="$(mktemp -d)"
CREATED_NET=""
CREATED_MACHINES=()
CREATED_POINTS=()
CREATED_DISKS=()

log() {
  printf '[repro-keeper] %s\n' "$*" >&2
}

die() {
  printf '[repro-keeper] ERROR: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  set +e
  for m in "${CREATED_MACHINES[@]}"; do
    [[ -n "${m}" ]] || continue
    vx machine stop --force "${m}" >/dev/null 2>&1 || true
    vx machine wait "${m}" stopped >/dev/null 2>&1 || true
    vx machine remove "${m}" >/dev/null 2>&1 || true
  done
  for p in "${CREATED_POINTS[@]}"; do
    [[ -n "${p}" ]] || continue
    vx point unpin "${p}" >/dev/null 2>&1 || true
    vx point remove "${p}" >/dev/null 2>&1 || true
  done
  for d in "${CREATED_DISKS[@]}"; do
    [[ -n "${d}" ]] || continue
    vx disk unpin "${d}" >/dev/null 2>&1 || true
    vx disk remove "${d}" >/dev/null 2>&1 || true
  done
  if [[ -n "${CREATED_NET}" ]]; then
    vx network remove "${CREATED_NET}" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

require_prereqs() {
  [[ "$(uname -s)" == "Linux" ]] || die "Upstream Virtax bug reproducer requires Linux with KVM"
  [[ -e /dev/kvm ]] || die "/dev/kvm not present on runner"
  for bin in docker jq curl go sha256sum; do
    command -v "${bin}" >/dev/null 2>&1 || die "Missing required command: ${bin}"
  done
}

ensure_local_registry() {
  BRIDGE_IP="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
  [[ -n "${BRIDGE_IP}" ]] || die "Could not detect Docker bridge gateway IP"

  local state
  state="$(docker inspect -f '{{.State.Running}}' local-reg 2>/dev/null || echo 'absent')"
  if [[ "${state}" != "true" ]]; then
    docker rm -f local-reg >/dev/null 2>&1 || true
    docker run -d --restart=always --name local-reg \
      -p "127.0.0.1:5000:5000" \
      -p "${BRIDGE_IP}:5000:5000" \
      registry:2 >/dev/null
  fi

  local tries=0
  until curl -fsS "http://127.0.0.1:5000/v2/" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 30 )) || die "Local registry:2 did not become ready on 127.0.0.1:5000"
    sleep 0.5
  done
  SLUICE_REGISTRY="${BRIDGE_IP}:5000"
}

build_and_push_musl_image() {
  local name="$1"
  local dockerfile="$2"
  local tag="127.0.0.1:5000/${name}:v1"

  log "Building static musl image ${name} (--provenance=false)"
  docker build --provenance=false -f "${REPO_ROOT}/${dockerfile}" -t "${tag}" "${REPO_ROOT}" >/dev/null
  docker push "${tag}" >/dev/null

  local digest
  digest="$(docker inspect --format='{{index .RepoDigests 0}}' "${tag}" | awk -F'@' '{print $2}')"
  [[ -n "${digest}" ]] || die "Failed to resolve digest for ${tag}"
  printf '%s/%s@%s' "${SLUICE_REGISTRY}" "${name}" "${digest}"
}

ensure_cluster_with_guest_and_host_services() {
  ensure_local_registry

  if [[ "${SKIP_VIRTAX_UP}" == "1" ]] \
     && [[ -f "${SLUICE_STATE_DIR}/.sluice-env" ]] \
     && curl -fsS --max-time 2 "${HOSTD_URL}/healthz" >/dev/null 2>&1; then
    # shellcheck disable=SC1091
    source "${SLUICE_STATE_DIR}/.sluice-env"
    log "Reusing running stock Virtax cluster with active sluice-hostd at ${HOSTD_URL}"
    return 0
  fi

  local guestd_img hostd_img
  guestd_img="$(build_and_push_musl_image sluice-guestd infra/docker/Dockerfile.guestd)"
  hostd_img="$(build_and_push_musl_image sluice-hostd infra/docker/Dockerfile.hostd)"

  mkdir -p "${SLUICE_STATE_DIR}"
  chmod 700 "${SLUICE_STATE_DIR}"

  local beacon_secret
  beacon_secret="$(head -c 32 /dev/urandom | sha256sum | awk '{print $1}')"
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::add-mask::${beacon_secret}"
  fi

  local extra_toml="${SLUICE_STATE_DIR}/extra-repro-services.toml"
  umask 077
  cat > "${extra_toml}" <<EOF
[[cluster.host_services]]
name = "sluice-hostd"
at = "${HOSTD_ADDR}"
image = "${hostd_img}"
command = ["/sluice-hostd"]
config = { port = ${HOSTD_PORT}, uds_beacon_path = "/run/sluice/beacons.sock", loopback_beacon_addr = "127.0.0.1:9481", guest_service_name = "sluice-guestd" }
variables = { SLUICE_BEACON_SECRET = "${beacon_secret}" }

[[cluster.guest_services]]
name = "sluice-guestd"
image = "${guestd_img}"
command = ["/sluice-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
EOF
  chmod 600 "${extra_toml}"

  log "Bootstrapping stock Virtax v${VIRTAX_VERSION} with sluice-guestd + sluice-hostd"
  VIRTAX_VERSION="${VIRTAX_VERSION}" \
    POOL_SIZE="${POOL_SIZE}" \
    SLUICE_STATE_DIR="${SLUICE_STATE_DIR}" \
    EXTRA_CLUSTER_TOML="${extra_toml}" \
    "${REPO_ROOT}/infra/virtax-up.sh"

  # shellcheck disable=SC1091
  source "${SLUICE_STATE_DIR}/.sluice-env"

  local tries=0
  until curl -fsS --max-time 1 "${HOSTD_URL}/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 60 )) || die "sluice-hostd did not become reachable at ${HOSTD_URL}/healthz"
    sleep 0.5
  done
  log "sluice-hostd reachable at ${HOSTD_URL}/healthz"
}

build_repro_helpers_and_guest_image() {
  cat > "${TMP_DIR}/go.mod" <<'EOF'
module keeperrepro
go 1.24
EOF

  # 1. Zero-dependency Go h2c gRPC client encoding exact v0.1.20 protobuf messages:
  #    - virtax.control.machine.Machine/Create (with UsesService attached)
  #    - virtax.control.inside.Inside/Services (mutating UsesService.config on forked VM)
  cat > "${TMP_DIR}/repro_rpc.go" <<'EOF'
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func putVarint(b []byte, v uint64) []byte {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(b, tmp[:n]...)
}

func tagField(b []byte, num, wire uint64) []byte {
	return putVarint(b, (num<<3)|wire)
}

func pbString(b []byte, num uint64, s string) []byte {
	if s == "" {
		return b
	}
	b = tagField(b, num, 2)
	b = putVarint(b, uint64(len(s)))
	return append(b, s...)
}

func pbBytes(b []byte, num uint64, raw []byte) []byte {
	b = tagField(b, num, 2)
	b = putVarint(b, uint64(len(raw)))
	return append(b, raw...)
}

func pbVarint(b []byte, num, v uint64) []byte {
	b = tagField(b, num, 0)
	return putVarint(b, v)
}

func grpcCall(path string, payload []byte) ([]byte, error) {
	api := os.Getenv("VIRTAX_API")
	key := os.Getenv("VIRTAX_API_KEY")
	var frame bytes.Buffer
	frame.WriteByte(0)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	frame.Write(lenBuf[:])
	frame.Write(payload)

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	client := &http.Client{
		Transport: &http.Transport{Protocols: &protos},
		Timeout:   20 * time.Second,
	}

	req, err := http.NewRequest(http.MethodPost, "http://"+api+":7400"+path, &frame)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	status := resp.Trailer.Get("Grpc-Status")
	if status == "" {
		status = resp.Header.Get("Grpc-Status")
	}
	if status != "" && status != "0" {
		msg := resp.Trailer.Get("Grpc-Message")
		if msg == "" {
			msg = resp.Header.Get("Grpc-Message")
		}
		return nil, fmt.Errorf("gRPC %s failed: status=%s msg=%s", path, status, msg)
	}
	if len(body) < 5 {
		return nil, nil
	}
	n := binary.BigEndian.Uint32(body[1:5])
	if int(5+n) > len(body) {
		return nil, fmt.Errorf("truncated gRPC response frame")
	}
	return body[5 : 5+n], nil
}

func decodeFirstStringField1(raw []byte) string {
	for len(raw) > 0 {
		tag, n := binary.Uvarint(raw)
		if n <= 0 {
			break
		}
		raw = raw[n:]
		field := tag >> 3
		wire := tag & 7
		switch wire {
		case 0:
			_, m := binary.Uvarint(raw)
			if m <= 0 {
				return ""
			}
			raw = raw[m:]
		case 2:
			l, m := binary.Uvarint(raw)
			if m <= 0 || int(l) > len(raw[m:]) {
				return ""
			}
			val := raw[m : m+int(l)]
			raw = raw[m+int(l):]
			if field == 1 {
				return string(val)
			}
		case 1:
			if len(raw) < 8 {
				return ""
			}
			raw = raw[8:]
		case 5:
			if len(raw) < 4 {
				return ""
			}
			raw = raw[4:]
		default:
			return ""
		}
	}
	return ""
}

func encodeUsesService(name, cfg string) []byte {
	var out []byte
	out = pbString(out, 1, name)
	out = pbString(out, 2, cfg)
	return out
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "create-parent":
		// create-parent <disk_id> <net_id> <vm_name> <service_name> <service_cfg_json>
		if len(os.Args) < 7 {
			os.Exit(2)
		}
		diskID, netID, vmName, svcName, svcCfg := os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6]

		var size []byte
		size = pbVarint(size, 1, 1)                 // cpus = 1
		size = pbVarint(size, 2, 256*1024*1024)     // memory = 256 MiB

		var inside []byte
		inside = pbBytes(inside, 3, encodeUsesService(svcName, svcCfg))

		var fromOci []byte
		fromOci = pbString(fromOci, 1, diskID)
		fromOci = pbBytes(fromOci, 2, size)
		fromOci = pbBytes(fromOci, 3, inside)

		var start []byte
		start = pbBytes(start, 1, fromOci) // Start.oci = 1

		var described []byte
		described = pbString(described, 1, vmName)

		var egress []byte
		egress = pbVarint(egress, 1, 0) // Egress.everything = false (--egress eth0=none)

		var netDev []byte
		netDev = pbString(netDev, 1, "eth0")
		netDev = pbString(netDev, 2, netID)
		netDev = pbBytes(netDev, 4, egress)

		var device []byte
		device = pbBytes(device, 2, netDev) // Device.net = 2

		var req []byte
		req = pbBytes(req, 1, start)
		req = pbBytes(req, 2, described)
		req = pbBytes(req, 3, device)

		ans, err := grpcCall("/virtax.control.machine.Machine/Create", req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		id := decodeFirstStringField1(ans)
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"id": id})

	case "update-services":
		// update-services <machine_id> <service_name> <service_cfg_json>
		if len(os.Args) < 5 {
			os.Exit(2)
		}
		var req []byte
		req = pbString(req, 1, os.Args[2])
		req = pbBytes(req, 2, encodeUsesService(os.Args[3], os.Args[4]))
		ans, err := grpcCall("/virtax.control.inside.Inside/Services", req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		id := decodeFirstStringField1(ans)
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"id": id})

	default:
		os.Exit(2)
	}
}
EOF

  # 2. Tiny static guest workload binary (`FROM scratch`) exposing:
  #    - GET  /healthz
  #    - GET  /restored        -> reads /sys/kernel/virtax/restored inside the guest VM
  #    - GET  /probe-hostd     -> queries sluice-hostd GET /v1/probe from VM overlay IP
  #    - POST /send-ready      -> sends POST /v1/ready to sluice-hostd from VM overlay IP
  cat > "${TMP_DIR}/repro_guest.go" <<'EOF'
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func hostdBase() string {
	v := os.Getenv("HOSTD_URL")
	if v == "" {
		return "http://10.64.255.205:7490"
	}
	return strings.TrimRight(v, "/")
}

func main() {
	client := &http.Client{Timeout: 5 * time.Second}
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	mux.HandleFunc("/restored", func(w http.ResponseWriter, r *http.Request) {
		rawBytes, err := os.ReadFile("/sys/kernel/virtax/restored")
		raw := strings.TrimSpace(string(rawBytes))
		seq := uint64(0)
		why := "boot"
		parts := strings.Fields(raw)
		if len(parts) >= 2 {
			if n, perr := strconv.ParseUint(parts[0], 10, 64); perr == nil {
				seq = n
			}
			why = parts[1]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"raw":   raw,
			"seq":   seq,
			"why":   why,
			"error": func() string { if err != nil { return err.Error() }; return "" }(),
		})
	})

	mux.HandleFunc("/probe-hostd", func(w http.ResponseWriter, r *http.Request) {
		resp, err := client.Get(hostdBase() + "/v1/probe")
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var parsed any
		if json.Unmarshal(body, &parsed) != nil {
			parsed = string(body)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"http_status": resp.StatusCode,
			"body":        parsed,
		})
	})

	mux.HandleFunc("/send-ready", func(w http.ResponseWriter, r *http.Request) {
		claimed := r.URL.Query().Get("claimed")
		seqStr := r.URL.Query().Get("seq")
		why := r.URL.Query().Get("why")
		if why == "" {
			why = "point"
		}
		seq, _ := strconv.ParseUint(seqStr, 10, 64)
		payload, _ := json.Marshal(map[string]any{
			"claimed_machine": claimed,
			"restored_seq":    seq,
			"restored_why":    why,
			"app_port":        8080,
			"app_ready":       true,
		})
		resp, err := client.Post(hostdBase()+"/v1/ready", "application/json", bytes.NewReader(payload))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var parsed any
		if json.Unmarshal(body, &parsed) != nil {
			parsed = string(body)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"http_status": resp.StatusCode,
			"body":        parsed,
		})
	})

	if err := http.ListenAndServe(":8080", mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
EOF

  (
    cd "${TMP_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o repro-rpc repro_rpc.go
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o repro-guest repro_guest.go
  )

  cat > "${TMP_DIR}/Dockerfile" <<EOF
FROM scratch
ENV HOSTD_URL=${HOSTD_URL}
COPY repro-guest /repro-guest
EXPOSE 8080
ENTRYPOINT ["/repro-guest"]
EOF

  local tag="127.0.0.1:5000/sluice-keeper-repro:v1"
  docker build --provenance=false -t "${tag}" "${TMP_DIR}" >/dev/null
  docker push "${tag}" >/dev/null
  local digest
  digest="$(docker inspect --format='{{index .RepoDigests 0}}' "${tag}" | awk -F'@' '{print $2}')"
  [[ -n "${digest}" ]] || die "Failed to resolve digest for ${tag}"
  REPRO_IMAGE="${SLUICE_REGISTRY}/sluice-keeper-repro@${digest}"
  log "Pushed minimal repro workload image ${REPRO_IMAGE}"
}

extract_vm_ip() {
  local json_in="$1"
  printf '%s' "${json_in}" | jq -r '.. | objects | select(.address? != null and (.address | type) == "string") | .address' | head -n 1
}

wait_http_healthz() {
  local ip="$1"
  local tries=0
  until curl -fsS --max-time 1 "http://${ip}:8080/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 150 )) || return 1
    sleep 0.1
  done
  return 0
}

main() {
  require_prereqs
  ensure_cluster_with_guest_and_host_services
  build_repro_helpers_and_guest_image

  mkdir -p "${RESULTS_DIR}"
  local run_tag="repro$$"

  log "Step 1: Creating private network and base OCI disk"
  CREATED_NET="$(vx network create --name "sluice-${run_tag}-net" --json | jq -r '.id')"
  local base_disk
  base_disk="$(vx disk from-image "${REPRO_IMAGE}" --credentials "${SLUICE_REGISTRY_CRED}" --name "sluice-${run_tag}-disk" --json | jq -r '.id')"
  CREATED_DISKS+=("${base_disk}")
  vx disk wait "${base_disk}" >/dev/null

  # Step 2: Create parent VM with guest service `sluice-guestd` attached via Machine.Create(FromOci).
  log "Step 2: Creating parent VM with guest service sluice-guestd attached"
  local cfg_v1
  cfg_v1="$(jq -cn --arg url "${HOSTD_URL}/v1/ready" '{app_port: 8080, hostd_url: $url}')"
  local parent_id parent_json parent_ip
  parent_id="$("${TMP_DIR}/repro-rpc" create-parent "${base_disk}" "${CREATED_NET}" "repro-parent-${run_tag}" "sluice-guestd" "${cfg_v1}" | jq -r '.id')"
  [[ -n "${parent_id}" ]] || die "Machine.Create(FromOci) did not return a machine ID"
  CREATED_MACHINES+=("${parent_id}")

  vx machine wait "${parent_id}" running >/dev/null
  parent_json="$(vx machine get "${parent_id}" --json)"
  parent_ip="$(extract_vm_ip "${parent_json}")"
  [[ -n "${parent_ip}" ]] || die "Failed to extract overlay IP for parent VM ${parent_id}"
  wait_http_healthz "${parent_ip}" || die "Parent VM ${parent_id} (${parent_ip}) never answered /healthz"

  # Wait briefly for virtax-init -> sluice-guestd Configure(WHY_STARTED) to complete.
  local parent_restored parent_probe parent_ready parent_reported_id
  local tries=0
  while true; do
    parent_probe="$(curl -fsS --max-time 5 "http://${parent_ip}:8080/probe-hostd")"
    parent_reported_id="$(printf '%s' "${parent_probe}" | jq -r '.body.machine_id // empty')"
    if [[ -n "${parent_reported_id}" ]]; then
      break
    fi
    tries=$((tries + 1))
    (( tries <= 40 )) || die "Parent sluice-guestd Probe/Status never returned configured machine_id: ${parent_probe}"
    sleep 0.25
  done
  parent_restored="$(curl -fsS --max-time 5 "http://${parent_ip}:8080/restored")"
  parent_ready="$(curl -fsS -X POST --max-time 5 "http://${parent_ip}:8080/send-ready?claimed=${parent_reported_id}&seq=0&why=boot")"
  log "Parent VM ${parent_id} (${parent_ip}): Probe/Status machine_id=${parent_reported_id}, restored=$(printf '%s' "${parent_restored}" | jq -c '.')"

  # Step 3: Capture golden Point from parent VM and fork a new VM via FromPoint.
  log "Step 3: Waiting 3s post-boot settle, capturing Point, and forking child VM via FromPoint"
  sleep 3
  local point_id pt_ready frozen_disk fork_disk
  point_id="$(vx machine capture "${parent_id}" --name "repro-pt-${run_tag}" --json | jq -r '.id')"
  CREATED_POINTS+=("${point_id}")
  pt_ready="$(vx point wait "${point_id}" --json)"
  frozen_disk="$(printf '%s' "${pt_ready}" | jq -r '.disks[0].disk')"
  [[ -n "${frozen_disk}" && "${frozen_disk}" != "null" ]] || die "Point ${point_id} missing frozen disk"

  fork_disk="$(vx disk copy "${frozen_disk}" --name "repro-fork-disk-${run_tag}" --json | jq -r '.id')"
  CREATED_DISKS+=("${fork_disk}")
  vx disk wait "${fork_disk}" >/dev/null

  local fork_json fork_id fork_ip
  fork_json="$(vx machine create "${fork_disk}" --point "${point_id}" \
    --net "eth0=${CREATED_NET}" --egress eth0=none \
    --name "repro-fork-${run_tag}" --wait --json)"
  fork_id="$(printf '%s' "${fork_json}" | jq -r '.id')"
  CREATED_MACHINES+=("${fork_id}")
  fork_ip="$(extract_vm_ip "${fork_json}")"
  [[ -n "${fork_id}" && "${fork_id}" != "${parent_id}" ]] || die "Fork VM ID did not differ from parent (${fork_id} vs ${parent_id})"
  wait_http_healthz "${fork_ip}" || die "Fork VM ${fork_id} (${fork_ip}) never answered /healthz"

  # Step 4: Observe bug #1 (unchanged config -> Services::keep_from skips Guest.Configure; stale parent ID persists).
  log "Step 4: Querying forked VM ${fork_id} (${fork_ip}) Probe/Status, /sys/kernel/virtax/restored, and Hosted/WhoIs /v1/ready"
  sleep 0.5
  local fork_restored fork_probe_unchanged fork_reported_unchanged fork_ready_403
  fork_restored="$(curl -fsS --max-time 5 "http://${fork_ip}:8080/restored")"
  fork_probe_unchanged="$(curl -fsS --max-time 5 "http://${fork_ip}:8080/probe-hostd")"
  fork_reported_unchanged="$(printf '%s' "${fork_probe_unchanged}" | jq -r '.body.machine_id // empty')"
  local fork_seq fork_why
  fork_seq="$(printf '%s' "${fork_restored}" | jq -r '.seq // 1')"
  fork_why="$(printf '%s' "${fork_restored}" | jq -r '.why // "point"')"
  fork_ready_403="$(curl -fsS -X POST --max-time 5 "http://${fork_ip}:8080/send-ready?claimed=${fork_reported_unchanged}&seq=${fork_seq}&why=${fork_why}")"
  log "Fork VM ${fork_id} (unchanged config): Probe/Status machine_id=${fork_reported_unchanged} (expected ${fork_id}), /v1/ready status=$(printf '%s' "${fork_ready_403}" | jq -r '.http_status')"

  # Step 5: Observe bug #2 (mutating config via Inside.Services wakes Keeper::watch, yet stale Keeper.machine STILL delivers parent ID!).
  log "Step 5: Mutating sluice-guestd config via Inside.Services on ${fork_id} to prove Keeper.machine remains stale"
  local cfg_v2 config_mutation_rpc_ok="false" fork_probe_after_cfg='null' fork_reported_after_cfg=""
  cfg_v2="$(jq -cn --arg url "${HOSTD_URL}/v1/ready" '{app_port: 8080, hostd_url: $url, probe_timeout_ms: 45}')"
  if "${TMP_DIR}/repro-rpc" update-services "${fork_id}" "sluice-guestd" "${cfg_v2}" >/dev/null 2>&1; then
    config_mutation_rpc_ok="true"
    sleep 1
    fork_probe_after_cfg="$(curl -fsS --max-time 5 "http://${fork_ip}:8080/probe-hostd")"
    fork_reported_after_cfg="$(printf '%s' "${fork_probe_after_cfg}" | jq -r '.body.machine_id // empty')"
    log "Fork VM ${fork_id} (after Inside.Services config mutation): Probe/Status machine_id=${fork_reported_after_cfg} (expected ${fork_id})"
  else
    log "Inside.Services RPC returned an error; recording unchanged-config proof result"
  fi

  local parent_matched="false" stale_id_reproduced="false" whois_403_reproduced="false" stale_after_cfg="false"
  [[ "${parent_reported_id}" == "${parent_id}" ]] && parent_matched="true"
  if [[ "${fork_reported_unchanged}" == "${parent_id}" && "${fork_reported_unchanged}" != "${fork_id}" ]]; then
    stale_id_reproduced="true"
  fi
  if [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.http_status')" == "403" ]] \
     && [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.body.error // empty')" == "spoofed_machine_id" ]] \
     && [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.body.claimed // empty')" == "${parent_id}" ]] \
     && [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.body.actual // empty')" == "${fork_id}" ]]; then
    whois_403_reproduced="true"
  fi
  if [[ "${config_mutation_rpc_ok}" == "true" && "${fork_reported_after_cfg}" == "${parent_id}" ]]; then
    stale_after_cfg="true"
  fi

  local bug_reproduced="false"
  if [[ "${parent_matched}" == "true" && "${stale_id_reproduced}" == "true" && "${whois_403_reproduced}" == "true" ]]; then
    bug_reproduced="true"
  fi

  local cluster_ver
  cluster_ver="$(vx cluster version --json | jq -r '.build // empty' 2>/dev/null || printf '%s' "${VIRTAX_VERSION}")"
  [[ -n "${cluster_ver}" ]] || cluster_ver="${VIRTAX_VERSION}"

  local out_file="${RESULTS_DIR}/upstream-bug-repro.json"
  jq -n \
    --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg virtax_version "${cluster_ver}" \
    --arg kernel_release "$(uname -r)" \
    --arg commit_sha "$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)" \
    --arg parent_id "${parent_id}" \
    --arg parent_ip "${parent_ip}" \
    --arg point_id "${point_id}" \
    --arg fork_id "${fork_id}" \
    --arg fork_ip "${fork_ip}" \
    --arg parent_reported "${parent_reported_id}" \
    --arg fork_reported_unchanged "${fork_reported_unchanged}" \
    --arg fork_reported_after_cfg "${fork_reported_after_cfg}" \
    --argjson parent_restored "${parent_restored}" \
    --argjson parent_probe "${parent_probe}" \
    --argjson parent_ready "${parent_ready}" \
    --argjson fork_restored "${fork_restored}" \
    --argjson fork_probe_unchanged "${fork_probe_unchanged}" \
    --argjson fork_ready_403 "${fork_ready_403}" \
    --argjson config_mutation_rpc_ok "${config_mutation_rpc_ok}" \
    --argjson fork_probe_after_cfg "${fork_probe_after_cfg}" \
    --argjson parent_matched "${parent_matched}" \
    --argjson stale_id_reproduced "${stale_id_reproduced}" \
    --argjson whois_403_reproduced "${whois_403_reproduced}" \
    --argjson stale_after_cfg "${stale_after_cfg}" \
    --argjson bug_reproduced "${bug_reproduced}" \
    '{
      schema_version: "sluice.upstream-bug-repro.v1",
      provenance: "kvm_receipt",
      upstream_repo: "boxd-sh/virtax",
      upstream_version: $virtax_version,
      upstream_location: "guest/init/src/services.rs:180-192 (and Keeper::watch :488)",
      bug_reproduced: $bug_reproduced,
      generated_at_rfc3339: $generated_at,
      environment: {
        virtax_version: $virtax_version,
        kernel_release: $kernel_release,
        commit_sha: $commit_sha
      },
      parent_vm: {
        machine_id: $parent_id,
        overlay_ip: $parent_ip,
        restored_sysfs: $parent_restored,
        guest_service_probe: $parent_probe,
        hostd_ready_response: $parent_ready,
        configured_matches_actual: $parent_matched
      },
      golden_point_id: $point_id,
      forked_vm: {
        actual_machine_id: $fork_id,
        overlay_ip: $fork_ip,
        restored_sysfs: $fork_restored,
        before_config_mutation: {
          guest_service_reported_machine_id: $fork_reported_unchanged,
          expected_machine_id: $fork_id,
          stale_parent_id_persisted: $stale_id_reproduced,
          guest_service_probe: $fork_probe_unchanged,
          hostd_whois_ready_response: $fork_ready_403,
          hostd_rejected_with_403_spoof: $whois_403_reproduced
        },
        after_inside_services_config_mutation: {
          rpc_succeeded: $config_mutation_rpc_ok,
          guest_service_reported_machine_id: $fork_reported_after_cfg,
          expected_machine_id: $fork_id,
          stale_parent_id_still_persisted: $stale_after_cfg,
          guest_service_probe: $fork_probe_after_cfg
        }
      }
    }' > "${out_file}"

  if grep -Fq "${VIRTAX_API_KEY}" "${out_file}"; then
    rm -f "${out_file}"
    die "VIRTAX_API_KEY leaked into ${out_file}"
  fi

  log "Wrote upstream bug reproduction receipt to ${out_file} (bug_reproduced=${bug_reproduced})"
  cat "${out_file}"
  [[ "${bug_reproduced}" == "true" ]] || die "Expected upstream bug reproduction criteria were not met"
}

main "$@"
