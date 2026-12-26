#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Standalone 1-command, zero-Sluice reproducer on stock boxd-sh/virtax v0.1.20 KVM
# proving the upstream guest-init bug at `guest/init/src/services.rs:177-188` & `:493`:
# `Services::keep_from` never updates `Keeper.machine` or re-runs `Guest.Configure`
# across `FromPoint` forks, leaving the parent VM's machine ID inside every forked
# guest service (even after mutating service config via `Inside.Services`).
#
# Embeds minimal, zero-dependency Go binaries for:
#   - `repro-guest-svc`: `virtax.init.Guest/{Configure,Hook}` + Inspector `/Status`
#                        (stores and returns `ConfigureRequest.machine` verbatim;
#                         zero Sluice crates, zero self-heal)
#   - `repro-host-svc`:  `virtax.cluster.Hosted/{WhoIs,Call}` HTTP verifier
#                        (returns clean HTTP 200 on match, HTTP 403 on spoof; zero 502 noise)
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
REPRO_HOST_ADDR="${REPRO_HOST_ADDR:-10.64.255.206}"
REPRO_HOST_PORT="${REPRO_HOST_PORT:-7491}"
REPRO_HOST_URL="http://${REPRO_HOST_ADDR}:${REPRO_HOST_PORT}"
REPRO_GUEST_SVC_NAME="repro-guest-svc"
REPRO_HOST_SVC_NAME="repro-host-svc"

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
  local m p idx d
  for m in "${CREATED_MACHINES[@]:-}"; do
    [[ -n "${m}" ]] || continue
    vx machine stop --force "${m}" >/dev/null 2>&1 || true
    vx machine wait "${m}" stopped >/dev/null 2>&1 || true
    vx machine remove "${m}" >/dev/null 2>&1 || true
  done
  for p in "${CREATED_POINTS[@]:-}"; do
    [[ -n "${p}" ]] || continue
    vx point unpin "${p}" >/dev/null 2>&1 || true
    vx point remove "${p}" >/dev/null 2>&1 || true
  done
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
      "${REGISTRY_IMAGE:-registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373}" >/dev/null
  fi

  local tries=0
  until curl -fsS "http://127.0.0.1:5000/v2/" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 30 )) || die "Local registry:2 did not become ready on 127.0.0.1:5000"
    sleep 0.5
  done
  SLUICE_REGISTRY="${BRIDGE_IP}:5000"
}

build_standalone_go_binaries_and_images() {
  cat > "${TMP_DIR}/go.mod" <<'EOF'
module keeperrepro
go 1.24
EOF

  # 1. Standalone zero-Sluice Go `virtax.init.Guest` service (`repro-guest-svc`):
  #    - Listens on the Unix domain socket passed as the final CLI argument by `virtax-init`.
  #    - Serves h2c gRPC for:
  #        * /virtax.init.Guest/Configure     -> stores ConfigureRequest.{config,machine,why} verbatim
  #        * /virtax.init.Guest/Hook          -> increments hook_count, records moment (NO self-heal!)
  #        * /repro.keeper.Inspector/Status   -> returns stored machine, config, counts, & /sys/kernel/virtax/restored
  cat > "${TMP_DIR}/repro_guest_svc.go" <<'EOF'
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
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

func pbVarint(b []byte, num, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = tagField(b, num, 0)
	return putVarint(b, v)
}

func readGrpcFrame(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if len(raw) < 5 {
		return nil, nil
	}
	n := binary.BigEndian.Uint32(raw[1:5])
	if int(5+n) > len(raw) {
		return nil, fmt.Errorf("truncated gRPC request frame")
	}
	return raw[5 : 5+n], nil
}

func writeGrpcOK(w http.ResponseWriter, payload []byte) {
	w.Header().Set("Content-Type", "application/grpc")
	w.WriteHeader(http.StatusOK)
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	_, _ = w.Write(hdr[:])
	if len(payload) > 0 {
		_, _ = w.Write(payload)
	}
	w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
}

func decodeConfigureRequest(raw []byte) (cfg, machine string, why uint64) {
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
			v, m := binary.Uvarint(raw)
			if m <= 0 {
				return
			}
			raw = raw[m:]
			if field == 3 {
				why = v
			}
		case 2:
			l, m := binary.Uvarint(raw)
			if m <= 0 || int(l) > len(raw[m:]) {
				return
			}
			val := raw[m : m+int(l)]
			raw = raw[m+int(l):]
			if field == 1 {
				cfg = string(val)
			} else if field == 2 {
				machine = string(val)
			}
		case 1:
			if len(raw) < 8 {
				return
			}
			raw = raw[8:]
		case 5:
			if len(raw) < 4 {
				return
			}
			raw = raw[4:]
		default:
			return
		}
	}
	return
}

func decodeHookRequest(raw []byte) (moment uint64) {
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
			v, m := binary.Uvarint(raw)
			if m <= 0 {
				return
			}
			raw = raw[m:]
			if field == 1 {
				moment = v
			}
		case 2:
			l, m := binary.Uvarint(raw)
			if m <= 0 || int(l) > len(raw[m:]) {
				return
			}
			raw = raw[m+int(l):]
		case 1:
			if len(raw) < 8 {
				return
			}
			raw = raw[8:]
		case 5:
			if len(raw) < 4 {
				return
			}
			raw = raw[4:]
		default:
			return
		}
	}
	return
}

func readRestoredSysfs() (uint64, string) {
	rawBytes, err := os.ReadFile("/sys/kernel/virtax/restored")
	if err != nil {
		return 0, "boot"
	}
	parts := strings.Fields(strings.TrimSpace(string(rawBytes)))
	if len(parts) < 2 {
		return 0, "boot"
	}
	seq, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return 0, parts[1]
	}
	return seq, parts[1]
}

type guestState struct {
	mu             sync.Mutex
	machine        string
	config         string
	configureCount uint64
	lastWhy        uint64
	hookCount      uint64
	lastHook       uint64
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: repro-guest-svc <unix-socket-path>")
		os.Exit(2)
	}
	sockPath := os.Args[len(os.Args)-1]
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer ln.Close()

	var st guestState
	mux := http.NewServeMux()

	mux.HandleFunc("/virtax.init.Guest/Configure", func(w http.ResponseWriter, r *http.Request) {
		payload, err := readGrpcFrame(r)
		if err != nil {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "3")
			w.Header().Set("Grpc-Message", err.Error())
			w.WriteHeader(http.StatusOK)
			return
		}
		cfg, machine, why := decodeConfigureRequest(payload)
		st.mu.Lock()
		st.config = cfg
		st.machine = machine
		st.lastWhy = why
		st.configureCount++
		st.mu.Unlock()

		// ConfigureAnswer { configured = true (field 1, varint 1) }
		writeGrpcOK(w, pbVarint(nil, 1, 1))
	})

	mux.HandleFunc("/virtax.init.Guest/Hook", func(w http.ResponseWriter, r *http.Request) {
		payload, err := readGrpcFrame(r)
		if err != nil {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "3")
			w.Header().Set("Grpc-Message", err.Error())
			w.WriteHeader(http.StatusOK)
			return
		}
		moment := decodeHookRequest(payload)
		st.mu.Lock()
		st.hookCount++
		st.lastHook = moment
		st.mu.Unlock()

		// HookAnswer { done = true (field 1, varint 1) }
		writeGrpcOK(w, pbVarint(nil, 1, 1))
	})

	mux.HandleFunc("/repro.keeper.Inspector/Status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		seq, why := readRestoredSysfs()

		st.mu.Lock()
		machine := st.machine
		cfg := st.config
		cfgCount := st.configureCount
		lastWhy := st.lastWhy
		hookCount := st.hookCount
		lastHook := st.lastHook
		st.mu.Unlock()

		var out []byte
		out = pbString(out, 1, machine)
		out = pbString(out, 2, cfg)
		out = pbVarint(out, 3, cfgCount)
		out = pbVarint(out, 4, lastWhy)
		out = pbVarint(out, 5, hookCount)
		out = pbVarint(out, 6, lastHook)
		out = pbVarint(out, 7, seq)
		out = pbString(out, 8, why)
		writeGrpcOK(w, out)
	})

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   mux,
		Protocols: &protos,
	}
	if err := srv.Serve(ln); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
EOF

  # 2. Standalone zero-Sluice Go `[[cluster.host_services]]` verifier (`repro-host-svc`):
  #    - Invoked by virtax-worker with `--listen=<ip> --config=<json> --worker=<unix.sock>`.
  #    - Calls `virtax.cluster.Hosted/{WhoIs,Call}` directly over the worker Unix socket.
  #    - Returns clean HTTP 200 on Verified identity match and HTTP 403 on mismatch (zero 502 noise).
  cat > "${TMP_DIR}/repro_host_svc.go" <<'EOF'
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type hostConfig struct {
	Port             int    `json:"port"`
	GuestServiceName string `json:"guest_service_name"`
}

type readyReq struct {
	ClaimedMachine string `json:"claimed_machine"`
	RestoredSeq    uint64 `json:"restored_seq"`
	RestoredWhy    string `json:"restored_why"`
}

type inspectorStatus struct {
	MachineID        string `json:"machine_id"`
	Config           string `json:"config"`
	ConfigureCount   uint64 `json:"configure_count"`
	LastConfigureWhy uint64 `json:"last_configure_why"`
	HookCount        uint64 `json:"hook_count"`
	LastHookMoment   uint64 `json:"last_hook_moment"`
	RestoredSeq      uint64 `json:"restored_seq"`
	RestoredWhy      string `json:"restored_why"`
}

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

func grpcFrame(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = 0
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

func decodeBytesField1(raw []byte) []byte {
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
				return nil
			}
			raw = raw[m:]
		case 2:
			l, m := binary.Uvarint(raw)
			if m <= 0 || int(l) > len(raw[m:]) {
				return nil
			}
			val := raw[m : m+int(l)]
			raw = raw[m+int(l):]
			if field == 1 {
				return val
			}
		case 1:
			if len(raw) < 8 {
				return nil
			}
			raw = raw[8:]
		case 5:
			if len(raw) < 4 {
				return nil
			}
			raw = raw[4:]
		default:
			return nil
		}
	}
	return nil
}

func decodeInspectorStatus(raw []byte) inspectorStatus {
	var st inspectorStatus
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
			v, m := binary.Uvarint(raw)
			if m <= 0 {
				return st
			}
			raw = raw[m:]
			switch field {
			case 3:
				st.ConfigureCount = v
			case 4:
				st.LastConfigureWhy = v
			case 5:
				st.HookCount = v
			case 6:
				st.LastHookMoment = v
			case 7:
				st.RestoredSeq = v
			}
		case 2:
			l, m := binary.Uvarint(raw)
			if m <= 0 || int(l) > len(raw[m:]) {
				return st
			}
			val := raw[m : m+int(l)]
			raw = raw[m+int(l):]
			switch field {
			case 1:
				st.MachineID = string(val)
			case 2:
				st.Config = string(val)
			case 8:
				st.RestoredWhy = string(val)
			}
		case 1:
			if len(raw) < 8 {
				return st
			}
			raw = raw[8:]
		case 5:
			if len(raw) < 4 {
				return st
			}
			raw = raw[4:]
		default:
			return st
		}
	}
	return st
}

type workerClient struct {
	http *http.Client
}

func newWorkerClient(sockPath string) *workerClient {
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	tr := &http.Transport{
		Protocols: &protos,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	return &workerClient{
		http: &http.Client{Transport: tr, Timeout: 10 * time.Second},
	}
}

func (c *workerClient) rpcRaw(path string, bodyBytes []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, "http://localhost"+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := c.http.Do(req)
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
	return body, nil
}

func (c *workerClient) whoIs(peerIP string) (string, error) {
	raw, err := c.rpcRaw("/virtax.cluster.Hosted/WhoIs", grpcFrame(pbString(nil, 1, peerIP)))
	if err != nil {
		return "", err
	}
	if len(raw) < 5 {
		return "", fmt.Errorf("empty Hosted/WhoIs response")
	}
	n := binary.BigEndian.Uint32(raw[1:5])
	if int(5+n) > len(raw) {
		return "", fmt.Errorf("truncated Hosted/WhoIs frame")
	}
	id := string(decodeBytesField1(raw[5 : 5+n]))
	if id == "" {
		return "", fmt.Errorf("Hosted/WhoIs returned empty Placed.id")
	}
	return id, nil
}

func (c *workerClient) probeGuest(machineID, guestSvc string) (inspectorStatus, error) {
	var start []byte
	start = pbString(start, 1, machineID)
	start = pbString(start, 2, guestSvc)
	start = pbString(start, 3, "/repro.keeper.Inspector/Status")

	var reqBody bytes.Buffer
	reqBody.Write(grpcFrame(pbBytes(nil, 1, start)))
	reqBody.Write(grpcFrame(pbBytes(nil, 2, nil)))

	raw, err := c.rpcRaw("/virtax.cluster.Hosted/Call", reqBody.Bytes())
	if err != nil {
		return inspectorStatus{}, err
	}
	var assembled []byte
	for len(raw) >= 5 {
		n := binary.BigEndian.Uint32(raw[1:5])
		if int(5+n) > len(raw) {
			return inspectorStatus{}, fmt.Errorf("truncated Hosted/Call frame")
		}
		chunk := decodeBytesField1(raw[5 : 5+n])
		assembled = append(assembled, chunk...)
		raw = raw[5+n:]
	}
	return decodeInspectorStatus(assembled), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func peerIPv4(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return host
}

func main() {
	listenFlag := flag.String("listen", "", "listen IP or IP:port")
	configFlag := flag.String("config", "", "config JSON path")
	workerFlag := flag.String("worker", "", "worker Hosted Unix socket path")
	flag.Parse()

	if *listenFlag == "" || *workerFlag == "" {
		fmt.Fprintln(os.Stderr, "usage: repro-host-svc --listen=<ip> --config=<json> --worker=<sock>")
		os.Exit(2)
	}

	cfg := hostConfig{Port: 7491, GuestServiceName: "repro-guest-svc"}
	if *configFlag != "" {
		if raw, err := os.ReadFile(*configFlag); err == nil {
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" && trimmed != "null" {
				_ = json.Unmarshal([]byte(trimmed), &cfg)
			}
		}
	}
	if cfg.Port <= 0 {
		cfg.Port = 7491
	}
	if cfg.GuestServiceName == "" {
		cfg.GuestServiceName = "repro-guest-svc"
	}

	bindAddr := *listenFlag
	if !strings.Contains(bindAddr, ":") {
		bindAddr = fmt.Sprintf("%s:%d", bindAddr, cfg.Port)
	}

	worker := newWorkerClient(*workerFlag)
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"service": "repro-host-svc",
		})
	})

	mux.HandleFunc("/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		ip := peerIPv4(r.RemoteAddr)
		actualID, err := worker.whoIs(ip)
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "caller_not_verified",
				"peer_ip": ip,
				"detail":  err.Error(),
			})
			return
		}
		st, err := worker.probeGuest(actualID, cfg.GuestServiceName)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":             "guest_call_failed",
				"actual_machine_id": actualID,
				"peer_ip":           ip,
				"detail":            err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"actual_machine_id":  actualID,
			"peer_ip":            ip,
			"machine_id":         st.MachineID,
			"config":             st.Config,
			"configure_count":    st.ConfigureCount,
			"last_configure_why": st.LastConfigureWhy,
			"hook_count":         st.HookCount,
			"last_hook_moment":   st.LastHookMoment,
			"restored_seq":       st.RestoredSeq,
			"restored_why":       st.RestoredWhy,
		})
	})

	mux.HandleFunc("/v1/ready", func(w http.ResponseWriter, r *http.Request) {
		var req readyReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"verified": false,
				"error":    "malformed_json",
			})
			return
		}
		ip := peerIPv4(r.RemoteAddr)
		actualID, err := worker.whoIs(ip)
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"verified": false,
				"error":    "caller_not_verified",
				"peer_ip":  ip,
				"detail":   err.Error(),
			})
			return
		}
		claimed := strings.TrimSpace(req.ClaimedMachine)
		if claimed == "" || claimed != actualID {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"verified": false,
				"error":    "spoofed_machine_id",
				"claimed":  claimed,
				"actual":   actualID,
				"peer_ip":  ip,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"verified":     true,
			"claimed":      claimed,
			"actual":       actualID,
			"peer_ip":      ip,
			"restored_seq": req.RestoredSeq,
			"restored_why": req.RestoredWhy,
		})
	})

	srv := &http.Server{
		Addr:    bindAddr,
		Handler: mux,
	}
	srv.SetKeepAlivesEnabled(false)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
EOF

  # 3. Zero-dependency Go h2c gRPC client encoding exact v0.1.20 protobuf messages:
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
		size = pbVarint(size, 1, 1)             // cpus = 1
		size = pbVarint(size, 2, 256*1024*1024) // memory = 256 MiB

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

  # 4. Tiny static guest workload binary (`FROM scratch`) exposing:
  #    - GET  /healthz
  #    - GET  /restored        -> reads /sys/kernel/virtax/restored inside the guest VM
  #    - GET  /probe-hostd     -> queries repro-host-svc GET /v1/probe from VM overlay IP
  #    - POST /send-ready      -> sends POST /v1/ready to repro-host-svc from VM overlay IP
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

func hostSvcBase() string {
	v := os.Getenv("REPRO_HOST_URL")
	if v == "" {
		return "http://10.64.255.206:7491"
	}
	return strings.TrimRight(v, "/")
}

func main() {
	// Disable HTTP keep-alives so a forked FromPoint VM (new overlay IP) never reuses
	// a frozen parent TCP socket cached in http.DefaultTransport's idle pool.
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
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
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"raw":   raw,
			"seq":   seq,
			"why":   why,
			"error": errMsg,
		})
	})

	mux.HandleFunc("/probe-hostd", func(w http.ResponseWriter, r *http.Request) {
		resp, err := client.Get(hostSvcBase() + "/v1/probe")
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
		})
		resp, err := client.Post(hostSvcBase()+"/v1/ready", "application/json", bytes.NewReader(payload))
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
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o repro-guest-svc repro_guest_svc.go
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o repro-host-svc repro_host_svc.go
    chmod 0755 repro-guest repro-guest-svc repro-host-svc
  )

  # Build and push minimal FROM scratch images for guest service, host verifier, and workload.
  cat > "${TMP_DIR}/Dockerfile.guest-svc" <<'EOF'
FROM scratch
COPY repro-guest-svc /repro-guest-svc
ENTRYPOINT ["/repro-guest-svc"]
EOF

  cat > "${TMP_DIR}/Dockerfile.host-svc" <<'EOF'
FROM scratch
COPY repro-host-svc /repro-host-svc
ENTRYPOINT ["/repro-host-svc"]
EOF

  cat > "${TMP_DIR}/Dockerfile.workload" <<EOF
FROM scratch
ENV REPRO_HOST_URL=${REPRO_HOST_URL}
COPY repro-guest /repro-guest
EXPOSE 8080
ENTRYPOINT ["/repro-guest"]
EOF

  local guest_svc_tag="127.0.0.1:5000/virtax-repro-guest-svc:v1"
  local host_svc_tag="127.0.0.1:5000/virtax-repro-host-svc:v1"
  local workload_tag="127.0.0.1:5000/virtax-repro-workload:v1"

  docker build --provenance=false -f "${TMP_DIR}/Dockerfile.guest-svc" -t "${guest_svc_tag}" "${TMP_DIR}" >/dev/null
  docker push "${guest_svc_tag}" >/dev/null
  local dig_gs
  dig_gs="$(docker inspect --format='{{index .RepoDigests 0}}' "${guest_svc_tag}" | awk -F'@' '{print $2}')"
  [[ -n "${dig_gs}" ]] || die "Failed to resolve digest for ${guest_svc_tag}"
  REPRO_GUEST_SVC_IMAGE="${SLUICE_REGISTRY}/virtax-repro-guest-svc@${dig_gs}"

  docker build --provenance=false -f "${TMP_DIR}/Dockerfile.host-svc" -t "${host_svc_tag}" "${TMP_DIR}" >/dev/null
  docker push "${host_svc_tag}" >/dev/null
  local dig_hs
  dig_hs="$(docker inspect --format='{{index .RepoDigests 0}}' "${host_svc_tag}" | awk -F'@' '{print $2}')"
  [[ -n "${dig_hs}" ]] || die "Failed to resolve digest for ${host_svc_tag}"
  REPRO_HOST_SVC_IMAGE="${SLUICE_REGISTRY}/virtax-repro-host-svc@${dig_hs}"

  docker build --provenance=false -f "${TMP_DIR}/Dockerfile.workload" -t "${workload_tag}" "${TMP_DIR}" >/dev/null
  docker push "${workload_tag}" >/dev/null
  local dig_wl
  dig_wl="$(docker inspect --format='{{index .RepoDigests 0}}' "${workload_tag}" | awk -F'@' '{print $2}')"
  [[ -n "${dig_wl}" ]] || die "Failed to resolve digest for ${workload_tag}"
  REPRO_WORKLOAD_IMAGE="${SLUICE_REGISTRY}/virtax-repro-workload@${dig_wl}"

  log "Built standalone zero-Sluice repro images: guest_svc=${REPRO_GUEST_SVC_IMAGE}, host_svc=${REPRO_HOST_SVC_IMAGE}"
}

ensure_cluster_with_repro_services() {
  if [[ "${SKIP_VIRTAX_UP}" == "1" ]]; then
    [[ -f "${SLUICE_STATE_DIR}/.sluice-env" ]] || die "SKIP_VIRTAX_UP=1 requires ${SLUICE_STATE_DIR}/.sluice-env"
    local health_json svc_name
    health_json="$(curl -fsS --max-time 2 "${REPRO_HOST_URL}/healthz" 2>/dev/null || true)"
    svc_name="$(printf '%s' "${health_json}" | jq -r '.service // empty' 2>/dev/null || true)"
    if [[ "${svc_name}" != "${REPRO_HOST_SVC_NAME}" ]]; then
      die "SKIP_VIRTAX_UP=1 requires standalone ${REPRO_HOST_SVC_NAME} and ${REPRO_GUEST_SVC_NAME} at ${REPRO_HOST_URL} (decoupled from sluice-guestd); rerun without SKIP_VIRTAX_UP=1"
    fi
    # shellcheck disable=SC1091
    source "${SLUICE_STATE_DIR}/.sluice-env"
    log "Reusing running stock Virtax cluster with standalone ${REPRO_HOST_SVC_NAME} at ${REPRO_HOST_URL}"
    return 0
  fi

  mkdir -p "${SLUICE_STATE_DIR}"
  chmod 700 "${SLUICE_STATE_DIR}"

  local extra_toml="${SLUICE_STATE_DIR}/extra-repro-services.toml"
  (
    umask 077
    cat > "${extra_toml}" <<EOF
[[cluster.host_services]]
name = "${REPRO_HOST_SVC_NAME}"
at = "${REPRO_HOST_ADDR}"
image = "${REPRO_HOST_SVC_IMAGE}"
command = ["/repro-host-svc"]
config = { port = ${REPRO_HOST_PORT}, guest_service_name = "${REPRO_GUEST_SVC_NAME}" }

[[cluster.guest_services]]
name = "${REPRO_GUEST_SVC_NAME}"
image = "${REPRO_GUEST_SVC_IMAGE}"
command = ["/repro-guest-svc"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
EOF
  )
  chmod 600 "${extra_toml}"

  log "Bootstrapping stock Virtax v${VIRTAX_VERSION} with standalone ${REPRO_GUEST_SVC_NAME} + ${REPRO_HOST_SVC_NAME}"
  VIRTAX_VERSION="${VIRTAX_VERSION}" \
    POOL_SIZE="${POOL_SIZE}" \
    SLUICE_STATE_DIR="${SLUICE_STATE_DIR}" \
    EXTRA_CLUSTER_TOML="${extra_toml}" \
    "${REPO_ROOT}/infra/virtax-up.sh"

  # shellcheck disable=SC1091
  source "${SLUICE_STATE_DIR}/.sluice-env"

  local tries=0
  until curl -fsS --max-time 1 "${REPRO_HOST_URL}/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if (( tries >= 90 )); then
      log "${REPRO_HOST_SVC_NAME} unhealthy after 45s; dumping host service log"
      sudo tail -n 120 "/var/lib/virtax/services/host/${REPRO_HOST_SVC_NAME}/log" >&2 2>/dev/null || true
      sudo journalctl --no-pager -n 60 -u virtax-worker >&2 2>/dev/null || true
      die "${REPRO_HOST_SVC_NAME} did not become reachable at ${REPRO_HOST_URL}/healthz within 45s"
    fi
    sleep 0.5
  done
  log "${REPRO_HOST_SVC_NAME} reachable at ${REPRO_HOST_URL}/healthz"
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
  ensure_local_registry
  build_standalone_go_binaries_and_images
  ensure_cluster_with_repro_services

  mkdir -p "${RESULTS_DIR}"
  local run_tag="repro$$"

  log "Step 1: Creating private network and base OCI disk"
  CREATED_NET="$(vx network create --name "repro-${run_tag}-net" --json | jq -r '.id')"
  local base_disk
  base_disk="$(vx disk from-image "${REPRO_WORKLOAD_IMAGE}" --credentials "${SLUICE_REGISTRY_CRED}" --name "repro-${run_tag}-disk" --json | jq -r '.id')"
  CREATED_DISKS+=("${base_disk}")
  vx disk wait "${base_disk}" >/dev/null

  # Step 2: Create parent VM with standalone `repro-guest-svc` attached via Machine.Create(FromOci).
  log "Step 2: Creating parent VM with standalone guest service ${REPRO_GUEST_SVC_NAME}"
  local cfg_v1
  cfg_v1='{"generation":1,"note":"initial-parent-config"}'
  local parent_id parent_json parent_ip
  parent_id="$("${TMP_DIR}/repro-rpc" create-parent "${base_disk}" "${CREATED_NET}" "repro-parent-${run_tag}" "${REPRO_GUEST_SVC_NAME}" "${cfg_v1}" | jq -r '.id')"
  [[ -n "${parent_id}" ]] || die "Machine.Create(FromOci) did not return a machine ID"
  CREATED_MACHINES+=("${parent_id}")

  vx machine wait "${parent_id}" running >/dev/null
  parent_json="$(vx machine get "${parent_id}" --json)"
  parent_ip="$(extract_vm_ip "${parent_json}")"
  [[ -n "${parent_ip}" ]] || die "Failed to extract overlay IP for parent VM ${parent_id}"
  wait_http_healthz "${parent_ip}" || die "Parent VM ${parent_id} (${parent_ip}) never answered /healthz"

  # Wait for virtax-init -> repro-guest-svc Configure(WHY_STARTED) to complete.
  local parent_restored parent_probe parent_ready parent_reported_id
  local tries=0
  while true; do
    parent_probe="$(curl -fsS --max-time 5 "http://${parent_ip}:8080/probe-hostd")"
    parent_reported_id="$(printf '%s' "${parent_probe}" | jq -r '.body.machine_id // empty')"
    if [[ -n "${parent_reported_id}" ]]; then
      break
    fi
    tries=$((tries + 1))
    (( tries <= 40 )) || die "Parent ${REPRO_GUEST_SVC_NAME} Inspector/Status never returned configured machine_id: ${parent_probe}"
    sleep 0.25
  done
  parent_restored="$(curl -fsS --max-time 5 "http://${parent_ip}:8080/restored")"
  parent_ready="$(curl -fsS -X POST --max-time 5 "http://${parent_ip}:8080/send-ready?claimed=${parent_reported_id}&seq=0&why=boot")"
  log "Parent VM ${parent_id} (${parent_ip}): Inspector machine_id=${parent_reported_id}, /v1/ready status=$(printf '%s' "${parent_ready}" | jq -r '.http_status')"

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
  log "Step 4: Querying forked VM ${fork_id} (${fork_ip}) Inspector/Status, /sys/kernel/virtax/restored, and Hosted/WhoIs /v1/ready"
  sleep 0.5
  local fork_restored fork_probe_unchanged fork_reported_unchanged fork_cfg_count_before fork_ready_403
  fork_restored="$(curl -fsS --max-time 10 "http://${fork_ip}:8080/restored")"
  fork_probe_unchanged="$(curl -fsS --max-time 10 "http://${fork_ip}:8080/probe-hostd")"
  fork_reported_unchanged="$(printf '%s' "${fork_probe_unchanged}" | jq -r '.body.machine_id // empty')"
  fork_cfg_count_before="$(printf '%s' "${fork_probe_unchanged}" | jq -r '.body.configure_count // 0')"
  local fork_seq fork_why
  fork_seq="$(printf '%s' "${fork_restored}" | jq -r '.seq // 1')"
  fork_why="$(printf '%s' "${fork_restored}" | jq -r '.why // "point"')"
  fork_ready_403="$(curl -fsS -X POST --max-time 10 "http://${fork_ip}:8080/send-ready?claimed=${fork_reported_unchanged}&seq=${fork_seq}&why=${fork_why}")"
  log "Fork VM ${fork_id} (unchanged config): Inspector machine_id=${fork_reported_unchanged} (expected ${fork_id}), configure_count=${fork_cfg_count_before}, /v1/ready status=$(printf '%s' "${fork_ready_403}" | jq -r '.http_status')"

  # Step 5: Observe bug #2 (mutating config via Inside.Services wakes Keeper::watch, yet stale Keeper.machine STILL delivers parent ID!).
  log "Step 5: Mutating ${REPRO_GUEST_SVC_NAME} config via Inside.Services on ${fork_id} to prove Keeper.machine remains stale"
  local cfg_v2 config_mutation_rpc_ok="false" fork_probe_after_cfg='null' fork_reported_after_cfg="" fork_cfg_count_after=0
  cfg_v2='{"generation":2,"note":"mutated-on-fork-via-inside-services"}'
  if "${TMP_DIR}/repro-rpc" update-services "${fork_id}" "${REPRO_GUEST_SVC_NAME}" "${cfg_v2}" >/dev/null 2>&1; then
    config_mutation_rpc_ok="true"
    sleep 1
    fork_probe_after_cfg="$(curl -fsS --max-time 5 "http://${fork_ip}:8080/probe-hostd")"
    fork_reported_after_cfg="$(printf '%s' "${fork_probe_after_cfg}" | jq -r '.body.machine_id // empty')"
    fork_cfg_count_after="$(printf '%s' "${fork_probe_after_cfg}" | jq -r '.body.configure_count // 0')"
    log "Fork VM ${fork_id} (after Inside.Services config mutation): Inspector machine_id=${fork_reported_after_cfg} (expected ${fork_id}), configure_count=${fork_cfg_count_after}"
  else
    log "Inside.Services RPC returned an error; recording unchanged-config proof result"
  fi

  local parent_matched="false" parent_ready_200="false" stale_id_reproduced="false" whois_403_reproduced="false" stale_after_cfg="false"
  [[ "${parent_reported_id}" == "${parent_id}" ]] && parent_matched="true"
  if [[ "$(printf '%s' "${parent_ready}" | jq -r '.http_status')" == "200" ]] \
     && [[ "$(printf '%s' "${parent_ready}" | jq -r '.body.verified // false')" == "true" ]]; then
    parent_ready_200="true"
  fi
  if [[ "${fork_reported_unchanged}" == "${parent_id}" && "${fork_reported_unchanged}" != "${fork_id}" ]]; then
    stale_id_reproduced="true"
  fi
  if [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.http_status')" == "403" ]] \
     && [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.body.error // empty')" == "spoofed_machine_id" ]] \
     && [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.body.claimed // empty')" == "${parent_id}" ]] \
     && [[ "$(printf '%s' "${fork_ready_403}" | jq -r '.body.actual // empty')" == "${fork_id}" ]]; then
    whois_403_reproduced="true"
  fi
  if [[ "${config_mutation_rpc_ok}" == "true" ]] \
     && (( fork_cfg_count_after > fork_cfg_count_before )) \
     && [[ "${fork_reported_after_cfg}" == "${parent_id}" ]]; then
    stale_after_cfg="true"
  fi

  local bug_reproduced="false"
  if [[ "${parent_matched}" == "true" && "${parent_ready_200}" == "true" && "${stale_id_reproduced}" == "true" && "${whois_403_reproduced}" == "true" ]]; then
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
    --arg gha_run_id "${GITHUB_RUN_ID:-}" \
    --arg guest_service "${REPRO_GUEST_SVC_NAME}" \
    --arg host_service "${REPRO_HOST_SVC_NAME}" \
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
    --argjson parent_ready_200 "${parent_ready_200}" \
    --argjson fork_restored "${fork_restored}" \
    --argjson fork_probe_unchanged "${fork_probe_unchanged}" \
    --argjson fork_ready_403 "${fork_ready_403}" \
    --argjson config_mutation_rpc_ok "${config_mutation_rpc_ok}" \
    --argjson fork_probe_after_cfg "${fork_probe_after_cfg}" \
    --argjson fork_cfg_count_before "${fork_cfg_count_before}" \
    --argjson fork_cfg_count_after "${fork_cfg_count_after}" \
    --argjson parent_matched "${parent_matched}" \
    --argjson stale_id_reproduced "${stale_id_reproduced}" \
    --argjson whois_403_reproduced "${whois_403_reproduced}" \
    --argjson stale_after_cfg "${stale_after_cfg}" \
    --argjson bug_reproduced "${bug_reproduced}" \
    '{
      schema_version: "sluice.upstream-bug-repro.v1",
      provenance: "kvm_receipt",
      standalone_zero_sluice: true,
      repro_guest_service: $guest_service,
      repro_host_service: $host_service,
      upstream_repo: "boxd-sh/virtax",
      upstream_version: $virtax_version,
      upstream_location: "guest/init/src/services.rs:177-188 (and Keeper::watch :493)",
      bug_reproduced: $bug_reproduced,
      generated_at_rfc3339: $generated_at,
      environment: (
        {
          virtax_version: $virtax_version,
          kernel_release: $kernel_release,
          commit_sha: $commit_sha
        } + (if ($gha_run_id | length) > 0 then { gha_run_id: $gha_run_id } else {} end)
      ),
      parent_vm: {
        machine_id: $parent_id,
        overlay_ip: $parent_ip,
        restored_sysfs: $parent_restored,
        guest_service_probe: $parent_probe,
        host_verifier_ready_response: $parent_ready,
        host_verifier_returned_200: $parent_ready_200,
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
          configure_count: $fork_cfg_count_before,
          stale_parent_id_persisted: $stale_id_reproduced,
          guest_service_probe: $fork_probe_unchanged,
          host_verifier_whois_ready_response: $fork_ready_403,
          host_verifier_rejected_with_403_spoof: $whois_403_reproduced
        },
        after_inside_services_config_mutation: {
          rpc_succeeded: $config_mutation_rpc_ok,
          configure_count_before: $fork_cfg_count_before,
          configure_count_after: $fork_cfg_count_after,
          guest_service_reported_machine_id: $fork_reported_after_cfg,
          expected_machine_id: $fork_id,
          stale_parent_id_still_persisted: $stale_after_cfg,
          guest_service_probe: $fork_probe_after_cfg
        }
      }
    }' > "${out_file}"

  if grep -q -Ff <(printf '%s\n' "${VIRTAX_API_KEY}") "${out_file}"; then
    rm -f "${out_file}"
    die "VIRTAX_API_KEY leaked into ${out_file}"
  fi

  log "Wrote standalone upstream bug reproduction receipt to ${out_file} (bug_reproduced=${bug_reproduced})"
  cat "${out_file}"
  [[ "${bug_reproduced}" == "true" ]] || die "Expected upstream bug reproduction criteria were not met"
}

main "$@"
