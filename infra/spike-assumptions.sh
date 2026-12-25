#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Live-KVM falsification spike for Sluice Assumptions #1-#3 on stock Virtax v0.1.20.

set -euo pipefail

RESULTS_DIR="${RESULTS_DIR:-${PWD}/results}"
PROBE_BIN="${PROBE_BIN:-${PWD}/target/release/sluice-sys-probe}"
STREAM_SECONDS="${STREAM_SECONDS:-30}"
WS_IDLE_SECONDS="${WS_IDLE_SECONDS:-25}"

mkdir -p "${RESULTS_DIR}"
[[ -x "${PROBE_BIN}" ]] || { echo "Missing probe binary: ${PROBE_BIN}" >&2; exit 1; }
[[ -n "${VIRTAX_API:-}" && -n "${VIRTAX_API_KEY:-}" ]] || { echo "VIRTAX_API and VIRTAX_API_KEY must be set" >&2; exit 1; }
[[ -n "${SLUICE_REGISTRY:-}" && -n "${SLUICE_REGISTRY_CRED:-}" ]] || { echo "SLUICE_REGISTRY and SLUICE_REGISTRY_CRED must be set" >&2; exit 1; }

CREATED_MACHINES=()
CREATED_POINTS=()
CREATED_DISKS=()
CREATED_NET=""
TMP_DIR="$(mktemp -d)"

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

log() {
  printf '[spike] %s\n' "$*"
}

now_ms() {
  date +%s%3N
}

build_and_push_spike_image() {
  log "Building minimal static Go h2c + WebSocket + escape-probe OCI image (--provenance=false)"
  cat > "${TMP_DIR}/server.go" <<'EOF'
package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Hold 32 MiB deterministic read-only CoW fixture pages in guest RAM for Assumption #3.
var cowFixture []byte

func initCowFixture() {
	const size = 32 * 1024 * 1024
	buf := make([]byte, size)
	for i := 0; i < size; i += 4096 {
		buf[i] = byte((i / 4096) & 0xff)
	}
	cowFixture = buf
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"ok":true,"proto":%q,"cow_bytes":%d}`, r.Proto, len(cowFixture))
}

func handleStream(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()

	reader := bufio.NewReader(r.Body)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			_, _ = io.WriteString(w, "echo:"+line)
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	h := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(h[:])
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	_ = rw.Flush()

	for {
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(rw, hdr); err != nil {
			return
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		plen := int(hdr[1] & 0x7f)
		if plen == 126 {
			ext := make([]byte, 2)
			if _, err := io.ReadFull(rw, ext); err != nil {
				return
			}
			plen = int(binary.BigEndian.Uint16(ext))
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(rw, mask[:]); err != nil {
				return
			}
		}
		payload := make([]byte, plen)
		if _, err := io.ReadFull(rw, payload); err != nil {
			return
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		if opcode == 8 {
			return
		}
		// Reply unmasked text frame (server -> client per RFC 6455).
		out := []byte{0x81, byte(len(payload))}
		out = append(out, payload...)
		if _, err := rw.Write(out); err != nil {
			return
		}
		if err := rw.Flush(); err != nil {
			return
		}
	}
}

func handleEscape(w http.ResponseWriter, r *http.Request) {
	conn, err := net.DialTimeout("tcp4", "1.1.1.1:443", 1200*time.Millisecond)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"blocked":true,"error":%q}`, err.Error())
		return
	}
	_ = conn.Close()
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, `{"blocked":false}`)
}

func main() {
	initCowFixture()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealth)
	mux.HandleFunc("/stream", handleStream)
	mux.HandleFunc("/ws", handleWebSocket)
	mux.HandleFunc("/escape", handleEscape)

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Addr:      ":8080",
		Handler:   mux,
		Protocols: &protos,
	}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
EOF

  cat > "${TMP_DIR}/go.mod" <<'EOF'
module spikeecho
go 1.24
EOF

  (
    cd "${TMP_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o spike-echo server.go
  )

  cat > "${TMP_DIR}/Dockerfile" <<'EOF'
FROM scratch
COPY spike-echo /spike-echo
EXPOSE 8080
ENTRYPOINT ["/spike-echo"]
EOF

  docker build --provenance=false -t "127.0.0.1:5000/sluice-spike-echo:v1" "${TMP_DIR}" >/dev/null
  docker push "127.0.0.1:5000/sluice-spike-echo:v1" >/dev/null
  local digest
  digest="$(docker inspect --format='{{index .RepoDigests 0}}' "127.0.0.1:5000/sluice-spike-echo:v1" | awk -F'@' '{print $2}')"
  [[ -n "${digest}" ]] || { echo "Failed to resolve pushed digest" >&2; exit 1; }
  SPIKE_IMAGE="${SLUICE_REGISTRY}/sluice-spike-echo@${digest}"
  log "Pushed deterministic image ${SPIKE_IMAGE}"
}

build_host_client_driver() {
  cat > "${TMP_DIR}/driver.go" <<'EOF'
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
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

type Result struct {
	Target          string `json:"target"`
	H2cOK           bool   `json:"h2c_ok"`
	H2cProto        string `json:"h2c_proto"`
	H2cFramesEchoed int    `json:"h2c_frames_echoed"`
	H2cDurationMs   int64  `json:"h2c_duration_ms"`
	WsOK            bool   `json:"ws_ok"`
	WsIdleSeconds   int    `json:"ws_idle_seconds"`
	Error           string `json:"error,omitempty"`
}

func testH2cStream(target string, durationSec int) (bool, string, int, int64, error) {
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	client := &http.Client{
		Transport: &http.Transport{Protocols: &protos},
		Timeout:   time.Duration(durationSec+15) * time.Second,
	}

	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "http://"+target+"/stream", pr)
	if err != nil {
		return false, "", 0, 0, err
	}

	start := time.Now()
	doneWrite := make(chan error, 1)
	go func() {
		defer pw.Close()
		for i := 0; i < durationSec; i++ {
			if _, werr := fmt.Fprintf(pw, "tick-%d\n", i); werr != nil {
				doneWrite <- werr
				return
			}
			time.Sleep(1 * time.Second)
		}
		doneWrite <- nil
	}()

	resp, err := client.Do(req)
	if err != nil {
		return false, "", 0, time.Since(start).Milliseconds(), err
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	echoed := 0
	for {
		line, rerr := reader.ReadString('\n')
		if strings.HasPrefix(line, "echo:tick-") {
			echoed++
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return false, resp.Proto, echoed, time.Since(start).Milliseconds(), rerr
		}
	}
	if werr := <-doneWrite; werr != nil {
		return false, resp.Proto, echoed, time.Since(start).Milliseconds(), werr
	}
	ok := resp.ProtoMajor == 2 && echoed == durationSec
	return ok, resp.Proto, echoed, time.Since(start).Milliseconds(), nil
}

func sendWsText(rw *bufio.ReadWriter, msg string) (string, error) {
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	payload := []byte(msg)
	frame := []byte{0x81, 0x80 | byte(len(payload))}
	frame = append(frame, mask...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := rw.Write(frame); err != nil {
		return "", err
	}
	if err := rw.Flush(); err != nil {
		return "", err
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(rw, hdr); err != nil {
		return "", err
	}
	plen := int(hdr[1] & 0x7f)
	out := make([]byte, plen)
	if _, err := io.ReadFull(rw, out); err != nil {
		return "", err
	}
	return string(out), nil
}

func testIdleWebSocket(target string, idleSec int) (bool, error) {
	conn, err := net.DialTimeout("tcp4", target, 5*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(idleSec+15) * time.Second))

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	fmt.Fprintf(rw, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", target, key)
	if err := rw.Flush(); err != nil {
		return false, err
	}
	statusLine, err := rw.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		return false, fmt.Errorf("unexpected WS status: %q (%v)", statusLine, err)
	}
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return false, err
		}
		if line == "\r\n" {
			break
		}
	}
	first, err := sendWsText(rw, "before-idle")
	if err != nil || first != "before-idle" {
		return false, fmt.Errorf("initial WS echo failed: %q (%v)", first, err)
	}
	time.Sleep(time.Duration(idleSec) * time.Second)
	second, err := sendWsText(rw, "after-idle")
	if err != nil || second != "after-idle" {
		return false, fmt.Errorf("post-idle WS echo failed: %q (%v)", second, err)
	}
	return true, nil
}

func main() {
	target := flag.String("target", "", "host:port")
	streamSec := flag.Int("stream-sec", 30, "h2c stream duration seconds")
	wsIdleSec := flag.Int("ws-idle-sec", 25, "websocket idle duration seconds")
	flag.Parse()

	res := Result{Target: *target, WsIdleSeconds: *wsIdleSec}
	okH2, proto, frames, dur, errH2 := testH2cStream(*target, *streamSec)
	res.H2cOK = okH2
	res.H2cProto = proto
	res.H2cFramesEchoed = frames
	res.H2cDurationMs = dur
	if errH2 != nil {
		res.Error = "h2c: " + errH2.Error()
	}

	okWs, errWs := testIdleWebSocket(*target, *wsIdleSec)
	res.WsOK = okWs
	if errWs != nil {
		if res.Error != "" {
			res.Error += "; "
		}
		res.Error += "ws: " + errWs.Error()
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if !res.H2cOK || !res.WsOK {
		os.Exit(1)
	}
}
EOF
  (
    cd "${TMP_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o spike-driver driver.go
  )
}

extract_vm_ip() {
  local json_in="$1"
  printf '%s' "${json_in}" | jq -r '.. | objects | select(.address? != null and (.address | type) == "string") | .address' | head -n 1
}

wait_http_200() {
  local ip="$1"
  local deadline=$(( $(now_ms) + 15000 ))
  while (( $(now_ms) < deadline )); do
    if curl -fsS --max-time 1 "http://${ip}:8080/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.02
  done
  return 1
}

main() {
  build_and_push_spike_image
  build_host_client_driver

  log "Creating private network and base OCI disk"
  CREATED_NET="$(vx network create --name sluice-spike-net --json | jq -r '.id')"
  local base_disk
  base_disk="$(vx disk from-image "${SPIKE_IMAGE}" --credentials "${SLUICE_REGISTRY_CRED}" --name sluice-spike-base --json | jq -r '.id')"
  CREATED_DISKS+=("${base_disk}")
  vx disk wait "${base_disk}" >/dev/null

  log "=== Assumption #1: DirectOverlay h2c + idle WebSocket into --egress eth0=none VM ==="
  local mch_tpl_json mch_tpl tpl_ip
  mch_tpl_json="$(vx machine create "${base_disk}" \
    --name sluice-spike-tpl \
    --cpus 1 \
    --memory 256MiB \
    --net "eth0=${CREATED_NET}" \
    --egress eth0=none \
    --wait \
    --json)"
  mch_tpl="$(printf '%s' "${mch_tpl_json}" | jq -r '.id')"
  CREATED_MACHINES+=("${mch_tpl}")
  tpl_ip="$(extract_vm_ip "${mch_tpl_json}")"
  [[ -n "${tpl_ip}" ]] || { echo "Failed to extract overlay IP for ${mch_tpl}" >&2; exit 1; }
  wait_http_200 "${tpl_ip}" || { echo "Template VM ${tpl_ip}:8080 never became ready" >&2; exit 1; }

  local route_get
  route_get="$(ip route get "${tpl_ip}" | tr '\n' ' ')"
  log "ip route get ${tpl_ip}: ${route_get}"

  local drops_a1_before drops_a1_after driver_out
  drops_a1_before="$(sudo "${PROBE_BIN}" drops)"
  driver_out="$("${TMP_DIR}/spike-driver" -target "${tpl_ip}:8080" -stream-sec "${STREAM_SECONDS}" -ws-idle-sec "${WS_IDLE_SECONDS}")"
  drops_a1_after="$(sudo "${PROBE_BIN}" drops)"

  local a1_egress_delta a1_node_delta
  a1_egress_delta=$(( $(printf '%s' "${drops_a1_after}" | jq '.slots[9]') - $(printf '%s' "${drops_a1_before}" | jq '.slots[9]') ))
  a1_node_delta=$(( $(printf '%s' "${drops_a1_after}" | jq '.slots[19]') - $(printf '%s' "${drops_a1_before}" | jq '.slots[19]') ))

  jq -n \
    --arg machine_id "${mch_tpl}" \
    --arg vm_ip "${tpl_ip}" \
    --arg route "${route_get}" \
    --argjson driver "${driver_out}" \
    --argjson egress_delta "${a1_egress_delta}" \
    --argjson node_delta "${a1_node_delta}" \
    '{
      assumption: 1,
      machine_id: $machine_id,
      vm_ip: $vm_ip,
      ip_route_get: $route,
      driver: $driver,
      drops_delta: { egress: $egress_delta, node: $node_delta },
      passed: ($driver.h2c_ok and $driver.ws_ok and ($egress_delta == 0) and ($node_delta == 0))
    }' > "${RESULTS_DIR}/spike-assumption-1.json"
  cat "${RESULTS_DIR}/spike-assumption-1.json"

  log "=== Assumption #2: Pre-copied DiskBank frozen Point.disks[0].disk + Create(FromPoint) ==="
  sleep 3 # #2008 post-boot settle before capture
  local pnt_id pnt_ready_json frozen_disk
  pnt_id="$(vx machine capture "${mch_tpl}" --name sluice-spike-pnt --json | jq -r '.id')"
  CREATED_POINTS+=("${pnt_id}")
  pnt_ready_json="$(vx point wait "${pnt_id}" --json)"
  frozen_disk="$(printf '%s' "${pnt_ready_json}" | jq -r '.disks[0].disk')"
  [[ -n "${frozen_disk}" && "${frozen_disk}" != "null" ]] || { echo "Point ${pnt_id} missing disks[0].disk" >&2; exit 1; }
  vx point pin "${pnt_id}" >/dev/null

  local pool_before pool_after
  pool_before="$(vx cluster pool --json)"

  local bank_disk_1 bank_disk_2
  bank_disk_1="$(vx disk copy "${frozen_disk}" --name sluice-bank-1 --json | jq -r '.id')"
  CREATED_DISKS+=("${bank_disk_1}")
  bank_disk_2="$(vx disk copy "${frozen_disk}" --name sluice-bank-2 --json | jq -r '.id')"
  CREATED_DISKS+=("${bank_disk_2}")
  vx disk wait "${bank_disk_1}" >/dev/null
  vx disk wait "${bank_disk_2}" >/dev/null
  pool_after="$(vx cluster pool --json)"

  # Warm DiskBank fork #1
  local t0 f1_json f1_id f1_ip f1_ms
  t0="$(now_ms)"
  f1_json="$(vx machine create "${bank_disk_1}" --point "${pnt_id}" --net "eth0=${CREATED_NET}" --egress eth0=none --name sluice-fork-1 --wait --json)"
  f1_id="$(printf '%s' "${f1_json}" | jq -r '.id')"
  CREATED_MACHINES+=("${f1_id}")
  f1_ip="$(extract_vm_ip "${f1_json}")"
  wait_http_200 "${f1_ip}"
  f1_ms=$(( $(now_ms) - t0 ))

  # Warm DiskBank fork #2
  local f2_json f2_id f2_ip f2_ms
  t0="$(now_ms)"
  f2_json="$(vx machine create "${bank_disk_2}" --point "${pnt_id}" --net "eth0=${CREATED_NET}" --egress eth0=none --name sluice-fork-2 --wait --json)"
  f2_id="$(printf '%s' "${f2_json}" | jq -r '.id')"
  CREATED_MACHINES+=("${f2_id}")
  f2_ip="$(extract_vm_ip "${f2_json}")"
  wait_http_200 "${f2_ip}"
  f2_ms=$(( $(now_ms) - t0 ))

  # Inline Disk.Copy + Create(FromPoint) comparison
  local inline_disk f3_json f3_id f3_ip inline_ms
  t0="$(now_ms)"
  inline_disk="$(vx disk copy "${frozen_disk}" --name sluice-inline-1 --json | jq -r '.id')"
  CREATED_DISKS+=("${inline_disk}")
  vx disk wait "${inline_disk}" >/dev/null
  f3_json="$(vx machine create "${inline_disk}" --point "${pnt_id}" --net "eth0=${CREATED_NET}" --egress eth0=none --name sluice-fork-inline --wait --json)"
  f3_id="$(printf '%s' "${f3_json}" | jq -r '.id')"
  CREATED_MACHINES+=("${f3_id}")
  f3_ip="$(extract_vm_ip "${f3_json}")"
  wait_http_200 "${f3_ip}"
  inline_ms=$(( $(now_ms) - t0 ))

  jq -n \
    --arg point_id "${pnt_id}" \
    --arg frozen_disk "${frozen_disk}" \
    --argjson diskbank_fork1_ms "${f1_ms}" \
    --argjson diskbank_fork2_ms "${f2_ms}" \
    --argjson inline_copy_fork_ms "${inline_ms}" \
    --argjson pool_before "${pool_before}" \
    --argjson pool_after "${pool_after}" \
    '{
      assumption: 2,
      point_id: $point_id,
      frozen_disk: $frozen_disk,
      diskbank_accepted: true,
      latencies_ms: {
        diskbank_fork1: $diskbank_fork1_ms,
        diskbank_fork2: $diskbank_fork2_ms,
        inline_copy_fork: $inline_copy_fork_ms
      },
      pool_before: $pool_before,
      pool_after: $pool_after,
      passed: true
    }' > "${RESULTS_DIR}/spike-assumption-2.json"
  cat "${RESULTS_DIR}/spike-assumption-2.json"

  log "=== Assumption #3: /dev/virtax-control ABI v2 + unpinned VIRTAX_DROPS + SO_PEERCRED/HMAC ==="
  local cow_json drops_before drops_after escape_resp beacon_json
  cow_json="$(sudo "${PROBE_BIN}" cow)"
  printf '%s\n' "${cow_json}" > "${RESULTS_DIR}/spike-cow.json"

  drops_before="$(sudo "${PROBE_BIN}" drops)"
  escape_resp="$(curl -fsS --max-time 5 "http://${f1_ip}:8080/escape")"
  drops_after="$(sudo "${PROBE_BIN}" drops)"
  printf '%s\n' "${drops_before}" > "${RESULTS_DIR}/spike-drops-before.json"
  printf '%s\n' "${drops_after}" > "${RESULTS_DIR}/spike-drops-after.json"

  beacon_json="$(sudo "${PROBE_BIN}" beacon-self-test /run/sluice/beacons-spike.sock)"

  local cow_abi cow_regions a3_egress_delta escape_blocked beacon_ok
  cow_abi="$(printf '%s' "${cow_json}" | jq '.abi_version')"
  cow_regions="$(printf '%s' "${cow_json}" | jq '[.regions[] | select(.machine_id != null)] | length')"
  a3_egress_delta=$(( $(printf '%s' "${drops_after}" | jq '.slots[9]') - $(printf '%s' "${drops_before}" | jq '.slots[9]') ))
  escape_blocked="$(printf '%s' "${escape_resp}" | jq '.blocked')"
  beacon_ok="$(printf '%s' "${beacon_json}" | jq '.loopback_hmac.verified_ok and .uds_peercred.authorized_ok and .uds_peercred.unauthorized_rejected')"

  jq -n \
    --argjson abi_version "${cow_abi}" \
    --argjson matched_machine_regions "${cow_regions}" \
    --argjson egress_drop_delta "${a3_egress_delta}" \
    --argjson escape_probe "${escape_resp}" \
    --argjson beacon "${beacon_json}" \
    --argjson passed "$( [[ "${cow_abi}" -eq 2 && "${cow_regions}" -ge 2 && "${a3_egress_delta}" -ge 1 && "${escape_blocked}" == "true" && "${beacon_ok}" == "true" ]] && echo true || echo false )" \
    '{
      assumption: 3,
      abi_version: $abi_version,
      matched_machine_regions: $matched_machine_regions,
      egress_drop_delta: $egress_drop_delta,
      escape_probe: $escape_probe,
      beacon: $beacon,
      passed: $passed
    }' > "${RESULTS_DIR}/spike-assumption-3.json"
  cat "${RESULTS_DIR}/spike-assumption-3.json"

  local a1_pass a2_pass a3_pass
  a1_pass="$(jq -r '.passed' "${RESULTS_DIR}/spike-assumption-1.json")"
  a2_pass="$(jq -r '.passed' "${RESULTS_DIR}/spike-assumption-2.json")"
  a3_pass="$(jq -r '.passed' "${RESULTS_DIR}/spike-assumption-3.json")"
  if [[ "${a1_pass}" != "true" || "${a2_pass}" != "true" || "${a3_pass}" != "true" ]]; then
    echo "One or more assumptions failed: A1=${a1_pass}, A2=${a2_pass}, A3=${a3_pass}" >&2
    exit 1
  fi
  log "All 3 assumptions verified on live Virtax v0.1.20 KVM!"
}

main "$@"
