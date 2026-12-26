#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build, attach, read, detach, and run the live-KVM kernel eBPF TCX TCP RST proof
# comparing stock `vx port route` cutovers vs. Sluice hitless cutovers on Virtax v0.1.20.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PIN_DIR="${SLUICE_EBPF_PIN_DIR:-/sys/fs/bpf/sluice}"
RUN_DIR="${SLUICE_EBPF_RUN_DIR:-/run/sluice-ebpf}"
BPF_OBJ="${SCRIPT_DIR}/sluice_rst_obs.bpf.o"
LOADER_BIN="${SCRIPT_DIR}/sluice-ebpf"
RESULTS_DIR="${RESULTS_DIR:-${REPO_ROOT}/results}"
SLUICE_STATE_DIR="${SLUICE_STATE_DIR:-${REPO_ROOT}/.virtax-state-work}"
VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.20}"
CUTOVER_ROUNDS="${CUTOVER_ROUNDS:-10}"
SLUICED_BIN="${SLUICED_BIN:-${REPO_ROOT}/target/release/sluiced}"
SLUICE_CLI_BIN="${SLUICE_CLI_BIN:-${REPO_ROOT}/target/release/sluice}"

# Global proof state so EXIT traps still see all IDs after cmd_proof returns.
tmp_dir=""
sluiced_pid=""
sluice_load_pid=""
created_port=""
created_machines=()
created_disks=()
created_net=""
sluice_svc_name="ebpf-hitless"

log() {
  printf '[ebpf-rst] %s\n' "$*" >&2
}

die() {
  printf '[ebpf-rst] ERROR: %s\n' "$*" >&2
  exit 1
}

require_linux() {
  [[ "$(uname -s)" == "Linux" ]] || die "Linux kernel >= 6.6 is required for eBPF TCX observer"
}

ensure_build_tools() {
  local missing=()
  command -v clang >/dev/null 2>&1 || missing+=(clang)
  if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
    missing+=(gcc)
  fi
  command -v make >/dev/null 2>&1 || missing+=(make)
  if ! command -v bpftool >/dev/null 2>&1; then
    missing+=(bpftool)
  fi
  if [[ ! -f /usr/include/bpf/libbpf.h ]]; then
    missing+=(libbpf-dev)
  fi
  if (( ${#missing[@]} > 0 )); then
    log "Installing eBPF build/runtime packages: ${missing[*]}"
    sudo apt-get update -qq
    sudo apt-get install -y -qq clang llvm gcc make libbpf-dev libelf-dev zlib1g-dev \
      linux-libc-dev iproute2 jq || true
    if ! command -v bpftool >/dev/null 2>&1; then
      sudo apt-get install -y -qq bpftool 2>/dev/null \
        || sudo apt-get install -y -qq "linux-tools-$(uname -r)" linux-tools-common 2>/dev/null \
        || true
    fi
  fi
}

cmd_build() {
  require_linux
  ensure_build_tools
  log "Compiling sluice_rst_obs.bpf.o via clang -O2 -g -target bpf"
  make -C "${SCRIPT_DIR}" bpf
  if [[ -f /usr/include/bpf/libbpf.h ]]; then
    local cc_bin="cc"
    if ! command -v cc >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1; then
      cc_bin="gcc"
    fi
    if command -v "${cc_bin}" >/dev/null 2>&1; then
      log "Compiling userspace TCX loader sluice-ebpf (CC=${cc_bin})"
      make -C "${SCRIPT_DIR}" CC="${cc_bin}" loader || log "sluice-ebpf build skipped; will use bpftool TCX"
    else
      log "Neither cc nor gcc found; skipping sluice-ebpf loader build"
    fi
  fi
  [[ -f "${BPF_OBJ}" ]] || die "Failed to build ${BPF_OBJ}"
}

# Single-node Virtax v0.1.20 datapath interface visibility:
#   - vx-ing:         carries plain IPv4/TCP return frames for external callers exiting
#                     vx-ingress after back_out. (Helper-VM 10.64.x.z traffic transits
#                     vx-ing encapsulated in Geneve UDP/6082.)
#   - virtax-net-tun: COLLECT_METADATA Geneve device exposing unwrapped inner Ethernet
#                     + IPv4/TCP frames on both ingress (src=HOST_ADDR:stock_port RSTs
#                     -> helper VM) and egress (src=backend:8080 RSTs -> ingress) before
#                     from_other_hosts (Order::Last).
#   - virtax-net0:    carries DirectOverlay host <-> VM :8080 TCP frames (and worker
#                     direct-return frames when AnswersLeave::FromWorker is active).
#   - lo (opt):       carries Phase B client <-> sluiced loopback proxy :18090 TCP frames
#                     when --include-loopback or SLUICE_EBPF_INCLUDE_LOOPBACK=1 is set.
detect_virtax_ifaces() {
  local include_loopback="${1:-${SLUICE_EBPF_INCLUDE_LOOPBACK:-0}}"
  local detected=()
  for candidate in vx-ing virtax-net0 virtax-net-tun; do
    if ip link show dev "${candidate}" >/dev/null 2>&1; then
      detected+=("${candidate}")
    fi
  done

  # Include Virtax ingress/worker tap/veth names if present and neither primary alias exists.
  if (( ${#detected[@]} == 0 )); then
    while IFS= read -r dev; do
      [[ -n "${dev}" ]] && detected+=("${dev}")
    done < <(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(virtax|vx-)' || true)
  fi

  # Optional host primary interface when explicitly requested or as last resort.
  if [[ "${SLUICE_EBPF_INCLUDE_HOST_IFACE:-0}" == "1" ]] || (( ${#detected[@]} == 0 )); then
    local primary
    primary="$(ip -4 -json route get 1.1.1.1 2>/dev/null | jq -r '.[0].dev // empty' || true)"
    if [[ -n "${primary}" ]]; then
      detected+=("${primary}")
    fi
  fi

  if [[ "${include_loopback}" == "1" ]] && ip link show dev lo >/dev/null 2>&1; then
    detected+=("lo")
  fi

  (( ${#detected[@]} > 0 )) || die "No Virtax or primary network interface found; pass --iface <dev>"
  printf '%s\n' "${detected[@]}"
}

append_iface_unique() {
  local candidate="$1"
  local existing
  for existing in "${ifaces[@]:-}"; do
    if [[ "${existing}" == "${candidate}" ]]; then
      return 0
    fi
  done
  ifaces+=("${candidate}")
}

validate_ebpf_dirs() {
  [[ "${PIN_DIR}" =~ ^/sys/fs/bpf/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ && "${PIN_DIR}" != */. && "${PIN_DIR}" != */.. && "${PIN_DIR}" != */./* && "${PIN_DIR}" != */../* ]] \
    || die "Refusing unsafe PIN_DIR outside /sys/fs/bpf/*: ${PIN_DIR}"
  [[ "${RUN_DIR}" =~ ^/run/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ && "${RUN_DIR}" != */. && "${RUN_DIR}" != */.. && "${RUN_DIR}" != */./* && "${RUN_DIR}" != */../* ]] \
    || die "Refusing unsafe RUN_DIR outside /run/*: ${RUN_DIR}"
}

cmd_detach() {
  require_linux
  while (( $# > 0 )); do
    case "$1" in
      --pin-dir)
        shift
        [[ $# -gt 0 ]] || die "--pin-dir requires a path"
        PIN_DIR="$1"
        ;;
      --run-dir)
        shift
        [[ $# -gt 0 ]] || die "--run-dir requires a path"
        RUN_DIR="$1"
        ;;
      *)
        die "Unknown detach option: $1"
        ;;
    esac
    shift
  done

  validate_ebpf_dirs

  local mode_file="${RUN_DIR}/attach-mode"
  local ifaces_file="${RUN_DIR}/attach-ifaces"
  local mode=""
  if sudo test -f "${mode_file}"; then
    mode="$(sudo cat "${mode_file}" 2>/dev/null || true)"
  fi

  if [[ "${mode}" == "bpftool_tcx" ]] && sudo test -f "${ifaces_file}"; then
    while IFS= read -r dev; do
      [[ -n "${dev}" ]] || continue
      sudo bpftool net detach tcx_ingress dev "${dev}" 2>/dev/null || true
      sudo bpftool net detach tcx_egress dev "${dev}" 2>/dev/null || true
    done < <(sudo cat "${ifaces_file}" 2>/dev/null || true)
  fi

  if [[ -x "${LOADER_BIN}" ]]; then
    sudo "${LOADER_BIN}" detach --pin-dir "${PIN_DIR}" >/dev/null 2>&1 || true
  fi
  sudo rm -rf "${PIN_DIR}" "${RUN_DIR}"
  jq -n --arg pin_dir "${PIN_DIR}" --arg run_dir "${RUN_DIR}" \
    '{detached: true, pin_dir: $pin_dir, run_dir: $run_dir}'
}

cmd_attach() {
  require_linux
  local ifaces=()
  local ingress_only=0
  local include_loopback="${SLUICE_EBPF_INCLUDE_LOOPBACK:-0}"

  while (( $# > 0 )); do
    case "$1" in
      --iface)
        shift
        [[ $# -gt 0 ]] || die "--iface requires a device name"
        append_iface_unique "$1"
        ;;
      --pin-dir)
        shift
        [[ $# -gt 0 ]] || die "--pin-dir requires a path"
        PIN_DIR="$1"
        ;;
      --run-dir)
        shift
        [[ $# -gt 0 ]] || die "--run-dir requires a path"
        RUN_DIR="$1"
        ;;
      --ingress-only)
        ingress_only=1
        ;;
      --include-loopback)
        include_loopback=1
        ;;
      *)
        die "Unknown attach option: $1"
        ;;
    esac
    shift
  done

  validate_ebpf_dirs

  if [[ ! -f "${BPF_OBJ}" ]]; then
    cmd_build
  fi

  if (( ${#ifaces[@]} == 0 )); then
    while IFS= read -r dev; do
      append_iface_unique "${dev}"
    done < <(detect_virtax_ifaces "${include_loopback}")
  elif [[ "${include_loopback}" == "1" ]] && ip link show dev lo >/dev/null 2>&1; then
    append_iface_unique "lo"
  fi

  # Ensure bpffs is mounted at /sys/fs/bpf.
  if ! mountpoint -q /sys/fs/bpf; then
    sudo mount -t bpf bpf /sys/fs/bpf
  fi

  # Clean any prior Sluice pins and state metadata before attaching fresh read-only TCX links.
  cmd_detach --pin-dir "${PIN_DIR}" --run-dir "${RUN_DIR}" >/dev/null 2>&1 || true
  sudo mkdir -p "${PIN_DIR}" "${RUN_DIR}"

  # Path 1: Preferred libbpf TCX link loader (`BPF_F_BEFORE` = Order::First, isolated bpf_link).
  if [[ -x "${LOADER_BIN}" ]]; then
    local args=(attach --obj "${BPF_OBJ}" --pin-dir "${PIN_DIR}")
    for dev in "${ifaces[@]}"; do
      args+=(--iface "${dev}")
    done
    if (( ingress_only == 1 )); then
      args+=(--ingress-only)
    fi
    local out
    if out="$(sudo "${LOADER_BIN}" "${args[@]}")"; then
      printf 'sluice_ebpf_tcx\n' | sudo tee "${RUN_DIR}/attach-mode" >/dev/null
      printf '%s\n' "${ifaces[@]}" | sudo tee "${RUN_DIR}/attach-ifaces" >/dev/null
      printf '%s\n' "${out}"
      return 0
    fi
    log "sluice-ebpf TCX link attach failed; falling back to bpftool TCX"
    sudo rm -rf "${PIN_DIR}"
    sudo mkdir -p "${PIN_DIR}"
  fi

  # Path 2: bpftool prog loadall + TCX prepend (Order::First).
  # Unpinned legacy `tc clsact` fallback is intentionally absent: Linux >= 6.6 TCX
  # with pinned maps is required for deterministic counter reads and clean detachment.
  if command -v bpftool >/dev/null 2>&1; then
    if sudo bpftool prog loadall "${BPF_OBJ}" "${PIN_DIR}" pinmaps "${PIN_DIR}" 2>/dev/null; then
      local bpftool_ok=1
      local attached_in=()
      local attached_eg=()
      for dev in "${ifaces[@]}"; do
        if ! sudo bpftool net attach tcx_ingress pinned "${PIN_DIR}/sluice_rst_ingress" dev "${dev}" prepend 2>/dev/null; then
          bpftool_ok=0
          break
        fi
        attached_in+=("${dev}")
        if (( ingress_only == 0 )); then
          if ! sudo bpftool net attach tcx_egress pinned "${PIN_DIR}/sluice_rst_egress" dev "${dev}" prepend 2>/dev/null; then
            bpftool_ok=0
            break
          fi
          attached_eg+=("${dev}")
        fi
      done
      if (( bpftool_ok == 1 )); then
        printf 'bpftool_tcx\n' | sudo tee "${RUN_DIR}/attach-mode" >/dev/null
        printf '%s\n' "${ifaces[@]}" | sudo tee "${RUN_DIR}/attach-ifaces" >/dev/null
        jq -n \
          --arg pin_dir "${PIN_DIR}" \
          --arg run_dir "${RUN_DIR}" \
          --argjson ifaces "$(printf '%s\n' "${ifaces[@]}" | jq -R . | jq -s .)" \
          --argjson egress "$( (( ingress_only == 0 )) && echo true || echo false )" \
          '{
            attached: true,
            loader: "bpftool",
            mode: "tcx_prepend",
            order: "Order::First",
            pin_dir: $pin_dir,
            run_dir: $run_dir,
            stats_map: ($pin_dir + "/sluice_rst_stats"),
            global_map: ($pin_dir + "/sluice_rst_global"),
            ingress: true,
            egress: $egress,
            interfaces: $ifaces
          }'
        return 0
      fi
      # Roll back any partially attached bpftool TCX links on multi-iface error.
      for dev in "${attached_in[@]:-}"; do
        [[ -n "${dev}" ]] && sudo bpftool net detach tcx_ingress dev "${dev}" 2>/dev/null || true
      done
      for dev in "${attached_eg[@]:-}"; do
        [[ -n "${dev}" ]] && sudo bpftool net detach tcx_egress dev "${dev}" 2>/dev/null || true
      done
    fi
    sudo rm -rf "${PIN_DIR}" "${RUN_DIR}"
  fi

  die "TCX eBPF attach failed via both sluice-ebpf and bpftool (Linux kernel >= 6.6 TCX with pinned maps is required)"
}

port_to_le32_key() {
  local p="$1"
  printf '0x%02x 0x%02x 0x00 0x00' $(( p & 0xff )) $(( (p >> 8) & 0xff ))
}

bpftool_sum_global_slot() {
  local slot="$1"
  local raw
  # shellcheck disable=SC2046
  raw="$(sudo bpftool -j map lookup pinned "${PIN_DIR}/sluice_rst_global" key $(port_to_le32_key "${slot}") 2>/dev/null)" || {
    printf '{"tcp_packets":0,"syn_packets":0,"fin_packets":0,"rst_packets":0}'
    return 0
  }
  printf '%s' "${raw}" | jq -c '
    def hexbyte:
      ascii_downcase | ltrimstr("0x") | explode |
      reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
    def u64le($arr; $off):
      reduce range(0; 8) as $i (0; . + (($arr[$off + $i] | hexbyte) * (pow(256; $i))));
    if (.values[0].value | type) == "object" then
      {
        tcp_packets: ([.values[].value.tcp_packets] | add // 0),
        syn_packets: ([.values[].value.syn_packets] | add // 0),
        fin_packets: ([.values[].value.fin_packets] | add // 0),
        rst_packets: ([.values[].value.rst_packets] | add // 0)
      }
    else
      {
        tcp_packets: ([.values[].value | u64le(.; 0)] | add // 0),
        syn_packets: ([.values[].value | u64le(.; 8)] | add // 0),
        fin_packets: ([.values[].value | u64le(.; 16)] | add // 0),
        rst_packets: ([.values[].value | u64le(.; 24)] | add // 0)
      }
    end
  '
}

bpftool_sum_port_slot() {
  local port="$1"
  local raw
  # shellcheck disable=SC2046
  raw="$(sudo bpftool -j map lookup pinned "${PIN_DIR}/sluice_rst_stats" key $(port_to_le32_key "${port}") 2>/dev/null)" || {
    printf '{"tcp_packets":0,"syn_packets":0,"fin_packets":0,"rst_packets":0,"rst_from_port":0,"rst_total":0}'
    return 0
  }
  printf '%s' "${raw}" | jq -c '
    def hexbyte:
      ascii_downcase | ltrimstr("0x") | explode |
      reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
    def u64le($arr; $off):
      reduce range(0; 8) as $i (0; . + (($arr[$off + $i] | hexbyte) * (pow(256; $i))));
    if (.values[0].value | type) == "object" then
      (
        {
          tcp_packets: ([.values[].value.tcp_packets] | add // 0),
          syn_packets: ([.values[].value.syn_packets] | add // 0),
          fin_packets: ([.values[].value.fin_packets] | add // 0),
          rst_packets: ([.values[].value.rst_packets] | add // 0),
          rst_from_port: ([.values[].value.rst_from_port] | add // 0)
        } | . + { rst_total: (.rst_packets + .rst_from_port) }
      )
    else
      (
        {
          tcp_packets: ([.values[].value | u64le(.; 0)] | add // 0),
          syn_packets: ([.values[].value | u64le(.; 8)] | add // 0),
          fin_packets: ([.values[].value | u64le(.; 16)] | add // 0),
          rst_packets: ([.values[].value | u64le(.; 24)] | add // 0),
          rst_from_port: ([.values[].value | u64le(.; 32)] | add // 0)
        } | . + { rst_total: (.rst_packets + .rst_from_port) }
      )
    end
  '
}

cmd_read() {
  require_linux
  local ports=()
  while (( $# > 0 )); do
    case "$1" in
      --pin-dir)
        shift
        PIN_DIR="$1"
        ;;
      --port)
        shift
        ports+=("$1")
        ;;
      *)
        ports+=("$1")
        ;;
    esac
    shift
  done

  if [[ -x "${LOADER_BIN}" ]] && sudo test -e "${PIN_DIR}/sluice_rst_stats"; then
    local args=(read --pin-dir "${PIN_DIR}")
    for p in "${ports[@]}"; do
      args+=(--port "${p}")
    done
    sudo "${LOADER_BIN}" "${args[@]}"
    return 0
  fi

  command -v bpftool >/dev/null 2>&1 || die "Need sluice-ebpf or bpftool to read ${PIN_DIR}/sluice_rst_stats"
  sudo test -e "${PIN_DIR}/sluice_rst_stats" || die "Pinned map missing at ${PIN_DIR}/sluice_rst_stats"

  local g_in g_eg ports_json="{}"
  g_in="$(bpftool_sum_global_slot 0)"
  g_eg="$(bpftool_sum_global_slot 1)"
  for p in "${ports[@]}"; do
    local pstat
    pstat="$(bpftool_sum_port_slot "${p}")"
    ports_json="$(jq -n --argjson acc "${ports_json}" --arg k "${p}" --argjson v "${pstat}" '$acc + {($k): $v}')"
  done

  jq -n \
    --argjson cpus "$(nproc)" \
    --argjson g_in "${g_in}" \
    --argjson g_eg "${g_eg}" \
    --argjson ports "${ports_json}" \
    '{
      num_possible_cpus: $cpus,
      global: {
        ingress: $g_in,
        egress: $g_eg,
        total_rst_packets: ($g_in.rst_packets + $g_eg.rst_packets)
      },
      ports: $ports
    }'
}

diff_ebpf_port() {
  local before_json="$1"
  local after_json="$2"
  local port="$3"
  jq -n \
    --argjson b "${before_json}" \
    --argjson a "${after_json}" \
    --arg p "${port}" \
    '{
      port: ($p | tonumber),
      tcp_packets: (($a.ports[$p].tcp_packets // 0) - ($b.ports[$p].tcp_packets // 0)),
      syn_packets: (($a.ports[$p].syn_packets // 0) - ($b.ports[$p].syn_packets // 0)),
      fin_packets: (($a.ports[$p].fin_packets // 0) - ($b.ports[$p].fin_packets // 0)),
      rst_packets: (($a.ports[$p].rst_packets // 0) - ($b.ports[$p].rst_packets // 0)),
      rst_from_port: (($a.ports[$p].rst_from_port // 0) - ($b.ports[$p].rst_from_port // 0)),
      rst_total: (($a.ports[$p].rst_total // 0) - ($b.ports[$p].rst_total // 0)),
      global_rst_delta: (($a.global.total_rst_packets // 0) - ($b.global.total_rst_packets // 0))
    }'
}

cmd_proof() {
  require_linux
  [[ -e /dev/kvm ]] || die "Live KVM eBPF proof requires /dev/kvm"

  for bin in docker jq curl go sha256sum; do
    command -v "${bin}" >/dev/null 2>&1 || die "Missing required command: ${bin}"
  done

  if [[ -f "${SLUICE_STATE_DIR}/.sluice-env" ]]; then
    # shellcheck disable=SC1091
    source "${SLUICE_STATE_DIR}/.sluice-env"
  fi
  if [[ -z "${VIRTAX_API:-}" || -z "${VIRTAX_API_KEY:-}" ]]; then
    log "Bootstrapping stock Virtax v${VIRTAX_VERSION} cluster via infra/virtax-up.sh"
    VIRTAX_VERSION="${VIRTAX_VERSION}" SLUICE_STATE_DIR="${SLUICE_STATE_DIR}" \
      "${REPO_ROOT}/infra/virtax-up.sh"
    # shellcheck disable=SC1091
    source "${SLUICE_STATE_DIR}/.sluice-env"
  fi

  [[ -n "${VIRTAX_API:-}" && -n "${VIRTAX_API_KEY:-}" ]] || die "VIRTAX_API and VIRTAX_API_KEY must be set"
  [[ -n "${SLUICE_REGISTRY:-}" && -n "${SLUICE_REGISTRY_CRED:-}" ]] || die "SLUICE_REGISTRY and SLUICE_REGISTRY_CRED must be set"

  if [[ ! -x "${SLUICED_BIN}" || ! -x "${SLUICE_CLI_BIN}" ]]; then
    log "Building release sluiced and sluice CLI binaries"
    (cd "${REPO_ROOT}" && cargo build --release -p sluice-ctrl --bin sluiced -p sluice-cli --bin sluice)
  fi

  cmd_build
  mkdir -p "${RESULTS_DIR}"

  tmp_dir="$(mktemp -d)"
  sluiced_pid=""
  sluice_load_pid=""
  created_port=""
  created_machines=()
  created_disks=()
  created_net=""
  sluice_svc_name="ebpf-hitless"

  cleanup_proof() {
    set +e
    if [[ -n "${sluice_load_pid:-}" ]]; then
      kill -TERM "${sluice_load_pid}" >/dev/null 2>&1 || true
      wait "${sluice_load_pid}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${sluiced_pid:-}" ]]; then
      kill "${sluiced_pid}" >/dev/null 2>&1 || true
      wait "${sluiced_pid}" >/dev/null 2>&1 || true
    fi
    cmd_detach >/dev/null 2>&1 || true
    if [[ -n "${created_port:-}" ]] && [[ -n "${tmp_dir:-}" ]] && [[ -x "${tmp_dir}/port-rpc" ]]; then
      "${tmp_dir}/port-rpc" release "${created_port}" >/dev/null 2>&1 || true
    fi
    local m
    for m in "${created_machines[@]:-}"; do
      [[ -n "${m}" ]] || continue
      vx machine stop --force "${m}" >/dev/null 2>&1 || true
      vx machine wait "${m}" stopped >/dev/null 2>&1 || true
      vx machine remove "${m}" >/dev/null 2>&1 || true
    done
    # Sweep any machines created internally by sluiced for this service (e.g. on partial deploy failure).
    local leftover_mch
    while IFS= read -r leftover_mch; do
      [[ -n "${leftover_mch}" ]] || continue
      vx machine stop --force "${leftover_mch}" >/dev/null 2>&1 || true
      vx machine wait "${leftover_mch}" stopped >/dev/null 2>&1 || true
      vx machine remove "${leftover_mch}" >/dev/null 2>&1 || true
    done < <(vx machine list --json 2>/dev/null | jq -r --arg svc "${sluice_svc_name}" '.machines[]? | select(.labels["sluice.service"] == $svc) | .id' || true)
    # Sweep any unused disks created internally by sluiced for this service before removing base disks.
    local leftover_disk
    while IFS= read -r leftover_disk; do
      [[ -n "${leftover_disk}" ]] || continue
      vx disk unpin "${leftover_disk}" >/dev/null 2>&1 || true
      vx disk remove "${leftover_disk}" >/dev/null 2>&1 || true
    done < <(vx disk list --json 2>/dev/null | jq -r --arg svc "${sluice_svc_name}" '.disks[]? | select(.labels["sluice.service"] == $svc) | .id' || true)
    local idx d
    for (( idx = ${#created_disks[@]} - 1; idx >= 0; idx-- )); do
      d="${created_disks[${idx}]:-}"
      [[ -n "${d}" ]] || continue
      vx disk unpin "${d}" >/dev/null 2>&1 || true
      vx disk remove "${d}" >/dev/null 2>&1 || true
    done
    if [[ -n "${created_net:-}" ]]; then
      vx network remove "${created_net}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${tmp_dir:-}" ]]; then
      rm -rf "${tmp_dir}"
    fi
  }
  trap cleanup_proof EXIT

  # Build minimal zero-dependency Go helpers:
  #   - port-rpc:  h2c gRPC client for Port.{Allocate,Point,Release}
  #   - backend:   tiny /health + /slow HTTP/1.1 workload for v1/v2 VMs (:8080)
  #   - helper-vm: runs INSIDE a 3rd Virtax VM (:8089 control) so Phase A PublicPort
  #                traffic traverses handed_across -> vx-ingress -> backend VM cleanly
  #   - loadgen:   host-side keep-alive HTTP/1.1 driver for Phase B sluiced proxy (:18090)
  cat > "${tmp_dir}/go.mod" <<'EOF'
module ebpfproof
go 1.24
EOF

  cat > "${tmp_dir}/port_rpc.go" <<'EOF'
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

func putVarint(b []byte, v uint64) []byte {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(b, tmp[:n]...)
}

func tagField(b []byte, num uint64, wire uint64) []byte {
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

func pbVarint(b []byte, num uint64, v uint64) []byte {
	b = tagField(b, num, 0)
	return putVarint(b, v)
}

func encodeTarget(machine, netName string, port uint32) []byte {
	var out []byte
	out = pbString(out, 1, machine)
	out = pbString(out, 2, netName)
	out = pbVarint(out, 3, uint64(port))
	return out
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
		Timeout:   15 * time.Second,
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
		return nil, fmt.Errorf("truncated gRPC frame")
	}
	return body[5 : 5+n], nil
}

func decodePublicPort(raw []byte) (id, addr string, port uint32) {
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
			if field == 4 {
				port = uint32(v)
			}
		case 2:
			l, m := binary.Uvarint(raw)
			if m <= 0 || int(l) > len(raw[m:]) {
				return
			}
			val := raw[m : m+int(l)]
			raw = raw[m+int(l):]
			if field == 1 {
				id = string(val)
			} else if field == 3 {
				addr = string(val)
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

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "allocate":
		// allocate <range> <address> <machine> <port>
		if len(os.Args) < 6 {
			os.Exit(2)
		}
		pNum, _ := strconv.Atoi(os.Args[5])
		var req []byte
		req = pbString(req, 1, os.Args[2])
		req = pbVarint(req, 2, 0) // PROTOCOL_TCP
		req = pbString(req, 3, os.Args[3])
		req = pbBytes(req, 5, encodeTarget(os.Args[4], "eth0", uint32(pNum)))
		ans, err := grpcCall("/virtax.control.port.Port/Allocate", req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		id, addr, port := decodePublicPort(ans)
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"id": id, "address": addr, "port": port})
	case "point":
		// point <port_id> <machine> <app_port>
		if len(os.Args) < 5 {
			os.Exit(2)
		}
		pNum, _ := strconv.Atoi(os.Args[4])
		var req []byte
		req = pbString(req, 1, os.Args[2])
		req = pbBytes(req, 2, encodeTarget(os.Args[3], "eth0", uint32(pNum)))
		if _, err := grpcCall("/virtax.control.port.Port/Point", req); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "release":
		if len(os.Args) < 3 {
			os.Exit(2)
		}
		var req []byte
		req = pbString(req, 1, os.Args[2])
		_, _ = grpcCall("/virtax.control.port.Port/Release", req)
	default:
		os.Exit(2)
	}
}
EOF

  cat > "${tmp_dir}/backend.go" <<'EOF'
package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	rev := os.Getenv("SLUICE_REV")
	if rev == "" {
		rev = "v1"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"revision":%q}`, rev)
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sluice-Revision", rev)
		w.Header().Set("Content-Type", "text/plain")
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		for i := 0; i < 6; i++ {
			fmt.Fprintf(w, "chunk-%d-%s\n", i, rev)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(45 * time.Millisecond)
		}
	})
	_ = http.ListenAndServe(":8080", mux)
}
EOF

  cat > "${tmp_dir}/helper_vm.go" <<'EOF'
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type startReq struct {
	URL         string `json:"url"`
	DurationSec int    `json:"duration_sec"`
	Workers     int    `json:"workers"`
}

type helperRun struct {
	cancel  context.CancelFunc
	doneCh  chan struct{}
	ok      atomic.Uint64
	errs    atomic.Uint64
	rstErrs atomic.Uint64
}

func (r *helperRun) snapshot(done bool) map[string]any {
	return map[string]any{
		"done":                done,
		"ok":                  r.ok.Load(),
		"errors":              r.errs.Load(),
		"client_reset_errors": r.rstErrs.Load(),
	}
}

func isResetErr(msg string) bool {
	for _, needle := range []string{"reset by peer", "EOF", "broken pipe", "closed"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func main() {
	var mu sync.Mutex
	var active *helperRun

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"role":"public-port-loadgen-helper"}`)
	})

	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		var req startReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid start request"}`)
			return
		}
		if req.Workers <= 0 {
			req.Workers = 8
		}
		if req.DurationSec <= 0 {
			req.DurationSec = 15
		}

		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.DurationSec)*time.Second)
		run := &helperRun{
			cancel: cancel,
			doneCh: make(chan struct{}),
		}

		mu.Lock()
		if active != nil {
			active.cancel()
		}
		active = run
		mu.Unlock()

		var wg sync.WaitGroup
		for i := 0; i < req.Workers; i++ {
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
				client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				for ctx.Err() == nil {
					resp, err := client.Get(req.URL)
					if err != nil {
						run.errs.Add(1)
						if isResetErr(err.Error()) {
							run.rstErrs.Add(1)
						}
						continue
					}
					_, rerr := io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if rerr != nil || resp.StatusCode != http.StatusOK {
						run.errs.Add(1)
						if rerr != nil && isResetErr(rerr.Error()) {
							run.rstErrs.Add(1)
						}
					} else {
						run.ok.Add(1)
					}
				}
			}()
		}

		go func() {
			wg.Wait()
			cancel()
			close(run.doneCh)
		}()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"started":true}`)
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		run := active
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if run == nil {
			_, _ = io.WriteString(w, `{"done":false,"ok":0,"errors":0,"client_reset_errors":0}`)
			return
		}
		done := false
		select {
		case <-run.doneCh:
			done = true
		default:
		}
		_ = json.NewEncoder(w).Encode(run.snapshot(done))
	})

	mux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		run := active
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if run == nil {
			_, _ = io.WriteString(w, `{"done":true,"ok":0,"errors":0,"client_reset_errors":0}`)
			return
		}
		run.cancel()
		select {
		case <-run.doneCh:
		case <-time.After(10 * time.Second):
		}
		_ = json.NewEncoder(w).Encode(run.snapshot(true))
	})

	if err := http.ListenAndServe(":8089", mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
EOF

  cat > "${tmp_dir}/loadgen.go" <<'EOF'
package main

import (
	"context"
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
	url := flag.String("url", "", "target URL")
	durSec := flag.Int("duration", 20, "max duration seconds")
	workers := flag.Int("workers", 8, "concurrent workers")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	var okCount, errCount, rstErrCount atomic.Uint64
	deadline := time.Now().Add(time.Duration(*durSec) * time.Second)

	var wg sync.WaitGroup
	for i := 0; i < *workers; i++ {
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
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			for ctx.Err() == nil && time.Now().Before(deadline) {
				resp, err := client.Get(*url)
				if err != nil {
					errCount.Add(1)
					if isResetErr(err.Error()) {
						rstErrCount.Add(1)
					}
					continue
				}
				_, rerr := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if rerr != nil || resp.StatusCode != http.StatusOK {
					errCount.Add(1)
					if rerr != nil && isResetErr(rerr.Error()) {
						rstErrCount.Add(1)
					}
				} else {
					okCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	_ = json.NewEncoder(os.Stdout).Encode(map[string]uint64{
		"ok":                  okCount.Load(),
		"errors":              errCount.Load(),
		"client_reset_errors": rstErrCount.Load(),
	})
}

func isResetErr(msg string) bool {
	for _, needle := range []string{"reset by peer", "EOF", "broken pipe", "closed"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
EOF

  (
    cd "${tmp_dir}"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o port-rpc port_rpc.go
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o loadgen loadgen.go
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o backend backend.go
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o helper-vm helper_vm.go
    chmod 0755 backend helper-vm
  )

  # Push thin v1, v2, and helper-vm OCI images to local registry:2.
  local v1_img v2_img helper_img
  for rev in v1 v2; do
    cat > "${tmp_dir}/Dockerfile.${rev}" <<EOF
FROM scratch
ENV SLUICE_REV=${rev}
COPY backend /backend
EXPOSE 8080
ENTRYPOINT ["/backend"]
EOF
    docker build --provenance=false -f "${tmp_dir}/Dockerfile.${rev}" \
      -t "127.0.0.1:5000/sluice-ebpf-probe:${rev}" "${tmp_dir}" >/dev/null
    docker push "127.0.0.1:5000/sluice-ebpf-probe:${rev}" >/dev/null
    local dig
    dig="$(docker inspect --format='{{index .RepoDigests 0}}' "127.0.0.1:5000/sluice-ebpf-probe:${rev}" | awk -F'@' '{print $2}')"
    if [[ "${rev}" == "v1" ]]; then
      v1_img="${SLUICE_REGISTRY}/sluice-ebpf-probe@${dig}"
    else
      v2_img="${SLUICE_REGISTRY}/sluice-ebpf-probe@${dig}"
    fi
  done

  cat > "${tmp_dir}/Dockerfile.helper" <<'EOF'
FROM scratch
COPY helper-vm /helper-vm
EXPOSE 8089
ENTRYPOINT ["/helper-vm"]
EOF
  docker build --provenance=false -f "${tmp_dir}/Dockerfile.helper" \
    -t "127.0.0.1:5000/sluice-ebpf-helper:v1" "${tmp_dir}" >/dev/null
  docker push "127.0.0.1:5000/sluice-ebpf-helper:v1" >/dev/null
  local helper_dig
  helper_dig="$(docker inspect --format='{{index .RepoDigests 0}}' "127.0.0.1:5000/sluice-ebpf-helper:v1" | awk -F'@' '{print $2}')"
  helper_img="${SLUICE_REGISTRY}/sluice-ebpf-helper@${helper_dig}"

  log "Provisioning Virtax network, backend VMs (v1, v2), and Phase A helper VM"
  created_net="$(vx network create --name "sluice-ebpf-net-$$" --json | jq -r '.id')"
  local disk_v1 disk_v2 disk_helper
  disk_v1="$(vx disk from-image "${v1_img}" --credentials "${SLUICE_REGISTRY_CRED}" --name "sluice-ebpf-v1-$$" --json | jq -r '.id')"
  created_disks+=("${disk_v1}")
  disk_v2="$(vx disk from-image "${v2_img}" --credentials "${SLUICE_REGISTRY_CRED}" --name "sluice-ebpf-v2-$$" --json | jq -r '.id')"
  created_disks+=("${disk_v2}")
  disk_helper="$(vx disk from-image "${helper_img}" --credentials "${SLUICE_REGISTRY_CRED}" --name "sluice-ebpf-helper-$$" --json | jq -r '.id')"
  created_disks+=("${disk_helper}")
  vx disk wait "${disk_v1}" >/dev/null
  vx disk wait "${disk_v2}" >/dev/null
  vx disk wait "${disk_helper}" >/dev/null

  local disk_v1_stock disk_v2_stock
  disk_v1_stock="$(vx disk copy "${disk_v1}" --name "sluice-ebpf-stock-v1-$$" --json | jq -r '.id')"
  created_disks+=("${disk_v1_stock}")
  disk_v2_stock="$(vx disk copy "${disk_v2}" --name "sluice-ebpf-stock-v2-$$" --json | jq -r '.id')"
  created_disks+=("${disk_v2_stock}")
  vx disk wait "${disk_v1_stock}" >/dev/null
  vx disk wait "${disk_v2_stock}" >/dev/null

  local vm1_json vm2_json vm1_id vm2_id vm1_ip vm2_ip
  vm1_json="$(vx machine create "${disk_v1_stock}" --name "ebpf-stock-v1-$$" --cpus 1 --memory 256MiB --net "eth0=${created_net}" --egress eth0=none --wait --json)"
  vm1_id="$(printf '%s' "${vm1_json}" | jq -r '.id')"
  created_machines+=("${vm1_id}")
  vm1_ip="$(printf '%s' "${vm1_json}" | jq -r '.. | objects | select(.address? != null and (.address | type) == "string") | .address' | head -n 1)"

  vm2_json="$(vx machine create "${disk_v2_stock}" --name "ebpf-stock-v2-$$" --cpus 1 --memory 256MiB --net "eth0=${created_net}" --egress eth0=none --wait --json)"
  vm2_id="$(printf '%s' "${vm2_json}" | jq -r '.id')"
  created_machines+=("${vm2_id}")
  vm2_ip="$(printf '%s' "${vm2_json}" | jq -r '.. | objects | select(.address? != null and (.address | type) == "string") | .address' | head -n 1)"

  for ip in "${vm1_ip}" "${vm2_ip}"; do
    local tries=0
    until curl -fsS --max-time 1 "http://${ip}:8080/health" >/dev/null 2>&1; do
      tries=$((tries + 1))
      (( tries <= 80 )) || die "VM ${ip}:8080 never became healthy"
      sleep 0.1
    done
  done

  # Allocate stock Virtax PublicPort targeting vm1:8080.
  local port_json stock_addr stock_port
  port_json="$("${tmp_dir}/port-rpc" allocate ports "${SLUICE_HOST_ADDR:-${VIRTAX_API}}" "${vm1_id}" 8080)"
  created_port="$(printf '%s' "${port_json}" | jq -r '.id')"
  stock_addr="$(printf '%s' "${port_json}" | jq -r '.address')"
  stock_port="$(printf '%s' "${port_json}" | jq -r '.port')"
  [[ -n "${created_port}" && "${stock_port}" != "0" ]] || die "Failed to allocate Virtax PublicPort"

  # Launch 3rd helper Virtax VM whose egress permits HOST_ADDR:30000-32767 (and denies all other egress)
  # so Phase A PublicPort traffic genuinely traverses handed_across -> vx-ingress -> backend VMs.
  local vm3_json vm3_id vm3_ip
  vm3_json="$(vx machine create "${disk_helper}" --name "ebpf-helper-$$" \
    --cpus 1 --memory 256MiB \
    --net "eth0=${created_net}" \
    --egress "eth0=allow ${stock_addr}/32 tcp 30000-32767" \
    --egress "eth0=deny 0.0.0.0/0" \
    --wait --json)"
  vm3_id="$(printf '%s' "${vm3_json}" | jq -r '.id')"
  created_machines+=("${vm3_id}")
  vm3_ip="$(printf '%s' "${vm3_json}" | jq -r '.. | objects | select(.address? != null and (.address | type) == "string") | .address' | head -n 1)"

  local tries=0
  until curl -fsS --max-time 1 "http://${vm3_ip}:8089/health" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 80 )) || die "Helper VM ${vm3_ip}:8089 never became healthy"
    sleep 0.1
  done

  # Attach passive read-only eBPF TCX observer (`Order::First`, returns TCX_NEXT)
  # across vx-ing, virtax-net0, and lo (for Phase B loopback proxy observation).
  local include_lo="${SLUICE_EBPF_INCLUDE_LOOPBACK:-1}"
  local attach_args=()
  if [[ "${include_lo}" == "1" ]]; then
    attach_args+=(--include-loopback)
  fi
  local attach_meta
  attach_meta="$(cmd_attach "${attach_args[@]}")"
  log "Attached read-only eBPF TCX observer: ${attach_meta}"

  # Phase A: Stock Virtax `Port.Point` (`vx port route`) cutover driven from 3rd helper VM.
  log "Phase A (Stock vx port route): PublicPort ${created_port} at ${stock_addr}:${stock_port} driven from helper VM ${vm3_id} (${vm3_ip})"
  local phase_a_max_dur=$(( CUTOVER_ROUNDS * 3 + 20 ))
  local snap_stock_before snap_stock_after
  snap_stock_before="$(cmd_read --port "${stock_port}" --port 8080)"

  curl -fsS -X POST "http://${vm3_ip}:8089/start" \
    -H 'Content-Type: application/json' \
    -d "$(jq -cn --arg url "http://${stock_addr}:${stock_port}/slow" --argjson dur "${phase_a_max_dur}" '{url: $url, duration_sec: $dur, workers: 8}')" >/dev/null

  # Assert >0 live HTTP 200 responses through stock PublicPort BEFORE the first Port.Point flip.
  local pre_flip_ok=0
  tries=0
  while (( tries < 80 )); do
    local st_json
    st_json="$(curl -fsS --max-time 2 "http://${vm3_ip}:8089/status" 2>/dev/null || echo '{}')"
    pre_flip_ok="$(printf '%s' "${st_json}" | jq -r '.ok // 0')"
    if (( pre_flip_ok > 0 )); then
      break
    fi
    tries=$((tries + 1))
    sleep 0.1
  done
  (( pre_flip_ok > 0 )) || die "Phase A helper VM received 0 HTTP 200 responses from stock PublicPort ${stock_addr}:${stock_port} before first Port.Point flip"
  log "Phase A pre-flip check passed: helper VM recorded ${pre_flip_ok} HTTP 200 responses via ${stock_addr}:${stock_port}"

  for (( i = 0; i < CUTOVER_ROUNDS; i++ )); do
    local target="${vm2_id}"
    if (( i % 2 == 1 )); then
      target="${vm1_id}"
    fi
    "${tmp_dir}/port-rpc" point "${created_port}" "${target}" 8080
    sleep 0.35
  done

  local stock_load_json
  stock_load_json="$(curl -fsS -X POST --max-time 15 "http://${vm3_ip}:8089/stop")"
  snap_stock_after="$(cmd_read --port "${stock_port}" --port 8080)"

  local stock_ebpf_pub stock_ebpf_app
  stock_ebpf_pub="$(diff_ebpf_port "${snap_stock_before}" "${snap_stock_after}" "${stock_port}")"
  stock_ebpf_app="$(diff_ebpf_port "${snap_stock_before}" "${snap_stock_after}" 8080)"

  # Phase B: Sluice Hitless cutover via real `sluiced` L7 proxy + DirectOverlay.
  local proxy_port=18090
  local api_port=19490
  "${SLUICED_BIN}" \
    --virtax-api "${VIRTAX_API}" \
    --api-listen "127.0.0.1:${api_port}" \
    --proxy-listen "127.0.0.1:${proxy_port}" \
    --db-path "${tmp_dir}/sluiced-ebpf.db" \
    --auto-promote-without-beacon \
    --allow-unauthenticated \
    >"${tmp_dir}/sluiced.log" 2>&1 &
  sluiced_pid=$!

  tries=0
  until curl -fsS --max-time 1 "http://127.0.0.1:${api_port}/v1/health" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 80 )) || die "sluiced did not become healthy on :${api_port}"
    sleep 0.1
  done

  "${SLUICE_CLI_BIN}" --api "http://127.0.0.1:${api_port}" up \
    --service "${sluice_svc_name}" \
    --app-port 8080 \
    --network "${created_net}" \
    --listen-port "${proxy_port}" \
    --protocol http1 >/dev/null

  "${SLUICE_CLI_BIN}" --api "http://127.0.0.1:${api_port}" deploy "${sluice_svc_name}" \
    --revision v1 --disk "${disk_v1}" --replicas 1 --cpus 1 --memory-mib 256 >/dev/null
  "${SLUICE_CLI_BIN}" --api "http://127.0.0.1:${api_port}" deploy "${sluice_svc_name}" \
    --revision v2 --disk "${disk_v2}" --replicas 1 --no-cutover --cpus 1 --memory-mib 256 >/dev/null

  # Track sluiced-created machines for guaranteed cleanup.
  while IFS= read -r mid; do
    [[ -n "${mid}" ]] && created_machines+=("${mid}")
  done < <(curl -fsS "http://127.0.0.1:${api_port}/v1/services/${sluice_svc_name}" | jq -r '.replicas[].id')

  # Wait for both Sluice-managed backend VMs to serve /health on overlay before starting Phase B.
  while IFS= read -r rip; do
    [[ -n "${rip}" ]] || continue
    tries=0
    until curl -fsS --max-time 1 "http://${rip}:8080/health" >/dev/null 2>&1; do
      tries=$((tries + 1))
      (( tries <= 120 )) || die "Sluice replica ${rip}:8080 never became healthy"
      sleep 0.15
    done
  done < <(curl -fsS "http://127.0.0.1:${api_port}/v1/services/${sluice_svc_name}" | jq -r '.replicas[].overlay_ip')

  log "Phase B (Sluice Hitless): running ${CUTOVER_ROUNDS} rolling cutovers via sluiced on 127.0.0.1:${proxy_port}"
  local phase_b_max_dur=$(( CUTOVER_ROUNDS * 3 + 20 ))
  local snap_sluice_before snap_sluice_after
  snap_sluice_before="$(cmd_read --port "${proxy_port}" --port 8080)"

  "${tmp_dir}/loadgen" -url "http://127.0.0.1:${proxy_port}/slow" -duration "${phase_b_max_dur}" -workers 8 > "${tmp_dir}/sluice-load.json" &
  sluice_load_pid=$!
  sleep 0.5

  for (( i = 0; i < CUTOVER_ROUNDS; i++ )); do
    local target_rev="v2"
    if (( i % 2 == 1 )); then
      target_rev="v1"
    fi
    "${SLUICE_CLI_BIN}" --api "http://127.0.0.1:${api_port}" cutover "${sluice_svc_name}" \
      --to "${target_rev}" --keep-old >/dev/null
    sleep 0.35
  done

  kill -TERM "${sluice_load_pid}" >/dev/null 2>&1 || true
  wait "${sluice_load_pid}" || true
  sluice_load_pid=""

  snap_sluice_after="$(cmd_read --port "${proxy_port}" --port 8080)"
  local sluice_load_json sluice_ebpf_proxy sluice_ebpf_app
  sluice_load_json="$(cat "${tmp_dir}/sluice-load.json")"
  sluice_ebpf_proxy="$(diff_ebpf_port "${snap_sluice_before}" "${snap_sluice_after}" "${proxy_port}")"
  sluice_ebpf_app="$(diff_ebpf_port "${snap_sluice_before}" "${snap_sluice_after}" 8080)"

  # Strictly attribute RST counts to observed service ports (never global_rst_delta).
  local stock_kernel_rst sluice_kernel_rst sluice_client_errs sluice_ok
  local sluice_proxy_tcp sluice_app_tcp passed
  stock_kernel_rst="$(jq -n --argjson pub "${stock_ebpf_pub}" --argjson app "${stock_ebpf_app}" \
    '($pub.rst_total // 0) + ($app.rst_total // 0)')"
  sluice_kernel_rst="$(jq -n --argjson prx "${sluice_ebpf_proxy}" --argjson app "${sluice_ebpf_app}" \
    '($app.rst_total // 0) + ($prx.rst_total // 0)')"
  sluice_client_errs="$(printf '%s' "${sluice_load_json}" | jq '.errors')"
  sluice_ok="$(printf '%s' "${sluice_load_json}" | jq '.ok')"
  sluice_proxy_tcp="$(printf '%s' "${sluice_ebpf_proxy}" | jq '.tcp_packets // 0')"
  sluice_app_tcp="$(printf '%s' "${sluice_ebpf_app}" | jq '.tcp_packets // 0')"

  local proxy_obs_ok=1
  if [[ "${include_lo}" == "1" ]] && (( sluice_proxy_tcp <= 0 )); then
    proxy_obs_ok=0
  fi

  passed="false"
  if (( pre_flip_ok > 0 && stock_kernel_rst > 0 && sluice_kernel_rst == 0 && sluice_client_errs == 0 && sluice_ok > 0 && sluice_app_tcp > 0 && proxy_obs_ok == 1 )); then
    passed="true"
  fi

  local out_file="${RESULTS_DIR}/ebpf-rst-proof.json"
  jq -n \
    --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg virtax_version "${VIRTAX_VERSION}" \
    --arg kernel "$(uname -r)" \
    --arg commit_sha "$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)" \
    --arg gha_run_id "${GITHUB_RUN_ID:-}" \
    --arg helper_vm_id "${vm3_id}" \
    --arg helper_vm_ip "${vm3_ip}" \
    --argjson cutover_rounds "${CUTOVER_ROUNDS}" \
    --argjson attach "${attach_meta}" \
    --argjson stock_port "${stock_port}" \
    --argjson pre_flip_ok "${pre_flip_ok}" \
    --argjson proxy_port "${proxy_port}" \
    --argjson stock_load "${stock_load_json}" \
    --argjson stock_ebpf_pub "${stock_ebpf_pub}" \
    --argjson stock_ebpf_app "${stock_ebpf_app}" \
    --argjson sluice_load "${sluice_load_json}" \
    --argjson sluice_ebpf_proxy "${sluice_ebpf_proxy}" \
    --argjson sluice_ebpf_app "${sluice_ebpf_app}" \
    --argjson stock_kernel_rst "${stock_kernel_rst}" \
    --argjson sluice_kernel_rst "${sluice_kernel_rst}" \
    --argjson passed "${passed}" \
    '{
      schema_version: "sluice.ebpf-rst.v1",
      provenance: "kvm_receipt",
      passed: $passed,
      generated_at_rfc3339: $generated_at,
      environment: (
        {
          virtax_version: $virtax_version,
          kernel_release: $kernel,
          commit_sha: $commit_sha
        } + (if ($gha_run_id | length) > 0 then { gha_run_id: $gha_run_id } else {} end)
      ),
      observer: ($attach + {
        datapath_notes: {
          "vx-ing": "Observes plain IPv4/TCP return frames for external callers after back_out (helper-VM 10.64.x.z traffic crosses vx-ing wrapped in Geneve UDP/6082).",
          "virtax-net-tun": "COLLECT_METADATA Geneve device observing unwrapped inner IPv4/TCP frames and helper-VM PublicPort RSTs (src=HOST_ADDR:stock_port / src=backend:8080) before from_other_hosts.",
          "virtax-net0": "Observes DirectOverlay host<->VM :8080 TCP frames and worker direct returns.",
          "lo": "Observes Phase B client<->sluiced loopback proxy :18090 TCP frames when attached."
        }
      }),
      cutover_rounds: $cutover_rounds,
      stock_port_route: {
        public_port: $stock_port,
        helper_vm_id: $helper_vm_id,
        helper_vm_ip: $helper_vm_ip,
        pre_flip_http_200: $pre_flip_ok,
        kernel_rst_frames: $stock_kernel_rst,
        ebpf_public_port_delta: $stock_ebpf_pub,
        ebpf_backend_8080_delta: $stock_ebpf_app,
        client_traffic: $stock_load
      },
      sluice_hitless: {
        proxy_port: $proxy_port,
        kernel_rst_frames: $sluice_kernel_rst,
        ebpf_proxy_port_delta: $sluice_ebpf_proxy,
        ebpf_backend_8080_delta: $sluice_ebpf_app,
        client_traffic: $sluice_load
      },
      comparison: {
        stock_kernel_rst_frames: $stock_kernel_rst,
        sluice_kernel_rst_frames: $sluice_kernel_rst,
        zero_kernel_rst_on_sluice: ($sluice_kernel_rst == 0)
      }
    }' > "${out_file}"

  # Verify zero operator secret leakage into ebpf-rst-proof.json.
  if grep -q -Ff <(printf '%s\n' "${VIRTAX_API_KEY}") "${out_file}"; then
    rm -f "${out_file}"
    die "VIRTAX_API_KEY leaked into ${out_file}"
  fi

  log "Wrote kernel eBPF TCP RST proof receipt to ${out_file} (passed=${passed}, pre_flip_ok=${pre_flip_ok}, stock_rst=${stock_kernel_rst}, sluice_rst=${sluice_kernel_rst})"
  cat "${out_file}"
  [[ "${passed}" == "true" ]] || die "Kernel eBPF RST proof failed criteria (pre_flip_ok=${pre_flip_ok}, stock_rst=${stock_kernel_rst}, sluice_rst=${sluice_kernel_rst}, sluice_errs=${sluice_client_errs})"
}

usage() {
  cat <<'EOF'
Usage: infra/ebpf/attach_rst_obs.sh <command> [options]

Commands:
  build                                                             Compile sluice_rst_obs.bpf.o and sluice-ebpf
  attach [--iface <dev> ...] [--ingress-only] [--include-loopback]  Attach read-only TCX observer at Order::First
  read   [--port <port> ...]                                        Read pinned per-CPU kernel RST/SYN/FIN counters as JSON
  detach [--pin-dir <dir>] [--run-dir <dir>]                        Detach TCX links and remove pins/runtime metadata
  proof                                                             Run live-KVM Stock vx port route vs. Sluice Hitless RST proof
EOF
}

main() {
  local cmd="${1:-}"
  shift || true
  case "${cmd}" in
    build)  cmd_build "$@" ;;
    attach) cmd_attach "$@" ;;
    read)   cmd_read "$@" ;;
    detach) cmd_detach "$@" ;;
    proof)  cmd_proof "$@" ;;
    -h|--help|"") usage ;;
    *) die "Unknown command: ${cmd}" ;;
  esac
}

main "$@"
