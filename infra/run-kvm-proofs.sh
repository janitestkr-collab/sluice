#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end 5-proof real-KVM runner for Sluice on stock Virtax v0.1.20 (Ubuntu 26.04).

set -euo pipefail

VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.20}"
REGISTRY_IMAGE="${REGISTRY_IMAGE:-registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373}"
POOL_SIZE="${POOL_SIZE:-64GiB}"
RESULTS_DIR="${RESULTS_DIR:-${PWD}/results}"
SLUICE_STATE_DIR="${SLUICE_STATE_DIR:-${PWD}/.virtax-state-work}"
BENCH_BIN="${BENCH_BIN:-${PWD}/target/release/sluice-bench}"
SLUICED_BIN="${SLUICED_BIN:-${PWD}/target/release/sluiced}"
SLUICE_CLI_BIN="${SLUICE_CLI_BIN:-${PWD}/target/release/sluice}"
BENCH_SUITES="${BENCH_SUITES:-all}"
BENCH_CUTOVERS="${BENCH_CUTOVERS:-50}"
BENCH_SERVICE="${BENCH_SERVICE:-payments-grpc}"
SKIP_VIRTAX_UP="${SKIP_VIRTAX_UP:-0}"

log() {
  printf '[kvm-proofs] %s\n' "$*" >&2
}

die() {
  printf '[kvm-proofs] ERROR: %s\n' "$*" >&2
  exit 1
}

require_prereqs() {
  [[ "$(uname -s)" == "Linux" ]] || die "KVM proof runner requires Linux"
  [[ -e /dev/kvm ]] || die "/dev/kvm not present on runner"
  [[ -x "${BENCH_BIN}" ]] || die "Missing sluice-bench binary at ${BENCH_BIN}"
  [[ -x "${SLUICED_BIN}" ]] || die "Missing sluiced binary at ${SLUICED_BIN}"
  [[ -x "${SLUICE_CLI_BIN}" ]] || die "Missing sluice CLI binary at ${SLUICE_CLI_BIN}"
  for bin in docker jq sha256sum curl; do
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
      "${REGISTRY_IMAGE}" >/dev/null
  fi

  local tries=0
  until curl -fsS "http://127.0.0.1:5000/v2/" >/dev/null 2>&1; do
    tries=$((tries + 1))
    (( tries <= 30 )) || die "Local registry:2 did not become ready on 127.0.0.1:5000"
    sleep 0.5
  done
  SLUICE_REGISTRY="${BRIDGE_IP}:5000"
  log "Local registry:2 ready at ${SLUICE_REGISTRY}"
}

build_and_push_musl_image() {
  local name="$1"
  local dockerfile="$2"
  local local_tag="127.0.0.1:5000/${name}:v1"

  log "Building static musl OCI image ${name} (--provenance=false)"
  local build_log
  build_log="$(mktemp)"
  if ! docker build --provenance=false --progress=plain -f "${dockerfile}" -t "${local_tag}" . >"${build_log}" 2>&1; then
    cat "${build_log}" >&2
    rm -f "${build_log}"
    die "docker build failed for ${name} (${dockerfile})"
  fi
  rm -f "${build_log}"
  docker push "${local_tag}" >/dev/null 2>&1

  local digest
  digest="$(docker inspect --format='{{index .RepoDigests 0}}' "${local_tag}" | awk -F'@' '{print $2}')"
  [[ -n "${digest}" ]] || die "Failed to resolve pushed digest for ${local_tag}"
  printf '%s/%s@%s' "${SLUICE_REGISTRY}" "${name}" "${digest}"
}

bootstrap_cluster_with_services() {
  mkdir -p "${SLUICE_STATE_DIR}"
  chmod 700 "${SLUICE_STATE_DIR}"

  local extra_toml="${SLUICE_STATE_DIR}/extra-services.toml"
  (
    umask 077
    cat > "${extra_toml}" <<EOF
[[cluster.host_services]]
name = "sluice-hostd"
at = "10.64.255.205"
image = "${SLUICE_HOSTD_IMAGE}"
command = ["/sluice-hostd"]
config = { port = 7490, uds_beacon_path = "/run/sluice/beacons.sock", guest_service_name = "sluice-guestd" }

[[cluster.guest_services]]
name = "sluice-guestd"
image = "${SLUICE_GUESTD_IMAGE}"
command = ["/sluice-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
EOF
  )
  chmod 600 "${extra_toml}"

  if [[ "${SKIP_VIRTAX_UP}" != "1" ]]; then
    chmod +x infra/virtax-up.sh
    VIRTAX_VERSION="${VIRTAX_VERSION}" \
      POOL_SIZE="${POOL_SIZE}" \
      SLUICE_STATE_DIR="${SLUICE_STATE_DIR}" \
      EXTRA_CLUSTER_TOML="${extra_toml}" \
      ./infra/virtax-up.sh
  fi

  local sluice_env="${SLUICE_STATE_DIR}/.sluice-env"
  [[ -f "${sluice_env}" ]] || die "Missing ${sluice_env} after infra/virtax-up.sh"

  # shellcheck disable=SC1090
  source "${sluice_env}"

  # Fail fast if virtax-worker does not unpack and start sluice-hostd within 45s.
  local tries=0
  until curl -fsS --max-time 1 "http://10.64.255.205:7490/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if (( tries >= 90 )); then
      log "sluice-hostd unhealthy after 45s; dumping host service log"
      sudo tail -n 120 /var/lib/virtax/services/host/sluice-hostd/log >&2 2>/dev/null || true
      sudo journalctl --no-pager -n 60 -u virtax-worker >&2 2>/dev/null || true
      die "sluice-hostd did not become healthy on http://10.64.255.205:7490/healthz within 45s"
    fi
    sleep 0.5
  done
  log "sluice-hostd healthy on http://10.64.255.205:7490/healthz (pure SO_PEERCRED UDS mode)"
}

run_bench_kvm() {
  mkdir -p "${RESULTS_DIR}"
  rm -f "${RESULTS_DIR}"/proof-p[1-5].json "${RESULTS_DIR}/receipt-bundle.json" "${RESULTS_DIR}/SHA256SUMS"

  local bench_env="${SLUICE_STATE_DIR}/.bench-env"
  (
    umask 077
    {
      cat "${SLUICE_STATE_DIR}/.sluice-env"
      printf 'export SLUICE_DEMO_IMAGE=%q\n' "${SLUICE_DEMO_IMAGE}"
      printf 'export SLUICE_GUESTD_IMAGE=%q\n' "${SLUICE_GUESTD_IMAGE}"
      printf 'export SLUICE_HOSTD_IMAGE=%q\n' "${SLUICE_HOSTD_IMAGE}"
      printf 'export SLUICE_SLUICED_BIN=%q\n' "${SLUICED_BIN}"
      printf 'export SLUICE_CLI_BIN=%q\n' "${SLUICE_CLI_BIN}"
      printf 'export SLUICE_BEACON_UDS=%q\n' "/run/sluice/beacons.sock"
      printf 'export SLUICE_HOSTD_URL=%q\n' "http://10.64.255.205:7490"
      if [[ -n "${GITHUB_SHA:-}" ]]; then
        printf 'export GITHUB_SHA=%q\n' "${GITHUB_SHA}"
      fi
      if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
        printf 'export GITHUB_RUN_ID=%q\n' "${GITHUB_RUN_ID}"
      fi
    } > "${bench_env}"
  )
  chmod 600 "${bench_env}"

  log "Executing sluice-bench --mode kvm (suites=${BENCH_SUITES}, cutovers=${BENCH_CUTOVERS})"
  # Source credentials inside the sudo subshell so secrets never appear in sudo's journalctl argv log.
  sudo bash -c 'set -euo pipefail; source "$1"; shift; exec "$@"' _ \
    "${bench_env}" \
    "${BENCH_BIN}" \
    --mode kvm \
    --out "${RESULTS_DIR}" \
    --suites "${BENCH_SUITES}" \
    --cutovers "${BENCH_CUTOVERS}" \
    --service "${BENCH_SERVICE}" \
    --virtax-version "${VIRTAX_VERSION}"

  sudo chown -R "$(id -u):$(id -g)" "${RESULTS_DIR}"
}

verify_receipts_and_secret_hygiene() {
  log "Verifying canonical proof receipts and SHA256SUMS"
  [[ -f "${RESULTS_DIR}/receipt-bundle.json" ]] || die "Missing ${RESULTS_DIR}/receipt-bundle.json"
  [[ -f "${RESULTS_DIR}/SHA256SUMS" ]] || die "Missing ${RESULTS_DIR}/SHA256SUMS"

  if [[ "${BENCH_SUITES}" == "all" ]]; then
    for idx in 1 2 3 4 5; do
      local f="${RESULTS_DIR}/proof-p${idx}.json"
      [[ -f "${f}" ]] || die "Missing canonical proof receipt: ${f}"
      local schema passed
      schema="$(jq -r '.schema_version' "${f}")"
      passed="$(jq -r '.passed' "${f}")"
      [[ "${schema}" == "sluice.proof.v1" ]] || die "${f}: unexpected schema_version=${schema}"
      [[ "${passed}" == "true" ]] || die "${f}: proof suite did not pass"
    done
  fi

  local bundle_prov
  bundle_prov="$(jq -r '.provenance' "${RESULTS_DIR}/receipt-bundle.json")"
  [[ "${bundle_prov}" == "kvm_receipt" ]] || die "Expected provenance=kvm_receipt, got ${bundle_prov}"

  (
    cd "${RESULTS_DIR}"
    sha256sum -c SHA256SUMS
  )

  log "Checking systemd journal and results/ for zero secret leakage"
  if sudo journalctl --no-pager | grep -Ff <(printf '%s\n' "${VIRTAX_API_KEY}") >/dev/null; then
    die "VIRTAX_API_KEY leaked into systemd journal"
  fi
  if grep -Rq -Ff <(printf '%s\n' "${VIRTAX_API_KEY}") "${RESULTS_DIR}"; then
    die "VIRTAX_API_KEY leaked into ${RESULTS_DIR}"
  fi
  if [[ -n "${SLUICE_BEACON_SECRET:-}" ]]; then
    if sudo journalctl --no-pager | grep -Ff <(printf '%s\n' "${SLUICE_BEACON_SECRET}") >/dev/null; then
      die "SLUICE_BEACON_SECRET leaked into systemd journal"
    fi
    if grep -Rq -Ff <(printf '%s\n' "${SLUICE_BEACON_SECRET}") "${RESULTS_DIR}"; then
      die "SLUICE_BEACON_SECRET leaked into ${RESULTS_DIR}"
    fi
  fi

  log "All KVM proofs verified with 0 secret leaks and valid SHA256SUMS"
}

main() {
  require_prereqs
  ensure_local_registry
  SLUICE_DEMO_IMAGE="$(build_and_push_musl_image sluice-demo-app infra/docker/Dockerfile.demo-app)"
  SLUICE_GUESTD_IMAGE="$(build_and_push_musl_image sluice-guestd infra/docker/Dockerfile.guestd)"
  SLUICE_HOSTD_IMAGE="$(build_and_push_musl_image sluice-hostd infra/docker/Dockerfile.hostd)"
  log "Pushed images: demo=${SLUICE_DEMO_IMAGE}, guestd=${SLUICE_GUESTD_IMAGE}, hostd=${SLUICE_HOSTD_IMAGE}"
  bootstrap_cluster_with_services
  run_bench_kvm
  verify_receipts_and_secret_hygiene
}

main "$@"
