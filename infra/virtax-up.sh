#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Idempotent zero-cost real-KVM bootstrap for stock boxd-sh/virtax v0.1.20 on Ubuntu 26.04.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.20}"
VIRTAX_RELEASE_URL="${VIRTAX_RELEASE_URL:-https://storage.googleapis.com/virtax-releases}"
VIRTAX_RELEASE_BASE="${VIRTAX_RELEASE_URL}/releases/${VIRTAX_VERSION}"
REGISTRY_IMAGE="${REGISTRY_IMAGE:-registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373}"
POOL_SIZE="${POOL_SIZE:-64GiB}"
SLUICE_STATE_DIR="${SLUICE_STATE_DIR:-${PWD}/.virtax-state-work}"
SLUICE_CACHE_DIR="${SLUICE_CACHE_DIR:-${HOME}/.cache/sluice-virtax/${VIRTAX_VERSION}}"
EXTRA_CLUSTER_TOML="${EXTRA_CLUSTER_TOML:-}"

log() {
  printf '[virtax-up] %s\n' "$*"
}

die() {
  printf '[virtax-up] ERROR: %s\n' "$*" >&2
  exit 1
}

require_linux_kvm() {
  [[ "$(uname -s)" == "Linux" ]] || die "Virtax KVM bootstrap requires Linux"
  [[ "$(uname -m)" == "x86_64" ]] || die "Expected x86_64 host, found $(uname -m)"
  [[ -e /dev/kvm ]] || die "/dev/kvm not present; runner lacks nested KVM"

  local kver major minor
  kver="$(uname -r)"
  major="$(printf '%s' "${kver}" | cut -d. -f1)"
  minor="$(printf '%s' "${kver}" | cut -d. -f2)"
  if (( major < 6 || (major == 6 && minor < 17) )); then
    die "virtax_host requires Linux >= 6.17 (found ${kver})"
  fi
  log "Host kernel ${kver}, /dev/kvm verified"
}

ensure_kernel_modules() {
  sudo modprobe vhost_net 2>/dev/null || true
  sudo modprobe dummy 2>/dev/null || true
  [[ -c /dev/vhost-net ]] || die "/dev/vhost-net missing after modprobe vhost_net"
  if ! lsmod | grep -q '^dummy '; then
    sudo modprobe dummy || die "failed to load dummy kernel module"
  fi
  log "Kernel prerequisites verified: /dev/vhost-net + dummy"
}

ensure_packages() {
  local missing=()
  for bin in jq curl ssh iptables docker sha256sum; do
    if ! command -v "${bin}" >/dev/null 2>&1; then
      missing+=("${bin}")
    fi
  done
  if ! command -v sshd >/dev/null 2>&1 && [[ ! -x /usr/sbin/sshd ]]; then
    missing+=("openssh-server")
  fi
  if (( ${#missing[@]} > 0 )); then
    log "Installing missing prerequisites: ${missing[*]}"
    sudo apt-get update -qq
    sudo apt-get install -y -qq jq curl openssh-server iptables ca-certificates
  fi
}

detect_host_network() {
  local route_info
  route_info="$(ip -4 -json route get 1.1.1.1 | jq -r '.[0] | "\(.dev) \(.prefsrc)"')"
  HOST_IFACE="$(printf '%s' "${route_info}" | awk '{print $1}')"
  HOST_ADDR="$(printf '%s' "${route_info}" | awk '{print $2}')"
  [[ -n "${HOST_IFACE}" && -n "${HOST_ADDR}" ]] || die "Could not determine host interface/IPv4"
  log "Detected primary interface ${HOST_IFACE} (${HOST_ADDR})"
}

configure_self_ssh() {
  mkdir -p "${HOME}/.ssh"
  chmod 700 "${HOME}/.ssh"
  chmod go-w "${HOME}" || true

  if [[ ! -f "${HOME}/.ssh/id_ed25519" ]]; then
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519"
  fi

  local pubkey
  pubkey="$(cat "${HOME}/.ssh/id_ed25519.pub")"
  touch "${HOME}/.ssh/authorized_keys"
  chmod 600 "${HOME}/.ssh/authorized_keys"
  if ! grep -qxF "${pubkey}" "${HOME}/.ssh/authorized_keys"; then
    printf '%s\n' "${pubkey}" >> "${HOME}/.ssh/authorized_keys"
  fi

  sudo systemctl start ssh 2>/dev/null || sudo systemctl start sshd

  touch "${HOME}/.ssh/known_hosts"
  chmod 644 "${HOME}/.ssh/known_hosts"
  if ! ssh-keygen -F "${HOST_ADDR}" >/dev/null 2>&1; then
    ssh-keyscan -H "${HOST_ADDR}" >> "${HOME}/.ssh/known_hosts" 2>/dev/null || true
  fi

  # Disable SSH ControlMaster globally for this host so virtax-install tunnels never wedge.
  touch "${HOME}/.ssh/config"
  chmod 600 "${HOME}/.ssh/config"
  if ! grep -qF "# sluice-virtax-host ${HOST_ADDR}" "${HOME}/.ssh/config"; then
    cat >> "${HOME}/.ssh/config" <<EOF

# sluice-virtax-host ${HOST_ADDR}
Host ${HOST_ADDR}
  ControlMaster no
  ControlPath none
  StrictHostKeyChecking accept-new
EOF
  fi

  ssh -o BatchMode=yes \
      -o ControlMaster=no \
      -o ControlPath=none \
      -o StrictHostKeyChecking=accept-new \
      "${USER}@${HOST_ADDR}" 'sudo -n true' \
    || die "Self-SSH passwordless sudo preflight failed for ${USER}@${HOST_ADDR}"
  log "Self-SSH verified (${USER}@${HOST_ADDR}, ControlMaster=no)"
}

configure_host_networking() {
  cat <<'EOF' | sudo tee /etc/sysctl.d/99-virtax-rp-filter.conf >/dev/null
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
EOF
  sudo sysctl -qp /etc/sysctl.d/99-virtax-rp-filter.conf

  if ! sudo iptables -C FORWARD -s 10.64.0.0/10 -j ACCEPT 2>/dev/null; then
    sudo iptables -I FORWARD -s 10.64.0.0/10 -j ACCEPT
  fi
  if ! sudo iptables -C FORWARD -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
    sudo iptables -I FORWARD -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  fi
  if sudo iptables -nL DOCKER-USER >/dev/null 2>&1; then
    if ! sudo iptables -C DOCKER-USER -s 10.64.0.0/10 -j ACCEPT 2>/dev/null; then
      sudo iptables -I DOCKER-USER 1 -s 10.64.0.0/10 -j ACCEPT
    fi
    if ! sudo iptables -C DOCKER-USER -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
      sudo iptables -I DOCKER-USER 1 -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    fi
  fi
  log "Host networking configured: rp_filter=2 + iptables FORWARD/DOCKER-USER ACCEPT for 10.64.0.0/10"
}

install_pinned_virtax_binaries() {
  mkdir -p "${SLUICE_CACHE_DIR}"

  local pinned_sums="${SCRIPT_DIR}/virtax-${VIRTAX_VERSION}.sha256"
  [[ -f "${pinned_sums}" ]] || die "Missing pinned in-repo checksum manifest: ${pinned_sums}"

  local install_bin="${SLUICE_CACHE_DIR}/virtax-install-linux-x86_64"
  local vx_tar="${SLUICE_CACHE_DIR}/vx-linux-x86_64.tar.gz"

  if [[ ! -f "${install_bin}" ]]; then
    curl -fsSL "${VIRTAX_RELEASE_BASE}/virtax-install-linux-x86_64" -o "${install_bin}"
  fi
  if [[ ! -f "${vx_tar}" ]]; then
    curl -fsSL "${VIRTAX_RELEASE_BASE}/vx-linux-x86_64.tar.gz" -o "${vx_tar}"
  fi

  (
    cd "${SLUICE_CACHE_DIR}"
    matched="$(awk '$2 ~ /^(\*|\.\/)?(virtax-install-linux-x86_64|vx-linux-x86_64\.tar\.gz)$/' "${pinned_sums}")"
    count="$(printf '%s\n' "${matched}" | grep -c . || true)"
    [[ "${count}" -eq 2 ]] || die "Expected 2 checksum entries in ${pinned_sums}, found ${count}"
    printf '%s\n' "${matched}" | sha256sum -c -
  ) || die "Pinned SHA-256 verification failed for Virtax v${VIRTAX_VERSION} against ${pinned_sums}"

  sudo install -m 0755 "${install_bin}" /usr/local/bin/virtax-install
  local tmp_vx
  tmp_vx="$(mktemp -d)"
  tar -xzf "${vx_tar}" -C "${tmp_vx}"
  local vx_extracted
  vx_extracted="$(find "${tmp_vx}" -maxdepth 3 -type f -name vx | head -n 1)"
  [[ -n "${vx_extracted}" ]] || die "vx binary not found inside vx-linux-x86_64.tar.gz"
  sudo install -m 0755 "${vx_extracted}" /usr/local/bin/vx
  rm -rf "${tmp_vx}"

  log "Installed verified Virtax v${VIRTAX_VERSION}: $(vx version 2>/dev/null | head -n 1 || true)"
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
  log "Local OCI registry ready at ${BRIDGE_IP}:5000 (and 127.0.0.1:5000)"
}

write_cluster_toml_and_up() {
  mkdir -p "${SLUICE_STATE_DIR}"
  chmod 700 "${SLUICE_STATE_DIR}"
  CLUSTER_TOML="${SLUICE_STATE_DIR}/cluster.toml"

  (
    umask 077
    cat > "${CLUSTER_TOML}" <<EOF
[release]
url = "${VIRTAX_RELEASE_URL}"
version = "${VIRTAX_VERSION}"

[cluster]
ssh = "${USER}@${HOST_ADDR}"
at = "${HOST_ADDR}"
name_servers = ["1.1.1.1", "8.8.8.8"]

[[cluster.ranges]]
name = "ports"
use = "ports"
blocks = ["${HOST_ADDR}/32"]
only = [{ from = 30000, to = 32767 }]

[[cluster.ranges]]
name = "hosts"
use = "hosts"
blocks = ["${HOST_ADDR}/32"]

[cluster.worker]
outside = "${HOST_IFACE}"

[[control]]
name = "ctl-0"

[[worker]]
name = "worker-0"

[worker.storage.pools.local]
file = "/var/lib/virtax/pool.img"
size = "${POOL_SIZE}"

[[ingress]]
name = "ingress-0"
addresses = ["${HOST_ADDR}"]
EOF

    if [[ -n "${EXTRA_CLUSTER_TOML}" ]]; then
      [[ -f "${EXTRA_CLUSTER_TOML}" ]] || die "EXTRA_CLUSTER_TOML not found: ${EXTRA_CLUSTER_TOML}"
      if grep -q 'BEGIN CERTIFICATE' "${EXTRA_CLUSTER_TOML}"; then
        die "EXTRA_CLUSTER_TOML contains raw PEM headers; base64-encode certs to avoid virtax-install PEM scanner conflict"
      fi
      printf '\n' >> "${CLUSTER_TOML}"
      cat "${EXTRA_CLUSTER_TOML}" >> "${CLUSTER_TOML}"
    fi
  )
  chmod 600 "${CLUSTER_TOML}"

  log "Running virtax-install up ${CLUSTER_TOML} (POOL_SIZE=${POOL_SIZE})"
  (
    cd "${SLUICE_STATE_DIR}"
    virtax-install up "${CLUSTER_TOML}"
  )
}

export_and_mask_credentials() {
  local key_file="${SLUICE_STATE_DIR}/.virtax-state/api-key"
  [[ -f "${key_file}" ]] || die "Operator API key file missing at ${key_file}"

  local api_key
  api_key="$(tr -d '\r\n' < "${key_file}")"
  [[ -n "${api_key}" ]] || die "Operator API key file is empty"

  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::add-mask::${api_key}"
  fi

  export VIRTAX_API="${HOST_ADDR}"
  export VIRTAX_API_KEY="${api_key}"

  # Write private 0600 env file outside results/ for downstream shell steps.
  local env_file="${SLUICE_STATE_DIR}/.sluice-env"
  umask 077
  {
    printf 'export VIRTAX_API=%q\n' "${HOST_ADDR}"
    printf 'export VIRTAX_API_KEY=%q\n' "${api_key}"
    printf 'export SLUICE_HOST_ADDR=%q\n' "${HOST_ADDR}"
    printf 'export SLUICE_HOST_IFACE=%q\n' "${HOST_IFACE}"
    printf 'export SLUICE_REGISTRY=%q\n' "${BRIDGE_IP}:5000"
    printf 'export SLUICE_STATE_DIR=%q\n' "${SLUICE_STATE_DIR}"
  } > "${env_file}"
  chmod 600 "${env_file}"

  if [[ -n "${GITHUB_ENV:-}" ]]; then
    {
      printf 'VIRTAX_API=%s\n' "${HOST_ADDR}"
      printf 'VIRTAX_API_KEY=%s\n' "${api_key}"
      printf 'SLUICE_HOST_ADDR=%s\n' "${HOST_ADDR}"
      printf 'SLUICE_HOST_IFACE=%s\n' "${HOST_IFACE}"
      printf 'SLUICE_REGISTRY=%s\n' "${BRIDGE_IP}:5000"
      printf 'SLUICE_STATE_DIR=%s\n' "${SLUICE_STATE_DIR}"
    } >> "${GITHUB_ENV}"
  fi

  # Register dummy private credential for local Docker bridge registry (idempotent).
  local existing_cred
  existing_cred="$(vx registry-credential list --json | jq -r --arg reg "${BRIDGE_IP}:5000" '.credentials[]? | select(.registry == $reg) | .id' | head -n 1)"
  if [[ -z "${existing_cred}" ]]; then
    existing_cred="$(printf 'none\n' | vx registry-credential create "${BRIDGE_IP}:5000" --username none --password-stdin --json | jq -r '.id')"
    log "Created local registry credential ${existing_cred} for ${BRIDGE_IP}:5000"
  else
    log "Reusing local registry credential ${existing_cred} for ${BRIDGE_IP}:5000"
  fi

  printf 'export SLUICE_REGISTRY_CRED=%q\n' "${existing_cred}" >> "${env_file}"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    printf 'SLUICE_REGISTRY_CRED=%s\n' "${existing_cred}" >> "${GITHUB_ENV}"
  fi

  # Confirm control plane API connectivity (portless :7400).
  vx cluster version --json | jq -c '{build, rules}'
  vx node list --json | jq -c '{leader, controls: (.controls | length), members: (.members | length)}'
}

main() {
  require_linux_kvm
  ensure_packages
  ensure_kernel_modules
  detect_host_network
  configure_self_ssh
  configure_host_networking
  install_pinned_virtax_binaries
  ensure_local_registry
  write_cluster_toml_and_up
  export_and_mask_credentials
  log "Virtax v${VIRTAX_VERSION} cluster ready at portless API ${HOST_ADDR}:7400"
}

main "$@"
