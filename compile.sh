#!/usr/bin/env bash
# Build BMC (system libbpf), kfunc/kflex baselines, aegean plugins, and Memcached-SR.
# Usage (from project/bmc-cache):
#   ./compile.sh            # build bmc, kfunc, aegean, and memcached
#   ./compile.sh bmc        # build only BMC
#   ./compile.sh kfunc      # build only eBPF+kfunc baseline
#   ./compile.sh kflex      # build only arena UDP GET/SET baseline
#   ./compile.sh aegean     # build only aegean-udp
#   ./compile.sh memcached  # build only Memcached-SR
#   ./compile.sh clean
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BMC_DIR="${SCRIPT_DIR}/ebpf"
KFUNC_DIR="${SCRIPT_DIR}/kfunc"
KFLEX_DIR="${SCRIPT_DIR}/kflex"
AEGEAN_UDP_DIR="${SCRIPT_DIR}/aegean-udp"
MC_DIR="${SCRIPT_DIR}/vanilla/memcached-sr"
target="${1:-all}"

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[compile] Missing '${cmd}'. Run 'sudo ../../scripts/setup.sh' first." >&2
    exit 1
  fi
}

require_pkg() {
  local pkg="$1"
  if ! pkg-config --exists "${pkg}" 2>/dev/null; then
    echo "[compile] Missing pkg-config package '${pkg}'. Run 'sudo ../../scripts/setup.sh' first." >&2
    exit 1
  fi
}

build_bmc() {
  require_cmd clang
  require_cmd gcc
  require_cmd make
  require_cmd pkg-config
  require_pkg libbpf

  echo "[compile] Building BMC in ${BMC_DIR} with system libbpf ..."
  make -C "${BMC_DIR}" all
  echo "[compile] Built: ${BMC_DIR}/bmc and ${BMC_DIR}/bmc_kern.o"
}

build_kfunc() {
  require_cmd clang
  require_cmd gcc
  require_cmd make
  require_cmd pkg-config
  require_pkg libbpf
  if [[ ! -d "/lib/modules/$(uname -r)/build" ]]; then
    echo "[compile] Missing kernel build dir for $(uname -r)." >&2
    exit 1
  fi

  echo "[compile] Building kfunc baseline in ${KFUNC_DIR} with system libbpf ..."
  make -C "${KFUNC_DIR}" all
  echo "[compile] Built: ${KFUNC_DIR}/build/kmod/bmc_kfunc.ko and ${KFUNC_DIR}/build/bpf/bmc_kfunc_user"
}

build_kflex() {
  require_cmd clang
  require_cmd gcc
  require_cmd make
  require_cmd bpftool
  require_cmd pkg-config
  require_pkg libbpf

  echo "[compile] Building arena UDP GET/SET baseline in ${KFLEX_DIR} ..."
  make -C "${KFLEX_DIR}" all
  echo "[compile] Built: ${KFLEX_DIR}/build/bmc_arena.bpf.o and ${KFLEX_DIR}/build/bmc_arena_user"
}

build_aegean() {
  require_cmd gcc
  require_cmd make
  if [[ ! -d "/lib/modules/$(uname -r)/build" ]]; then
    echo "[compile] Missing kernel build dir for $(uname -r)." >&2
    exit 1
  fi

  echo "[compile] Building aegean UDP plugin in ${AEGEAN_UDP_DIR} ..."
  make -C "${AEGEAN_UDP_DIR}" all
  echo "[compile] Built: ${AEGEAN_UDP_DIR}/build/ext_bmc.ko"
}

build_memcached() {
  require_cmd gcc
  require_cmd make
  require_cmd automake
  require_cmd autoconf
  require_cmd perl
  require_cmd pkg-config
  require_pkg libevent

  echo "[compile] Building Memcached-SR in ${MC_DIR} ..."
  (
    cd "${MC_DIR}"
    if [[ ! -x ./configure ]]; then
      ./autogen.sh
    fi
    # GCC 10+ defaults to -fno-common; memcached-sr still uses tentative globals.
    mc_cflags="${CFLAGS:--O2 -fcommon -DREUSEPORT_OPT=1 -Wno-deprecated-declarations -Wno-error}"
    if [[ ! -f Makefile ]] || ! grep -q -- '-fcommon' Makefile; then
      CFLAGS="${mc_cflags}" ./configure
      make clean >/dev/null || true
    fi
    make -j"$(nproc)" memcached
  )
  echo "[compile] Built: ${MC_DIR}/memcached"
}

clean_all() {
  echo "[compile] Cleaning BMC ..."
  make -C "${BMC_DIR}" clean
  echo "[compile] Cleaning kfunc ..."
  make -C "${KFUNC_DIR}" clean
  echo "[compile] Cleaning kflex ..."
  make -C "${KFLEX_DIR}" clean
  echo "[compile] Cleaning aegean plugins ..."
  make -C "${AEGEAN_UDP_DIR}" clean
  if [[ -f "${MC_DIR}/Makefile" ]]; then
    echo "[compile] Cleaning Memcached-SR ..."
    make -C "${MC_DIR}" clean || true
  fi
}

case "${target}" in
  all)
    build_bmc
    build_kfunc
    build_kflex
    build_aegean
    build_memcached
    echo "[compile] All done."
    ;;
  bmc)
    build_bmc
    ;;
  kfunc)
    build_kfunc
    ;;
  kflex)
    build_kflex
    ;;
  aegean|aegean-udp)
    build_aegean
    ;;
  memcached|memcached-sr)
    build_memcached
    ;;
  clean)
    clean_all
    ;;
  -h|--help|help)
    sed -n '2,9p' "$0" | sed 's/^# \?//'
    ;;
  *)
    echo "Usage: $0 [all|bmc|kfunc|kflex|aegean|memcached|clean]" >&2
    exit 1
    ;;
esac
