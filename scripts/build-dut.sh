#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# Build an odhcp6c device-under-test (the OpenWrt DHCPv6/RA *client*).
#
# Usage: build-dut.sh <variant> [<prefix>]
#
# Variants:
#   master      upstream odhcp6c master (ODHCP6C_MASTER_REF to pin), CMake
#               with -DUBUS=OFF (the client learns its interface from argv and
#               talks to the kernel directly; it needs no ubusd and no netifd),
#               OpenWrt-style hardening, no patches.
#   master-asan the same with AddressSanitizer + UndefinedBehaviorSanitizer.
#   master-fixes master + dut/master-fixes/patches, also sanitized.
#
# Dependency chain (built from pinned commits into a private prefix):
#   json-c + libubox. odhcp6c links libubox (md5/blobmsg helpers) and the
#   system resolv library (dn_expand/dn_comp). ubus is intentionally not built:
#   the suite drives odhcp6c through its state-script callback (-s), not ubus.
#
# Default prefix: build-dut/dut-prefix/<variant> (user-writable, no sudo/opt).

set -euo pipefail

TS_TOPDIR="${TS_TOPDIR:-$(cd "$(dirname "$0")/.." && pwd -P)}"
VARIANT="${1:?usage: $0 <master|master-asan|master-fixes> [prefix]}"
CACHE="${TS_TOPDIR}/build-dut"
PREFIX="${2:-${CACHE}/dut-prefix/${VARIANT}}"
JOBS="${JOBS:-2}"
DEPS="${CACHE}/deps"   # shared lib prefix for json-c/libubox

# --- pins --------------------------------------------------------------------
ODHCP6C_URL="https://git.openwrt.org/project/odhcp6c.git"
ODHCP6C_REF="10a52220aec9d45803518d8cc4d63e552484ed61"   # master @ 2026-06-27
LIBUBOX_URL="https://git.openwrt.org/project/libubox.git"
LIBUBOX_REF="49056d178f42da98048a5d4c23f83a6f6bc6dd80"
JSONC_VER="0.18"
JSONC_SHA256="602cdefc1d2aab8318fc0814b7ce7d59e72514d4276ca3eff92f35f86cf1c160"

HARD_CFLAGS="-Os -pipe -fPIE -fstack-protector -D_FORTIFY_SOURCE=1"
HARD_LDFLAGS="-pie -Wl,-z,now -Wl,-z,relro"

log() { echo "build-dut[${VARIANT}]: $*"; }

git_at() {
    local url="$1" ref="$2" dir="$3"
    if [ ! -d "${dir}/.git" ]; then git clone -q "${url}" "${dir}"; fi
    git -C "${dir}" checkout -q "${ref}" 2>/dev/null || {
        git -C "${dir}" fetch -q origin "${ref}" 2>/dev/null || git -C "${dir}" fetch -q origin
        git -C "${dir}" checkout -q "${ref}"; }
}

cmake_into() {  # <srcdir> [extra cmake args...]
    local src="$1"; shift
    rm -rf "${src}/_build"
    cmake -S "${src}" -B "${src}/_build" \
        -DCMAKE_INSTALL_PREFIX="${DEPS}" -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="${DEPS}" \
        -DCMAKE_C_FLAGS="-I${DEPS}/include" \
        -DCMAKE_EXE_LINKER_FLAGS="-L${DEPS}/lib -Wl,-rpath,${DEPS}/lib" \
        -DCMAKE_SHARED_LINKER_FLAGS="-L${DEPS}/lib -Wl,-rpath,${DEPS}/lib" \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 "$@" >/dev/null
    make -s -C "${src}/_build" -j"${JOBS}" install >/dev/null
}

build_deps() {
    [ -f "${DEPS}/lib/libubox.so" ] && return 0
    mkdir -p "${CACHE}"
    export PKG_CONFIG_PATH="${DEPS}/lib/pkgconfig"

    log "building json-c ${JSONC_VER}"
    local jt="${CACHE}/json-c-${JSONC_VER}-nodoc.tar.gz"
    [ -f "${jt}" ] || { curl -fsSL -o "${jt}.part" \
        "https://s3.amazonaws.com/json-c_releases/releases/json-c-${JSONC_VER}-nodoc.tar.gz"; mv "${jt}.part" "${jt}"; }
    echo "${JSONC_SHA256}  ${jt}" | sha256sum -c --quiet -
    rm -rf "${CACHE}/json-c"; mkdir -p "${CACHE}/json-c"
    tar -xzf "${jt}" -C "${CACHE}/json-c" --strip-components=1
    cmake_into "${CACHE}/json-c" -DBUILD_TESTING=OFF -DDISABLE_WERROR=ON

    log "building libubox"; git_at "${LIBUBOX_URL}" "${LIBUBOX_REF}" "${CACHE}/libubox"
    cmake_into "${CACHE}/libubox" -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF -DBUILD_TESTS=OFF
}

SAN_CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined"
case "${VARIANT}" in
    master|master-asan|master-fixes)
        ODHCP6C_REF="${ODHCP6C_MASTER_REF:-${ODHCP6C_REF}}"
        if [ "${VARIANT}" = master-fixes ]; then
            PATCHES=("${TS_TOPDIR}"/dut/master-fixes/patches/*.patch)
        else
            PATCHES=()
        fi
        if [ "${VARIANT}" != master ]; then
            HARD_CFLAGS="${SAN_CFLAGS} -fPIE"
            HARD_LDFLAGS="-fsanitize=address,undefined -pie"
        fi ;;
    *) echo "build-dut: unknown variant '${VARIANT}'" >&2; exit 2 ;;
esac

# rogue_dhcpv6: test equipment - a hostile DHCPv6 server that stands in for
# the server odhcp6c talks to, so the client reply parser can be driven. Plain
# C, no dependencies beyond libc. Built regardless of the DUT cache state.
ROGUE="${CACHE}/rogue-dhcpv6"
if [ ! -x "${ROGUE}" ] || [ "${TS_TOPDIR}/serve/rogue_dhcpv6.c" -nt "${ROGUE}" ]; then
    mkdir -p "${CACHE}"
    log "building rogue_dhcpv6"
    cc -O2 -g -Wall -o "${ROGUE}" "${TS_TOPDIR}/serve/rogue_dhcpv6.c"
fi

if [ -x "${PREFIX}/sbin/odhcp6c" ]; then log "already installed at ${PREFIX}"; exit 0; fi

build_deps
git_at "${ODHCP6C_URL}" "${ODHCP6C_REF}" "${CACHE}/odhcp6c"
if [ "${ODHCP6C_REF}" = master ]; then
    git -C "${CACHE}/odhcp6c" fetch -q origin master
    ODHCP6C_REF="$(git -C "${CACHE}/odhcp6c" rev-parse origin/master)"
fi

SRC="${CACHE}/src-${VARIANT}"
rm -rf "${SRC}"; mkdir -p "${SRC}"
git -C "${CACHE}/odhcp6c" archive "${ODHCP6C_REF}" | tar -x -C "${SRC}"
for p in "${PATCHES[@]+"${PATCHES[@]}"}"; do log "applying $(basename "${p}")"; patch -s -d "${SRC}" -p1 < "${p}"; done

log "building odhcp6c ${ODHCP6C_REF:0:12} (no UBUS)"
rm -rf "${SRC}/_build"
cmake -S "${SRC}" -B "${SRC}/_build" \
    -DCMAKE_BUILD_TYPE=None -DCMAKE_PREFIX_PATH="${DEPS}" \
    -DCMAKE_LIBRARY_PATH="${DEPS}/lib" -DCMAKE_INCLUDE_PATH="${DEPS}/include" \
    -DCMAKE_C_FLAGS="${HARD_CFLAGS} -I${DEPS}/include" \
    -DCMAKE_EXE_LINKER_FLAGS="${HARD_LDFLAGS} -L${DEPS}/lib -Wl,-rpath,${DEPS}/lib" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DUBUS=OFF >/dev/null
make -s -C "${SRC}/_build" -j"${JOBS}" >/dev/null

mkdir -p "${PREFIX}/sbin"
install -m755 "${SRC}/_build/odhcp6c" "${PREFIX}/sbin/odhcp6c"

{
    echo "variant=${VARIANT}"
    echo "odhcp6c=${ODHCP6C_REF}"
    echo "cflags=${HARD_CFLAGS}"
    for p in "${PATCHES[@]+"${PATCHES[@]}"}"; do echo "patch=$(basename "${p}") sha256=$(sha256sum "${p}" | cut -d' ' -f1)"; done
    echo "deps: json-c=${JSONC_VER} libubox=${LIBUBOX_REF}"
    echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(uname -srm)"
} > "${PREFIX}/PROVENANCE"

file "${PREFIX}/sbin/odhcp6c" | cut -d, -f1-2
log "installed at ${PREFIX}"
