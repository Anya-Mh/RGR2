#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${PROJECT_DIR}/build"
INSTALL_BIN="/usr/local/bin"
INSTALL_LIB="/usr/local/lib"

if [[ ! -x "${BUILD_DIR}/cryptum" ]]; then
    printf 'Build the project first with: make\n' >&2
    exit 1
fi

install -d "${INSTALL_BIN}" "${INSTALL_LIB}"
install -m 755 "${BUILD_DIR}/cryptum" "${INSTALL_BIN}/cryptum"
install -m 755 "${BUILD_DIR}/libaes.so" "${INSTALL_LIB}/libaes.so"
install -m 755 "${BUILD_DIR}/libchacha20.so" "${INSTALL_LIB}/libchacha20.so"
install -m 755 "${BUILD_DIR}/librsa.so" "${INSTALL_LIB}/librsa.so"
ldconfig
printf 'cryptum installed to %s\n' "${INSTALL_BIN}/cryptum"
