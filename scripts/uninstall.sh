#!/usr/bin/env bash
set -euo pipefail

rm -f /usr/local/bin/cryptum
rm -f /usr/local/lib/libaes.so /usr/local/lib/libchacha20.so /usr/local/lib/librsa.so
ldconfig
printf 'cryptum removed\n'
