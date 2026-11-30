#!/bin/bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
#
# Enumerates every ciphersuite this NSS build implements by parsing
# cmd/listsuites's output (SSL_ImplementedCiphers/SSL_GetCipherSuiteInfo),
# rather than hardcoding a cipher list. See the header comment in
# cmd/listsuites/listsuites.c: piping its output through grep/awk/sort is
# the tool's own intended usage pattern.
#
# Usage: list-ciphersuites.sh [tls1.2|tls1.3]
#
# Output: one line per suite, tab-separated:
#   <hex-id>\t<protocol: tls1.2|tls1.3>\t<auth: RSA|ECDSA|DSA|ANY>\t<name>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./common.sh
. "${SCRIPT_DIR}/common.sh"

filter="${1:-}"

"$LISTSUITES" 2>/dev/null | awk -v filter="$filter" '
  /^[A-Za-z0-9_]+:$/ {
    name = $0
    sub(/:$/, "", name)
    next
  }
  /^  0x/ {
    hexid = $1
    if ($2 == "TLS" && $3 == "1.3") {
      protocol = "tls1.3"
      auth = "ANY"
    } else {
      protocol = "tls1.2"
      auth = $3
    }
    if (filter == "" || filter == protocol) {
      print hexid "\t" protocol "\t" auth "\t" name
    }
  }
'
