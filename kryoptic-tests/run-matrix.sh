#!/bin/bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
#
# Drives real TLS handshakes (selfserv + tstclnt) across every ciphersuite
# this NSS build implements, with kryoptic providing the crypto. See
# README.md for the two module roles and why both matter.
#
# Required env:
#   KRYOPTIC_NONFIPS_SO   path to the non-FIPS kryoptic .so
#   KRYOPTIC_MODULE_ROLE  secondary | primary
# Optional env:
#   KRYOPTIC_FIPS_SO      path to the FIPS-feature kryoptic/fips-provider
#                         .so; required when KRYOPTIC_VARIANT=fips
#   KRYOPTIC_VARIANT      nonfips (default) | fips
#   KRYOPTIC_INIT_TOOL    path to kryoptic_init (default: look next to
#                         KRYOPTIC_NONFIPS_SO/KRYOPTIC_FIPS_SO, then PATH)
#   KT_PROTOCOLS          space-separated subset of: tls1.2 tls1.3
#                         (default: both)
#   KT_KEYTYPES           space-separated subset of: rsa2048 ecdsa-p256
#                         ed25519 (default: all three)
#   KT_CIPHER_FILTER      only run suites whose hex id matches this grep -E
#                         pattern (e.g. "0x1301" for a quick smoke run)
#
# Known limitations (see README.md for the full, version-specific picture):
# a subset of `primary`-role TLS 1.3 rows can fail with a kryoptic HKDF
# C_DeriveKey gap exposed when kryoptic is NSS's internal module (ephemeral
# key-schedule derives route through it, not just the certificate's signing
# key) -- which rows fail has varied across kryoptic versions, so don't
# assume it's every suite. `primary`+`fips` (fips-provider as the internal
# module) has been seen to fail certificate generation for every key type.
# Ed25519 and static TLS_ECDH_* suites currently fail in both roles. These
# are tracked as kryoptic/harness-scope gaps, not bugs in this script;
# failing rows are still reported individually rather than skipped, so a
# fix becomes visible as soon as it lands.

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./common.sh
. "${SCRIPT_DIR}/common.sh"

: "${KRYOPTIC_MODULE_ROLE:?set KRYOPTIC_MODULE_ROLE to secondary or primary}"
case "$KRYOPTIC_MODULE_ROLE" in
  secondary | primary) ;;
  *)
    echo "kryoptic-tests: KRYOPTIC_MODULE_ROLE must be secondary or primary, got: $KRYOPTIC_MODULE_ROLE" >&2
    exit 1
    ;;
esac

KRYOPTIC_VARIANT="${KRYOPTIC_VARIANT:-nonfips}"
case "$KRYOPTIC_VARIANT" in
  nonfips) SO="${KRYOPTIC_NONFIPS_SO:-}" ;;
  fips) SO="${KRYOPTIC_FIPS_SO:-}" ;;
  *)
    echo "kryoptic-tests: KRYOPTIC_VARIANT must be nonfips or fips, got: $KRYOPTIC_VARIANT" >&2
    exit 1
    ;;
esac
if [ -z "$SO" ] || [ ! -f "$SO" ]; then
  echo "kryoptic-tests: no usable .so for variant '$KRYOPTIC_VARIANT' (checked: '$SO')" >&2
  exit 1
fi

if [ -z "${KRYOPTIC_INIT_TOOL:-}" ]; then
  for candidate in "$(dirname "$SO")/kryoptic_init" "$(command -v kryoptic_init 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      KRYOPTIC_INIT_TOOL="$candidate"
      break
    fi
  done
fi
export KRYOPTIC_INIT_TOOL

KT_PROTOCOLS="${KT_PROTOCOLS:-tls1.2 tls1.3}"
KT_KEYTYPES="${KT_KEYTYPES:-rsa2048 ecdsa-p256 ed25519}"
KT_CIPHER_FILTER="${KT_CIPHER_FILTER:-}"

PROFILE=$(kt_make_profile "kryoptic-tests-${KRYOPTIC_MODULE_ROLE}")
trap 'kt_cleanup_profile "$PROFILE"' EXIT

"$CERTUTIL" -N -d "sql:${PROFILE}" --empty-password > /dev/null 2>&1

case "$KRYOPTIC_MODULE_ROLE" in
  secondary)
    kt_setup_secondary "$PROFILE" "$SO"
    TOKEN_PREFIX="${KT_TOKEN_LABEL}:"
    ;;
  primary)
    kt_setup_primary "$PROFILE" "$SO" 200 "$KRYOPTIC_VARIANT"
    TOKEN_PREFIX=""
    ;;
esac

PWFILE=$(kt_write_password_file "$PROFILE")
NOISE=$(kt_make_noise_file "$PROFILE")

HTOKEN=""
if [ "$KRYOPTIC_MODULE_ROLE" = "secondary" ]; then
  HTOKEN="$KT_TOKEN_LABEL"
fi

declare -A CERT_NICK
CERT_COUNT=0
for keytype in $KT_KEYTYPES; do
  nick="kt-${keytype}"
  if kt_gen_cert "$PROFILE" "$PWFILE" "$NOISE" "$keytype" "$nick" "$HTOKEN"; then
    CERT_NICK["$keytype"]="${TOKEN_PREFIX}${nick}"
    CERT_COUNT=$((CERT_COUNT + 1))
  else
    echo "SETUP-FAIL  keytype=${keytype}  (cert generation failed, skipping this key type)"
  fi
done

# If every key type failed to even generate a cert, there's nothing left to
# test: that must be a hard failure, not a silent "0 passed, 0 failed"
# success -- which is what used to happen here. (Checking CERT_COUNT rather
# than `${#CERT_NICK[@]}` because that expression trips "unbound variable"
# under `set -u` on an empty associative array on some bash versions.)
if [ "$CERT_COUNT" -eq 0 ]; then
  echo "kryoptic-tests/run-matrix.sh: role=${KRYOPTIC_MODULE_ROLE} variant=${KRYOPTIC_VARIANT}: " \
       "every key type failed cert generation, nothing to test" >&2
  exit 1
fi

# A row that fails for a reason already documented in README.md (ed25519,
# or a static TLS_ECDH_* suite) is reported but doesn't fail the run --
# otherwise every invocation would be permanently red for known, tracked
# gaps, defeating the point of running this in CI. Anything else failing
# is unexpected and does fail the run.
kt_is_known_failure() {
  local name="$1" keytype="$2"
  [ "$keytype" = "ed25519" ] && return 0
  case "$name" in
    *_ECDH_*) case "$name" in *_ECDHE_*) return 1 ;; esac; return 0 ;;
  esac
  # kryoptic's ChaCha20-Poly1305 mechanism is broken as NSS's internal
  # module (SEC_ERROR_LIBRARY_FAILURE on the TLS record layer here;
  # pk11_gtest's Pkcs11ChaCha20Poly1305Test_Xor_Test segfaults outright
  # calling PK11_Encrypt directly -- see kryoptic-tests/upstream-suite/
  # README.md). Confirmed via direct selfserv/tstclnt reproduction, not
  # just an unlucky matrix row.
  case "$name" in
    *CHACHA20_POLY1305*) return 0 ;;
  esac
  return 1
}

PASS=0
FAIL=0
KNOWN_FAIL=0
FAILED_ROWS=()
KNOWN_FAILED_ROWS=()

run_row() {
  local protocol="$1" hexid="$2" authtype="$3" name="$4" keytype="$5"
  local nickname="${CERT_NICK[$keytype]:-}"
  if [ -z "$nickname" ]; then
    return
  fi

  local port=$((14000 + RANDOM % 4000))
  local flag
  flag=$(kt_selfserv_cert_flag "$keytype") || return

  # A TLS 1.2-only cipher needs -V to stop the default negotiation from
  # offering TLS 1.3 first (which has no overlapping cipher and fails with
  # SSL_ERROR_NO_CYPHER_OVERLAP). An exact min=max range (e.g.
  # "tls1.2:tls1.2") reliably hangs selfserv/tstclnt; open-ended min with
  # the desired max (e.g. ":tls1.2") behaves correctly. TLS 1.3 ciphers
  # don't need -V at all -- adding one here causes a different failure.
  local vopt=""
  case "$protocol" in
    tls1.2) vopt="-V :tls1.2" ;;
    tls1.3) vopt="" ;;
  esac

  "$SELFSERV" -d "sql:${PROFILE}" "$flag" "$nickname" -f "$PWFILE" \
    -p "$port" -c ":${hexid#0x}" $vopt > /dev/null 2>&1 &
  local pid=$!
  sleep 1

  # tstclnt routinely doesn't exit on its own after a successful exchange
  # (it appears to wait on something past the response, unrelated to
  # kryoptic), so `timeout` kills it and its exit code can't be trusted.
  # Judge success from the actual response instead: a real HTTP/1.0 200
  # means the handshake and application-data exchange both worked; any
  # SSL/connection-level error string means they didn't.
  local ok=1
  if kill -0 "$pid" 2>/dev/null; then
    local output
    # A here-string, not a `printf | tstclnt` pipe, for stdin: piping in the
    # request raced with tstclnt's own startup/read timing often enough to
    # lose the response, even on an otherwise-successful handshake.
    output=$(timeout 8 "$TSTCLNT" \
         -d "sql:${PROFILE}" -h localhost -p "$port" -c ":${hexid#0x}" \
         $vopt -o 2>&1 <<< $'GET / HTTP/1.0\r\n\r\n')
    if echo "$output" | grep -q "HTTP/1.0 200" &&
       ! echo "$output" | grep -qE "SSL_ERROR_|PR_CONNECT_REFUSED|security library failure|unable to connect"; then
      ok=0
    fi
  fi
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null

  local row="${KRYOPTIC_MODULE_ROLE}/${KRYOPTIC_VARIANT}  ${protocol}  ${hexid}  ${name}  auth=${authtype}  key=${keytype}"
  if [ "$ok" -eq 0 ]; then
    PASS=$((PASS + 1))
    echo "PASS  $row"
  elif kt_is_known_failure "$name" "$keytype"; then
    KNOWN_FAIL=$((KNOWN_FAIL + 1))
    KNOWN_FAILED_ROWS+=("$row")
    echo "FAIL (known, see README.md)  $row"
  else
    FAIL=$((FAIL + 1))
    FAILED_ROWS+=("$row")
    echo "FAIL  $row"
  fi
}

for protocol in $KT_PROTOCOLS; do
  while IFS=$'\t' read -r hexid proto authtype name; do
    if [ -n "$KT_CIPHER_FILTER" ] && ! echo "$hexid" | grep -qE "$KT_CIPHER_FILTER"; then
      continue
    fi
    if [ "$authtype" = "ANY" ]; then
      for keytype in $KT_KEYTYPES; do
        run_row "$proto" "$hexid" "$authtype" "$name" "$keytype"
      done
    else
      # Legacy (TLS <= 1.2) suites bind to exactly one auth type. DSA
      # certs aren't covered by this matrix (kryoptic has no DSA support
      # at all; see README.md), so those rows are reported as skipped
      # rather than attempted.
      case "$authtype" in
        RSA) keytype=rsa2048 ;;
        ECDSA) keytype=ecdsa-p256 ;;
        *)
          echo "SKIP  ${proto}  ${hexid}  ${name}  auth=${authtype} (no matching key type in this matrix)"
          continue
          ;;
      esac
      run_row "$proto" "$hexid" "$authtype" "$name" "$keytype"
    fi
  done < <("${SCRIPT_DIR}/list-ciphersuites.sh" "$protocol")
done

echo ""
echo "kryoptic-tests/run-matrix.sh: role=${KRYOPTIC_MODULE_ROLE} variant=${KRYOPTIC_VARIANT}"
echo "  passed: ${PASS}"
echo "  failed (unexpected): ${FAIL}"
echo "  failed (known, see README.md): ${KNOWN_FAIL}"
if [ "$FAIL" -gt 0 ]; then
  echo "  unexpected failed rows:"
  for row in "${FAILED_ROWS[@]}"; do
    echo "    - $row"
  done
fi
if [ "$KNOWN_FAIL" -gt 0 ]; then
  echo "  known failed rows:"
  for row in "${KNOWN_FAILED_ROWS[@]}"; do
    echo "    - $row"
  done
fi

# Only unexpected failures fail the run; known, documented gaps are
# reported but don't turn CI red.
[ "$FAIL" -eq 0 ]
