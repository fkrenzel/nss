#!/bin/bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
#
# PKCS#11-level (not TLS-handshake-level) scenario matrix for kryoptic as
# NSS's internal module: certificate/key/trust/password operations found
# to fail against kryoptic while running NSS's own upstream test suite
# (see kryoptic-tests/upstream-suite/README.md for how these were found),
# paired with closely similar operations confirmed to still pass -- so a
# scenario flipping from FAIL to PASS (a kryoptic fix landing) or from
# PASS to FAIL (a regression) is immediately visible, rather than only
# showing up as a diff deep in a shell suite's log.
#
# This complements run-matrix.sh (TLS ciphersuite handshakes): that proves
# kryoptic works as NSS's crypto backend over the wire; this proves/
# documents specific certutil/pk12util-level operations independent of any
# handshake.
#
# Required env: KRYOPTIC_NONFIPS_SO, KRYOPTIC_INIT_TOOL (see README.md).

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./common.sh
. "${SCRIPT_DIR}/common.sh"

: "${KRYOPTIC_NONFIPS_SO:?set KRYOPTIC_NONFIPS_SO to the non-FIPS kryoptic .so}"
SO="$KRYOPTIC_NONFIPS_SO"

if [ -z "${KRYOPTIC_INIT_TOOL:-}" ]; then
  for candidate in "$(dirname "$SO")/kryoptic_init" "$(command -v kryoptic_init 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      KRYOPTIC_INIT_TOOL="$candidate"
      break
    fi
  done
fi
export KRYOPTIC_INIT_TOOL

PK12UTIL="${BINDIR}/pk12util"
if [ ! -x "$PK12UTIL" ]; then
  echo "kryoptic-tests: required NSS tool not found/executable: $PK12UTIL" >&2
  exit 1
fi

PROFILE=$(kt_make_profile "kryoptic-tests-scenarios")
trap 'kt_cleanup_profile "$PROFILE"' EXIT

"$CERTUTIL" -N -d "sql:${PROFILE}" --empty-password > /dev/null 2>&1
kt_setup_primary "$PROFILE" "$SO" 200
PWFILE=$(kt_write_password_file "$PROFILE")
NOISE=$(kt_make_noise_file "$PROFILE")

# scenario_<name> functions return 0 if the underlying operation succeeded
# (certutil/pk12util exit 0, no crash), 1 otherwise. They don't know or
# care whether that's the *expected* outcome -- that's decided by the
# table at the bottom.

scenario_cert_import_no_email() {
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n no-email -x -t "u,u,u" \
    -s "CN=no-email-test" -k rsa -g 2048 -Z SHA256 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_cert_import_with_email() {
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n with-email -x -t "u,u,u" \
    -s "CN=with-email-test, E=scenario@example.com" -k rsa -g 2048 -Z SHA256 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_keygen_rsa() {
  kt_gen_cert "$PROFILE" "$PWFILE" "$NOISE" rsa2048 scenario-rsa
}

scenario_keygen_ecdsa() {
  kt_gen_cert "$PROFILE" "$PWFILE" "$NOISE" ecdsa-p256 scenario-ecdsa
}

scenario_keygen_ed25519() {
  kt_gen_cert "$PROFILE" "$PWFILE" "$NOISE" ed25519 scenario-ed25519
}

scenario_keygen_dsa() {
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-dsa -x -t "u,u,u" \
    -s "CN=scenario-dsa" -k dsa -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_keygen_mldsa() {
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-mldsa -x -t "u,u,u" \
    -s "CN=scenario-mldsa" -k mldsa -q ml-dsa-44 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_rsapss_sha256_sign() {
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-pss-sha256 -x -t "u,u,u" \
    -s "CN=scenario-pss-sha256" -k rsa -g 2048 --pss -Z SHA256 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_rsapss_sha1_sign() {
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-pss-sha1 -x -t "u,u,u" \
    -s "CN=scenario-pss-sha1" -k rsa -g 2048 --pss -Z SHA1 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_trust_at_creation() {
  # Trust flags set as part of -S (key+cert generation) itself -- this is
  # how every cert in this script and in run-matrix.sh sets trust, and it
  # works fine. Contrast with the two -M (modify trust) scenarios below.
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-trust-create -x -t "CTu,Cu,Cu" \
    -s "CN=scenario-trust-create" -k rsa -g 2048 -Z SHA256 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1
}

scenario_trust_create_via_modify() {
  # Cert starts with no real trust (just "u", inferred from the private
  # key's presence -- doesn't need a CKO_NSS_TRUST object at all per the
  # "Notice: Trust flag u is set automatically if the private key is
  # present" message certutil prints). -M then sets real trust flags for
  # the *first* time, creating a new CKO_NSS_TRUST object. This works.
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-trust-create-via-m -x -t "u,u,u" \
    -s "CN=scenario-trust-create-via-m" -k rsa -g 2048 -Z SHA256 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1 || return 1
  "$CERTUTIL" -M -d "sql:${PROFILE}" -n scenario-trust-create-via-m -t "CTu,Cu,Cu" \
    -f "$PWFILE" > /dev/null 2>&1
}

scenario_trust_change_via_modify() {
  # Cert starts WITH real trust flags set at creation (a CKO_NSS_TRUST
  # object already exists). -M then tries to *change* that existing
  # object's attributes -- this is what actually fails (SEC_ERROR_BAD_DATA),
  # narrower than "CKO_NSS_TRUST in general": creating a trust object via
  # -M works fine (see scenario_trust_create_via_modify above); updating
  # an existing one doesn't. Reproduced directly against a real cert from
  # tests/cert/cert.sh's own output (TestCA-ed25519), not just this
  # script's own certs, so it isn't specific to how this script generates
  # certs either.
  "$CERTUTIL" -S -d "sql:${PROFILE}" -n scenario-trust-change-via-m -x -t "CTu,CTu,CTu" \
    -s "CN=scenario-trust-change-via-m" -k rsa -g 2048 -Z SHA256 -v 12 \
    -z "$NOISE" -f "$PWFILE" < /dev/null > /dev/null 2>&1 || return 1
  "$CERTUTIL" -M -d "sql:${PROFILE}" -n scenario-trust-change-via-m -t "C,C,C" \
    -f "$PWFILE" > /dev/null 2>&1
}

scenario_password_change_nonempty() {
  local newpw="${PROFILE}/new-nonempty-pw.txt"
  printf '%s' "a-new-password" > "$newpw"
  "$CERTUTIL" -W -d "sql:${PROFILE}" -f "$PWFILE" -@ "$newpw" > /dev/null 2>&1
  local rv=$?
  # Restore the original password so later scenarios in this same profile
  # keep working, regardless of whether the change itself succeeded.
  "$CERTUTIL" -W -d "sql:${PROFILE}" -f "$newpw" -@ "$PWFILE" > /dev/null 2>&1
  return $rv
}

scenario_password_change_empty() {
  local emptypw="${PROFILE}/empty-pw.txt"
  : > "$emptypw"
  "$CERTUTIL" -W -d "sql:${PROFILE}" -f "$PWFILE" -@ "$emptypw" > /dev/null 2>&1
  local rv=$?
  if [ $rv -eq 0 ]; then
    # It actually went through (unexpected): restore, so later scenarios
    # in this profile keep working.
    "$CERTUTIL" -W -d "sql:${PROFILE}" -f "$emptypw" -@ "$PWFILE" > /dev/null 2>&1
  fi
  return $rv
}

scenario_pkcs12_export() {
  # Crashes (SIGABRT, Rust panic "memory allocation of ... bytes failed")
  # inside kryoptic_lib::pbkdf2::PBKDF2Mechanism::generate_key, called via
  # PK11_PBEKeyGen -> SEC_PKCS12CreatePasswordPrivSafe. A plain `timeout`
  # is enough: the crash only kills pk12util, not this script, and its
  # exit code (134 = 128+SIGABRT) is still just a nonzero return here.
  rm -f "${PROFILE}/scenario.p12"
  timeout 15 "$PK12UTIL" -o "${PROFILE}/scenario.p12" -n scenario-rsa \
    -d "sql:${PROFILE}" -k "$PWFILE" -w "$PWFILE" > /dev/null 2>&1
}

# name  expected(pass|fail)  one-line reason for a "fail" expectation
SCENARIOS=(
  "cert_import_no_email        pass  -"
  "cert_import_with_email      fail  CKA_NSS_EMAIL: kryoptic rejects CKO_CERTIFICATE objects carrying NSS's vendor CKA_NSS_EMAIL attribute (SEC_ERROR_ADDING_CERT)"
  "keygen_rsa                  pass  -"
  "keygen_ecdsa                pass  -"
  "keygen_ed25519               pass  -"
  "keygen_dsa                  fail  kryoptic does not implement DSA (SEC_ERROR_INVALID_ALGORITHM)"
  "keygen_mldsa                fail  ML-DSA not yet supported by this kryoptic build (SEC_ERROR_INVALID_ALGORITHM)"
  "rsapss_sha256_sign          pass  -"
  "rsapss_sha1_sign            fail  kryoptic rejects SHA1 for RSA-PSS signing (CKR_DEVICE_ERROR)"
  "trust_at_creation           pass  -"
  "trust_create_via_modify     pass  -"
  "trust_change_via_modify     fail  kryoptic rejects updating an existing CKO_NSS_TRUST object's attributes via -M, though creating one via -M works fine (SEC_ERROR_BAD_DATA)"
  "password_change_nonempty    pass  -"
  "password_change_empty       fail  kryoptic has no passwordless/CKF_LOGIN_REQUIRED=false equivalent (SEC_ERROR_INVALID_PASSWORD)"
  "pkcs12_export                fail  kryoptic's PBKDF2Mechanism::generate_key passes a garbage length to Vec::with_capacity and aborts (Rust panic, SIGABRT) -- see upstream-suite/README.md"
)

PASS=0
FAIL=0
KNOWN_FAIL=0
UNEXPECTED=()

for entry in "${SCENARIOS[@]}"; do
  # shellcheck disable=SC2086
  set -- $entry
  name="$1"; expected="$2"

  if scenario_"${name}"; then
    actual=pass
  else
    actual=fail
  fi

  if [ "$actual" = "$expected" ]; then
    if [ "$expected" = "pass" ]; then
      PASS=$((PASS + 1))
      echo "PASS                    $name"
    else
      KNOWN_FAIL=$((KNOWN_FAIL + 1))
      echo "FAIL (known, expected)  $name"
    fi
  else
    FAIL=$((FAIL + 1))
    UNEXPECTED+=("$name: expected $expected, got $actual")
    if [ "$expected" = "pass" ]; then
      echo "FAIL (UNEXPECTED, was passing)   $name"
    else
      echo "PASS (UNEXPECTED, was known-fail: a kryoptic fix may have landed -- update README.md)   $name"
    fi
  fi
done

echo ""
echo "kryoptic-tests/pkcs11-scenarios.sh:"
echo "  passed (expected):      ${PASS}"
echo "  failed (expected/known): ${KNOWN_FAIL}"
echo "  unexpected:             ${FAIL}"
if [ "$FAIL" -gt 0 ]; then
  echo "  unexpected results:"
  for row in "${UNEXPECTED[@]}"; do
    echo "    - $row"
  done
fi

# Any scenario whose actual result doesn't match its documented expectation
# fails the run -- whether that's a regression (expected pass, got fail) or
# a kryoptic fix landing undocumented (expected fail, got pass). Either way
# README.md needs updating, which is the point of catching it here.
[ "$FAIL" -eq 0 ]
