#! /bin/bash
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

########################################################################
#
# mozilla/security/nss/tests/policy_file/policy_file.sh
#
# Exercises the NSS_POLICY_PATH/NSS_POLICY_FILE runtime override added to
# nss_Init() (lib/nss/nssinit.c), which lets a caller point NSS at an
# arbitrary system-crypto-policy-style file without rebuilding with
# POLICY_PATH/POLICY_FILE (the legacy, make-build-only compiled-in path) and
# without root access to a system path such as
# /etc/crypto-policies/back-ends.
#
# Rather than just checking that a file is read, each case drives a real
# RSA and a real ECDSA self-signed cert generation through certutil, which
# calls NSS_Initialize under the hood, and checks whether the configured
# policy actually permits or forbids each signature algorithm.
#
########################################################################

policy_file_init()
{
  SCRIPTNAME=policy_file.sh      # sourced - $0 would point to all.sh

  if [ -z "${CLEANUP}" ] ; then     # if nobody else is responsible for
      CLEANUP="${SCRIPTNAME}"       # cleaning this script will do it
  fi

  if [ -z "${INIT_SOURCED}" -o "${INIT_SOURCED}" != "TRUE" ]; then
      cd ../common
      . ./init.sh
  fi
  SCRIPTNAME=policy_file.sh

  POLICY_FILE_DIR="${TMP}/nss-policy-file-test"
  POLICY_FILE_NAME="nss-policy.cfg"
  POLICY_FILE_DB="${TMP}/nss-policy-file-testdb"
  POLICY_FILE_NOISE="${TMP}/nss-policy-file-noise.bin"
  POLICY_FILE_PWFILE="${TMP}/nss-policy-file-pw.txt"

  head -c 4096 /dev/urandom > "${POLICY_FILE_NOISE}"
  : > "${POLICY_FILE_PWFILE}"
}

# Writes a secmod-db-style policy stanza (same format tests/policy/policy.sh
# uses with nss-policy-check) containing the given crypto-policy config
# string, at ${POLICY_FILE_DIR}/${POLICY_FILE_NAME}.
write_policy_file()
{
  policy="$1"
  mkdir -p "${POLICY_FILE_DIR}"
  cat > "${POLICY_FILE_DIR}/${POLICY_FILE_NAME}" << ++EOF++
library=
name=Policy
NSS=flags=policyOnly,moduleDB
++EOF++
  echo "config=\"${policy}\"" >> "${POLICY_FILE_DIR}/${POLICY_FILE_NAME}"
  echo "" >> "${POLICY_FILE_DIR}/${POLICY_FILE_NAME}"
}

# Creates a fresh db and tries to generate a self-signed cert with it.
# Each call, both NSS_Initialize (via certutil -N) and the actual signature
# generation exercise whatever policy is currently configured via
# NSS_POLICY_PATH/NSS_POLICY_FILE/NSS_IGNORE_SYSTEM_POLICY.
# Args: dbdir nickname keytype(rsa|ec) extra-key-args...
# Returns certutil -S's exit status.
try_sign()
{
  dbdir="$1"
  nick="$2"
  keytype="$3"
  shift 3

  rm -rf "${dbdir}"
  mkdir -p "${dbdir}"
  ${BINDIR}/certutil -N -d "sql:${dbdir}" --empty-password \
      > ${TMP}/${HOST}.policy_file.tmp.$$ 2>&1
  init_ret=$?
  cat ${TMP}/${HOST}.policy_file.tmp.$$

  if [ ${init_ret} -ne 0 ]; then
    rm -f ${TMP}/${HOST}.policy_file.tmp.$$
    return ${init_ret}
  fi

  ${BINDIR}/certutil -S -d "sql:${dbdir}" -n "${nick}" -x -t "CTu,Cu,Cu" \
      -s "CN=${nick}" -k "${keytype}" "$@" -v 12 \
      -z "${POLICY_FILE_NOISE}" -f "${POLICY_FILE_PWFILE}" < /dev/null \
      >> ${TMP}/${HOST}.policy_file.tmp.$$ 2>&1
  ret=$?
  cat ${TMP}/${HOST}.policy_file.tmp.$$
  rm -f ${TMP}/${HOST}.policy_file.tmp.$$
  return ${ret}
}

policy_file_cleanup()
{
  rm -rf "${POLICY_FILE_DIR}"
  rm -rf "${POLICY_FILE_DB}"
  rm -f "${POLICY_FILE_NOISE}" "${POLICY_FILE_PWFILE}"
  cd ${QADIR}
  . common/cleanup.sh
}

policy_file_run_tests()
{
  html_head "NSS_POLICY_PATH / NSS_POLICY_FILE"

  # A restrictive policy that allows ECDSA/SHA-256 signing but omits RSA and
  # rsa-pkcs/rsa-pss entirely, so RSA signature generation must be rejected
  # while ECDSA signature generation keeps working.
  RESTRICTIVE_POLICY="disallow=ALL allow=SHA256:SHA384:SHA512:ECDHE-ECDSA:ecdsa:SECP256R1:SECP384R1:aes128-gcm:aes256-gcm:HMAC-SHA256"

  # Case 1: NSS_POLICY_PATH/FILE unset -> policy loading is a no-op, both
  # RSA and ECDSA signing succeed normally. This also confirms the new code
  # path is inert by default, including on builds that never define the
  # legacy POLICY_PATH/POLICY_FILE compile-time macros.
  unset NSS_POLICY_PATH
  unset NSS_POLICY_FILE
  unset NSS_IGNORE_SYSTEM_POLICY
  try_sign "${POLICY_FILE_DB}-1-rsa" rsacert rsa -g 2048 -Z SHA256
  html_msg $? 0 "no policy override: RSA signing" \
      "RSA cert generation should succeed with no policy override configured"

  # Case 2: a restrictive policy loaded via the override actually takes
  # effect: RSA signing (not in the allow list) must fail...
  write_policy_file "${RESTRICTIVE_POLICY}"
  export NSS_POLICY_PATH="${POLICY_FILE_DIR}"
  export NSS_POLICY_FILE="${POLICY_FILE_NAME}"
  unset NSS_IGNORE_SYSTEM_POLICY
  try_sign "${POLICY_FILE_DB}-2-rsa" rsacert rsa -g 2048 -Z SHA256
  if [ $? -eq 0 ]; then
    ret=1
  else
    ret=0
  fi
  html_msg ${ret} 0 "restrictive policy via override: RSA signing disallowed" \
      "RSA cert generation should fail once the overridden policy file disallows RSA"

  # ...while ECDSA (in the allow list) must keep working, proving the
  # policy is actually being parsed and applied, not just breaking
  # everything indiscriminately.
  try_sign "${POLICY_FILE_DB}-2-ec" eccert ec -q nistp256 -Z SHA256
  html_msg $? 0 "restrictive policy via override: ECDSA signing allowed" \
      "ECDSA cert generation should still succeed under the overridden policy"

  # Case 3: NSS_IGNORE_SYSTEM_POLICY=1 suppresses the override entirely,
  # even with NSS_POLICY_PATH/FILE still pointing at the restrictive policy,
  # matching the existing opt-out behavior for the compiled-in
  # POLICY_PATH/POLICY_FILE case.
  export NSS_POLICY_PATH="${POLICY_FILE_DIR}"
  export NSS_POLICY_FILE="${POLICY_FILE_NAME}"
  export NSS_IGNORE_SYSTEM_POLICY=1
  try_sign "${POLICY_FILE_DB}-3-rsa" rsacert rsa -g 2048 -Z SHA256
  html_msg $? 0 "NSS_IGNORE_SYSTEM_POLICY=1 overrides the policy file" \
      "RSA cert generation should succeed when NSS_IGNORE_SYSTEM_POLICY=1 is set, even with a restrictive policy file configured"

  unset NSS_POLICY_PATH
  unset NSS_POLICY_FILE
  unset NSS_IGNORE_SYSTEM_POLICY

  html "</TABLE><BR>"
}

policy_file_init
policy_file_run_tests
policy_file_cleanup
