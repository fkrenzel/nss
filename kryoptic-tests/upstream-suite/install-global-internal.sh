#!/bin/bash
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
#
# Makes kryoptic NSS's internal PKCS#11 module for an entire tests/all.sh
# run, transparently, with no changes needed to tests/all.sh or any
# individual suite script. See ../README.md ("Running the upstream suite
# against kryoptic") for the full writeup; this file only documents the
# mechanics.
#
# HOW IT WORKS
#
# Every suite in tests/all.sh creates its own NSS profile(s) by invoking
# "${BINDIR}/certutil -N ..." (absolute path, not a PATH lookup -- confirmed
# by grepping tests/ for certutil invocations). This script replaces that
# binary with a wrapper, so every profile any suite creates is intercepted
# at the moment it's created, regardless of which suite does it:
#
#   dist/Debug/bin/certutil       -> wrapper (this script installs it)
#   dist/Debug/bin/certutil.real  -> the original binary
#
# On the first "-N" for a given profile directory, the wrapper:
#   1. Determines the password that invocation actually intends to use
#      (from --empty-password or the contents of a -f <file>).
#   2. Writes a fresh kryoptic TOML config + sqlite-backed token rooted in
#      that profile directory, and initializes it via kryoptic_init with
#      that same password as the token's user PIN.
#   3. Appends a kryoptic module stanza to the profile's own pkcs11.txt,
#      flagged "internal,critical cipherOrder=200" (outranking softoken's
#      default cipherOrder=100), with its parameters= value double-quoted
#      so lib/util/utilmod.c's "internal module always overrides its
#      parameter block" logic leaves it untouched (see the comment in
#      lib/nss/nssinit.c's nss_InitModules for the same pattern).
#
# certutil's "--empty-password"/empty-"-f <file>" convention relies on
# softoken reporting CKF_LOGIN_REQUIRED=false for a password-less token;
# kryoptic has no equivalent and always expects a real login. So that
# convention is rewritten into a fixed real password (KRYOPTIC_GLOBAL_PIN,
# default "0000") only when the caller's own intended password is actually
# empty. Whenever the caller already supplies a real, non-empty password
# (e.g. tests/tests.pw, shared across most of the upstream suite), kryoptic
# is initialized with that exact value instead, so later calls reusing the
# same file match without any rewriting.
#
# USAGE
#
#   export DIST=/path/to/dist
#   kryoptic-tests/upstream-suite/install-global-internal.sh \
#       /path/to/libkryoptic_pkcs11.so /path/to/kryoptic_init
#   export KRYOPTIC_GLOBAL_INTERNAL=1
#   export KRYOPTIC_GLOBAL_SO=/path/to/libkryoptic_pkcs11.so
#   export KRYOPTIC_GLOBAL_INIT_TOOL=/path/to/kryoptic_init
#   export NSS_DISABLE_DSA=1 NSS_DISABLE_MLDSA=1 NSS_DISABLE_PSS_SHA1=1
#   cd tests && ./all.sh
#
# Re-running this script on an already-wrapped dist/ is a no-op (it detects
# certutil.real and leaves it alone).

set -euo pipefail

if [ -z "${DIST:-}" ]; then
    echo "install-global-internal.sh: \$DIST must be set" >&2
    exit 1
fi
BIN="${DIST}/Debug/bin"
if [ ! -d "$BIN" ]; then
    BIN="${DIST}/Release/bin"
fi
if [ ! -d "$BIN" ]; then
    echo "install-global-internal.sh: no \$DIST/{Debug,Release}/bin found" >&2
    exit 1
fi

if [ ! -f "${BIN}/certutil.real" ]; then
    mv "${BIN}/certutil" "${BIN}/certutil.real"
fi

cat > "${BIN}/certutil" << 'WRAP'
#!/bin/bash
# See kryoptic-tests/upstream-suite/install-global-internal.sh for the
# full explanation of what this wrapper does and why.
REAL="$(dirname "$0")/certutil.real"
KT_FIXED_PIN="${KRYOPTIC_GLOBAL_PIN:-0000}"

is_new=0
dbdir=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[$i]}" in
    -N) is_new=1 ;;
    -d) dbdir="${args[$((i+1))]}" ;;
  esac
done
realdir="${dbdir#sql:}"

claimed=0
if [ -n "${KRYOPTIC_GLOBAL_INTERNAL:-}" ] && [ -n "$realdir" ]; then
  if [ "$is_new" -eq 1 ] || [ -f "${realdir}/kryoptic-global.toml" ]; then
    claimed=1
  fi
fi

# Determine the password this invocation actually intends to use, before
# any rewriting, so a fresh -N can initialize kryoptic with the same value.
# "absent entirely" is its own case (distinct from an empty -f file):
# several suites (e.g. ssl_gtests/ssl_gtest_db.sh's make_cert) never pass
# -f/--empty-password at all on calls after -N, relying on softoken's "db
# has no password, so no challenge is ever issued" convention -- kryoptic
# has no such mode, so these need a password argument injected from
# scratch, not merely rewritten.
has_pw_arg=0
intended_pw=""
intended_pw_is_empty=1
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[$i]}" in
    --empty-password) has_pw_arg=1; intended_pw=""; intended_pw_is_empty=1 ;;
    -f)
      has_pw_arg=1
      f="${args[$((i+1))]}"
      if [ -s "$f" ]; then
        intended_pw="$(head -n1 "$f")"
        intended_pw_is_empty=0
      else
        intended_pw=""
        intended_pw_is_empty=1
      fi
      ;;
  esac
done

fixedpwfile=""
if [ "$claimed" -eq 1 ] && { [ "$has_pw_arg" -eq 0 ] || [ "$intended_pw_is_empty" -eq 1 ]; }; then
  stored="${realdir}/kryoptic-global.pin"
  fixedpwfile="$(mktemp)"
  if [ "$is_new" -eq 0 ] && [ -f "$stored" ]; then
    cp "$stored" "$fixedpwfile"
  else
    printf '%s' "$KT_FIXED_PIN" > "$fixedpwfile"
  fi
  if [ "$has_pw_arg" -eq 0 ]; then
    args+=(-f "$fixedpwfile")
  else
    newargs=()
    skip_next=0
    for ((i=0; i<${#args[@]}; i++)); do
      if [ "$skip_next" -eq 1 ]; then skip_next=0; continue; fi
      case "${args[$i]}" in
        --empty-password) newargs+=(-f "$fixedpwfile") ;;
        -f) newargs+=(-f "$fixedpwfile"); skip_next=1 ;;
        *) newargs+=("${args[$i]}") ;;
      esac
    done
    args=("${newargs[@]}")
  fi
fi

"$REAL" "${args[@]}"
rc=$?

if [ "$rc" -eq 0 ] && [ "$is_new" -eq 1 ] && [ "$claimed" -eq 1 ] && [ ! -f "${realdir}/kryoptic-global.toml" ]; then
  kt_pin="$intended_pw"
  if [ "$has_pw_arg" -eq 0 ] || [ "$intended_pw_is_empty" -eq 1 ]; then
    kt_pin="$KT_FIXED_PIN"
  fi
  printf '%s' "$kt_pin" > "${realdir}/kryoptic-global.pin"
  conf="${realdir}/kryoptic-global.toml"
  sqlf="${realdir}/kryoptic-global.sql"
  cat > "$conf" << EOF
[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "${sqlf}"
EOF
  KRYOPTIC_CONF="$conf" "${KRYOPTIC_GLOBAL_INIT_TOOL}" -m "${KRYOPTIC_GLOBAL_SO}" -p "$kt_pin" -s 12345678 -l "Kryoptic Global" >/dev/null 2>&1
  cat >> "${realdir}/pkcs11.txt" << EOF

library=${KRYOPTIC_GLOBAL_SO}
name=kryoptic-global
parameters="kryoptic_conf=${conf}"
NSS=Flags=internal,critical cipherOrder=200

EOF
fi

[ -n "$fixedpwfile" ] && rm -f "$fixedpwfile"
exit $rc
WRAP
chmod +x "${BIN}/certutil"
echo "install-global-internal.sh: wrapper installed at ${BIN}/certutil"
