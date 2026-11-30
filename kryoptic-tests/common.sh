#!/bin/bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
#
# Shared helpers for kryoptic-tests/. Sourced by every script in this
# directory. See README.md for the scope of this test suite.

set -u

: "${DIST:?DIST must be set to the NSS dist directory (see CLAUDE.md)}"

# Pick Debug or Release, preferring Debug if both exist, matching the
# convention used elsewhere in this repo (tests/common/init.sh).
if [ -z "${OBJDIR:-}" ]; then
  if [ -d "${DIST}/Debug" ]; then
    OBJDIR=Debug
  elif [ -d "${DIST}/Release" ]; then
    OBJDIR=Release
  else
    echo "kryoptic-tests: no Debug or Release build found under ${DIST}" >&2
    exit 1
  fi
fi

BINDIR="${DIST}/${OBJDIR}/bin"
LIBDIR="${DIST}/${OBJDIR}/lib"
export LD_LIBRARY_PATH="${LIBDIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"

CERTUTIL="${BINDIR}/certutil"
MODUTIL="${BINDIR}/modutil"
SELFSERV="${BINDIR}/selfserv"
TSTCLNT="${BINDIR}/tstclnt"
LISTSUITES="${BINDIR}/listsuites"

for tool in "$CERTUTIL" "$MODUTIL" "$SELFSERV" "$TSTCLNT" "$LISTSUITES"; do
  if [ ! -x "$tool" ]; then
    echo "kryoptic-tests: required NSS tool not found/executable: $tool" >&2
    exit 1
  fi
done

KT_TOKEN_LABEL="Kryoptic Soft Token"
KT_USER_PIN="0000"
KT_SO_PIN="12345678"

kt_require_var() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    echo "kryoptic-tests: \$$name must be set" >&2
    exit 1
  fi
  if [ ! -f "${!name}" ]; then
    echo "kryoptic-tests: \$$name ($name=${!name}) does not exist" >&2
    exit 1
  fi
}

# make_profile <prefix> -> prints a fresh scratch directory path.
kt_make_profile() {
  mktemp -d "${TMPDIR:-/tmp}/$1.XXXXXX"
}

# kt_write_kryoptic_conf <dir> <tag> -> writes <dir>/<tag>.toml pointing at
# an isolated, empty sqlite-backed slot rooted in the same directory, and
# echoes the conf file path.
kt_write_kryoptic_conf() {
  local dir="$1" tag="$2"
  local conf="${dir}/${tag}.toml"
  cat > "$conf" <<EOF
[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "${dir}/${tag}.sql"
EOF
  echo "$conf"
}

# kt_init_token <so-path> <conf-path>
# Initializes a fresh kryoptic token (PIN + label) via kryoptic_init. Must
# be called before the module is ever loaded by NSS (modutil/certutil),
# since NSS marks an uninitialized token's slot permanently disabled for
# the life of the process once it first sees it.
kt_init_token() {
  local so="$1" conf="$2"
  if [ -z "${KRYOPTIC_INIT_TOOL:-}" ] || [ ! -x "${KRYOPTIC_INIT_TOOL}" ]; then
    echo "kryoptic-tests: \$KRYOPTIC_INIT_TOOL must point at an executable kryoptic_init binary" >&2
    exit 1
  fi
  KRYOPTIC_CONF="$conf" "$KRYOPTIC_INIT_TOOL" \
    -m "$so" -p "$KT_USER_PIN" -s "$KT_SO_PIN" -l "$KT_TOKEN_LABEL" \
    > /dev/null 2>&1
}

# kt_write_password_file <profile>
# Writes a password file usable for both softoken's empty-password internal
# token and kryoptic's token (NSS tries the same file against whichever
# slot needs a PIN; softoken's empty password means it never challenges).
kt_write_password_file() {
  local profile="$1"
  printf '%s' "$KT_USER_PIN" > "${profile}/kryoptic-pin.txt"
  echo "${profile}/kryoptic-pin.txt"
}

# kt_make_noise_file <profile> -> path to a noise file for certutil -z.
kt_make_noise_file() {
  local profile="$1"
  local noise="${profile}/noise.bin"
  head -c 4096 /dev/urandom > "$noise"
  echo "$noise"
}

# kt_setup_secondary <profile> <so-path> -> registers kryoptic as a plain
# secondary module (not internal) via modutil, using its own independent
# config. Certs must be addressed as "Kryoptic Soft Token:<nickname>" and
# generated via `certutil -h "Kryoptic Soft Token"`.
kt_setup_secondary() {
  local profile="$1" so="$2"
  local conf
  conf=$(kt_write_kryoptic_conf "$profile" kryoptic)
  kt_init_token "$so" "$conf"
  "$MODUTIL" -dbdir "sql:${profile}" -add kryoptic -libfile "$so" \
    -string "kryoptic_conf=${conf}" -force > /dev/null 2>&1
}

# kt_setup_primary <profile> <so-path> <cipher-order> [fips]
# Registers kryoptic (or fips-provider's token) as the internal module,
# outranking softoken's default cipherOrder=100. Uses the double-quoted
# parameters="..." form, which lib/util/utilmod.c's secmod-db reader
# preserves verbatim instead of overriding with the profile's own
# configdir/configDir-based connection string (the override is otherwise
# unconditional for any stanza flagged "internal" -- see the comment in
# lib/nss/nssinit.c). This also avoids two independent PKCS#11 modules
# fighting over the same cert9.db/key4.db files.
kt_setup_primary() {
  local profile="$1" so="$2" cipher_order="$3" fips="${4:-}"
  local conf
  conf=$(kt_write_kryoptic_conf "$profile" kryoptic)
  kt_init_token "$so" "$conf"
  local flags="internal,critical"
  if [ "$fips" = "fips" ]; then
    flags="${flags},FIPS"
  fi
  cat >> "${profile}/pkcs11.txt" <<EOF

library=${so}
name=kryoptic
parameters="kryoptic_conf=${conf}"
NSS=Flags=${flags} cipherOrder=${cipher_order}

EOF
}

# kt_gen_cert <profile> <pwfile> <noisefile> <keytype> <nickname> [token]
# keytype: rsa2048 | ecdsa-p256 | ed25519
# If token is given, generates into that named token (-h); otherwise uses
# the default/internal token.
kt_gen_cert() {
  local profile="$1" pwfile="$2" noise="$3" keytype="$4" nickname="$5" token="${6:-}"
  local keyargs=()
  case "$keytype" in
    rsa2048) keyargs=(-k rsa -g 2048 -Z SHA256) ;;
    ecdsa-p256) keyargs=(-k ec -q nistp256 -Z SHA256) ;;
    ed25519) keyargs=(-k ed) ;;
    *)
      echo "kryoptic-tests: unknown keytype $keytype" >&2
      return 1
      ;;
  esac
  local hargs=()
  if [ -n "$token" ]; then
    hargs=(-h "$token")
  fi
  "$CERTUTIL" -S -d "sql:${profile}" "${hargs[@]}" -n "$nickname" -x \
    -t "CTu,Cu,Cu" -s "CN=${nickname}" "${keyargs[@]}" -v 12 \
    -z "$noise" -f "$pwfile" < /dev/null > /dev/null 2>&1
}

# kt_cert_flag_and_nickname <keytype> <plain-nickname>
# Echoes "<flag> <nickname>" for selfserv's/tstclnt's type-specific cert
# flags: -n for RSA, -e for EC (covers both ECDSA and Ed25519 -- NSS
# categorizes certs by key type, not by curve).
kt_selfserv_cert_flag() {
  case "$1" in
    rsa2048) printf '%s\n' "-n" ;;
    ecdsa-p256 | ed25519) printf '%s\n' "-e" ;;
    *)
      echo "kryoptic-tests: unknown keytype $1" >&2
      return 1
      ;;
  esac
}

kt_cleanup_profile() {
  local profile="$1"
  [ -n "$profile" ] && [ -d "$profile" ] && rm -rf "$profile"
}
