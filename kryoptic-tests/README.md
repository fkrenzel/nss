# kryoptic-tests

Downstream, kryoptic-specific TLS test suite for this NSS fork. **This is
not part of NSS's own test suite and is not intended to go upstream** — it
exists to validate [kryoptic](https://github.com/latchset/kryoptic), a Rust
PKCS#11 software token, as NSS's TLS crypto backend across ciphersuites, key
types, and TLS versions, using real `selfserv`/`tstclnt` handshakes against
the actual compiled NSS libraries.

Nothing here existed before this NSS fork's internal-module-selection work
(`lib/pk11wrap/pk11util.c`, `pk11pars.c`, `pk11slot.c`) and this test suite:
kryoptic's own CI (`.github/workflows/`) never drives NSS or a live TLS
handshake at all, so this is genuinely new coverage.

## Two module roles

- **`secondary`**: kryoptic is loaded alongside softoken via `modutil`, not
  flagged `internal`. Certs/keys are addressed explicitly as
  `"Kryoptic Soft Token:<nickname>"`. Works against *any* NSS build —
  doesn't exercise the internal-module-selection patch at all.
- **`primary`**: kryoptic (or `fips-provider`'s `fipstokn.so` for the FIPS
  variant) is registered as NSS's *internal* module via `cipherOrder`/
  `isFIPS`, outranking softoken. Certs are resolved via plain nickname
  lookup through `PK11_GetInternalKeySlot()`, matching a real deployment
  where kryoptic silently *is* NSS's crypto backend.

Both matter: `secondary` proves kryoptic's own crypto operations work
end-to-end over TLS; `primary` additionally exercises the ephemeral
key-schedule operations (HKDF derives, etc.) that NSS only ever used to run
on softoken, and that's where the most interesting gaps show up.

## PKCS#11-level scenarios (`pkcs11-scenarios.sh`)

`run-matrix.sh` proves kryoptic works as NSS's crypto backend over real TLS
handshakes. `pkcs11-scenarios.sh` is narrower and complements it: a fixed
set of certutil/pk12util-level operations, found while running NSS's own
upstream test suite against kryoptic (`kryoptic-tests/upstream-suite/`),
each paired with a closely similar operation confirmed to still pass. A
scenario flipping its result (a kryoptic fix landing, or a regression) is
immediately visible instead of only showing up as a diff deep in some
other suite's log.

```sh
export DIST=/path/to/dist
export KRYOPTIC_NONFIPS_SO=/path/to/libkryoptic_pkcs11.so
export KRYOPTIC_INIT_TOOL=/path/to/kryoptic_init
kryoptic-tests/pkcs11-scenarios.sh
```

Always runs in `primary` role (kryoptic as NSS's internal module) --
that's where every one of these findings was observed; none of them are
specific to the `secondary` role.

## Running locally

```sh
export DIST=/path/to/dist            # built via ./build.sh --dist=$DIST
export KRYOPTIC_NONFIPS_SO=/path/to/libkryoptic_pkcs11.so
export KRYOPTIC_INIT_TOOL=/path/to/kryoptic_init   # kryoptic's tools/softhsm/test_init.rs binary
export KRYOPTIC_MODULE_ROLE=secondary # or: primary
kryoptic-tests/run-matrix.sh
```

Optional:
- `KRYOPTIC_FIPS_SO` + `KRYOPTIC_VARIANT=fips` — test the FIPS kryoptic/
  fips-provider variant instead of the default non-FIPS one.
- `KT_PROTOCOLS="tls1.2 tls1.3"` (default: both)
- `KT_KEYTYPES="rsa2048 ecdsa-p256 ed25519"` (default: all three)
- `KT_CIPHER_FILTER="0x1301|0xc02b"` — grep -E pattern on hex cipher IDs,
  for a quick smoke run instead of the full matrix.

`kryoptic_init` is kryoptic's own token-initialization tool (built from
`tools/softhsm/test_init.rs` in the kryoptic repo as the `kryoptic_init`
binary). It's required because a fresh kryoptic token starts uninitialized
(`CKR_TOKEN_NOT_INITIALIZED`), and NSS never drives `C_InitToken` itself for
a module it hasn't already decided is usable — this must happen out of band
before NSS (`modutil`/`certutil`) ever touches the token, or NSS marks the
slot permanently disabled for the life of the process.

## Known current findings

These are real, reproducible results from running this suite — not harness
bugs. Findings 2 and 4 were observed to *differ* between a locally-built
kryoptic 1.5.0 and the Fedora rawhide `kryoptic`/`fips-provider` packages
(1.5.5) used in CI, so treat the exact set of failing rows as
version-dependent, not a fixed list. Treat new FAILs for ed25519/static-ECDH
rows, or in `primary` role, as plausible until the upstream fixes below
land; a sudden PASS is a signal a fix shipped.

1. **kryoptic case-sensitivity bug blocking `primary` role entirely**
   (reported upstream, workaround applied here). kryoptic's
   `conf_from_args` (`kryoptic/src/config.rs:487`) checks for the substring
   `"configDir="` (capital D), but NSS's actual internal-module init string
   always uses lowercase `"configdir="`. Since NSS's secmod-db reader
   (`lib/util/utilmod.c`) unconditionally overrides any `internal`-flagged
   module's `parameters=` with this string, kryoptic's heuristic never
   matched and `C_Initialize` failed with `CKR_TOKEN_NOT_PRESENT`. Worked
   around *in this NSS fork* (`lib/nss/nssinit.c`, see the comment there) by
   capitalizing NSS's own string — safe because softoken's own parser
   matches case-insensitively (`NSSUTIL_HANDLE_STRING_ARG` uses
   `PORT_Strncasecmp`). Remove that workaround once kryoptic's own check is
   fixed upstream. `kt_setup_primary` in `common.sh` actually avoids the
   override altogether (see below), so this fix isn't required for this
   suite's own `primary` jobs to work — but it's worth keeping until
   kryoptic is fixed, since a naive production config (plain
   `parameters=kryoptic_conf=...`, not double-quoted) would otherwise hit
   the exact same bug.

2. **`primary` role: some TLS 1.3 key-schedule derives can fail**
   (`CKR_MECHANISM_PARAM_INVALID` from kryoptic's `C_DeriveKey`). When
   kryoptic is the internal module, NSS routes not just the certificate's
   signing key but also the *ephemeral* HKDF derives that build the TLS 1.3
   key schedule through it (`PK11_GetInternalSlot()` calls in
   `lib/ssl/tls13con.c`) — previously those always ran on softoken.
   Against a locally-built kryoptic 1.5.0, *every* TLS 1.3 row failed this
   way in `primary` role. Against the Fedora rawhide `kryoptic` 1.5.5
   package used in CI, most TLS 1.3 rows actually **pass** in `primary`
   role (matching `secondary` role), with only ed25519 (see #3) and one
   isolated row (`TLS_AES_256_GCM_SHA384` with an RSA cert) failing. This
   strongly suggests the gap is narrower than first thought and/or was
   partially fixed upstream between those versions — not yet root-caused
   to a specific mechanism/label either way.

3. **Ed25519 server certs fail in both roles**
   (`SSL_ConfigServerCert` returns `SEC_ERROR_INVALID_ARGS` at config time,
   before any connection attempt). Not yet root-caused; could be an NSS-side
   gap specific to Ed25519 certs on a non-default token, or a kryoptic
   attribute-reporting gap `SSL_ConfigServerCert` doesn't tolerate.

4. **`primary` role with the FIPS variant (`fips-provider`'s `fipstokn.so`
   as the internal module) fails certificate generation entirely**, for
   every key type (RSA, ECDSA, Ed25519) — seen in CI against the Fedora
   rawhide `fips-provider` package. Not yet root-caused; could be related to
   the same key-schedule/attribute gaps above, or something specific to
   `fipstokn.so`'s FIPS-mode key handling. `kryoptic:primary-fips` in CI is
   `allow_failure: true` accordingly.

5. **Static ECDH suites (`TLS_ECDH_*`, as opposed to `TLS_ECDHE_*`) are not
   covered**, and will show as FAIL — this is a gap in this harness's cert
   provisioning, not a finding about kryoptic. Static ECDH uses the
   certificate's own key directly for key agreement, which needs a cert
   issued with `keyAgreement` usage; `kt_gen_cert` only generates
   general-purpose ECDSA-signing certs. Left as a known limitation rather
   than pursued further.

## Harness quirks worked around (not kryoptic bugs)

Found while building this suite; recorded so nobody "rediscovers" them by
reintroducing the same bugs:

- `echo "-n"` / `echo "-e"` print **nothing**, because bash's `echo`
  interprets a lone `"-n"`/`"-e"` argument as its own flag rather than
  literal text. Use `printf '%s\n' "-n"` instead (see
  `kt_selfserv_cert_flag` in `common.sh`).
- `certutil -k ec -q ed25519` fails ("Unrecognized elliptic curve
  ed25519") — Ed25519 is a separate key type, not an EC curve name; use
  `-k ed` instead (see `kt_gen_cert`).
- `selfserv`/`tstclnt -V <ver>:<ver>` with an **exact** matching min and max
  (e.g. `-V tls1.2:tls1.2`) reliably hangs the handshake. An open-ended min
  with the desired max (e.g. `-V :tls1.2`) pins the same effective version
  and works correctly. TLS 1.3-only ciphers don't need `-V` at all.
- `tstclnt` routinely never exits on its own after a successful exchange
  (unrelated to kryoptic), so judge success from the actual response
  content (`HTTP/1.0 200` with no `SSL_ERROR_`/connection-refused text),
  never from its exit code.
- Piping the HTTP request into `tstclnt` (`printf ... | tstclnt ...`) races
  with its own startup/read timing often enough to silently lose the
  response even on an otherwise-successful handshake. Use a here-string
  (`tstclnt ... <<< $'GET / HTTP/1.0\r\n\r\n'`) instead.
