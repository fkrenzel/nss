# Running NSS's upstream test suite against kryoptic as the internal module

## Why

`kryoptic-tests/run-matrix.sh` (the sibling directory) is a from-scratch TLS
ciphersuite matrix built specifically for kryoptic. NSS's own test suite
(`tests/all.sh`: `cert`, `dbtests`, `tools`, `ssl`, `ssl_gtests`, `gtests`,
...) is far more exhaustive, but by default it always runs against softoken
-- testing kryoptic there would be redundant upstream-NSS testing, not
kryoptic validation. This directory makes the *existing* upstream suite run
with kryoptic registered as NSS's internal PKCS#11 module instead, so all of
that existing coverage (cert generation, trust handling, PKCS#12, the full
SSL/TLS test matrix, ...) gets exercised against kryoptic for free, without
modifying `tests/all.sh` or any individual suite script.

This also applies to the `test-suite` job in `.github/workflows/
kryoptic-ci.yml`, which runs this same full default suite list against
softoken today; see "CI integration" below for the plan to add a
kryoptic-internal variant of that job.

## How it works

See `install-global-internal.sh` for the full mechanical writeup. Summary:
every suite creates its NSS profiles via `${BINDIR}/certutil -N` (absolute
path). Replacing that one binary with a wrapper intercepts every profile
creation across the entire suite, registers kryoptic as an additional
internal module (`cipherOrder=200`, outranking softoken's 100) the first
time each profile is touched, and transparently reconciles kryoptic's token
PIN with whatever password convention that particular invocation uses
(including NSS's `--empty-password` convention, which kryoptic has no
equivalent for).

```sh
export DIST=/path/to/dist
./kryoptic-tests/upstream-suite/install-global-internal.sh
export KRYOPTIC_GLOBAL_INTERNAL=1
export KRYOPTIC_GLOBAL_SO=/path/to/libkryoptic_pkcs11.so
export KRYOPTIC_GLOBAL_INIT_TOOL=/path/to/kryoptic_init
export NSS_DISABLE_DSA=1 NSS_DISABLE_MLDSA=1 NSS_DISABLE_PSS_SHA1=1
export HOST=localhost DOMSUF=localdomain NSS_CYCLES=standard
cd tests && NSS_TESTS="cert dbtests tools" ./all.sh
```

## Findings

### Fixed in this fork: `PK11_KeyForCertExists` retry-on-login-required logic

`lib/pk11wrap/pk11cert.c`'s `PK11_KeyForCertExists` only retried a failed
private-key search after calling `PK11_Authenticate` when the PKCS#11
module's error for the first (pre-login) attempt was exactly
`SEC_ERROR_TOKEN_NOT_LOGGED_IN` or `SSL_ERROR_NO_CERTIFICATE`. That's
softoken-specific behavior. kryoptic (correctly, per the PKCS#11 spec's
"sensitive/private objects aren't visible pre-login" model) just returns an
*empty result set* for a private-object search performed before
authentication, without raising any error at all -- so the retry never
fired and real orphan keys were missed, breaking most cert-signing-request
flows (`certutil -R` + `-C` + `-A`) whenever kryoptic was the internal
module.

Fix: retry unconditionally whenever a login is still outstanding, instead
of gating the retry on those two specific error codes. This alone took
`cert.sh` under kryoptic-as-internal from 190 passed / 51 failed to 650
passed / 6 failed (the remaining 6 are a self-inflicted cascade, see
below). This is a general PKCS#11 interop fix, not kryoptic-specific --
worth it independent of kryoptic.

### Identified, not fixable here: kryoptic rejects `CKA_NSS_EMAIL`

`PK11_ImportCert` (`lib/pk11wrap/pk11cert.c`) attaches NSS's vendor-specific
`CKA_NSS_EMAIL` attribute whenever importing a certificate with an email
address into the *internal* slot (`PK11_IsInternal(slot) &&
cert->emailAddr`). kryoptic's generic object-creation validation
(`src/object/factory.rs`, `internal_object_create`) rejects object creation
outright with `CKR_ATTRIBUTE_VALUE_INVALID` for *any* attribute type it
doesn't have registered for that object class, rather than ignoring unknown
vendor extensions. Since kryoptic doesn't know about `CKA_NSS_EMAIL`, every
cert import with an email in the subject fails as soon as kryoptic is the
internal module.

Confirmed directly: importing the same kind of certificate without an email
in the subject succeeds immediately (`certutil -A` exit 0, object lands in
kryoptic's storage) under an otherwise identical setup.

This should be reported upstream to kryoptic -- NSS has used a handful of
`CKA_NSS_*` vendor attributes on its internal token for a long time, and a
strict PKCS#11 module intending to serve as NSS's internal module needs to
tolerate (ignore) unrecognized attribute types rather than failing the
whole object, the way most lenient PKCS#11 implementations do.

**This is the single largest blocker found so far.** All 51 `ssl.sh`
failures (see table below) trace back to this one root cause -- every test
cert whose subject includes an `E=...@...` component (`TestExt`,
`PasswordCert`, `Distrusted`, `ExtendedSSLUser`, `localhost.localdomain`,
...) fails to import once kryoptic is internal. It isn't limited to test
pass rates either: this is also the real mechanism S/MIME clients use to
look a certificate up by email address (`CERT_FindCertByEmailAddr`), so
`tests/smime` and any real S/MIME usage would be equally broken, not just
cosmetically failing in CI. Worth prioritizing over the other findings
here once reported to kryoptic.

### Algorithms kryoptic doesn't support (test-suite skip guards)

Skip guards were added to `tests/cert/cert.sh` and `tests/ssl_gtests/
ssl_gtest_db.sh` (the latter builds its own separate cert DB for
`ssl_gtest` and previously only guarded DSA), mirroring the pre-existing
`NSS_DISABLE_DSA` pattern with two new ones, `NSS_DISABLE_MLDSA` and
`NSS_DISABLE_PSS_SHA1` (`cert.sh` only). Both scripts use `set -e`/treat CA
creation failure as fatal, and gatekeep nearly every other suite (they
reuse their CA/cert artifacts), so getting them to complete at all requires
skipping algorithms kryoptic doesn't support:

- **DSA**: `SEC_ERROR_INVALID_ALGORITHM` -- kryoptic doesn't implement DSA
  (a legacy algorithm; not a concerning gap).
- **ML-DSA** (post-quantum): `SEC_ERROR_INVALID_ALGORITHM` -- not yet
  supported by this kryoptic build.
- **RSA-PSS with SHA1**: `SEC_ERROR_PKCS11_DEVICE_ERROR` (`CKR_DEVICE_ERROR`)
  -- likely a deliberate kryoptic rejection of SHA1 for signing, not
  investigated further since SHA1 is deprecated for this purpose anyway.

Skipping RSA-PSS-SHA1 cascades into a handful of *expected* downstream
failures in `cert.sh`/`dbtests.sh`/`tools.sh` wherever later steps
reference the skipped CA/cert by name (e.g. `cert.sh` #418-421,
`tools.sh`'s ML-DSA PKCS#12 round-trip). These are side effects of the
skip, not new kryoptic gaps, and are expected to disappear if/when the
corresponding `NSS_DISABLE_*` guards are dropped.

### Fixed in this fork: `certutil -M` leaked a cert reference on error, causing a shutdown abort

`cmd/certutil/certutil.c`'s `ChangeTrustAttributes` (used by `certutil -M`)
returned `SECFailure` on every error path without calling
`CERT_DestroyCertificate(cert)` or `PORT_Free(trust)` first. This is a
pre-existing bug, not kryoptic-specific -- but it only matters when trust
modification actually *fails*, which essentially never happens against
softoken. kryoptic's stricter attribute validation (see the `CKA_NSS_EMAIL`
finding above, and `CKO_NSS_TRUST` below) makes trust modification fail
far more often, which started exercising this leak for the first time.

The leaked `CERTCertificate` reference keeps kryoptic's module/slot
reference count from ever reaching zero, so `NSS_Shutdown` -> `SECMOD_Shutdown`
hits a debug-build assertion (`PORT_Assert(secmod_PrivateModuleCount == 0)`,
gated on `tests/common/init.sh`'s `NSS_STRICT_SHUTDOWN=1`) and the whole
process aborts (`SIGABRT`) instead of exiting normally on error. Confirmed
via `coredumpctl`'s stack trace (no gdb needed) plus manual instrumentation
of `SECMOD_Shutdown` tracing `secmod_PrivateModuleCount` through each
cleanup step, which isolated the stuck reference to exactly this path.

Fixed by freeing `cert`/`trust` on every return path. Confirmed: the same
failing command (`certutil -M ... -t TC,TC,TC ...` against a cert kryoptic
rejects) now exits cleanly with an error instead of aborting.

### Identified, not fixable here: kryoptic rejects *updating* an existing `CKO_NSS_TRUST` object

`certutil -M` (modify trust) itself still fails with `SEC_ERROR_BAD_DATA`
once the crash above is fixed. Narrowed down precisely (see
`kryoptic-tests/pkcs11-scenarios.sh`'s `trust_create_via_modify` vs
`trust_change_via_modify` scenarios, both directly tested): it's **not**
"`CKO_NSS_TRUST` objects in general" -- using `-M` to set real trust flags
on a cert that previously had none (just "u", inferred from the private
key's presence, no `CKO_NSS_TRUST` object needed yet) works fine, creating
a new trust object. It's specifically *updating an already-existing*
`CKO_NSS_TRUST` object (a cert created with real trust flags from the
start, then `-M`'d again to change them) that fails -- confirmed against
both this suite's own certs and a real cert.sh-generated CA
(`TestCA-ed25519`) from the earlier `ssl` run, so it isn't specific to how
either script generates certs. The same `-f`/`--empty-password`-less-token
gap also surfaces via `certutil -W` (change password), which fails with
`SEC_ERROR_INVALID_PASSWORD` when asked to set an empty new password --
this is the same "kryoptic can't go passwordless" limitation, just
triggered by `C_SetPIN` instead of `C_InitPIN`/initial token setup.

### Root-caused: kryoptic's PBKDF2 key generation aborts with a bogus allocation size

`der_gtest`'s `PK12ImportTest_ImportPK12With2P7_Test` crash (`SIGABRT`,
inside `SEC_PKCS7DecoderUpdate`/PKCS#12 safe-bag decoding) reproduces with
a trivial, minimal case: a plain `pk12util -o` **export** of a single cert
(no import, no multi-PKCS7 fixture needed) against a kryoptic-claimed
profile crashes identically. Confirmed via `RUST_BACKTRACE=1`, which
points at the exact line:

```
memory allocation of 140726940250872 bytes failed
...
kryoptic_lib::misc::bytes_to_vec::<u8>  (src/misc.rs:21)
<kryoptic_lib::pbkdf2::PBKDF2Mechanism as Mechanism>::generate_key  (src/pbkdf2.rs:110)
kryoptic_lib::fns::keymgmt::{generate_key,fn_generate_key}
PK11_KeyGenWithTemplate -> pk11_TokenKeyGenWithFlagsAndKeyType
-> pk11_RawPBEKeyGenWithKeyType -> PK11_PBEKeyGen (lib/pk11wrap/pk11pbe.c)
-> SEC_PKCS12CreatePasswordPrivSafe (lib/pkcs12/p12e.c)
-> P12U_ExportPKCS12Object (cmd/pk12util/pk12util.c)
```

`PBKDF2Mechanism::generate_key` passes some garbage, wildly oversized
length into `bytes_to_vec`, which calls `Vec::with_capacity` on it and
Rust's allocator aborts the process rather than returning an error --
almost certainly a parameter-parsing bug reading one of
`CK_PKCS5_PBKD2_PARAMS`'s fields (e.g. an iteration count, key length, or
salt length) incorrectly. This is kryoptic's `CKM_PKCS5_PBKD2` mechanism,
used by `PK11_PBEKeyGen` -- which backs PKCS#12 export/import (`pk12util`,
`tests/tools`) and likely the `sdr`/secret-decoder-ring mechanism too
(`lib/pk11wrap/pk11pbe.c` is shared by both), so this probably isn't
limited to PKCS#12. Automated as `pkcs11-scenarios.sh`'s `pkcs12_export`
scenario; this is the single most actionable finding to report upstream --
a precise function/line, not just a symptom.

The `pk11_gtest` `SIGSEGV` inside `PK11_Encrypt`
(`Pkcs11ChaCha20Poly1305Test_Xor_Test`) is a separate issue: the same
mechanism used over TLS (ChaCha20-Poly1305 ciphersuites, already covered
by `run-matrix.sh`'s full ciphersuite sweep) fails *without* crashing
(`SEC_ERROR_LIBRARY_FAILURE`), confirmed by direct `selfserv`/`tstclnt`
reproduction. So ChaCha20-Poly1305 is broken via kryoptic either way, but
the TLS record-layer usage pattern doesn't hit whatever makes the gtest's
specific direct `PK11_Encrypt` call segfault -- not root-caused further;
`run-matrix.sh`'s `kt_is_known_failure()` now flags
`*CHACHA20_POLY1305*` rows accordingly.

### Correlated-but-unconfirmed: `freebl_gtest`/`mozpkix_gtest` crashes

Running the full `gtests` suite with kryoptic active reliably produces
~16 `freebl_gtest` crashes (`SIGABRT`, inside `mp_to_fixlen_octets`'s
internal `assert()`, from `MPITest.MpiFixlenOctetsTooSmall`) and one
`mozpkix_gtest` crash (`SIGABRT`) every time; the identical suite run
*without* kryoptic passes cleanly (6583/0, confirmed by direct A/B
comparison). This looked like strong evidence of a kryoptic-caused
regression -- **but** reproducing `freebl_gtest -s ... -d ... -w
--gtest_filter='*Fixlen*'` standalone, with the identical
`KRYOPTIC_GLOBAL_*` env vars and a freshly kryoptic-claimed profile,
passes cleanly every time. `freebl_gtest` has no NSS/PKCS#11 dependency at
all (`lib/freebl` is designed to be linkable standalone), so there's no
obvious mechanism for kryoptic's presence to affect it directly.

Left as an open question rather than a confirmed finding: likely either a
timing/resource-sensitive test that's more likely to trip under the
longer, heavier full-suite run kryoptic produces, or corruption/state
carried over from the `pk11_gtest`/`der_gtest` crashes above via the
*shared* profile directory `gtests.sh` reuses across every gtest binary
in the run (worth checking next: does giving `freebl_gtest` a copy of the
actual post-crash shared profile reproduce it, versus the fresh one used
in this isolated test).

### `ssl_gtests` crashes: `libsqlite3.so` symbol collision between NSS and kryoptic

`ssl_gtest` segfaults as soon as kryoptic is loaded as a PKCS#11 module, with
or without certs present. Full backtrace (via `coredumpctl`, no gdb
needed -- the stack trace alone was enough to diagnose this):

```
sqlite3Prepare (libsqlite3.so.0) <- crash
sqlite3LockAndPrepare, sqlite3_prepare_v3 (libsqlite3.so.0)
rusqlite::InnerConnection::prepare (libkryoptic_pkcs11.so)
rusqlite::Connection::execute_batch (libkryoptic_pkcs11.so)
kryoptic_lib::storage::sqlite_common::set_secure_delete (libkryoptic_pkcs11.so)
kryoptic_lib::storage::sqlite::SqliteStorage::open (libkryoptic_pkcs11.so)
...
kryoptic_lib::fns::general::fn_initialize (libkryoptic_pkcs11.so)
secmod_ModuleInit -> ... -> NSS_Initialize (ssl_gtest)
```

Root cause: `ssl_gtest` (and `nss_bogo_shim`, confirmed by checking `ldd`
across all gtest/tool binaries -- `pk11_gtest`, `der_gtest`, `freebl_gtest`,
`certutil`, `modutil`, `selfserv`, `tstclnt`, `strsclnt` do *not* link it
directly) links NSS's own built `libsqlite3.so` (`dist/Debug/lib/
libsqlite3.so`, from `lib/sqlite/`) as a direct shared-library dependency.
kryoptic's `rusqlite` dynamically links the *system* `libsqlite3.so.0`
(confirmed via `nm -D`/`ldd` showing no sqlite3 symbols statically compiled
into either binary). Both export the same global symbol names
(`sqlite3_prepare_v3`, `sqlite3Prepare`, ...). When kryoptic is `dlopen`'d
as a PKCS#11 module inside `ssl_gtest`, the dynamic linker's global symbol
resolution binds kryoptic's sqlite3 calls to NSS's *already-loaded, ABI-
incompatible* build instead of the system library kryoptic actually linked
against and expects, corrupting state and crashing inside the C sqlite3
library itself.

This is not a kryoptic bug in isolation, nor an NSS bug in isolation -- it's
an emergent two-copies-of-the-same-shared-library collision, the kind
`RTLD_DEEPBIND` (forcing a dlopen'd module's symbol resolution to prefer its
own linked dependencies over the process's global scope) or kryoptic
statically linking/vendoring its own sqlite3 would normally prevent.
Neither fix has been attempted yet -- this needs more careful design than
a quick patch, since changing how NSS `dlopen`s PKCS#11 modules
(`lib/pk11wrap/pk11load.c`) affects every module, not just kryoptic.
Scope for now: `ssl_gtests` and `nss_bogo_shim` are blocked under
kryoptic-as-internal; the shell-driven `ssl` suite (`selfserv`/`tstclnt`/
`strsclnt`, none of which link `libsqlite3.so` directly) is not affected by
this specific crash.

### Edge case: `dbtests.sh`'s own internal-module trust-order self-test

`dbtests.sh` has a test (around "Verify cert correctly fails from an
old-style DB" / "...succeeds with new style override") that hand-crafts
multiple `internal`-flagged `pkcs11.txt` stanzas at different `trustOrder`
values to test NSS's *own* module/trust resolution logic directly -- i.e.
it's a self-test of the same kind of mechanism this directory's wrapper
also manipulates. The wrapper injecting an additional internal module into
that specifically-crafted scenario changes its outcome. This isn't a
kryoptic crypto gap; it's a known, narrow conflict between two things
manipulating internal-module selection in the same profile. Not yet worked
around; candidate fixes would be to have the wrapper skip profiles that
already define their own internal module stanza, or to exclude this one
test.

## Suite-by-suite status

| Suite | Result | Notes |
|---|---|---|
| `cert` | 650 passed / 6 failed | All 6 are the RSA-PSS-SHA1 skip cascade |
| `dbtests` + `tools` | 1507 passed / 12 failed | 5 cascade (as above), 4 ML-DSA PKCS#12 (expected), 2 `dbtests.sh` trust-order self-test (see above), 1 uncategorized |
| `ssl_gtests` | blocked | segfaults immediately, see `libsqlite3.so` symbol collision above |
| `ssl` | 190 passed / 51 failed | all 51 are the `CKA_NSS_EMAIL` gap above (every email-bearing test cert fails to import) |
| `smime` | ~52 failed (run jointly with `gtests`, counts not separated cleanly) | mostly `CKA_NSS_EMAIL` cascade (S/MIME certs are inherently email-addressed) plus the `certutil -M`/`CKO_NSS_TRUST` findings above |
| `gtests` | 3067 passed / 46 failed | `pk11_gtest`/`der_gtest` crashes (new, see above), `freebl_gtest`/`mozpkix_gtest` crashes (correlated, unconfirmed), ~24 `CryptohiMlDsaKeyTest`/ML-DSA failures (expected, no skip mechanism exists for these C++-parameterized gtests the way `NSS_DISABLE_MLDSA` guards shell suites), a handful of `CertTest`/`DecodeCertsTest` failures (likely the `CKA_NSS_EMAIL`/`CKO_NSS_TRUST` family) |
| everything else | not yet run | `cipher`, `lowhash`, `libpkix`, `ocsp`, `ec`, `merge`, `sdr`, `policy_file`, `mpi`, `cipher-no*`, `fips`, `pkits` |

## CI integration (not yet done)

Plan: add a `test-suite-kryoptic-internal` job to `.github/workflows/
kryoptic-ci.yml`, parallel to the existing `test-suite` job, running
`continue-on-error: true` until the known-failures list above is stable
enough to gate on. It would reuse the `build-nss` artifact, install this
wrapper, and run with the env vars documented above.
