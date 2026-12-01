/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

// Tests for registering a non-softoken, library-backed PKCS#11 module (e.g.
// kryoptic) as an NSS "internal" module alongside softoken, and for the
// FIPS/non-FIPS selection logic in SECMOD_AddModuleToList,
// secmod_SwapInternalModuleIfNeeded and SECMOD_GetInternalModule.
//
// The real kryoptic module's shared library path is supplied via the
// KRYOPTIC_NONFIPS_SO environment variable. Tests that need it are skipped
// if the variable isn't set, so this suite is a no-op on configurations that
// don't build/install kryoptic (see CI for where it's provided).

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "nss.h"
#include "pk11pub.h"
#include "prenv.h"
#include "prerror.h"
#include "secerr.h"
#include "secmod.h"
#include "secmodt.h"

#include "nss_scoped_ptrs.h"
#include "util.h"
#include "gtest/gtest.h"

namespace nss_test {

// PR_SetEnv strings must have static storage (see pk11_auth_unittest.cc).
// NSS_FIPS is NSS's own documented mechanism for forcing the system FIPS
// state (see NSS_GetSystemFIPSEnabled() in lib/util/secport.c); driving it
// directly lets these tests exercise both the FIPS and non-FIPS internal
// module selection branches deterministically, without a real FIPS-enabled
// kernel.
static const char kFipsOn[] = "NSS_FIPS=1";
static const char kFipsOff[] = "NSS_FIPS=0";
static const char kFipsUnset[] = "NSS_FIPS=";

static void SetFips(const char* env) {
  ASSERT_EQ(PR_SUCCESS, PR_SetEnv(env));
}

// NSS_FIPS is a no-op on a build compiled with NSS_FIPS_DISABLED (see the
// #ifndef guard around NSS_GetSystemFIPSEnabled()'s body in
// lib/util/secport.c): SECMOD_GetSystemFIPSEnabled() then always returns
// false, regardless of the env var. Probe for that instead of hardcoding
// it, so these tests degrade to a skip (not a spurious failure) on such a
// build, and still run on one built with --enable-fips.
static bool CanSimulateFipsMode() {
  PR_SetEnv(kFipsOn);
  bool enabled = SECMOD_GetSystemFIPSEnabled();
  PR_SetEnv(kFipsUnset);
  return enabled;
}

class InternalModuleTest : public ::testing::Test {
 protected:
  InternalModuleTest() : workDir_("InternalModuleTest.d-") {}

  void SetUp() override {
    // Keep a genuine owned reference to the module that was internal before
    // this test started, so it can be restored in TearDown.
    // SECMOD_GetInternalModule() returns a borrowed pointer.
    original_.reset(SECMOD_ReferenceModule(SECMOD_GetInternalModule()));
    ASSERT_NE(nullptr, original_);
    PR_SetEnv(kFipsUnset);
  }

  void TearDown() override {
    PR_SetEnv(kFipsUnset);
    // Restore the original internal module before unloading anything that
    // may have become the active internal module, so internalModule never
    // dangles.
    if (original_) {
      SECMOD_SetInternalModule(original_.get());
    }
    // Each entry here holds the one reference SECMOD_LoadUserModule returned
    // to us. Release it explicitly (in addition to removing a successfully
    // loaded module from the module list below) or the underlying PKCS#11
    // library is never finalized/unloaded, and a later test that tries to
    // load the same shared library again gets CKR_CRYPTOKI_ALREADY_INITIALIZED.
    for (SECMODModule* mod : loadedModules_) {
      if (mod->loaded) {
        // SECMOD_DeleteModule refuses to remove a module flagged internal.
        // These modules are test-only fixtures that are never the real
        // production internal module once restored above, so it's safe to
        // clear the flag directly to allow full unload.
        mod->internal = PR_FALSE;
        int type;
        EXPECT_EQ(SECSuccess, SECMOD_DeleteModule(mod->commonName, &type));
      }
      SECMOD_DestroyModule(mod);
    }
    for (const std::string& path : tempFiles_) {
      unlink(path.c_str());
    }
  }

  // Writes a minimal kryoptic TOML config with a single sqlite-backed slot
  // rooted in this test's scratch directory, and returns the parameters=
  // value (kryoptic_conf=<path>) to embed in a module spec.
  std::string WriteKryopticConfig(const std::string& tag) {
    std::string confPath = workDir_.GetPath() + "/" + tag + ".conf";
    std::string dbPath = workDir_.GetPath() + "/" + tag + ".sql";
    std::ofstream conf(confPath);
    conf << "[[slots]]\n"
         << "slot = 0\n"
         << "dbtype = \"sqlite\"\n"
         << "dbargs = \"" << dbPath << "\"\n";
    conf.close();
    tempFiles_.push_back(confPath);
    tempFiles_.push_back(dbPath);
    return "kryoptic_conf=" + confPath;
  }

  static std::string BuildModuleSpec(const std::string& name,
                                     const std::string& library,
                                     const std::string& parameters, bool fips,
                                     long cipherOrder) {
    std::ostringstream nss;
    nss << "flags=internal,critical";
    if (fips) {
      nss << ",FIPS";
    }
    nss << " cipherOrder=" << cipherOrder;
    std::ostringstream spec;
    spec << "library=\"" << library << "\" name=\"" << name
         << "\" parameters=\"" << parameters << "\" NSS=\"" << nss.str()
         << "\"";
    return spec.str();
  }

  // Loads `library` as a second internal module. The returned pointer is
  // borrowed: TearDown releases the owning reference for every module
  // recorded in loadedModules_.
  SECMODModule* LoadInternalModule(const std::string& name,
                                   const std::string& library,
                                   const std::string& parameters, bool fips,
                                   long cipherOrder) {
    std::string spec =
        BuildModuleSpec(name, library, parameters, fips, cipherOrder);
    // SECMOD_LoadUserModule takes a non-const char*.
    std::vector<char> specBuf(spec.begin(), spec.end());
    specBuf.push_back('\0');
    SECMODModule* mod =
        SECMOD_LoadUserModule(specBuf.data(), nullptr, PR_FALSE);
    if (mod) {
      loadedModules_.push_back(mod);
    }
    return mod;
  }

  // Path to the real, non-FIPS kryoptic shared library, or empty if not
  // configured in this environment.
  static std::string KryopticNonFipsSo() {
    const char* path = PR_GetEnvSecure("KRYOPTIC_NONFIPS_SO");
    return path ? std::string(path) : std::string();
  }

  // Path to a real, FIPS-feature-built kryoptic shared library, or empty if
  // not configured (this is only available where both a non-FIPS and a FIPS
  // kryoptic build/package are installed, e.g. in CI; see .gitlab-ci.yml).
  static std::string KryopticFipsSo() {
    const char* path = PR_GetEnvSecure("KRYOPTIC_FIPS_SO");
    return path ? std::string(path) : std::string();
  }

  ScopedUniqueDirectory workDir_;
  ScopedSECMODModule original_;
  std::vector<SECMODModule*> loadedModules_;
  std::vector<std::string> tempFiles_;
};

TEST_F(InternalModuleTest, IsSoftokenModuleMacro) {
  EXPECT_TRUE(SECMOD_IsSoftokenModule(original_->commonName));
  EXPECT_FALSE(SECMOD_IsSoftokenModule("kryoptic"));
  EXPECT_FALSE(SECMOD_IsSoftokenModule(""));
}

TEST_F(InternalModuleTest, NonSoftokenModuleOutranksSoftokenByCipherOrder) {
  std::string kryopticSo = KryopticNonFipsSo();
  if (kryopticSo.empty()) {
    GTEST_SKIP() << "KRYOPTIC_NONFIPS_SO not set";
  }
  std::string params = WriteKryopticConfig("outranks");
  // Higher than softoken's default cipherOrder (100).
  SECMODModule* kryoptic = LoadInternalModule("TestKryoptic", kryopticSo,
                                              params, /*fips=*/false, 200);
  ASSERT_NE(nullptr, kryoptic);
  ASSERT_TRUE(kryoptic->loaded) << PORT_ErrorToName(PORT_GetError());

  SetFips(kFipsOff);
  SECMODModule* active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestKryoptic", active->commonName);

  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_NE(nullptr, slot);
  EXPECT_STREQ("TestKryoptic", PK11_GetModule(slot.get())->commonName);
}

TEST_F(InternalModuleTest, FipsStateSelectsMatchingInternalModule) {
  std::string kryopticSo = KryopticNonFipsSo();
  if (kryopticSo.empty()) {
    GTEST_SKIP() << "KRYOPTIC_NONFIPS_SO not set";
  }
  if (!CanSimulateFipsMode()) {
    GTEST_SKIP() << "NSS_FIPS has no effect on this build (likely built "
                    "with NSS_FIPS_DISABLED)";
  }
  std::string nonFipsParams = WriteKryopticConfig("fipssel-nonfips");
  // Give the wrong-FIPS-state module a *higher* cipherOrder to confirm the
  // isFIPS match takes priority over cipherOrder, not the other way around.
  SECMODModule* nonFips =
      LoadInternalModule("TestKryopticNonFips", kryopticSo, nonFipsParams,
                         /*fips=*/false, 150);
  ASSERT_NE(nullptr, nonFips);
  ASSERT_TRUE(nonFips->loaded) << PORT_ErrorToName(PORT_GetError());

  SECMODModule* fipsStandin = LoadInternalModule(
      "TestKryopticFipsStandin", DLL_PREFIX "pkcs11testmodule." DLL_SUFFIX, "",
      /*fips=*/true, 250);
  ASSERT_NE(nullptr, fipsStandin);
  ASSERT_TRUE(fipsStandin->loaded) << PORT_ErrorToName(PORT_GetError());

  SetFips(kFipsOff);
  SECMODModule* active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestKryopticNonFips", active->commonName);

  SetFips(kFipsOn);
  active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestKryopticFipsStandin", active->commonName);

  SetFips(kFipsOff);
  active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestKryopticNonFips", active->commonName);
}

TEST_F(InternalModuleTest, CipherOrderTieBreakAmongSameFipsState) {
  std::string kryopticSo = KryopticNonFipsSo();
  if (kryopticSo.empty()) {
    GTEST_SKIP() << "KRYOPTIC_NONFIPS_SO not set";
  }
  std::string params = WriteKryopticConfig("tiebreak");
  SECMODModule* lower = LoadInternalModule("TestKryopticLower", kryopticSo,
                                           params, /*fips=*/false, 150);
  ASSERT_NE(nullptr, lower);
  ASSERT_TRUE(lower->loaded) << PORT_ErrorToName(PORT_GetError());

  SECMODModule* higher = LoadInternalModule(
      "TestKryopticHigher", DLL_PREFIX "pkcs11testmodule." DLL_SUFFIX, "",
      /*fips=*/false, 250);
  ASSERT_NE(nullptr, higher);
  ASSERT_TRUE(higher->loaded) << PORT_ErrorToName(PORT_GetError());

  SetFips(kFipsOff);
  SECMODModule* active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestKryopticHigher", active->commonName);
}

TEST_F(InternalModuleTest, SetInternalModuleDirectly) {
  std::string kryopticSo = KryopticNonFipsSo();
  if (kryopticSo.empty()) {
    GTEST_SKIP() << "KRYOPTIC_NONFIPS_SO not set";
  }
  std::string params = WriteKryopticConfig("setdirect");
  // Low cipherOrder so it would *not* win automatic selection, to prove
  // SECMOD_SetInternalModule is an explicit override, not a side effect of
  // loading.
  SECMODModule* kryoptic =
      LoadInternalModule("TestKryopticSetDirect", kryopticSo, params,
                         /*fips=*/false, 1);
  ASSERT_NE(nullptr, kryoptic);
  ASSERT_TRUE(kryoptic->loaded) << PORT_ErrorToName(PORT_GetError());

  // SECMOD_GetInternalModule() calls secmod_SwapInternalModuleIfNeeded()
  // first, which swaps away from whatever's currently internal if its
  // isFIPS doesn't match the ambient (possibly forced) system FIPS state.
  // So each check below forces the ambient state to match the *specific*
  // module it's about to verify is active, rather than one fixed value for
  // the whole test: when this suite runs under a real system FIPS mode
  // (NSS_FIPS=1 on a --enable-fips build, as test-real-fips-mode does),
  // original_ (softoken, captured in SetUp before this test touches
  // anything) already has isFIPS=true, while kryoptic here is loaded with
  // isFIPS=false -- a single fixed ambient state would make one of the two
  // checks spuriously swap away from the module it's trying to confirm.
  SetFips(original_->isFIPS ? kFipsOn : kFipsOff);
  ASSERT_STREQ(original_->commonName, SECMOD_GetInternalModule()->commonName);

  SECMOD_SetInternalModule(kryoptic);
  SetFips(kryoptic->isFIPS ? kFipsOn : kFipsOff);
  EXPECT_STREQ("TestKryopticSetDirect", SECMOD_GetInternalModule()->commonName);

  SECMOD_SetInternalModule(original_.get());
  SetFips(original_->isFIPS ? kFipsOn : kFipsOff);
  EXPECT_STREQ(original_->commonName, SECMOD_GetInternalModule()->commonName);
}

// Same as FipsStateSelectsMatchingInternalModule, but using a real
// FIPS-feature-built kryoptic library (KRYOPTIC_FIPS_SO) instead of the
// pkcs11testmodule stand-in, so the actual non-FIPS/FIPS kryoptic pair this
// feature targets is exercised end to end. Skipped unless both real
// variants are configured (see .gitlab-ci.yml).
TEST_F(InternalModuleTest, RealKryopticFipsVariantSelectsCorrectly) {
  std::string nonFipsSo = KryopticNonFipsSo();
  std::string fipsSo = KryopticFipsSo();
  if (nonFipsSo.empty() || fipsSo.empty()) {
    GTEST_SKIP() << "KRYOPTIC_NONFIPS_SO and/or KRYOPTIC_FIPS_SO not set";
  }
  if (!CanSimulateFipsMode()) {
    GTEST_SKIP() << "NSS_FIPS has no effect on this build (likely built "
                    "with NSS_FIPS_DISABLED)";
  }
  std::string nonFipsParams = WriteKryopticConfig("realfips-nonfips");
  std::string fipsParams = WriteKryopticConfig("realfips-fips");

  SECMODModule* nonFips = LoadInternalModule(
      "TestRealKryopticNonFips", nonFipsSo, nonFipsParams, /*fips=*/false, 150);
  ASSERT_NE(nullptr, nonFips);
  ASSERT_TRUE(nonFips->loaded) << PORT_ErrorToName(PORT_GetError());

  SECMODModule* fips = LoadInternalModule("TestRealKryopticFips", fipsSo,
                                          fipsParams, /*fips=*/true, 150);
  ASSERT_NE(nullptr, fips);
  ASSERT_TRUE(fips->loaded) << PORT_ErrorToName(PORT_GetError());

  SetFips(kFipsOff);
  SECMODModule* active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestRealKryopticNonFips", active->commonName);

  SetFips(kFipsOn);
  active = SECMOD_GetInternalModule();
  ASSERT_NE(nullptr, active);
  EXPECT_STREQ("TestRealKryopticFips", active->commonName);
}

}  // namespace nss_test
