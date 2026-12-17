/*
Copyright NetFoundry Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package integration_test

import (
	"testing"
	"time"

	"github.com/openziti/ziti-tunnel-sdk-c/tests/integration/testutil"
	"github.com/stretchr/testify/require"
)

// the pre-reauth data-model consensus wait can take over 10s on slower machines
const reauthTestTimeout = 15 * time.Second

func TestMFAEnrollment(t *testing.T) {
	t.Run("enrollCompletesWithTotpRequiredPolicy", enrollCompletesWithTotpRequiredPolicy)
	t.Run("enrollRejectsInvalidTotp", enrollRejectsInvalidTotp)
}

func TestMFAReauthentication(t *testing.T) {
	t.Run("reauthAcceptsValidTotp", reauthAcceptsValidTotp)
	t.Run("reauthAcceptsRecoveryCode", reauthAcceptsRecoveryCode)
	t.Run("reauthRejectsRecoveryCodeReuse", reauthRejectsRecoveryCodeReuse)
	t.Run("reauthRejectsInvalidTotp", reauthRejectsInvalidTotp)
}

func TestRemoveMFA(t *testing.T) {
	t.Run("removeAcceptsValidTotp", removeAcceptsValidTotp)
	t.Run("removeAcceptsRecoveryCode", removeAcceptsRecoveryCode)
	t.Run("removeRejectsInvalidTotp", removeRejectsInvalidTotp)
}

func TestMFARecoveryCodes(t *testing.T) {
	t.Run("getMfaCodesReturnsValidCodes", getMfaCodesReturnsValidCodes)
	t.Run("getMfaCodesRejectsInvalidTotp", getMfaCodesRejectsInvalidTotp)
	t.Run("generateMfaCodesReplacesOldSet", generateMfaCodesReplacesOldSet)
	t.Run("recoveryFailsAfterAllCodesExhausted", recoveryFailsAfterAllCodesExhausted)
}

func TestMFAPostureCheck(t *testing.T) {
	t.Run("serviceAccessibleAfterMfa", serviceAccessibleAfterMfa)
	t.Run("restartWithTotpSatisfiesPosture", restartWithTotpSatisfiesPosture)
}

func enrollCompletesWithTotpRequiredPolicy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		// openziti/ziti#3496: enrolling TOTP from a partially authenticated session works on
		// ziti 2.0+, and only on the OIDC path. The legacy api-session path still rejects it,
		// on 2.0 as much as on 1.6, so the version alone does not decide this.
		if state.overlay.ZitiMajor < 2 {
			t.Skipf("MFA TOTP enrollment with TOTP-required auth policy requires ziti 2.0+; controller is v%d.%d (openziti/ziti#3496)", state.overlay.ZitiMajor, state.overlay.ZitiMinor)
		}
		state.overlay.RequireOidcAuth(t)

		name := "test_mfa_enable_totp_policy"
		jwt := state.overlay.GetJwtFromController(t, name)
		identityData := testutil.NewJwtIdentityData(name, jwt)
		addResp := state.zetClient.AddIdentity(t, identityData)
		addResp.AssertSuccess()

		enrollmentRequiredEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_required", name)

		enableResp := state.zetClient.EnableMFA(t, enrollmentRequiredEvent.Identifier)
		enableResp.AssertSuccess()

		challengeEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_challenge", name)
		challengeEvent.AssertSuccess()
		require.NotEmpty(t, challengeEvent.ProvisioningUrl, "enrollment_challenge ProvisioningUrl should be non-empty")
		require.NotEmpty(t, challengeEvent.RecoveryCodes, "enrollment_challenge RecoveryCodes should be non-empty")

		secret := testutil.ParseTOTPSecret(t, challengeEvent.ProvisioningUrl)
		code := testutil.GenerateTOTP(t, secret, time.Now())

		verifyResp := state.zetClient.VerifyMFA(t, enrollmentRequiredEvent.Identifier, code)
		verifyResp.AssertSuccess()

		updatedEvent := state.zetClient.WaitForIdentityEvent(t, "updated", name)
		updatedEvent.AssertMfaAuthenticated()

		verificationEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_verification", name)
		verificationEvent.AssertSuccess()
	})
}

func enrollRejectsInvalidTotp(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		name := "test_mfa_verify_invalid_totp"
		added := testutil.FetchAndEnrollJwt(t, state.overlay, state.zetClient, name)
		state.zetClient.WaitForControllerEvent(t, "connected", name)

		enableResp := state.zetClient.EnableMFA(t, added.Id.Identifier)
		enableResp.AssertSuccess()

		verifyResp := state.zetClient.VerifyMFA(t, added.Id.Identifier, "000000")
		verifyResp.AssertFail(500, "the token provided was invalid")
	})
}

func triggerReauthChallenge(t *testing.T, identifier, idName string) {
	// reauth can land on any controller; the preceding MFA write must be applied everywhere first
	state.overlay.WaitForDataModelConsensus()
	state.zetClient.DisableEnableIdentity(t, identifier)
	state.zetClient.WaitForMfaEvent(t, "auth_challenge", idName)
}

func reauthAcceptsValidTotp(t *testing.T) {
	testutil.RunWithTimeoutOf(t, reauthTestTimeout, func(t *testing.T) {
		idName := "test_mfa_reauth_valid_totp"
		enrollment, secret := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		triggerReauthChallenge(t, enrollment.Identifier, idName)

		code := testutil.GenerateTOTP(t, secret, time.Now())

		submitResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, code)
		submitResp.AssertSuccess()

		updatedEvent := state.zetClient.WaitForIdentityEvent(t, "updated", idName)
		updatedEvent.AssertMfaAuthenticated()

		authStatusEvent := state.zetClient.WaitForMfaEvent(t, "mfa_auth_status", idName)
		authStatusEvent.AssertSuccess()
	})
}

func reauthAcceptsRecoveryCode(t *testing.T) {
	testutil.RunWithTimeoutOf(t, reauthTestTimeout, func(t *testing.T) {
		idName := "test_mfa_reauth_recovery_code"
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		triggerReauthChallenge(t, enrollment.Identifier, idName)

		submitResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, enrollment.RecoveryCodes[0])
		submitResp.AssertSuccess()

		updatedEvent := state.zetClient.WaitForIdentityEvent(t, "updated", idName)
		updatedEvent.AssertMfaAuthenticated()

		authStatusEvent := state.zetClient.WaitForMfaEvent(t, "mfa_auth_status", idName)
		authStatusEvent.AssertSuccess()
	})
}

func reauthRejectsRecoveryCodeReuse(t *testing.T) {
	testutil.RunWithTimeoutOf(t, reauthTestTimeout, func(t *testing.T) {
		idName := "test_mfa_reauth_reused_recovery_code"
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)
		recoveryCode := enrollment.RecoveryCodes[0]

		triggerReauthChallenge(t, enrollment.Identifier, idName)

		firstResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, recoveryCode)
		firstResp.AssertSuccess()

		updatedEvent := state.zetClient.WaitForIdentityEvent(t, "updated", idName)
		updatedEvent.AssertMfaAuthenticated()

		triggerReauthChallenge(t, enrollment.Identifier, idName)

		reuseResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, recoveryCode)
		reuseResp.AssertFail(500, "the token provided was invalid")
	})
}

func reauthRejectsInvalidTotp(t *testing.T) {
	testutil.RunWithTimeoutOf(t, reauthTestTimeout, func(t *testing.T) {
		idName := "test_mfa_reauth_invalid_totp"
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		triggerReauthChallenge(t, enrollment.Identifier, idName)

		submitResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, "000000")
		submitResp.AssertFail(500, "the token provided was invalid")
	})
}

func removeAcceptsValidTotp(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		idName := "test_mfa_remove_valid_totp"
		enrollment, secret := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		code := testutil.GenerateTOTP(t, secret, time.Now())

		removeResp := state.zetClient.RemoveMFA(t, enrollment.Identifier, code)
		removeResp.AssertSuccess()

		removeEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_remove", idName)
		removeEvent.AssertSuccess()
	})
}

func removeAcceptsRecoveryCode(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		idName := "test_mfa_remove_recovery_code"
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		removeResp := state.zetClient.RemoveMFA(t, enrollment.Identifier, enrollment.RecoveryCodes[0])
		removeResp.AssertSuccess()

		removeEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_remove", idName)
		removeEvent.AssertSuccess()
	})
}

func removeRejectsInvalidTotp(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, "test_mfa_remove_invalid_totp")

		removeResp := state.zetClient.RemoveMFA(t, enrollment.Identifier, "000000")
		removeResp.AssertFail(500, "the token provided was invalid")
	})
}

func getMfaCodesReturnsValidCodes(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		idName := "test_mfa_get_codes"
		enrollment, secret := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		code := testutil.GenerateTOTP(t, secret, time.Now())
		getResp := state.zetClient.GetMFACodes(t, enrollment.Identifier, code)
		getResp.AssertSuccess()

		require.Equal(t, enrollment.Identifier, getResp.Data.Identifier)
		require.ElementsMatch(t, enrollment.RecoveryCodes, getResp.Data.RecoveryCodes)
	})
}

func getMfaCodesRejectsInvalidTotp(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		idName := "test_mfa_get_codes_invalid"
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		getResp := state.zetClient.GetMFACodes(t, enrollment.Identifier, "000000")
		getResp.AssertFail(500, "the token provided was invalid")
	})
}

func recoveryFailsAfterAllCodesExhausted(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_mfa_exhaust_recovery_codes"
		enrollment, _ := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)

		for _, code := range enrollment.RecoveryCodes {
			triggerReauthChallenge(t, enrollment.Identifier, idName)

			submitResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, code)
			submitResp.AssertSuccess()

			updatedEvent := state.zetClient.WaitForIdentityEvent(t, "updated", idName)
			updatedEvent.AssertMfaAuthenticated()
		}

		triggerReauthChallenge(t, enrollment.Identifier, idName)

		exhaustedResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, enrollment.RecoveryCodes[0])
		exhaustedResp.AssertFail(500, "the token provided was invalid")
	})
}

func generateMfaCodesReplacesOldSet(t *testing.T) {
	testutil.RunWithTimeoutOf(t, reauthTestTimeout, func(t *testing.T) {
		idName := "test_mfa_regenerate_codes"
		enrollment, secret := testutil.EnrollAndVerifyMFA(t, state.overlay, state.zetClient, idName)
		oldCode := enrollment.RecoveryCodes[0]

		code := testutil.GenerateTOTP(t, secret, time.Now())
		genResp := state.zetClient.GenerateMFACodes(t, enrollment.Identifier, code)
		genResp.AssertSuccess()
		require.NotEmpty(t, genResp.Data.RecoveryCodes)
		newCode := genResp.Data.RecoveryCodes[0]

		for _, c := range genResp.Data.RecoveryCodes {
			require.NotContains(t, enrollment.RecoveryCodes, c)
		}

		triggerReauthChallenge(t, enrollment.Identifier, idName)
		newResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, newCode)
		newResp.AssertSuccess()
		updatedEvent := state.zetClient.WaitForIdentityEvent(t, "updated", idName)
		updatedEvent.AssertMfaAuthenticated()

		triggerReauthChallenge(t, enrollment.Identifier, idName)
		reuseResp := state.zetClient.SubmitMFA(t, enrollment.Identifier, oldCode)
		reuseResp.AssertFail(500, "the token provided was invalid")
	})
}

func serviceAccessibleAfterMfa(t *testing.T) {
	state.zetClient.RequireMinimumVersion(t, "1.22", "ziti-sdk-c GH-1170: SDK sends the TOTP token for MFA posture checks")
	requireMultiTunnel(t)
	skipOnOidcBeforeZiti2(t)
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		name := "test_mfa_posture_client"
		interceptAddr := "100.64.0.24:23004"

		added, _ := enrollAndStartEcho(t, name, "test_mfa_posture_host", "127.0.0.1:23184")

		enableResp := state.zetClient.EnableMFA(t, added.Id.Identifier)
		enableResp.AssertSuccess()
		challengeEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_challenge", name)
		challengeEvent.AssertSuccess()

		secret := testutil.ParseTOTPSecret(t, challengeEvent.ProvisioningUrl)
		code := testutil.GenerateTOTP(t, secret, time.Now())
		verifyResp := state.zetClient.VerifyMFA(t, added.Id.Identifier, code)
		verifyResp.AssertSuccess()

		updated := state.zetClient.WaitForIdentityEvent(t, "updated", name)
		updated.AssertMfaAuthenticated()

		require.Len(t, updated.Id.Services, 1)
		svc := updated.Id.Services[0]
		require.Len(t, svc.PostureChecks, 1)

		t.Logf("dialing %s at %s until allowed", svc.Name, interceptAddr)
		testutil.WaitForServiceAllowed(interceptAddr)
		waitForMfaPostureService(t, name)
	})
}

// skipOnOidcBeforeZiti2 skips a test that needs an MFA code to satisfy a posture check. Major 0 is a local build that
// could not report its version: take it as current.
func skipOnOidcBeforeZiti2(t *testing.T) {
	if state.overlay.Auth != testutil.AuthOIDC || state.overlay.ZitiMajor == 0 || state.overlay.ZitiMajor >= 2 {
		return
	}
	t.Skipf("MFA posture over OIDC needs the TOTP token route (openziti/ziti#3267, ziti 2.0+); controller is v%d.%d",
		state.overlay.ZitiMajor, state.overlay.ZitiMinor)
}

func restartWithTotpSatisfiesPosture(t *testing.T) {
	requireMultiTunnel(t)
	skipOnOidcBeforeZiti2(t)
	testutil.RunWithTimeoutOf(t, 90*time.Second, func(t *testing.T) {
		name := "test_mfa_posture_restart_client"
		interceptAddr := "100.64.0.23:23003"

		added, _ := enrollAndStartEcho(t, name, "test_mfa_posture_restart_host", "127.0.0.1:23183")

		enableResp := state.zetClient.EnableMFA(t, added.Id.Identifier)
		enableResp.AssertSuccess()
		challengeEvent := state.zetClient.WaitForMfaEvent(t, "enrollment_challenge", name)
		challengeEvent.AssertSuccess()

		secret := testutil.ParseTOTPSecret(t, challengeEvent.ProvisioningUrl)
		verifyResp := state.zetClient.VerifyMFA(t, added.Id.Identifier, testutil.GenerateTOTP(t, secret, time.Now()))
		verifyResp.AssertSuccess()
		updated := state.zetClient.WaitForIdentityEvent(t, "updated", name)
		updated.AssertMfaAuthenticated()
		verification := state.zetClient.WaitForMfaEvent(t, "enrollment_verification", name)
		verification.AssertSuccess()

		state.overlay.WaitForDataModelConsensus()
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())

		state.zetClient.WaitForMfaEvent(t, "auth_challenge", name)
		code := testutil.GenerateTOTP(t, secret, time.Now().Add(30*time.Second))
		submitResp := state.zetClient.SubmitMFA(t, added.Id.Identifier, code)
		submitResp.AssertSuccess()
		reauthEvent := state.zetClient.WaitForIdentityEvent(t, "updated", name)
		reauthEvent.AssertMfaAuthenticated()

		// dial too: the router can deny it even when Status passes (openziti/ziti#4375)
		t.Logf("dialing test_mfa_posture_restart_svc at %s until allowed", interceptAddr)
		testutil.WaitForServiceAllowed(interceptAddr)
		waitForMfaPostureService(t, name)
	})
}

func waitForMfaPostureService(t *testing.T, name string) {
	t.Helper()
	// the controller never passes the MFA check of an OIDC session (openziti/ziti#4558), so require both flags to
	// stay false for 15s, longer than ZET's 10s service refresh
	if state.overlay.Auth == testutil.AuthOIDC {
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
			svc := mfaPostureService(t, name)
			require.False(t, svc.IsAccessible, "%s is accessible under OIDC: openziti/ziti#4558 is fixed, delete this branch", svc.Name)
			require.False(t, svc.PostureChecks[0].IsPassing, "MFA posture check on %s passes under OIDC: openziti/ziti#4558 is fixed, delete this branch", svc.Name)
		}
		return
	}
	for {
		svc := mfaPostureService(t, name)
		if svc.IsAccessible {
			require.True(t, svc.PostureChecks[0].IsPassing, "MFA posture check on %s", svc.Name)
			return
		}
		time.Sleep(time.Second)
	}
}

// mfaPostureService returns the one service of name in ZET's Status, which carries one posture check.
func mfaPostureService(t *testing.T, name string) testutil.Service {
	t.Helper()
	status := state.zetClient.Status(t)
	status.AssertSuccess()
	for _, id := range status.Data.Identities {
		if id.Name == name {
			require.Len(t, id.Services, 1, "services of %s", name)
			require.Len(t, id.Services[0].PostureChecks, 1, "posture checks on %s", id.Services[0].Name)
			return id.Services[0]
		}
	}
	t.Fatalf("%s is not in ZET's Status", name)
	return testutil.Service{}
}
