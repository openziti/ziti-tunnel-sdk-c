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
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openziti/ziti-tunnel-sdk-c/tests/integration/testutil"
	"github.com/stretchr/testify/require"
)

func TestSetProxy(t *testing.T) {
	state.zetClient.RequireMinimumVersion(t, "1.23.3.1", "the SetProxy command, in every build after v1.23.3")
	t.Run("savesOverwritesAndClearsSavedProxy", savesOverwritesAndClearsSavedProxy)
	t.Run("rejectsInvalidSetupAndKeepsSavedProxy", rejectsInvalidSetupAndKeepsSavedProxy)
	t.Run("cliSavesAndRemovesSavedProxy", cliSavesAndRemovesSavedProxy)
	t.Run("startRefusesSavedProxyWhoseModeMismatchesUrl", startRefusesSavedProxyWhoseModeMismatchesUrl)
	t.Run("savedProxyWithNoSchemeOrLoginConnectsAsHttp", savedProxyWithNoSchemeOrLoginConnectsAsHttp)
	t.Run("savedProxyLoginConnectsAcrossRestart", savedProxyLoginConnectsAcrossRestart)
	t.Run("switchingProxyMovesTheNextConnect", switchingProxyMovesTheNextConnect)
	t.Run("savedLoginRejectedMidSessionWaitsForNewLogin", savedLoginRejectedMidSessionWaitsForNewLogin)
	t.Run("proxyOutageReconnectsThroughProxy", proxyOutageReconnectsThroughProxy)
	t.Run("overridesRefuseProxyCommands", overridesRefuseProxyCommands)
}

func TestSetUserProxy(t *testing.T) {
	state.zetClient.RequireMinimumVersion(t, "1.23.3.1", "the SetUserProxy command, in every build after v1.23.3")
	t.Run("loginProxyWaitsThenConnects", loginProxyWaitsThenConnects)
	t.Run("systemProxyWaitsThenConnects", systemProxyWaitsThenConnects)
	t.Run("rejectedLoginStopsConnectsUntilNextLogin", rejectedLoginStopsConnectsUntilNextLogin)
	t.Run("proxyPasswordChangeMidSessionWaitsForLogin", proxyPasswordChangeMidSessionWaitsForLogin)
	t.Run("savedProxyWithoutLoginOrRemovedEndsWait", savedProxyWithoutLoginOrRemovedEndsWait)
	t.Run("offIdentityStaysLoadedThroughWait", offIdentityStaysLoadedThroughWait)
}

func savesOverwritesAndClearsSavedProxy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		state.zetClient.SkipToNow()
		clearSavedProxy(t)
		state.zetClient.WaitForStatusEvent(t)
		t.Cleanup(func() { clearSavedProxy(t) })

		saveProxy(t, "http://proxy.invalid:3128")
		savedEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: "http://proxy.invalid:3128"}, savedEvent.Status.Proxy)
		saveProxy(t, "http://proxy.invalid:8080")
		overwrittenEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: "http://proxy.invalid:8080"}, overwrittenEvent.Status.Proxy)

		saveSystemProxy(t)
		systemEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "system", WaitingForSystemProxy: true}, systemEvent.Status.Proxy)

		clearSavedProxy(t)
		clearedEvent := state.zetClient.WaitForStatusEvent(t)
		require.Nil(t, clearedEvent.Status.Proxy)
	})
}

func rejectsInvalidSetupAndKeepsSavedProxy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		t.Cleanup(func() { clearSavedProxy(t) })
		saveProxy(t, "http://proxy.invalid:3128")

		socksData := testutil.NewSetProxyData("socks5://proxy.invalid:1080")
		socksResp := state.zetClient.SetProxy(t, socksData)
		socksResp.AssertFail(500, "'http' is currently the only supported type")
		noPortData := testutil.NewSetProxyData("http://proxy.invalid")
		noPortResp := state.zetClient.SetProxy(t, noPortData)
		noPortResp.AssertFail(500, "proxy url has no port")
		noHostnameData := testutil.NewSetProxyData("http://")
		noHostnameResp := state.zetClient.SetProxy(t, noHostnameData)
		noHostnameResp.AssertFail(500, "proxy url has no hostname")
		systemWithUrlData := testutil.NewSetProxyData("http://proxy.invalid:3128")
		systemWithUrlData.Mode = "system"
		systemWithUrlResp := state.zetClient.SetProxy(t, systemWithUrlData)
		systemWithUrlResp.AssertFail(500, "SetProxy in system mode takes no Url")
		manualWithoutUrlResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Mode: "manual"})
		manualWithoutUrlResp.AssertFail(500, "SetProxy in manual mode needs a Url")
		manualEmptyUrlResp := state.zetClient.SetProxy(t, testutil.NewSetProxyData(""))
		manualEmptyUrlResp.AssertFail(500, "SetProxy in manual mode needs a Url")
		noneWithUrlData := testutil.NewSetProxyData("http://proxy.invalid:3128")
		noneWithUrlData.Mode = "none"
		noneWithUrlResp := state.zetClient.SetProxy(t, noneWithUrlData)
		noneWithUrlResp.AssertFail(500, "SetProxy in none mode takes no Url")
		noModeResp := state.zetClient.SetProxy(t, testutil.SetProxyData{})
		noModeResp.AssertFail(500, "invalid command")
		assertSavedProxy(t, "manual", "http://proxy.invalid:3128")
	})
}

func cliSavesAndRemovesSavedProxy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		clearSavedProxy(t)
		t.Cleanup(func() { clearSavedProxy(t) })

		urlOut, urlErr := runSetProxy(t, "http://proxy.invalid:3128")
		require.NoError(t, urlErr, urlOut)
		assertSavedProxy(t, "manual", "http://proxy.invalid:3128")
		systemOut, systemErr := runSetProxy(t, "system")
		require.NoError(t, systemErr, systemOut)
		assertSavedProxy(t, "system", "")
		noneOut, noneErr := runSetProxy(t, "none")
		require.NoError(t, noneErr, noneOut)
		noneConfig := state.zetClient.ReadTunnelConfig(t)
		require.NotContains(t, noneConfig, "Proxy")

		missingOut, missingErr := runSetProxy(t)
		require.Error(t, missingErr, missingOut)
		require.Contains(t, missingOut, "expected a proxy url, system or none")
	})
}

func startRefusesSavedProxyWhoseModeMismatchesUrl(t *testing.T) {
	testutil.RunWithTimeoutOf(t, restartTestTimeout, func(t *testing.T) {
		configPath := state.zetClient.TunnelConfigPath()
		savedConfig, err := os.ReadFile(configPath)
		require.NoError(t, err)
		state.zetClient.Stop()
		t.Cleanup(func() {
			require.NoError(t, os.WriteFile(configPath, savedConfig, 0o600))
			require.NoError(t, state.zetClient.Start(), "start %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		})

		startWithSavedProxy := func(proxy testutil.SetProxyData) error {
			config := map[string]json.RawMessage{}
			require.NoError(t, json.Unmarshal(savedConfig, &config))
			savedProxy, err := json.Marshal(proxy)
			require.NoError(t, err)
			config["Proxy"] = savedProxy
			raw, err := json.Marshal(config)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(configPath, raw, 0o600))
			return state.zetClient.Start()
		}

		manualWithoutUrlErr := startWithSavedProxy(testutil.SetProxyData{Mode: "manual"})
		require.ErrorContains(t, manualWithoutUrlErr, "invalid saved proxy in manual mode")
		systemWithUrl := testutil.NewSetProxyData("http://proxy.invalid:3128")
		systemWithUrl.Mode = "system"
		systemWithUrlErr := startWithSavedProxy(systemWithUrl)
		require.ErrorContains(t, systemWithUrlErr, "invalid saved proxy in system mode")
	})
}

func savedProxyWithNoSchemeOrLoginConnectsAsHttp(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_no_login"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		proxy := testutil.StartHttpProxy(t)
		saveProxy(t, proxy.Addr)

		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())

		started := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: proxy.Url()}, started.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		proxyUsernames := proxy.Usernames()
		require.Contains(t, proxyUsernames, "", "no CONNECT without a login reached the proxy at %s", proxy.Addr)
	})
}

func savedProxyLoginConnectsAcrossRestart(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_saved_proxy_login"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Saved-5821"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		statusProxy := &testutil.ProxyInfo{Mode: "manual", Url: "http://" + login.Username + ":****@" + proxy.Addr}
		saveProxy(t, proxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")

		saveProxy(t, "http://"+login.Username+":"+login.Password+"@"+proxy.Addr)
		savedLoginEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, statusProxy, savedLoginEvent.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames(), login.Username)

		connectsBeforeRestart := len(proxy.Usernames())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		started := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, statusProxy, started.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsBeforeRestart:], login.Username)
		zetLog, err := os.ReadFile(state.zetClient.LogFile())
		require.NoError(t, err)
		require.NotContains(t, string(zetLog), login.Password)
		require.NotContains(t, string(zetLog), base64.StdEncoding.EncodeToString([]byte(login.Username+":"+login.Password)))
	})
}

func switchingProxyMovesTheNextConnect(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_proxy_switch"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		identifier := enrolled.Id.Identifier
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		startProxy := testutil.StartHttpProxy(t)
		loginProxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		noLoginProxy := testutil.StartHttpProxy(t)
		usernameProxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":")
		allProxies := []*testutil.HttpProxy{startProxy, loginProxy, noLoginProxy, usernameProxy}
		saveProxy(t, startProxy.Url())
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, startProxy)

		state.zetClient.SkipToNow()
		saveSystemProxy(t)
		state.zetClient.WaitForProxyEvent(t, "waiting_for_system_proxy")
		proxyLogin := testutil.SetUserProxyData{Url: loginProxy.Url(), Username: login.Username, Password: login.Password}
		proxyLoginResp := state.zetClient.SetUserProxy(t, proxyLogin)
		proxyLoginResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, loginProxy.Usernames(), login.Username)

		noLoginResp := state.zetClient.SetUserProxy(t, testutil.SetUserProxyData{Url: noLoginProxy.Url()})
		noLoginResp.AssertSuccess()
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, noLoginProxy)
		require.NotContains(t, noLoginProxy.Usernames(), login.Username, "the earlier login reached the proxy sent with no login")

		saveSystemProxy(t)
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, noLoginProxy)

		noProxyResp := state.zetClient.SetUserProxy(t, testutil.SetUserProxyData{})
		noProxyResp.AssertSuccess()
		toggleIdentityAndAssertNoConnectAt(t, identifier, idName, allProxies)

		saveProxy(t, "http://"+login.Username+"@"+usernameProxy.Addr)
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, usernameProxy)
		require.Contains(t, usernameProxy.Usernames(), login.Username)
		usernameProxyStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: "http://" + login.Username + "@" + usernameProxy.Addr}, usernameProxyStatus.Status.Proxy)

		connectsBeforeLoginProxy := len(loginProxy.Usernames())
		saveProxy(t, loginProxy.Url())
		state.zetClient.SkipToNow()
		state.zetClient.DisableEnableIdentity(t, identifier)
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		proxyLoginAgainResp := state.zetClient.SetUserProxy(t, proxyLogin)
		proxyLoginAgainResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, loginProxy.Usernames()[connectsBeforeLoginProxy:], login.Username)

		clearSavedProxy(t)
		proxyLoginWithNoSavedProxyResp := state.zetClient.SetUserProxy(t, proxyLogin)
		proxyLoginWithNoSavedProxyResp.AssertFail(500, "SetUserProxy is not needed")
		toggleIdentityAndAssertNoConnectAt(t, identifier, idName, allProxies)

		assertPasswordsNotExposed(t, login)
	})
}

func savedLoginRejectedMidSessionWaitsForNewLogin(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_saved_proxy_login_rejected"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Saved-5821"}
		changedLogin := testutil.SetUserProxyData{Username: login.Username, Password: "test-proxy-Changed-3906"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		statusUrl := "http://" + login.Username + ":****@" + proxy.Addr
		saveProxy(t, "http://"+login.Username+":"+login.Password+"@"+proxy.Addr)
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)

		proxy.SetRequiredLogin(changedLogin.Username + ":" + changedLogin.Password)
		proxy.DropClients()
		connectsAtRejection := waitForLoginRejectedAndAssertNoRetry(t, proxy)
		rejected := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: statusUrl, ProxyAuthRequired: true, ProxyLoginRejected: true}, rejected.Status.Proxy)
		require.False(t, findIdentityInStatus(t, rejected, enrolled.Id.Identifier).Loaded, "Loaded after the proxy rejected the saved login")

		saveProxy(t, "http://"+changedLogin.Username+":"+changedLogin.Password+"@"+proxy.Addr)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsAtRejection:], changedLogin.Username)
		zetLog, err := os.ReadFile(state.zetClient.LogFile())
		require.NoError(t, err)
		require.NotContains(t, string(zetLog), login.Password)
		require.NotContains(t, string(zetLog), base64.StdEncoding.EncodeToString([]byte(login.Username+":"+login.Password)))
		require.NotContains(t, string(zetLog), changedLogin.Password)
		require.NotContains(t, string(zetLog), base64.StdEncoding.EncodeToString([]byte(changedLogin.Username+":"+changedLogin.Password)))
	})
}

func proxyOutageReconnectsThroughProxy(t *testing.T) {
	if state.overlay.ZitiMajor < 2 {
		t.Skipf("ziti v%d.%d keeps no controller connection open, so ZET sees the proxy outage only if a request is in flight",
			state.overlay.ZitiMajor, state.overlay.ZitiMinor)
	}
	testutil.RunWithTimeoutOf(t, 90*time.Second, func(t *testing.T) {
		idName := "test_proxy_outage"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		proxy := testutil.StartHttpProxy(t)
		saveProxy(t, proxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		// the SDK starts the services refresh that notices an outage only once its post-login requests succeed
		state.zetClient.WaitForEventsToStop(t, 2*time.Second, 30*time.Second)

		proxy.StopListeningAndDropClients()
		state.zetClient.WaitForControllerEvent(t, "disconnected", idName)
		_, connectedDuringOutage := state.zetClient.WaitForControllerEventWithin(t, "connected", idName, 10*time.Second)
		require.False(t, connectedDuringOutage, "%s reached the controller while its proxy was down", idName)

		connectsBeforeRecovery := len(proxy.Usernames())
		proxy.ListenAgain()
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		connectsAfterRecovery := len(proxy.Usernames())
		require.Greater(t, connectsAfterRecovery, connectsBeforeRecovery, "%s reconnected without a CONNECT at the proxy", idName)
	})
}

func overridesRefuseProxyCommands(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_override"
		args := state.zetClient.ExtraArgs
		env := state.zetClient.Env
		t.Cleanup(func() {
			state.zetClient.ExtraArgs = args
			state.zetClient.Env = env
			require.NoError(t, state.zetClient.Restart(), "restart without -x and HTTP_PROXY\n%s", state.zetClient.LogPath())
			clearSavedProxyAndRestart(t)
		})
		enrolled := enrollThroughNoProxy(t, idName)

		nothingSavedProxy := testutil.StartHttpProxy(t)
		state.zetClient.ExtraArgs = append(slices.Clone(args), "-x", nothingSavedProxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart with -x and nothing saved\n%s", state.zetClient.LogPath())
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.NotEmpty(t, nothingSavedProxy.Usernames(), "no CONNECT reached the -x proxy with nothing saved")
		nothingSavedStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: nothingSavedProxy.Url()}, nothingSavedStatus.Status.Proxy)
		nothingSavedResp := state.zetClient.SetProxy(t, testutil.NewSetProxyData("http://proxy.invalid:3128"))
		nothingSavedResp.AssertFail(500, "the proxy is set with -x when ZET starts: SetProxy cannot change it")
		state.zetClient.ExtraArgs = args
		require.NoError(t, state.zetClient.Restart(), "restart without -x\n%s", state.zetClient.LogPath())
		state.zetClient.WaitForControllerEvent(t, "connected", idName)

		savedProxy := testutil.StartHttpProxy(t)
		saveProxy(t, savedProxy.Url())
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, savedProxy)
		connectsBeforeOverrides := settledConnects(t, savedProxy)

		optionProxy := testutil.StartHttpProxy(t)
		state.zetClient.ExtraArgs = append(slices.Clone(args), "-x", optionProxy.Url())
		restartUsesProxyOverrideAndRefusesProxyCommands(t, idName, "-x", optionProxy)

		// the proxy only takes "p@ss", so it relays only if ZET decodes the %40 in the URL's login
		variableProxy := testutil.StartHttpProxyRequiringLogin(t, "proxy_user:p@ss")
		state.zetClient.ExtraArgs = args
		state.zetClient.Env = append(slices.Clone(env), "HTTP_PROXY=http://proxy_user:p%40ss@"+variableProxy.Addr)
		restartUsesProxyOverrideAndRefusesProxyCommands(t, idName, "HTTP_PROXY", variableProxy)
		overriddenStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, "http://proxy_user:****@"+variableProxy.Addr, overriddenStatus.Status.Proxy.Url)

		require.Len(t, savedProxy.Usernames(), connectsBeforeOverrides, "CONNECT reached the saved proxy")
	})
}

func loginProxyWaitsThenConnects(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_login"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		savedProxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		saveProxy(t, savedProxy.Url())

		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())

		_, rejected := state.zetClient.WaitForProxyEventWithin(t, "login_rejected", 3*time.Second)
		require.False(t, rejected, "login_rejected for a CONNECT that sent no login")
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		waiting := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: savedProxy.Url(), ProxyAuthRequired: true}, waiting.Status.Proxy)
		require.False(t, findIdentityInStatus(t, waiting, enrolled.Id.Identifier).Loaded, "Loaded before SetUserProxy")
		assertNoControllerConnection(t, idName)
		savedProxyUsernames := slices.Compact(savedProxy.Usernames())
		require.Equal(t, []string{""}, savedProxyUsernames, "a CONNECT with a login before SetUserProxy")
		jwt, err := state.overlay.CreateIdentityJWT(idName + "_add")
		require.NoError(t, err)
		addResp := state.zetClient.AddIdentity(t, testutil.NewJwtIdentityData(idName+"_add", jwt))
		addResp.AssertFail(500, "waiting for the signed-in user's proxy: send it with SetUserProxy first")
		onResp := state.zetClient.IdentityOnOff(t, enrolled.Id.Identifier, true)
		onResp.AssertFail(500, "waiting for the signed-in user's proxy: send it with SetUserProxy first")
		offResp := state.zetClient.IdentityOnOff(t, enrolled.Id.Identifier, false)
		offResp.AssertFail(500, "waiting for the signed-in user's proxy: send it with SetUserProxy first")

		loginWithoutProxyResp := state.zetClient.SetUserProxy(t, login)
		loginWithoutProxyResp.AssertFail(500, "SetUserProxy takes Username and Password only with Url")
		passwordOnly := testutil.SetUserProxyData{Url: savedProxy.Url(), Password: login.Password}
		passwordOnlyResp := state.zetClient.SetUserProxy(t, passwordOnly)
		passwordOnlyResp.AssertFail(500, "SetUserProxy takes Password only with Username")
		tooLong := testutil.SetUserProxyData{Url: savedProxy.Url(), Username: login.Username, Password: strings.Repeat("p", 128)}
		tooLongResp := state.zetClient.SetUserProxy(t, tooLong)
		tooLongResp.AssertFail(500, "SetUserProxy Username and Password must each be shorter than 128 characters")
		loginInUrl := strings.Replace(savedProxy.Url(), "http://", "http://"+login.Username+":"+login.Password+"@", 1)
		urlLoginResp := state.zetClient.SetUserProxy(t, testutil.SetUserProxyData{Url: loginInUrl})
		urlLoginResp.AssertFail(500, "SetUserProxy takes the login in Username and Password, not in Url")
		noPort := testutil.SetUserProxyData{Url: "http://127.0.0.1", Username: login.Username, Password: login.Password}
		noPortResp := state.zetClient.SetUserProxy(t, noPort)
		noPortResp.AssertFail(500, "proxy url has no port")

		otherProxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		otherProxyLogin := testutil.SetUserProxyData{Url: otherProxy.Url(), Username: login.Username, Password: login.Password}
		otherProxyResp := state.zetClient.SetUserProxy(t, otherProxyLogin)
		otherProxyResp.AssertFail(500, "SetUserProxy Url "+otherProxy.Addr+" is not the saved proxy "+savedProxy.Addr)

		savedProxyLogin := testutil.SetUserProxyData{Url: savedProxy.Url(), Username: login.Username, Password: login.Password}
		savedProxyLoginResp := state.zetClient.SetUserProxy(t, savedProxyLogin)
		savedProxyLoginResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, savedProxy.Usernames(), login.Username)
		require.Empty(t, otherProxy.Usernames(), "a CONNECT reached the proxy SetUserProxy refused")
		savedProxyStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: savedProxy.Url()}, savedProxyStatus.Status.Proxy)

		savedProxy.SetRequiredLogin(login.Username + ":")
		connectsBeforeUsernameOnly := len(savedProxy.Usernames())
		usernameOnly := testutil.SetUserProxyData{Url: savedProxy.Url(), Username: login.Username}
		usernameOnlyResp := state.zetClient.SetUserProxy(t, usernameOnly)
		usernameOnlyResp.AssertSuccess()
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, savedProxy)
		require.Contains(t, savedProxy.Usernames()[connectsBeforeUsernameOnly:], login.Username)
		usernameOnlyStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: savedProxy.Url()}, usernameOnlyStatus.Status.Proxy)

		assertPasswordsNotExposed(t, login)
	})
}

func systemProxyWaitsThenConnects(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_system"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		saveSystemProxy(t)

		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())

		waiting := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "system", WaitingForSystemProxy: true}, waiting.Status.Proxy)
		assertNoControllerConnection(t, idName)

		state.zetClient.SkipToNow()
		userProxyOut, userProxyErr := runZet(t, "-P", state.zetClient.Discriminator, "set_user_proxy",
			"-x", proxy.Url(), "-u", login.Username, "-p", login.Password)
		require.NoError(t, userProxyErr, userProxyOut)
		userProxyStatus := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "system", Url: proxy.Url()}, userProxyStatus.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames(), login.Username)

		assertPasswordsNotExposed(t, login)
	})
}

func rejectedLoginStopsConnectsUntilNextLogin(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_rejected"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		login.Url = proxy.Url()
		wrongLogin := testutil.SetUserProxyData{Url: proxy.Url(), Username: login.Username, Password: "test-proxy-Wrong-5518"}
		saveProxy(t, proxy.Url())

		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())

		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		wrongLoginResp := state.zetClient.SetUserProxy(t, wrongLogin)
		wrongLoginResp.AssertSuccess()
		connectsAtRejection := waitForLoginRejectedAndAssertNoRetry(t, proxy)
		rejected := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: proxy.Url(), ProxyAuthRequired: true, ProxyLoginRejected: true}, rejected.Status.Proxy)
		require.False(t, findIdentityInStatus(t, rejected, enrolled.Id.Identifier).Loaded, "Loaded after the proxy rejected the login")

		loginResp := state.zetClient.SetUserProxy(t, login)
		loginResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Greater(t, len(proxy.Usernames()), connectsAtRejection)

		secondWrongLoginResp := state.zetClient.SetUserProxy(t, wrongLogin)
		secondWrongLoginResp.AssertSuccess()
		proxy.DropClients()
		state.zetClient.WaitForProxyEvent(t, "login_rejected")
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")

		noProxyResp := state.zetClient.SetUserProxy(t, testutil.SetUserProxyData{})
		noProxyResp.AssertFail(500, "SetUserProxy with no Url is for system mode")
		stillRejected := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: proxy.Url(), ProxyAuthRequired: true, ProxyLoginRejected: true}, stillRejected.Status.Proxy)

		assertPasswordsNotExposed(t, wrongLogin, login)
	})
}

func proxyPasswordChangeMidSessionWaitsForLogin(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_password_change"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		login.Url = proxy.Url()
		changedLogin := testutil.SetUserProxyData{Url: proxy.Url(), Username: login.Username, Password: "test-proxy-Changed-2864"}
		saveProxy(t, proxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		loginResp := state.zetClient.SetUserProxy(t, login)
		loginResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)

		proxy.SetRequiredLogin(changedLogin.Username + ":" + changedLogin.Password)
		proxy.DropClients()
		connectsAtRejection := waitForLoginRejectedAndAssertNoRetry(t, proxy)
		rejected := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: proxy.Url(), ProxyAuthRequired: true, ProxyLoginRejected: true}, rejected.Status.Proxy)
		require.False(t, findIdentityInStatus(t, rejected, enrolled.Id.Identifier).Loaded, "Loaded after the proxy rejected the login")

		changedLoginResp := state.zetClient.SetUserProxy(t, changedLogin)
		changedLoginResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsAtRejection:], changedLogin.Username)
		assertPasswordsNotExposed(t, login, changedLogin)
	})
}

func savedProxyWithoutLoginOrRemovedEndsWait(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_saved_ends_wait"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		loginProxy := testutil.StartHttpProxyRequiringLogin(t, "test_proxy_user:test-proxy-Passw0rd-7311")
		saveProxy(t, loginProxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")

		noLoginProxy := testutil.StartHttpProxy(t)
		saveProxy(t, noLoginProxy.Url())
		noLoginEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: noLoginProxy.Url()}, noLoginEvent.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.NotEmpty(t, noLoginProxy.Usernames(), "no CONNECT reached the saved proxy at %s", noLoginProxy.Addr)

		saveProxy(t, loginProxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		connectsBeforeResend := settledConnects(t, loginProxy)
		saveProxy(t, loginProxy.Url())
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		require.Greater(t, len(loginProxy.Usernames()), connectsBeforeResend, "resending the saved proxy during the wait sent no CONNECT")
		loginProxyConnectsBeforeRemoval := settledConnects(t, loginProxy)
		clearSavedProxy(t)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		loginProxyConnectsAfterRemoval := loginProxy.Usernames()
		require.Len(t, loginProxyConnectsAfterRemoval, loginProxyConnectsBeforeRemoval, "a CONNECT reached the removed proxy")
	})
}

func offIdentityStaysLoadedThroughWait(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_off_identity"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		offResp := state.zetClient.IdentityOnOff(t, enrolled.Id.Identifier, false)
		offResp.AssertSuccess()

		state.zetClient.SkipToNow()
		saveSystemProxy(t)
		state.zetClient.WaitForProxyEvent(t, "waiting_for_system_proxy")
		noProxyResp := state.zetClient.SetUserProxy(t, testutil.SetUserProxyData{})
		noProxyResp.AssertSuccess()
		state.zetClient.WaitForProxyEvent(t, "connected")

		resumed := reconnectEventsAndWaitForStatus(t)
		resumedId := findIdentityInStatus(t, resumed, enrolled.Id.Identifier)
		require.True(t, resumedId.Loaded, "an identity that was off lost Loaded through the wait")
		require.False(t, resumedId.Active, "an identity that was off was turned on when the wait ended")
	})
}

func assertSavedProxy(t *testing.T, mode string, proxyUrl string) {
	want := map[string]any{"Mode": mode}
	if proxyUrl != "" {
		want["Url"] = proxyUrl
	}
	savedConfig := state.zetClient.ReadTunnelConfig(t)
	require.Equal(t, want, savedConfig["Proxy"])
}

func saveProxy(t *testing.T, proxy string) {
	saveData := testutil.NewSetProxyData(proxy)
	saveResp := state.zetClient.SetProxy(t, saveData)
	saveResp.AssertSuccess()
	assertSavedProxy(t, "manual", proxy)
}

func clearSavedProxy(t *testing.T) {
	clearResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Mode: "none"})
	clearResp.AssertSuccess()
	savedConfig := state.zetClient.ReadTunnelConfig(t)
	require.NotContains(t, savedConfig, "Proxy")
}

func runSetProxy(t *testing.T, args ...string) (string, error) {
	return runZet(t, append([]string{"-P", state.zetClient.Discriminator, "set_proxy"}, args...)...)
}

// The caller first points overrideSource at overrideProxy in state.zetClient's ExtraArgs or Env.
func restartUsesProxyOverrideAndRefusesProxyCommands(t *testing.T, idName string, overrideSource string,
	overrideProxy *testutil.HttpProxy) {
	logBeforeRestart, err := os.ReadFile(state.zetClient.LogFile())
	require.NoError(t, err)

	require.NoError(t, state.zetClient.Restart(), "restart with %s\n%s", overrideSource, state.zetClient.LogPath())

	state.zetClient.WaitForControllerEvent(t, "connected", idName)
	require.NotEmpty(t, overrideProxy.Usernames(), "no CONNECT reached the %s proxy", overrideSource)
	logAfterRestart, err := os.ReadFile(state.zetClient.LogFile())
	require.NoError(t, err)
	overrideWarning := overrideSource + " overrides the saved proxy"
	logSinceRestart := string(logAfterRestart[len(logBeforeRestart):])
	require.Contains(t, logSinceRestart, overrideWarning)
	setProxyData := testutil.NewSetProxyData("http://proxy.invalid:3128")
	setProxyResp := state.zetClient.SetProxy(t, setProxyData)
	setProxyResp.AssertFail(500, "the proxy is set with "+overrideSource+" when ZET starts: SetProxy cannot change it")
	login := testutil.SetUserProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
	loginResp := state.zetClient.SetUserProxy(t, login)
	loginResp.AssertFail(500, "the proxy is set with "+overrideSource+" when ZET starts: SetUserProxy cannot change it")
}

func saveSystemProxy(t *testing.T) {
	proxyData := testutil.SetProxyData{Mode: "system"}
	setProxyResp := state.zetClient.SetProxy(t, proxyData)
	setProxyResp.AssertSuccess()
	assertSavedProxy(t, "system", "")
}

// enrollThroughNoProxy enrolls idName while ZET has no saved proxy, so the identity is on disk before a restart puts
// ZET behind one.
func enrollThroughNoProxy(t *testing.T, idName string) testutil.IdentityEvent {
	clearSavedProxy(t)
	jwt, err := state.overlay.CreateIdentityJWT(idName)
	require.NoError(t, err)
	enrolled := testutil.EnrollJwt(t, state.zetClient, idName, jwt)
	t.Cleanup(func() {
		removeResp := state.zetClient.RemoveIdentity(t, enrolled.Id.Identifier)
		removeResp.AssertSuccess()
	})
	state.zetClient.WaitForControllerEvent(t, "connected", idName)
	return enrolled
}

// settledConnects counts the CONNECTs at proxy once the ones ZET queued earlier have arrived.
func settledConnects(t *testing.T, proxy *testutil.HttpProxy) int {
	connects := len(proxy.Usernames())
	require.Eventually(t, func() bool {
		previous := connects
		connects = len(proxy.Usernames())
		return connects == previous
	}, 5*time.Second, 500*time.Millisecond, "CONNECTs kept reaching the proxy at %s", proxy.Addr)
	return connects
}

// waitForLoginRejectedAndAssertNoRetry returns the CONNECTs at proxy when it rejected the login.
func waitForLoginRejectedAndAssertNoRetry(t *testing.T, proxy *testutil.HttpProxy) int {
	rejectedEvent := state.zetClient.WaitForProxyEvent(t, "login_rejected")
	require.Equal(t, "proxy "+proxy.Addr+" refused the login (407)", rejectedEvent.Error)
	state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
	connectsAtRejection := settledConnects(t, proxy)
	require.Never(t, func() bool {
		return len(proxy.Usernames()) > connectsAtRejection
	}, 10*time.Second, 250*time.Millisecond, "a CONNECT reached the proxy at %s after it rejected the login", proxy.Addr)
	return connectsAtRejection
}

// the controller connected event a proxy switch sends can arrive before the one the toggle brings
func toggleIdentityAndWaitForConnectAt(t *testing.T, identifier string, idName string, proxy *testutil.HttpProxy) {
	connectsBefore := len(proxy.Usernames())
	state.zetClient.SkipToNow()
	state.zetClient.DisableEnableIdentity(t, identifier)
	state.zetClient.WaitForControllerEvent(t, "connected", idName)
	require.Eventually(t, func() bool {
		return len(proxy.Usernames()) > connectsBefore
	}, 5*time.Second, 100*time.Millisecond, "no CONNECT reached the proxy at %s", proxy.Addr)
}

// toggleIdentityAndAssertNoConnectAt watches proxies for a fixed time, since a connected event from the switch can
// end the wait before the toggle's own connect.
func toggleIdentityAndAssertNoConnectAt(t *testing.T, identifier string, idName string, proxies []*testutil.HttpProxy) {
	connectsBefore := map[*testutil.HttpProxy]int{}
	for _, proxy := range proxies {
		connectsBefore[proxy] = settledConnects(t, proxy)
	}
	state.zetClient.SkipToNow()
	state.zetClient.DisableEnableIdentity(t, identifier)
	state.zetClient.WaitForControllerEvent(t, "connected", idName)
	require.Never(t, func() bool {
		for _, proxy := range proxies {
			if len(proxy.Usernames()) > connectsBefore[proxy] {
				return true
			}
		}
		return false
	}, 3*time.Second, 250*time.Millisecond, "a CONNECT reached a proxy after the switch to no proxy")
}

func clearSavedProxyAndRestart(t *testing.T) {
	clearSavedProxy(t)
	require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
	// the next test's commands wait behind ZET reloading every identity left in the identity dir
	state.zetClient.WaitForEventsToStop(t, 2*time.Second, 30*time.Second)
}

func assertNoControllerConnection(t *testing.T, idName string) {
	_, connected := state.zetClient.WaitForControllerEventWithin(t, "connected", idName, 3*time.Second)
	require.False(t, connected, "%s connected to the controller", idName)
}

func assertPasswordsNotExposed(t *testing.T, logins ...testutil.SetUserProxyData) {
	var secrets []string
	for _, login := range logins {
		basicLogin := base64.StdEncoding.EncodeToString([]byte(login.Username + ":" + login.Password))
		secrets = append(secrets, login.Password, basicLogin)
	}
	for _, path := range []string{state.zetClient.TunnelConfigPath(), state.zetClient.LogFile()} {
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, secret := range secrets {
			require.NotContains(t, string(content), secret, "file %s", path)
		}
	}
}

func reconnectEventsAndWaitForStatus(t *testing.T) testutil.TunnelStatusEvent {
	t.Helper()
	state.zetClient.ReconnectEvents(t)
	return state.zetClient.WaitForStatusEvent(t)
}
