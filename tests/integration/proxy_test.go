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
	state.zetClient.RequireCommand(t, "set_proxy", "the SetProxy command")
	t.Run("savesProxyUrlAndKeepsLoginInMemory", savesProxyUrlAndKeepsLoginInMemory)
	t.Run("rejectsInvalidProxyAndKeepsSavedProxy", rejectsInvalidProxyAndKeepsSavedProxy)
	t.Run("cliSetsAndRemovesProxy", cliSetsAndRemovesProxy)
	t.Run("startRefusesInvalidSavedProxy", startRefusesInvalidSavedProxy)
	t.Run("proxyWithNoSchemeOrLoginConnectsAsHttpAcrossRestart", proxyWithNoSchemeOrLoginConnectsAsHttpAcrossRestart)
	t.Run("savedProxyLoginConnectsAcrossRestart", savedProxyLoginConnectsAcrossRestart)
	t.Run("proxyLoginInMemoryEndsAtRestart", proxyLoginInMemoryEndsAtRestart)
	t.Run("switchingProxyMovesTheNextConnect", switchingProxyMovesTheNextConnect)
	t.Run("savedLoginRejectedMidSessionWaitsForNewLogin", savedLoginRejectedMidSessionWaitsForNewLogin)
	t.Run("proxyOutageReconnectsThroughProxy", proxyOutageReconnectsThroughProxy)
	t.Run("overridesRefuseSetProxy", overridesRefuseSetProxy)
	t.Run("loginWaitsThenConnects", loginWaitsThenConnects)
	t.Run("cliLoginConnects", cliLoginConnects)
	t.Run("rejectedLoginStopsConnectsUntilNextLogin", rejectedLoginStopsConnectsUntilNextLogin)
	t.Run("proxyPasswordChangeMidSessionWaitsForLogin", proxyPasswordChangeMidSessionWaitsForLogin)
	t.Run("proxyWithoutLoginOrRemovedEndsWait", proxyWithoutLoginOrRemovedEndsWait)
	t.Run("offIdentityStaysLoadedThroughWait", offIdentityStaysLoadedThroughWait)
}

func savesProxyUrlAndKeepsLoginInMemory(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		state.zetClient.SkipToNow()
		clearProxy(t)
		state.zetClient.WaitForStatusEvent(t)
		t.Cleanup(func() { clearProxy(t) })

		saveProxyUrl(t, "http://proxy.invalid:3128")
		noLoginEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Url: "http://proxy.invalid:3128"}, noLoginEvent.Status.Proxy)

		saveProxyUrl(t, "http://proxy_user:proxy-Passw0rd@proxy.invalid:8080")
		urlLoginEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Url: "http://proxy_user:****@proxy.invalid:8080"}, urlLoginEvent.Status.Proxy)

		setProxy(t, testutil.SetProxyData{Url: "http://proxy.invalid:3128", Username: "proxy_user", Password: "proxy-Passw0rd"})
		inMemoryLoginEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Url: "http://proxy.invalid:3128"}, inMemoryLoginEvent.Status.Proxy)
		assertSavedProxy(t, "http://proxy.invalid:3128")

		clearProxy(t)
		clearedEvent := state.zetClient.WaitForStatusEvent(t)
		require.Nil(t, clearedEvent.Status.Proxy)
	})
}

func rejectsInvalidProxyAndKeepsSavedProxy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		t.Cleanup(func() { clearProxy(t) })
		savedUrl := "http://proxy_user:proxy-Passw0rd@proxy.invalid:3128"
		saveProxyUrl(t, savedUrl)

		socksResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Url: "socks5://proxy.invalid:1080"})
		socksResp.AssertFail(500, "'http' is currently the only supported type")
		noPortResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Url: "http://proxy.invalid"})
		noPortResp.AssertFail(500, "proxy url has no port")
		noHostnameResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Url: "http://"})
		noHostnameResp.AssertFail(500, "proxy url has no hostname")
		loginWithoutUrlResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Username: "proxy_user", Password: "p"})
		loginWithoutUrlResp.AssertFail(500, "SetProxy takes Username and Password only with Url")
		passwordOnly := testutil.SetProxyData{Url: "http://proxy.invalid:3128", Password: "p"}
		passwordOnlyResp := state.zetClient.SetProxy(t, passwordOnly)
		passwordOnlyResp.AssertFail(500, "SetProxy takes Password only with Username")
		twoLogins := testutil.SetProxyData{Url: savedUrl, Username: "proxy_user", Password: "p"}
		twoLoginsResp := state.zetClient.SetProxy(t, twoLogins)
		twoLoginsResp.AssertFail(500, "SetProxy takes the login in Url or in Username and Password, not both")
		tooLong := testutil.SetProxyData{Url: "http://proxy.invalid:3128", Username: "proxy_user", Password: strings.Repeat("p", 128)}
		tooLongResp := state.zetClient.SetProxy(t, tooLong)
		tooLongResp.AssertFail(500, "SetProxy Username and Password must each be shorter than 128 characters")
		assertSavedProxy(t, savedUrl)
	})
}

func cliSetsAndRemovesProxy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		clearProxy(t)
		t.Cleanup(func() { clearProxy(t) })

		savedUrl := "http://proxy_user:proxy-Passw0rd@proxy.invalid:3128"
		loginUrlOut, loginUrlErr := runSetProxy(t, savedUrl)
		require.NoError(t, loginUrlErr, loginUrlOut)
		assertSavedProxy(t, savedUrl)

		inMemoryOut, inMemoryErr := runSetProxy(t, "http://proxy.invalid:8080", "-u", "proxy_user", "-p", "proxy-Passw0rd")
		require.NoError(t, inMemoryErr, inMemoryOut)
		assertSavedProxy(t, "http://proxy.invalid:8080")
		inMemoryStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: "http://proxy.invalid:8080"}, inMemoryStatus.Status.Proxy)

		removeOut, removeErr := runSetProxy(t)
		require.NoError(t, removeErr, removeOut)
		removedConfig := state.zetClient.ReadTunnelConfig(t)
		require.NotContains(t, removedConfig, "Proxy")
	})
}

func startRefusesInvalidSavedProxy(t *testing.T) {
	testutil.RunWithTimeoutOf(t, restartTestTimeout, func(t *testing.T) {
		configPath := state.zetClient.TunnelConfigPath()
		savedConfig, err := os.ReadFile(configPath)
		require.NoError(t, err)
		state.zetClient.Stop()
		t.Cleanup(func() {
			require.NoError(t, os.WriteFile(configPath, savedConfig, 0o600))
			require.NoError(t, state.zetClient.Start(), "start %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		})

		config := map[string]json.RawMessage{}
		require.NoError(t, json.Unmarshal(savedConfig, &config))
		config["Proxy"] = json.RawMessage(`{"Url":"socks5://proxy_user:p@proxy.invalid:1080"}`)
		raw, err := json.Marshal(config)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(configPath, raw, 0o600))
		invalidProxyStartErr := state.zetClient.Start()
		require.ErrorContains(t, invalidProxyStartErr, "invalid saved proxy")
	})
}

func proxyWithNoSchemeOrLoginConnectsAsHttpAcrossRestart(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_proxy_no_login"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		proxy := testutil.StartHttpProxy(t)

		setProxy(t, testutil.SetProxyData{Url: proxy.Addr})
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)

		noSchemeStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url()}, noSchemeStatus.Status.Proxy)
		proxyUsernames := proxy.Usernames()
		require.Contains(t, proxyUsernames, "", "no CONNECT without a login reached the proxy at %s", proxy.Addr)

		connectsBeforeRestart := settledConnects(t, proxy)
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Greater(t, len(proxy.Usernames()), connectsBeforeRestart, "no CONNECT reached the saved proxy after the restart")
	})
}

func savedProxyLoginConnectsAcrossRestart(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_saved_proxy_login"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Saved-5821"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		statusProxy := &testutil.ProxyInfo{Url: "http://" + login.Username + ":****@" + proxy.Addr}
		setProxyAndRestartUntilAuthRequired(t, testutil.SetProxyData{Url: proxy.Url()})

		saveProxyUrl(t, "http://"+login.Username+":"+login.Password+"@"+proxy.Addr)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames(), login.Username)
		savedLoginStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, statusProxy, savedLoginStatus.Status.Proxy)

		connectsBeforeRestart := len(proxy.Usernames())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		started := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, statusProxy, started.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsBeforeRestart:], login.Username)
		assertFileHasNoPasswords(t, state.zetClient.LogFile(), login)
	})
}

func proxyLoginInMemoryEndsAtRestart(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_proxy_login_in_memory_restart"
		enrolled := enrollThroughNoProxy(t, idName)
		t.Cleanup(func() { clearProxyAndRestart(t) })
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		login.Url = proxy.Url()
		setProxy(t, login)
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)
		connectsBeforeRestart := settledConnects(t, proxy)

		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		started := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url()}, started.Status.Proxy)
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		connectsSinceRestart := slices.Compact(proxy.Usernames()[connectsBeforeRestart:])
		require.Equal(t, []string{""}, connectsSinceRestart, "the login sent before the restart reached the proxy after it")
		assertPasswordsNotExposed(t, login)
	})
}

func switchingProxyMovesTheNextConnect(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_proxy_switch"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		identifier := enrolled.Id.Identifier
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		startProxy := testutil.StartHttpProxy(t)
		loginProxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		noLoginProxy := testutil.StartHttpProxy(t)
		usernameProxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":")
		allProxies := []*testutil.HttpProxy{startProxy, loginProxy, noLoginProxy, usernameProxy}
		setProxy(t, testutil.SetProxyData{Url: startProxy.Url()})
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, startProxy)

		proxyLogin := testutil.SetProxyData{Url: loginProxy.Url(), Username: login.Username, Password: login.Password}
		setProxy(t, proxyLogin)
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, loginProxy)
		require.Contains(t, loginProxy.Usernames(), login.Username)

		setProxy(t, testutil.SetProxyData{Url: noLoginProxy.Url()})
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, noLoginProxy)
		require.NotContains(t, noLoginProxy.Usernames(), login.Username, "the earlier login reached the proxy sent with no login")

		clearProxy(t)
		toggleIdentityAndAssertNoConnectAt(t, identifier, idName, allProxies)

		saveProxyUrl(t, "http://"+login.Username+"@"+usernameProxy.Addr)
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, usernameProxy)
		require.Contains(t, usernameProxy.Usernames(), login.Username)
		usernameProxyStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: "http://" + login.Username + "@" + usernameProxy.Addr}, usernameProxyStatus.Status.Proxy)

		connectsBeforeLoginProxy := len(loginProxy.Usernames())
		setProxyAndRestartUntilAuthRequired(t, testutil.SetProxyData{Url: loginProxy.Url()})
		setProxy(t, proxyLogin)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, loginProxy.Usernames()[connectsBeforeLoginProxy:], login.Username)

		assertPasswordsNotExposed(t, login)
	})
}

func savedLoginRejectedMidSessionWaitsForNewLogin(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_saved_proxy_login_rejected"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Saved-5821"}
		changedLogin := testutil.SetProxyData{Username: login.Username, Password: "test-proxy-Changed-3906"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		statusUrl := "http://" + login.Username + ":****@" + proxy.Addr
		saveProxyUrl(t, "http://"+login.Username+":"+login.Password+"@"+proxy.Addr)
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)

		proxy.SetRequiredLogin(changedLogin.Username + ":" + changedLogin.Password)
		proxy.DropClients()
		connectsAtRejection := waitForLoginRejectedAndAssertNoRetry(t, proxy)
		rejected := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: statusUrl, ProxyAuthRequired: true, ProxyLoginRejected: true}, rejected.Status.Proxy)
		require.False(t, findIdentityInStatus(t, rejected, enrolled.Id.Identifier).Loaded, "Loaded after the proxy rejected the saved login")

		saveProxyUrl(t, "http://"+changedLogin.Username+":"+changedLogin.Password+"@"+proxy.Addr)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsAtRejection:], changedLogin.Username)
		assertFileHasNoPasswords(t, state.zetClient.LogFile(), login, changedLogin)
	})
}

func proxyOutageReconnectsThroughProxy(t *testing.T) {
	if state.overlay.ZitiMajor < 2 {
		t.Skipf("ziti v%d.%d keeps no controller connection open, so ZET sees the proxy outage only if a request is in flight",
			state.overlay.ZitiMajor, state.overlay.ZitiMinor)
	}
	testutil.RunWithTimeoutOf(t, 90*time.Second, func(t *testing.T) {
		idName := "test_proxy_outage"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		proxy := testutil.StartHttpProxy(t)
		setProxy(t, testutil.SetProxyData{Url: proxy.Url()})
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)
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

func overridesRefuseSetProxy(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_proxy_override"
		args := state.zetClient.ExtraArgs
		env := state.zetClient.Env
		t.Cleanup(func() {
			state.zetClient.ExtraArgs = args
			state.zetClient.Env = env
			require.NoError(t, state.zetClient.Restart(), "restart without -x and HTTP_PROXY\n%s", state.zetClient.LogPath())
			clearProxyAndRestart(t)
		})
		enrolled := enrollThroughNoProxy(t, idName)

		nothingSavedProxy := testutil.StartHttpProxy(t)
		state.zetClient.ExtraArgs = append(slices.Clone(args), "-x", nothingSavedProxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart with -x and nothing saved\n%s", state.zetClient.LogPath())
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.NotEmpty(t, nothingSavedProxy.Usernames(), "no CONNECT reached the -x proxy with nothing saved")
		nothingSavedStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: nothingSavedProxy.Url()}, nothingSavedStatus.Status.Proxy)
		nothingSavedResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Url: "http://proxy.invalid:3128"})
		nothingSavedResp.AssertFail(500, "the proxy is set with -x when ZET starts: SetProxy cannot change it")
		state.zetClient.ExtraArgs = args
		require.NoError(t, state.zetClient.Restart(), "restart without -x\n%s", state.zetClient.LogPath())
		state.zetClient.WaitForControllerEvent(t, "connected", idName)

		savedProxy := testutil.StartHttpProxyRequiringLogin(t, "saved_user:saved-Passw0rd")
		saveProxyUrl(t, "http://saved_user:saved-Passw0rd@"+savedProxy.Addr)
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, savedProxy)
		connectsBeforeOverrides := settledConnects(t, savedProxy)

		optionProxy := testutil.StartHttpProxy(t)
		state.zetClient.ExtraArgs = append(slices.Clone(args), "-x", optionProxy.Url())
		restartUsesProxyOverrideAndRefusesSetProxy(t, idName, "-x", optionProxy)

		// the proxy only takes "p@ss", so it relays only if ZET decodes the %40 in the URL's login
		variableProxy := testutil.StartHttpProxyRequiringLogin(t, "proxy_user:p@ss")
		state.zetClient.ExtraArgs = args
		state.zetClient.Env = append(slices.Clone(env), "HTTP_PROXY=http://proxy_user:p%40ss@"+variableProxy.Addr)
		restartUsesProxyOverrideAndRefusesSetProxy(t, idName, "HTTP_PROXY", variableProxy)
		overriddenStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: "http://proxy_user:****@" + variableProxy.Addr}, overriddenStatus.Status.Proxy)

		require.Len(t, savedProxy.Usernames(), connectsBeforeOverrides, "CONNECT reached the saved proxy")
	})
}

func loginWaitsThenConnects(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_proxy_login"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		login.Url = proxy.Url()

		saveProxyUrl(t, proxy.Url())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		_, rejected := state.zetClient.WaitForProxyEventWithin(t, "login_rejected", 3*time.Second)
		require.False(t, rejected, "login_rejected for a CONNECT that sent no login")
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		waiting := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url(), ProxyAuthRequired: true}, waiting.Status.Proxy)
		require.False(t, findIdentityInStatus(t, waiting, enrolled.Id.Identifier).Loaded, "Loaded before the login")
		assertNoControllerConnection(t, idName)
		proxyUsernames := slices.Compact(proxy.Usernames())
		require.Equal(t, []string{""}, proxyUsernames, "a CONNECT with a login before SetProxy gave one")
		jwt, err := state.overlay.CreateIdentityJWT(idName + "_add")
		require.NoError(t, err)
		addResp := state.zetClient.AddIdentity(t, testutil.NewJwtIdentityData(idName+"_add", jwt))
		addResp.AssertFail(500, "waiting for a proxy login: send it with SetProxy first")
		onResp := state.zetClient.IdentityOnOff(t, enrolled.Id.Identifier, true)
		onResp.AssertFail(500, "waiting for a proxy login: send it with SetProxy first")
		offResp := state.zetClient.IdentityOnOff(t, enrolled.Id.Identifier, false)
		offResp.AssertFail(500, "waiting for a proxy login: send it with SetProxy first")
		removeResp := state.zetClient.RemoveIdentity(t, enrolled.Id.Identifier)
		removeResp.AssertFail(500, "waiting for a proxy login: send it with SetProxy first")

		setProxy(t, login)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames(), login.Username)
		loginStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url()}, loginStatus.Status.Proxy)
		assertSavedProxy(t, proxy.Url())

		proxy.SetRequiredLogin(login.Username + ":")
		connectsBeforeUsernameOnly := len(proxy.Usernames())
		setProxy(t, testutil.SetProxyData{Url: proxy.Url(), Username: login.Username})
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)
		require.Contains(t, proxy.Usernames()[connectsBeforeUsernameOnly:], login.Username)

		assertPasswordsNotExposed(t, login)
	})
}

func cliLoginConnects(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_proxy_cli_login"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)

		loginOut, loginErr := runSetProxy(t, proxy.Url(), "-u", login.Username, "-p", login.Password)
		require.NoError(t, loginErr, loginOut)
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)
		require.Contains(t, proxy.Usernames(), login.Username)
		loginStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url()}, loginStatus.Status.Proxy)

		assertPasswordsNotExposed(t, login)
	})
}

func rejectedLoginStopsConnectsUntilNextLogin(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_proxy_rejected"
		enrolled := enrollThroughNoProxy(t, idName)
		t.Cleanup(func() { clearProxyAndRestart(t) })
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		login.Url = proxy.Url()
		wrongLogin := testutil.SetProxyData{Url: proxy.Url(), Username: login.Username, Password: "test-proxy-Wrong-5518"}

		saveProxyUrl(t, "http://"+wrongLogin.Username+":"+wrongLogin.Password+"@"+proxy.Addr)
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		connectsAtRejection := waitForLoginRejectedAndAssertNoRetry(t, proxy)
		rejected := reconnectEventsAndWaitForStatus(t)
		rejectedStatus := &testutil.ProxyInfo{Url: "http://" + wrongLogin.Username + ":****@" + proxy.Addr, ProxyAuthRequired: true, ProxyLoginRejected: true}
		require.Equal(t, rejectedStatus, rejected.Status.Proxy)
		require.False(t, findIdentityInStatus(t, rejected, enrolled.Id.Identifier).Loaded, "Loaded after the proxy rejected the login")

		setProxy(t, login)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Greater(t, len(proxy.Usernames()), connectsAtRejection)
		accepted := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url()}, accepted.Status.Proxy)
		acceptedIdentity := findIdentityInStatus(t, accepted, enrolled.Id.Identifier)
		require.True(t, acceptedIdentity.Loaded, "Loaded after the proxy accepted the login")

		setProxy(t, wrongLogin)
		proxy.DropClients()
		state.zetClient.WaitForProxyEvent(t, "login_rejected")
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")

		assertPasswordsNotExposed(t, wrongLogin, login)
	})
}

func proxyPasswordChangeMidSessionWaitsForLogin(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_proxy_password_change"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		login := testutil.SetProxyData{Username: "test_proxy_user", Password: "test-proxy-Passw0rd-7311"}
		proxy := testutil.StartHttpProxyRequiringLogin(t, login.Username+":"+login.Password)
		login.Url = proxy.Url()
		changedLogin := testutil.SetProxyData{Url: proxy.Url(), Username: login.Username, Password: "test-proxy-Changed-2864"}
		setProxy(t, login)
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)

		proxy.SetRequiredLogin(changedLogin.Username + ":" + changedLogin.Password)
		proxy.DropClients()
		connectsAtRejection := waitForLoginRejectedAndAssertNoRetry(t, proxy)
		rejected := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: proxy.Url(), ProxyAuthRequired: true, ProxyLoginRejected: true}, rejected.Status.Proxy)
		require.False(t, findIdentityInStatus(t, rejected, enrolled.Id.Identifier).Loaded, "Loaded after the proxy rejected the login")

		setProxy(t, changedLogin)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsAtRejection:], changedLogin.Username)
		assertPasswordsNotExposed(t, login, changedLogin)
	})
}

func proxyWithoutLoginOrRemovedEndsWait(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 60*time.Second, func(t *testing.T) {
		idName := "test_proxy_ends_wait"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		loginProxy := testutil.StartHttpProxyRequiringLogin(t, "test_proxy_user:test-proxy-Passw0rd-7311")
		setProxyAndRestartUntilAuthRequired(t, testutil.SetProxyData{Url: loginProxy.Url()})

		noLoginProxy := testutil.StartHttpProxy(t)
		setProxy(t, testutil.SetProxyData{Url: noLoginProxy.Url()})
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.NotEmpty(t, noLoginProxy.Usernames(), "no CONNECT reached the proxy at %s", noLoginProxy.Addr)
		noLoginStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Url: noLoginProxy.Url()}, noLoginStatus.Status.Proxy)

		setProxyAndRestartUntilAuthRequired(t, testutil.SetProxyData{Url: loginProxy.Url()})
		connectsBeforeResend := settledConnects(t, loginProxy)
		setProxy(t, testutil.SetProxyData{Url: loginProxy.Url()})
		state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
		require.Greater(t, len(loginProxy.Usernames()), connectsBeforeResend, "resending the proxy during the wait sent no CONNECT")
		loginProxyConnectsBeforeRemoval := settledConnects(t, loginProxy)
		clearProxy(t)
		state.zetClient.WaitForProxyEvent(t, "connected")
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		loginProxyConnectsAfterRemoval := loginProxy.Usernames()
		require.Len(t, loginProxyConnectsAfterRemoval, loginProxyConnectsBeforeRemoval, "a CONNECT reached the removed proxy")
	})
}

func offIdentityStaysLoadedThroughWait(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 45*time.Second, func(t *testing.T) {
		idName := "test_proxy_off_identity"
		t.Cleanup(func() { clearProxyAndRestart(t) })
		offEnrolled := enrollThroughNoProxy(t, idName)
		enrollThroughNoProxy(t, idName+"_on")
		offResp := state.zetClient.IdentityOnOff(t, offEnrolled.Id.Identifier, false)
		offResp.AssertSuccess()

		loginProxy := testutil.StartHttpProxyRequiringLogin(t, "test_proxy_user:test-proxy-Passw0rd-7311")
		setProxyAndRestartUntilAuthRequired(t, testutil.SetProxyData{Url: loginProxy.Url()})
		clearProxy(t)
		state.zetClient.WaitForProxyEvent(t, "connected")

		resumed := reconnectEventsAndWaitForStatus(t)
		resumedId := findIdentityInStatus(t, resumed, offEnrolled.Id.Identifier)
		require.True(t, resumedId.Loaded, "an identity that was off lost Loaded through the wait")
		require.False(t, resumedId.Active, "an identity that was off was turned on when the wait ended")
	})
}

func assertSavedProxy(t *testing.T, proxyUrl string) {
	savedConfig := state.zetClient.ReadTunnelConfig(t)
	require.Equal(t, map[string]any{"Url": proxyUrl}, savedConfig["Proxy"])
}

func setProxy(t *testing.T, data testutil.SetProxyData) {
	setResp := state.zetClient.SetProxy(t, data)
	setResp.AssertSuccess()
}

func saveProxyUrl(t *testing.T, proxyUrl string) {
	setProxy(t, testutil.SetProxyData{Url: proxyUrl})
	assertSavedProxy(t, proxyUrl)
}

func clearProxy(t *testing.T) {
	setProxy(t, testutil.SetProxyData{})
	savedConfig := state.zetClient.ReadTunnelConfig(t)
	require.NotContains(t, savedConfig, "Proxy")
}

// a restart, unlike turning an identity off and on, sends no IdentityOnOff that the wait for a login refuses
func setProxyAndRestartUntilAuthRequired(t *testing.T, data testutil.SetProxyData) {
	setProxy(t, data)
	require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
	state.zetClient.WaitForProxyEvent(t, "proxy_auth_required")
}

func runSetProxy(t *testing.T, args ...string) (string, error) {
	return runZet(t, append([]string{"-P", state.zetClient.Discriminator, "set_proxy"}, args...)...)
}

// The caller first points overrideSource at overrideProxy in state.zetClient's ExtraArgs or Env.
func restartUsesProxyOverrideAndRefusesSetProxy(t *testing.T, idName string, overrideSource string,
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
	setProxyResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Url: "http://proxy.invalid:3128"})
	setProxyResp.AssertFail(500, "the proxy is set with "+overrideSource+" when ZET starts: SetProxy cannot change it")
}

// enrollThroughNoProxy enrolls idName while ZET has no proxy, so the identity is on disk before ZET is put behind one.
func enrollThroughNoProxy(t *testing.T, idName string) testutil.IdentityEvent {
	clearProxy(t)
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

func clearProxyAndRestart(t *testing.T) {
	clearProxy(t)
	require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
	// the next test's commands wait behind ZET reloading every identity left in the identity dir
	state.zetClient.WaitForEventsToStop(t, 2*time.Second, 30*time.Second)
}

func assertNoControllerConnection(t *testing.T, idName string) {
	_, connected := state.zetClient.WaitForControllerEventWithin(t, "connected", idName, 3*time.Second)
	require.False(t, connected, "%s connected to the controller", idName)
}

func assertPasswordsNotExposed(t *testing.T, logins ...testutil.SetProxyData) {
	assertFileHasNoPasswords(t, state.zetClient.TunnelConfigPath(), logins...)
	assertFileHasNoPasswords(t, state.zetClient.LogFile(), logins...)
}

// assertFileHasNoPasswords checks path for each password, plain and in the Basic header that carries it.
func assertFileHasNoPasswords(t *testing.T, path string, logins ...testutil.SetProxyData) {
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	for _, login := range logins {
		basicLogin := base64.StdEncoding.EncodeToString([]byte(login.Username + ":" + login.Password))
		require.NotContains(t, string(content), login.Password, "file %s", path)
		require.NotContains(t, string(content), basicLogin, "file %s", path)
	}
}

func reconnectEventsAndWaitForStatus(t *testing.T) testutil.TunnelStatusEvent {
	t.Helper()
	state.zetClient.ReconnectEvents(t)
	return state.zetClient.WaitForStatusEvent(t)
}
