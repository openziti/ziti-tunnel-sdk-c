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
	"testing"
	"time"

	"github.com/openziti/ziti-tunnel-sdk-c/tests/integration/testutil"
	"github.com/stretchr/testify/require"
)

func TestSetProxy(t *testing.T) {
	state.zetClient.RequireMinimumVersion(t, "1.24", "the SetProxy command")
	t.Run("savesOverwritesAndClearsSavedProxy", savesOverwritesAndClearsSavedProxy)
	t.Run("rejectsInvalidSetupAndKeepsSavedProxy", rejectsInvalidSetupAndKeepsSavedProxy)
	t.Run("cliSavesAndRemovesSavedProxy", cliSavesAndRemovesSavedProxy)
	t.Run("startRefusesSavedProxyWhoseModeMismatchesUrl", startRefusesSavedProxyWhoseModeMismatchesUrl)
	t.Run("savedProxyWithoutLoginConnectsAtStart", savedProxyWithoutLoginConnectsAtStart)
	t.Run("savedProxyLoginConnectsAcrossRestart", savedProxyLoginConnectsAcrossRestart)
	t.Run("switchingProxyMovesTheNextConnect", switchingProxyMovesTheNextConnect)
	t.Run("overridesRefuseProxyCommands", overridesRefuseProxyCommands)
}

func savesOverwritesAndClearsSavedProxy(t *testing.T) {
	testutil.RunWithTimeout(t, func(t *testing.T) {
		clearSavedProxy(t)
		t.Cleanup(func() { clearSavedProxy(t) })

		state.zetClient.SkipToNow()
		saveProxy(t, "http://proxy.invalid:3128")
		savedEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: "http://proxy.invalid:3128"}, savedEvent.Status.Proxy)
		saveProxy(t, "http://proxy.invalid:8080")
		overwrittenEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: "http://proxy.invalid:8080"}, overwrittenEvent.Status.Proxy)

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
		manualWithoutUrlResp := state.zetClient.SetProxy(t, testutil.SetProxyData{Mode: "manual"})
		manualWithoutUrlResp.AssertFail(500, "SetProxy with Mode manual needs Url")
		manualEmptyUrlResp := state.zetClient.SetProxy(t, testutil.NewSetProxyData(""))
		manualEmptyUrlResp.AssertFail(500, "SetProxy with Mode manual needs Url")
		noneWithUrlData := testutil.NewSetProxyData("http://proxy.invalid:3128")
		noneWithUrlData.Mode = "none"
		noneWithUrlResp := state.zetClient.SetProxy(t, noneWithUrlData)
		noneWithUrlResp.AssertFail(500, "SetProxy with Mode none takes no Url")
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
		noneOut, noneErr := runSetProxy(t, "none")
		require.NoError(t, noneErr, noneOut)
		noneConfig := state.zetClient.ReadTunnelConfig(t)
		require.NotContains(t, noneConfig, "Proxy")

		missingOut, missingErr := runSetProxy(t)
		require.Error(t, missingErr, missingOut)
		require.Contains(t, missingOut, "expected a proxy url or none")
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

		config := map[string]json.RawMessage{}
		require.NoError(t, json.Unmarshal(savedConfig, &config))
		manualWithoutUrl, err := json.Marshal(testutil.SetProxyData{Mode: "manual"})
		require.NoError(t, err)
		config["Proxy"] = manualWithoutUrl
		raw, err := json.Marshal(config)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(configPath, raw, 0o600))

		manualWithoutUrlErr := state.zetClient.Start()
		require.ErrorContains(t, manualWithoutUrlErr, "invalid saved proxy with Mode manual")
	})
}

func savedProxyWithoutLoginConnectsAtStart(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_user_proxy_no_login"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrollThroughNoProxy(t, idName)
		proxy := testutil.StartHttpProxy(t)
		saveProxy(t, proxy.Url())

		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())

		started := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: proxy.Url()}, started.Status.Proxy)
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		proxyUsernames := proxy.Usernames()
		require.Contains(t, proxyUsernames, "", "no CONNECT without a login reached the proxy at %s", proxy.Addr)
	})
}

func savedProxyLoginConnectsAcrossRestart(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_saved_proxy_login"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		username := "test_proxy_user"
		password := "test-proxy-Saved-5821"
		proxy := testutil.StartHttpProxyRequiringLogin(t, username+":"+password)
		statusProxy := &testutil.ProxyInfo{Mode: "manual", Url: "http://" + username + ":****@" + proxy.Addr}
		saveProxy(t, "http://"+username+":"+password+"@"+proxy.Addr)
		savedLoginEvent := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, statusProxy, savedLoginEvent.Status.Proxy)
		toggleIdentityAndWaitForConnectAt(t, enrolled.Id.Identifier, idName, proxy)
		require.Contains(t, proxy.Usernames(), username)

		connectsBeforeRestart := len(proxy.Usernames())
		require.NoError(t, state.zetClient.Restart(), "restart %s\n%s", state.zetClient.Discriminator, state.zetClient.LogPath())
		started := state.zetClient.WaitForStatusEvent(t)
		require.Equal(t, statusProxy, started.Status.Proxy)
		state.zetClient.WaitForControllerEvent(t, "connected", idName)
		require.Contains(t, proxy.Usernames()[connectsBeforeRestart:], username)
		zetLog, err := os.ReadFile(state.zetClient.LogFile())
		require.NoError(t, err)
		require.NotContains(t, string(zetLog), password)
		require.NotContains(t, string(zetLog), base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	})
}

func switchingProxyMovesTheNextConnect(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
		idName := "test_proxy_switch"
		t.Cleanup(func() { clearSavedProxyAndRestart(t) })
		enrolled := enrollThroughNoProxy(t, idName)
		identifier := enrolled.Id.Identifier
		username := "test_proxy_user"
		password := "test-proxy-Passw0rd-7311"
		startProxy := testutil.StartHttpProxy(t)
		loginProxy := testutil.StartHttpProxyRequiringLogin(t, username+":"+password)
		noLoginProxy := testutil.StartHttpProxy(t)
		usernameProxy := testutil.StartHttpProxyRequiringLogin(t, username+":")
		allProxies := []*testutil.HttpProxy{startProxy, loginProxy, noLoginProxy, usernameProxy}
		saveProxy(t, startProxy.Url())
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, startProxy)

		saveProxy(t, "http://"+username+":"+password+"@"+loginProxy.Addr)
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, loginProxy)
		require.Contains(t, loginProxy.Usernames(), username)

		saveProxy(t, noLoginProxy.Url())
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, noLoginProxy)
		require.NotContains(t, noLoginProxy.Usernames(), username, "the earlier login reached the proxy saved with no login")

		clearSavedProxy(t)
		toggleIdentityAndAssertNoConnectAt(t, identifier, idName, allProxies)

		saveProxy(t, "http://"+username+"@"+usernameProxy.Addr)
		toggleIdentityAndWaitForConnectAt(t, identifier, idName, usernameProxy)
		require.Contains(t, usernameProxy.Usernames(), username)
		usernameProxyStatus := reconnectEventsAndWaitForStatus(t)
		require.Equal(t, &testutil.ProxyInfo{Mode: "manual", Url: "http://" + username + "@" + usernameProxy.Addr}, usernameProxyStatus.Status.Proxy)
	})
}

func overridesRefuseProxyCommands(t *testing.T) {
	testutil.RunWithTimeoutOf(t, 30*time.Second, func(t *testing.T) {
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

// settledConnects counts the CONNECTs at proxy once no more arrive.
func settledConnects(t *testing.T, proxy *testutil.HttpProxy) int {
	connects := len(proxy.Usernames())
	require.Eventually(t, func() bool {
		previous := connects
		connects = len(proxy.Usernames())
		return connects == previous
	}, 5*time.Second, 500*time.Millisecond, "CONNECTs kept reaching the proxy at %s", proxy.Addr)
	return connects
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
		connectsBefore[proxy] = len(proxy.Usernames())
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
}

func reconnectEventsAndWaitForStatus(t *testing.T) testutil.TunnelStatusEvent {
	t.Helper()
	state.zetClient.ReconnectEvents(t)
	return state.zetClient.WaitForStatusEvent(t)
}
