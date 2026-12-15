# HTTP proxy

`ziti-edge-tunnel` connects straight to the OpenZiti controller and edge routers. On a network that only lets
traffic out through an HTTP proxy, give the tunneler the proxy, and it opens each of those connections with an HTTP
`CONNECT` through it. Only `http://` proxies are supported.

## Set the proxy

There are three ways to set the proxy:

1. `-x` or `--proxy` on the `run` command line.
2. The `HTTP_PROXY` or `http_proxy` environment variable. `HTTP_PROXY` is checked first.
3. `set_proxy`, which saves the proxy in `config.json` in the identity directory.

`--proxy` overrides the environment variables, and both override the saved proxy. The first two suit a Linux service
behind a fixed proxy: put them in the systemd unit. `set_proxy` is for a proxy that changes while the tunneler runs,
such as one chosen in Ziti Desktop Edge. It needs no restart: the next connection to the controller or an edge router
goes through the new proxy.

```text
ziti-edge-tunnel run --identity-dir /opt/openziti/etc/identities --proxy http://proxy.example.com:3128
ziti-edge-tunnel set_proxy http://proxy.example.com:3128
ziti-edge-tunnel set_proxy none
```

While `--proxy` or an environment variable sets the proxy, `set_proxy` and `set_user_proxy` fail:

```text
the proxy is set with -x when ZET starts: SetProxy cannot change it
```

If the saved proxy URL does not parse, `run` exits with code 1, as it does for a bad `--proxy`.

## Proxy modes

`set_proxy` saves one of three modes:

- `none`: No proxy. `set_proxy none` removes the saved proxy.
- `manual`: The proxy URL given to `set_proxy`, in the form `http://[username[:password]@]host:port`. The proxy is
  the same for every user of the machine. Its login can come from two places:
  - A login in the URL is saved in `config.json` and is used for every user, before anyone signs in. Status shows it
    with the password masked, as `http://alice:****@proxy.example.com:3128`.
  - With no login in the URL, a proxy that answers 407 makes the tunneler wait for the signed-in user's login from
    `set_user_proxy`. A client in the user's session, such as Ziti Desktop Edge, keeps that login and sends it. On
    Windows, when the user signs out, the tunneler drops the login and connects through the saved proxy again, with
    the login saved in the URL if it has one. If the proxy answers 407, identities disconnect until the next user's
    login arrives.
- `system`: The proxy in the signed-in user's operating system settings. This is for desktops where each user's
  proxy comes from their own settings. The tunneler runs as a service with no user, so it can't read them. A client
  in the user's session, such as Ziti Desktop Edge, reads the proxy and sends it with `set_user_proxy`.

## Send the user's proxy and login

`set_user_proxy` gives the tunneler the signed-in user's proxy and their proxy login. A client in the user's session,
such as Ziti Desktop Edge, sends it when the tunneler waits for the user. Run it by hand to script or test a client.

```text
ziti-edge-tunnel set_user_proxy -x http://proxy.example.com:3128 -u alice -p 'correct horse'
ziti-edge-tunnel set_user_proxy
```

In `system` mode, `-x` is the user's proxy. With no options, the user has no proxy, and their identities connect
directly. In `manual` mode, `-u` and `-p` are the user's login, and the tunneler uses it in place of any login saved
in the URL. `-x` must name the saved proxy's host and port, and any other proxy fails, since the admin's proxy can't
be skipped. `set_user_proxy` with no options fails for the same reason.

The login goes in `-u` and `-p`, never in the URL. `-u` with no `-p` sends an empty password.

A new proxy or login applies to new connections. Connections already open keep the proxy and login they opened with.

The tunneler keeps the login in memory only, so a restart forgets it. On Windows, it also drops the login when the
user signs out or their session leaves the console, and it accepts `set_user_proxy` only from the session at the
console. It logs that it received `set_user_proxy` or `set_proxy`, never what the command held, so a proxy password
never reaches the log.

With no saved proxy, `set_user_proxy` fails:

```text
SetUserProxy is not needed: the saved proxy setup takes no proxy or login from the user
```

Over IPC, the two commands look like this. `Mode` is `none`, `manual` or `system`, and only `manual` takes a `Url`.
An empty `Data` (`{}`) in `SetUserProxy` is the same as `set_user_proxy` with no options.

```json
{"Command": "SetProxy", "Data": {"Mode": "manual", "Url": "http://proxy.example.com:3128"}}
{"Command": "SetUserProxy", "Data": {"Url": "http://proxy.example.com:3128", "Username": "alice", "Password": "correct horse"}}
```

## When identities wait for the user

Identities stay disconnected while the tunneler waits for `set_user_proxy`. It waits:

- in `system` mode, from startup until the first `set_user_proxy`.
- when the proxy answers `407 Proxy Authentication Required`, until `set_user_proxy` gives a login the proxy accepts.
- on Windows, from the user's sign-out until the next user's Ziti Desktop Edge sends their proxy.

While it waits, adding an identity and turning an identity on or off fail with:

```text
waiting for the signed-in user's proxy: send it with SetUserProxy first
```

## Status and events

`Status` and each status event include `Proxy` while a proxy is saved:

| Field                   | Description                                                                                  |
|-------------------------|----------------------------------------------------------------------------------------------|
| `Mode`                  | The saved mode: `manual` or `system`.                                                        |
| `Url`                   | The saved proxy, password masked, also when `set_user_proxy` gave another URL in `manual`    |
|                         | mode. In `system` mode, the one `set_user_proxy` gave. With `--proxy` or an environment      |
|                         | variable, that proxy. Absent while identities connect directly.                              |
| `WaitingForSystemProxy` | `true` in `system` mode until the first `set_user_proxy`.                                    |
| `ProxyAuthRequired`     | `true` from a 407 until the proxy accepts a login. It stays `true` after a rejected login.   |
| `ProxyLoginRejected`    | `true` after the proxy refuses the login it was given.                                       |

When the proxy state changes, the tunneler also sends an event with `Op` `proxy`. Its `Action` is one of:

- `waiting_for_system_proxy`: The tunneler started waiting for the user's proxy.
- `proxy_auth_required`: The proxy answered 407 to a connect with no login. It also follows each `login_rejected`.
- `login_rejected`: The proxy answered 407 to the login it was given. `Error` names the proxy, as in
  `proxy proxy.example.com:3128 refused the login (407)`.
- `connected`: The proxy accepted a connect, or the user has no proxy and identities connect directly.
