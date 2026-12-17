# HTTP proxy

`ziti-edge-tunnel` connects straight to the OpenZiti controller and edge routers. On a network that only lets
traffic out through an HTTP proxy, give the tunneler the proxy, and it opens each of those connections with an HTTP
`CONNECT` through it. Only `http://` proxies are supported.

## Set the proxy

There are three ways to set the proxy:

1. `-x` or `--proxy` on the `run` command line.
2. The `HTTP_PROXY` or `http_proxy` environment variable. `HTTP_PROXY` is checked first.
3. `set_proxy`, or the `SetProxy` IPC command, while the tunneler runs.

`--proxy` overrides the environment variables, and both override `set_proxy`. The first two suit a Linux service
behind a fixed proxy: put them in the systemd unit. `set_proxy` is for a proxy that changes while the tunneler runs,
such as one chosen in Ziti Desktop Edge. It needs no restart: the next connection to the controller or an edge router
goes through the new proxy. Connections already open keep the proxy and login they opened with.

While `--proxy` or an environment variable sets the proxy, `set_proxy` fails:

```text
the proxy is set with -x when ZET starts: SetProxy cannot change it
```

## set_proxy

```text
ziti-edge-tunnel set_proxy http://alice:correct-horse@proxy.example.com:3128
ziti-edge-tunnel set_proxy http://proxy.example.com:3128 -u alice -p 'correct horse'
ziti-edge-tunnel set_proxy http://proxy.example.com:3128
ziti-edge-tunnel set_proxy
```

The URL has the form `http://[username[:password]@]host:port`. A URL with no scheme is read as `http://`.

- A URL with a login in it, even a username alone, is saved in `config.json` in the identity directory. The
  tunneler uses it from startup, before anyone signs in, and keeps it across restarts.
- Any other URL, with an optional login in `-u` and `-p`, is kept in memory only. A restart forgets it. On Windows,
  when the tunneler runs as a service, it belongs to the user who sent it: when that user signs out or their session
  leaves the console, the tunneler goes back to the URL saved in `config.json`. With none saved, identities
  disconnect until the next `set_proxy`. While it is set, it is used in place of the saved URL.
- With no URL, the tunneler removes both proxies, and identities connect directly.

A login goes either in the URL or in `-u` and `-p`, never both. `-p` needs `-u`, and `-u` with no `-p` sends an
empty password.

On Windows, when the tunneler runs as a service, it accepts `set_proxy` only from the session at the console. It logs
that it received `SetProxy`, never what the command held, so a proxy password never reaches the log.

If the URL saved in `config.json` does not parse, `run` exits with code 1, as it does for a bad `--proxy`.

Over IPC, `Data` takes the same three values. An empty `Data` (`{}`) is the same as `set_proxy` with no URL.

```json
{"Command": "SetProxy", "Data": {"Url": "http://proxy.example.com:3128", "Username": "alice", "Password": "correct horse"}}
```

## When identities wait for the user

Identities stay disconnected while the tunneler waits for `set_proxy`. It waits:

- when the proxy answers `407 Proxy Authentication Required`, until `set_proxy` gives a login the proxy accepts.
- on Windows, from the user's sign-out until the next `set_proxy`, when no URL is saved in `config.json`.

While it waits, adding an identity and turning an identity on or off fail with:

```text
waiting for the user's proxy: send it with SetProxy first
```

## Status and events

`Status` and each status event include `Proxy` while the tunneler has a proxy or waits for one:

| Field                 | Description                                                                                   |
|-----------------------|-----------------------------------------------------------------------------------------------|
| `Url`                 | The proxy in use, password masked: `--proxy` or the environment variable, else the URL kept   |
|                       | in memory, else the one saved in `config.json`. Absent while identities connect directly.     |
| `WaitingForUserProxy` | `true` from the user's sign-out until the next `set_proxy`, when no URL is saved.             |
| `ProxyAuthRequired`   | `true` from a 407 until the proxy accepts a login. It stays `true` after a rejected login.    |
| `ProxyLoginRejected`  | `true` after the proxy refuses the login it was given.                                        |

When the proxy state changes, the tunneler also sends an event with `Op` `proxy`. Its `Action` is one of:

- `waiting_for_user_proxy`: The user signed out, and identities wait for the next `set_proxy`.
- `proxy_auth_required`: The proxy answered 407 to a connect with no login. It also follows each `login_rejected`.
- `login_rejected`: The proxy answered 407 to the login it was given. `Error` names the proxy, as in
  `proxy proxy.example.com:3128 refused the login (407)`.
- `connected`: The proxy accepted a connect, or there is no proxy and identities connect directly.
