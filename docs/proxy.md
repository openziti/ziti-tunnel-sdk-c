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

- The URL, with any login in it, is saved in `config.json` in the identity directory. The tunneler uses it from
  startup, before anyone signs in, and keeps it across restarts and sign-outs.
- A login in `-u` and `-p` is kept in memory only, and a restart forgets it.
- With no URL, the tunneler removes the proxy and any login, and identities connect directly.

A login in the URL is possible but not recommended: `config.json` holds its password in plain text. Use it only
where the tunneler must reconnect on its own after a restart, with nobody there to send `-u` and `-p` again.

A login goes either in the URL or in `-u` and `-p`, never both. `-p` needs `-u`, and `-u` with no `-p` sends an
empty password.

The tunneler logs `SetProxy` with its password masked, so a proxy password never reaches the log.

If the URL saved in `config.json` does not parse, `run` exits with code 1, as it does for a bad `--proxy`.

Over IPC, `Data` takes `Url`, `Username`, and `Password`. An empty `Data` (`{}`) is the same as `set_proxy` with no URL.

```json
{"Command": "SetProxy", "Data": {"Url": "http://proxy.example.com:3128", "Username": "alice", "Password": "correct horse"}}
```

## Proxy logins on Windows

When the tunneler runs as a Windows service, a login in `-u` and `-p` belongs to the user who sent it:

- The tunneler accepts it only from a session a user is connected to, at the console or over Remote Desktop. It
  refuses it from a disconnected session, an SSH shell, or a script that runs as `SYSTEM`. A URL, with or without a
  login in it, is accepted from any session.
- When that user signs out or disconnects, the tunneler drops the login, and identities disconnect until the next
  `set_proxy`.

On a machine where several users are signed in at once, such as a Remote Desktop server, use a proxy that needs
no login. One login in the URL for everyone also works, but it is not recommended, for the reason above.

## When identities wait for a login

Identities stay disconnected while the tunneler waits for `set_proxy`. It waits:

- when the proxy answers `407 Proxy Authentication Required`, until `set_proxy` gives a login the proxy accepts.
- on Windows, from the sign-out or disconnect of the user who sent a login in `-u` and `-p`, until the next
  `set_proxy`.

A proxy that needs no login keeps working across sign-outs and disconnects.

While it waits, adding an identity and turning an identity on or off fail with:

```text
waiting for a proxy login: send it with SetProxy first
```

## Status and events

`Status` and each status event include `Proxy` while the tunneler has a proxy or waits for one:

| Field                | Description                                                                                    |
|----------------------|------------------------------------------------------------------------------------------------|
| `Url`                | The proxy in use, with its password masked: `--proxy` or the environment variable, else the URL saved in `config.json`. It is absent while identities connect directly. |
| `ProxyAuthRequired`  | `true` from a 407, or from the sign-out or disconnect of the user who sent the login, until the proxy accepts a login. It stays `true` after a rejected login. |
| `ProxyLoginRejected` | `true` after the proxy refuses the login it was given.                                         |

When the proxy state changes, the tunneler also sends an event with `Op` `proxy`. Its `Action` is one of:

- `proxy_auth_required`: The proxy answered 407 to a connect with no login, or the user who sent the login signed
  out or disconnected. It also follows each `login_rejected`.
- `login_rejected`: The proxy answered 407 to the login it was given. `Error` names the proxy, as in
  `proxy proxy.example.com:3128 refused the login (407)`.
- `connected`: The proxy accepted a connect, or there is no proxy and identities connect directly.
