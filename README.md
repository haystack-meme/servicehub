# Service Hub

Start, stop and watch long-running processes on the machines in your home lab
or LAN from one web page, without writing unit files on every box.

One machine runs the **hub** (web UI + JSON API) and holds every service
definition. Each machine runs a tiny **agent** that turns hub commands into
*transient* systemd units with `systemd-run`. Nothing about a service is
stored on the nodes: once it is stopped, or the node reboots, it is gone.

```
browser ──http──▶ servicehub (hub, :8700) ──mutual TLS──▶ servicehub-agent (:8701, each node) ──▶ systemd-run
                   config.json, hub.key                    /etc/servicehub/{agent.key,hub.pub}
```

- Two static Go binaries, no dependencies, no database, no containers.
- Web UI: node health (load, memory, uptime), service state, PID, uptime,
  memory, restart count, start/stop/restart, live logs, add/edit/delete services.
- Services restart on failure (`Restart=on-failure`) and log to the journal.
- Typical use: GPU inference servers (llama.cpp, stable-diffusion.cpp, …) that
  you switch between, dev servers, one-off jobs on spare machines.

Requires Linux with systemd on every node, root (or passwordless sudo) for the
agent, and `ssh` + `python3` on the hub host if you use the deploy scripts.

## Security model

Hub and agents each have an ed25519 keypair. They talk TLS 1.3 with client
certificates, and each side **pins** the other's public key; there is no CA:

- an agent only accepts connections from the hub key in `/etc/servicehub/hub.pub`;
- the hub only talks to an agent whose key matches `nodes.<name>.pubkey` in its config.

The agent runs as root because it calls `systemd-run`. It only ever touches
units named `<prefix><name>.service` and refuses names that already belong to
a real unit file.

**Web UI password.** A fresh hub has no password and is open to anyone who can
reach it; the UI shows a banner until you set one (do that right after
installing). After that, the UI asks you to log in (30-day session cookie),
and API clients can use HTTP basic auth with the password and any username,
or better, an **API key** created in the UI (`Authorization: Bearer shk_…`;
only its hash is stored, revoke it any time; keys cannot manage keys or the
password).
The password is stored as a PBKDF2-SHA256 hash in `auth.json` next to the
config; changing it logs out every other session. Forgot it? Delete
`auth.json` and restart the hub, then set a new one.

**HTTPS.** With `--tls` (the deploy scripts' default) the hub serves HTTPS on
its port and redirects plain `http://` there. Without `--tls-cert`/`--tls-key`
it creates a self-signed certificate (`tls.crt`/`tls.key` next to the config,
ECDSA P-256, 825 days, covering the host's names and IPs, renewed
automatically). Browsers warn about it once; to avoid that, import `tls.crt`
as a trusted certificate, or pass your own certificate. The hub logs the
certificate's SHA-256 fingerprint at startup so you can compare it with what
the browser shows. Anyone who can log into the UI can run arbitrary commands, as any
user, on every node.

## Quick start

```sh
git clone https://github.com/haystack-meme/servicehub && cd servicehub
make                                  # → bin/servicehub, bin/servicehub-agent (needs Go 1.27+)

echo 'HUB=hub-host' > local.env       # ssh host that will run the hub
deploy/install-hub.sh                 # installs to /opt/servicehub
deploy/install-agent.sh node1 192.168.1.21
deploy/install-agent.sh node2 192.168.1.22
```

Open `https://hub-host:8700` (accept the self-signed certificate), set a password (banner at the top), and add
services. The deploy scripts use `ssh`/`scp` with sudo on each host, are safe
to re-run for upgrades, and keep existing keys, config and password.

Settings for the scripts go in `local.env` (gitignored):

| variable | default | |
|---|---|---|
| `HUB` | – | ssh host running the hub (required) |
| `HUB_DIR` | `/opt/servicehub` | hub binary, `hub.key`, `config.json` |
| `HUB_PORT` / `HUB_LISTEN` | `8700` / `0.0.0.0` | web UI address |
| `HUB_TLS` | `1` | `1` = HTTPS with a self-signed certificate, `0` = plain HTTP |
| `HUB_ARGS` | – | extra hub flags, e.g. `--trust-proxy` behind a reverse proxy on the same host |
| `NGINX_TLS_CERT` / `NGINX_TLS_KEY` | `/etc/ssl/servicehub/server.{crt,key}` | certificate for `install-nginx.sh` (same path on every node) |
| `AGENT_PORT` | `8701` | agent port |
| `HUB_UNIT` / `AGENT_UNIT` | `servicehub` / `servicehub-agent` | names of the hub's and agents' own units |

### Manual setup

```sh
# hub
servicehub --keygen --key hub.key                # prints the hub public key
servicehub --serve --listen 0.0.0.0 --port 8700 --key hub.key --config config.json

# each node (as root)
servicehub-agent --keygen --key /etc/servicehub/agent.key    # prints the agent public key
servicehub-agent --serve --port 8701 --hub-pubkey shk1:<hub key> --key /etc/servicehub/agent.key
```
then add the node to the hub's `config.json` with its address and public key.
Unit file templates are in `deploy/`.

## Configuration

`config.json` on the hub (see [`config.example.json`](config.example.json)).
The hub re-reads it on every request, so hand edits apply immediately; the web
UI edits the same file.

```json
{
  "settings": { "unitPrefix": "svchub-" },
  "defaults": { "user": "alice", "groups": "render video", "properties": { "After": "network-online.target" } },
  "nodes":    { "gpu-box": { "addr": "192.168.1.20:8701", "pubkey": "shk1:…", "gpus": ["RTX 4090", "RX 7800 XT"] } },
  "services": {
    "llama": {
      "node": "gpu-box",
      "description": "llama.cpp on :8080",
      "url": ":8080",
      "gpus": ["RTX 4090", "RX 7800 XT"],
      "cmd": "/opt/llama.cpp/bin/llama-server -m /models/model.gguf --port 8080",
      "workdir": "/home/alice",
      "user": "alice", "groups": "render video",
      "env": { "KEY": "value" },
      "properties": { "MemoryMax": "8G" }
    }
  }
}
```

- `settings.unitPrefix` (default `svchub-`, also in the UI under **Settings**):
  every service runs on its node as `<prefix><name>.service`, so Service Hub's
  services are easy to tell apart (`systemctl list-units 'svchub-*'`). It can
  only change while no service is running and all nodes are online, so nothing
  is left running under the old name.
- `cmd` is split like a shell would (quotes and backslashes work) but runs
  directly, without a shell; use `sh -c '…'` for pipes or redirects.
- `url` (optional) adds an "Open" link in the UI while the service runs:
  `:8080` or `:8080/path` means that port on the service's node, or give a full `http(s)://` URL.
  With a `slot` it defaults to the slot's public port (see [Port slots](#port-slots-and-templates)).
- `slot` and `vars`: see [Port slots and templates](#port-slots-and-templates).
- `autostart`: see [Start at boot](#start-at-boot).
- `user` is required, per service or in `defaults`. `workdir` defaults to that
  user's home. `properties` are passed to `systemd-run -p`.
- `nodes.<name>.gpus` (optional, also in the UI: **GPUs** on a node's card)
  names the node's GPUs, any names you like. A service's `gpus` lists the
  ones it uses (checkboxes in its edit dialog). See [GPU sharing](#gpu-sharing).
- Per-service values override `defaults`; `env` and `properties` are merged.
- Changes apply on the next start or restart.

## Tests

`test/integration/run.sh` starts a hub and three systemd nodes in Docker and
runs ~85 end-to-end checks: the unit prefix setting, HTTPS and redirect, readiness and stop checks (slow starts, crashes, SIGTERM-ignoring processes with children, agent restarts), auth and API keys, start/stop/restart/logs,
quoting, env and properties, crash handling, refusing real unit files,
parallel starts, node reboots and outages, and key pinning in both directions.

```sh
make && test/integration/run.sh     # needs Docker; cleans up after itself
```

## Readiness and stop checks

"The process is running" is not the same as "the service works" (a model
server may need minutes to load), so each service can define when it is
**fully started** and when it is **fully stopped**:

```json
"llama": {
  "node": "gpu-box",
  "cmd": "llama-server -m /models/model.gguf --port 8081",
  "ready":   { "http": ":8081/health", "timeout": 600 },
  "stopped": { "tcp": 8081 }
}
```

A check is one of:

| | ready = | stopped = |
|---|---|---|
| `"http": ":8081/health"` (or a full URL) | answers 2xx/3xx | does not answer |
| `"tcp": 8081` | port accepts connections | port closed |
| `"cmd": "shell snippet"` | exit 0 | exit 0 |

plus optional `timeout` (seconds; default 120 for ready, 30 for stopped) and
`interval` (default 1). Checks run **on the node, by the agent** (`:port`
means 127.0.0.1 there), so the network between hub and node can't affect them.
Scripts run as the service's user with a 10 s limit.

**Started.** After a start the service is `starting` until the ready check
passes, then `ready`. The agent keeps checking: 3 failures in a row make it
`unhealthy`, and if systemd restarts a crashed process it goes back to
`starting`. Not ready within the timeout: `timeout` (it still turns `ready`
if the check passes later). Without a ready check, "running" counts as ready.
Check definitions live in `/run/servicehub/` on the node, so an agent restart
resumes them and a reboot clears them along with the services.

**Stopped.** A stop goes through `systemctl stop`, which returns only when
*every* process in the service's cgroup has exited, including children and
daemonized forks; anything still alive after `TimeoutStopSec` (default 30 s)
gets SIGKILL. So "stopped" always means no process of the service remains.
The optional `stopped` check is an extra condition on top (port released,
GPU memory freed, a lock file gone, …); stop reports failure if it doesn't
pass within its timeout.

**Waiting from scripts.**

```sh
curl -k -X POST "https://hub:8700/api/services/llama/start?wait=1"        # returns when ready (or failed)
curl -k "https://hub:8700/api/services/llama/wait?for=ready&timeout=600"
curl -k "https://hub:8700/api/services/llama/wait?for=stopped&timeout=60"
```

All return `{"ok": true|false, "error": "…", "status": {…, "health": "ready"}}`.
Waiting fails early if the service stops, or crashes 3 times while waiting.

## Command reference

```
servicehub-agent --keygen  [--key /etc/servicehub/agent.key]
servicehub-agent --pubkey  [--key …]
servicehub-agent --serve   --hub-pubkey shk1:…|@file [--port 8701] [--listen 0.0.0.0] [--key …]
                           [--unit-prefix svchub-]   (fallback only; the hub sends its setting)

servicehub --keygen | --pubkey [--key hub.key]
servicehub --serve [--port 8700] [--listen 127.0.0.1] [--key hub.key] [--config config.json] [--auth auth.json]
           [--tls] [--tls-cert cert.pem --tls-key key.pem]
```

## Port slots and templates

Give every machine the same block of ports once, in a reverse proxy, and let
the hub place services in it. **Slot N** of a node is served to the network
on `publicBase + N` (default 9001-9020, HTTPS) and forwarded to
`127.0.0.1:internalBase + N` (default 19001-19020), where the service
listens with plain HTTP that never leaves the machine. The proxy config never
changes; moving a service is a dropdown in its edit dialog.

The nginx config lives in [`deploy/nginx/`](deploy/nginx) and is the same
on every node:

| file | installed as | |
|---|---|---|
| `default-site.conf` | `sites-available/default` | plain http anywhere → https; welcome page on 443 |
| `servicehub-slots.conf` | `conf.d/servicehub-slots.conf` | the slots (made by `deploy/nginx-slots.sh [COUNT PUBLIC_BASE INTERNAL_BASE]`) |
| `servicehub-hub.conf` | `conf.d/servicehub-hub.conf`, **hub node only** | Service Hub on 443 (hub on 127.0.0.1:8700) |
| `public-files.conf` | `snippets/servicehub-files.conf` | public folder `/srv/public` (made by the installer, owned by the ssh user) at `https://<node>/files/`, with an automatic listing |

They take the certificate from `snippets/servicehub-tls.conf`, the one file
the installer writes per node (`NGINX_TLS_CERT` / `NGINX_TLS_KEY` in
`local.env`, default `/etc/ssl/servicehub/server.{crt,key}`):

```sh
deploy/install-nginx.sh node1          # every node (nginx >= 1.25.1)
deploy/install-nginx.sh hub-host --hub # the hub's node: also the hub on 443
```

If the new config fails `nginx -t`, the installer puts the previous files
back and reloads nothing.

The generated servers allow long requests (1 h), stream without buffering
(server-sent events, live logs, token streams), pass WebSockets, accept 2 GB
uploads, and redirect plain `http://` on a slot port to `https://`. A slot
with nothing running answers 502.

A service with `"slot": N` can use these **template variables** anywhere in
its command, working directory, environment, properties, checks and link:

| | |
|---|---|
| `{{port}}` | internal port, `internalBase + N`: listen on `127.0.0.1:{{port}}` |
| `{{publicPort}}` | public port, `publicBase + N` |
| `{{slot}}`, `{{name}}`, `{{node}}`, `{{host}}` | slot number, service name, node name, node address |
| `{{anything}}` | your own, from the service's `vars` |

```json
"llm": {
  "node": "gpu-box", "slot": 3, "vars": { "model": "/models/llm.gguf" },
  "cmd": "llama-server -m {{model}} --host 127.0.0.1 --port {{port}}",
  "ready":   { "http": ":{{port}}/health", "timeout": 600 },
  "stopped": { "tcp": "{{port}}" }
}
```

Unknown variables, or `{{port}}` without a slot, are rejected when you save.
A slot can be held by one service (or link) per node. A slotted service
links to `https://<node>:<publicPort>/` unless it sets `url` (a `/path` there
means that path on its public port). Slot count, bases and scheme are under
**Settings** (`settings.slots`); if you change them, regenerate
`deploy/nginx/servicehub-slots.conf` with `deploy/nginx-slots.sh` and reinstall it.

**Links** are web interfaces that aren't hub services (a permanent app, the
hub itself): `"links": {"wiki": {"node": "pi", "slot": 2}}` or
`{"url": "https://…"}`. A link with a slot reserves it. Names are unique;
an optional `label` is shown instead and need not be (e.g. a `files` link on
every node). Edit them under
**Links** in the UI or with `PUT /api/links/{name}`.

## Public home page

Once a password is set, the hub's page is still readable without logging
in: every machine with its load, memory, GPUs and the links to all the web
interfaces on it (services with their state, plus links). Commands,
environments, users, paths and settings are only shown after logging in,
and every change (start, stop, edit, settings, keys) needs the login. Put
the hub behind your proxy as well by giving it a slot: run it with
`--listen 127.0.0.1 --port <internal port> --trust-proxy` (in `local.env`:
`HUB_PORT`, `HUB_LISTEN=127.0.0.1`, `HUB_TLS=0`, `HUB_ARGS=--trust-proxy`; with
`install-nginx.sh --hub` and `HUB_PORT=8700` it becomes the node's https site), so
it takes the client address (login rate limits, logs) and scheme (secure
cookies) from the proxy's `X-Forwarded-For`/`-Proto` headers, and add a link
for it.

## Start at boot

Services are transient: they are gone after their node reboots. Tick **Start
at boot** (`"autostart": true`) and the hub starts the service again whenever
its node has booted. Agents report a boot id (the kernel's boot id plus the
start time of PID 1, so restarted containers count too); the hub remembers
the last boot it handled per node in `state.json` next to the config. So:

- a node that reboots gets its autostart services back within ~15 s of its agent answering;
- a node that rebooted while the hub was down is caught up when the hub returns;
- a service you stopped by hand stays stopped when the hub restarts, until the next boot;
- a failed start is retried up to 5 times per boot; crashes are systemd's job (`Restart=on-failure`).

Services that use a GPU can't start at boot unless **Settings → Allow "start
at boot" for services that use a GPU** (`settings.autostartGPU`) is on: GPU
jobs are usually started deliberately, one at a time.

## GPU sharing

Two services on the same node that use the same GPU can't run together: the
second one would run out of memory, or slow both down. So starting (or
restarting) a service first stops every running service on its node that
shares one of its GPUs, waiting until each is fully stopped (including its
stopped check), and only then starts it. Services without `gpus`, and
services on other nodes, are never touched; starting a service that is
already running stops nothing.

The web UI lists what will be stopped and asks first. The API just does it
and says what it stopped:

```sh
$ curl -k -X POST 'https://hub-host:8700/api/services/image-gen/start?wait=1'
{"ok":true,"stopped":["llama"],"status":{…}}
```

If a service can't be stopped, the start is cancelled (`"ok": false`,
`"stopped"` lists the ones stopped before it). A node's GPU can only be
removed while no service uses it.

## Hub API

| | |
|---|---|
| `GET /api/state` | nodes (online, load, memory, uptime), services with live state, links; without a login the public view (`"public": true`, no commands or settings) |
| `POST /api/services/{name}/start\|stop\|restart[?wait=1]` | `wait=1`: return once ready; start/restart first stop services sharing a GPU (`"stopped": [...]`) |
| `GET /api/services/{name}/wait?for=ready\|stopped&timeout=300` | block until ready / fully stopped |
| `GET /api/services/{name}/logs?lines=300` | journal output (text) |
| `PUT /api/services/{name}` | create or replace a definition (JSON body as in `services`) |
| `DELETE /api/services/{name}` | remove a definition (must be stopped) |
| `PUT /api/nodes/{name}/gpus` `{"gpus": ["RTX 4090", …]}` | name a node's GPUs (see [GPU sharing](#gpu-sharing)) |
| `PUT /api/links/{name}` `{"node", "slot"}` or `{"url"}` (+ optional `label`, `description`), `DELETE /api/links/{name}` | links shown on the home page (see [Port slots](#port-slots-and-templates)) |
| `GET /api/hub` | version and hub public key |
| `GET /api/settings`, `PUT /api/settings` `{"unitPrefix": "svchub-", "slots": {"count": 20, "publicBase": 9000, "internalBase": 19000, "scheme": "https"}}` | hub settings |
| `GET /api/auth` | `{passwordSet, loggedIn}` |
| `POST /api/auth/login` / `logout` | `{"password": "…"}` → session cookie |
| `GET /api/keys`, `POST /api/keys` `{"name"}`, `DELETE /api/keys/{id}` | API keys (session or password only; a new key is returned once) |
| `POST /api/auth/password` | `{"current": "…", "new": "…"}` (no `current` needed while none is set) |

```sh
curl -k -u x:<password> -X POST https://hub-host:8700/api/services/llama/start
```

## License

MIT
