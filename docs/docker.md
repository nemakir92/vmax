# V-max Server with Docker

V-max Server can run each person's sessions in their own container instead of bubblewrap on the
server's machine. This is the way to run it with `docker compose`, and the one the public SaaS
profile requires.

## What a sandbox container is

- One container per person, made when their session starts and removed when it stops (after
  `idle_minutes`, when an admin stops it, or when the server stops). A container never serves two
  organisations.
- All Linux capabilities dropped, no privilege escalation, a read-only root file system, its own
  `/tmp`, and limits on memory (`sandbox.memory_mb`), processes (`sandbox.max_processes`) and CPU
  (`sandbox.cpus`). It runs as an ordinary account (1000), never root.
- Only the person's `work` and `home` folders are mounted, plus the organisation's policy and
  their Git settings read-only. Never the data folder, keys or another person's files.
- It sits on an **internal** Docker network with traffic between containers turned off: no route
  to the internet or the cloud's metadata address, and no way to reach another sandbox. The one
  thing it reaches is the server, at that network's gateway address: the model gateway, the Git
  proxy and the internet-allowlist proxy. So the organisation's internet allowlist is enforced by
  the network, not only by programs honouring proxy settings (as with bubblewrap).
- The only secret inside is a gateway token that is useless outside the server; it is passed in
  the container's environment, never on a command line.

The server creates the network (`vmax-sandboxes`) on first start and refuses to start if a
network of that name exists but could reach the internet or lets containers talk to each other.
Containers a crashed server left behind are removed on the next start.

## Install with docker compose

On a Linux machine with Docker (or Podman with its Docker-compatible socket):

```bash
mkdir -p /srv/vmax && chmod 700 /srv/vmax
curl -fsSLO https://raw.githubusercontent.com/nemakir92/vmax/main/deploy/docker/compose.yaml
export VMAX_DATA=/srv/vmax

docker compose run --rm server init --sandbox docker --admin you@example.com \
    --public-url https://vmax.example.com
docker compose up -d
```

`init` prints a sign-up link for the first admin. The server listens on `127.0.0.1:8080`; put a
TLS reverse proxy (Caddy, nginx) in front for the public address. Sandboxes use the
`ghcr.io/nemakir92/vmax-runner` image of the same version, pulled on first use.

Things to know:

- The server container shares the host's network (so sandboxes can reach it at the sandbox
  network's gateway) and gets the host's Docker socket (to start sandboxes as sibling containers).
  The socket gives control of the host's Docker, so only the server has it, never a sandbox.
- The data folder is mounted at the same path inside as on the host, so the sandboxes' folders
  can be mounted. Keep `VMAX_DATA` the same in every command.
- Upgrade with `VMAX_VERSION=<version> docker compose up -d`; the server migrates its data on
  start.

### With Postgres

The compose file has a `postgres` profile. Put the passwords in `.env` next to `compose.yaml`:

```bash
POSTGRES_PASSWORD=…           # the Postgres superuser's
VMAX_DB_PASSWORD=…            # V-max's own role (vmax_app), an ordinary role
VMAX_DATABASE_URL=postgres://vmax_app:…@127.0.0.1:5432/vmax
```

then `docker compose --profile postgres up -d`. The first start creates the `vmax_app` role and
its database; the server makes its tables.

## Settings

In `server.json`, under `sandbox`:

| Setting | Default | |
|---|---|---|
| `driver` | `bwrap` | `docker` for containers (`init --sandbox docker` sets it) |
| `memory_mb`, `max_processes`, `cpus` | 4096, 1024, 0 | Limits per person (`cpus` 0 = none) |
| `docker.image` | `ghcr.io/nemakir92/vmax-runner:<version>` | The image sandboxes run; an organisation can use its own built on it |
| `docker.network` | `vmax-sandboxes` | The internal network |
| `docker.user` | the server's account, or 1000 if that is root | `uid:gid` sandboxes run as |
| `docker.host_data` | the data folder | Its path for the Docker daemon, if the server sees it elsewhere |
| `docker.mount_binary` | false | Mount the server's own `vmax` instead of the image's (server on the host) |
| `docker.tmp_mb` | 1024 | Size of each sandbox's `/tmp` |
| `docker.cli` | `docker` | The Docker CLI (or `podman`) |

The server can also run directly on the host (systemd) with `driver: "docker"`: it then listens
for sandboxes on the sandbox network's gateway address as well as its own.

A custom runner image adds tools on top of the official one:

```dockerfile
FROM ghcr.io/nemakir92/vmax-runner:0.23.0
USER root
RUN apt-get update && apt-get install -y --no-install-recommends golang && rm -rf /var/lib/apt/lists/*
USER 1000:1000
```

## The saas profile

`"profile": "saas"` (or `init --profile saas`) is for running V-max as a public service for
invited organisations. At start-up it requires Postgres, the Docker driver and an https
`public_url`, and refuses `--allow-no-sandbox`. Each organisation may run 5 sandboxes at once
unless the operator sets another limit. Organisations are created by the operator
(`vmax server org create`); open sign-up comes later, once sandboxes get their own kernel
(microVMs).

The operator sets limits per organisation, which its admins see (Settings, `GET /api/v1/policy`)
but can't change:

```bash
vmax server org limits acme --sandboxes 10 --budget 500   # 10 at once, $500 a month on its keys
vmax server org limits acme --sandboxes 0 --budget none   # no limits
vmax server org limits acme                               # show them
```

The monthly budget counts model calls on the organisation's own keys (not people's personal
keys); when it is used up, the gateway refuses further calls until the next month.
