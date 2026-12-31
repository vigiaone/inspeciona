# inspeciona

A web panel that shows how secure a Kubernetes cluster is: what is wrong, what changed since the
last collection and what to fix first. It reads what the
[Trivy Operator](https://github.com/aquasecurity/trivy-operator) and
[kube-bench](https://github.com/aquasecurity/kube-bench) find; it scans nothing itself.

## Made for agents

> **The goal of inspeciona is to be used by an agent, through the API.** The web panel is
> information for people. The API is for automation and, above all, for the agent that does the
> work with you.

1. **The agent reads** what there is to solve (`GET /api/v1/groups`) and what is inside
   (`GET /api/v1/problems`).
2. **It plans:** writes the plan to fix them in your manifests and images.
3. **You approve** the plan, or change it.
4. **It carries out** the approved plan on your machines, with its own access, and checks the
   result.

A first request: *"Which critical findings have a fix? Write the plan."*

The setup is ready to use in [open/vigia/agente](https://gitlab.gutocarvalho.net/open/vigia/agente): SSH keys, vault, work rules, a skill
and the [guide](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.md) ([português](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.pt.md)).

## Contents

- [Made for agents](#made-for-agents)
- [How it works](#how-it-works)
- [What it shows](#what-it-shows)
- [Container image](#container-image)
- [Install](#install)
- [The collector](#the-collector)
- [API](#api)
- [Architecture](#architecture)
- [Testing and security](#testing-and-security)
- [Development](#development)
- [Metrics and logs](#metrics-and-logs)
- [License](#license)

## How it works

A **collector** runs once a day inside the cluster, reads the reports with a read-only account and
sends them over HTTPS. The **panel** (in Portuguese and English) never enters the cluster. A
**worker** compares each collection with what was known: what appeared, what was resolved.

People sign in with local accounts, or with Mastodon or OpenID Connect providers listed in the
config file; each has a level:

| Level | Sees and does |
|---|---|
| `viewer` | every page |
| `editor` | ignores and reopens findings, adds and deletes exceptions |
| `admin` | everything, and manages the local accounts (`/admin/users`) |

Release notes are at `/release-notes` (and `/release-notes.json`).

The panel shows the running version at the top and, in the footer, where it runs. Once a day it looks
up the latest one in the public repository and registry and tells the administrators, on the page,
when there is a new version. Nothing about the installation is sent; `updates.check: false` in
`inspeciona.yaml` turns it off.

## What it shows

| Page | What |
|---|---|
| Summary | each cluster as of its last collection, what appeared and what was resolved since the one before |
| To solve | the alerts gathered by what is done about them: one line per image or per rule, and the systems that several images share; inside, one line per CVE |
| Findings | critical and high vulnerabilities, secrets inside images, bad configuration, excessive RBAC, failed CIS checks and compliance controls; by kind, severity, state or text |
| Images | the images in use with every vulnerability counted, and the workloads that run without having been scanned |
| To rebuild | the images you build whose OS packages have a fix: rebuilding is enough |
| Compliance | the cluster and each node against the Kubernetes benchmarks |
| Collections | each delivery: complete, or what could not be read |
| Exceptions | what is expected, with the reason |

What was there at the first collection is not news. A finding is over only when its source was read
in full and no longer has it; a report that is merely missing resolves nothing for 7 days. An
ignored finding that ends and comes back is shown again; an exception is for good
([decision 0006](docs/decisions/0006-findings-and-when-they-end.md)).

The text of a secret never leaves the cluster: only the rule and the file.

## Container image

The image is in our public registry; pulling needs no account. The compose file already uses it.

```bash
docker pull registry.gutocarvalho.net/images/inspeciona:latest
```

| Tag | Moves? |
|---|---|
| `X.Y.Z-BUILD` | Never. Pin this one in production. |
| `X.Y.Z` | To the newest build of that version. |
| `latest` | On every build. |

Built for linux/amd64 and linux/arm64. All tags: [inspeciona](https://gitlab.gutocarvalho.net/images/inspeciona/container_registry).

## Install

> **Want the whole stack?** [instala](https://gitlab.gutocarvalho.net/open/vigia/instala) puts the central panel, the sign-in and the modules you
> choose on one machine with a few commands; this section installs inspeciona on its own.

inspeciona is made and tested for containers: Docker Compose, described here, or
[Kubernetes](#on-kubernetes). Running it outside one is not recommended.

### 1. What you need

- Docker with compose, and an address behind HTTPS for inspeciona (e.g. `inspeciona.example.org`): the
  sign-in cookies need it.

```sh
git clone https://gitlab.gutocarvalho.net/open/vigia/inspeciona.git inspeciona && cd inspeciona
cp .env.example .env                 # the database password, image and port (compose reads it)
cp panel.env.example panel.env       # the panel's two secrets
cp worker.env.example worker.env     # the worker's: none unless it reports to vigia
mkdir -p config && cp config.example.yaml config/inspeciona.yaml
```

Fill `.env` (`openssl rand -hex 24`) and `panel.env` (two different `openssl rand -hex 32`).
`worker.env` can stay all comments; compose needs the file to exist. On a server the same files
sit in `/etc/inspeciona/` (`config/` holding `inspeciona.yaml`, mounted read-only at `/config`), the
layout of [decision 0004](docs/decisions/0004-names-and-files.md).

### 2. The config file

Everything inspeciona does is set in `config/inspeciona.yaml` (commented in
[`config.example.yaml`](config.example.yaml)): `base_url`, the language and look, the time zone,
your proxy's address, and who signs in (`auth:`). Unknown keys are refused, and secrets are
never in it: a key ending in `_env` names the variable holding the value (put it in `panel.env`,
or `worker.env` when the worker uses it),
a name of its own: not one of inspeciona's variables and not one another key names.
inspeciona reads the file again every minute; a file that doesn't parse is refused and the last good
one stays in use.

The environment (`panel.env`, `worker.env`, and what `docker-compose.yml` sets) holds only
secrets and what inspeciona needs before it can read the file: `INSPECIONA_LISTEN`, `INSPECIONA_DATA_DIR`,
`INSPECIONA_DB`, `INSPECIONA_CONFIG`, `INSPECIONA_SECRET`, `INSPECIONA_AUTH_KEY` and the variables your `*_env` keys
name. A
variable that used to hold a setting (`INSPECIONA_LANG`, `INSPECIONA_FAMILY`, `INSPECIONA_BASE_URL`,
`INSPECIONA_TRUSTED_PROXIES`, goweb's `INSPECIONA_AUTH`, `INSPECIONA_TOTP_LEVEL`...) stops inspeciona at start with
a message naming the key to use instead ([decision 0003](docs/decisions/0003-env-only-secrets.md)).

### 3. Start

```sh
docker compose up -d
docker compose logs inspeciona            # "inspeciona X listening on :8080"
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz     # "not ready" while the database is down
docker compose exec inspeciona /inspeciona user add ana admin   # prints a password; admins set up TOTP
```

Point your reverse proxy at `127.0.0.1:8080`, open `base_url` and sign in.

### On Kubernetes

This is for running the panel itself there; the collector is [below](#the-collector).
[`deploy/k8s.yaml`](deploy/k8s.yaml) has the panel and the worker with their probes: `startupProbe`
and `livenessProbe` on `/livez`, `readinessProbe` on `/readyz`. Its first lines list the ConfigMap
and the Secrets it expects. Two replicas of the panel, with the accounts in the database (below), and one worker.

**Outside a container: not recommended.** inspeciona is made and tested for containers, with Docker
Compose or Kubernetes. `go build -o inspeciona .` gives a binary for development; as an installation
it is not tested, and the container's isolation (read-only, no privileges) is lost.

### Several replicas

The panel can run more than once when nothing it needs is in `/data`. Give it a PostgreSQL role
of its own, so the worker cannot touch the accounts, and set `INSPECIONA_AUTH_DB` in the panel's
environment only:

```sql
CREATE ROLE inspeciona_auth LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE inspeciona TO inspeciona_auth;
\c inspeciona
CREATE SCHEMA auth AUTHORIZATION inspeciona_auth;
ALTER ROLE inspeciona_auth SET search_path = auth;
```

`INSPECIONA_AUTH_DB=postgres://inspeciona_auth:...@postgres:5432/inspeciona?sslmode=disable`. At the first start,
with `/data` still mounted, inspeciona takes in the accounts, tokens and ended sessions it finds there;
from then on it uses only the database. The files stay as they were: going back to them brings
back an account disabled or a token revoked since. The worker stays at one.

### Upgrading

In production pin the immutable `X.Y.Z-BUILD` tag in `.env` (`INSPECIONA_IMAGE`); to upgrade, change
it to the new release (see [CHANGELOG](CHANGELOG.md)) and run
`docker compose pull && docker compose up -d`. inspeciona migrates its tables at start.

## The collector

Name the cluster in the panel's `clusters`, then make a token that can only deliver, and only for it:

```sh
docker compose exec inspeciona /inspeciona token add main --days 365 --scope collections:write --scope cluster:main
```

Put it in a Secret and apply [`deploy/collector.yaml`](deploy/collector.yaml), with your address
and the cluster's name in its ConfigMap. To see what it would send, without sending:
`inspeciona collect --dry-run`. If a web application firewall is in front of the panel, it has to
let the body of `POST /api/v1/collections/{id}/items` through: the descriptions of vulnerabilities
look like attacks ([decision 0005](docs/decisions/0005-the-collector-delivers.md)).

### One collector for several clusters

Each cluster can have its own collector, as above, or one collector can read several: it needs a
route to each API server, and it holds the access to them, never the panel
([decision 0009](docs/decisions/0009-one-collector-several-clusters.md)).

1. In the cluster to be read, make the read-only account and its token, then the kubeconfig. The
   server's address must be one the collector reaches:

   ```sh
   kubectl apply -f deploy/remote-access.yaml
   kubectl -n security wait secret inspeciona-collect-access --for=jsonpath='{.data.token}' --timeout=60s
   SERVER=https://lab.example.org:6443
   get() { kubectl -n security get secret inspeciona-collect-access -o jsonpath="{.data['$1']}"; }
   (umask 077; cat > lab.yaml <<EOF
   current-context: lab
   contexts: [{name: lab, context: {cluster: lab, user: collect}}]
   clusters: [{name: lab, cluster: {server: "$SERVER", certificate-authority-data: "$(get ca\\.crt)"}}]
   users: [{name: collect, user: {token: "$(get token | base64 -d)"}}]
   EOF
   )
   ```

2. On the panel, name the cluster in `clusters` and make its token, as for `main`.
3. Where the collector runs, put the kubeconfig in a Secret, mount it at `/kubeconfigs` in the
   CronJob, add the token's variable, and use the list in the collector's file:

   ```sh
   kubectl -n security create secret generic inspeciona-kubeconfigs --from-file=lab.yaml && rm lab.yaml
   ```

   ```yaml
   collect:
     url: https://inspeciona.example.org
     token_env: INSPECIONA_COLLECT_TOKEN
     clusters:
       - name: main                            # the cluster the collector runs in
       - name: lab
         kubeconfig: /kubeconfigs/lab.yaml
         token_env: INSPECIONA_COLLECT_TOKEN_LAB
   ```

`inspeciona collect --cluster lab --dry-run` reads only that one and sends nothing. A cluster that
can't be read does not stop the others: the panel shows what was not read, and the command ends in
error when nothing of a cluster could be read or its collection could not be delivered. A kubeconfig that runs a program (`exec`) or skips the certificate check is refused.

## API

Everything the panel shows is under `/api/v1`, on goweb's API standard. The contract is at
`/api/v1/openapi.json` and explained on `/api-docs`.

**Tokens.** Signed in, make a read token on `/api-docs` (1, 7 or 30 days). A token that writes is
made on the server, printed once:

```sh
docker compose exec inspeciona /inspeciona token add my-script --days 30 --scope read --scope findings:write
docker compose exec inspeciona /inspeciona token list
docker compose exec inspeciona /inspeciona token revoke <id>
```

| Route | Needs | What |
|---|---|---|
| `GET /api/v1/health` | token | database, worker, collections and config file |
| `GET /api/v1/summary` | token | each cluster: counts, what appeared, what was resolved |
| `GET /api/v1/groups` | token | what to solve, worst first: by `cluster`, `kind`; `list=systems` for the systems several images share |
| `GET /api/v1/problems` | token | one entry per CVE or rule: by `cluster`, `kind`, `severity`, `resource`, `ident`, `system`, `fixable` |
| `GET /api/v1/findings` | token | by `cluster`, `state`, `kind`, `severity`, `resource`, `ident`, `q`, `fixable`, `new`, `opened_in`, `gone_in` |
| `GET /api/v1/images` | token | the images in use; `list=rebuild` for ours with a fix |
| `GET /api/v1/benchmarks`, `/collections`, `/exceptions` | token | the other pages |
| `POST`, `DELETE /api/v1/findings/{id}/ignore` | `findings:write` | ignore a finding, open it again |
| `POST /api/v1/collections`, `.../{id}/items`, `.../{id}/finish` | `collections:write` and `cluster:<name>` | the collector's delivery |

```sh
curl -s -H "Authorization: Bearer $TOKEN" "https://inspeciona.example.org/api/v1/findings?severity=critical&fixable=1"
```

## Architecture

```
cluster: inspeciona collect (CronJob) ──HTTPS, collections:write──▶ reverse proxy ──▶ API
browser ──HTTPS──▶ reverse proxy ──▶ inspeciona (panel + API) ──▶ PostgreSQL (or a SQLite file)
                                     inspeciona worker ──────────▶ same database (queue, findings, upkeep)
config/inspeciona.yaml ──▶ both, at /config/inspeciona.yaml (read again every minute)
```

Go, one static binary, server-rendered pages without inline code, shared code from
[goweb](https://gitlab.gutocarvalho.net/open/base/goweb) (sign-in, API, tokens, jobs, config,
database) and the look from [open/base/ui](https://gitlab.gutocarvalho.net/open/base/ui).

**Where data lives.** The database holds the collections, the findings, the images, the
exceptions, the worker's schedule and queue, and the last good copy of the config file. The data directory (`/data`) holds the local
accounts (`users.json`), the API tokens (`tokens.json`, hashed) and the sessions ended by
sign-out (`sessions.json`). With `INSPECIONA_AUTH_DB` they are in the
database instead. Why the config is one file: [decision 0002](docs/decisions/0002-yaml-first-config.md); why the environment holds only secrets: [0003](docs/decisions/0003-env-only-secrets.md); the names of the files and folders: [0004](docs/decisions/0004-names-and-files.md). What is over is deleted after `retention_days`.

**Reporting to vigia** (optional, off by default): with `vigia_central` in the config file the
worker sends a summary of each cluster to the family's central platform after a collection,
outbound only (its token, `VIGIA_CENTRAL_TOKEN`, in `worker.env`). Counts only: never an image, a
workload or a CVE ([decision 0008](docs/decisions/0008-reporting-to-vigia.md)). With
`panel: false` the installation is headless. See `report.go`.

## Testing and security

GitLab CI runs on every push: `go vet`, a `gofmt` check, the tests on SQLite and again on
PostgreSQL, govulncheck, and the shared security stage (betterleaks, govulncheck and trivy block;
gosec, semgrep, hadolint, yamllint, shellcheck and poutine inform). The image is published only
from `main`. The tests run the real routes, templates and sign-in: security headers on every
response and no inline code in any page, sign-in and CSRF on the forms, tokens and scopes on the
API, the contract against the routes, the config file's reloading and last good copy, what a
collection opens and resolves, the collector against a fake API server, and accounts that take their tokens with them when removed.

The image is distroless, runs as nonroot with a read-only filesystem and no capabilities.

**What is inside: the SBOM.** Each image carries the list of the packages and Go modules in it (SPDX), one per
platform, attached in the registry. To read it without pulling the image:

```sh
docker buildx imagetools inspect registry.gutocarvalho.net/images/inspeciona:latest \
  --format '{{json (index .SBOM "linux/amd64").SPDX}}' > inspeciona.spdx.json
```

`trivy sbom inspeciona.spdx.json` lists the vulnerabilities known today in the Go modules. For the packages of the base
image too, scan the image itself: `trivy image registry.gutocarvalho.net/images/inspeciona:latest`.

Report a vulnerability to contato@gutocarvalho.net, not in a public issue.

## Development

[AGENTS.md](AGENTS.md) is the guide for changing inspeciona, by hand or with a coding agent: the
commands, a map of the code and the rules a change must keep, with the tests that guard each one.
Costly choices are in [docs/decisions/](docs/decisions/).

## Metrics and logs

The pages link to [Relata](https://relata.gutocarvalho.net), to report a problem or ask for a feature: plain links with
the app's name and version, and nothing is sent until a click. `feedback.show: false` takes them off, `feedback.url` names
another Relata.

With `metrics.listen` set in `inspeciona.yaml` (`127.0.0.1:9090`; in a container `":9090"`), the panel answers `GET /metrics` on that port, in the Prometheus text
format: `http_requests_total` and `http_request_duration_seconds` by route pattern,
`app_health_status` (each check of `/api/v1/health`: 0 ok, 1 degraded, 2 down),
`app_health_last_ok_timestamp_seconds`, `app_info`. It asks for no token: publish the port on
127.0.0.1 only and never forward it from the reverse proxy.

The log is one JSON object per line on stderr, plain text on a terminal.

## License

MIT. See [LICENSE](LICENSE).
