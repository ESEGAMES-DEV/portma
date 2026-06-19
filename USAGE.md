# Portma — Complete Command & Operations Reference

**Version 2.4.x** — every command, every flag, organized by task.

This is the exhaustive reference for **everything you can do** with Portma. Companion docs:

- **[docs/INSTALLATION.md](docs/INSTALLATION.md)** — install & operate on a VPS (the two install models, systemd, SSH tunnel, Cloudflare token, updating, troubleshooting).
- **[docs/PRODUCT-AND-SECURITY.md](docs/PRODUCT-AND-SECURITY.md)** — how it works internally (notification pipeline, encryption, intrusion triggers, thresholds).

> The command is `portma`. Run `portma --help` for the live list, or `portma <command> --help` for a command's flags. On a dedicated-service-user install, prefix management commands with `sudo -iu portma` so they use the right config (see INSTALLATION §4).
>
> **Each command below has its own `portma <command>` heading** — jump to any one by searching its name.

---

## Table of Contents

1. [Quick orientation](#1-quick-orientation)
2. [Command reference](#2-command-reference) — grouped by task; one heading per command
3. [Common workflows (recipes)](#3-common-workflows-recipes)
4. [Dashboard guide — every tab](#4-dashboard-guide--every-tab)
5. [Reference tables](#5-reference-tables)
6. [How port injection works](#6-how-port-injection-works)
7. [Database connection strings](#7-database-connection-strings)
8. [Troubleshooting](#8-troubleshooting)

---

## 1. Quick orientation

Portma does three jobs on a Linux VPS: **(1)** tracks/assigns ports and launches/deploys apps, **(2)** watches for unauthorized ports + intrusions + resource thresholds, **(3)** pushes encrypted alerts to the Portma Guard phone app and accepts signed commands back.

```bash
portma --help               # list every command
portma <command> --help     # flags for one command
portma --version            # version
```

Install + first run live in **[INSTALLATION.md](docs/INSTALLATION.md)**. The short version:

```bash
sudo npm install -g portma
portma setup                # one-time: password, TOTP, recovery code, auto-topics
portma start                # authenticate + open dashboard
```

---

## 2. Command reference

Grouped by task. Legend: `<required>` · `[optional]` · flags marked **(req)** are required.

### Setup, server & service lifecycle

#### portma setup
First-time setup: choose a password, scan the TOTP QR with your authenticator app, enter VPS info, save the one-time recovery code, and auto-generate the ntfy topics + encryption keys. Offers to install the systemd service at the end. Run once.
```bash
portma setup
```

#### portma start
Start the background server (if it isn't running), authenticate with **password + TOTP** (issues a 30-minute session token), and open the dashboard.
```bash
portma start
```

#### portma stop
Stop the background Portma server.
```bash
portma stop
```

#### portma restart
Stop and restart the Portma server, then log in again.
```bash
portma restart
```

#### portma install-service
Install Portma as a **systemd** service: auto-start on boot, auto-restart on crash, and the OS capabilities that allow sudo-less port scanning and lockdown. After this you only run `portma start` to log in.
```bash
portma install-service
sudo systemctl status portma --no-pager
```

#### portma uninstall-service
Remove the systemd service. Your data and apps are untouched.
```bash
portma uninstall-service
```

#### portma uninstall
Remove all Portma **data** (`~/.portman`: registry, config, audit log). Your running apps and their nginx/SSL configs are **not** affected. Irreversible.
```bash
portma uninstall
```

#### portma sudo
**Deprecated no-op.** v2.4 uses OS capabilities via systemd, not an interactive sudo session. Kept only so old scripts don't error.

### Authentication, password & recovery

> Logging in is done with **[`portma start`](#portma-start)** (password + TOTP).

#### portma logout
Hard logout — immediately invalidates the session token instead of waiting for the 30-minute expiry.
```bash
portma logout
```

#### portma passwd
Change your Portma password. Re-encrypts the entire registry with the new password. Your TOTP authenticator app does **not** need updating.
```bash
portma passwd
```

#### portma recovery-rotate
Generate a **new** recovery code; the old one is invalidated. Recovery codes are one-time — run this after you've used one to log in.
```bash
portma recovery-rotate      # prints a new XXXX-XXXX-XXXX-XXXX-XXXX code — store it safely
```

> Lost your authenticator? Log in with your recovery code (dashboard → "Use recovery code"), then run `portma recovery-rotate` to mint a fresh one.

### Scanning & port allocation

#### portma scan
Print all active ports to the terminal: port number, app name, runtime, category, and status (ok / wrong-range / unregistered / system).
```bash
portma scan
```

#### portma next \<category>
Print the next free port for a category. Categories: `frontend backend internal websocket experimental microservices admin`.
```bash
portma next backend         # → e.g. Port: 4001 (range 4000–4999)
```

### Registering & managing apps

#### portma register
Register an **already-running** app into the registry (does not launch it).

**Flags:**
- `--name <name>` **(req)** — app name (matches the PM2 process name)
- `--port <port>` **(req)** — the port it's currently running on
- `--cat <category>` **(req)** — frontend\|backend\|internal\|websocket\|experimental\|microservices\|admin
- `--runtime <r>` — pm2 (default) \| docker \| compose
- `--domain <domain>` — associated domain, if any

```bash
portma register --name openbox --port 4200 --cat backend --runtime docker
```

#### portma backfill
Auto-detect every running PM2 app that isn't in the registry yet and add it, guessing a category from its port range. Great for adopting an existing VPS.
```bash
portma backfill
```

#### portma set-visibility \<name> \<visibility>
Set an app `internal` or `public` without re-registering it.
```bash
portma set-visibility auth-service internal
```

#### portma remove \<name>
Unregister an app. By default it's marked inactive (kept in history).

**Flags:**
- `--hard` — permanently delete from the registry
- `--stop` — also stop and delete it from PM2
- `--domain <d>` — also remove its Nginx config for that domain
- `--dns` — also remove the Cloudflare DNS record (subdomains only; root records are protected)

```bash
portma remove old-api --stop --domain api.example.com --dns
```

### Launching apps

#### portma run
Launch an app **and** automatically assign + inject its port.

**Flags:**
- `--name <name>` **(req)** — app name (matches the PM2 process name)
- `--cat <category>` **(req)** — frontend\|backend\|internal\|websocket\|experimental\|microservices\|admin
- `--runtime <r>` — pm2 (default) \| docker \| compose
- `--entry <file>` — entry file: `server.js`, `main.py`, …
- `--npm [script]` — use `npm run <script>` (default script: `start`)
- `--image <image>` — Docker image name (runtime=docker)
- `--internal-port <port>` — the container's internal port (Docker)
- `--compose <path>` — path to `docker-compose.yml`
- `--dir <path>` — working directory (default: current dir)
- `--lang <language>` — force language: node\|python\|php\|ruby\|go
- `--internal` — mark as an internal service (no public domain; reached via the internal proxy)

```bash
# Node via entry file
portma run --name mailer --cat backend --entry server.js --dir ~/apps/mailer
# Node via npm script
portma run --name mailer --cat backend --npm start --dir ~/apps/mailer
# Python
portma run --name api --cat backend --entry app.py --lang python --dir ~/apps/api
# Docker image
portma run --name svc --cat backend --runtime docker --image svc:latest --internal-port 3000
# Docker Compose
portma run --name svc --cat backend --runtime compose --dir ~/apps/svc --internal-port 3000
# Internal-only service
portma run --name auth --cat internal --entry server.js --dir ~/apps/auth --internal
```

> Apps must read their port from the environment (`process.env.PORT`, `os.environ["PORT"]`, …). A hardcoded port **blocks** the launch with the exact file+line to fix — see [§6](#6-how-port-injection-works).

### Deploying apps with a domain

Full pipeline: assign port → validate DNS (Cloudflare) → write Nginx config → issue SSL (Certbot) → health check.

#### portma deploy
Deploy an app with Nginx + SSL.

**Flags:**
- `--type <type>` **(req)** — pm2 \| docker \| static \| bare
- `--domain <domain>` **(req)** — e.g. `api.example.com`
- `--dir <path>` — app directory (required for all types except `bare`)
- `--name <name>` — app/PM2 process name (required for `pm2`)
- `--cat <category>` — port category (required for `pm2`, `docker`, and `bare`)
- `--port <port>` — an already-running port (required for `bare`)

```bash
portma deploy --type pm2    --name api --cat backend --dir ~/apps/api --domain api.example.com
portma deploy --type docker --cat backend --dir ~/apps/svc --domain svc.example.com
portma deploy --type static --dir ~/apps/site/dist --domain app.example.com
portma deploy --type bare   --cat backend --port 4005 --domain legacy.example.com
```

> Cloudflare token + the exact permissions are in **[INSTALLATION.md §8](docs/INSTALLATION.md)**.

#### portma ssl \<domain>
Install or renew the SSL certificate for an already-deployed domain (handles Cloudflare SSL-mode switching automatically).
```bash
portma ssl api.example.com
```

#### portma dns-check \<domain>
Validate DNS for a domain. With a Cloudflare token configured, it **auto-creates or fixes** the `A` record to point at your VPS.
```bash
portma dns-check api.example.com
```

#### portma tunnel
Run this on your **local machine** (not the VPS) to open an SSH tunnel to the VPS dashboard, then open `http://localhost:9731`.

**Flags:**
- `--host <host>` — VPS hostname or IP (reads from config if omitted)
- `--user <user>` — VPS username

```bash
portma tunnel --host YOUR_VPS_IP --user youruser
```

### Databases

> Database commands assume the DB runs as a **local Docker container** named `docker-postgres-1` / `docker-mysql-1` / `docker-redis-1`, accessed via `docker exec`. Root credentials come from `portma config --key pg-root-password` / `mysql-root-password`, or the container's own env. For an external/managed DB, skip these and put a connection string in your app's `.env`.

#### portma db create
Provision a new database/user (postgres/mysql) or assign a Redis slot.

**Flags:**
- `--type <type>` **(req)** — postgres \| mysql \| redis
- `--db-name <name>` — database name (postgres/mysql)
- `--db-user <user>` — database username (postgres/mysql)
- `--db-password <password>` — database password (prompts if omitted)
- `--app-name <name>` — app name for Redis slot assignment

```bash
portma db create --type postgres --db-name app_db --db-user app_user
portma db create --type mysql    --db-name app_db --db-user app_user
portma db create --type redis    --app-name mailer        # → assigns a DB index
```

#### portma db list
List all database registrations.
```bash
portma db list
```

#### portma db remove
Drop a postgres/mysql database, or free a Redis slot.

**Flags:**
- `--type <type>` **(req)** — postgres \| mysql \| redis
- `--name <name>` **(req)** — database name (postgres/mysql) or app name (redis)
- `--user <user>` — database user to also drop (postgres/mysql)

```bash
portma db remove --type postgres --name app_db --user app_user
portma db remove --type redis    --name mailer
```

Connection-string output is explained in [§7](#7-database-connection-strings).

### Internal services

> Internal services have no public domain; other apps reach them through the proxy on port `7999` (`http://localhost:7999/<name>/` from host apps, `http://172.20.0.1:7999/<name>/` from Docker).

#### portma internal-list
List all internal services and their PM2/Docker reach addresses.
```bash
portma internal-list
```

#### portma internal-reload
Regenerate and reload the internal proxy config. Run after adding or removing internal services.
```bash
portma internal-reload
```

### Watcher & ignored ports

> The watcher scans every 15s. **Alert** mode notifies on unknown ports; **Lockdown** mode kills them after a 60s grace period. Switch modes from the dashboard Watcher tab or the phone app.

#### portma ignore \<port>
Add a port to the ignore list so the watcher won't alert or kill it.

**Flags:**
- `--reason <text>` — why it's ignored (default: `manual`)

```bash
portma ignore 35149 --reason "VS Code tunnel"
```

#### portma unignore \<port>
Remove a port from the ignore list.
```bash
portma unignore 35149
```

#### portma ignore-list
Show all ignored ports with their reasons.
```bash
portma ignore-list
```

#### portma ignore-auto
Auto-ignore every currently-unknown port. Handy right after a fresh start to silence Docker internals in bulk.
```bash
portma ignore-auto
```

### Metrics agent

> The metrics agent (bundled, prebuilt) samples CPU/RAM/disk/network + per-process usage on `127.0.0.1:9732`. It starts automatically with the server; these commands are for diagnostics.

#### portma metrics-start
Manually (re)start the local metrics agent.
```bash
portma metrics-start
```

#### portma metrics-stop
Stop the local metrics agent.
```bash
portma metrics-stop
```

### Mobile app, pairing & notifications

> The full encrypted pipeline, alert types, and command set are in **[PRODUCT-AND-SECURITY.md](docs/PRODUCT-AND-SECURITY.md)**.

#### portma guard-pairing
Print the Portma Guard pairing QR + JSON bundle (ntfy URL, both topics, E2E key, HMAC secret). Scan it in the app to pair.

**Flags:**
- `--rotate-e2e` — also rotate the E2E key + HMAC secret before printing
- `--rotate-hmac` — alias of `--rotate-e2e`

```bash
portma guard-pairing
```

#### portma ntfy-init
Repair/initialize the ntfy config consistently (fixes drift) and reprint the QR. Use only if pairing seems broken.
```bash
portma ntfy-init
```

#### portma ntfy-rotate
Rotate the ntfy **topics** (and, with `--keys`, the E2E + HMAC secrets too), then reprint the QR. Invalidates the old pairing — re-scan afterward. Use for incident response or a lost phone.

**Flags:**
- `--keys` — also rotate the E2E key + HMAC secret

```bash
portma ntfy-rotate --keys
```

#### portma mobile-pair
Register a Guard device's Ed25519 public key in the encrypted registry so its commands are accepted. Usually done automatically during QR pairing; use this for manual/headless pairing.

**Flags:**
- `--pubkey <key>` — Ed25519 public key from the app
- `--name <name>` — device name (default: `Mobile Device`)

```bash
portma mobile-pair --pubkey "ed25519:AAAA..." --name "My Pixel"
```

#### portma mobile-list
List paired mobile devices and their IDs.
```bash
portma mobile-list
```

#### portma mobile-revoke \<deviceId>
Revoke a paired device's access (its signed commands stop being accepted).
```bash
portma mobile-revoke browser-test
```

#### portma heartbeat \<seconds>
Set the heartbeat interval in seconds (10–3600; `0` disables). Heartbeats drive the phone's "server reachable / unreachable" detection.
```bash
portma heartbeat 30
```

### Configuration

#### portma config
Set a configuration value. Prompts (hidden input) if `--value` is omitted.

**Flags:**
- `--key <key>` **(req)** — see the keys below
- `--value <value>` — the value (prompts if omitted)

**Keys:**

| Key | Value | Purpose |
|-----|-------|---------|
| `cloudflare-token` | (hidden) | Cloudflare API token for DNS validation, SSL mode switching, DNS record management. |
| `vps-ip` | IPv4 | Your VPS IPv4 — used for `A`-record validation. |
| `ssl-email` | email | Email Certbot uses to issue certificates. |
| `ntfy-url` | URL | Self-hosted ntfy server (default `https://ntfy.sh`). |
| `ssh-login-alerts` | `off` \| `new` \| `all` | Successful-login alert mode (failed-login alerts are always on). Default `new`. |
| `db-docker-linking` | `on` \| `off` | Auto-wire Docker apps to local DB containers. **Default off** — leave off for external/managed DBs. |
| `pg-root-password` | (hidden) | Postgres root password (encrypted) for `db` provisioning. |
| `mysql-root-password` | (hidden) | MySQL root password (encrypted) for `db` provisioning. |

```bash
portma config --key cloudflare-token
portma config --key vps-ip --value 203.0.113.10
portma config --key ssl-email --value you@example.com
portma config --key ssh-login-alerts --value new
portma config --key db-docker-linking --value off
```

> `ntfy-topic` / `ntfy-commands-topic` are **not** settable — topics auto-generate. Use [`portma ntfy-rotate`](#portma-ntfy-rotate).

---

## 3. Common workflows (recipes)

**First-time install & run** → see [INSTALLATION.md](docs/INSTALLATION.md). Short: `sudo npm install -g portma` → `portma setup` → `portma install-service` → `portma start`.

**Adopt a VPS that already has apps running**
```bash
portma backfill                                  # auto-register PM2 apps
portma scan                                       # see what's wrong-range / unknown
portma register --name svc --port 4200 --cat backend --runtime docker   # add ones backfill missed
portma ignore-auto                                # silence known Docker internals
# keep watcher in ALERT until the registry is complete, then switch to LOCKDOWN
```

**Deploy a new Node API at api.example.com**
```bash
portma config --key cloudflare-token             # one-time
portma dns-check api.example.com                  # creates/fixes the A record
portma deploy --type pm2 --name api --cat backend --dir ~/apps/api --domain api.example.com
```

**Pair your phone**
```bash
portma guard-pairing                             # scan the QR in Portma Guard
portma mobile-list                               # confirm it registered
```

**Provision a database for an app**
```bash
portma config --key pg-root-password             # one-time (if not set)
portma db create --type postgres --db-name app_db --db-user app_user
# copy the printed connection string into the app's .env
```

**Lock the server down (from the phone or dashboard)** — switch the Watcher to **Lockdown**; unknown ports are killed after 60s. Ignore legitimate ones first with `portma ignore <port>`.

**Rotate everything after losing a phone**
```bash
portma ntfy-rotate --keys                        # new topics + E2E + HMAC
portma mobile-list                               # find the lost device's ID, then:
portma mobile-revoke <deviceId>
portma guard-pairing                             # re-pair the new phone
```

**Change your password / recovery code**
```bash
portma passwd
portma recovery-rotate
```

---

## 4. Dashboard guide — every tab

Open `http://localhost:9731` (via SSH tunnel in production — [INSTALLATION.md §6](docs/INSTALLATION.md)).

**Login** — Portma password + 6-digit TOTP. "Use recovery code" if you lost your authenticator. Scanning starts automatically after login (capabilities from systemd, no sudo).

**Ports tab** — stats (Total / Correct range / Wrong range / Unregistered) and a table (PORT, APP, RUNTIME, CATEGORY, SCOPE, STATUS, SUGGESTION, per-row Fix). **⚡ One-Click Fix** fixes all wrong-range apps. **Next Available Port** gives the next free port per category.

**Registry tab** — every registered app (App, Port, Category, Runtime, Language, Status, Registered date, Remove). Status: ACTIVE / INACTIVE / RESERVED.

**Deploy tab** — form deploy (type, name, category, domain, directory) with live streaming logs.

**Database tab** — create (Postgres/MySQL/Redis) on the left; registered databases on the right; connection strings appear after creation.

**Watcher tab** — **ALERT** / **LOCKDOWN** buttons; Ignored-Ports manager (add with reason, ⚡ Auto-detect, Remove). Also the SSH-login-alerts toggle.

**Audit Log tab** — last 100 events (auth, kills, deploys, DB ops, fixes), newest first.

---

## 5. Reference tables

**Port schema** (edit in `config.js` — see [README §5](README.md)):

| Range | Category | Typical use |
|-------|----------|-------------|
| 3000–3099 | frontend | Web frontends, Next.js, React SSR |
| 4000–4999 | backend | REST/GraphQL APIs |
| 5000–5099 | internal | Internal services (no public domain) |
| 6000–6099 | websocket | Realtime/WebSocket apps |
| 7000–7099 | experimental | Staging/testing |
| 8000–8099 | microservices | Microservices |
| 9000–9099 | admin | Admin dashboards |
| 7999 | reserved | Internal proxy (do not use) |
| 9731 | reserved | Portma server (do not use) |
| 9732 | reserved | Metrics agent (do not use) |

**System ports (never managed):** 22, 53, 80, 443, 3306 (MySQL), 5432 (Postgres), 6379 (Redis).

**Runtimes:** `pm2` (default), `docker`, `compose`, `static`, `bare`. **Languages (`--lang`):** node, python, php, ruby, go.

**State files (`~/.portman/`):**

> **Naming note:** the command you type is always **`portma`**. A few internal identifiers keep the original spelling: the data directory **`~/.portman`**, the config field **`portmanPort`**, and the env var **`PORTMAN_BIND_HOST`**. These are correct as-shown — don't substitute `.portma`/`PORTMA_`.

| File | Contents | Protection |
|------|----------|-----------|
| `registry.enc` | Apps, DBs, TOTP secret, recovery hash, Cloudflare token, ignored ports, ntfy auto-topics + E2E key + HMAC secret, paired devices | AES-256-GCM, PBKDF2 310k |
| `watcher.key` | Watcher token hint, commands topic, mobile ignores | AES-256-GCM (separate key) |
| `config.json` | vpsUser, vpsHost, portmanPort, ntfyBaseUrl, sshLoginAlertMode, dbDockerLinking | Plain |
| `audit.log` | Append-only event log | Plain |
| `.session` | Current 30-min token | Deleted on logout |

---

## 6. How port injection works

Portma never edits your `.env`. It injects `PORT` at launch:

```bash
PORT=4001 pm2 start server.js --name api      # what portma runs internally
```

Any app reading the env var uses Portma's assigned port:

```js
const PORT = process.env.PORT || 3000;   // Node — OK
```
```python
port = int(os.environ.get("PORT", 8000))  # Python — OK
```

A **fully hardcoded** port with no env reference (`app.listen(4000)`) **blocks** the launch and prints the file + line to fix. Docker apps skip this (Portma controls the host-side port mapping).

---

## 7. Database connection strings

`portma db create` prints **two** strings — use the one matching where your app runs:

```dotenv
# PostgreSQL — host/PM2 app
DATABASE_URL=postgresql://user:pass@127.0.0.1:5432/app_db?sslmode=disable
# PostgreSQL — Docker app
DATABASE_URL=postgresql://user:pass@docker-postgres-1:5432/app_db?sslmode=disable

# MySQL — host / Docker
DATABASE_URL=mysql://user:pass@127.0.0.1:3306/app_db
DATABASE_URL=mysql://user:pass@docker-mysql-1:3306/app_db

# Redis — host / Docker  (N = assigned index)
REDIS_URL=redis://127.0.0.1:6379/N
REDIS_URL=redis://docker-redis-1:6379/N
```

The `docker-*` hostnames only resolve when `db-docker-linking` is **on** (see [`portma config`](#portma-config)). For an external/managed DB, ignore these and paste your provider's connection string into `.env`.

---

## 8. Troubleshooting

The full troubleshooting table (npm permissions, wrong-user config split, metrics, SSH tunnel, SSL/DNS, reboot survival) lives in **[INSTALLATION.md §11](docs/INSTALLATION.md)**. Quick hits:

| Symptom | Fix |
|---------|-----|
| `command not found: portma` | `sudo npm install -g portma`; check `which portma`. |
| CLI shows different data than the dashboard | You ran the CLI as the wrong Linux user — config is per-user. Use `sudo -iu portma` on a service-user install. |
| Scan shows no PID / process names | Not running under the systemd unit with capabilities — `portma install-service`. |
| Metrics not running | `sudo npm install -g portma@latest` (2.4.1 fixes binary selection), then restart. Or `portma metrics-start`. |
| Watcher spams Docker internals | `portma ignore-auto`. |
| Deploy SSL/DNS fails | Set the Cloudflare token + check the `A` record: `portma dns-check <domain>`. |
| Phone gets nothing / "No Ntfy topic" | `portma guard-pairing` (re-scan); if needed `portma ntfy-rotate` first. |
| Session expired mid-task | `portma start` to re-authenticate (30-min hard ceiling). |

```bash
# Validate the service is healthy + survives reboot:
systemctl is-enabled portma && systemctl is-active portma
ss -tulpn | grep -E ':9731|:9732'
journalctl -u portma -n 100 --no-pager
```

---

*Reference complete as of v2.4.x. Install/operate → [INSTALLATION.md](docs/INSTALLATION.md). Internals/security → [PRODUCT-AND-SECURITY.md](docs/PRODUCT-AND-SECURITY.md). Customize port ranges → [README.md](README.md).*
