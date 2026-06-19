# Portma — VPS Port Manager, Deployer & Security Watcher

**Version 2.4.0**

Portma is a single tool that does three jobs for a Linux VPS:

1. **Port registry & deployer** — tracks every port in use, assigns new ports by a schema you control, launches apps (PM2 / Docker / Compose / static) with the right port injected, and wires up Nginx + SSL in one command.
2. **Security watcher** — continuously scans listening ports, flags or kills anything unregistered, watches the OS auth log for intrusions, and tracks CPU/RAM/disk/network against thresholds you set.
3. **Encrypted mobile bridge** — pushes every alert to the **Portma Guard** Android app over an end-to-end-encrypted channel, and lets you send signed commands back (lock down, acknowledge, change thresholds) from your phone.

> **Companion docs:**
> - **[docs/INSTALLATION.md](docs/INSTALLATION.md)** — full step-by-step install & operation guide: the two install models, systemd, SSH-tunnel dashboard, Cloudflare token setup, deploying, updating, troubleshooting.
> - **[USAGE.md](USAGE.md)** — the complete CLI + dashboard reference (every command, every tab, deploying apps, databases, Cloudflare).
> - **[docs/PRODUCT-AND-SECURITY.md](docs/PRODUCT-AND-SECURITY.md)** — how the whole thing *works*: the notification pipeline, the encryption model, the wrong-password / intrusion triggers, the threshold system, and mobile pairing.

---

## 1. What you need

- A Linux VPS (Ubuntu/Debian tested) with `node` (v18+), `npm`, and `ss` (iproute2).
- Optional but recommended: `systemd` (for the managed service + OS capabilities), PM2, Docker, Nginx, Certbot.
- The **Portma Guard** Android app (for push alerts + remote control). Optional — the dashboard works standalone.

---

## 2. Deploy it (production, fresh VPS)

### Recommended: install from npm

```bash
npm install -g portma      # pulls deps + the prebuilt metrics agent automatically
portma setup               # one-time: password, TOTP, VPS info, recovery code, auto-topics
                           # (offers to install the systemd service at the end)
portma start               # authenticate + open the dashboard
```

That's it — npm resolves dependencies and ships the prebuilt Linux metrics agent (x64/arm64), so there's no `node_modules` step, no `chmod`, and no Go toolchain required.

### Alternative: from source (development / customised builds)

```bash
git clone <repo> portma && cd portma   # git preserves the exec bit; a plain scp does not
npm install
npm link                               # gives you the `portma` command
portma setup
```

> **If you copy the folder over SSH/SFTP** (instead of npm/git), the Unix exec bit is stripped from `index.js`; run `chmod +x index.js` once, and `npm install` on the VPS is mandatory (`node_modules` doesn't survive a plain copy). The npm install path above avoids all of this.

### Run it as a managed service (recommended)

```bash
portma install-service     # systemd unit: starts on boot, restarts on crash,
                            # and grants the OS capabilities that replace sudo
sudo systemctl status portma
journalctl -u portma -f     # live logs
```

Once installed you only ever run `portma start` to authenticate and open the dashboard. The server itself is kept alive by systemd.

### Why no sudo?

Portma v2.4 does **not** use an interactive sudo password. Port scanning with process attribution (`CAP_NET_ADMIN`) and killing rogue processes in lockdown (`CAP_KILL`) run through **OS capabilities granted to the systemd service**. If you run portma *without* the service (e.g. dev/WSL), it drops to **degraded mode**: ports are still detected, but PIDs/process names and lockdown are unavailable. Reading the system auth log additionally needs portma's user in the `adm` / `systemd-journal` group — `portma setup` adds this for you.

---

## 3. Try it on Windows / locally

The dashboard and most logic run anywhere Node runs. Privileged scanning is Linux-only, so on Windows/WSL you get degraded mode (no PID attribution / lockdown), which is fine for exploring the UI, the notification pipeline, and deploys.

```bash
node server.js              # then open http://localhost:9731
# bind on all interfaces (e.g. inside Docker):
PORTMAN_BIND_HOST=0.0.0.0 node server.js
```

There's also a browser **comms test harness** at [tools/comms-test.html](tools/comms-test.html) that simulates the mobile app end-to-end (encrypt → ntfy → SSE → decrypt, plus signed commands) without a phone, and a **CPU/RAM stress app** at [tools/stress-test/stress.js](tools/stress-test/stress.js) for triggering threshold alerts on demand.

---

## 4. How it's laid out

```
portma/
  index.js            CLI entry point (all `portma <command>` verbs)
  server.js           HTTP API + dashboard + ntfy command listener + metrics agent supervisor
  config.js           Port ranges, categories, intervals, detector rules  <- edit to customise
  engine/
    registry.js       Encrypted state: apps, secrets, ntfy auto-topics, mobile devices
    watcher.js        Port scan loop, lockdown, system-auth monitor, metrics, ntfy/FCM push
    scanner.js        `ss` parsing + port classification
    runner.js         PM2 / Docker / Compose / static launch + port injection
    auth.js           Password, TOTP, recovery code, session tokens
    cloudflare.js     DNS validation + SSL mode switching
  public/index.html   The dashboard (served at :9731)
  tools/              comms-test harness + stress-test app
~/.portman/           Per-user state (created at setup — see below)
```

### Where state lives (`~/.portman/`)

> **Naming note:** the command and product are **`portma`**, but a few low-level identifiers keep the original spelling for backward compatibility: the data directory is **`~/.portman`**, the config field is **`portmanPort`**, and the environment variable is **`PORTMAN_BIND_HOST`**. When a guide shows `~/.portman` or `PORTMAN_BIND_HOST`, that is correct — do **not** substitute `.portma`/`PORTMA_`. Everything you *type as a command* is `portma`.

| File | Contents | Protection |
|------|----------|------------|
| `registry.enc` | Apps, databases, TOTP secret, recovery hash, Cloudflare token, ignored ports, **ntfy auto-topics + E2E key + HMAC secret**, paired mobile devices | AES-256-GCM, PBKDF2 (310k) from your password |
| `watcher.key` | Watcher token hint + commands topic — so the watcher can decrypt/push even with no active login | AES-256-GCM, separate key |
| `config.json` | `vpsUser`, `vpsHost`, `portmanPort`, non-secret hints | Plain JSON |
| `audit.log` | Every auth, kill, deploy, DB op — append-only | Plain text |
| `.session` | Current 30-min session token | Deleted on logout/stop |

---

## 5. Customising port allocation & categories

This is the one file you'll edit: **[config.js](config.js)**. The dashboard, CLI, and watcher all read from it.

### Port ranges / categories

```js
const RANGES = {
  frontend:     { start: 3000, end: 3099, label: "Frontend Apps",    color: "#3498db" },
  backend:      { start: 4000, end: 4999, label: "Backend APIs",     color: "#00ff87" },
  internal:     { start: 5000, end: 5099, label: "Internal APIs",    color: "#9b59b6" },
  websocket:    { start: 6000, end: 6099, label: "WebSockets",       color: "#1abc9c" },
  experimental: { start: 7000, end: 7099, label: "Experimental",     color: "#ff6b35" },
  microservices:{ start: 8000, end: 8099, label: "Microservices",    color: "#f39c12" },
  admin:        { start: 9000, end: 9099, label: "Admin Dashboards", color: "#e91e63" },
};
```

**To change a range:** edit `start`/`end`. **To rename:** change `label`. **To recolour the dashboard:** change `color` (any hex).

**To add a category**, add a key:

```js
"ml-services": { start: 8100, end: 8199, label: "ML Services", color: "#bd93f9" },
```

`portma next ml-services` then hands out the next free port in 8100–8199, and the dashboard shows the new category automatically.

**Rules** (enforced by convention — keep them true):
- Ranges must not overlap.
- Stay above 1024 (OS-reserved below).
- Portma's own ports (`9731`, `7999`) and the DB ports (`3306`, `5432`, `6379`) are always excluded.
- After narrowing a range, apps that now fall outside their registered category are flagged "wrong range" — re-scan and use the dashboard's One-Click Fix or re-register.

### Other tunables in config.js

| Constant | Default | Meaning |
|----------|---------|---------|
| `SYSTEM_PORTS` | `[22,53,80,443,9731,9732,7999]` | Never flagged, never reassigned |
| `DATABASE_PORTS` | `{3306,5432,6379}` | Internal DB ports, excluded from management |
| `IGNORED_PORTS` | `[35149]` | Always-ignored (e.g. VS Code tunnel) |
| `LOCKDOWN_GRACE_SECONDS` | `60` | Delay before lockdown kills an unknown port (avoids false positives during builds) |
| `WATCHER_INTERVAL_SECONDS` | `15` | Port scan cadence |
| `SESSION_TOKEN_TTL_MS` | `30 min` | Hard session ceiling, no extension |
| `DETECTOR_RULES` | per-language | Regexes that block apps with hardcoded ports (must read `PORT` from env) |

After editing `config.js`, restart the server (`portma stop` then `portma start`, or `sudo systemctl restart portma` if managed).

---

## 6. Connecting the mobile app (alerts on your phone)

Portma generates **two ntfy topics for you** (an *alerts* topic it publishes to, and a *commands* topic it listens on), an **E2E encryption key**, and an **HMAC secret** — all created automatically at setup and stored *encrypted* in the registry. You never hand-type a topic.

```bash
portma guard-pairing       # prints a QR + JSON bundle to scan/paste into the app
portma ntfy-rotate         # roll all topics + keys (then re-pair the app)
portma config --key ssh-login-alerts --value new   # successful-login alert mode
```

Scan the QR in Portma Guard → the app is paired. Alerts now arrive on your phone (foreground via SSE, background via an FCM doorbell), and you can send signed commands back. The full pipeline, encryption model, and trigger list are in **[docs/PRODUCT-AND-SECURITY.md](docs/PRODUCT-AND-SECURITY.md)**.

---

## 7. Everyday commands (quick list)

```bash
portma start                 # authenticate + open dashboard
portma scan                  # print all active ports + status
portma next backend          # next free port in a category
portma run --name api --cat backend --entry server.js --dir ~/apps/api
portma deploy --type pm2 --name api --cat backend --dir ~/apps/api --domain api.example.com
portma backfill              # auto-register existing PM2 apps
portma ignore 35149 --reason "VS Code tunnel"
portma db create --type postgres --db-name app_db --db-user app_user
portma guard-pairing         # pair the phone
portma logout                # kill the session now
```

Full reference with every flag and example: **[USAGE.md](USAGE.md)**.

---

## 8. Security model in one paragraph

Login needs your **password + a TOTP code** (or a one-time recovery code) and yields a **30-minute hard session** — no sliding extension. The registry is **AES-256-GCM** encrypted with a **PBKDF2 (310k-iteration)** key from your password; all secret comparisons use `crypto.timingSafeEqual`. Privileged actions use **OS capabilities**, not a sudo password. Every message to your phone is **end-to-end encrypted (AES-256-GCM) and HMAC-signed**; every command from your phone is **Ed25519-signed by a registered device** and, for state-changing commands, gated by a **fresh TOTP** inside a ±90s replay window. Wrong passwords, failed own-VPS intrusions, lockdown kills, threshold danger, and server-unreachable all raise **danger-tier** alerts. Details: **[docs/PRODUCT-AND-SECURITY.md](docs/PRODUCT-AND-SECURITY.md)**.

---

## 9. Troubleshooting (top hits)

| Symptom | Fix |
|---------|-----|
| `Cannot find module 'express'` | `npm install` on the VPS (node_modules don't survive a copy) |
| `Permission denied .../index.js` | `chmod +x index.js` |
| Scan shows no PID / process names | Degraded mode — run `portma install-service` (needs systemd) |
| No metrics on the phone after restart | Fixed in 2.4 (binary is auto-chmod'd on start); update + restart |
| "No Ntfy topic configured" / decrypt fails | Re-pair: `portma guard-pairing`; if needed `portma ntfy-rotate` then re-scan |
| Watcher spams Docker-internal ports | `portma ignore-auto` |
| Full-screen alert never takes over the screen | By design it only takes over when the **phone is locked**; unlocked = heads-up banner. See the security doc. |

More in [USAGE.md §8](USAGE.md#8-troubleshooting).

---

*Portma is open source. Edit `config.js` to fit your infrastructure, and read the three companion docs above before going to production.*
