# Portma — Installation & Operation Guide

**Version 2.4.x** · companion to [README.md](../README.md), [USAGE.md](../USAGE.md), and [PRODUCT-AND-SECURITY.md](PRODUCT-AND-SECURITY.md)

This is the step-by-step guide to install, run, and operate Portma on a real Linux VPS — including how to set up Cloudflare for domains and SSL.

There are **two install models**. Pick one:

- **Option A — Current-user install** (simplest). Portma runs as the same Linux user you SSH in with. Best for personal VPSes and beginners.
- **Option B — Dedicated service-user install** (recommended for production). Portma runs under its own `portma` Linux account, isolated like nginx/postgres do.

---

> **Naming note:** the command and product are **`portma`** (e.g. `portma setup`, `npm install -g portma`). A few internal identifiers keep the original spelling — the data directory **`~/.portman`**, the config field **`portmanPort`**, and the env var **`PORTMAN_BIND_HOST`**. Where this guide shows those, they're correct as written; don't change them to `.portma`/`PORTMA_`.

## 1. Requirements

On the VPS:
- **Linux** (Ubuntu/Debian tested), 64-bit (x64 or arm64)
- **Node.js 18+** and **npm** — `node -v`
- **`ss`** (from `iproute2`, usually preinstalled)
- Optional, only if you use those features: **PM2**, **Docker**, **Nginx**, **Certbot**

On your laptop:
- An SSH client (the dashboard is reached through an SSH tunnel — it never listens on the public internet)
- The **Portma Guard** Android app, if you want phone alerts + remote control

> You do **not** need Go installed. Portma ships prebuilt metrics agents for linux x64/arm64.

---

## 2. Install from npm

Global npm installs write to a root-owned directory, so use `sudo`:

```bash
sudo npm install -g portma
portma --version          # should print the version
```

**Where did it install?** The global path differs across systems (`/usr/lib/node_modules` vs `/usr/local/lib/node_modules`). Never hard-code it — resolve it dynamically:

```bash
npm root -g               # e.g. /usr/lib/node_modules
which portma              # e.g. /usr/bin/portma
```

Now pick **Option A** (§3) or **Option B** (§4).

---

## 3. Option A — Current-user install (simple)

Run everything as your normal SSH user.

```bash
portma setup              # password, TOTP (scan the QR), VPS info, recovery code, auto-topics
portma install-service    # systemd unit: auto-start on boot + auto-restart
sudo systemctl status portma --no-pager
```

- Your data lives at `~/.portman` (e.g. `/home/youruser/.portman`).
- The service runs as your user.

Skip to **§6 (dashboard)**.

> Trade-off: simple, but less isolated — if Portma were compromised it has your user's permissions. For production, prefer Option B.

---

## 4. Option B — Dedicated service-user install (recommended)

Portma runs as its own locked-down `portma` account. **Run these from your normal admin user** (the one with sudo).

### 4.1 Create the service user + directories

```bash
# Dedicated, no-login-needed service account
sudo useradd -r -m -d /home/portma -s /bin/bash portma

# Groups: read system/journal logs; docker only if you deploy containers
sudo usermod -aG adm,systemd-journal portma
getent group docker && sudo usermod -aG docker portma

# A standard place for managed apps
sudo mkdir -p /srv/portma/apps
sudo chown -R portma:portma /srv/portma
sudo chmod 750 /srv/portma
```

### 4.2 Allow the privileged deploy commands (sudoers)

Deploying domains needs nginx/certbot/systemctl as root. Grant **only** those:

```bash
sudo tee /etc/sudoers.d/portma > /dev/null <<'EOF'
Defaults:portma !requiretty

# Service + SSL tooling used by deploys
portma ALL=(root) NOPASSWD: /bin/systemctl, /usr/bin/systemctl
portma ALL=(root) NOPASSWD: /usr/bin/certbot
portma ALL=(root) NOPASSWD: /usr/sbin/nginx

# v2.4 deploy currently shells out as: sudo -n sh -c "<cmd>"
# (broad — see the hardening note in §12; needed for now)
portma ALL=(root) NOPASSWD: /bin/sh, /usr/bin/sh
EOF

sudo chmod 440 /etc/sudoers.d/portma
sudo visudo -cf /etc/sudoers.d/portma     # must say: parsed OK
```

### 4.3 Run setup AS the portma user

> ⚠️ This matters: Portma stores its data under the **home of whoever runs the command**. Run setup as `portma`, or your config lands in the wrong place.

```bash
sudo -iu portma                # become the portma user
portma setup                   # password, TOTP, VPS info, recovery code
# When it asks to install the service automatically, answer: NO
exit
```

Your data now lives at `/home/portma/.portman`.

### 4.4 Create the systemd service (correct user + capabilities)

```bash
NODE_BIN="$(command -v node)"
PORTMA_DIR="$(npm root -g)/portma"

sudo tee /etc/systemd/system/portma.service > /dev/null <<EOF
[Unit]
Description=Portma VPS Port Manager
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=portma
Group=portma
WorkingDirectory=$PORTMA_DIR
ExecStart=$NODE_BIN $PORTMA_DIR/server.js
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
Environment=NODE_ENV=production
Environment=HOME=/home/portma
Environment=PORTMAN_BIND_HOST=127.0.0.1

# Capabilities replace sudo for port scanning + lockdown:
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now portma
sudo systemctl status portma --no-pager
```

### 4.5 Running CLI commands later

Because data lives under `/home/portma`, run management commands **as that user**:

```bash
sudo -iu portma
portma guard-pairing
portma scan
exit

# …or one-shot:
sudo -u portma -H portma scan
```

Use your **admin** user only for OS-level service control:

```bash
sudo systemctl restart portma
sudo systemctl status portma --no-pager
journalctl -u portma -f
```

---

## 5. Verify it's healthy (either option)

```bash
systemctl is-enabled portma        # enabled  (survives reboot)
systemctl is-active  portma        # active
ss -tulpn | grep 9731              # dashboard → 127.0.0.1:9731
ss -tulpn | grep 9732              # metrics   → 127.0.0.1:9732
journalctl -u portma -n 50 --no-pager
```

You should see `PORTMAN server → http://localhost:9731` and `metrics-agent running → http://127.0.0.1:9732`.

---

## 6. Access the dashboard (SSH tunnel)

The dashboard binds to `127.0.0.1` only — it is **never** exposed to the internet. Reach it by tunneling from your laptop:

```bash
ssh -L 9731:127.0.0.1:9731 youradmin@YOUR_VPS_IP
```

Leave that open, then browse to **http://localhost:9731** on your laptop. Log in with your **Portma password + TOTP code**.

---

## 7. Pair the mobile app (alerts + remote control)

Run as the user that owns the config (Option B: the `portma` user):

```bash
sudo -iu portma
portma guard-pairing      # prints a QR + JSON bundle
exit
```

Open **Portma Guard** → pair → scan the QR. Done — you now get encrypted alerts and can send signed commands (lockdown, ignore port, set thresholds). Full details: [PRODUCT-AND-SECURITY.md](PRODUCT-AND-SECURITY.md).

To roll all keys/topics later (lost phone, incident): `portma ntfy-rotate`, then re-pair.

---

## 8. Cloudflare setup (required for domains + SSL)

Portma uses the Cloudflare API to **validate DNS before deploying**, **switch SSL mode** around Certbot, and **manage DNS records** on deploy/undeploy. You give it a **scoped API token** — never your global API key.

### 8.1 Create the API token

1. Go to **https://dash.cloudflare.com** → **My Profile** → **API Tokens** → **Create Token** → **Create Custom Token**.
2. Add **exactly these permissions** (all under the **Zone** group). These are everything Portma supports today:

| # | Group | Resource | Access |
|---|-------|----------|--------|
| 1 | Zone | **Zone** | Read |
| 2 | Zone | **Zone** | Edit *(Zone Write)* |
| 3 | Zone | **Zone Settings** | Read |
| 4 | Zone | **Zone Settings** | Edit *(Write)* |
| 5 | Zone | **DNS** | Read |
| 6 | Zone | **DNS** | Edit *(Write)* |
| 7 | Zone | **DNS Settings** | Read |
| 8 | Zone | **DNS Settings** | Edit *(Write)* |
| 9 | Zone | **SSL and Certificates** | Read |
| 10 | Zone | **SSL and Certificates** | Edit *(Write)* |

3. **Zone Resources:** Include → **All zones** (or pick the specific zone you deploy to).
4. (Optional) **Client IP Address Filtering:** restrict to your VPS IP for extra safety.
5. **Continue to summary** → **Create Token** → **copy** the token (shown once).

What each is for:
- **Zone / Zone Settings (Read+Write):** confirm the zone exists; read and temporarily switch the SSL mode.
- **DNS + DNS Settings (Read+Write):** validate the `A`/`AAAA` record points to your VPS before deploy; add/remove subdomain records on deploy/undeploy.
- **SSL and Certificates (Read+Write):** flip SSL to the mode Certbot needs, then restore it.

### 8.2 Give the token to Portma

```bash
sudo -iu portma            # (Option B; skip for Option A)
portma config --key cloudflare-token       # paste the token when prompted (hidden)
portma config --key vps-ip --value YOUR_VPS_IPV4
# optional:
portma config --key vps-ipv6 --value YOUR_VPS_IPV6
portma config --key ssl-email --value you@example.com
exit
```

Verify DNS for a domain any time:

```bash
sudo -u portma -H portma dns-check api.yourdomain.com
```

---

## 9. Deploy an app with a domain + SSL

With the Cloudflare token set and an `A` record pointing at your VPS:

```bash
sudo -iu portma

# PM2 (Node) app:
portma deploy --type pm2 --name my-api --cat backend \
  --dir /srv/portma/apps/my-api --domain api.yourdomain.com

# Docker Compose app:
portma deploy --type docker --cat backend \
  --dir /srv/portma/apps/my-svc --domain svc.yourdomain.com

# Static site (built dist/):
portma deploy --type static \
  --dir /srv/portma/apps/site/dist --domain app.yourdomain.com

exit
```

Portma assigns a port, validates DNS, writes the nginx config, runs Certbot for SSL (switching Cloudflare SSL mode as needed), and health-checks. Full flags: [USAGE.md §7](../USAGE.md).

> **Databases:** by default Portma does **not** wire your app to local Docker DB containers — bring your own `DATABASE_URL` in the app's `.env`. If your Postgres/Redis/MySQL run as local Docker containers and you want auto-wiring, enable it: `portma config --key db-docker-linking --value on`.

---

## 10. Update & uninstall

**Update** to the latest published version:

```bash
sudo npm install -g portma@latest
sudo systemctl restart portma
portma --version
```

**Uninstall** completely:

```bash
sudo systemctl disable --now portma
sudo rm -f /etc/systemd/system/portma.service
sudo systemctl daemon-reload
sudo npm rm -g portma

# data + config (irreversible — removes registry, TOTP, ignore list):
sudo rm -rf /home/portma/.portman        # Option B
# rm -rf ~/.portman                       # Option A
# (Option B only) remove the account + sudoers if you're done with it:
sudo rm -f /etc/sudoers.d/portma
sudo userdel -r portma
```

> Removing `~/.portman` only deletes Portma's records. Apps it launched keep running, and any nginx/SSL configs it created stay in place.

---

## 11. Troubleshooting

| Symptom | Cause / Fix |
|---------|-------------|
| `EACCES: permission denied, mkdir '/usr/.../node_modules/portma'` | Global install needs root: `sudo npm install -g portma`. |
| `portma: command not found` after install | Your shell's PATH misses the npm global bin. Check `which portma` / `npm bin -g`. |
| CLI shows different/empty data than the dashboard | You ran the CLI as the **wrong user**. Config is per-user. For Option B always use `sudo -iu portma` (data is in `/home/portma/.portman`). |
| Metrics not running / "binary missing, building with Go" | Fixed in 2.4.1 — the prebuilt arch binary is now selected. `sudo npm install -g portma@latest` and restart. (No Go or symlink needed.) |
| Port scan shows no PID / process names | Capabilities aren't applied — you're not under the systemd unit, or it lacks `AmbientCapabilities`. Use the unit in §4.4. |
| Dashboard won't load | It's localhost-only — open the SSH tunnel (§6). Confirm `ss -tulpn | grep 9731` shows `127.0.0.1:9731`. |
| Deploy fails on SSL/DNS | Cloudflare token missing/under-scoped (§8), or the `A` record isn't pointing at your VPS — run `portma dns-check <domain>`. |
| "No Ntfy topic configured" / phone gets nothing | Re-pair: `portma guard-pairing` (as the config-owning user); if needed `portma ntfy-rotate` then re-scan. |
| Service didn't come back after reboot | `systemctl is-enabled portma` should say `enabled`; if not, `sudo systemctl enable portma`. The unit already sets `StartLimitIntervalSec=0` so it won't give up after boot hiccups. |

Quick reboot-survival test (no actual reboot):

```bash
sudo systemctl restart portma && sudo systemctl status portma --no-pager
```

---

## 12. Security model & hardening notes

- **Login:** Portma password + TOTP (or one-time recovery code) → a 30-minute hard session. Registry is AES-256-GCM encrypted (PBKDF2 310k from your password).
- **Privilege split:** port scanning + lockdown use **OS capabilities** (`CAP_NET_ADMIN`/`CAP_KILL`) granted by the systemd unit — not sudo. Domain deploys still use **sudo** for nginx/certbot/systemctl.
- **Network exposure:** dashboard + metrics bind to `127.0.0.1` only. Always reach the dashboard via SSH tunnel.
- **Mobile channel:** end-to-end encrypted (AES-256-GCM + HMAC); commands are Ed25519-signed by a registered device and TOTP-gated.

**Known hardening item (roadmap):** the v2.4 deploy path shells out via `sudo -n sh -c "<cmd>"`, which is why the sudoers file in §4.2 grants `/bin/sh`. That's broad. A future release will replace it with a narrow privileged helper / explicit command allowlist. If you want maximum lockdown now, you can deploy domains manually and omit the `/bin/sh` sudoers line — everything except domain deploys still works.

---

*Next: the full CLI/dashboard reference is in [USAGE.md](../USAGE.md); how the alerting/encryption works is in [PRODUCT-AND-SECURITY.md](PRODUCT-AND-SECURITY.md).*
