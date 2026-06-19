# Portma — Product, Notifications & Security Reference

**Version 2.4.0** · companion to [README.md](../README.md) and [USAGE.md](../USAGE.md)

This document explains how Portma *works under the hood*: what it actually does, how an event on your VPS becomes a notification on your phone, the encryption that protects that channel, the complete list of what raises an alert (including wrong-password and intrusion triggers), and how the CPU/RAM/disk/network threshold system is configured and fired.

---

## Table of contents

1. [What Portma is, in plain terms](#1-what-portma-is-in-plain-terms)
2. [The pieces](#2-the-pieces)
3. [The notification pipeline](#3-the-notification-pipeline-vps--phone)
4. [The encryption & trust model](#4-the-encryption--trust-model)
5. [Pairing the phone (auto-topics)](#5-pairing-the-phone-auto-topics)
6. [Alert catalogue — everything that notifies you](#6-alert-catalogue--everything-that-notifies-you)
7. [Wrong-password & intrusion triggers](#7-wrong-password--intrusion-triggers)
8. [The threshold system](#8-the-threshold-system-cpu--ram--disk--network)
9. [Server-unreachable detection](#9-server-unreachable-detection)
10. [Full-screen danger alerts (Android)](#10-full-screen-danger-alerts-android)
11. [Commands you can send from the phone](#11-commands-you-can-send-from-the-phone)
12. [Testing it all](#12-testing-it-all)
13. [The Portma Guard app — full feature reference](#13-the-portma-guard-app--full-feature-reference)

---

## 1. What Portma is, in plain terms

Portma sits on your VPS and answers three questions continuously:

- **"What's listening, and should it be?"** — It scans every open port every 15 seconds, matches it against an encrypted registry of apps you've deployed, and classifies each as *correct*, *wrong range*, *unregistered*, or *system*. Unregistered ports are either **alerted** on or **killed** (lockdown), your choice.
- **"Is anyone breaking in?"** — It reads the OS auth log and tells you about failed logins, failed sudo/su, and brand-new successful SSH logins to *any* user on the box — not just Portma's own login.
- **"Is the machine healthy?"** — A lightweight metrics agent samples CPU, RAM, disk, and network, plus per-process usage, and raises **warning** and **danger** alerts when you cross thresholds you set.

Everything it learns is pushed to your phone in real time, encrypted end-to-end, and you can act on it (lock the server down, acknowledge an alarm, retune a threshold) from the app without ever opening an SSH session.

---

## 2. The pieces

| Piece | Where | Role |
|-------|-------|------|
| **CLI** (`index.js`) | VPS | Setup, deploy, pairing, config, day-to-day verbs |
| **Server** (`server.js`) | VPS, `127.0.0.1:9731` | Dashboard + REST API + ntfy command listener + supervises the metrics agent |
| **Watcher** (`engine/watcher.js`) | VPS | The scan loop, lockdown, auth-log monitor, metrics push, and *all* outbound notifications |
| **Registry** (`engine/registry.js`) | VPS, `~/.portman/registry.enc` | The encrypted source of truth: apps, secrets, **auto-generated ntfy topics + keys**, paired devices |
| **ntfy** | Self-hosted (e.g. Railway) or ntfy.sh | The pub/sub relay that carries encrypted blobs between VPS and phone |
| **FCM** | Google | A "doorbell" that wakes the phone when the app is closed |
| **Portma Guard app** | Android (iOS scaffolded) | Receives, decrypts, and displays alerts; sends signed commands back |

The dashboard binds to localhost only — it is never exposed to the internet. You reach it directly on the VPS, or through an SSH tunnel (`portma tunnel`). The phone never talks to the dashboard; it talks only to ntfy.

---

## 3. The notification pipeline (VPS → phone)

A single event travels like this:

```
[watcher detects something]
        │
        │  1. build a JSON payload  { type, ...fields, hmac_ts, hmac_sig }
        │  2. HMAC-SHA256 sign it   (proves it came from your server)
        │  3. AES-256-GCM encrypt   (E2E — ntfy sees only ciphertext)
        ▼
   POST ciphertext  ──────────────►  ntfy "alerts" topic
        │                                  │
        │                                  ├── (a) phone app OPEN:
        │                                  │      SSE stream delivers the blob instantly
        │                                  │
        └── 4. also send an FCM "doorbell" ┘ (b) phone app CLOSED/frozen:
                                               FCM wakes the app, which then
                                               fetches the blob from ntfy and decrypts
        ▼
[app: decrypt → verify HMAC → render notification on the right channel/sound]
```

**Two delivery paths, one source of truth.** When the app is in the foreground it holds a persistent **SSE** connection to the alerts topic — zero latency, no Google involved. When the app is killed, Android won't let it keep a socket open, so Portma *also* fires a tiny **FCM** "doorbell" message. FCM wakes the native service, which pulls the actual (encrypted) payload from ntfy and posts the notification. The Android app's native `GuardCore` is the shared brain both paths funnel through, so the notification looks identical regardless of route.

**Why the FCM size budget matters.** FCM caps a message at ~4 KB. Portma keeps small alerts *inline* in the doorbell (so they show instantly even if ntfy is briefly slow) but sends large payloads (metrics with a full process list, port snapshots) as a doorbell-only signal and lets the app fetch the big blob from ntfy. The budgets live in `watcher.js` (`FCM_INLINE_MAX ≈ 2900`, larger payloads up to ~32 KB go via fetch). If you self-host ntfy, set its `message-size-limit` comfortably above that (e.g. `64K`) so nothing is trimmed.

**Heartbeats.** Every ~30 seconds the watcher emits an encrypted `heartbeat`. The app uses it as a liveness signal: miss enough of them and the app concludes the server is unreachable (see §9).

---

## 4. The encryption & trust model

There are **four independent secrets**, all generated by Portma and stored encrypted in the registry. You never invent or type any of them.

| Secret | Protects | Direction |
|--------|----------|-----------|
| **E2E key** (AES-256-GCM, 32 bytes) | Confidentiality of every message both ways | both |
| **HMAC secret** (SHA-256) | Authenticity of server→phone messages | VPS → phone |
| **Ed25519 device keypair** | Authenticity of phone→VPS commands | phone → VPS |
| **TOTP secret** | A live second factor on state-changing commands | phone → VPS |

### Wire format (both directions)

```
plaintext JSON  ──AES-256-GCM──►  [ iv:12B ][ authTag:16B ][ ciphertext ]  ──base64──►  ntfy body
```

ntfy (and anyone watching it) sees only base64 ciphertext. Without the E2E key the blob is meaningless, and the GCM auth tag means it can't even be modified undetected.

### Server → phone authenticity (HMAC)

Before encrypting, the watcher adds `hmac_ts` (timestamp) and `hmac_sig = HMAC_SHA256(hmac_ts + ":" + payloadWithoutSig)` to the payload. The app recomputes it after decrypting and rejects anything that doesn't match or is older than 90 seconds. This stops a replay or a forged "all clear."

### Phone → VPS authenticity (Ed25519 + TOTP)

A command the app sends is:

```json
{ "command": "...", "payload": { ... }, "totp": "123456", "timestamp": 1718000000000, "signature": "<base64 Ed25519>" }
```

- **`signature`** signs exactly `JSON.stringify({ command, payload, timestamp })`. The server verifies it against the **registered device's public key** in `registry.mobileDevices[]`. An unregistered key is silently dropped — pairing is what authorises a phone.
- **`timestamp`** must be within **±90 s** of server time (replay window).
- **`totp`** must be a currently-valid code for **state-changing** commands (`set_watcher_mode`, `ignore_port`, `set_threshold`). Read-only commands (`get_metrics`, etc.) need only the signature. The server allows a ±1 time-step window (otplib `window: 1`) so a code that ticks over mid-flight still verifies.

So to forge a command an attacker would need the E2E key **and** a registered device's private key **and** a live TOTP — three independent secrets.

### Login to the dashboard

Password **+ TOTP** (or a one-time recovery code) → a **30-minute hard session token** with no sliding extension. The registry is AES-256-GCM encrypted with a **PBKDF2 (310 000-iteration, SHA-256)** key derived from your password; the recovery code is SHA-256 hashed; every secret comparison uses `crypto.timingSafeEqual`.

---

## 5. Pairing the phone (auto-topics)

Older versions made you invent ntfy topic names and paste them into both the server config and the app — which drifted constantly and broke decryption. **2.4 generates everything itself:**

- An **alerts topic** (`pma_a_<random>`) the server publishes to.
- A **commands topic** (`pma_c_<random>`) the server listens on.
- The **E2E key** and **HMAC secret**.

All four are created at `portma setup` and stored *encrypted* in the registry (never in plain `config.json`). To get them onto the phone:

```bash
portma guard-pairing
```

This prints a **QR code + JSON bundle** containing the ntfy URL, both topics, the E2E key, and the HMAC secret. Scan it in the app's pairing screen (or paste the JSON) and you're connected. During pairing the app also registers its **Ed25519 public key** with the server so its commands will be accepted.

```bash
portma ntfy-rotate     # generate brand-new topics + keys (incident response / lost phone)
portma ntfy-url <url>  # point at a different ntfy server
```

After a rotate, the old bundle is dead — re-run `guard-pairing` and re-scan. Because the topics are derived from one stable watcher token and written atomically, the "topic drift / No Ntfy topic configured" class of bug is gone.

---

## 6. Alert catalogue — everything that notifies you

Each message has a `type`. The app maps types to **notification channels** (each with its own importance and sound) and a **tier**.

| `type` | Tier | Fires when |
|--------|------|-----------|
| `heartbeat` | silent | Liveness ping (~30 s) — not shown, used for reachability |
| `server_metrics` | info | A metrics snapshot (CPU/RAM/disk/net + processes) arrived |
| `port_event` / `alert` | warning | An unregistered/unknown port appeared (Alert mode) |
| `port_snapshot` | info | Full list of registered apps + ports (on request) |
| `threshold_breach` (warn) | **warning** | A metric crossed its **warn** level |
| `threshold_breach` (danger) | **danger** | A metric crossed its **danger** level |
| `lockdown` | **danger** | Lockdown killed a rogue process on a port |
| `auth_failure` / `auth_fail` | **danger** | Failed login / sudo / su, or a wrong Portma password (see §7) |
| `ssh_login` | warning→danger | A successful SSH login from a **new IP** (root escalates to danger) |
| `command_error` | warning | A command you sent failed server-side (with the reason) |
| `command_ack` | silent | Confirms a state-changing command was applied (drives the app's fast confirmation) |
| *server unreachable* | **danger** | Generated *on the phone* when heartbeats stop (see §9) |

**Tiers** drive presentation:
- **info / silent** — quiet, no sound interruption.
- **warning** — heads-up banner with the warning channel sound.
- **danger** — high-importance, distinct danger sound, and (if you've opted in) a full-screen takeover when the phone is locked (§10).

---

## 7. Wrong-password & intrusion triggers

Portma treats authentication events as first-class security signals. All of these raise a **danger**-tier alert (the highest priority, red, with the danger sound):

1. **Wrong Portma password** — a failed dashboard/API login (bad password or bad TOTP) is reported as an `auth_failure`. This is deliberately danger-tier: a wrong password on your control plane is exactly when you want your phone to buzz hard. (Promoted to danger in 2.4 — it used to be a quieter alert.)

2. **Failed SSH login (any user)** — every failed SSH password attempt or invalid-user attempt against *any* account on the VPS, with the **username and source IP**.

3. **Failed `sudo` / `su`** — a failed privilege escalation for any account.

4. **New successful SSH login** — a *successful* login from an **IP you've never logged in from before**. IPs you've used before stay silent. A successful **root** login from a new IP escalates to danger.

**Anti-spam.** A brute-force flood is coalesced — Portma sends **one alert per attacker IP every 5 minutes** instead of one per attempt, so a password-spray attack can't bury your phone in thousands of notifications. Bot-style bursts are aggregated into a single "N failed attempts from X" message.

**Successful-login alert mode** is configurable (failed-login alerts are always on):

```bash
portma config --key ssh-login-alerts --value new   # new IPs only (default)
portma config --key ssh-login-alerts --value all   # every successful login
portma config --key ssh-login-alerts --value off   # disable successful-login alerts
```

**Access requirement.** The auth log is root-owned, so Portma's user must be in the `adm` and/or `systemd-journal` group. `portma setup` adds this (effective after the next login or `sudo systemctl restart portma`). If Portma can't read the log it logs one warning and stays quiet rather than failing — login alerts are simply disabled until access is granted.

---

## 8. The threshold system (CPU / RAM / disk / network)

A small bundled **metrics agent** (a native binary supervised by `server.js`) samples the machine and the per-process table on a short interval and hands it to the watcher, which both pushes a `server_metrics` snapshot and checks it against your thresholds.

### Metrics and levels

| Metric | Key | Unit |
|--------|-----|------|
| CPU | `cpu` | percent |
| RAM | `ram` | percent |
| Disk | `disk` | percent |
| Network in | `net_in` | bytes/sec (configured in Mbps in the app) |
| Network out | `net_out` | bytes/sec |

Each metric has two levels: **`warn`** (heads-up) and **`danger`** (high-priority takeover-eligible). Crossing a level emits a `threshold_breach` carrying the metric, level, the live `value`, and the configured `threshold` it crossed.

### Setting thresholds

**From the phone** (the intended path): open the threshold editor, drag a metric's warn/danger sliders, save. The app sends a signed, TOTP-gated `set_threshold` command per change; the server applies it and replies with a `command_ack`, which the app uses to confirm instantly.

**From the CLI / comms-test harness**, the same command shape:

```
set_threshold  →  { "metric": "cpu", "level": "warn", "value": 80 }
```

### How a breach reaches you (test it end-to-end)

1. In the app, set e.g. CPU **danger = 50%**.
2. On the VPS, run the stress app and spike CPU:
   ```bash
   node tools/stress-test/stress.js
   curl -X POST 'http://127.0.0.1:4500/cpu?cores=4&seconds=60'
   curl -X POST 'http://127.0.0.1:4500/ram?mb=800'     # also test RAM
   ```
3. The agent attributes the load to the stress process (it runs the load *inside* its own PID), the watcher sees CPU cross 50%, and a **danger** `threshold_breach` lands on your phone. `curl .../cpu/stop` and `.../ram/free` to recover.

This also exercises **per-app** attribution: the snapshot's process list marks Portma-registered apps, so you can see which app is responsible for the load.

### Server Health cards

The app's Server Health screen renders each metric as a bar with **warn** and **danger** ticks drawn from the thresholds in the live snapshot (not hard-coded defaults). For percentage metrics the ticks sit at their percent positions; network is scaled against its configured danger limit, so on a quiet network the bar reads low with the ticks out toward the configured ceiling — that's expected, not a bug.

---

## 9. Server-unreachable detection

Because the watcher heartbeats every ~30 s, the *absence* of heartbeats is itself a signal. The app runs a watchdog: if no heartbeat (and no other message) arrives for the stale window (~100 s), it transitions the server from *reachable* to *unreachable* and raises a **danger** alarm — the VPS is down, the network is cut, or Portma crashed. The alarm fires once on the reachable→unreachable transition (not repeatedly), and clears when messages resume. This is the one danger alert *generated on the phone* rather than pushed from the server (the server obviously can't tell you it's down).

---

## 10. Full-screen danger alerts (Android)

Danger-tier events can **take over the screen** — but Android only allows the full takeover when the **phone is locked / screen off**. When you're actively using an unlocked phone, Android (by policy, for non-call apps) downgrades a full-screen intent to a **heads-up banner**. That's the maximum allowed and is correct behaviour, not a bug.

- The feature is **opt-in** (off by default): Settings → *Full-screen danger alerts*. Toggling it on also prompts the Android 14+ "Full-screen notifications" permission.
- It applies to **danger** events only (lockdown, threshold danger, intrusion, server-unreachable) — never warnings.
- **To see the takeover:** lock the phone, then trigger a danger event (e.g. stop the VPS and wait ~100 s, or spike CPU past the danger threshold). Unlocked → heads-up banner; locked → screen wakes to the alert.

Why opt-in: it requires a sensitive permission, Google reviews its use, and a false-positive full-screen takeover is jarring — so the user decides.

---

## 11. Commands you can send from the phone

| Command | Auth required | Payload | Effect |
|---------|---------------|---------|--------|
| `set_watcher_mode` | sig **+ TOTP** | `{"mode":"alert"｜"lockdown"}` | Switch Alert ↔ Lockdown |
| `ignore_port` | sig **+ TOTP** | `{"port":8080,"reason":"VS Code tunnel"}` | Add a port to portma's ignore list (same list as the CLI/dashboard; the reason is stored as the label). The port stays in the snapshot with `ignored:true`. |
| `set_threshold` | sig **+ TOTP** | `{"metric":"cpu","level":"warn","value":80}` | Retune a threshold |
| `acknowledge_alarm` | sig only | `{"port":8080}` | Silence/ack a firing alarm |
| `get_metrics` | sig only | `{"limit":20}` | Request a fresh metrics snapshot |
| `get_port_snapshot` | sig only | `{}` | Request the registered-apps/ports list |
| `get_recent_events` | sig only | `{"limit":50}` | Request recent port events |

State-changing commands (the first three) return a `command_ack` echoing the request id, which the app matches to confirm the change landed. Anything that fails server-side returns a `command_error` with the reason.

---

## 12. Testing it all

- **Without a phone:** open [tools/comms-test.html](../tools/comms-test.html) in a browser. Paste the `guard-pairing` bundle (or scan the QR), and you can receive live alerts over SSE, inject self-test messages, and send fully signed+encrypted commands — it implements the exact same wire format as the app.
- **Thresholds:** the [stress app](../tools/stress-test/stress.js) (see §8) spikes CPU/RAM on demand.
- **Intrusion alerts:** from another machine, `ssh baduser@your-vps` with a wrong password a few times, or a wrong Portma password on the dashboard — you should get danger alerts (coalesced if you spam them).
- **Server-unreachable:** stop the VPS / `sudo systemctl stop portma` and wait ~100 s.

If an alert decrypts and verifies in the comms-test harness but not on the phone, the phone's pairing is stale — re-run `portma guard-pairing` and re-scan. If neither receives it, check the watcher log line `[watcher] ntfy ✓ <type> → <target> (<status>)` to confirm the server actually published.

---

## 13. The Portma Guard app — full feature reference

Everything a user can do **inside the Portma Guard Android app**. The app is the encrypted remote for your VPS — it never talks to the dashboard, only to ntfy.

### Pairing & device identity
- **Scan-to-pair** — point the camera at the QR from `portma guard-pairing` to load the ntfy URL, both topics, the E2E key, and the HMAC secret in one step.
- **Device keypair** — on setup the app generates its own **Ed25519** keypair; the private key never leaves the phone. The public key is registered with the server so the phone's commands are trusted.
- **Re-pair / re-scan** — Settings → *Re-pair with server* / *Re-scan pairing QR* / *Scan new QR code* to reconnect after a server-side rotate.
- **View public key** — Settings → *View public key*, for manual registration (`portma mobile-pair --pubkey …`).

### Alerts feed (home)
- **Live alert list** — every notification (port events, lockdown, threshold breaches, intrusions/auth-fails, SSH logins, command errors, **VPS offline / back-online**), newest first, each expandable for full detail.
- **Port log** with filter chips — **All / Registered / Stopped / Detected / Killed** — backed by a live snapshot.
- **Ignore a port from the phone** — tap a port, give it a name/reason; it's added to the **server's** ignore list (the same one the CLI/dashboard use) and shows an **IGNORED** badge. The server confirms with a `command_ack`.
- **Watcher mode toggle** — flip **Alert ↔ Lockdown** from the header (signed + TOTP-gated).

### Server Health
- **Live metrics** — CPU, RAM, disk, and network cards with warn/danger tick marks, plus a 5-minute CPU sparkline. Auto-refreshes every 5s while open.
- **Top processes** — sortable by CPU or RAM, with Portma-registered apps highlighted; tap one for details and to set a per-process threshold.
- **Threshold editor** — drag warn/danger sliders per metric and save; each change is sent as a signed `set_threshold` command and confirmed by the server.

### Authenticator (TOTP)
- The app shows your **live 6-digit TOTP codes** — it doubles as your authenticator for logging into the Portma dashboard, so you don't need a separate authenticator app.

### Encrypted backup & restore
- **Create backup** — exports **all** of the app's secrets (ntfy topics, E2E key, HMAC secret, the device Ed25519 keypair, and the TOTP secret) into a single encrypted **`.portmanbackup`** file.
- **Encryption** — the file is sealed with **AES-256-GCM** using a key derived from a backup password via **PBKDF2 (100k rounds)**; format `pmg1.{iterations}.{base64url(salt+iv+tag+ciphertext)}`. The app verifies it can re-decrypt before handing you the file, so a backup is never silently corrupt.
- **Restore** — import a `.portmanbackup` on a new phone and enter the password to recover the full pairing instantly (great for upgrading phones).
- ⚠️ **No recovery if the password is lost** — store the backup password separately from the file. *Last backup* time is shown in Settings.

### App-lock security
- **Pattern lock** — set/change an unlock pattern; *Require pattern on open* forces it after every launch.
- **Biometric unlock** — Face ID / fingerprint.
- **Auto-lock** — locks the app after a configurable idle time; *Lock app now* locks immediately.

### Reveal secrets
- A protected screen to view the **E2E key**, **HMAC secret**, and **device public key** when you need them for manual setup or debugging.

### Settings (everything you can change)
- **Notifications:** *Background service* (keeps the persistent connection alive), *Full-screen danger alerts* (opt-in screen-takeover when the phone is **locked** — see §10).
- **Connection:** view *Ntfy alerts topic*, *Ntfy commands topic*, *Ntfy server URL*; *Re-pair with server*.
- **Credentials:** *E2E encryption key*, *HMAC secret*, *Change TOTP secret*, *View public key*.
- **Security:** *Change pattern*, *Require pattern on open*, *Auto-lock after*.
- **Backup:** *Create backup*, *Restore from backup*, *Last backup*.
- **About:** *App version*, *Open source on GitHub*, *Portma server*.

### Notifications behaviour
- Distinct channels/sounds per tier (info / warning / **danger**); danger events can take over the screen when the phone is locked (§10). The app also detects **server-unreachable** locally from missed heartbeats (§9) and shows offline/online in the feed.

### Commands the app can send (all signed)
Lockdown/alert mode, ignore port, set threshold, acknowledge alarm, and read-only requests (metrics, port snapshot, recent events) — see [§11](#11-commands-you-can-send-from-the-phone) for the auth each requires.

---

*This document describes behaviour as of v2.4.x. The CLI/dashboard mechanics live in [USAGE.md](../USAGE.md); the deployment quick-start and `config.js` customisation live in [README.md](../README.md).*

