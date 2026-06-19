// ================================================================
// PORTMAN ENGINE — watcher.js
// 15-second polling for unauthorized ports
// Alert mode: notify + log
// Lockdown mode: kill PID + notify + log (60s grace period)
// Reads ntfyTopic from watcher.key (always-on, session-independent)
// ================================================================

const crypto    = require("crypto");
const fetch     = require("node-fetch");
const fs        = require("fs");
const path      = require("path");
const { spawn } = require("child_process");
const cfg       = require("../config");
const reg       = require("./registry");
const auth      = require("./auth");
const scanner   = require("./scanner");

// ── Watcher state ─────────────────────────────────────────────
let _watcherInterval = null;
let _mode            = "alert";      // "alert" | "lockdown"
let _gracePending    = new Map();    // port → { pid, procName, since }
let _ntfyTopic       = null;
let _watcherToken    = null;
let _e2eKey          = null;         // Buffer, 32 bytes — AES-256-GCM key
let _hmacSecret      = null;         // string — HMAC-SHA256 signing secret
let _ntfyBaseUrl     = "https://ntfy.sh";
let _cachedRegistry  = null;
let _commandsTopic   = null;
let _commandsPoller  = null;
let _commandIgnoredPorts = new Set();
let _commandIgnoredReasons = new Map(); // port -> reason label (for snapshot)
let _pendingThresholds = []; // queue — the app sends warn+danger back-to-back
const _eventLog = [];
const _pidConflictAlerts = new Map(); // port -> last alert ms (15 min cooldown)
let _lastSigFailAlert = 0;            // invalid-signature notification cooldown

// ── Replay nonce cache ────────────────────────────────────────
// Stores "timestamp:sig_prefix" for each command seen within the ±90s window.
// Pruned on each processCommand call so it stays small.
const _seenNonces = new Set();

// ── Initialize watcher (loads watcher.key) ───────────────────
function initWatcher(watcherToken, registry) {
  _watcherToken = watcherToken;
  if (registry) _cachedRegistry = registry;
  restoreMode(); // keep lockdown across restarts
  const data = reg.loadWatcherKey(watcherToken);
  if (data?.ntfyTopic) {
    _ntfyTopic = data.ntfyTopic;
    console.log("[watcher] Ntfy alerts enabled.");
  } else {
    console.log("[watcher] No Ntfy topic configured — alerts will be logged only.");
  }
  // Commands topic now lives (encrypted) in watcher.key too — single source of
  // truth. startServer reads it via getCommandsTopic().
  if (data?.ntfyCommandsTopic) _commandsTopic = data.ntfyCommandsTopic;
  // Load E2E key + HMAC from watcher.key if present (session-independent daemon credentials).
  // These are written by 'portman guard-pairing' so the watcher never needs the user session.
  if (data?.e2eKeyHex) {
    _e2eKey = Buffer.from(data.e2eKeyHex, "hex");
    console.log("[watcher] E2E encryption loaded from watcher.key.");
  }
  if (data?.hmacSecret) {
    _hmacSecret = data.hmacSecret;
    console.log("[watcher] HMAC signing loaded from watcher.key.");
  }
  // Restore mobile-ignored ports persisted in watcher.key (session-independent).
  // This is what makes a phone ignore survive a restart with NO login: the
  // scan loop already skips _commandIgnoredPorts.
  if (Array.isArray(data?.mobileIgnoredPorts)) {
    for (const e of data.mobileIgnoredPorts) {
      if (e && typeof e.port === "number") {
        _commandIgnoredPorts.add(e.port);
        _commandIgnoredReasons.set(e.port, e.reason || "mobile");
      }
    }
    if (data.mobileIgnoredPorts.length) {
      console.log(`[watcher] Restored ${data.mobileIgnoredPorts.length} mobile-ignored port(s) from watcher.key.`);
    }
  }
}

// ── Initialize E2E encryption and custom URL from registry ────
function initE2E(portmanPassword) {
  // Load ntfy base URL from plain config (no password needed)
  try {
    const config = reg.loadConfig();
    if (config.ntfyBaseUrl) _ntfyBaseUrl = config.ntfyBaseUrl;
  } catch {}

  // Load E2E key and HMAC secret from encrypted registry
  if (!portmanPassword) return;
  try {
    const registry = reg.loadRegistry(portmanPassword);
    _cachedRegistry = registry;
    if (registry.ntfyE2EKey) {
      _e2eKey = Buffer.from(registry.ntfyE2EKey, "hex");
    }
    if (registry.ntfyHmacSecret) {
      _hmacSecret = registry.ntfyHmacSecret;
    }
    // Reconcile mobile ignores that were persisted to watcher.key while no
    // session was active — fold them into the password-encrypted registry so
    // the CLI/dashboard ignore list matches what the watcher already enforces.
    try {
      const mobileIgnores = reg.getWatcherIgnoredPorts(_watcherToken);
      let added = 0;
      for (const e of mobileIgnores) {
        if (e && typeof e.port === "number" && !(registry.ignoredPorts || []).find((x) => x.port === e.port)) {
          reg.addIgnoredPort(registry, e.port, e.reason || "mobile");
          added++;
        }
      }
      if (added > 0) {
        reg.saveRegistry(registry, portmanPassword);
        console.log(`[watcher] Reconciled ${added} mobile-ignored port(s) into the registry.`);
      }
    } catch {}
    // NOTE: watcher.key is written ONLY through reg.persistWatcherKey() (the
    // single atomic path used by setup / ntfy-init / ntfy-rotate). We no longer
    // write it here — doing so previously dropped the commands topic and could
    // re-introduce token drift.
  } catch {}
}

// Commands topic, loaded from watcher.key by initWatcher (single source of truth)
function getCommandsTopic() { return _commandsTopic; }

// ── E2E key helper (for external callers / testing) ───────────
async function getE2EKey(portmanPassword) {
  try {
    if (!portmanPassword) return null;
    const registry = reg.loadRegistry(portmanPassword);
    return registry.ntfyE2EKey || null;
  } catch { return null; }
}

function setMode(mode) {
  if (!["alert", "lockdown"].includes(mode)) throw new Error("Invalid mode.");
  const prev = _mode;
  _mode = mode;
  // Persist so a server restart keeps lockdown instead of silently reverting
  // to alert (plain config — readable by the session-independent watcher).
  try {
    const config = reg.loadConfig();
    config.watcherMode = mode;
    reg.saveConfig(config);
  } catch {}
  reg.audit("WATCHER_MODE", { from: prev, to: mode });
  console.log(`[watcher] Mode set to: ${mode.toUpperCase()}`);
}

// Restore the persisted mode on boot (called from initWatcher).
function restoreMode() {
  try {
    const config = reg.loadConfig();
    if (config.watcherMode === "alert" || config.watcherMode === "lockdown") {
      _mode = config.watcherMode;
      console.log(`[watcher] Restored persisted mode: ${_mode.toUpperCase()}`);
    }
  } catch {}
}

function getMode() { return _mode; }

// ── Ntfy push notification ────────────────────────────────────
async function sendNtfy({ title, message, priority = 3, tags = [] }) {
  if (!_ntfyTopic) return;
  try {
    // Strip emoji — HTTP headers must be ASCII
    const safeTitle = title.replace(/[^\x00-\x7F]/g, "").trim();

    const parsedMessage = typeof message === "string" ? JSON.parse(message) : message;
    const { hmac_sig, hmac_ts, ...payloadObj } = parsedMessage;

    if (_hmacSecret) {
      const ts  = Date.now();
      const sig = crypto.createHmac("sha256", _hmacSecret)
        .update(`${ts}:${JSON.stringify(payloadObj)}`)
        .digest("hex");
      payloadObj.hmac_sig = sig;
      payloadObj.hmac_ts  = ts;
    } else {
      console.warn(`[watcher] Sending UNSIGNED ${payloadObj.type || "message"} — HMAC secret not loaded. Run portman guard-pairing to fix.`);
    }

    let body = JSON.stringify(payloadObj);

    // Safety guard: an alert-class message must fit the FCM inline budget so it
    // can wake a killed phone. If it doesn't, it'll silently become a doorbell
    // the OS may never deliver while the app is swiped away — warn + audit.
    if (FCM_INLINE_TYPES.has(payloadObj.type) && body.length > FCM_INLINE_MAX) {
      console.warn(`[watcher] ${payloadObj.type} payload ${body.length} chars > FCM inline budget ${FCM_INLINE_MAX} — may not wake a killed app.`);
      reg.audit("NTFY_ALERT_OVERSIZED", { type: payloadObj.type, size: body.length, budget: FCM_INLINE_MAX });
    }

    // Encrypt if E2E key is configured
    if (_e2eKey) {
      const iv        = crypto.randomBytes(12);
      const cipher    = crypto.createCipheriv("aes-256-gcm", _e2eKey, iv);
      const encrypted = Buffer.concat([cipher.update(body, "utf8"), cipher.final()]);
      const tag       = cipher.getAuthTag();
      // Layout: [iv(12)][authTag(16)][ciphertext] → base64
      body = Buffer.concat([iv, tag, encrypted]).toString("base64");
    }

    const headers = {
      "Content-Type": "text/plain",
      "Title":        safeTitle,
      "Priority":     String(priority),
      "Tags":         tags.join(","),
    };

    const target = `${_ntfyBaseUrl}/${_ntfyTopic}`;
    const resp = await fetch(target, {
      method:  "POST",
      headers,
      body,
    });
    if (!resp.ok) {
      // 413 = over ntfy's message size limit (default 4096 bytes) — the
      // message was silently dropped. Surface it loudly.
      console.error(`[watcher] Ntfy REJECTED ${payloadObj.type || "message"}: HTTP ${resp.status} (body ${body.length} chars) → ${target}`);
      reg.audit("NTFY_SEND_REJECTED", { type: payloadObj.type || null, status: resp.status, size: body.length });
    } else {
      // Diagnostic: prove exactly where each message is published.
      console.log(`[watcher] ntfy ✓ ${payloadObj.type || "message"} → ${target} (${resp.status})`);
    }
  } catch (e) {
    console.error(`[watcher] Ntfy send failed → ${_ntfyBaseUrl}/${_ntfyTopic}:`, e.message);
  }
}

function startCommandsListener(commandsTopic, ntfyBaseUrl) {
  if (!commandsTopic) return;
  _commandsTopic = commandsTopic;
  if (ntfyBaseUrl) _ntfyBaseUrl = ntfyBaseUrl;
  if (_commandsPoller) clearInterval(_commandsPoller);

  // Track the last seen message id so each command is fetched exactly once.
  // (since=10s with a 5s interval fetched every message twice — the replay
  // nonce cache rejected the dupe, but it polluted the audit log.)
  let lastCmdId = "";
  let pollFails = 0;
  _commandsPoller = setInterval(async () => {
    try {
      const since = lastCmdId ? encodeURIComponent(lastCmdId) : "10s";
      const url = `${_ntfyBaseUrl || "https://ntfy.sh"}/${_commandsTopic}/json?poll=1&since=${since}`;
      const resp = await fetch(url);
      if (!resp.ok) {
        // A purged/unknown message id can make since=<id> fail forever —
        // after 3 consecutive failures fall back to time-based polling.
        if (++pollFails >= 3 && lastCmdId) {
          console.warn("[commands] poll failing with since=id — resetting to time window");
          lastCmdId = "";
          pollFails = 0;
        }
        return;
      }
      pollFails = 0;
      const text = await resp.text();
      const lines = text.trim().split("\n").filter(Boolean);
      for (const line of lines) {
        try {
          const msg = JSON.parse(line);
          if (msg.id) lastCmdId = msg.id;
          if (msg.message) await processCommand(msg.message);
        } catch {}
      }
    } catch {}
  }, 5000);

  if (_commandsPoller.unref) _commandsPoller.unref();
}

async function processCommand(encryptedBody) {
  try {
    if (!_e2eKey) return;
    const raw = Buffer.from(encryptedBody, "base64");
    if (raw.length < 29) return;

    const iv  = raw.slice(0, 12);
    const tag = raw.slice(12, 28);
    const ct  = raw.slice(28);
    const decipher = crypto.createDecipheriv("aes-256-gcm", _e2eKey, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
    const cmd = JSON.parse(plain);

    const age = Date.now() - Number(cmd.timestamp);
    if (!Number.isFinite(age) || Math.abs(age) > 90000) {
      reg.audit("COMMAND_REPLAY_REJECTED", { command: cmd.command, age });
      return;
    }

    // Replay nonce check — reject exact duplicate (timestamp + sig prefix) within the window
    const nonce = `${cmd.timestamp}:${String(cmd.signature || "").slice(0, 16)}`;
    if (_seenNonces.has(nonce)) {
      reg.audit("COMMAND_REPLAY_REJECTED", { command: cmd.command, reason: "duplicate_nonce" });
      return;
    }
    _seenNonces.add(nonce);
    // Prune stale nonces older than 90s so the set stays bounded
    const cutoff = Date.now() - 90000;
    for (const n of _seenNonces) {
      const ts = Number(n.split(":")[0]);
      if (Number.isFinite(ts) && ts < cutoff) _seenNonces.delete(n);
    }

    const registry = _cachedRegistry;
    if (!registry || !registry.mobileDevices?.length) return;

    const signedData = JSON.stringify({ command: cmd.command, payload: cmd.payload, timestamp: cmd.timestamp });
    let verified = false;
    let deviceId = null;

    // DER/SPKI header for Ed25519 (prepended when a raw 32-byte key is registered)
    const ED25519_SPKI_HEADER = Buffer.from([
      0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);

    for (const device of registry.mobileDevices) {
      try {
        let pubkeyBuf = Buffer.from(device.pubkey.replace("ed25519:", ""), "base64");
        // Auto-wrap raw 32-byte key into DER/SPKI so both old and new registrations work
        if (pubkeyBuf.length === 32) pubkeyBuf = Buffer.concat([ED25519_SPKI_HEADER, pubkeyBuf]);
        verified = crypto.verify(
          null,
          Buffer.from(signedData),
          { key: pubkeyBuf, format: "der", type: "spki" },
          Buffer.from(cmd.signature, "base64")
        );
        if (verified) { deviceId = device.id; break; }
      } catch {}
    }

    if (!verified) {
      reg.audit("COMMAND_SIG_INVALID", { command: cmd.command });
      // Alert the mobile app — someone has the commands topic ID and is trying
      // to send commands. Cooldown 5 min: without it, an attacker spamming the
      // topic turns this alert into a notification bomb on the phone.
      if (Date.now() - _lastSigFailAlert > 5 * 60 * 1000) {
        _lastSigFailAlert = Date.now();
        await sendNtfy({
          title: "portman-security-alert",
          message: JSON.stringify({
            type:    "auth_fail",
            msg:     `Unauthorized command attempt: "${cmd.command}" — device signature invalid. Someone may have your commands topic ID.`,
            timestamp: new Date().toISOString(),
          }),
          priority: 5,
          tags: ["warning", "skull"],
        });
      }
      return;
    }

    const writeCommands = ["set_watcher_mode", "ignore_port", "set_threshold"];
    if (writeCommands.includes(cmd.command)) {
      if (!cmd.totp) {
        reg.audit("COMMAND_NO_TOTP", { command: cmd.command, device: deviceId });
        return;
      }
      const totpValid = auth.verifyTOTP(cmd.totp, registry.totpSecret);
      if (!totpValid) {
        reg.audit("COMMAND_TOTP_INVALID", { command: cmd.command, device: deviceId });
        await sendNtfy({
          title: "portman-security-alert",
          message: JSON.stringify({
            type:    "auth_fail",
            msg:     `Invalid TOTP for command "${cmd.command}" from device ${deviceId}. Possible brute-force attempt.`,
            timestamp: new Date().toISOString(),
          }),
          priority: 5,
          tags: ["rotating_light", "warning"],
        });
        return;
      }
    }

    reg.audit("COMMAND_EXECUTED", { command: cmd.command, device: deviceId, payload: cmd.payload });
    await executeCommand(cmd.command, cmd.payload || {});

    // Direct ACK so the app confirms instantly instead of waiting for the next
    // metrics/alert tick. The app puts a requestId in the payload; we echo it.
    // Only for WRITE commands — reads (get_metrics/...) already return their data,
    // and acking them every 5s would double the traffic.
    const requestId = cmd.payload?.requestId || cmd.requestId;
    if (requestId && writeCommands.includes(cmd.command)) {
      await sendNtfy({
        title: "portman-command-ack",
        message: JSON.stringify({
          type:      "command_ack",
          requestId,
          command:   cmd.command,
          status:    "applied",
          timestamp: new Date().toISOString(),
        }),
        priority: 1,
        tags: [],
      });
    }
  } catch (e) {
    console.error("[commands] processing error:", e.message);
  }
}

async function executeCommand(command, payload) {
  switch (command) {
    case "get_metrics":
      await sendMetricsSnapshot(payload || {});
      break;
    case "get_port_snapshot":
      await sendPortSnapshot();
      break;
    case "get_recent_events":
      await sendRecentEvents(payload || {});
      break;
    case "set_watcher_mode":
      if (["alert", "lockdown"].includes(payload.mode)) {
        setMode(payload.mode);
        console.log(`[commands] watcher mode -> ${payload.mode}`);
      }
      break;
    case "ignore_port":
      if (payload.port) {
        const port = parseInt(payload.port);
        if (!Number.isNaN(port)) {
          // Same as the dashboard/CLI: store a human label/reason with the port.
          const reason = String(payload.reason || payload.name || "mobile").slice(0, 64);
          _commandIgnoredPorts.add(port);
          _commandIgnoredReasons.set(port, reason);
          _gracePending.delete(port);
          // Persist immediately + session-independently in watcher.key. The
          // signed command is its own authorization — no login required.
          try {
            reg.addWatcherIgnoredPort(_watcherToken, port, reason);
          } catch (e) {
            console.log(`[commands] watcher.key ignore persist failed: ${e.message}`);
          }
          // If a session IS active, also mirror into the password-encrypted
          // registry so the CLI/dashboard ignore list stays in sync right away.
          const pw = auth.getSessionPassword();
          if (pw && _cachedRegistry) {
            reg.addIgnoredPort(_cachedRegistry, port, reason);
            reg.saveRegistry(_cachedRegistry, pw);
          }
          console.log(`[commands] ignore port -> ${port} (${reason})`);
        }
      }
      break;
    case "set_threshold":
      if (payload.metric && payload.level && payload.value !== undefined) {
        const value = Number(payload.value);
        const validMetric = ["cpu", "ram", "disk", "net_in", "net_out"].includes(payload.metric);
        const validLevel = ["warn", "danger"].includes(payload.level);
        if (!validMetric || !validLevel || !Number.isFinite(value)) break;
        _pendingThresholds.push({ ...payload, value });
        if (_pendingThresholds.length > 50) _pendingThresholds.shift(); // safety cap
        reg.audit("THRESHOLD_SET_MOBILE", {
          metric: payload.metric,
          level: payload.level,
          value,
          appName: payload.appName || null,
        });
        console.log(`[commands] threshold set -> ${payload.metric} ${payload.level} = ${value}`);
      }
      break;
    case "acknowledge_alarm":
      if (payload.port) _gracePending.delete(parseInt(payload.port));
      break;
  }
}

async function fetchMetricsSnapshot(limit) {
  const url = `http://127.0.0.1:9732/api/snapshot${limit ? `?limit=${encodeURIComponent(limit)}` : ""}`;
  const resp = await fetch(url, { timeout: 5000 });
  if (!resp.ok) throw new Error(`metrics agent returned ${resp.status}`);
  return resp.json();
}

// ── ntfy payload size budgets (plaintext, pre-encryption) ─────
// AES-GCM + base64 inflate plaintext to ~(n + 28) * 4/3 bytes on the wire.
//
// Two budgets, by transport need:
//
// FCM_INLINE_MAX — messages that MUST notify while the app is killed/cold
// (alert, lockdown, threshold_breach, auth_*, pid_conflict) have to ride
// INSIDE the FCM data message, whose hard cap is ~4000 bytes (Firebase's
// limit, not ntfy's). So their plaintext must stay under ~2900. These
// payloads are tiny anyway — this is just the safety ceiling for them.
//
// LARGE_PAYLOAD_MAX — silent, in-app-only payloads (server_metrics,
// port_snapshot, event_log) are NEVER shown as a notification. They're
// viewed foreground over the live SSE stream (or pulled via a poll_request
// wake in the background), so they don't need to fit FCM — only ntfy's
// `message-size-limit`. Keep this comfortably below your self-hosted
// message-size-limit after base64/GCM inflation. With
// message-size-limit: 65536, 32000 plaintext → ~42.7 KB on the wire.
const FCM_INLINE_MAX        = 2900;
const LARGE_PAYLOAD_MAX     = 32000;
const MAX_METRICS_PROCESSES = 60;

// Message types that MUST be delivered as a notification while the app is
// killed/cold — they have to ride inside the FCM data message, so their
// plaintext must stay under FCM_INLINE_MAX. If one ever exceeds it, ntfy
// degrades it to a poll_request and a swiped-away phone won't be woken to
// fetch it — so we surface that loudly instead of failing silently.
const FCM_INLINE_TYPES = new Set([
  "alert", "lockdown", "threshold_breach",
  "auth_fail", "auth_failure", "auth_lockout", "pid_conflict",
]);

// Round floats so the payload stays compact — 15-decimal floats from Go
// bloated server_metrics needlessly.
const r1 = (v) => Math.round(Number(v || 0) * 10) / 10;
const r2 = (v) => Math.round(Number(v || 0) * 100) / 100;

function normalizeMetricsSnapshot(snapshot, maxProcesses = MAX_METRICS_PROCESSES) {
  return {
    type:      "server_metrics",
    cpu:       r2(snapshot.cpu_pct),
    ramUsed:   r1(snapshot.ram_used_mib),
    ramTotal:  r1(snapshot.ram_total_mib || 1),
    diskUsed:  r2(snapshot.disk_used_gb),
    diskTotal: r2(snapshot.disk_total_gb || 1),
    netInBps:  Math.round(Number(snapshot.net?.inbound_bps || snapshot.net_in_bps || 0)),
    netOutBps: Math.round(Number(snapshot.net?.outbound_bps || snapshot.net_out_bps || 0)),
    // server_metrics is silent + viewed foreground over SSE, so it rides the
    // LARGE_PAYLOAD_MAX budget — we can include many processes. The agent
    // already orders by CPU/RAM; sendMetricsSnapshot trims this count down
    // only if the encoded body would exceed the budget.
    processes: (snapshot.processes || []).slice(0, maxProcesses).map((p) => ({
      pid:       p.pid,
      name:      p.name,
      portmaApp: !!p.portma_app,
      cpuPct:    r1(p.cpu_pct),
      ramMiB:    r1(p.ram_mib),
      state:     p.state || "unknown",
      readBytes: Math.round(Number(p.read_bytes || 0)),
      writeBytes:Math.round(Number(p.write_bytes || 0)),
    })),
    alerts:     snapshot.alerts || [],
    thresholds: snapshot.thresholds || null, // current global thresholds (app pre-fills sliders)
    timestamp:  new Date().toISOString(),
  };
}

async function sendMetricsSnapshot(payload) {
  try {
    const snapshot = await fetchMetricsSnapshot(payload.limit || 20);
    // Build with the full process list, then trim the (CPU/RAM-ordered) list
    // until the plaintext fits the large-payload budget. Silent + foreground-
    // viewed, so it can be large — it just has to fit ntfy's message-size-limit.
    let nProc = MAX_METRICS_PROCESSES;
    let body  = JSON.stringify(normalizeMetricsSnapshot(snapshot, nProc));
    while (body.length > LARGE_PAYLOAD_MAX && nProc > 5) {
      nProc = Math.max(5, Math.floor(nProc * 0.7));
      body  = JSON.stringify(normalizeMetricsSnapshot(snapshot, nProc));
    }
    await sendNtfy({
      title: "portman-server-metrics",
      message: body,
      priority: 1,
      tags: [],
    });
  } catch (e) {
    await sendCommandError("get_metrics", e.message || "metrics unavailable");
  }
}

async function sendPortSnapshot() {
  const registry = _cachedRegistry || { apps: [] };
  const registeredApps = reg.activeApps(registry).map((app) => ({
    name:       app.name,
    port:       app.port,
    category:   app.category || null,
    runtime:    app.runtime || null,
    status:     app.status || "active",
    visibility: app.visibility || "public",
    pid:        app.pid || null,
    updatedAt:  app.updatedAt || app.registeredAt || null,
  }));

  let apps = registeredApps;
  let source = "registry";
  let error = null;

  // Authoritative ignore list: persisted registry entries + this-session mobile
  // ignores. The app reads `ignored` straight off the snapshot so its badge is
  // the server's truth (it also reflects ignores done from the CLI/dashboard).
  const ignoreEntries = registry.ignoredPorts || [];
  const ignoreReasonFor = (port) => {
    const e = ignoreEntries.find((x) => x.port === port);
    if (e) return e.reason || "manual";
    if (_commandIgnoredReasons.has(port)) return _commandIgnoredReasons.get(port);
    return _commandIgnoredPorts.has(port) ? "mobile" : null;
  };

  try {
    const ports = await scanner.scanPorts(registry);
    apps = ports.map((p) => {
      const reason = ignoreReasonFor(p.port);
      return {
      name:       p.appName || p.procName || "unknown",
      port:       p.port,
      category:   p.category || null,
      runtime:    p.runtime || null,
      status:     p.isSystem ? "system" : p.status || "unknown",
      visibility: p.isLocal ? "localhost" : "public",
      pid:        p.pid || p.actualPid || null,
      isSystem:   !!p.isSystem,
      isLocal:    !!p.isLocal,
      inRegistry: !!p.inRegistry,
      ignored:    reason !== null,
      ignoreReason: reason,
      procName:   p.procName || null,
      domain:     p.domain || null,
      };
    });
    source = "live_scan";
  } catch (e) {
    error = e.message || "live scan unavailable";
  }

  // Byte-cap: the encrypted message must stay under ntfy's message-size-limit
  // or the POST is rejected (413) and nothing comes back. port_snapshot is
  // silent + viewed foreground over SSE, so it rides the large-payload budget
  // and only trims on very large VPSes. Drop the duplicate registeredApps array
  // and trim the app list until it fits.
  const build = (list) => JSON.stringify({
    type:      "port_snapshot",
    mode:      _mode,
    apps:      list,
    count:     apps.length, // true total even if the list was trimmed
    source,
    error,
    timestamp: new Date().toISOString(),
  });

  // Order: registry apps first, then non-system, then system — so if we have
  // to trim, the user's own apps are always kept and system noise drops first.
  const rank = (a) => (a.inRegistry ? 0 : a.isSystem ? 2 : 1);
  apps = apps.slice().sort((a, b) => rank(a) - rank(b));

  let list = apps;
  let body = build(list);
  while (body.length > LARGE_PAYLOAD_MAX && list.length > 1) {
    // Keep registry/non-system apps first; drop trailing (usually system) ones
    list = list.slice(0, Math.max(1, Math.floor(list.length * 0.8)));
    body = build(list);
  }
  if (list.length < apps.length) {
    body = build(list).replace(/}$/, `,"truncated":${apps.length - list.length}}`);
  }

  await sendNtfy({
    title: "portman-port-snapshot",
    message: body,
    priority: 1,
    tags: [],
  });
}

function readRecentAuditEvents(limit) {
  try {
    const max = Math.max(1, Math.min(Number(limit) || 50, 200));
    if (!fs.existsSync(reg.AUDIT_PATH)) return [];
    return fs.readFileSync(reg.AUDIT_PATH, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .slice(-max)
      .map((line) => {
        try { return JSON.parse(line); }
        catch { return null; }
      })
      .filter(Boolean);
  } catch {
    return [];
  }
}

async function sendRecentEvents(payload) {
  // Byte-cap: the POST must stay under ntfy's message-size-limit. event_log is
  // silent + viewed foreground over SSE, so it rides the large-payload budget.
  // Drop oldest entries until it fits.
  let events = _eventLog.slice(-(payload.limit || 50));
  let audit  = readRecentAuditEvents(payload.limit || 50);
  const build = () => JSON.stringify({
    type:      "event_log",
    events,
    portEvents: events,
    audit,
    timestamp: new Date().toISOString(),
  });
  let body = build();
  while (body.length > LARGE_PAYLOAD_MAX && (events.length > 0 || audit.length > 0)) {
    if (audit.length >= events.length) audit = audit.slice(1);
    else events = events.slice(1);
    body = build();
  }
  await sendNtfy({
    title: "portman-event-log",
    message: body,
    priority: 1,
    tags: [],
  });
}

async function sendCommandError(command, error) {
  await sendNtfy({
    title: "portman-command-error",
    message: JSON.stringify({
      type:      "command_error",
      command,
      error,
      timestamp: new Date().toISOString(),
    }),
    priority: 2,
    tags: ["warning"],
  });
}

function consumePendingThreshold() {
  // Returns ALL queued thresholds and clears the queue.
  // Shape: { threshold: first|null, thresholds: [...] } — `threshold` kept
  // for older Go agents that apply one per poll.
  const all = _pendingThresholds;
  _pendingThresholds = [];
  return { threshold: all[0] || null, thresholds: all };
}

// ── Single watcher tick ───────────────────────────────────────
async function watcherTick(registry) {
  // Direct scan — CAP_NET_ADMIN (via systemd) gives full PID info,
  // no sudo session needed. Falls back to /proc/net/* without it.
  let activePorts;
  try {
    const sockets = await scanner.getActiveSockets();
    activePorts = new Map(sockets.map((s) => [s.port, { port: s.port, pid: s.pid, procName: s.procName }]));
  } catch { return; } // Can't scan right now — skip tick

  const registeredPorts = new Set(reg.activeApps(registry).map((a) => a.port));
  const ignoredPorts    = new Set(reg.getIgnoredPorts(registry));
  const now             = Date.now();

  // Find ports that are active but NOT in registry and NOT system/ignored
  for (const [port, info] of activePorts) {
    if (cfg.isSystemPort(port)) continue;
    if (_commandIgnoredPorts.has(port)) { _gracePending.delete(port); continue; }
    if (ignoredPorts.has(port)) { _gracePending.delete(port); continue; }
    if (registeredPorts.has(port)) {
      _gracePending.delete(port);
      continue;
    }

    // Unknown port
    if (!_gracePending.has(port)) {
      _gracePending.set(port, { ...info, since: now });
      continue;
    }

    const pending    = _gracePending.get(port);
    const ageSeconds = (now - pending.since) / 1000;

    if (ageSeconds < cfg.LOCKDOWN_GRACE_SECONDS) continue;

    // Grace period expired — act
    const eventData = {
      port,
      pid:        pending.pid,
      procName:   pending.procName,
      ageSeconds: Math.round(ageSeconds),
    };

    if (_mode === "lockdown" && pending.pid) {
      const pid = pending.pid;

      // Only attempt kill if we have permission over the target
      // (running under systemd with CAP_KILL, or same-user process).
      // Signal 0 tests permission without sending anything.
      let canKill = true;
      try {
        process.kill(pid, 0);
      } catch (e) {
        // ESRCH = process already exited; nothing to kill, just drop it.
        if (e.code === "ESRCH") { _gracePending.delete(port); continue; }
        canKill = false; // EPERM — we lack CAP_KILL over this process
      }

      if (!canKill) {
        reg.audit("LOCKDOWN_KILL_NO_CAPABILITY", { port, pid });
        console.log(`[watcher] Lockdown: would kill PID ${pid} but running without CAP_KILL`);
        // Still send the alert — user needs to know
        await sendNtfy({
          title:   "PORTMAN LOCKDOWN Kill Unavailable",
          message: JSON.stringify({
            type:      "alert",
            port,
            pid,
            procName:  pending.procName || "unknown",
            msg:       "Unauthorized port detected but lockdown kill unavailable — run 'portma install-service' for CAP_KILL.",
            uptime:    Math.round(ageSeconds),
            timestamp: new Date().toISOString(),
            mode:      _mode,
          }),
          priority: 5,
          tags:     ["rotating_light", "warning"],
        });
        _gracePending.set(port, { ...pending, lastAlertAt: now });
        continue;
      }

      try {
        // CAP_KILL grants this when running as portman system user — no sudo
        process.kill(pid, "SIGTERM");
        // Give 5 seconds then SIGKILL if still running
        setTimeout(() => {
          try { process.kill(pid, "SIGKILL"); } catch {}
        }, 5000);
        _gracePending.delete(port);

        reg.audit("LOCKDOWN_KILL", eventData);
        console.log(`[watcher][LOCKDOWN] Port ${port} killed — PID ${pid} (${pending.procName}) after ${Math.round(ageSeconds)}s`);

        await sendNtfy({
          title:   "PORTMAN LOCKDOWN Port Killed",
          message: JSON.stringify({
            type:      "lockdown",
            port,
            pid:       pid || null,
            procName:  pending.procName || "unknown",
            uptime:    Math.round(ageSeconds),
            timestamp: new Date().toISOString(),
          }),
          priority: 5,
          tags:     ["rotating_light", "no_entry"],
        });
      } catch (e) {
        reg.audit("LOCKDOWN_KILL_FAILED", { port, pid, error: e.message });
        console.error(`[watcher] kill failed for PID ${pid}:`, e.message);
      }

    } else {
      // ALERT only — first alert right after grace expiry, then back off to
      // every 15 min per port (previously re-alerted every ~60s forever,
      // flooding the phone with identical "unknown port" notifications).
      const realertMs = 15 * 60 * 1000;
      const lastAlertAt = pending.lastAlertAt || 0;
      if (now - lastAlertAt < realertMs && lastAlertAt !== 0) continue;

      reg.audit("ALERT_UNKNOWN_PORT", eventData);
      console.log(`[watcher][ALERT] Unknown port ${port} — PID ${info.pid || "?"} (${info.procName}) running for ${Math.round(ageSeconds)}s`);

      await sendNtfy({
        title:   "PORTMAN ALERT Unknown Port",
        message: JSON.stringify({
          type:      "alert",
          port,
          pid:       info.pid || null,
          procName:  info.procName || "unknown",
          uptime:    Math.round((now - pending.since) / 1000),
          timestamp: new Date().toISOString(),
          mode:      _mode,
        }),
        priority: 3,
        tags:     ["warning"],
      });

      _gracePending.set(port, { ...pending, lastAlertAt: now });
    }
  }

  // PID conflict detection — registered PID vs actual PID.
  // Cooldown: a persistent conflict previously alerted EVERY 15s tick.
  for (const app of reg.activeApps(registry)) {
    if (!app.pid) continue;
    const activePort = activePorts.get(app.port);
    if (!activePort || !activePort.pid) continue;
    if (app.pid !== activePort.pid) {
      const lastSent = _pidConflictAlerts.get(app.port) || 0;
      if (now - lastSent < 15 * 60 * 1000) continue;
      _pidConflictAlerts.set(app.port, now);
      reg.audit("PID_CONFLICT", {
        port:          app.port,
        appName:       app.name,
        registeredPid: app.pid,
        actualPid:     activePort.pid,
        procName:      activePort.procName,
      });
      await sendNtfy({
        title:   "PORTMAN PID CONFLICT",
        message: JSON.stringify({
          type:          "pid_conflict",
          port:          app.port,
          appName:       app.name,
          registeredPid: app.pid,
          actualPid:     activePort.pid,
          procName:      activePort.procName,
          timestamp:     new Date().toISOString(),
        }),
        priority: 4,
        tags:     ["warning"],
      });
    }
  }

  // Clean up grace pending entries for ports that closed on their own
  for (const [port] of _gracePending) {
    if (!activePorts.has(port)) {
      _gracePending.delete(port);
    }
  }
}

// ── Start watcher ─────────────────────────────────────────────
function startWatcher(getRegistry) {
  if (_watcherInterval) return;

  console.log(`[watcher] Started — ${cfg.WATCHER_INTERVAL_SECONDS}s interval, mode: ${_mode}`);

  _watcherInterval = setInterval(async () => {
    try {
      const registry = getRegistry();
      if (registry) {
        _cachedRegistry = registry;
        await watcherTick(registry);
      }
    } catch (e) {
      console.error("[watcher] Tick error:", e.message);
    }
  }, cfg.WATCHER_INTERVAL_SECONDS * 1000);

  if (_watcherInterval.unref) _watcherInterval.unref();
}

function stopWatcher() {
  if (_watcherInterval) {
    clearInterval(_watcherInterval);
    _watcherInterval = null;
    console.log("[watcher] Stopped.");
  }
}

// ── Auth failure alert ────────────────────────────────────────
// A wrong portman password is a possible intrusion attempt — treated as a
// DANGER alert (priority 5 + rotating_light), same tier as lockdown.
async function alertAuthFailure(reason) {
  reg.audit("AUTH_FAIL_ALERT", { reason });
  await sendNtfy({
    title:   "PORTMAN Auth Failure",
    message: JSON.stringify({
      type:      "auth_failure",
      reason,
      timestamp: new Date().toISOString(),
    }),
    priority: 5,
    tags:     ["rotating_light", "lock"],
  });
}

// ── Account lockout alert ─────────────────────────────────────
async function alertAccountLockout(ip, retryAfter) {
  reg.audit("AUTH_LOCKOUT_ALERT", { ip, retryAfter });
  await sendNtfy({
    title:   "PORTMAN Auth Lockout",
    message: JSON.stringify({
      type:      "auth_lockout",
      ip,
      retryAfter,
      retryMins: Math.ceil(retryAfter / 60),
      timestamp: new Date().toISOString(),
    }),
    priority: 4,
    tags:     ["lock"],
  });
}

// ── Heartbeat ─────────────────────────────────────────────────
let _heartbeatInterval          = null;
const DEFAULT_HEARTBEAT_SECONDS = 30; // faster "VPS alive" detection (was 60)

function startHeartbeat(intervalSeconds) {
  if (_heartbeatInterval) clearInterval(_heartbeatInterval);
  const seconds = intervalSeconds || DEFAULT_HEARTBEAT_SECONDS;
  const ms = seconds * 1000;

  _heartbeatInterval = setInterval(async () => {
    try {
      await sendNtfy({
        title:   "portman-heartbeat",
        message: JSON.stringify({
          type:            "heartbeat",
          uptime:          Math.floor(process.uptime()),
          intervalSeconds: seconds, // app uses this to time its "VPS offline" alarm
          timestamp:       new Date().toISOString(),
          mode:            _mode,
          version:         cfg.PORTMAN_VERSION,
        }),
        priority: 1,
        tags:     [],
      });
    } catch (e) {
      console.error("[heartbeat] send failed:", e.message);
    }
  }, ms);

  if (_heartbeatInterval.unref) _heartbeatInterval.unref();
  console.log(`[heartbeat] Started — interval: ${intervalSeconds || DEFAULT_HEARTBEAT_SECONDS}s`);
}

function stopHeartbeat() {
  if (_heartbeatInterval) { clearInterval(_heartbeatInterval); _heartbeatInterval = null; }
}

// ── Threshold breach watcher ─────────────────────────────────
// Polls the Go metrics agent and pushes NEW threshold alerts to ntfy
// proactively — previously breaches only rode along inside server_metrics
// responses, so nothing fired unless the app happened to request metrics.
let _alertsInterval = null;
let _lastAlertTime  = "";                 // newest alert timestamp already sent
const _alertCooldown = new Map();         // "metric:level" -> last sent ms (anti-spam)
const ALERT_COOLDOWN_MS = 10 * 60 * 1000; // resend same breach at most every 10 min

function startAlertsWatcher(intervalSeconds = 30) {
  if (_alertsInterval) return;
  _alertsInterval = setInterval(async () => {
    try {
      const snapshot = await fetchMetricsSnapshot(1);
      const alerts = snapshot.alerts || [];
      for (const a of alerts) {
        if (!a.time || a.time <= _lastAlertTime) continue; // already handled
        const key = `${a.metric}:${a.level}`;
        const lastSent = _alertCooldown.get(key) || 0;
        if (Date.now() - lastSent < ALERT_COOLDOWN_MS) continue;
        _alertCooldown.set(key, Date.now());
        await sendNtfy({
          title:    `PORTMAN ${a.level === "danger" ? "DANGER" : "Warning"}: ${a.metric}`,
          message:  JSON.stringify({
            type:      "threshold_breach",
            metric:    a.metric,
            level:     a.level,
            value:     a.value,
            threshold: a.threshold ?? a.limit ?? null, // limit that was crossed (fixes "thresh undefined")
            msg:       a.message,
            timestamp: new Date().toISOString(),
          }),
          priority: a.level === "danger" ? 5 : 4,
          tags:     a.level === "danger" ? ["rotating_light"] : ["warning"],
        });
        reg.audit("THRESHOLD_BREACH_PUSHED", { metric: a.metric, level: a.level, value: a.value });
      }
      if (alerts.length) {
        const newest = alerts.reduce((m, a) => (a.time > m ? a.time : m), _lastAlertTime);
        _lastAlertTime = newest;
      }
    } catch {
      // metrics agent not running — silent, it may simply be stopped
    }
  }, intervalSeconds * 1000);
  if (_alertsInterval.unref) _alertsInterval.unref();
  console.log(`[alerts] Threshold breach watcher started — ${intervalSeconds}s interval`);
}

function stopAlertsWatcher() {
  if (_alertsInterval) { clearInterval(_alertsInterval); _alertsInterval = null; }
}

// ── System-wide auth failure watcher ──────────────────────────
// Watches the OS auth log for FAILED logins to ANY user on the VPS — not just
// portman's own login. Covers failed SSH passwords, invalid users, and failed
// sudo/su. Each is a possible intrusion attempt → DANGER alert (reuses the
// "auth_fail" type so the mobile app already renders it red, no app change).
//
// Source, in order of preference:
//   1. /var/log/auth.log  (Debian/Ubuntu)   — tail -F
//   2. /var/log/secure    (RHEL/CentOS)      — tail -F
//   3. journalctl follow  (systemd journal)  — fallback
//
// Access: these logs are root:adm 0640, so this only works if portman's user
// is in the `adm` (or `systemd-journal`) group. If it can't read any source it
// logs ONE warning and stays quiet — never crashes.
let _sysAuthProc      = null;
let _sysAuthStarted   = false;
const _sysAuthCooldown = new Map();          // "kind:user:ip" -> last sent ms
const SYS_AUTH_COOLDOWN_MS = 5 * 60 * 1000;  // anti-bomb: one alert per actor/5min

// Patterns → { kind, extract(line) → { user, ip } }
const _SYS_AUTH_PATTERNS = [
  { kind: "ssh",  re: /Failed password for (?:invalid user )?(\S+) from ([\w.:]+)/ },
  { kind: "ssh",  re: /Invalid user (\S+) from ([\w.:]+)/ },
  { kind: "ssh",  re: /Connection closed by (?:invalid user \S+ )?authenticating user (\S+) ([\w.:]+).*preauth/ },
  { kind: "sudo", re: /sudo:\s+(\S+).*authentication failure|sudo:\s+(\S+).*incorrect password/ },
  { kind: "su",   re: /(?:^|\s)su(?:\[\d+\])?:.*authentication failure.*user=(\S+)|FAILED su for (\S+)/ },
];

function _matchSysAuthLine(line) {
  for (const p of _SYS_AUTH_PATTERNS) {
    const m = line.match(p.re);
    if (m) {
      const groups = m.slice(1).filter(Boolean);
      const ip   = groups.find((g) => /^[\d.]+$|:/.test(g) && /\d/.test(g)) || null;
      const user = groups.find((g) => g !== ip) || "unknown";
      return { kind: p.kind, user, ip };
    }
  }
  return null;
}

// Real accounts on this box — root + uid>=1000 users with a real login shell.
// A failed login against one of these is high-signal (a real target). Failed
// logins against names NOT here are almost always bot scanning (admin, test,
// oracle, ...) and get aggregated instead of alerted one-by-one.
let _validUsers = null;
function _loadValidUsers() {
  if (_validUsers) return _validUsers;
  _validUsers = new Set(["root"]);
  try {
    for (const line of fs.readFileSync("/etc/passwd", "utf8").split("\n")) {
      const f = line.split(":");
      if (f.length < 7) continue;
      const name = f[0], uid = parseInt(f[2], 10), shell = f[6] || "";
      const realShell = shell && !/(nologin|false)$/.test(shell);
      if (uid >= 1000 && realShell) _validUsers.add(name);
    }
  } catch {}
  return _validUsers;
}

// Aggregated bot-scan counters (flushed on a timer, see startSystemAuthWatcher)
let _botFails = { count: 0, ips: new Set(), since: 0 };
let _sysAuthSummaryTimer = null;
const SYS_AUTH_SUMMARY_MS = 15 * 60 * 1000;

function _flushBotFails() {
  if (_botFails.count === 0) return;
  const { count, ips } = _botFails;
  _botFails = { count: 0, ips: new Set(), since: 0 };
  reg.audit("SYSTEM_AUTH_SCAN_SUMMARY", { attempts: count, uniqueIps: ips.size });
  sendNtfy({
    title: "PORTMAN Login Scanning",
    message: JSON.stringify({
      type: "auth_fail",
      msg:  `${count} failed login attempt(s) from ${ips.size} IP(s) — automated scanning, no real account targeted.`,
      attempts: count,
      uniqueIps: ips.size,
      timestamp: new Date().toISOString(),
    }),
    priority: 3,           // warning, not danger — it's expected internet noise
    tags: ["warning"],
  }).catch(() => {});
}

async function _handleSysAuthLine(line) {
  const hit = _matchSysAuthLine(line);
  if (!hit) return;

  // Bot noise = failed SSH for a user that doesn't exist on the box. Aggregate
  // these so a public VPS getting scanned doesn't bomb the phone. sudo/su and
  // any attempt against a real account are treated as real targets → instant.
  const realTarget = hit.kind !== "ssh" || _loadValidUsers().has(hit.user);
  if (!realTarget) {
    _botFails.count++;
    if (hit.ip) _botFails.ips.add(hit.ip);
    if (!_botFails.since) _botFails.since = Date.now();
    return;
  }

  const key = `${hit.kind}:${hit.user}:${hit.ip || "?"}`;
  const now = Date.now();
  const last = _sysAuthCooldown.get(key) || 0;
  if (now - last < SYS_AUTH_COOLDOWN_MS) return; // same attacker floods — coalesce
  _sysAuthCooldown.set(key, now);

  const where = hit.ip ? ` from ${hit.ip}` : "";
  const what  = hit.kind === "ssh" ? "SSH login" : hit.kind === "sudo" ? "sudo attempt" : "su attempt";
  reg.audit("SYSTEM_AUTH_FAIL", { kind: hit.kind, user: hit.user, ip: hit.ip });
  await sendNtfy({
    title: "PORTMAN System Auth",
    message: JSON.stringify({
      type: "auth_fail",
      msg:  `Failed ${what} for REAL user "${hit.user}"${where} on the VPS. Possible targeted attack.`,
      user: hit.user,
      ip:   hit.ip,
      kind: hit.kind,
      timestamp: new Date().toISOString(),
    }),
    priority: 5,
    tags: ["rotating_light", "skull"],
  });
}

// ── Successful SSH login watcher (opt-in) ─────────────────────
// A SUCCESSFUL login is the higher-value signal: someone got in. We alert on
// new (user@ip) pairs only, so your everyday IPs go quiet after the first time
// and a login from a never-seen IP fires instantly. Root logins escalate to
// danger. Controlled by config.sshLoginAlertMode: "off" | "new" | "all"
// (default "new"). Known pairs persist so a restart doesn't re-alert your IPs.
const _SSH_ACCEPT_RE = /Accepted (password|publickey|keyboard-interactive\/pam) for (\S+) from ([\w.:]+)/;
const _KNOWN_LOGINS_PATH = path.join(reg.PORTMAN_DIR, "known_logins.json");
let _knownLogins = null;

function _loadKnownLogins() {
  if (_knownLogins) return _knownLogins;
  try { _knownLogins = new Set(JSON.parse(fs.readFileSync(_KNOWN_LOGINS_PATH, "utf8"))); }
  catch { _knownLogins = new Set(); }
  return _knownLogins;
}

// Records a login key; returns true if it was newly seen (first time).
function _rememberLogin(key) {
  const known = _loadKnownLogins();
  if (known.has(key)) return false;
  known.add(key);
  try { fs.writeFileSync(_KNOWN_LOGINS_PATH, JSON.stringify([...known]), { mode: 0o600 }); } catch {}
  return true;
}

function _sshAlertMode() {
  try { return reg.loadConfig().sshLoginAlertMode || "new"; } catch { return "new"; }
}

async function _handleSuccessfulLogin(line) {
  const m = line.match(_SSH_ACCEPT_RE);
  if (!m) return;
  const [, method, user, ip] = m;
  const mode = _sshAlertMode();          // "off" | "new" | "all"
  const key  = `${user}@${ip}`;
  const isNew = _rememberLogin(key);     // records + reports first-seen

  if (mode === "off") return;
  if (mode === "new" && !isNew) return;  // known IP — stay quiet
  if (mode === "all") {                  // anti-bomb: chatty reconnects coalesce
    const last = _sysAuthCooldown.get("login:" + key) || 0;
    if (Date.now() - last < SYS_AUTH_COOLDOWN_MS) return;
    _sysAuthCooldown.set("login:" + key, Date.now());
  }

  const isRoot = user === "root";
  const level  = isRoot ? "danger" : "warn";
  reg.audit("SSH_LOGIN", { user, ip, method, isNew, level });
  await sendNtfy({
    title: "PORTMAN SSH Login",
    message: JSON.stringify({
      type:  "ssh_login",
      user, ip, method, level, isNew,
      msg:   `${isRoot ? "ROOT" : user} logged in via SSH from ${ip}${isNew ? " (new IP)" : ""}.`,
      timestamp: new Date().toISOString(),
    }),
    priority: isRoot ? 5 : 4,
    tags: isRoot ? ["rotating_light", "key"] : ["key"],
  });
}

function _spawnSysAuthFollower() {
  // Pick a readable file source first (simplest + most portable to parse).
  const fileSources = ["/var/log/auth.log", "/var/log/secure"];
  for (const file of fileSources) {
    try {
      fs.accessSync(file, fs.constants.R_OK);
      console.log(`[sysauth] Watching ${file} for failed logins (system-wide).`);
      return spawn("tail", ["-n", "0", "-F", file]);
    } catch { /* not readable — try next */ }
  }
  // Fall back to journald follow (needs systemd-journal/adm group to see others).
  try {
    console.log("[sysauth] Watching journald (sshd/sudo/su) for failed logins.");
    return spawn("journalctl", ["-f", "-n", "0", "-o", "cat",
      "_COMM=sshd", "_COMM=sudo", "_COMM=su"]);
  } catch {
    return null;
  }
}

function startSystemAuthWatcher() {
  if (_sysAuthStarted) return;
  _sysAuthStarted = true;

  const proc = _spawnSysAuthFollower();
  if (!proc) {
    console.log("[sysauth] No readable auth source — system-wide login alerts disabled.");
    console.log("[sysauth] Add portman's user to the 'adm' (or 'systemd-journal') group to enable.");
    _sysAuthStarted = false;
    return;
  }
  _sysAuthProc = proc;

  // Periodic flush of aggregated bot-scan noise (idempotent across restarts).
  if (!_sysAuthSummaryTimer) {
    _sysAuthSummaryTimer = setInterval(_flushBotFails, SYS_AUTH_SUMMARY_MS);
    if (_sysAuthSummaryTimer.unref) _sysAuthSummaryTimer.unref();
  }

  let buf = "";
  proc.stdout.on("data", (chunk) => {
    buf += chunk.toString();
    const lines = buf.split("\n");
    buf = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      _handleSysAuthLine(line).catch(() => {});      // failed logins (always on)
      _handleSuccessfulLogin(line).catch(() => {});  // successful logins (opt-in by mode)
    }
  });
  proc.on("error", (e) => {
    console.log(`[sysauth] follower error: ${e.message} — system-wide login alerts disabled.`);
    _sysAuthStarted = false;
  });
  proc.on("exit", (code) => {
    _sysAuthProc = null;
    if (_sysAuthStarted) {
      // Log rotation or transient exit — restart after a short delay.
      console.log(`[sysauth] follower exited (${code}) — restarting in 5s.`);
      _sysAuthStarted = false;
      setTimeout(startSystemAuthWatcher, 5000);
    }
  });
  if (proc.unref) proc.unref();
}

function stopSystemAuthWatcher() {
  _sysAuthStarted = false;
  if (_sysAuthProc) { try { _sysAuthProc.kill(); } catch {} _sysAuthProc = null; }
  if (_sysAuthSummaryTimer) { clearInterval(_sysAuthSummaryTimer); _sysAuthSummaryTimer = null; }
}

// ── Port event push ───────────────────────────────────────────
async function sendPortEvent(eventType, portInfo) {
  _eventLog.push({
    type:      "port_event",
    eventType,
    port:      portInfo.port,
    pid:       portInfo.pid || null,
    procName:  portInfo.procName || portInfo.name || null,
    appName:   portInfo.appName  || null,
    category:  portInfo.category || null,
    runtime:   portInfo.runtime  || null,
    timestamp: new Date().toISOString(),
  });
  if (_eventLog.length > 200) _eventLog.splice(0, _eventLog.length - 200);

  await sendNtfy({
    title:   "portman-port-event",
    message: JSON.stringify(_eventLog[_eventLog.length - 1]),
    priority: 1,
    tags:     [],
  });
}

module.exports = {
  initWatcher,
  initE2E,
  getE2EKey,
  startWatcher,
  stopWatcher,
  setMode,
  getMode,
  alertAuthFailure,
  alertAccountLockout,
  sendNtfy,
  startCommandsListener,
  processCommand,
  consumePendingThreshold,
  startHeartbeat,
  stopHeartbeat,
  startAlertsWatcher,
  stopAlertsWatcher,
  startSystemAuthWatcher,
  stopSystemAuthWatcher,
  getCommandsTopic,
  sendPortEvent,
};
