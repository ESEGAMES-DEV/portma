// ================================================================
// PORTMAN SERVER — Express API
// Binds to 127.0.0.1:9731 only — never exposed externally
// All endpoints require session token except /api/auth/*
// ================================================================

const express  = require("express");
const path     = require("path");
const crypto   = require("crypto");
const cfg      = require("./config");
const reg      = require("./engine/registry");
const authEng  = require("./engine/auth");
const scanner  = require("./engine/scanner");
const runner   = require("./engine/runner");
const fixer    = require("./engine/fixer");
const watcher  = require("./engine/watcher");

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

function isLocalhostRequest(req) {
  const raw = req.ip || req.connection.remoteAddress || "";
  const normalized = raw.replace(/^::ffff:/, "");
  return normalized === "127.0.0.1" || normalized === "::1" || normalized === "localhost";
}

// ── Auth rate limiter (in-memory) (Fix 1) ────────────────────
const _authAttempts = new Map(); // ip → { count, lockedUntil, lockDuration }

function checkAuthRateLimit(ip) {
  const now   = Date.now();
  const entry = _authAttempts.get(ip) || { count: 0, lockedUntil: 0, lockDuration: 5 * 60 * 1000 };

  if (now < entry.lockedUntil) {
    const remaining = Math.ceil((entry.lockedUntil - now) / 1000);
    return { allowed: false, retryAfter: remaining };
  }

  return { allowed: true };
}

function recordAuthFailure(ip) {
  const now   = Date.now();
  const entry = _authAttempts.get(ip) || { count: 0, lockedUntil: 0, lockDuration: 5 * 60 * 1000 };

  entry.count++;

  if (entry.count >= 3) {
    // Exponential backoff: 5min, 10min, 20min, 40min...
    entry.lockedUntil  = now + entry.lockDuration;
    entry.lockDuration = Math.min(entry.lockDuration * 2, 24 * 60 * 60 * 1000); // cap at 24h
    entry.count        = 0;
  }

  _authAttempts.set(ip, entry);
}

function clearAuthFailures(ip) {
  _authAttempts.delete(ip);
}

// ── App name validator ────────────────────────────────────────
const _APP_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;
function validAppName(name) { return typeof name === "string" && _APP_NAME_RE.test(name); }

// ── Safe error responder ──────────────────────────────────────
// Logs full error to stdout; sends path-stripped message to client.
function apiError(res, e, status = 500) {
  console.error("[portman][error]", e);
  const safe = String(e?.message || "Internal error")
    .replace(/\/[^\s,;)'"]{4,}/g, "[path]")   // strip unix paths
    .replace(/[A-Za-z]:\\[^\s,;)'"]{3,}/g, "[path]") // strip windows paths
    .slice(0, 200);
  res.status(status).json({ error: safe });
}

// ── Session token middleware ──────────────────────────────────
function requireSession(req, res, next) {
  const token = req.headers["x-portman-token"];
  if (!authEng.validateSessionToken(token)) {
    return res.status(401).json({ error: "No active session. Please authenticate." });
  }
  next();
}

// ── Cached registry for watcher (updated after each mutating op)
let _cachedRegistry = null;
let _lastScanResult = null;

function getRegistry() { return _cachedRegistry; }

async function refreshRegistry() {
  try {
    const pw = authEng.getSessionPassword();
    if (pw) {
      _cachedRegistry = reg.loadRegistry(pw);
      watcher.initE2E(pw);
    }
  } catch {}
}

// ════════════════════════════════════════════════════════════
// AUTH ENDPOINTS
// ════════════════════════════════════════════════════════════

// POST /api/auth — portman password + TOTP
app.post("/api/auth", async (req, res) => {
  const clientIP = req.ip || req.connection.remoteAddress || "unknown";
  const rateCheck = checkAuthRateLimit(clientIP);
  if (!rateCheck.allowed) {
    reg.audit("AUTH_RATE_LIMITED", { ip: clientIP, retryAfter: rateCheck.retryAfter });
    await watcher.alertAccountLockout(clientIP, rateCheck.retryAfter);
    return res.status(429).json({
      error: `Too many failed attempts. Try again in ${Math.ceil(rateCheck.retryAfter / 60)} minute(s).`,
      retryAfter: rateCheck.retryAfter,
    });
  }

  const { password, totp, useRecovery } = req.body;
  if (!password || !totp) {
    return res.status(400).json({ error: "password and totp required." });
  }

  const result = await authEng.authenticate(password, totp, useRecovery);

  if (!result.ok) {
    recordAuthFailure(clientIP);
    await watcher.alertAuthFailure(result.error);
    return res.status(401).json({ error: result.error });
  }

  clearAuthFailures(clientIP);
  await refreshRegistry();

  // Save token to disk so CLI commands work without re-authenticating
  const fs = require("fs");
  const path = require("path");
  const os = require("os");
  const sessionFile = path.join(os.homedir(), ".portman", ".session");
  try { fs.writeFileSync(sessionFile, result.token, { mode: 0o600 }); } catch {}

  res.json({ ok: true, token: result.token, expiresIn: result.expiresIn });
});

// GET /api/auth/status
app.get("/api/auth/status", (req, res) => {
  const session = authEng.sessionStatus();
  res.json({ session });
});

// POST /api/auth/logout
app.post("/api/auth/logout", requireSession, (req, res) => {
  authEng.destroySession();
  _cachedRegistry = null;
  reg.audit("LOGOUT");
  res.json({ ok: true });
});

// POST /api/auth/recovery-rotate — generate new recovery code (Fix 2)
app.post("/api/auth/recovery-rotate", requireSession, async (req, res) => {
  const pw = authEng.getSessionPassword();
  try {
    const registry    = reg.loadRegistry(pw);
    const newCode     = authEng.generateRecoveryCode();
    registry.recoveryCodeHash = authEng.hashRecoveryCode(newCode);
    delete registry.recoveryCodeUsedAt;
    reg.saveRegistry(registry, pw);
    reg.audit("RECOVERY_CODE_ROTATED");
    res.json({ ok: true, recoveryCode: newCode, warning: "Store this immediately. The old code is permanently invalidated." });
  } catch (e) {
    apiError(res, e);
  }
});

// POST /api/auth/sudo — (Deprecated) sudo session no longer needed
app.post("/api/auth/sudo", requireSession, (req, res) => {
  // Sudo session no longer needed — capabilities handle this
  res.json({
    ok: true,
    message: "Sudo session not required. Portma runs with OS-level capabilities.",
    deprecated: true,
  });
});

// ════════════════════════════════════════════════════════════
// PORT ENDPOINTS
// ════════════════════════════════════════════════════════════

// GET /api/ports — scan all active ports
app.get("/api/ports", requireSession, async (req, res) => {
  try {
    await refreshRegistry();
    const ports = await scanner.scanPorts(_cachedRegistry);
    _lastScanResult = ports;
    res.json({ ports });
  } catch (e) {
    apiError(res, e);
  }
});

// GET /api/ports/next?category=backend
app.get("/api/ports/next", requireSession, async (req, res) => {
  const { category } = req.query;
  if (!category) return res.status(400).json({ error: "category required." });
  try {
    const result = await scanner.nextAvailablePort(category);
    res.json(result);
  } catch (e) {
    apiError(res, e);
  }
});

// GET /api/ports/schema — port ranges reference
app.get("/api/ports/schema", (req, res) => {
  res.json({ ranges: cfg.RANGES, systemPorts: cfg.SYSTEM_PORTS, databases: cfg.DATABASE_PORTS });
});

// GET /api/registry/pids - internal endpoint for metrics-agent
app.get("/api/registry/pids", (req, res) => {
  if (!isLocalhostRequest(req)) {
    return res.status(403).json({ error: "Internal endpoint - localhost only" });
  }
  try {
    const pidMap = {};
    if (_lastScanResult) {
      for (const port of _lastScanResult) {
        if (port.pid && port.appName) {
          pidMap[String(port.pid)] = port.appName;
        }
      }
    }
    res.json(pidMap);
  } catch (e) { apiError(res, e); }
});

// GET /api/metrics - proxy to metrics-agent
app.get("/api/metrics", requireSession, async (req, res) => {
  try {
    const http = require("http");
    const limit = req.query.limit || "";
    const url = `http://127.0.0.1:9732/api/snapshot${limit ? `?limit=${encodeURIComponent(limit)}` : ""}`;

    http.get(url, (metricsRes) => {
      let data = "";
      metricsRes.on("data", c => data += c);
      metricsRes.on("end", () => {
        try {
          res.json(JSON.parse(data));
        } catch {
          res.status(502).json({ error: "Metrics agent returned invalid data" });
        }
      });
    }).on("error", () => {
      res.status(503).json({
        error: "Metrics agent not running",
        hint: "Start with: portma metrics-start",
      });
    });
  } catch (e) { apiError(res, e); }
});

// GET /api/metrics/thresholds/pending - internal threshold command queue
// Returns { threshold: first|null, thresholds: [...] } — Go agent applies all.
app.get("/api/metrics/thresholds/pending", (req, res) => {
  if (!isLocalhostRequest(req)) {
    return res.status(403).json({ error: "Internal endpoint - localhost only" });
  }
  res.json(watcher.consumePendingThreshold());
});

// GET /api/metrics/stream - SSE proxy to metrics-agent stream
app.get("/api/metrics/stream", requireSession, (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");

  const http = require("http");
  const upstream = http.get("http://127.0.0.1:9732/events", (upRes) => {
    upRes.on("data", chunk => res.write(chunk));
    upRes.on("end", () => res.end());
  });
  upstream.on("error", () => {
    res.write(`data: ${JSON.stringify({ error: "metrics agent offline" })}\n\n`);
    res.end();
  });
  req.on("close", () => upstream.destroy());
});

// POST /api/metrics/start - start managed metrics-agent
app.post("/api/metrics/start", requireSession, async (req, res) => {
  const agent = startMetricsAgent();
  if (!agent) return res.status(500).json({ error: _metricsAgentLastError || "Metrics agent could not start" });
  try {
    await waitForMetricsAgent(6000);
    res.json({ ok: true, pid: agent.pid });
  } catch (e) {
    apiError(res, e);
  }
});

// POST /api/metrics/stop - stop managed metrics-agent without restart
app.post("/api/metrics/stop", requireSession, (req, res) => {
  if (!_metricsAgent) return res.json({ ok: true, stopped: false });
  const pid = _metricsAgent.pid;
  _metricsAgentAutoRestart = false;
  _metricsAgent.kill();
  _metricsAgent = null;
  res.json({ ok: true, stopped: true, pid });
});

// GET /api/ports/events — last 200 port events from audit log (Feature 2)
app.get("/api/ports/events", requireSession, (req, res) => {
  const PORT_EVENT_TYPES = new Set(["PORT_REGISTERED", "PORT_STOPPED", "PORT_MOVED", "BACKFILL"]);
  try {
    const fs      = require("fs");
    const content = fs.existsSync(reg.AUDIT_PATH)
      ? fs.readFileSync(reg.AUDIT_PATH, "utf8")
      : "";
    const events = content.trim().split("\n").filter(Boolean)
      .map((l) => { try { return JSON.parse(l); } catch { return null; } })
      .filter((e) => e && PORT_EVENT_TYPES.has(e.event))
      .slice(-200)
      .reverse();
    res.json({ events });
  } catch (e) {
    apiError(res, e);
  }
});

// ════════════════════════════════════════════════════════════
// APP REGISTRY ENDPOINTS
// ════════════════════════════════════════════════════════════

// GET /api/apps — all registered apps
app.get("/api/apps", requireSession, (req, res) => {
  try {
    const pw       = authEng.getSessionPassword();
    const registry = reg.loadRegistry(pw);
    res.json({ apps: reg.activeApps(registry) });
  } catch (e) {
    apiError(res, e);
  }
});

// POST /api/apps/reserve — reserve a port without launching
app.post("/api/apps/reserve", requireSession, async (req, res) => {
  const { name, category, runtime, language } = req.body;
  if (!name || !category) return res.status(400).json({ error: "name and category required." });
  if (!validAppName(name)) return res.status(400).json({ error: "Invalid app name. Use only letters, numbers, hyphens, underscores (max 64 chars)." });
  try {
    const pw       = authEng.getSessionPassword();
    const next     = await scanner.nextAvailablePort(category);
    const registry = reg.loadRegistry(pw);
    reg.upsertApp(registry, { name, port: next.port, category, runtime: runtime || "pm2", language, status: "reserved" });
    reg.saveRegistry(registry, pw);
    reg.audit("PORT_RESERVED", { name, port: next.port, category });
    await refreshRegistry();
    res.json({ ok: true, port: next.port, category });
  } catch (e) {
    apiError(res, e);
  }
});

// POST /api/apps/run — launch an app with port injection
app.post("/api/apps/run", requireSession, async (req, res) => {
  if (!validAppName(req.body.name)) {
    return res.status(400).json({ error: "Invalid app name. Use only letters, numbers, hyphens, underscores (max 64 chars)." });
  }
  const pw = authEng.getSessionPassword();
  try {
    const result = await runner.portmanRun(req.body, pw);
    await refreshRegistry();
    res.json(result);
  } catch (e) {
    apiError(res, e);
  }
});

// DELETE /api/apps/:name — unregister an app
app.delete("/api/apps/:name", requireSession, async (req, res) => {
  const { name }   = req.params;
  if (!validAppName(name)) return res.status(400).json({ error: "Invalid app name." });
  const { hard }   = req.query; // hard=true → deleted, else inactive
  const pw         = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    const appEntry = reg.getApp(registry, name);
    const status   = hard === "true" ? "deleted" : "inactive";
    reg.setAppStatus(registry, name, status);
    reg.saveRegistry(registry, pw);
    reg.audit("APP_REMOVED", { name, status });
    if (appEntry) {
      await watcher.sendPortEvent("stopped", {
        port:     appEntry.port,
        appName:  appEntry.name,
        category: appEntry.category,
        runtime:  appEntry.runtime,
      });
    }
    await refreshRegistry();
    res.json({ ok: true, name, status });
  } catch (e) {
    apiError(res, e);
  }
});

// PATCH /api/apps/:name/status — set app status manually
app.patch("/api/apps/:name/status", requireSession, async (req, res) => {
  const { name } = req.params;
  if (!validAppName(name)) return res.status(400).json({ error: "Invalid app name." });
  const { status } = req.body;
  const valid = ["reserved", "active", "inactive", "deleted"];
  if (!valid.includes(status)) return res.status(400).json({ error: `Status must be one of: ${valid.join(", ")}` });
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    reg.setAppStatus(registry, name, status);
    reg.saveRegistry(registry, pw);
    await refreshRegistry();
    res.json({ ok: true });
  } catch (e) {
    apiError(res, e);
  }
});

// PATCH /api/apps/:name/visibility — set visibility to internal or public
app.patch("/api/apps/:name/visibility", requireSession, async (req, res) => {
  const { name } = req.params;
  if (!validAppName(name)) return res.status(400).json({ error: "Invalid app name." });
  const { visibility } = req.body;
  if (!["internal", "public"].includes(visibility)) {
    return res.status(400).json({ error: "visibility must be internal or public" });
  }
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    const app = reg.getApp(registry, name);
    if (!app) return res.status(404).json({ error: `App '${name}' not found` });
    app.visibility = visibility;
    app.updatedAt  = new Date().toISOString();
    reg.saveRegistry(registry, pw);
    reg.audit("VISIBILITY_CHANGED", { name, visibility });
    res.json({ ok: true, name, visibility });
  } catch (e) { apiError(res, e); }
});

// POST /api/apps/backfill — auto-detect and register all PM2 apps not in registry
app.post("/api/apps/backfill", requireSession, async (req, res) => {
  try {
    const pw       = authEng.getSessionPassword();
    const registry = reg.loadRegistry(pw);
    const ports    = await scanner.scanPorts(registry);
    _lastScanResult = ports;
    const registered = [];

    for (const p of ports) {
      if (p.isSystem || p.inRegistry || !p.appName) continue;
      if (reg.getApp(registry, p.appName)) continue;

      const category = p.expectedCategory || "backend";
      reg.upsertApp(registry, {
        name:     p.appName,
        port:     p.port,
        category,
        runtime:  p.runtime || "pm2",
        language: p.language || "unknown",
        status:   "active",
      });
      reg.audit("BACKFILL", { name: p.appName, port: p.port, category });
      registered.push({ name: p.appName, port: p.port, category });
    }

    if (registered.length) reg.saveRegistry(registry, pw);
    await refreshRegistry();
    res.json({ ok: true, registered });
  } catch(e) { apiError(res, e); }
});

// POST /api/apps/register — manually register an existing app
app.post("/api/apps/register", requireSession, async (req, res) => {
  const { name, port, category, runtime, domain } = req.body;
  if (!name || !port || !category) {
    return res.status(400).json({ error: "name, port, category required." });
  }
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    reg.upsertApp(registry, {
      name, port, category,
      runtime:  runtime || "pm2",
      domain:   domain  || null,
      language: "unknown",
      status:   "active",
    });
    reg.saveRegistry(registry, pw);
    reg.audit("MANUAL_REGISTER", { name, port, category });
    await refreshRegistry();
    res.json({ ok: true, name, port, category });
  } catch(e) { apiError(res, e); }
});

// ════════════════════════════════════════════════════════════
// FIX ENDPOINTS
// ════════════════════════════════════════════════════════════

// POST /api/fix — run full fix pass
// POST /api/mobile/pair - register a mobile device public key
app.post("/api/mobile/pair", requireSession, async (req, res) => {
  // Pairing a new device is sensitive — requireSession enforces a valid
  // 30-minute authenticated session, which is the authentication gate now
  // that sudo sessions are gone.
  const { pubkey, deviceName } = req.body;
  if (!pubkey) return res.status(400).json({ error: "pubkey required" });

  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    if (!registry.mobileDevices) registry.mobileDevices = [];

    const existing = registry.mobileDevices.findIndex(d => d.pubkey === pubkey);
    const entry = {
      id:         existing >= 0 ? registry.mobileDevices[existing].id : crypto.randomBytes(8).toString("hex"),
      pubkey,
      deviceName: deviceName || "Mobile Device",
      pairedAt:   new Date().toISOString(),
      lastSeen:   null,
    };

    if (existing >= 0) {
      registry.mobileDevices[existing] = { ...registry.mobileDevices[existing], ...entry };
    } else {
      registry.mobileDevices.push(entry);
    }

    reg.saveRegistry(registry, pw);
    reg.audit("MOBILE_PAIRED", { deviceName: entry.deviceName, id: entry.id });
    await refreshRegistry();
    res.json({ ok: true, deviceId: entry.id, message: "Mobile device paired successfully.", restartRequired: true });
  } catch (e) { apiError(res, e); }
});

// GET /api/mobile/devices - list paired devices
app.get("/api/mobile/devices", requireSession, (req, res) => {
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    const devices = (registry.mobileDevices || []).map(d => ({
      id:         d.id,
      deviceName: d.deviceName,
      pairedAt:   d.pairedAt,
      lastSeen:   d.lastSeen,
      pubkey:     d.pubkey ? d.pubkey.slice(0, 20) + "..." : "",
    }));
    res.json({ devices });
  } catch (e) { apiError(res, e); }
});

// DELETE /api/mobile/devices/:id - revoke a device
app.delete("/api/mobile/devices/:id", requireSession, async (req, res) => {
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    const before = (registry.mobileDevices || []).length;
    registry.mobileDevices = (registry.mobileDevices || []).filter(d => d.id !== req.params.id);
    if (registry.mobileDevices.length === before) {
      return res.status(404).json({ error: "Device not found" });
    }
    reg.saveRegistry(registry, pw);
    reg.audit("MOBILE_REVOKED", { id: req.params.id });
    await refreshRegistry();
    res.json({ ok: true, message: "Device access revoked." });
  } catch (e) { apiError(res, e); }
});

app.post("/api/fix", requireSession, async (req, res) => {
  try {
    const pw  = authEng.getSessionPassword();
    const log = await fixer.runFullFix(pw);
    await refreshRegistry();
    res.json({ ok: true, log });
  } catch (e) {
    console.error("[portman][error]", e);
    const safe = String(e?.message || "Fix failed").replace(/\/[^\s,;)'"]{4,}/g, "[path]").slice(0, 200);
    res.status(500).json({ error: safe, log: [safe] });
  }
});

// POST /api/fix/single — fix one specific app
app.post("/api/fix/single", requireSession, async (req, res) => {
  const { name, newPort } = req.body;
  if (!name || !newPort) return res.status(400).json({ error: "name and newPort required." });
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    const entry    = reg.getApp(registry, name);
    if (!entry) return res.status(404).json({ error: `App '${name}' not found in registry.` });

    let log;
    if (entry.runtime === "docker")  log = await fixer.fixDockerApp(entry, newPort, pw);
    else if (entry.runtime === "compose") log = await fixer.fixComposeApp(entry, newPort, pw);
    else log = await fixer.fixPM2App(entry, newPort, pw);

    await refreshRegistry();
    res.json({ ok: true, log });
  } catch (e) {
    apiError(res, e);
  }
});

// ════════════════════════════════════════════════════════════
// WATCHER ENDPOINTS
// ════════════════════════════════════════════════════════════

// GET /api/watcher/status
app.get("/api/watcher/status", requireSession, async (req, res) => {
  // hasCapabilities drives the dashboard's degraded-mode banner
  let hasCapabilities = false;
  try { hasCapabilities = await scanner.getCapabilities(); } catch {}
  let sshLoginAlertMode = "new";
  try { sshLoginAlertMode = reg.loadConfig().sshLoginAlertMode || "new"; } catch {}
  res.json({ mode: watcher.getMode(), hasCapabilities, sshLoginAlertMode });
});

// POST /api/watcher/mode — set alert | lockdown
app.post("/api/watcher/mode", requireSession, (req, res) => {
  const { mode } = req.body;
  try {
    watcher.setMode(mode);
    res.json({ ok: true, mode });
  } catch (e) {
    apiError(res, e, 400);
  }
});

// ════════════════════════════════════════════════════════════
// AUDIT LOG
// ════════════════════════════════════════════════════════════

// GET /api/audit?lines=50
app.get("/api/audit", requireSession, (req, res) => {
  const lines = parseInt(req.query.lines) || 50;
  try {
    const fs      = require("fs");
    const content = fs.existsSync(reg.AUDIT_PATH)
      ? fs.readFileSync(reg.AUDIT_PATH, "utf8")
      : "";
    const entries = content.trim().split("\n").filter(Boolean)
      .slice(-lines)
      .map((l) => { try { return JSON.parse(l); } catch { return { raw: l }; } })
      .reverse(); // newest first
    res.json({ entries });
  } catch (e) {
    apiError(res, e);
  }
});

// GET /api/audit/verify — verify integrity chain (Fix 6)
app.get("/api/audit/verify", requireSession, (req, res) => {
  try {
    const fs      = require("fs");
    const crypto  = require("crypto");
    const content = fs.existsSync(reg.AUDIT_PATH)
      ? fs.readFileSync(reg.AUDIT_PATH, "utf8")
      : "";
    const lines = content.trim().split("\n").filter(Boolean);
    if (!lines.length) return res.json({ valid: true, entries: 0 });

    let prevHash = "genesis";
    for (let i = 0; i < lines.length; i++) {
      let entry;
      try { entry = JSON.parse(lines[i]); } catch {
        return res.json({ valid: false, tamperedAt: null, entry: i + 1, reason: "parse_error" });
      }
      const { hash, ...rest } = entry;
      const entryStr     = JSON.stringify(rest);
      const expectedHash = crypto.createHash("sha256").update(entryStr).digest("hex");
      if (hash !== expectedHash) {
        return res.json({ valid: false, tamperedAt: entry.ts || null, entry: i + 1 });
      }
      prevHash = hash;
    }
    res.json({ valid: true, entries: lines.length });
  } catch (e) {
    apiError(res, e);
  }
});

// ════════════════════════════════════════════════════════════
// DEPLOY ENDPOINTS
// ════════════════════════════════════════════════════════════

const deployEngine   = require("./engine/deploy");
const cfEngine       = require("./engine/cloudflare");
const dbEngine       = require("./engine/database");
const internalProxy  = require("./engine/internal-proxy");

// POST /api/deploy — full app deployment with SSE log streaming
app.post("/api/deploy", requireSession, async (req, res) => {
  const { type, dir, domain, name, category, port } = req.body;
  if (!type || !domain) {
    return res.status(400).json({ error: "type and domain required." });
  }
  if (["pm2", "docker", "static"].includes(type) && !dir) {
    return res.status(400).json({ error: "dir required for pm2, docker, and static deploys." });
  }
  if (type === "pm2" && (!name || !category)) {
    return res.status(400).json({ error: "PM2 deploy requires name and category." });
  }
  if (type === "docker" && !category) {
    return res.status(400).json({ error: "Docker deploy requires category." });
  }
  if (type === "bare" && (!name || !category || !port)) {
    return res.status(400).json({ error: "Bare deploy requires name, category, and port." });
  }

  const pw = authEng.getSessionPassword();

  res.setHeader("Content-Type",  "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection",    "keep-alive");

  const streamLog = (msg) => res.write(`data: ${JSON.stringify({ type: "log", msg })}\n\n`);

  try {
    let result;
    if (type === "pm2") {
      result = await deployEngine.deployPM2({ name, dir, domain, category, portmanPassword: pw }, streamLog);
    } else if (type === "docker") {
      result = await deployEngine.deployDocker({ dir, domain, category, portmanPassword: pw }, streamLog);
    } else if (type === "static") {
      result = await deployEngine.deployStatic({ dir, domain, portmanPassword: pw }, streamLog);
    } else if (type === "bare") {
      result = await deployEngine.deployBare({ name, domain, category, port, portmanPassword: pw }, streamLog);
    } else {
      throw new Error(`Unknown deploy type '${type}'. Use: pm2 | docker | static | bare`);
    }
    await refreshRegistry();
    res.write(`data: ${JSON.stringify({ type: "done", result })}\n\n`);
  } catch (e) {
    streamLog(`[error] ${e.message}`);
    res.write(`data: ${JSON.stringify({ type: "error", error: e.message })}\n\n`);
  }
  res.end();
});

// POST /api/ssl — standalone SSL install
app.post("/api/ssl", requireSession, async (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).json({ error: "domain required." });

  const pw = authEng.getSessionPassword();

  res.setHeader("Content-Type",  "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection",    "keep-alive");

  try {
    await deployEngine.runSSL({
      domain,
      portmanPassword: pw,
      log: (msg) => res.write(`data: ${JSON.stringify({ type: "log", msg })}\n\n`),
    });
    res.write(`data: ${JSON.stringify({ type: "done" })}\n\n`);
  } catch (e) {
    res.write(`data: ${JSON.stringify({ type: "error", error: e.message })}\n\n`);
  }
  res.end();
});

// ════════════════════════════════════════════════════════════
// DATABASE ENDPOINTS
// ════════════════════════════════════════════════════════════

// GET /api/db
app.get("/api/db", requireSession, (req, res) => {
  try {
    const list = dbEngine.listDatabases(authEng.getSessionPassword());
    res.json(list);
  } catch (e) { apiError(res, e); }
});

// POST /api/db/create
app.post("/api/db/create", requireSession, async (req, res) => {
  const { type, dbName, dbUser, dbPassword, appName } = req.body;
  if (!type) return res.status(400).json({ error: "type required (postgres|mysql|redis)" });
  const pw = authEng.getSessionPassword();
  try {
    let result;
    if (type === "postgres") {
      if (!dbName || !dbUser || !dbPassword) return res.status(400).json({ error: "dbName, dbUser, dbPassword required." });
      result = await dbEngine.createPostgres({ dbName, dbUser, dbPassword, portmanPassword: pw });
    } else if (type === "mysql") {
      if (!dbName || !dbUser || !dbPassword) return res.status(400).json({ error: "dbName, dbUser, dbPassword required." });
      result = await dbEngine.createMySQL({ dbName, dbUser, dbPassword, portmanPassword: pw });
    } else if (type === "redis") {
      if (!appName) return res.status(400).json({ error: "appName required for redis." });
      result = await dbEngine.createRedis({ appName, portmanPassword: pw });
    } else {
      return res.status(400).json({ error: `Unknown type: ${type}` });
    }
    res.json(result);
  } catch (e) { apiError(res, e); }
});

// DELETE /api/db/:type/:name
app.delete("/api/db/:type/:name", requireSession, async (req, res) => {
  const { type, name } = req.params;
  const { user }       = req.query;
  const pw             = authEng.getSessionPassword();
  try {
    let result;
    if (type === "postgres")   result = await dbEngine.dropPostgres({ dbName: name, dbUser: user, portmanPassword: pw });
    else if (type === "mysql") result = await dbEngine.dropMySQL({ dbName: name, dbUser: user, portmanPassword: pw });
    else if (type === "redis") result = await dbEngine.freeRedis({ appName: name, portmanPassword: pw });
    else return res.status(400).json({ error: `Unknown type: ${type}` });
    res.json(result);
  } catch (e) { apiError(res, e); }
});

// ════════════════════════════════════════════════════════════
// IGNORED PORTS ENDPOINTS
// ════════════════════════════════════════════════════════════

// GET /api/ignore — list all ignored ports
app.get("/api/ignore", requireSession, (req, res) => {
  try {
    const pw       = authEng.getSessionPassword();
    const registry = reg.loadRegistry(pw);
    res.json({ ignoredPorts: registry.ignoredPorts || [] });
  } catch (e) { apiError(res, e); }
});

// POST /api/ignore — add a port to ignore list
// Body: { port, reason? }
app.post("/api/ignore", requireSession, (req, res) => {
  const { port, reason } = req.body;
  if (!port) return res.status(400).json({ error: "port required." });
  const pw = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    reg.addIgnoredPort(registry, parseInt(port), reason || "manual");
    reg.saveRegistry(registry, pw);
    reg.audit("PORT_IGNORED", { port, reason: reason || "manual" });
    res.json({ ok: true, port, reason: reason || "manual" });
  } catch (e) { apiError(res, e); }
});

// DELETE /api/ignore/:port — remove a port from ignore list
app.delete("/api/ignore/:port", requireSession, (req, res) => {
  const port = parseInt(req.params.port);
  const pw   = authEng.getSessionPassword();
  try {
    const registry = reg.loadRegistry(pw);
    reg.removeIgnoredPort(registry, port);
    reg.saveRegistry(registry, pw);
    reg.audit("PORT_UNIGNORED", { port });
    res.json({ ok: true, port });
  } catch (e) { apiError(res, e); }
});

// POST /api/ignore/auto — auto-detect and ignore currently unknown ports (startup helper)
app.post("/api/ignore/auto", requireSession, async (req, res) => {
  try {
    const pw       = authEng.getSessionPassword();
    const registry = reg.loadRegistry(pw);
    const ports    = await scanner.scanPorts(registry);
    _lastScanResult = ports;
    const unknown  = ports.filter((p) => !p.isSystem && p.status === "unregistered");
    let   added    = 0;
    for (const p of unknown) {
      reg.addIgnoredPort(registry, p.port, "auto");
      added++;
    }
    reg.saveRegistry(registry, pw);
    reg.audit("AUTO_IGNORE", { count: added, ports: unknown.map((p) => p.port) });
    res.json({ ok: true, added, ports: unknown.map((p) => p.port) });
  } catch (e) { apiError(res, e); }
});

// ════════════════════════════════════════════════════════════
// UNDEPLOY ENDPOINT
// ════════════════════════════════════════════════════════════

// POST /api/undeploy — remove Nginx config + optionally DNS
app.post("/api/undeploy", requireSession, async (req, res) => {
  const { name, domain, removeDNS } = req.body;
  if (!name) return res.status(400).json({ error: "name required." });

  const pw = authEng.getSessionPassword();

  res.setHeader("Content-Type",  "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection",    "keep-alive");

  const streamLog = (msg) => res.write(`data: ${JSON.stringify({ type: "log", msg })}

`);

  try {
    const result = await deployEngine.undeploy({ name, domain, removeDNS, portmanPassword: pw }, streamLog);
    await refreshRegistry();
    res.write(`data: ${JSON.stringify({ type: "done", result })}

`);
  } catch (e) {
    res.write(`data: ${JSON.stringify({ type: "error", error: e.message })}

`);
  }
  res.end();
});

// ════════════════════════════════════════════════════════════
// INTERNAL PROXY ENDPOINTS
// ════════════════════════════════════════════════════════════

// GET /api/internal/services — list all internal services
app.get("/api/internal/services", requireSession, (req, res) => {
  try {
    const pw       = authEng.getSessionPassword();
    const registry = reg.loadRegistry(pw);
    const services = internalProxy.getInternalServices(registry);
    res.json({ services });
  } catch (e) { apiError(res, e); }
});

// GET /api/internal/address/:name — get address for a service
app.get("/api/internal/address/:name", requireSession, (req, res) => {
  const { name }    = req.params;
  const { runtime } = req.query;
  res.json({
    pm2:    internalProxy.getServiceAddress(name, "pm2"),
    docker: internalProxy.getServiceAddress(name, "docker"),
    port:   internalProxy.PROXY_PORT,
  });
});

// POST /api/internal/reload — regenerate and reload internal proxy
app.post("/api/internal/reload", requireSession, async (req, res) => {
  try {
    const pw       = authEng.getSessionPassword();
    const registry = reg.loadRegistry(pw);
    const result   = await internalProxy.reloadInternalProxy(registry, scanner.sudoExec);
    res.json({ ok: true, ...result });
  } catch (e) { apiError(res, e); }
});

// ════════════════════════════════════════════════════════════
// DNS VALIDATION ENDPOINT
// ════════════════════════════════════════════════════════════

// POST /api/dns/validate — validate DNS records before deploy
app.post("/api/dns/validate", requireSession, async (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).json({ error: "domain required." });
  const pw = authEng.getSessionPassword();
  try {
    const cfToken = cfEngine.getCFToken(pw);
    if (!cfToken) {
      return res.json({ ok: null, message: "No Cloudflare token configured. Skipping DNS validation." });
    }
    const config = reg.loadConfig();
    const result = await cfEngine.validateDNS({
      domain,
      vpsIPv4: config.vpsIp   || null,
      vpsIPv6: config.vpsIPv6 || null,
      token:   cfToken,
    });
    res.json(result);
  } catch (e) { apiError(res, e); }
});

// ════════════════════════════════════════════════════════════
// CONFIG ENDPOINTS
// ════════════════════════════════════════════════════════════


// POST /api/apps/:name/pm2-stop — stop and delete from PM2
app.post("/api/apps/:name/pm2-stop", requireSession, async (req, res) => {
  const { name } = req.params;
  try {
    const { exec } = require("child_process");
    await new Promise((resolve, reject) => {
      exec(`pm2 delete "${name}" 2>&1`, (err, stdout) => {
        if (err && !stdout.includes("not found")) return reject(new Error(stdout || err.message));
        resolve();
      });
    });
    reg.audit("PM2_STOPPED", { name });
    res.json({ ok: true, name });
  } catch (e) { apiError(res, e); }
});

// GET /api/config — return non-secret config values for dashboard display
app.get("/api/config", requireSession, (req, res) => {
  try {
    const config = reg.loadConfig();
    res.json({
      vpsIp:       config.vpsIp       || null,
      vpsIPv6:     config.vpsIPv6     || null,
      ntfyBaseUrl: config.ntfyBaseUrl || null,
      sslEmail:    config.sslEmail    || null,
    });
  } catch (e) { apiError(res, e); }
});

// POST /api/server/restart — restart the server process (apply config changes)
app.post("/api/server/restart", requireSession, (req, res) => {
  try {
    reg.audit("SERVER_RESTART_REQUESTED");
    res.json({ ok: true, message: "Server restarting — reconnect in a few seconds." });
    // Spawn a detached shell that waits for this process to release the port,
    // then starts a fresh server with the same environment.
    const { spawn } = require("child_process");
    setTimeout(() => {
      const child = spawn("/bin/sh", ["-c", `sleep 1; "${process.execPath}" "${__filename}"`], {
        detached: true,
        stdio: "ignore",
        env: process.env,
      });
      child.unref();
      process.exit(0);
    }, 300);
  } catch (e) { apiError(res, e); }
});

// PATCH /api/config/set — set vps-ipv6
// POST /api/config/set — set cloudflare-token, vps-ip, or vps-ipv6
app.post("/api/config/set", requireSession, (req, res) => {
  const { key, value } = req.body;
  if (!key || value === undefined) return res.status(400).json({ error: "key and value required." });
  const pw = authEng.getSessionPassword();
  try {
    if (key === "cloudflare-token") {
      cfEngine.setCFToken(value, pw);
      res.json({ ok: true, message: "Cloudflare token saved to encrypted registry." });
    } else if (key === "vps-ip") {
      const config = reg.loadConfig();
      config.vpsIp = value;
      reg.saveConfig(config);
      res.json({ ok: true, message: `VPS IPv4 set to ${value}` });
    } else if (key === "vps-ipv6") {
      const config = reg.loadConfig();
      config.vpsIPv6 = value;
      reg.saveConfig(config);
      res.json({ ok: true, message: `VPS IPv6 set to ${value}` });
    } else if (key === "ssl-email") {
      const config = reg.loadConfig();
      config.sslEmail = value;
      reg.saveConfig(config);
      reg.audit("SSL_EMAIL_SET", { email: value });
      res.json({ ok: true, message: `SSL email set to ${value}` });
    } else if (key === "ssh-login-alerts") {
      const mode = String(value || "").toLowerCase();
      if (!["off", "new", "all"].includes(mode)) {
        return res.status(400).json({ error: "ssh-login-alerts must be: off | new | all" });
      }
      const config = reg.loadConfig();
      config.sshLoginAlertMode = mode;
      reg.saveConfig(config);
      reg.audit("SSH_LOGIN_ALERTS_SET", { mode });
      const desc = mode === "off" ? "disabled"
                 : mode === "all" ? "every successful SSH login"
                 : "successful SSH logins from new IPs only";
      res.json({ ok: true, message: `SSH login alerts: ${desc}.` });
    } else if (key === "pg-root-password") {
      const registry = reg.loadRegistry(pw);
      registry.pgRootPassword = value;
      reg.saveRegistry(registry, pw);
      reg.audit("PG_ROOT_PASSWORD_SET");
      res.json({ ok: true, message: "PostgreSQL root password saved to encrypted registry." });
    } else if (key === "mysql-root-password") {
      const registry = reg.loadRegistry(pw);
      registry.mysqlRootPassword = value;
      reg.saveRegistry(registry, pw);
      reg.audit("MYSQL_ROOT_PASSWORD_SET");
      res.json({ ok: true, message: "MySQL root password saved to encrypted registry." });
    } else if (key === "heartbeat-interval") {
      const seconds = parseInt(value);
      if (isNaN(seconds) || (seconds !== 0 && (seconds < 10 || seconds > 3600))) {
        return res.status(400).json({ error: "Interval must be 10-3600 seconds, or 0 to disable." });
      }
      const registry = reg.loadRegistry(pw);
      registry.heartbeatInterval = seconds;
      reg.saveRegistry(registry, pw);
      if (seconds === 0) {
        watcher.stopHeartbeat();
      } else {
        watcher.startHeartbeat(seconds);
      }
      res.json({ ok: true, message: seconds === 0 ? "Heartbeat disabled." : `Heartbeat interval set to ${seconds}s` });
    } else if (key === "ntfy-e2e-password") {
      const registry = reg.loadRegistry(pw);
      const salt = crypto.randomBytes(32);
      const derivedKey = crypto.pbkdf2Sync(value, salt, 100000, 32, "sha256");
      registry.ntfyE2EKey  = derivedKey.toString("hex");
      registry.ntfyE2ESalt = salt.toString("hex");
      reg.saveRegistry(registry, pw);
      _cachedRegistry = registry;
      watcher.initE2E(pw);
      reg.audit("E2E_KEY_SET");
      res.json({ ok: true, message: "E2E encryption key set. Mobile app must use the same password." });
    } else if (key === "ntfy-e2e-key-raw") {
      const raw = String(value || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
        return res.status(400).json({ error: "Raw E2E key must be 64 hex characters (32 bytes)." });
      }
      const registry = reg.loadRegistry(pw);
      registry.ntfyE2EKey = raw.toLowerCase();
      delete registry.ntfyE2ESalt;
      reg.saveRegistry(registry, pw);
      _cachedRegistry = registry;
      watcher.initE2E(pw);
      reg.audit("E2E_RAW_KEY_SET");
      res.json({ ok: true, message: "Raw E2E key saved and watcher encryption hot-reloaded." });
    } else if (key === "ntfy-hmac-secret") {
      const registry = reg.loadRegistry(pw);
      registry.ntfyHmacSecret = value;
      reg.saveRegistry(registry, pw);
      _cachedRegistry = registry;
      watcher.initE2E(pw);
      reg.audit("HMAC_SECRET_SET");
      res.json({ ok: true, message: "HMAC signing secret saved and watcher hot-reloaded." });
    } else if (key === "ntfy-url") {
      const config = reg.loadConfig();
      config.ntfyBaseUrl = value;
      reg.saveConfig(config);
      watcher.initE2E(pw);
      reg.audit("NTFY_URL_SET", { url: value });
      res.json({ ok: true, message: `Ntfy base URL set to ${value}`, restartRequired: true });
    } else {
      res.status(400).json({ error: `Unknown key. Supported: cloudflare-token, vps-ip, vps-ipv6, ntfy-e2e-password, ntfy-e2e-key-raw, ntfy-hmac-secret, ntfy-url, heartbeat-interval, ssl-email, ssh-login-alerts, pg-root-password, mysql-root-password` });
    }
  } catch (e) { apiError(res, e); }
});

// ════════════════════════════════════════════════════════════
// START
// ════════════════════════════════════════════════════════════

let _metricsAgent = null;
let _metricsAgentAutoRestart = true;
let _metricsAgentLastError = null;
let _metricsAgentLastOutput = "";

function rememberMetricsAgentOutput(prefix, chunk) {
  const line = chunk.toString().trim();
  if (!line) return;
  _metricsAgentLastOutput = `${_metricsAgentLastOutput}\n${prefix} ${line}`.trim().slice(-2000);
}

function isUsableMetricsBinary(filePath) {
  const fs = require("fs");
  if (!fs.existsSync(filePath)) return false;
  if (process.platform === "win32") return true;
  try {
    const fd = fs.openSync(filePath, "r");
    const header = Buffer.alloc(4);
    fs.readSync(fd, header, 0, header.length, 0);
    fs.closeSync(fd);
    return header[0] === 0x7f && header[1] === 0x45 && header[2] === 0x4c && header[3] === 0x46;
  } catch {
    return false;
  }
}

function waitForMetricsAgent(timeoutMs = 5000) {
  const http = require("http");
  const deadline = Date.now() + timeoutMs;

  return new Promise((resolve, reject) => {
    const poll = () => {
      const req = http.get("http://127.0.0.1:9732/api/snapshot?limit=1", (res) => {
        res.resume();
        if (res.statusCode && res.statusCode >= 200 && res.statusCode < 500) {
          resolve();
          return;
        }
        retry(`metrics agent returned HTTP ${res.statusCode}`);
      });

      req.setTimeout(750, () => {
        req.destroy(new Error("metrics agent readiness check timed out"));
      });
      req.on("error", (e) => retry(e.message));
    };

    const retry = (lastError) => {
      if (Date.now() >= deadline) {
        const details = [_metricsAgentLastError, _metricsAgentLastOutput, lastError]
          .filter(Boolean)
          .join(" | ");
        reject(new Error(details || "metrics agent did not become ready"));
        return;
      }
      setTimeout(poll, 200);
    };

    poll();
  });
}

function startMetricsAgent() {
  const fs = require("fs");
  const { spawn, spawnSync, execSync } = require("child_process");

  if (_metricsAgent && !_metricsAgent.killed) return _metricsAgent;
  _metricsAgentAutoRestart = true;
  _metricsAgentLastError = null;
  _metricsAgentLastOutput = "";

  // Kill any ORPHAN agent holding 9732 — server restarts orphan the child
  // (pkill only matches server.js), and the stale agent blocks the new one
  // from binding, causing an endless crash-loop with stale/no metrics.
  if (process.platform !== "win32") {
    try { execSync("fuser -k 9732/tcp 2>/dev/null || true", { stdio: "ignore" }); } catch {}
  }

  const dir = path.join(__dirname, "metrics-agent");
  // Prefer the PREBUILT binary shipped for this exact OS+arch (e.g.
  // portma-metrics-linux-x64 / -linux-arm64). These are checked into the npm
  // package, so a normal `npm install` works with no Go toolchain. Fall back to
  // a locally-built binary, then to building from source as a last resort.
  const candidates = process.platform === "win32"
    ? ["portma-metrics.exe", "portma-metrics-win32-x64"]
    : [`portma-metrics-${process.platform}-${process.arch}`, "portma-metrics"];

  let resolvedBinary = null;
  for (const name of candidates) {
    const p = path.join(dir, name);
    if (isUsableMetricsBinary(p)) { resolvedBinary = p; break; }
  }

  if (!resolvedBinary) {
    const outName = process.platform === "win32"
      ? "portma-metrics.exe"
      : `portma-metrics-${process.platform}-${process.arch}`;
    console.log(`[metrics] no prebuilt agent for ${process.platform}-${process.arch} — building from source`);
    const build = spawnSync("go", ["build", "-trimpath", "-ldflags=-s -w", "-o", outName, "."], {
      cwd: dir,
      encoding: "utf8",
    });
    if (build.status === 0) {
      resolvedBinary = path.join(dir, outName);
      console.log("[metrics] portma-metrics built successfully");
    } else {
      const msg = (build.stderr || build.stdout || build.error?.message || "go build failed").trim();
      _metricsAgentLastError = msg;
      console.log(`[metrics] disabled - ${msg}. Install Go or build manually: cd metrics-agent && go build -o portma-metrics-${process.platform}-${process.arch} .`);
      return null;
    }
  }

  // Ensure the binary is executable. Copying the project (instead of git clone)
  // strips the Unix exec bit, so isUsableMetricsBinary() passes (valid ELF) but
  // spawn() fails with EACCES and the agent never starts — the exact "metrics
  // agent down after restart" deployment bug. chmod fixes it idempotently.
  if (process.platform !== "win32") {
    try { fs.chmodSync(resolvedBinary, 0o755); } catch {}
  }

  const agent = spawn(resolvedBinary, ["--port", "9732"], {
    cwd:      path.join(__dirname, "metrics-agent"),
    detached: false,
    stdio:    ["ignore", "pipe", "pipe"],
  });

  _metricsAgent = agent;
  agent.on("error", (e) => {
    _metricsAgentLastError = e.message;
    console.error("[metrics]", e.message);
    // Only act if THIS is still the current agent — the watchdog may have
    // already replaced it, and we must not null/restart over a newer process.
    if (_metricsAgent !== agent) return;
    _metricsAgent = null;
    // A spawn failure (EACCES/ENOENT) emits 'error' and often NOT 'exit', so
    // without this the agent would never come back until the slow watchdog ran.
    if (_metricsAgentAutoRestart) setTimeout(startMetricsAgent, 5000);
  });
  agent.stdout.on("data", d => {
    rememberMetricsAgentOutput("stdout:", d);
    console.log("[metrics]", d.toString().trim());
  });
  agent.stderr.on("data", d => {
    rememberMetricsAgentOutput("stderr:", d);
    console.error("[metrics]", d.toString().trim());
  });
  agent.on("exit", (code) => {
    // Ignore the exit of a superseded agent (watchdog already started a newer one).
    if (_metricsAgent !== agent) {
      console.log(`[metrics] old agent exited (${code}) — newer one already running`);
      return;
    }
    _metricsAgent = null;
    _metricsAgentLastError = `metrics agent exited with code ${code}`;
    if (_metricsAgentLastOutput) _metricsAgentLastError += `: ${_metricsAgentLastOutput}`;
    if (_metricsAgentAutoRestart) {
      console.log(`[metrics] agent exited (${code}) - restarting in 5s`);
      setTimeout(startMetricsAgent, 5000);
    } else {
      console.log(`[metrics] agent exited (${code})`);
    }
  });

  console.log(`[metrics] agent started (PID ${agent.pid})`);
  return agent;
}

// Kill the agent child when the server dies — otherwise every restart
// orphans an agent that keeps port 9732 hostage.
function killMetricsAgent() {
  _metricsAgentAutoRestart = false;
  if (_metricsAgent && !_metricsAgent.killed) {
    try { _metricsAgent.kill("SIGTERM"); } catch {}
  }
}
process.on("SIGTERM", () => { killMetricsAgent(); process.exit(0); });
process.on("SIGINT",  () => { killMetricsAgent(); process.exit(0); });
process.on("exit",    () => { killMetricsAgent(); });

// Daemon resilience: a transient async failure (a dropped fetch inside an
// interval, an SSE stream error) must NOT take the whole server down. Log and
// keep serving — the watchdogs and per-request try/catch handle recovery.
process.on("unhandledRejection", (reason) => {
  console.error("[server] Unhandled promise rejection (continuing):", reason && reason.message ? reason.message : reason);
});
// An uncaught *exception* may leave state inconsistent — exit cleanly so
// systemd (Restart=always) brings us back fresh, after cleaning up the child.
process.on("uncaughtException", (err) => {
  console.error("[server] Uncaught exception — restarting:", err && err.stack ? err.stack : err);
  try { killMetricsAgent(); } catch {}
  process.exit(1);
});

// Health watchdog — the single source of truth for "is metrics alive?". It
// probes the actual HTTP endpoint (not just whether the process object exists),
// so it catches every failure mode: process gone, hung, crash-looped, orphan
// holding the port, or never-started-at-boot. On two consecutive failures
// (~40s) it forces a clean restart — exactly what `portma metrics-start` does,
// but automatic. This is what makes manual `metrics-start` unnecessary.
let _agentHealthFails = 0;
async function probeMetricsAgent() {
  try {
    const resp = await fetch("http://127.0.0.1:9732/api/snapshot?limit=1", { timeout: 4000 });
    return resp.ok;
  } catch { return false; }
}
setInterval(async () => {
  if (await probeMetricsAgent()) { _agentHealthFails = 0; return; }
  _agentHealthFails++;
  if (_agentHealthFails < 2) return; // tolerate one transient miss
  _agentHealthFails = 0;
  console.warn("[metrics] endpoint unreachable — auto-restarting agent");
  _metricsAgentAutoRestart = true;
  // Drop any dead/hung handle and force a fresh spawn. startMetricsAgent()
  // first runs `fuser -k 9732` to clear an orphan squatting the port, and is
  // idempotent (returns the live agent if one already exists), so this is safe
  // even if the exit handler also fires a restart.
  if (_metricsAgent && !_metricsAgent.killed) {
    try { _metricsAgent.kill("SIGKILL"); } catch {}
  }
  _metricsAgent = null;
  setTimeout(startMetricsAgent, 1000);
}, 20_000).unref();

// Fast boot check — verify the agent actually answered shortly after launch,
// instead of waiting a full watchdog cycle if it failed to come up at startup.
function verifyMetricsAgentSoon() {
  setTimeout(async () => {
    if (await probeMetricsAgent()) return;
    if (_metricsAgent && !_metricsAgent.killed) return; // alive, still warming up
    console.warn("[metrics] agent did not answer after boot — starting it");
    startMetricsAgent();
  }, 8000);
}

function startServer(watcherToken) {
  if (!watcherToken) {
    try {
      watcherToken = reg.loadConfig()._watcherTokenHint || null;
    } catch {}
  }

  // Init watcher with its always-on key
  watcher.initWatcher(watcherToken, _cachedRegistry);
  watcher.initE2E(null);
  watcher.startWatcher(getRegistry);
  // Start heartbeat at default interval (Feature 1)
  watcher.startHeartbeat();
  // Push threshold breaches to ntfy proactively (not only on app request)
  watcher.startAlertsWatcher();
  // Watch the OS auth log for failed logins to ANY VPS user (danger alerts)
  watcher.startSystemAuthWatcher();

  try {
    const plainConfig = reg.loadConfig();
    // Commands topic now comes from watcher.key (loaded in initWatcher) — single
    // source of truth. Fall back to legacy plain-config topic for old installs.
    const commandsTopic = watcher.getCommandsTopic() || plainConfig.ntfyCommandsTopic;
    if (commandsTopic) {
      watcher.startCommandsListener(commandsTopic, plainConfig.ntfyBaseUrl);
      console.log("[commands] Listening for mobile commands");
    }
  } catch {}

  const bindHost = process.env.PORTMAN_BIND_HOST || "127.0.0.1";
  app.listen(cfg.PORTMAN_SERVER_PORT, bindHost, () => {
    console.log(`\n  PORTMAN server → http://localhost:${cfg.PORTMAN_SERVER_PORT}\n`);

    // Keep _watcherTokenHint. It decrypts watcher.key so always-on alerts,
    // heartbeat, and ntfy replies can start without a Portman password.
  });

  startMetricsAgent();
  verifyMetricsAgentSoon();
}

module.exports = { app, startServer };

// Auto-start when run directly
if (require.main === module) {
  // Fix 4: derive watcher token from registry — no plaintext hint needed
  const plainConfig  = reg.loadConfig();
  const watcherToken = plainConfig._watcherTokenHint || "";
  startServer(watcherToken);
}
