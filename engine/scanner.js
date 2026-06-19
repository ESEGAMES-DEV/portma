// ================================================================
// PORTMAN ENGINE — scanner.js
// Scans active ports via ss -tulpn (CAP_NET_ADMIN — no sudo)
// Falls back to /proc/net/* when running without capabilities
// Joins with pm2 jlist (PID match) for app names
// Joins with docker ps for container port mappings
// Backfills unknown apps into registry on first scan
// ================================================================

const { exec, spawn, execSync } = require("child_process");
const path      = require("path");
const fs        = require("fs");
const reg       = require("./registry");
const cfg       = require("../config");

// ── Run an elevated command (nginx/deploy operations only) ────
// No password is stored anymore — sudo -n works only via sudoers
// NOPASSWD rules (or when already running as root). Port scanning
// and killing no longer go through here; they use OS capabilities.
function sudoExec(command) {
  return new Promise((resolve, reject) => {
    const child = spawn("sudo", ["-n", "sh", "-c", command]);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => {
      if (code !== 0 && !stdout) {
        return reject(new Error(stderr.replace(/\[sudo\].*\n?/g, "").trim() || `exit code ${code}`));
      }
      resolve(stdout);
    });
    child.on("error", reject);
  });
}

// ── Capability detection (Part 3 — graceful degradation) ─────
// CAP_NET_ADMIN (granted via systemd) lets ss show every PID.
// Without it ss still lists ports, just without process info.
async function hasNetAdminCapability() {
  try {
    const out = execSync("ss -tulpn 2>/dev/null", { encoding: "utf8" });
    return out.includes("pid=");
  } catch { return false; }
}

// At module load, cache the result
let _hasCapabilities = null;
async function getCapabilities() {
  if (_hasCapabilities === null) {
    _hasCapabilities = await hasNetAdminCapability();
    if (!_hasCapabilities) {
      console.log("[scanner] Running without elevated capabilities — PID info unavailable");
      console.log("[scanner] Run 'portma install-service' for full scanning support");
    }
  }
  return _hasCapabilities;
}

// ── Direct port scan — no sudo needed ─────────────────────────
// CAP_NET_ADMIN grants full PID visibility; without it ss still
// returns ports (no process attribution). If ss itself is missing
// (dev/WSL edge cases), read /proc/net/* directly.
function runSS() {
  return new Promise((resolve, reject) => {
    exec("ss -tulpn", (err, stdout) => {
      if (err && !stdout) return reject(err);
      resolve(stdout || "");
    });
  });
}

// Fallback — read from /proc/net/tcp|tcp6|udp|udp6 directly.
// This works without any elevated privileges (no PID/name info).
function readProcNetSockets() {
  const results = new Map(); // port → entry
  const sources = [
    { file: "/proc/net/tcp",  netid: "tcp", listenState: "0A" },
    { file: "/proc/net/tcp6", netid: "tcp", listenState: "0A" },
    { file: "/proc/net/udp",  netid: "udp", listenState: "07" },
    { file: "/proc/net/udp6", netid: "udp", listenState: "07" },
  ];

  for (const src of sources) {
    let raw;
    try { raw = fs.readFileSync(src.file, "utf8"); } catch { continue; }
    for (const line of raw.trim().split("\n").slice(1)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 4) continue;
      const [addrHex, portHex] = (parts[1] || "").split(":");
      const state = parts[3];
      if (!portHex || state !== src.listenState) continue;
      const port = parseInt(portHex, 16);
      if (!Number.isFinite(port) || port === 0) continue;
      // Loopback: 0100007F (127.0.0.1) or ::1
      const isLocal = addrHex === "0100007F" ||
        addrHex === "00000000000000000000000001000000";

      const entry = { port, netid: src.netid, procName: "unknown", pid: null, isLocal };
      if (!results.has(port) || (src.netid === "tcp" && results.get(port).netid !== "tcp")) {
        results.set(port, entry);
      }
    }
  }
  return Array.from(results.values()).sort((a, b) => a.port - b.port);
}

// Returns parsed socket entries from ss, or /proc/net/* as fallback
async function getActiveSockets() {
  try {
    const raw = await runSS();
    return parseSS(raw);
  } catch {
    return readProcNetSockets();
  }
}

// ── Parse ss -tulpn output ────────────────────────────────────
function parseSS(raw) {
  const lines   = raw.trim().split("\n").slice(1);
  const results = new Map(); // port → entry (deduplicate)

  for (const line of lines) {
    if (!line.trim()) continue;
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;

    const netid = parts[0];
    const local = parts[4];
    const proc  = parts.slice(6).join(" ");

    const portMatch = local.match(/:(\d+)$/);
    if (!portMatch) continue;
    const port = parseInt(portMatch[1]);
    if (isNaN(port)) continue;

    const procMatch = proc.match(/\("([^"]+)",pid=(\d+)/);
    const procName  = procMatch ? procMatch[1] : "unknown";
    const pid       = procMatch ? parseInt(procMatch[2]) : null;
    const isLocal   = local.startsWith("127.") || local.startsWith("[::1]");

    const entry = { port, netid, procName, pid, isLocal };

    // Prefer TCP over UDP; prefer non-duplicate
    if (!results.has(port) || (netid === "tcp" && results.get(port).netid !== "tcp")) {
      results.set(port, entry);
    }
  }

  return Array.from(results.values()).sort((a, b) => a.port - b.port);
}

// ── Get PM2 process list with PIDs ───────────────────────────
async function getPM2List() {
  try {
    const raw = await new Promise((resolve, reject) => {
      exec("pm2 jlist", { maxBuffer: 1024 * 1024 * 5 }, (err, stdout) => {
        if (err) return reject(err);
        resolve(stdout);
      });
    });
    const list = JSON.parse(raw);
    // Map PID → { name, status, pm_cwd, pm_exec_path }
    const pidMap = new Map();
    for (const app of list) {
      if (app.pid) {
        pidMap.set(app.pid, {
          name:     app.name,
          status:   app.pm2_env?.status || "unknown",
          cwd:      app.pm2_env?.pm_cwd || null,
          script:   app.pm2_env?.pm_exec_path || null,
          pm_id:    app.pm_id,
        });
      }
    }
    return pidMap;
  } catch {
    return new Map(); // pm2 not available or no apps
  }
}

// ── Get Docker container port mappings ────────────────────────
async function getDockerPorts() {
  try {
    const raw = await new Promise((resolve, reject) => {
      exec('docker ps --format "{{.Names}}\t{{.Ports}}"', (err, stdout) => {
        if (err) return reject(err);
        resolve(stdout);
      });
    });

    const result = new Map(); // hostPort → { name, internalPort }
    for (const line of raw.trim().split("\n")) {
      if (!line.trim()) continue;
      const [name, ports] = line.split("\t");
      if (!ports) continue;
      // Ports format: 0.0.0.0:4001->3000/tcp, 0.0.0.0:4002->3001/tcp
      for (const mapping of ports.split(", ")) {
        const m = mapping.match(/(?:[\d.]+:)?(\d+)->(\d+)/);
        if (m) {
          result.set(parseInt(m[1]), {
            name,
            internalPort: parseInt(m[2]),
            runtime: "docker",
          });
        }
      }
    }
    return result;
  } catch {
    return new Map(); // Docker not available
  }
}

// ── Read process info from /proc/{pid}/ (Fix 7) ──────────────
async function readProcInfo(pid) {
  const base = `/proc/${pid}`;
  const info = { pid, name: null, cmdline: null, cwd: null, env: {} };

  try {
    info.name = fs.readFileSync(`${base}/comm`, "utf8").trim();

    const cmdRaw = fs.readFileSync(`${base}/cmdline`);
    info.cmdline = cmdRaw.toString("utf8").replace(/\0/g, " ").trim();

    try { info.cwd = fs.realpathSync(`${base}/cwd`); } catch {}

    try {
      const envRaw = fs.readFileSync(`${base}/environ`);
      const envStr = envRaw.toString("utf8");
      for (const pair of envStr.split("\0")) {
        const eqIdx = pair.indexOf("=");
        if (eqIdx > 0) {
          info.env[pair.slice(0, eqIdx)] = pair.slice(eqIdx + 1);
        }
      }
    } catch {}

  } catch { /* process may have exited */ }

  return info;
}

// ── Nginx config reverse lookup ───────────────────────────────
const _SAFE_FILENAME_RE = /^[a-zA-Z0-9._-]+$/;
const _SAFE_DOMAIN_RE   = /^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$/i;

async function getNginxPortMap() {
  const map = new Map(); // port → domain
  try {
    // Direct read — /etc/nginx/sites-enabled is world-readable on
    // standard installs, so no elevation is needed.
    const files = fs.readdirSync("/etc/nginx/sites-enabled");
    for (const file of files) {
      // Reject filenames with path separators or unexpected chars (path traversal guard)
      if (!_SAFE_FILENAME_RE.test(file)) continue;
      try {
        const content = fs.readFileSync(path.join("/etc/nginx/sites-enabled", file), "utf8");
        const portMatch   = content.match(/proxy_pass\s+http:\/\/localhost:(\d+)/);
        const domainMatch = content.match(/server_name\s+([^\s;]+)/);
        if (portMatch && domainMatch) {
          const domain = domainMatch[1];
          // Only store domain if it looks like a real hostname — blocks HTML/script injection
          if (_SAFE_DOMAIN_RE.test(domain)) {
            map.set(parseInt(portMatch[1]), domain.toLowerCase());
          }
        }
      } catch {}
    }
  } catch {}
  return map;
}

// ── Try to read PORT from app's .env file (fallback) ─────────
function readPortFromEnv(cwd) {
  if (!cwd) return null;
  const envPath = path.join(cwd, ".env");
  if (!fs.existsSync(envPath)) return null;
  try {
    const content = fs.readFileSync(envPath, "utf8");
    const match   = content.match(/^PORT\s*=\s*(\d+)/m);
    return match ? parseInt(match[1]) : null;
  } catch { return null; }
}

// ── Main scan ─────────────────────────────────────────────────
async function scanPorts(registry) {
  await getCapabilities(); // logs a one-time degraded-mode warning
  const active    = await getActiveSockets();
  const pm2Map    = await getPM2List();
  const dockerMap = await getDockerPorts();
  const nginxMap  = await getNginxPortMap();

  const results = [];

  for (const entry of active) {
    const { port, netid, procName, pid, isLocal } = entry;

    // Skip ports portman doesn't manage
    if (cfg.isSystemPort(port)) {
      results.push({
        port, netid, procName, pid, isLocal,
        category: "system",
        isSystem: true,
        status:   "ok",
        appName:  cfg.isDatabasePort(port) ? cfg.DATABASE_PORTS[port] : procName,
        runtime:  "system",
      });
      continue;
    }

    let appName      = null;
    let runtime      = "unknown";
    let language     = null;
    let internalPort = null;
    let procCwd      = null;
    let registryEntry = reg.getApp(registry, port);

    // 1. Read /proc/{pid}/ — primary source (Fix 7)
    let procInfo = null;
    if (pid) {
      procInfo = await readProcInfo(pid);
      procCwd  = procInfo.cwd;

      // Check PM2 status vs /proc — conflict detection (Fix 7)
      const pm2App = pm2Map.get(pid);
      if (pm2App && pm2App.status !== "online" && procInfo.name) {
        reg.audit("PROCESS_CONFLICT", {
          port,
          pid,
          pm2Status: pm2App.status,
          procName:  procInfo.name,
          warning:   "PM2 shows stopped but process is still listening on port",
        });
      }
    }

    // 2. Check Docker map (host port → container)
    if (dockerMap.has(port)) {
      const d = dockerMap.get(port);
      appName      = d.name;
      runtime      = "docker";
      internalPort = d.internalPort;
    }

    // 3. Check PM2 via PID match
    if (!appName && pid && pm2Map.has(pid)) {
      const p  = pm2Map.get(pid);
      appName  = p.name;
      runtime  = "pm2";
      language = cfg.detectLanguage(p.script);
    }

    // 4. Fallback: check registry by port
    if (!appName && registryEntry) {
      appName  = registryEntry.name;
      runtime  = registryEntry.runtime;
      language = registryEntry.language;
    }

    // 5. Fallback: find PM2 app whose .env PORT matches
    if (!appName) {
      for (const [, pm2App] of pm2Map) {
        const envPort = readPortFromEnv(pm2App.cwd);
        if (envPort === port) {
          appName  = pm2App.name;
          runtime  = "pm2";
          break;
        }
      }
    }

    // 6. Check /proc env PORT as last resort
    if (!appName && procInfo?.env?.PORT === String(port)) {
      appName = procInfo.name || null;
    }

    // 7. PID conflict — registered PID differs from actual PID (Change 4)
    const pidConflict   = !!(registryEntry?.pid && pid && registryEntry.pid !== pid);
    const registeredPid = registryEntry?.pid || null;

    // 8. Cross-reference Nginx for domain info
    const domain = nginxMap.get(port) || registryEntry?.domain || null;

    // Determine expected category and status
    const range              = cfg.getRangeForPort(port);
    const expectedCategory   = range?.key || null;
    const registeredCategory = registryEntry?.category || null;

    let status = "ok";
    if (!registryEntry && !appName) {
      status = "unregistered";
    } else if (registeredCategory && expectedCategory && registeredCategory !== expectedCategory) {
      status = "wrong_range";
    }

    results.push({
      port,
      netid,
      procName,
      pid,
      isLocal,
      appName,
      runtime,
      language,
      internalPort,
      procCwd,
      domain,
      category:         registeredCategory || expectedCategory || "unknown",
      expectedCategory,
      registeredCategory,
      isSystem:         false,
      status,
      inRegistry:       !!registryEntry,
      pidConflict,
      actualPid:        pid,
      registeredPid,
    });
  }

  return results;
}

// ── Backfill: register detected apps not yet in registry ─────
async function backfillRegistry(portmanPassword) {
  const registry = reg.loadRegistry(portmanPassword);
  const ports    = await scanPorts(registry);
  let   changed  = false;

  for (const p of ports) {
    if (p.isSystem || p.status === "unregistered" || !p.appName) continue;
    if (!reg.getApp(registry, p.port)) {
      reg.upsertApp(registry, {
        name:         p.appName,
        port:         p.port,
        category:     p.category,
        runtime:      p.runtime,
        language:     p.language,
        status:       "active",
        registeredAt: new Date().toISOString(),
      });
      reg.audit("BACKFILL", { name: p.appName, port: p.port, runtime: p.runtime });
      await require("./watcher").sendPortEvent("registered", {
        port:     p.port,
        appName:  p.appName,
        category: p.category,
        runtime:  p.runtime,
      });
      changed = true;
    }
  }

  if (changed) reg.saveRegistry(registry, portmanPassword);
  return ports;
}

// ── Next available port in a category ────────────────────────
async function nextAvailablePort(category) {
  const range = cfg.RANGES[category];
  if (!range) throw new Error(`Unknown category: ${category}`);

  const active = await getActiveSockets();
  const used   = new Set(active.map((p) => p.port));

  for (let p = range.start; p <= range.end; p++) {
    if (!used.has(p) && !cfg.IGNORED_PORTS.includes(p)) {
      return { port: p, category, range };
    }
  }
  throw new Error(`No available ports in ${category} range (${range.start}-${range.end}).`);
}

module.exports = { scanPorts, backfillRegistry, nextAvailablePort, sudoExec, getPM2List, getDockerPorts, getNginxPortMap, readProcInfo, getCapabilities, getActiveSockets };
